//! Second factors: what a user has set up, the gate for changing it
//! (rule 3), authenticator apps, recovery codes and WebAuthn ceremonies. The
//! HTTP handlers live in [`crate::signin::mfa`], [`crate::signin::passkey`]
//! and [`crate::account::two_step`]; this module holds what they share. See
//! ARCHITECTURE.md ("Second factors").
//!
//! - Every change of a user's factors runs in one transaction that first
//!   locks the user's row ([`Store::lock_second_factors`]), so concurrent
//!   changes of one account run one after another, then appends the audit
//!   event and the `user.updated` outbox event. "Factor added" and "factor
//!   removed" emails go out after the commit.
//! - The first authenticator app or passkey of an account comes with a set
//!   of recovery codes, shown once; removing the last one removes them.
//! - WebAuthn ceremony state is sealed with the master key and kept in
//!   `passkey_ceremonies`, bound to the session, single use, 5 minutes.
//!
//! [`Store::lock_second_factors`]: weldid_store::Store::lock_second_factors

use axum::body::Bytes;
use axum::extract::{FromRequest, FromRequestParts, Request};
use http::header::CONTENT_TYPE;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use url::Url;
use webauthn_rs::prelude::{
    AuthenticationResult, Passkey, PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, Uuid, Webauthn, WebauthnBuilder, WebauthnError,
};
use weldid_core::Issuer;
use weldid_core::assessment;
use weldid_core::crypto::random_bytes;
use weldid_core::ids::{
    CeremonyId, PasskeyId, RecoveryCodeId, SessionId, TotpCredentialId, UserId,
};
use weldid_core::recovery::{self, RecoveryCodeHasher};
use weldid_core::totp::{self, TotpSecret};
use weldid_mail::{AuthEmail, SecondFactor};
use weldid_store::StoreError;
use weldid_store::passkey_ceremonies::{CeremonyPurpose, NewPasskeyCeremony, ceremony_aad};
use weldid_store::recovery_codes::NewRecoveryCode;
use weldid_store::second_factors::EnrolledFactors;
use weldid_store::totp_credentials::{NewTotpSetup, TotpCredential, totp_secret_aad};
use weldid_store::users::User;
use weldid_store::webauthn_credentials::{NewWebauthnCredential, WebauthnCredential, WebauthnUse};
use zeroize::Zeroizing;

use crate::audit::Audit;
use crate::error::AppError;
use crate::middleware::csrf::{check_origin, check_token};
use crate::middleware::session::BrowserSession;
use crate::render::RequestCtx;
use crate::signin::{email_locale, is_active, send_email};
use crate::state::AppState;

/// How long an authenticator-app setup waits for its first code.
pub const TOTP_SETUP_LIFETIME: Duration = Duration::minutes(15);
/// How long a WebAuthn ceremony waits for the browser's answer.
pub const CEREMONY_LIFETIME: Duration = Duration::minutes(5);
/// The longest passkey name.
pub const MAX_PASSKEY_NAME_CHARS: usize = 64;
/// The header that carries the CSRF token of a JSON request.
pub const CSRF_HEADER: &str = "x-csrf-token";

/// What `user_id` has set up now.
pub async fn enrolled(
    state: &AppState,
    issuer: Issuer,
    user_id: &UserId,
) -> Result<EnrolledFactors, AppError> {
    Ok(state.store.enrolled_second_factors(issuer, user_id).await?)
}

/// The live user `session` is signed in as, if any.
pub async fn session_user(
    state: &AppState,
    session: &BrowserSession,
) -> Result<Option<User>, AppError> {
    let Some(user_id) = session.user_id() else {
        return Ok(None);
    };
    Ok(state
        .store
        .find_user_by_id(session.issuer, user_id)
        .await?
        .filter(is_active))
}

/// Rule 3: may `session` set up, change or remove a second factor of `user`
/// now? See `weldid_core::assessment::may_enroll`: a factor proven in the
/// last 10 minutes, and the existing second factor when the user has one.
pub async fn may_enroll(
    state: &AppState,
    session: &BrowserSession,
    user: &User,
) -> Result<bool, AppError> {
    if session.user_id() != Some(&user.id) || user.issuer != session.issuer {
        return Ok(false);
    }
    let user_state = state.user_state(session.issuer, user).await?;
    let policy = state.policy(session.issuer).assessment_policy();
    Ok(assessment::may_enroll(
        &user_state,
        session.factors(),
        &policy,
        state.now(),
    ))
}

fn unix_seconds(now: OffsetDateTime) -> u64 {
    u64::try_from(now.unix_timestamp()).unwrap_or(0)
}

fn step_to_db(step: u64) -> i64 {
    i64::try_from(step).unwrap_or(i64::MAX)
}

// ---- Changes, audit and email ------------------------------------------

/// A change of the user's second factors, for the audit trail and email.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FactorChange {
    Added(SecondFactor),
    Removed(SecondFactor),
}

/// The audit name of a factor kind.
pub fn kind_name(kind: SecondFactor) -> &'static str {
    match kind {
        SecondFactor::AuthenticatorApp => "totp",
        SecondFactor::Passkey => "passkey",
        SecondFactor::RecoveryCodes => "recovery_codes",
    }
}

/// Appends the audit event and the `user.updated` outbox event of `change`
/// in the caller's transaction (the outbox event last).
async fn record_change_in(
    state: &AppState,
    tx: &mut weldid_store::PgConnection,
    ctx: &RequestCtx,
    session_id: &SessionId,
    user: &User,
    change: FactorChange,
) -> Result<(), AppError> {
    let now = state.now();
    let (kind, factor) = match change {
        FactorChange::Added(factor) => ("second_factor_added", factor),
        FactorChange::Removed(factor) => ("second_factor_removed", factor),
    };
    state
        .store
        .append_audit_event(
            &mut *tx,
            user.issuer,
            &Audit::new(kind, now, Some(ctx))
                .user(&user.id)
                .session(session_id)
                .data(json!({ "kind": kind_name(factor) }))
                .into_event(),
        )
        .await?;
    state
        .store
        .append_outbox_event(
            &mut *tx,
            user.issuer,
            &crate::account::user_event("user.updated", user, &state.config.public_url, now),
        )
        .await?;
    Ok(())
}

/// Emails the user about `change` (in the background).
fn email_change(state: &AppState, ctx: &RequestCtx, user: &User, change: FactorChange) {
    let email = match change {
        FactorChange::Added(kind) => AuthEmail::SecondFactorAdded { kind },
        FactorChange::Removed(kind) => AuthEmail::SecondFactorRemoved { kind },
    };
    send_email(state, &user.email, email, email_locale(Some(user), ctx));
}

/// A new set of recovery codes for `user`, replacing the old one, in the
/// caller's transaction. Returns the codes: shown once, never stored.
async fn replace_recovery_codes_in(
    state: &AppState,
    tx: &mut weldid_store::PgConnection,
    user: &User,
) -> Result<Vec<Zeroizing<String>>, AppError> {
    let hasher = RecoveryCodeHasher::new(&state.config.secrets.master_key);
    let codes = recovery::generate_set();
    let new: Vec<NewRecoveryCode> = codes
        .iter()
        .map(|code| NewRecoveryCode {
            id: RecoveryCodeId::generate(),
            code_hash: hasher.hash(&user.id, code),
        })
        .collect();
    state
        .store
        .replace_recovery_codes(&mut *tx, user.issuer, &user.id, &new, state.now())
        .await?;
    Ok(codes)
}

/// Locks the user's factors in `tx`; the expired page when the user is gone.
async fn lock(
    state: &AppState,
    tx: &mut weldid_store::PgConnection,
    user: &User,
) -> Result<EnrolledFactors, AppError> {
    state
        .store
        .lock_second_factors(tx, user.issuer, &user.id)
        .await?
        .ok_or_else(|| crate::signin::expired(user.issuer))
}

// ---- Authenticator apps (TOTP) ------------------------------------------

/// An authenticator-app setup to show: the key and the `otpauth://` URI
/// (the QR code). Never logged.
pub struct TotpSetupView {
    pub id: TotpCredentialId,
    /// The base32 key in groups of four.
    pub secret: Zeroizing<String>,
    pub otpauth_uri: Zeroizing<String>,
}

impl std::fmt::Debug for TotpSetupView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TotpSetupView")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// The name of the entry in the authenticator app.
fn totp_issuer_label(state: &AppState, issuer: Issuer) -> String {
    let product = &state.config.branding.product_name;
    match issuer {
        Issuer::Platform => product.clone(),
        Issuer::Staff => format!("{product} Staff"),
    }
}

fn setup_view(
    state: &AppState,
    user: &User,
    id: TotpCredentialId,
    secret: &TotpSecret,
) -> TotpSetupView {
    TotpSetupView {
        id,
        secret: secret.to_display(),
        otpauth_uri: totp::otpauth_uri(secret, &totp_issuer_label(state, user.issuer), &user.email),
    }
}

fn unseal_totp(state: &AppState, credential: &TotpCredential) -> Result<TotpSecret, AppError> {
    let aad = totp_secret_aad(credential.issuer, &credential.user_id, &credential.id);
    let plain = Zeroizing::new(state.sealer.open(&credential.secret_sealed, &aad)?);
    TotpSecret::from_bytes(&plain).ok_or_else(|| AppError::internal(&"stored TOTP secret"))
}

/// Starts an authenticator-app setup for `user`, bound to `session`. The
/// caller has checked [`may_enroll`].
pub async fn start_totp_setup(
    state: &AppState,
    session: &BrowserSession,
    user: &User,
) -> Result<TotpSetupView, AppError> {
    let now = state.now();
    let secret = TotpSecret::generate();
    let id = TotpCredentialId::generate();
    let sealed = state.sealer.seal(
        secret.as_bytes(),
        &totp_secret_aad(user.issuer, &user.id, &id),
    )?;
    state
        .store
        .create_totp_setup(
            state.store.pool(),
            user.issuer,
            &NewTotpSetup {
                id: id.clone(),
                user_id: user.id.clone(),
                secret_sealed: sealed,
                session_id: session.id().clone(),
                expires_at: now + TOTP_SETUP_LIFETIME,
            },
            now,
        )
        .await?;
    Ok(setup_view(state, user, id, &secret))
}

/// The setup `setup_id` of `user` this session started, with its secret,
/// while it waits for its first code.
async fn open_totp_setup(
    state: &AppState,
    session: &BrowserSession,
    user: &User,
    setup_id: &str,
) -> Result<Option<(TotpCredential, TotpSecret)>, AppError> {
    let Some(id) = TotpCredentialId::parse(setup_id.trim()) else {
        return Ok(None);
    };
    let Some(credential) = state
        .store
        .find_totp_setup(user.issuer, &id, &user.id, session.id(), state.now())
        .await?
    else {
        return Ok(None);
    };
    let secret = unseal_totp(state, &credential)?;
    Ok(Some((credential, secret)))
}

/// The setup again (after a wrong code), or `None` when it is gone.
pub async fn reopen_totp_setup(
    state: &AppState,
    session: &BrowserSession,
    user: &User,
    setup_id: &str,
) -> Result<Option<TotpSetupView>, AppError> {
    Ok(open_totp_setup(state, session, user, setup_id)
        .await?
        .map(|(credential, secret)| setup_view(state, user, credential.id, &secret)))
}

/// How confirming a setup went.
pub enum SetupOutcome {
    /// Set up. The account's first second factor comes with recovery codes,
    /// to be shown once.
    Confirmed {
        recovery_codes: Option<Vec<Zeroizing<String>>>,
    },
    /// The code isn't the app's current one.
    WrongCode,
    /// No such setup for this session any more (expired, done, or an app is
    /// set up meanwhile).
    Gone,
}

/// Confirms an authenticator-app setup with the first code from the app:
/// checks the code, then in one transaction confirms the setup (recording
/// the code's time step, so it can't be used again), creates recovery codes
/// for a first second factor, and records the audit and outbox events; then
/// emails the user. The caller has checked [`may_enroll`] and counts the
/// attempt against the rate limits.
pub async fn confirm_totp_setup(
    state: &AppState,
    ctx: &RequestCtx,
    session: &BrowserSession,
    user: &User,
    setup_id: &str,
    code: &str,
) -> Result<SetupOutcome, AppError> {
    let now = state.now();
    let Some((credential, secret)) = open_totp_setup(state, session, user, setup_id).await? else {
        return Ok(SetupOutcome::Gone);
    };
    let Some(step) = totp::verify(&secret, code, unix_seconds(now)) else {
        return Ok(SetupOutcome::WrongCode);
    };
    let mut tx = state.store.begin().await?;
    let before = lock(state, &mut tx, user).await?;
    let confirmed = match state
        .store
        .confirm_totp_setup(
            &mut *tx,
            user.issuer,
            &credential.id,
            &user.id,
            session.id(),
            step_to_db(step),
            now,
        )
        .await
    {
        Ok(confirmed) => confirmed,
        Err(StoreError::Conflict { .. }) => false,
        Err(error) => return Err(error.into()),
    };
    if !confirmed || before.totp {
        return Ok(SetupOutcome::Gone);
    }
    let recovery_codes = if before.has_primary() {
        None
    } else {
        Some(replace_recovery_codes_in(state, &mut tx, user).await?)
    };
    let change = FactorChange::Added(SecondFactor::AuthenticatorApp);
    record_change_in(state, &mut tx, ctx, session.id(), user, change).await?;
    tx.commit().await.map_err(StoreError::from)?;
    email_change(state, ctx, user, change);
    Ok(SetupOutcome::Confirmed { recovery_codes })
}

/// How a sign-in code from the authenticator app went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TotpCheck {
    Accepted,
    /// Not a code of the app now (or no app is set up).
    Wrong,
    /// A code of a time step accepted before: replayed.
    Replayed,
}

/// Checks a code against the user's authenticator app and, when it is
/// right, accepts its time step (once, atomically). The caller counts the
/// attempt against the rate limits first.
pub async fn check_totp(state: &AppState, user: &User, code: &str) -> Result<TotpCheck, AppError> {
    let Some(credential) = state
        .store
        .find_totp_credential(user.issuer, &user.id)
        .await?
    else {
        return Ok(TotpCheck::Wrong);
    };
    let secret = unseal_totp(state, &credential)?;
    let now = state.now();
    let Some(step) = totp::verify(&secret, code, unix_seconds(now)) else {
        return Ok(TotpCheck::Wrong);
    };
    let accepted = state
        .store
        .use_totp_step(
            state.store.pool(),
            user.issuer,
            &credential.id,
            &user.id,
            step_to_db(step),
            now,
        )
        .await?;
    Ok(if accepted {
        TotpCheck::Accepted
    } else {
        TotpCheck::Replayed
    })
}

// ---- Recovery codes ---------------------------------------------------

/// Uses one of the user's recovery codes: true once per code. The caller
/// counts the attempt against the rate limits first.
pub async fn use_recovery_code(
    state: &AppState,
    user: &User,
    input: &str,
) -> Result<bool, AppError> {
    if !recovery::looks_like_a_code(input) {
        return Ok(false);
    }
    let hasher = RecoveryCodeHasher::new(&state.config.secrets.master_key);
    Ok(state
        .store
        .consume_recovery_code(
            state.store.pool(),
            user.issuer,
            &user.id,
            &hasher.hash(&user.id, input),
            state.now(),
        )
        .await?)
}

/// A new set of recovery codes for an account with an authenticator app or
/// a passkey (`None` without one). The old codes stop working.
pub async fn regenerate_recovery_codes(
    state: &AppState,
    ctx: &RequestCtx,
    session: &BrowserSession,
    user: &User,
) -> Result<Option<Vec<Zeroizing<String>>>, AppError> {
    let mut tx = state.store.begin().await?;
    let before = lock(state, &mut tx, user).await?;
    if !before.has_primary() {
        return Ok(None);
    }
    let codes = replace_recovery_codes_in(state, &mut tx, user).await?;
    let change = FactorChange::Added(SecondFactor::RecoveryCodes);
    record_change_in(state, &mut tx, ctx, session.id(), user, change).await?;
    tx.commit().await.map_err(StoreError::from)?;
    email_change(state, ctx, user, change);
    Ok(Some(codes))
}

// ---- Removing ---------------------------------------------------------

/// How removing a factor went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoveOutcome {
    Removed,
    /// Not the user's, or already gone.
    NotFound,
    /// The issuer requires two-step verification and this is the last
    /// authenticator app or passkey: refused.
    LastFactor,
}

/// What to remove.
#[derive(Debug, Clone)]
pub enum Removal {
    AuthenticatorApp,
    Passkey(PasskeyId),
}

/// Removes an authenticator app or a passkey of `user`. When the issuer
/// requires two-step verification, the last one can't be removed. When none
/// is left, the recovery codes go too. The caller has checked
/// [`may_enroll`].
pub async fn remove_factor(
    state: &AppState,
    ctx: &RequestCtx,
    session: &BrowserSession,
    user: &User,
    removal: &Removal,
) -> Result<RemoveOutcome, AppError> {
    let mut tx = state.store.begin().await?;
    lock(state, &mut tx, user).await?;
    let (removed, kind) = match removal {
        Removal::AuthenticatorApp => (
            state
                .store
                .delete_totp_credentials(&mut *tx, user.issuer, &user.id)
                .await?,
            SecondFactor::AuthenticatorApp,
        ),
        Removal::Passkey(id) => (
            state
                .store
                .delete_webauthn_credential(&mut *tx, user.issuer, id, &user.id)
                .await?,
            SecondFactor::Passkey,
        ),
    };
    if !removed {
        return Ok(RemoveOutcome::NotFound);
    }
    let after = lock(state, &mut tx, user).await?;
    if !after.has_primary() {
        if state.policy(user.issuer).mfa == assessment::MfaPolicy::Required {
            // Dropping the transaction rolls the removal back.
            return Ok(RemoveOutcome::LastFactor);
        }
        state
            .store
            .delete_recovery_codes(&mut *tx, user.issuer, &user.id)
            .await?;
    }
    let change = FactorChange::Removed(kind);
    record_change_in(state, &mut tx, ctx, session.id(), user, change).await?;
    tx.commit().await.map_err(StoreError::from)?;
    email_change(state, ctx, user, change);
    Ok(RemoveOutcome::Removed)
}

// ---- Passkeys (WebAuthn) ------------------------------------------------

/// Why a passkey ceremony didn't work. Each has its own message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasskeyFailure {
    /// No ceremony for this session (expired, used, never started), or the
    /// browser sent nothing.
    Expired,
    /// The answer doesn't verify: wrong origin, wrong RP ID, bad signature,
    /// no user verification, a challenge of another ceremony.
    Invalid,
    /// The credential isn't registered here (or not to this user).
    Unknown,
    /// The signature counter went backwards: possibly a cloned
    /// authenticator. Refused and audited.
    CounterRegressed,
    /// The credential is registered already.
    Duplicate,
}

/// The WebAuthn relying party of this install: RP ID `passkeys.rp_id`, the
/// only accepted origin `public_url`.
pub fn webauthn(state: &AppState) -> Result<Webauthn, AppError> {
    let origin = Url::parse(&state.config.public_url).map_err(|e| AppError::internal(&e))?;
    WebauthnBuilder::new(&state.config.passkeys.rp_id, &origin)
        .map_err(|e| AppError::internal(&e))?
        .rp_name(&state.config.branding.product_name)
        .build()
        .map_err(|e| AppError::internal(&e))
}

/// Stores a ceremony's state for `session`, sealed and bound to it.
async fn put_ceremony<T: Serialize>(
    state: &AppState,
    session: &BrowserSession,
    user_id: Option<&UserId>,
    purpose: CeremonyPurpose,
    value: &T,
) -> Result<(), AppError> {
    let now = state.now();
    let id = CeremonyId::generate();
    let plain = Zeroizing::new(serde_json::to_vec(value).map_err(|e| AppError::internal(&e))?);
    let sealed = state.sealer.seal(
        &plain,
        &ceremony_aad(session.issuer, &id, session.id(), purpose),
    )?;
    let stored = state
        .store
        .put_passkey_ceremony(
            state.store.pool(),
            session.issuer,
            &NewPasskeyCeremony {
                id,
                session_id: session.id().clone(),
                user_id: user_id.cloned(),
                purpose,
                state_sealed: sealed,
                expires_at: now + CEREMONY_LIFETIME,
            },
            now,
        )
        .await?;
    if stored {
        Ok(())
    } else {
        Err(crate::signin::expired(session.issuer))
    }
}

/// Takes the session's ceremony of `purpose`: once, unexpired, unsealed.
/// Returns its state and the user it was started for.
async fn take_ceremony<T: DeserializeOwned>(
    state: &AppState,
    session: &BrowserSession,
    purpose: CeremonyPurpose,
) -> Result<Option<(T, Option<UserId>)>, AppError> {
    let Some(ceremony) = state
        .store
        .take_passkey_ceremony(
            state.store.pool(),
            session.issuer,
            session.id(),
            purpose,
            state.now(),
        )
        .await?
    else {
        return Ok(None);
    };
    let aad = ceremony_aad(session.issuer, &ceremony.id, &ceremony.session_id, purpose);
    let plain = Zeroizing::new(state.sealer.open(&ceremony.state_sealed, &aad)?);
    let value = serde_json::from_slice(&plain).map_err(|e| AppError::internal(&e))?;
    Ok(Some((value, ceremony.user_id)))
}

/// A registration in progress, with the user handle it was started with.
#[derive(serde::Serialize, serde::Deserialize)]
struct RegisterCeremony {
    registration: PasskeyRegistration,
    user_handle: Vec<u8>,
}

/// Counter and flags of a passkey, from webauthn-rs's serialised form.
fn passkey_facts(passkey: &Value) -> (i64, bool, bool) {
    let cred = &passkey["cred"];
    (
        cred["counter"].as_i64().unwrap_or(0),
        cred["backup_eligible"].as_bool().unwrap_or(false),
        cred["backup_state"].as_bool().unwrap_or(false),
    )
}

/// The options of a passkey registration for `user` (sent to the browser),
/// with the ceremony stored for the session. The user's existing passkeys
/// are excluded; a discoverable credential is preferred (so the passkey can
/// sign in without an email), never required. The caller has checked
/// [`may_enroll`].
pub async fn registration_options(
    state: &AppState,
    session: &BrowserSession,
    user: &User,
) -> Result<Value, AppError> {
    let existing = state
        .store
        .list_webauthn_credentials(user.issuer, &user.id)
        .await?;
    let user_handle = existing
        .first()
        .and_then(|credential| Uuid::from_slice(&credential.user_handle).ok())
        .unwrap_or_else(|| Uuid::from_bytes(random_bytes::<16>()));
    let exclude = existing
        .iter()
        .map(|credential| credential.credential_id.clone())
        .collect();
    let display_name = if user.name.trim().is_empty() {
        user.email.as_str()
    } else {
        user.name.as_str()
    };
    let (options, registration) = webauthn(state)?
        .start_passkey_registration(user_handle, &user.email, display_name, Some(exclude))
        .map_err(|e| AppError::internal(&e))?;
    put_ceremony(
        state,
        session,
        Some(&user.id),
        CeremonyPurpose::Register,
        &RegisterCeremony {
            registration,
            user_handle: user_handle.as_bytes().to_vec(),
        },
    )
    .await?;
    let mut options = serde_json::to_value(&options).map_err(|e| AppError::internal(&e))?;
    if let Some(selection) = options
        .pointer_mut("/publicKey/authenticatorSelection")
        .and_then(Value::as_object_mut)
    {
        selection.insert("residentKey".to_owned(), json!("preferred"));
        selection.insert("requireResidentKey".to_owned(), json!(false));
    }
    Ok(options)
}

/// A cleaned-up passkey name: whitespace collapsed, at most
/// [`MAX_PASSKEY_NAME_CHARS`], `None` when empty or with control characters.
pub fn clean_passkey_name(raw: &str) -> Option<String> {
    if raw.chars().any(char::is_control) {
        return None;
    }
    let name: String = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let name: String = name.chars().take(MAX_PASSKEY_NAME_CHARS).collect();
    (!name.is_empty()).then_some(name)
}

/// A registered passkey and, for the account's first second factor, its
/// recovery codes.
pub struct Registered {
    pub credential: WebauthnCredential,
    pub recovery_codes: Option<Vec<Zeroizing<String>>>,
}

/// Finishes a passkey registration: takes the session's ceremony (it must
/// have been started for `user`), verifies the browser's answer (origin,
/// RP ID, challenge, user verification), then in one transaction stores the
/// credential, creates recovery codes for a first second factor and records
/// the audit and outbox events; then emails the user.
pub async fn finish_registration(
    state: &AppState,
    ctx: &RequestCtx,
    session: &BrowserSession,
    user: &User,
    credential_json: &str,
    name: &str,
) -> Result<Result<Registered, PasskeyFailure>, AppError> {
    let Some((ceremony, owner)) =
        take_ceremony::<RegisterCeremony>(state, session, CeremonyPurpose::Register).await?
    else {
        return Ok(Err(PasskeyFailure::Expired));
    };
    if owner.as_ref() != Some(&user.id) {
        return Ok(Err(PasskeyFailure::Expired));
    }
    let Ok(answer) = serde_json::from_str::<RegisterPublicKeyCredential>(credential_json) else {
        return Ok(Err(PasskeyFailure::Invalid));
    };
    let Ok(passkey) = webauthn(state)?.finish_passkey_registration(&answer, &ceremony.registration)
    else {
        return Ok(Err(PasskeyFailure::Invalid));
    };
    let passkey_json = serde_json::to_value(&passkey).map_err(|e| AppError::internal(&e))?;
    let (sign_count, backup_eligible, backup_state) = passkey_facts(&passkey_json);
    let name = clean_passkey_name(name).unwrap_or_else(|| "Passkey".to_owned());

    let mut tx = state.store.begin().await?;
    let before = lock(state, &mut tx, user).await?;
    let credential = match state
        .store
        .insert_webauthn_credential(
            &mut *tx,
            user.issuer,
            &NewWebauthnCredential {
                id: PasskeyId::generate(),
                user_id: user.id.clone(),
                credential_id: passkey.cred_id().clone(),
                user_handle: ceremony.user_handle,
                passkey: passkey_json,
                name,
                sign_count,
                backup_eligible,
                backup_state,
            },
            state.now(),
        )
        .await
    {
        Ok(credential) => credential,
        Err(StoreError::Conflict { .. }) => return Ok(Err(PasskeyFailure::Duplicate)),
        Err(error) => return Err(error.into()),
    };
    let recovery_codes = if before.has_primary() {
        None
    } else {
        Some(replace_recovery_codes_in(state, &mut tx, user).await?)
    };
    let change = FactorChange::Added(SecondFactor::Passkey);
    record_change_in(state, &mut tx, ctx, session.id(), user, change).await?;
    tx.commit().await.map_err(StoreError::from)?;
    email_change(state, ctx, user, change);
    Ok(Ok(Registered {
        credential,
        recovery_codes,
    }))
}

/// The options of a passkey check of `user` (a second factor), with the
/// ceremony stored for the session; `None` when the user has no passkey.
pub async fn authentication_options(
    state: &AppState,
    session: &BrowserSession,
    user: &User,
) -> Result<Option<Value>, AppError> {
    let passkeys: Vec<Passkey> = state
        .store
        .list_webauthn_credentials(user.issuer, &user.id)
        .await?
        .iter()
        .filter_map(|credential| serde_json::from_value(credential.passkey.clone()).ok())
        .collect();
    if passkeys.is_empty() {
        return Ok(None);
    }
    let (options, authentication) = webauthn(state)?
        .start_passkey_authentication(&passkeys)
        .map_err(|e| AppError::internal(&e))?;
    put_ceremony(
        state,
        session,
        Some(&user.id),
        CeremonyPurpose::Authenticate,
        &authentication,
    )
    .await?;
    Ok(Some(
        serde_json::to_value(&options).map_err(|e| AppError::internal(&e))?,
    ))
}

/// Records a successful assertion on the credential: counter, backup flags
/// and last use. False when the counter didn't move forward (a race with
/// another assertion of the same authenticator, or a clone).
async fn record_use(
    state: &AppState,
    credential: &WebauthnCredential,
    mut passkey: Passkey,
    result: &AuthenticationResult,
) -> Result<bool, AppError> {
    passkey.update_credential(result);
    let passkey_json = serde_json::to_value(&passkey).map_err(|e| AppError::internal(&e))?;
    Ok(state
        .store
        .record_webauthn_use(
            state.store.pool(),
            credential.issuer,
            &credential.id,
            &credential.user_id,
            &WebauthnUse {
                passkey: passkey_json,
                sign_count: i64::from(result.counter()),
                backup_eligible: result.backup_eligible(),
                backup_state: result.backup_state(),
            },
            state.now(),
        )
        .await?)
}

/// The failure of an assertion that didn't verify, audited when it looks
/// like a cloned authenticator.
async fn assertion_failure(
    state: &AppState,
    ctx: &RequestCtx,
    credential: &WebauthnCredential,
    error: &WebauthnError,
) -> Result<PasskeyFailure, AppError> {
    if matches!(error, WebauthnError::CredentialPossibleCompromise) {
        counter_regressed(state, ctx, credential).await
    } else {
        Ok(PasskeyFailure::Invalid)
    }
}

async fn counter_regressed(
    state: &AppState,
    ctx: &RequestCtx,
    credential: &WebauthnCredential,
) -> Result<PasskeyFailure, AppError> {
    Audit::new("passkey_counter_regressed", state.now(), Some(ctx))
        .user(&credential.user_id)
        .data(json!({ "passkeyId": credential.id.as_str() }))
        .record(state, credential.issuer)
        .await?;
    Ok(PasskeyFailure::CounterRegressed)
}

/// Finishes a passkey check of `user` (a second factor): takes the
/// session's ceremony (started for `user`), verifies the assertion against
/// the user's credential it names (origin, RP ID, challenge, user
/// verification, signature, counter) and records the use.
pub async fn finish_authentication(
    state: &AppState,
    ctx: &RequestCtx,
    session: &BrowserSession,
    user: &User,
    credential_json: &str,
) -> Result<Result<WebauthnCredential, PasskeyFailure>, AppError> {
    let Some((ceremony, owner)) =
        take_ceremony::<PasskeyAuthentication>(state, session, CeremonyPurpose::Authenticate)
            .await?
    else {
        return Ok(Err(PasskeyFailure::Expired));
    };
    if owner.as_ref() != Some(&user.id) {
        return Ok(Err(PasskeyFailure::Expired));
    }
    let Ok(answer) = serde_json::from_str::<PublicKeyCredential>(credential_json) else {
        return Ok(Err(PasskeyFailure::Invalid));
    };
    let Some(credential) = state
        .store
        .find_webauthn_credential_by_credential_id(user.issuer, answer.get_credential_id())
        .await?
        .filter(|credential| credential.user_id == user.id)
    else {
        return Ok(Err(PasskeyFailure::Unknown));
    };
    let Ok(passkey) = serde_json::from_value::<Passkey>(credential.passkey.clone()) else {
        return Err(AppError::internal(&"stored passkey"));
    };
    let result = match webauthn(state)?.finish_passkey_authentication(&answer, &ceremony) {
        Ok(result) => result,
        Err(error) => {
            return Ok(Err(
                assertion_failure(state, ctx, &credential, &error).await?
            ));
        }
    };
    if !result.user_verified() || result.cred_id() != passkey.cred_id() {
        return Ok(Err(PasskeyFailure::Invalid));
    }
    if !record_use(state, &credential, passkey, &result).await? {
        return Ok(Err(counter_regressed(state, ctx, &credential).await?));
    }
    Ok(Ok(credential))
}

/// The options of a passkey sign-in (discoverable credentials, the user
/// unknown until the answer), with the ceremony stored for the session.
/// The JSON's `mediation` is `conditional` (autofill); the page asks without
/// it when the person presses the passkey button.
pub async fn sign_in_options(
    state: &AppState,
    session: &BrowserSession,
) -> Result<Value, AppError> {
    let (options, authentication) = webauthn(state)?
        .start_discoverable_authentication()
        .map_err(|e| AppError::internal(&e))?;
    put_ceremony(
        state,
        session,
        None,
        CeremonyPurpose::SignIn,
        &authentication,
    )
    .await?;
    serde_json::to_value(&options).map_err(|e| AppError::internal(&e))
}

/// Finishes a passkey sign-in: takes the session's ceremony, finds the
/// credential the answer names (its user handle must match), verifies the
/// assertion (origin, RP ID, challenge, user verification, signature,
/// counter), records the use and returns the active user it belongs to.
pub async fn finish_sign_in(
    state: &AppState,
    ctx: &RequestCtx,
    session: &BrowserSession,
    credential_json: &str,
) -> Result<Result<(User, WebauthnCredential), PasskeyFailure>, AppError> {
    let Some((ceremony, _)) = take_ceremony::<webauthn_rs::prelude::DiscoverableAuthentication>(
        state,
        session,
        CeremonyPurpose::SignIn,
    )
    .await?
    else {
        return Ok(Err(PasskeyFailure::Expired));
    };
    let Ok(answer) = serde_json::from_str::<PublicKeyCredential>(credential_json) else {
        return Ok(Err(PasskeyFailure::Invalid));
    };
    let webauthn = webauthn(state)?;
    let Ok((user_handle, credential_id)) = webauthn.identify_discoverable_authentication(&answer)
    else {
        return Ok(Err(PasskeyFailure::Invalid));
    };
    let Some(credential) = state
        .store
        .find_webauthn_credential_by_credential_id(session.issuer, credential_id)
        .await?
        .filter(|credential| credential.user_handle == user_handle.as_bytes())
    else {
        return Ok(Err(PasskeyFailure::Unknown));
    };
    let Ok(passkey) = serde_json::from_value::<Passkey>(credential.passkey.clone()) else {
        return Err(AppError::internal(&"stored passkey"));
    };
    let result = match webauthn.finish_discoverable_authentication_v2(&answer, ceremony, &passkey) {
        Ok(result) => result,
        Err(error) => {
            return Ok(Err(
                assertion_failure(state, ctx, &credential, &error).await?
            ));
        }
    };
    if !result.user_verified() {
        return Ok(Err(PasskeyFailure::Invalid));
    }
    let Some(user) = state
        .store
        .find_user_by_id(session.issuer, &credential.user_id)
        .await?
        .filter(is_active)
    else {
        return Ok(Err(PasskeyFailure::Unknown));
    };
    if !record_use(state, &credential, passkey, &result).await? {
        return Ok(Err(counter_regressed(state, ctx, &credential).await?));
    }
    Ok(Ok((user, credential)))
}

/// The message key of a passkey failure.
pub fn passkey_error(failure: PasskeyFailure) -> &'static str {
    match failure {
        PasskeyFailure::Expired => "err.passkey_expired",
        PasskeyFailure::Invalid | PasskeyFailure::CounterRegressed => "err.passkey_failed",
        PasskeyFailure::Unknown => "err.passkey_unknown",
        PasskeyFailure::Duplicate => "err.passkey_duplicate",
    }
}

// ---- JSON requests from the page's script --------------------------------

/// A JSON POST from WeldID's own script that passed the CSRF checks (rule
/// 12): `Origin`, when sent, is `public_url`'s; the session's CSRF token is
/// in the `X-CSRF-Token` header, compared in constant time; the body is
/// `application/json`. A cross-site form can send neither the header nor
/// that content type.
#[derive(Debug, Clone)]
pub struct CsrfJson<T>(pub T);

impl<T: DeserializeOwned + Send> FromRequest<AppState> for CsrfJson<T> {
    type Rejection = AppError;

    async fn from_request(request: Request, state: &AppState) -> Result<Self, AppError> {
        let (mut parts, body) = request.into_parts();
        check_origin(state, &parts.headers)?;
        let session =
            <BrowserSession as FromRequestParts<AppState>>::from_request_parts(&mut parts, state)
                .await?;
        let token = parts
            .headers
            .get(CSRF_HEADER)
            .and_then(|value| value.to_str().ok());
        check_token(&session, token)?;
        let is_json = parts
            .headers
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| {
                value
                    .split(';')
                    .next()
                    .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("application/json"))
            });
        if !is_json {
            return Err(AppError::bad_request("invalid_request", "Expected JSON."));
        }
        let bytes = Bytes::from_request(Request::from_parts(parts, body), state)
            .await
            .map_err(|_| AppError::bad_request("invalid_request", "The body could not be read."))?;
        let value = if bytes.is_empty() {
            serde_json::from_str("{}")
        } else {
            serde_json::from_slice(&bytes)
        }
        .map_err(|_| AppError::bad_request("invalid_request", "The body is malformed."))?;
        Ok(CsrfJson(value))
    }
}

/// A JSON answer for the page's script.
pub fn json_response(status: http::StatusCode, body: &Value) -> axum::response::Response {
    use axum::response::IntoResponse as _;
    (status, axum::Json(body.clone())).into_response()
}
