//! `P/account/two-step`: the account's second factors. See ARCHITECTURE.md
//! ("Second factors") and rule 3.
//!
//! The page lists the authenticator app, the passkeys and how many recovery
//! codes are left. Every change (set up or remove an app, add, rename or
//! remove a passkey, new recovery codes) is a POST with the CSRF token that
//! needs a factor proven in the last 10 minutes (`require_recent`, the
//! assessment's sensitive-action requirement; a stale session signs in
//! again first). Zitadel's GHSA-45f2-5q3r-xgg6, GHSA-pq2q-2c6r-75c4,
//! GHSA-72q5-mv5c-vxv4 and GHSA-9vfg-mj6p-vwjc were factors added without
//! that proof. The user always comes from the session, and every repository
//! call names them: an id from another account's page changes nothing
//! (rule 13). When the issuer requires two-step verification, the last app
//! or passkey can't be removed. Changes are audited, put `user.updated` in
//! the outbox and email the user ([`crate::factors`]).
//!
//! | Route | |
//! |---|---|
//! | GET `P/account/two-step` | the page |
//! | POST `P/account/two-step/totp`, `…/totp/confirm`, `…/totp/remove` | the authenticator app |
//! | POST `P/account/two-step/passkey/options` (JSON), `…/passkey`, `…/passkey/rename`, `…/passkey/remove` | passkeys |
//! | POST `P/account/two-step/recovery-codes` | a new set of recovery codes |

use axum::extract::State;
use axum::response::Response;
use http::StatusCode;
use serde::Deserialize;
use serde_json::json;
use weldid_core::assessment::{Assessment, MfaPolicy, Requirement};
use weldid_core::factor::FactorKind;
use weldid_core::ids::PasskeyId;
use weldid_ui::{AccountTwoStep, Errors, Page, PasskeyItem, TotpItem};

use super::{require_recent, show};
use crate::audit::Audit;
use crate::error::AppError;
use crate::factors::{
    self, CsrfJson, PasskeyFailure, Removal, RemoveOutcome, SetupOutcome, json_response,
    passkey_error,
};
use crate::middleware::csrf::CsrfForm;
use crate::middleware::session::{SignedIn, add_factor};
use crate::render::RequestCtx;
use crate::signin::mfa::{NoFields, recovery_codes_page, totp_setup_page};
use crate::signin::passkey::{OptionsRequest, PasskeyForm};
use crate::signin::{is_rate_limited, limit_credential_check, record_failure};
use crate::state::AppState;

/// The authenticator-app confirmation form.
#[derive(Deserialize)]
pub struct ConfirmForm {
    #[serde(default)]
    pub setup: String,
    #[serde(default)]
    pub code: String,
}

impl std::fmt::Debug for ConfirmForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfirmForm")
            .field("setup", &self.setup)
            .finish_non_exhaustive()
    }
}

/// A form that names one passkey (rename, remove).
#[derive(Debug, Deserialize)]
pub struct PasskeyRef {
    #[serde(default)]
    pub passkey: String,
    #[serde(default)]
    pub name: String,
}

/// `GET P/account/two-step` and the page after every change.
async fn two_step_page(
    state: &AppState,
    ctx: &RequestCtx,
    signed_in: &SignedIn,
    status: StatusCode,
    notice: Option<&str>,
    errors: Errors,
) -> Result<Response, AppError> {
    let issuer = signed_in.session.issuer;
    let user_id = &signed_in.user.id;
    let totp = state
        .store
        .find_totp_credential(issuer, user_id)
        .await?
        .and_then(|credential| {
            Some(TotpItem {
                added_at: credential.confirmed_at?.unix_timestamp(),
                last_used_at: credential
                    .last_used_at
                    .map(time::OffsetDateTime::unix_timestamp),
            })
        });
    let passkeys = state
        .store
        .list_webauthn_credentials(issuer, user_id)
        .await?
        .into_iter()
        .map(|credential| PasskeyItem {
            id: credential.id.as_str().to_owned(),
            name: credential.name,
            added_at: credential.created_at.unix_timestamp(),
            last_used_at: credential
                .last_used_at
                .map(time::OffsetDateTime::unix_timestamp),
            synced: credential.backup_state,
        })
        .collect();
    let enrolled = factors::enrolled(state, issuer, user_id).await?;
    let recovery_codes_left = (enrolled.has_primary())
        .then(|| u32::try_from(enrolled.unused_recovery_codes).unwrap_or(0));
    Ok(show(
        state,
        ctx,
        signed_in,
        status,
        Page::AccountTwoStep(AccountTwoStep {
            now: state.now().unix_timestamp(),
            required: state.policy(issuer).mfa == MfaPolicy::Required,
            totp,
            passkeys,
            recovery_codes_left,
            notice: notice.map(str::to_owned),
            errors,
        }),
    ))
}

/// `GET P/account/two-step`.
pub async fn page(
    State(state): State<AppState>,
    ctx: RequestCtx,
    signed_in: SignedIn,
) -> Result<Response, AppError> {
    two_step_page(
        &state,
        &ctx,
        &signed_in,
        StatusCode::OK,
        None,
        Errors::none(),
    )
    .await
}

/// The page with `notice` after a change.
async fn done(
    state: &AppState,
    ctx: &RequestCtx,
    signed_in: &SignedIn,
    notice: &str,
) -> Result<Response, AppError> {
    two_step_page(
        state,
        ctx,
        signed_in,
        StatusCode::OK,
        Some(notice),
        Errors::none(),
    )
    .await
}

/// The page with an error.
async fn refused(
    state: &AppState,
    ctx: &RequestCtx,
    signed_in: &SignedIn,
    status: StatusCode,
    key: &str,
) -> Result<Response, AppError> {
    two_step_page(state, ctx, signed_in, status, None, Errors::form(key)).await
}

/// After a factor was set up: the recovery codes when it was the account's
/// first (shown once), else the page.
async fn after_adding(
    state: &AppState,
    ctx: &RequestCtx,
    signed_in: &SignedIn,
    recovery_codes: Option<Vec<zeroize::Zeroizing<String>>>,
    notice: &str,
) -> Result<Response, AppError> {
    match recovery_codes {
        Some(codes) => Ok(show(
            state,
            ctx,
            signed_in,
            StatusCode::OK,
            recovery_codes_page(&codes, true, notice),
        )),
        None => done(state, ctx, signed_in, notice).await,
    }
}

/// `POST P/account/two-step/totp`: starts setting up an authenticator app (a
/// POST: loading a page never starts one).
pub async fn totp_start(
    State(state): State<AppState>,
    ctx: RequestCtx,
    signed_in: SignedIn,
    CsrfForm(_): CsrfForm<NoFields>,
) -> Result<Response, AppError> {
    if let Some(redirect) = require_recent(&state, &signed_in).await? {
        return Ok(redirect);
    }
    let issuer = signed_in.session.issuer;
    if factors::enrolled(&state, issuer, &signed_in.user.id)
        .await?
        .totp
    {
        return refused(
            &state,
            &ctx,
            &signed_in,
            StatusCode::BAD_REQUEST,
            "err.generic",
        )
        .await;
    }
    let view = factors::start_totp_setup(&state, &signed_in.session, &signed_in.user).await?;
    Ok(show(
        &state,
        &ctx,
        &signed_in,
        StatusCode::OK,
        totp_setup_page(&view, true, Errors::none())?,
    ))
}

/// The setup page again after a code that didn't work, or the two-step page
/// when the setup is gone.
async fn setup_again(
    state: &AppState,
    ctx: &RequestCtx,
    signed_in: &SignedIn,
    setup: &str,
    status: StatusCode,
    errors: Errors,
) -> Result<Response, AppError> {
    match factors::reopen_totp_setup(state, &signed_in.session, &signed_in.user, setup).await? {
        Some(view) => Ok(show(
            state,
            ctx,
            signed_in,
            status,
            totp_setup_page(&view, true, errors)?,
        )),
        None => {
            refused(
                state,
                ctx,
                signed_in,
                StatusCode::BAD_REQUEST,
                "err.setup_expired",
            )
            .await
        }
    }
}

/// `POST P/account/two-step/totp/confirm`: the first code from the app. Sets
/// the app up and proves it in this session (rule 4: counted against the
/// sign-in limits).
pub async fn totp_confirm(
    State(state): State<AppState>,
    ctx: RequestCtx,
    signed_in: SignedIn,
    CsrfForm(form): CsrfForm<ConfirmForm>,
) -> Result<Response, AppError> {
    if let Some(redirect) = require_recent(&state, &signed_in).await? {
        return Ok(redirect);
    }
    if weldid_core::codes::normalize_input(&form.code).is_empty() {
        return setup_again(
            &state,
            &ctx,
            &signed_in,
            &form.setup,
            StatusCode::BAD_REQUEST,
            Errors::field("code", "err.totp_required"),
        )
        .await;
    }
    let issuer = signed_in.session.issuer;
    let counted = match limit_credential_check(
        &state,
        issuer,
        &ctx,
        &signed_in.user.email_normalized,
    )
    .await
    {
        Ok(counted) => counted,
        Err(error) if is_rate_limited(&error) => {
            return setup_again(
                &state,
                &ctx,
                &signed_in,
                &form.setup,
                StatusCode::TOO_MANY_REQUESTS,
                Errors::form("err.rate_limited"),
            )
            .await;
        }
        Err(error) => return Err(error),
    };
    match factors::confirm_totp_setup(
        &state,
        &ctx,
        &signed_in.session,
        &signed_in.user,
        &form.setup,
        &form.code,
    )
    .await?
    {
        SetupOutcome::Confirmed { recovery_codes } => {
            counted.passed(&state).await;
            add_factor(&state, &signed_in.session, FactorKind::Totp).await?;
            after_adding(
                &state,
                &ctx,
                &signed_in,
                recovery_codes,
                "notice.totp_added",
            )
            .await
        }
        SetupOutcome::WrongCode => {
            record_failure(&state, issuer, &ctx, Some(&signed_in.user), "totp").await?;
            setup_again(
                &state,
                &ctx,
                &signed_in,
                &form.setup,
                StatusCode::BAD_REQUEST,
                Errors::field("code", "err.totp_invalid"),
            )
            .await
        }
        SetupOutcome::Gone => {
            refused(
                &state,
                &ctx,
                &signed_in,
                StatusCode::BAD_REQUEST,
                "err.setup_expired",
            )
            .await
        }
    }
}

/// The page after removing a factor.
async fn after_removing(
    state: &AppState,
    ctx: &RequestCtx,
    signed_in: &SignedIn,
    outcome: RemoveOutcome,
    notice: &str,
) -> Result<Response, AppError> {
    match outcome {
        RemoveOutcome::Removed => done(state, ctx, signed_in, notice).await,
        RemoveOutcome::NotFound => {
            refused(
                state,
                ctx,
                signed_in,
                StatusCode::BAD_REQUEST,
                "err.generic",
            )
            .await
        }
        RemoveOutcome::LastFactor => {
            refused(
                state,
                ctx,
                signed_in,
                StatusCode::CONFLICT,
                "err.last_factor",
            )
            .await
        }
    }
}

/// `POST P/account/two-step/totp/remove`.
pub async fn totp_remove(
    State(state): State<AppState>,
    ctx: RequestCtx,
    signed_in: SignedIn,
    CsrfForm(_): CsrfForm<NoFields>,
) -> Result<Response, AppError> {
    if let Some(redirect) = require_recent(&state, &signed_in).await? {
        return Ok(redirect);
    }
    let outcome = factors::remove_factor(
        &state,
        &ctx,
        &signed_in.session,
        &signed_in.user,
        &Removal::AuthenticatorApp,
    )
    .await?;
    after_removing(&state, &ctx, &signed_in, outcome, "notice.totp_removed").await
}

/// `POST P/account/two-step/passkey/options`: registration options (JSON)
/// for the page's script. A session without a recent factor gets
/// `403 {"error": "reauth_required"}`; the script then posts the form
/// without a credential and the server sends the browser to sign in again.
pub async fn passkey_options(
    State(state): State<AppState>,
    signed_in: SignedIn,
    CsrfJson(_): CsrfJson<OptionsRequest>,
) -> Result<Response, AppError> {
    let recent = signed_in
        .assess(&state, &Requirement::sensitive_action())
        .await?;
    if !matches!(recent, Assessment::Satisfied { .. }) {
        return Ok(json_response(
            StatusCode::FORBIDDEN,
            &json!({ "error": "reauth_required" }),
        ));
    }
    let options =
        factors::registration_options(&state, &signed_in.session, &signed_in.user).await?;
    Ok(json_response(StatusCode::OK, &options))
}

/// `POST P/account/two-step/passkey`: registers the passkey the browser
/// made and proves it in this session.
pub async fn passkey_add(
    State(state): State<AppState>,
    ctx: RequestCtx,
    signed_in: SignedIn,
    CsrfForm(form): CsrfForm<PasskeyForm>,
) -> Result<Response, AppError> {
    if let Some(redirect) = require_recent(&state, &signed_in).await? {
        return Ok(redirect);
    }
    if form.credential.trim().is_empty() {
        return refused(
            &state,
            &ctx,
            &signed_in,
            StatusCode::BAD_REQUEST,
            passkey_error(PasskeyFailure::Expired),
        )
        .await;
    }
    match factors::finish_registration(
        &state,
        &ctx,
        &signed_in.session,
        &signed_in.user,
        &form.credential,
        &form.name,
    )
    .await?
    {
        Ok(registered) => {
            add_factor(&state, &signed_in.session, FactorKind::Passkey).await?;
            after_adding(
                &state,
                &ctx,
                &signed_in,
                registered.recovery_codes,
                "notice.passkey_added",
            )
            .await
        }
        Err(failure) => {
            refused(
                &state,
                &ctx,
                &signed_in,
                StatusCode::BAD_REQUEST,
                passkey_error(failure),
            )
            .await
        }
    }
}

/// `POST P/account/two-step/passkey/rename`.
pub async fn passkey_rename(
    State(state): State<AppState>,
    ctx: RequestCtx,
    signed_in: SignedIn,
    CsrfForm(form): CsrfForm<PasskeyRef>,
) -> Result<Response, AppError> {
    if let Some(redirect) = require_recent(&state, &signed_in).await? {
        return Ok(redirect);
    }
    let Some(name) = factors::clean_passkey_name(&form.name) else {
        return refused(
            &state,
            &ctx,
            &signed_in,
            StatusCode::BAD_REQUEST,
            "err.passkey_name_invalid",
        )
        .await;
    };
    let issuer = signed_in.session.issuer;
    let renamed = match PasskeyId::parse(form.passkey.trim()) {
        Some(id) => {
            state
                .store
                .rename_webauthn_credential(
                    state.store.pool(),
                    issuer,
                    &id,
                    &signed_in.user.id,
                    &name,
                )
                .await?
        }
        None => false,
    };
    if !renamed {
        return refused(
            &state,
            &ctx,
            &signed_in,
            StatusCode::BAD_REQUEST,
            "err.generic",
        )
        .await;
    }
    Audit::new("passkey_renamed", state.now(), Some(&ctx))
        .user(&signed_in.user.id)
        .session(signed_in.session.id())
        .data(json!({ "passkeyId": form.passkey.trim() }))
        .record(&state, issuer)
        .await?;
    done(&state, &ctx, &signed_in, "notice.passkey_renamed").await
}

/// `POST P/account/two-step/passkey/remove`.
pub async fn passkey_remove(
    State(state): State<AppState>,
    ctx: RequestCtx,
    signed_in: SignedIn,
    CsrfForm(form): CsrfForm<PasskeyRef>,
) -> Result<Response, AppError> {
    if let Some(redirect) = require_recent(&state, &signed_in).await? {
        return Ok(redirect);
    }
    let Some(id) = PasskeyId::parse(form.passkey.trim()) else {
        return after_removing(
            &state,
            &ctx,
            &signed_in,
            RemoveOutcome::NotFound,
            "notice.passkey_removed",
        )
        .await;
    };
    let outcome = factors::remove_factor(
        &state,
        &ctx,
        &signed_in.session,
        &signed_in.user,
        &Removal::Passkey(id),
    )
    .await?;
    after_removing(&state, &ctx, &signed_in, outcome, "notice.passkey_removed").await
}

/// `POST P/account/two-step/recovery-codes`: a new set; the old codes stop
/// working.
pub async fn recovery_codes(
    State(state): State<AppState>,
    ctx: RequestCtx,
    signed_in: SignedIn,
    CsrfForm(_): CsrfForm<NoFields>,
) -> Result<Response, AppError> {
    if let Some(redirect) = require_recent(&state, &signed_in).await? {
        return Ok(redirect);
    }
    match factors::regenerate_recovery_codes(&state, &ctx, &signed_in.session, &signed_in.user)
        .await?
    {
        Some(codes) => Ok(show(
            &state,
            &ctx,
            &signed_in,
            StatusCode::OK,
            recovery_codes_page(&codes, true, "notice.recovery_codes_new"),
        )),
        None => {
            refused(
                &state,
                &ctx,
                &signed_in,
                StatusCode::BAD_REQUEST,
                "err.generic",
            )
            .await
        }
    }
}
