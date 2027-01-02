//! The sign-in pages of one issuer, under its prefix `P`. See
//! ARCHITECTURE.md ("Sign-in UI", "Flows") and rules 2 to 5, 14 and 15.
//!
//! | Route | Module |
//! |---|---|
//! | `P/login` (GET, POST), `P/login/password`, `P/login/code/send`, `P/login/code` | [`login`] |
//! | `P/signup` (GET, POST) | [`signup`] |
//! | `P/verify` (GET, POST), `P/verify/resend` | [`verify`] |
//! | `P/forgot` (GET, POST), `P/reset` (GET, POST), `P/reset/resend` | [`reset`] |
//! | `P/mfa` (GET, POST), `P/mfa/recovery`, `P/mfa/enroll` (GET), `P/mfa/enroll/totp`, `P/mfa/enroll/totp/confirm`, `P/mfa/continue` | [`mfa`] |
//! | `P/passkey/login/options`, `P/passkey/login`, `P/mfa/passkey/options`, `P/mfa/passkey`, `P/mfa/enroll/passkey/options`, `P/mfa/enroll/passkey` | [`passkey`] |
//! | `P/logout` (GET, POST) | [`logout`] |
//! | `P/consent` (GET, POST) | [`consent`] |
//! | `P/tenant` (GET, back from the tenant selection page) | [`tenant`] |
//! | `P/federation/…` (social sign-in) | [`federation`] |
//!
//! Every step after the first names its flow (`flow`), which must belong to
//! the browser's session ([`load_step`]); the auth request a sign-in serves
//! travels in the flow, never in the form. A proven first factor goes
//! through [`sign_in`]: the flow is consumed, the session is bound
//! ([`bind_user`]: token and CSRF token rotate) and [`complete::finish`]
//! decides where the browser goes next.
//!
//! Enumeration (rule 15): known and unknown addresses get the same pages and
//! statuses. A step that would email a code to an unknown or inactive
//! account stores a decoy code instead ([`store_decoy_code`]), which no input
//! matches, so checking it answers exactly like a wrong code. Emails go out
//! in the background ([`send_email`]), so a response never waits for the
//! mail relay only when an account exists.

pub mod accounts;
pub mod complete;
pub mod consent;
pub mod federation;
pub mod login;
pub mod logout;
pub mod mfa;
pub mod new_address;
pub mod passkey;
pub mod reset;
pub mod signup;
pub mod tenant;
pub mod verify;

use axum::Router;
use axum::response::Response;
use axum::routing::{get, post};
use http::StatusCode;
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use weldid_core::Issuer;
use weldid_core::codes::{CODE_LENGTH, generate_numeric, normalize_input};
use weldid_core::crypto::random_bytes;
use weldid_core::email::EmailProblem;
use weldid_core::factor::FactorKind;
use weldid_core::ids::{AuthRequestId, CodeId, FlowId};
use weldid_core::locale::Locale;
use weldid_core::password::PasswordProblem;
use weldid_mail::AuthEmail;
use weldid_store::auth_requests::AuthRequest;
use weldid_store::codes::{CodeCheck, NewCode};
use weldid_store::flows::{Flow, FlowKind, NewFlow};
use weldid_store::users::{User, UserStatus};
use weldid_ui::{Errors, Page};

use crate::audit::Audit;
use crate::error::AppError;
use crate::middleware::client_ip::ClientIp;
use crate::middleware::session::{BrowserSession, bind_user};
use crate::ratelimit::Rule;
use crate::render::{PageCtx, RequestCtx, render_page};
use crate::state::AppState;

/// How long a sign-in, sign-up, reset or email flow lives.
pub const FLOW_LIFETIME: Duration = Duration::minutes(30);
/// How long an emailed code works.
pub const CODE_LIFETIME: Duration = Duration::minutes(10);
/// Wrong guesses a code allows.
pub const CODE_MAX_ATTEMPTS: i32 = 5;
/// The longest name accepted (given or family).
pub const MAX_NAME_CHARS: usize = 100;

/// Code purposes (`codes.purpose`).
pub mod purpose {
    pub const SIGN_IN: &str = "sign_in";
    pub const VERIFY_EMAIL: &str = "verify_email";
    pub const RESET_PASSWORD: &str = "reset_password";
    pub const CHANGE_EMAIL: &str = "change_email";
}

/// The issuer's sign-in routes (the router carries the issuer).
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/login", get(login::page).post(login::email))
        .route("/login/password", post(login::password))
        .route("/login/code/send", post(login::send_code))
        .route("/login/code", post(login::check_code))
        .route("/signup", get(signup::page).post(signup::submit))
        .route(
            "/signup/new-address",
            get(new_address::page).post(new_address::choose),
        )
        .route("/signup/new-address/password", post(new_address::submit))
        .route("/verify", get(verify::page).post(verify::submit))
        .route("/verify/resend", post(verify::resend))
        .route("/mfa", get(mfa::page).post(mfa::submit))
        .route("/mfa/recovery", post(mfa::recovery))
        .route("/mfa/passkey/options", post(passkey::verify_options))
        .route("/mfa/passkey", post(passkey::verify))
        .route("/mfa/enroll", get(mfa::enroll))
        .route("/mfa/enroll/totp", post(mfa::enroll_totp))
        .route("/mfa/enroll/totp/confirm", post(mfa::enroll_totp_confirm))
        .route("/mfa/enroll/passkey/options", post(passkey::enroll_options))
        .route("/mfa/enroll/passkey", post(passkey::enroll))
        .route("/mfa/continue", post(mfa::continue_sign_in))
        .route("/passkey/login/options", post(passkey::login_options))
        .route("/passkey/login", post(passkey::login))
        .route("/forgot", get(reset::forgot_page).post(reset::forgot))
        .route("/reset", get(reset::page).post(reset::submit))
        .route("/reset/resend", post(reset::resend))
        .route(
            "/recover",
            get(new_address::recover_page).post(new_address::recover),
        )
        .route(
            accounts::ACCOUNTS_PATH,
            get(accounts::page).post(accounts::submit),
        )
        .route("/logout", get(logout::page).post(logout::submit))
        .route(
            consent::CONSENT_PATH,
            get(consent::page).post(consent::decide),
        )
        .route(tenant::TENANT_PATH, get(tenant::continue_sign_in))
}

/// A path under the issuer's prefix, keeping the auth request.
pub fn step_path(issuer: Issuer, path: &str, auth_request: Option<&AuthRequestId>) -> String {
    let mut location = format!("{}{path}", issuer.path_prefix());
    if let Some(id) = auth_request {
        location.push_str("?ar=");
        location.push_str(id.as_str());
    }
    location
}

/// The "this page has expired" page, with a link back to sign-in.
pub fn expired(issuer: Issuer) -> AppError {
    AppError::expired().with_action(step_path(issuer, "/login", None), "action.go_to_sign_in")
}

/// Renders a sign-in page for this session (its CSRF token in the forms),
/// keeping the auth request on links and in `form-action`, in the auth
/// request's language unless the person chose one.
pub fn show(
    state: &AppState,
    ctx: &RequestCtx,
    session: &BrowserSession,
    auth_request: Option<&AuthRequest>,
    status: StatusCode,
    page: Page,
) -> Response {
    let ctx = match auth_request {
        Some(ar) => ctx.clone().with_auth_request_locale(ar),
        None => ctx.clone(),
    };
    render_page(
        state,
        PageCtx::new(&ctx)
            .session(session)
            .auth_request(auth_request)
            .status(status),
        page,
    )
}

/// The auth request a sign-in page names (`?ar=` or the form's `ar`):
/// `None` when it names none; the expired page when it names one that is
/// unknown, done, expired or another session's.
pub async fn load_auth_request(
    state: &AppState,
    session: &BrowserSession,
    ar: Option<&str>,
) -> Result<Option<AuthRequest>, AppError> {
    let Some(ar) = ar.map(str::trim).filter(|ar| !ar.is_empty()) else {
        return Ok(None);
    };
    let id = AuthRequestId::parse(ar).ok_or_else(|| expired(session.issuer))?;
    reload_auth_request(state, session, &id).await.map(Some)
}

/// The pending auth request `id` of this session, or the expired page.
pub async fn reload_auth_request(
    state: &AppState,
    session: &BrowserSession,
    id: &AuthRequestId,
) -> Result<AuthRequest, AppError> {
    state
        .store
        .find_auth_request(session.issuer, id, state.now())
        .await?
        .filter(|ar| ar.session_id == *session.id())
        .ok_or_else(|| expired(session.issuer))
}

/// A loaded flow step: the flow (this session's, active, of an expected
/// kind) and the auth request it serves.
#[derive(Debug, Clone)]
pub struct Step {
    pub flow: Flow,
    pub auth_request: Option<AuthRequest>,
}

impl Step {
    /// The address the flow is about, as the person typed it.
    pub fn email_display(&self) -> String {
        flow_email(&self.flow)
    }

    pub fn email_normalized(&self) -> &str {
        self.flow.email_normalized.as_deref().unwrap_or_default()
    }

    pub fn auth_request_id(&self) -> Option<&AuthRequestId> {
        self.auth_request.as_ref().map(|ar| &ar.id)
    }
}

/// The address a flow is about, as typed (`data.email`), else its
/// normalised form.
pub fn flow_email(flow: &Flow) -> String {
    flow.data
        .get("email")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| flow.email_normalized.clone())
        .unwrap_or_default()
}

/// Loads the flow a form names. Refused (the expired page) when the id is
/// malformed, unknown, another session's (rule 14), consumed, expired or of
/// another kind, or when the auth request it serves is no longer pending.
pub async fn load_step(
    state: &AppState,
    session: &BrowserSession,
    flow_id: &str,
    kinds: &[FlowKind],
) -> Result<Step, AppError> {
    let issuer = session.issuer;
    let id = FlowId::parse(flow_id.trim()).ok_or_else(|| expired(issuer))?;
    let flow = state
        .store
        .find_active_flow(issuer, &id, session.id(), state.now())
        .await?
        .filter(|flow| kinds.contains(&flow.kind))
        .ok_or_else(|| expired(issuer))?;
    let auth_request = match &flow.auth_request_id {
        Some(ar) => Some(reload_auth_request(state, session, ar).await?),
        None => None,
    };
    Ok(Step { flow, auth_request })
}

/// What a new flow is about.
#[derive(Debug, Clone)]
pub struct FlowSpec<'a> {
    pub kind: FlowKind,
    pub auth_request: Option<&'a AuthRequest>,
    /// As typed (shown on pages).
    pub email_display: &'a str,
    pub email_normalized: &'a str,
    pub user: Option<&'a User>,
}

/// Starts a flow of this session.
pub async fn create_flow(
    state: &AppState,
    session: &BrowserSession,
    spec: &FlowSpec<'_>,
) -> Result<Flow, AppError> {
    let now = state.now();
    Ok(state
        .store
        .create_flow(
            state.store.pool(),
            session.issuer,
            &NewFlow {
                id: FlowId::generate(),
                session_id: session.id().clone(),
                kind: spec.kind,
                auth_request_id: spec.auth_request.map(|ar| ar.id.clone()),
                email_normalized: Some(spec.email_normalized.to_owned()),
                user_id: spec.user.map(|user| user.id.clone()),
                data: json!({ "email": spec.email_display }),
                expires_at: now + FLOW_LIFETIME,
            },
            now,
        )
        .await?)
}

/// Stores a new code for the flow (replacing its unused one) and returns
/// it, to be emailed. The expired page when the flow ended meanwhile.
pub async fn store_code(
    state: &AppState,
    issuer: Issuer,
    flow: &Flow,
    purpose: &str,
) -> Result<String, AppError> {
    let code = generate_numeric(CODE_LENGTH);
    let hash = state.codes.hash(&flow.id, &code);
    put_code(state, issuer, flow, purpose, hash).await?;
    Ok(code)
}

/// Stores a decoy code for the flow: a random value no input hashes to, so
/// the flow answers every guess like a wrong code. For an address without
/// an (active) account, which must look like one that has one.
pub async fn store_decoy_code(
    state: &AppState,
    issuer: Issuer,
    flow: &Flow,
    purpose: &str,
) -> Result<(), AppError> {
    put_code(state, issuer, flow, purpose, random_bytes::<32>().to_vec()).await
}

async fn put_code(
    state: &AppState,
    issuer: Issuer,
    flow: &Flow,
    purpose: &str,
    code_hash: Vec<u8>,
) -> Result<(), AppError> {
    let now = state.now();
    let stored = state
        .store
        .create_code(
            state.store.pool(),
            issuer,
            &NewCode {
                id: CodeId::generate(),
                flow_id: flow.id.clone(),
                purpose: purpose.to_owned(),
                code_hash,
                max_attempts: CODE_MAX_ATTEMPTS,
                expires_at: now + CODE_LIFETIME,
            },
            now,
        )
        .await?;
    if stored { Ok(()) } else { Err(expired(issuer)) }
}

/// Minutes a code works, for the email.
pub fn code_minutes() -> u32 {
    u32::try_from(CODE_LIFETIME.whole_minutes()).unwrap_or(10)
}

/// Checks what the person typed against the flow's code. Empty input is
/// not a guess (`None`: ask for the code, burn no attempt).
pub async fn check_code(
    state: &AppState,
    issuer: Issuer,
    flow: &Flow,
    purpose: &str,
    input: &str,
) -> Result<Option<CodeCheck>, AppError> {
    if normalize_input(input).is_empty() {
        return Ok(None);
    }
    let hash = state.codes.hash(&flow.id, input);
    Ok(Some(
        state
            .store
            .check_code(
                state.store.pool(),
                issuer,
                &flow.id,
                purpose,
                &hash,
                state.now(),
            )
            .await?,
    ))
}

/// The field error of a code that didn't work (`None`: nothing typed).
pub fn code_errors(check: Option<CodeCheck>) -> Errors {
    let key = match check {
        None => "err.code_required",
        Some(CodeCheck::Wrong { remaining: 0 } | CodeCheck::Exhausted) => "err.code_attempts",
        Some(CodeCheck::Wrong { remaining: 1 }) => "err.code_last_try",
        Some(CodeCheck::Wrong { .. } | CodeCheck::Ok) => "err.code_invalid",
        Some(CodeCheck::Expired | CodeCheck::NotFound) => "err.code_expired",
    };
    Errors::field("code", key)
}

/// The message key of a refused new password.
pub fn password_error(problem: PasswordProblem) -> &'static str {
    match problem {
        PasswordProblem::TooShort => "err.password_too_short",
        PasswordProblem::TooLong => "err.password_too_long",
        PasswordProblem::Common => "err.password_common",
        PasswordProblem::ContainsPersonalInfo => "err.password_personal",
    }
}

/// The message key of an address that didn't parse.
pub fn email_error(problem: EmailProblem) -> &'static str {
    match problem {
        EmailProblem::Empty => "err.email_required",
        _ => "err.email_invalid",
    }
}

/// A name with its whitespace collapsed (`None` when empty), or the message
/// key of what is wrong with it.
pub fn clean_name(raw: &str, required: bool) -> Result<Option<String>, &'static str> {
    if raw.chars().any(char::is_control) {
        return Err("err.generic");
    }
    let name: String = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if name.is_empty() {
        return if required {
            Err("err.given_name_required")
        } else {
            Ok(None)
        };
    }
    if name.chars().count() > MAX_NAME_CHARS {
        return Err("err.name_too_long");
    }
    Ok(Some(name))
}

/// The display name of given and family name.
pub fn full_name(given: Option<&str>, family: Option<&str>) -> String {
    [given, family]
        .into_iter()
        .flatten()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// The rate-limit key of the request's client IP.
pub fn ip_key(ctx: &RequestCtx) -> String {
    format!("ip:{}", ClientIp(ctx.ip).key())
}

/// Counts one credential check (password or code) against the per-IP and
/// per-account sign-in limits (rule 4), before the check; `account` is the
/// normalised email. A check that succeeds gives its counts back
/// ([`CountedCheck::passed`]), so the limits cap failed guesses and a
/// person who signs in often (or many people behind one address) isn't
/// stopped; a failed check stays counted.
///
/// The per-account limit is one budget for every unfamiliar source, and one
/// of its own for each familiar one: a network (an IPv4 address, an IPv6
/// /64) the account signed in from lately ([`is_familiar_source`]). So
/// someone guessing from elsewhere uses up the budget of everyone else, as
/// before, but can't lock the person out at home or at work.
pub async fn limit_credential_check(
    state: &AppState,
    issuer: Issuer,
    ctx: &RequestCtx,
    account: &str,
) -> Result<CountedCheck, AppError> {
    let ip = ip_key(ctx);
    state.rate_limit(Rule::SignInPerIp, issuer, &ip).await?;
    let account = if is_familiar_source(state, issuer, account, ctx).await? {
        format!("acct:{account}:{ip}")
    } else {
        format!("acct:{account}")
    };
    state
        .rate_limit(Rule::SignInPerAccount, issuer, &account)
        .await?;
    Ok(CountedCheck {
        issuer,
        ip: Some(ip),
        account: Some(account),
        second_factor: false,
    })
}

/// Counts one second-factor check (an authenticator or recovery code, or a
/// passkey, at the sign-in's second step) against the per-IP limit, one
/// per-account budget whatever the network, and the account's cap for the
/// day (rule 4). A check that succeeds gives its counts back.
///
/// Not split by network as [`limit_credential_check`] is: a network
/// becomes familiar with a first factor, so whoever has the password could
/// make network after network familiar and get a fresh budget of code
/// guesses on each. At the second step the first factor is proven, and
/// guesses are what the budget is for; a person kept from their second step
/// for a while is the lesser harm, and changing the password ends it.
pub async fn limit_second_factor_check(
    state: &AppState,
    issuer: Issuer,
    ctx: &RequestCtx,
    account: &str,
) -> Result<CountedCheck, AppError> {
    let ip = ip_key(ctx);
    state.rate_limit(Rule::SignInPerIp, issuer, &ip).await?;
    let account = format!("second:{account}");
    state
        .rate_limit(Rule::SignInPerAccount, issuer, &account)
        .await?;
    state
        .rate_limit(Rule::SecondFactorPerAccount, issuer, &account)
        .await?;
    Ok(CountedCheck {
        issuer,
        ip: Some(ip),
        account: Some(account),
        second_factor: true,
    })
}

/// [`limit_credential_check`] for a code typed into `flow`: counted only
/// when the flow has a usable code for `purpose`. A guess at a flow without
/// one can't succeed, so it costs nothing: counted, it would let anyone
/// lock an account out with no code ever sent, and the owner never told.
/// (Known and unknown addresses alike: an unknown one's flow holds a decoy
/// code once a code was asked for.)
pub async fn limit_code_check(
    state: &AppState,
    issuer: Issuer,
    ctx: &RequestCtx,
    account: &str,
    flow: &Flow,
    purpose: &str,
) -> Result<CountedCheck, AppError> {
    if state
        .store
        .has_usable_code(issuer, &flow.id, purpose, state.now())
        .await?
    {
        limit_credential_check(state, issuer, ctx, account).await
    } else {
        Ok(CountedCheck {
            issuer,
            ip: None,
            account: None,
            second_factor: false,
        })
    }
}

/// True when the request comes from a network (the rate-limit key of its
/// IP) one of the account's last sign-ins came from. Unknown addresses have
/// none, so this says nothing about which accounts exist.
async fn is_familiar_source(
    state: &AppState,
    issuer: Issuer,
    account: &str,
    ctx: &RequestCtx,
) -> Result<bool, AppError> {
    if ctx.ip.is_none() {
        return Ok(false);
    }
    let Some(user) = state.store.find_user_by_email(issuer, account).await? else {
        return Ok(false);
    };
    let here = ClientIp(ctx.ip).key();
    let events = state
        .store
        .list_audit_events_for_user_of_kinds(
            issuer,
            &user.id,
            &["sign_in"],
            OffsetDateTime::UNIX_EPOCH,
            FAMILIAR_SIGN_INS,
        )
        .await?;
    Ok(events.iter().any(|event| {
        event
            .ip
            .as_deref()
            .and_then(|ip| ip.parse().ok())
            .is_some_and(|ip| ClientIp(Some(ip)).key() == here)
    }))
}

/// How many of an account's last sign-ins make their networks familiar
/// ([`is_familiar_source`]).
const FAMILIAR_SIGN_INS: i64 = 20;

/// The counts one credential check took from the sign-in limits. Only a
/// check that was counted can give counts back, so nothing else (a social
/// sign-in, a sign-up) can lift a limit.
#[derive(Debug)]
#[must_use = "a check that succeeds gives its counts back with `passed`"]
pub struct CountedCheck {
    issuer: Issuer,
    ip: Option<String>,
    account: Option<String>,
    /// Counted by [`limit_second_factor_check`]: the day's cap too.
    second_factor: bool,
}

impl CountedCheck {
    /// A count of the per-IP limit only (a passkey sign-in, whose account is
    /// known only after the check).
    pub fn per_ip(issuer: Issuer, ctx: &RequestCtx) -> CountedCheck {
        CountedCheck {
            issuer,
            ip: Some(ip_key(ctx)),
            account: None,
            second_factor: false,
        }
    }

    /// Adds the per-account count taken for `account` (normalised email).
    pub fn with_account(mut self, account: &str) -> CountedCheck {
        self.account = Some(format!("acct:{account}"));
        self
    }

    /// The check succeeded: give its counts back.
    pub async fn passed(self, state: &AppState) {
        if let Some(ip) = &self.ip {
            state
                .release_rate_limit(Rule::SignInPerIp, self.issuer, ip)
                .await;
        }
        if let Some(account) = &self.account {
            state
                .release_rate_limit(Rule::SignInPerAccount, self.issuer, account)
                .await;
            if self.second_factor {
                state
                    .release_rate_limit(Rule::SecondFactorPerAccount, self.issuer, account)
                    .await;
            }
        }
    }
}

/// Counts one code email to `email_normalized`.
pub async fn limit_code_send(
    state: &AppState,
    issuer: Issuer,
    email_normalized: &str,
) -> Result<(), AppError> {
    state
        .rate_limit(
            Rule::CodeSendPerEmail,
            issuer,
            &format!("email:{email_normalized}"),
        )
        .await
}

/// True for a 429 (a form shows it as `err.rate_limited`).
pub fn is_rate_limited(error: &AppError) -> bool {
    error.status() == StatusCode::TOO_MANY_REQUESTS
}

/// A live user who may sign in (not disabled or deleted).
pub fn is_active(user: &User) -> bool {
    user.status == UserStatus::Active && user.deleted_at.is_none()
}

/// The active user with this normalised address, if any.
pub async fn active_user_by_email(
    state: &AppState,
    issuer: Issuer,
    email_normalized: &str,
) -> Result<Option<User>, AppError> {
    Ok(state
        .store
        .find_user_by_email(issuer, email_normalized)
        .await?
        .filter(is_active))
}

/// The language of an email to `user`: theirs, else the page's.
pub fn email_locale(user: Option<&User>, ctx: &RequestCtx) -> Locale {
    user.and_then(|user| user.locale)
        .unwrap_or(ctx.locale.locale)
}

/// Sends an auth email in the background: the response never waits for the
/// relay (so its timing doesn't depend on whether an email went out), and a
/// failed delivery is logged, not shown.
pub fn send_email(state: &AppState, to: &str, email: AuthEmail, locale: Locale) {
    let state = state.clone();
    let to = to.to_owned();
    tokio::spawn(async move {
        if state.send_auth_email(&to, &email, locale).await.is_err() {
            tracing::warn!(template = email.template_id(), "auth email not sent");
        }
    });
}

/// A first factor was proven for `user` by `step`: consumes the flow, binds
/// the session (rotating its tokens), records the sign-in, and hands over
/// to [`complete::finish`]. Returns the bound session and the response.
pub async fn sign_in(
    state: &AppState,
    ctx: &RequestCtx,
    session: &BrowserSession,
    step: &Step,
    user: &User,
    factor: FactorKind,
) -> Result<(BrowserSession, Response), AppError> {
    consume(state, session, &step.flow).await?;
    let bound = bind_user(state, session, user, factor).await?;
    let response = after_bind(state, ctx, &bound, user, factor, step.auth_request_id()).await?;
    Ok((bound, response))
}

/// Ends the flow, once; the expired page when it already ended.
pub async fn consume(
    state: &AppState,
    session: &BrowserSession,
    flow: &Flow,
) -> Result<(), AppError> {
    let consumed = state
        .store
        .consume_flow(
            state.store.pool(),
            session.issuer,
            &flow.id,
            session.id(),
            state.now(),
        )
        .await?;
    if consumed {
        Ok(())
    } else {
        Err(expired(session.issuer))
    }
}

/// Records the sign-in of a freshly bound session and finishes it: the
/// auth request (moved along if the session was replaced) is read again for
/// the bound session.
pub async fn after_bind(
    state: &AppState,
    ctx: &RequestCtx,
    bound: &BrowserSession,
    user: &User,
    factor: FactorKind,
    auth_request: Option<&AuthRequestId>,
) -> Result<Response, AppError> {
    let issuer = bound.issuer;
    record_sign_in(state, ctx, bound, user, factor).await?;
    let auth_request = match auth_request {
        Some(id) => Some(reload_auth_request(state, bound, id).await?),
        None => None,
    };
    Ok(complete::finish(state, issuer, bound, auth_request.as_ref()).await)
}

/// The audit event and the count of a sign-in.
pub async fn record_sign_in(
    state: &AppState,
    ctx: &RequestCtx,
    bound: &BrowserSession,
    user: &User,
    factor: FactorKind,
) -> Result<(), AppError> {
    let method = factor_name(factor);
    Audit::new("sign_in", state.now(), Some(ctx))
        .user(&user.id)
        .session(bound.id())
        .data(json!({ "method": method }))
        .record(state, bound.issuer)
        .await?;
    crate::ops::count_sign_in(bound.issuer, method);
    Ok(())
}

/// The audit and metrics name of a factor.
pub fn factor_name(factor: FactorKind) -> &'static str {
    match factor {
        FactorKind::Password => "password",
        FactorKind::EmailCode => "email_code",
        FactorKind::Totp => "totp",
        FactorKind::Passkey => "passkey",
        FactorKind::RecoveryCode => "recovery_code",
        FactorKind::Federated => "federated",
        FactorKind::Sso => "sso",
    }
}

/// Records a failed credential check.
pub async fn record_failure(
    state: &AppState,
    issuer: Issuer,
    ctx: &RequestCtx,
    user: Option<&User>,
    method: &str,
) -> Result<(), AppError> {
    crate::ops::count_sign_in_failure(issuer);
    let mut audit =
        Audit::new("sign_in_failed", state.now(), Some(ctx)).data(json!({ "method": method }));
    if let Some(user) = user {
        audit = audit.user(&user.id);
    }
    audit.record(state, issuer).await?;
    Ok(())
}

/// Marks the user's address verified after a code to it worked, recording
/// it when it wasn't yet. `email_normalized` is the address the code went
/// to; nothing changes when the account's address is another by now.
pub async fn mark_verified(
    state: &AppState,
    ctx: &RequestCtx,
    user: &User,
    email_normalized: &str,
    now: OffsetDateTime,
) -> Result<(), AppError> {
    let was_verified = user.email_verified_at.is_some();
    let marked = state
        .store
        .mark_user_email_verified(
            state.store.pool(),
            user.issuer,
            &user.id,
            email_normalized,
            now,
        )
        .await?;
    if marked && !was_verified {
        Audit::new("email_verified", now, Some(ctx))
            .user(&user.id)
            .record(state, user.issuer)
            .await?;
    }
    Ok(())
}

/// Verifies the user's address after a code to it signed this browser in
/// to the account, where the code is all the browser proved: the emailed
/// code on the sign-in page, and a provider's address proven by code
/// (`federation`). Use [`mark_verified`] where the session proved the
/// account's own sign-up or password first.
///
/// An account whose address was never verified was never proven by the
/// address's owner: anyone could have signed it up, with a password of
/// their own, and signed in with it, waiting for the owner to verify the
/// address (pre-account takeover). So, as an SSO sign-in that claims such an
/// account does (`sso::signin::link_existing`), its password goes and every
/// other session and refresh token of it is revoked, in one transaction,
/// before the owner signs in. Returns the user as it is now.
pub async fn verify_by_code(
    state: &AppState,
    ctx: &RequestCtx,
    session: &BrowserSession,
    user: &User,
    email_normalized: &str,
    now: OffsetDateTime,
) -> Result<User, AppError> {
    if user.email_verified_at.is_some() {
        return Ok(user.clone());
    }
    let issuer = user.issuer;
    let store = &state.store;
    let mut tx = store.begin().await?;
    let Some(had_password) = store
        .claim_unverified_user(&mut *tx, issuer, &user.id, email_normalized, now)
        .await?
    else {
        // Verified meanwhile by another request, or the address changed:
        // nothing to claim.
        return Ok(user.clone());
    };
    let revoked = store
        .revoke_user_sessions(&mut *tx, issuer, &user.id, Some(session.id()), now)
        .await?;
    let mut user = user.clone();
    user.email_verified_at = Some(now);
    user.updated_at = now;
    if had_password {
        user.password_hash = None;
        user.password_changed_at = Some(now);
    }
    store
        .append_audit_event(
            &mut *tx,
            issuer,
            &Audit::new("email_verified", now, Some(ctx))
                .user(&user.id)
                .data(json!({
                    "unprovenAccountReset": true,
                    "passwordRemoved": had_password,
                    "sessionsRevoked": revoked.len(),
                }))
                .into_event(),
        )
        .await?;
    for session_id in &revoked {
        store
            .append_outbox_event(
                &mut *tx,
                issuer,
                &crate::account::session_revoked_event(
                    &user.id,
                    session_id,
                    "address_claimed",
                    now,
                ),
            )
            .await?;
    }
    store
        .append_outbox_event(
            &mut *tx,
            issuer,
            &crate::account::user_event("user.updated", &user, &state.config.public_url, now),
        )
        .await?;
    tx.commit().await.map_err(weldid_store::StoreError::from)?;
    Ok(user)
}
