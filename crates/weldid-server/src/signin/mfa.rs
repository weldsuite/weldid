//! `P/mfa`: the second step of a sign-in. See ARCHITECTURE.md ("Second
//! factors") and rules 2, 3 and 4.
//!
//! `finish` sends a session here when the assessment says
//! `NeedSecondFactor` (prove one of the account's factors: an authenticator
//! code, a passkey, a recovery code) or `NeedEnrollment` (the issuer or the
//! app requires two-step verification and the account has none: set one up
//! at `P/mfa/enroll`). That includes a step-up: the auth request's
//! `max_age` or `prompt=login` needs a second factor more recent than the
//! one the session proved, so the challenge is shown again although the
//! session has one. Every handler re-reads the user and re-runs the
//! assessment with the auth request's requirement (the passkey options
//! too, from `?ar=`); a step that is no longer needed hands over to
//! `finish`, which decides again. A second factor is only ever added to a
//! session that already proved a first factor for the same user
//! (`add_factor`), so an identify-only or abandoned session can't be
//! completed here.
//!
//! | Route | |
//! |---|---|
//! | GET `P/mfa` | the challenge (`?method=totp|passkey|recovery`) |
//! | POST `P/mfa` | an authenticator code |
//! | POST `P/mfa/recovery` | a recovery code |
//! | POST `P/mfa/passkey/options`, `P/mfa/passkey` | a passkey ([`super::passkey`]) |
//! | GET `P/mfa/enroll` | choose what to set up |
//! | POST `P/mfa/enroll/totp`, `P/mfa/enroll/totp/confirm` | set up an authenticator app |
//! | POST `P/mfa/enroll/passkey/options`, `P/mfa/enroll/passkey` | set up a passkey ([`super::passkey`]) |
//! | POST `P/mfa/continue` | after the recovery codes: finish |
//!
//! Every code check counts against the sign-in limits per account and per
//! IP (rule 4); a time step and a recovery code work once.

use axum::extract::{RawQuery, State};
use axum::response::Response;
use http::StatusCode;
use serde::Deserialize;
use serde_json::json;
use weldid_core::assessment::{Assessment, MfaPolicy};
use weldid_core::factor::FactorKind;
use weldid_core::ids::AuthRequestId;
use weldid_store::auth_requests::AuthRequest;
use weldid_store::second_factors::EnrolledFactors;
use weldid_store::users::User;
use weldid_ui::{Errors, MfaChallenge, MfaEnroll, Page, QrCode, RecoveryCodes, TotpSetup};
use zeroize::Zeroizing;

use super::complete::{LOGIN_PATH, MFA_PATH, finish, redirect_to_step, requirement_for};
use super::{
    CountedCheck, is_rate_limited, limit_credential_check, limit_second_factor_check,
    load_auth_request, record_failure, show,
};
use crate::audit::Audit;
use crate::error::AppError;
use crate::factors::{self, SetupOutcome, TotpCheck, TotpSetupView, may_enroll, session_user};
use crate::middleware::csrf::CsrfForm;
use crate::middleware::locale::query_param;
use crate::middleware::session::{BrowserSession, add_factor, assess_session};
use crate::render::RequestCtx;
use crate::state::AppState;

/// Where a session sets up its first second factor.
pub const ENROLL_PATH: &str = "/mfa/enroll";

/// A form whose fields don't matter (only its CSRF token is checked).
#[derive(Debug, Deserialize)]
pub struct NoFields {}

/// A form that names only the auth request.
#[derive(Debug, Deserialize)]
pub struct ArForm {
    #[serde(default)]
    pub ar: Option<String>,
}

/// A code step's form.
#[derive(Deserialize)]
pub struct CodeForm {
    #[serde(default)]
    pub ar: Option<String>,
    #[serde(default)]
    pub code: String,
}

impl std::fmt::Debug for CodeForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CodeForm")
            .field("ar", &self.ar)
            .finish_non_exhaustive()
    }
}

/// The authenticator-app confirmation form.
#[derive(Deserialize)]
pub struct SetupForm {
    #[serde(default)]
    pub ar: Option<String>,
    #[serde(default)]
    pub setup: String,
    #[serde(default)]
    pub code: String,
}

impl std::fmt::Debug for SetupForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SetupForm")
            .field("ar", &self.ar)
            .field("setup", &self.setup)
            .finish_non_exhaustive()
    }
}

/// A sign-in at its second step: the session's user, what they have set
/// up, and what the assessment (with the auth request's requirement) says.
pub struct MfaStep {
    pub user: User,
    pub enrolled: EnrolledFactors,
    pub assessment: Assessment,
    pub auth_request: Option<AuthRequest>,
}

impl MfaStep {
    pub fn ar_id(&self) -> Option<&AuthRequestId> {
        self.auth_request.as_ref().map(|ar| &ar.id)
    }
}

/// Loads the sign-in at its second step, or where the browser goes
/// instead: `P/login` without a signed-in session (keeping the auth
/// request).
pub async fn load(
    state: &AppState,
    session: &BrowserSession,
    ar: Option<&str>,
) -> Result<Result<MfaStep, Response>, AppError> {
    let auth_request = load_auth_request(state, session, ar).await?;
    let Some(user) = session_user(state, session).await? else {
        return Ok(Err(redirect_to_step(
            session.issuer,
            LOGIN_PATH,
            auth_request.as_ref().map(|ar| &ar.id),
        )));
    };
    let requirement = auth_request
        .as_ref()
        .map(requirement_for)
        .unwrap_or_default();
    let assessment =
        assess_session(state, session.issuer, &session.row, &user, &requirement).await?;
    let enrolled = factors::enrolled(state, session.issuer, &user.id).await?;
    Ok(Ok(MfaStep {
        user,
        enrolled,
        assessment,
        auth_request,
    }))
}

/// The methods of an account, in the order offered.
fn methods(enrolled: &EnrolledFactors) -> Vec<String> {
    let mut methods = Vec::new();
    if enrolled.totp {
        methods.push("totp".to_owned());
    }
    if enrolled.passkeys > 0 {
        methods.push("passkey".to_owned());
    }
    if enrolled.unused_recovery_codes > 0 {
        methods.push("recovery".to_owned());
    }
    methods
}

/// The challenge page with `method` (when the account has it) or the first
/// method of the account.
pub fn challenge_page(
    state: &AppState,
    ctx: &RequestCtx,
    session: &BrowserSession,
    step: &MfaStep,
    method: Option<&str>,
    status: StatusCode,
    errors: Errors,
) -> Response {
    let methods = methods(&step.enrolled);
    let method = method
        .filter(|method| methods.iter().any(|m| m == method))
        .or_else(|| methods.first().map(String::as_str))
        .unwrap_or("totp")
        .to_owned();
    show(
        state,
        ctx,
        session,
        step.auth_request.as_ref(),
        status,
        Page::MfaChallenge(MfaChallenge {
            method,
            methods,
            notice: None,
            errors,
        }),
    )
}

/// Where a session that doesn't need this step goes: `finish` decides
/// (another step, the client, or the account page).
pub async fn elsewhere(state: &AppState, session: &BrowserSession, step: &MfaStep) -> Response {
    finish(state, session.issuer, session, step.auth_request.as_ref()).await
}

/// `GET P/mfa`: the challenge, or the way to the step the session needs.
pub async fn page(
    State(state): State<AppState>,
    ctx: RequestCtx,
    session: BrowserSession,
    RawQuery(query): RawQuery,
) -> Result<Response, AppError> {
    let ar = query_param(query.as_deref(), "ar");
    let step = match load(&state, &session, ar.as_deref()).await? {
        Ok(step) => step,
        Err(redirect) => return Ok(redirect),
    };
    match step.assessment {
        Assessment::NeedSecondFactor { .. } => {
            let method = query_param(query.as_deref(), "method");
            Ok(challenge_page(
                &state,
                &ctx,
                &session,
                &step,
                method.as_deref(),
                StatusCode::OK,
                Errors::none(),
            ))
        }
        Assessment::NeedEnrollment => {
            Ok(redirect_to_step(session.issuer, ENROLL_PATH, step.ar_id()))
        }
        _ => Ok(elsewhere(&state, &session, &step).await),
    }
}

/// Counts one second-factor check against the second step's limits per
/// account and per IP ([`limit_second_factor_check`], rule 4): the counted
/// check (given back when the factor is proven), or the challenge with "too
/// many attempts" when over.
pub async fn limit(
    state: &AppState,
    ctx: &RequestCtx,
    session: &BrowserSession,
    step: &MfaStep,
    method: &str,
) -> Result<Result<CountedCheck, Response>, AppError> {
    match limit_second_factor_check(state, session.issuer, ctx, &step.user.email_normalized).await {
        Ok(counted) => Ok(Ok(counted)),
        Err(error) if is_rate_limited(&error) => Ok(Err(challenge_page(
            state,
            ctx,
            session,
            step,
            Some(method),
            StatusCode::TOO_MANY_REQUESTS,
            Errors::form("err.rate_limited"),
        ))),
        Err(error) => Err(error),
    }
}

/// A second factor was proven: add it to the session, record it, finish.
pub async fn second_factor_proven(
    state: &AppState,
    ctx: &RequestCtx,
    session: &BrowserSession,
    step: &MfaStep,
    factor: FactorKind,
) -> Result<Response, AppError> {
    let session = add_factor(state, session, factor).await?;
    Audit::new("mfa_verified", state.now(), Some(ctx))
        .user(&step.user.id)
        .session(session.id())
        .data(json!({ "method": super::factor_name(factor) }))
        .record(state, session.issuer)
        .await?;
    Ok(finish(state, session.issuer, &session, step.auth_request.as_ref()).await)
}

/// True when the step needs a second factor and the account has `kind`.
pub fn needs_second_factor(step: &MfaStep, kind: FactorKind) -> bool {
    matches!(&step.assessment, Assessment::NeedSecondFactor { allowed } if allowed.contains(&kind))
}

/// `POST P/mfa`: a code from the authenticator app.
pub async fn submit(
    State(state): State<AppState>,
    ctx: RequestCtx,
    session: BrowserSession,
    CsrfForm(form): CsrfForm<CodeForm>,
) -> Result<Response, AppError> {
    let step = match load(&state, &session, form.ar.as_deref()).await? {
        Ok(step) => step,
        Err(redirect) => return Ok(redirect),
    };
    if !needs_second_factor(&step, FactorKind::Totp) {
        return Ok(elsewhere(&state, &session, &step).await);
    }
    let page = |status, errors| {
        challenge_page(&state, &ctx, &session, &step, Some("totp"), status, errors)
    };
    if weldid_core::codes::normalize_input(&form.code).is_empty() {
        return Ok(page(
            StatusCode::BAD_REQUEST,
            Errors::field("code", "err.totp_required"),
        ));
    }
    let counted = match limit(&state, &ctx, &session, &step, "totp").await? {
        Ok(counted) => counted,
        Err(limited) => return Ok(limited),
    };
    match factors::check_totp(&state, &step.user, &form.code).await? {
        TotpCheck::Accepted => {
            counted.passed(&state).await;
            second_factor_proven(&state, &ctx, &session, &step, FactorKind::Totp).await
        }
        outcome => {
            record_failure(&state, session.issuer, &ctx, Some(&step.user), "totp").await?;
            let key = if outcome == TotpCheck::Replayed {
                "err.totp_used"
            } else {
                "err.totp_invalid"
            };
            Ok(page(StatusCode::BAD_REQUEST, Errors::field("code", key)))
        }
    }
}

/// `POST P/mfa/recovery`: a recovery code (works once).
pub async fn recovery(
    State(state): State<AppState>,
    ctx: RequestCtx,
    session: BrowserSession,
    CsrfForm(form): CsrfForm<CodeForm>,
) -> Result<Response, AppError> {
    let step = match load(&state, &session, form.ar.as_deref()).await? {
        Ok(step) => step,
        Err(redirect) => return Ok(redirect),
    };
    if !needs_second_factor(&step, FactorKind::RecoveryCode) {
        return Ok(elsewhere(&state, &session, &step).await);
    }
    let page = |status, errors| {
        challenge_page(
            &state,
            &ctx,
            &session,
            &step,
            Some("recovery"),
            status,
            errors,
        )
    };
    if weldid_core::recovery::normalize_input(&form.code).is_empty() {
        return Ok(page(
            StatusCode::BAD_REQUEST,
            Errors::field("code", "err.recovery_required"),
        ));
    }
    let counted = match limit(&state, &ctx, &session, &step, "recovery").await? {
        Ok(counted) => counted,
        Err(limited) => return Ok(limited),
    };
    if !factors::use_recovery_code(&state, &step.user, &form.code).await? {
        record_failure(
            &state,
            session.issuer,
            &ctx,
            Some(&step.user),
            "recovery_code",
        )
        .await?;
        return Ok(page(
            StatusCode::BAD_REQUEST,
            Errors::field("code", "err.recovery_invalid"),
        ));
    }
    counted.passed(&state).await;
    let left = state
        .store
        .count_unused_recovery_codes(session.issuer, &step.user.id)
        .await?;
    Audit::new("recovery_code_used", state.now(), Some(&ctx))
        .user(&step.user.id)
        .session(session.id())
        .data(json!({ "left": left }))
        .record(&state, session.issuer)
        .await?;
    second_factor_proven(&state, &ctx, &session, &step, FactorKind::RecoveryCode).await
}

// ---- Enrolment --------------------------------------------------------

/// The enrolment of a sign-in: `Ok` when the session needs to set up its
/// first second factor and may (a first factor proven in the last 10
/// minutes, rule 3); otherwise where the browser goes: `P/mfa` (a factor to
/// prove), `P/login` (the first factor is too old: prove it again), or what
/// `finish` decides.
pub async fn load_enrolment(
    state: &AppState,
    session: &BrowserSession,
    ar: Option<&str>,
) -> Result<Result<MfaStep, Response>, AppError> {
    let step = match load(state, session, ar).await? {
        Ok(step) => step,
        Err(redirect) => return Ok(Err(redirect)),
    };
    match step.assessment {
        Assessment::NeedEnrollment => {
            if may_enroll(state, session, &step.user).await? {
                Ok(Ok(step))
            } else {
                Ok(Err(redirect_to_step(
                    session.issuer,
                    LOGIN_PATH,
                    step.ar_id(),
                )))
            }
        }
        Assessment::NeedSecondFactor { .. } => Ok(Err(redirect_to_step(
            session.issuer,
            MFA_PATH,
            step.ar_id(),
        ))),
        _ => Ok(Err(elsewhere(state, session, &step).await)),
    }
}

/// The "set up two-step verification" page.
pub fn enroll_page(
    state: &AppState,
    ctx: &RequestCtx,
    session: &BrowserSession,
    step: &MfaStep,
    status: StatusCode,
    errors: Errors,
) -> Response {
    show(
        state,
        ctx,
        session,
        step.auth_request.as_ref(),
        status,
        Page::MfaEnroll(MfaEnroll {
            asked_by_app: state.policy(session.issuer).mfa != MfaPolicy::Required,
            errors,
        }),
    )
}

/// `GET P/mfa/enroll`.
pub async fn enroll(
    State(state): State<AppState>,
    ctx: RequestCtx,
    session: BrowserSession,
    RawQuery(query): RawQuery,
) -> Result<Response, AppError> {
    let ar = query_param(query.as_deref(), "ar");
    match load_enrolment(&state, &session, ar.as_deref()).await? {
        Ok(step) => Ok(enroll_page(
            &state,
            &ctx,
            &session,
            &step,
            StatusCode::OK,
            Errors::none(),
        )),
        Err(elsewhere) => Ok(elsewhere),
    }
}

/// The authenticator-app setup page (sign-in or account).
pub fn totp_setup_page(
    view: &TotpSetupView,
    in_account: bool,
    errors: Errors,
) -> Result<Page, AppError> {
    let qr = QrCode::of(&view.otpauth_uri)
        .ok_or_else(|| AppError::internal(&"otpauth URI too long for a QR code"))?;
    Ok(Page::TotpSetup(TotpSetup {
        in_account,
        setup: view.id.to_string(),
        secret: view.secret.to_string(),
        qr,
        errors,
    }))
}

/// The recovery codes page (sign-in or account), shown once.
pub fn recovery_codes_page(codes: &[Zeroizing<String>], in_account: bool, notice: &str) -> Page {
    Page::RecoveryCodes(RecoveryCodes {
        in_account,
        codes: codes.iter().map(|code| code.to_string()).collect(),
        notice: Some(notice.to_owned()),
        download: String::new(),
    })
}

/// `POST P/mfa/enroll/totp`: starts an authenticator-app setup (a POST:
/// loading a page never creates one, rule 3).
pub async fn enroll_totp(
    State(state): State<AppState>,
    ctx: RequestCtx,
    session: BrowserSession,
    CsrfForm(form): CsrfForm<ArForm>,
) -> Result<Response, AppError> {
    let step = match load_enrolment(&state, &session, form.ar.as_deref()).await? {
        Ok(step) => step,
        Err(elsewhere) => return Ok(elsewhere),
    };
    let view = factors::start_totp_setup(&state, &session, &step.user).await?;
    Ok(show(
        &state,
        &ctx,
        &session,
        step.auth_request.as_ref(),
        StatusCode::OK,
        totp_setup_page(&view, false, Errors::none())?,
    ))
}

/// The setup page again after a code that didn't work (or the chooser when
/// the setup is gone).
async fn setup_again(
    state: &AppState,
    ctx: &RequestCtx,
    session: &BrowserSession,
    step: &MfaStep,
    setup: &str,
    status: StatusCode,
    errors: Errors,
) -> Result<Response, AppError> {
    match factors::reopen_totp_setup(state, session, &step.user, setup).await? {
        Some(view) => Ok(show(
            state,
            ctx,
            session,
            step.auth_request.as_ref(),
            status,
            totp_setup_page(&view, false, errors)?,
        )),
        None => Ok(enroll_page(
            state,
            ctx,
            session,
            step,
            StatusCode::BAD_REQUEST,
            Errors::form("err.setup_expired"),
        )),
    }
}

/// `POST P/mfa/enroll/totp/confirm`: the first code from the app. Sets the
/// app up, proves it in this session, and shows the recovery codes.
pub async fn enroll_totp_confirm(
    State(state): State<AppState>,
    ctx: RequestCtx,
    session: BrowserSession,
    CsrfForm(form): CsrfForm<SetupForm>,
) -> Result<Response, AppError> {
    let step = match load_enrolment(&state, &session, form.ar.as_deref()).await? {
        Ok(step) => step,
        Err(elsewhere) => return Ok(elsewhere),
    };
    if weldid_core::codes::normalize_input(&form.code).is_empty() {
        return setup_again(
            &state,
            &ctx,
            &session,
            &step,
            &form.setup,
            StatusCode::BAD_REQUEST,
            Errors::field("code", "err.totp_required"),
        )
        .await;
    }
    let counted =
        match limit_credential_check(&state, session.issuer, &ctx, &step.user.email_normalized)
            .await
        {
            Ok(counted) => counted,
            Err(error) if is_rate_limited(&error) => {
                return setup_again(
                    &state,
                    &ctx,
                    &session,
                    &step,
                    &form.setup,
                    StatusCode::TOO_MANY_REQUESTS,
                    Errors::form("err.rate_limited"),
                )
                .await;
            }
            Err(error) => return Err(error),
        };
    match factors::confirm_totp_setup(&state, &ctx, &session, &step.user, &form.setup, &form.code)
        .await?
    {
        SetupOutcome::Confirmed { recovery_codes } => {
            counted.passed(&state).await;
            let session = add_factor(&state, &session, FactorKind::Totp).await?;
            after_enrolment(
                &state,
                &ctx,
                &session,
                &step,
                recovery_codes,
                "notice.totp_added",
            )
            .await
        }
        SetupOutcome::WrongCode => {
            record_failure(&state, session.issuer, &ctx, Some(&step.user), "totp").await?;
            setup_again(
                &state,
                &ctx,
                &session,
                &step,
                &form.setup,
                StatusCode::BAD_REQUEST,
                Errors::field("code", "err.totp_invalid"),
            )
            .await
        }
        SetupOutcome::Gone => Ok(enroll_page(
            &state,
            &ctx,
            &session,
            &step,
            StatusCode::BAD_REQUEST,
            Errors::form("err.setup_expired"),
        )),
    }
}

/// After a factor was set up during sign-in: the recovery codes (shown
/// once) when it was the account's first, else straight on to `finish`.
pub async fn after_enrolment(
    state: &AppState,
    ctx: &RequestCtx,
    session: &BrowserSession,
    step: &MfaStep,
    recovery_codes: Option<Vec<Zeroizing<String>>>,
    notice: &str,
) -> Result<Response, AppError> {
    match recovery_codes {
        Some(codes) => Ok(show(
            state,
            ctx,
            session,
            step.auth_request.as_ref(),
            StatusCode::OK,
            recovery_codes_page(&codes, false, notice),
        )),
        None => Ok(finish(state, session.issuer, session, step.auth_request.as_ref()).await),
    }
}

/// `POST P/mfa/continue`: the person saved their recovery codes; finish the
/// sign-in (the assessment decides).
pub async fn continue_sign_in(
    State(state): State<AppState>,
    session: BrowserSession,
    CsrfForm(form): CsrfForm<ArForm>,
) -> Result<Response, AppError> {
    let auth_request = load_auth_request(&state, &session, form.ar.as_deref()).await?;
    Ok(finish(&state, session.issuer, &session, auth_request.as_ref()).await)
}
