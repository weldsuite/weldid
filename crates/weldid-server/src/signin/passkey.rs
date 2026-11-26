//! Passkeys during sign-in. See ARCHITECTURE.md ("Second factors") and
//! THREAT-MODEL.md (passkey RP ID, sealed ceremony state).
//!
//! Each ceremony has two requests: the page's script asks for the WebAuthn
//! options (a JSON POST with the CSRF token in `X-CSRF-Token`, answered with
//! JSON), runs the browser's ceremony, and posts the result as a normal form
//! (`credential`, with the form's CSRF token), so the server answers with a
//! redirect or a page like every other step (rule 10: no script navigates).
//! The ceremony state never reaches the browser: it is sealed and stored for
//! the session, single use, 5 minutes ([`crate::factors`]).
//!
//! | Route | |
//! |---|---|
//! | POST `P/passkey/login/options`, `P/passkey/login` | sign in with a passkey (first factor; discoverable credentials, also from the email field's autofill) |
//! | POST `P/mfa/passkey/options`, `P/mfa/passkey` | a passkey as the second step |
//! | POST `P/mfa/enroll/passkey/options`, `P/mfa/enroll/passkey` | set up a passkey when the account must have a second factor |

use axum::extract::{RawQuery, State};
use axum::response::Response;
use http::StatusCode;
use serde::Deserialize;
use serde_json::json;
use weldid_core::assessment::Assessment;
use weldid_core::factor::FactorKind;
use weldid_ui::{Errors, LoginEmail, Page};

use super::mfa::{
    after_enrolment, challenge_page, elsewhere, enroll_page, limit, load, load_enrolment,
    needs_second_factor, second_factor_proven,
};
use super::{
    CountedCheck, after_bind, ip_key, is_rate_limited, load_auth_request, record_failure, show,
};
use crate::error::AppError;
use crate::factors::{self, CsrfJson, PasskeyFailure, json_response, passkey_error};
use crate::middleware::csrf::CsrfForm;
use crate::middleware::locale::query_param;
use crate::middleware::session::{BrowserSession, add_factor, bind_user};
use crate::ratelimit::Rule;
use crate::render::RequestCtx;
use crate::state::AppState;

/// The body of an options request (nothing is needed: the session says
/// who and what).
#[derive(Debug, Default, Deserialize)]
pub struct OptionsRequest {}

/// A passkey form: the browser's answer (JSON) and the auth request.
#[derive(Deserialize)]
pub struct PasskeyForm {
    #[serde(default)]
    pub ar: Option<String>,
    #[serde(default)]
    pub credential: String,
    #[serde(default)]
    pub name: String,
}

impl std::fmt::Debug for PasskeyForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasskeyForm")
            .field("ar", &self.ar)
            .finish_non_exhaustive()
    }
}

/// The JSON answer of an options request a step doesn't allow.
fn not_now() -> Response {
    json_response(StatusCode::FORBIDDEN, &json!({ "error": "not_allowed" }))
}

/// `POST P/passkey/login/options`: options for a discoverable passkey
/// (the email field's autofill, or the "Sign in with a passkey" button).
/// Counted per IP like an authorization request.
pub async fn login_options(
    State(state): State<AppState>,
    ctx: RequestCtx,
    session: BrowserSession,
    CsrfJson(_): CsrfJson<OptionsRequest>,
) -> Result<Response, AppError> {
    state
        .rate_limit(Rule::AuthorizePerIp, session.issuer, &ip_key(&ctx))
        .await?;
    let options = factors::sign_in_options(&state, &session).await?;
    Ok(json_response(StatusCode::OK, &options))
}

/// `POST P/passkey/login`: signs in with the passkey the browser answered
/// with. The passkey is both factors (possession and user verification),
/// so the session binds the user with `Passkey` (rotating its tokens) and
/// `finish` decides. A failure shows the email step with a message.
pub async fn login(
    State(state): State<AppState>,
    ctx: RequestCtx,
    session: BrowserSession,
    CsrfForm(form): CsrfForm<PasskeyForm>,
) -> Result<Response, AppError> {
    let issuer = session.issuer;
    let ar = load_auth_request(&state, &session, form.ar.as_deref()).await?;
    let failed = |status, key: &str| {
        show(
            &state,
            &ctx,
            &session,
            ar.as_ref(),
            status,
            Page::LoginEmail(LoginEmail {
                email: String::new(),
                notice: None,
                errors: Errors::form(key),
            }),
        )
    };
    if form.credential.trim().is_empty() {
        return Ok(failed(
            StatusCode::BAD_REQUEST,
            passkey_error(PasskeyFailure::Expired),
        ));
    }
    if let Err(error) = state
        .rate_limit(Rule::SignInPerIp, issuer, &ip_key(&ctx))
        .await
    {
        if is_rate_limited(&error) {
            return Ok(failed(StatusCode::TOO_MANY_REQUESTS, "err.rate_limited"));
        }
        return Err(error);
    }
    let counted = CountedCheck::per_ip(issuer, &ctx);
    let (user, _) = match factors::finish_sign_in(&state, &ctx, &session, &form.credential).await? {
        Ok(found) => found,
        Err(failure) => {
            record_failure(&state, issuer, &ctx, None, "passkey").await?;
            return Ok(failed(StatusCode::BAD_REQUEST, passkey_error(failure)));
        }
    };
    // The account is known only now: an account over its limit (failed
    // guesses with other factors) stays closed to passkeys too.
    if let Err(error) = state
        .rate_limit(
            Rule::SignInPerAccount,
            issuer,
            &format!("acct:{}", user.email_normalized),
        )
        .await
    {
        if is_rate_limited(&error) {
            return Ok(failed(StatusCode::TOO_MANY_REQUESTS, "err.rate_limited"));
        }
        return Err(error);
    }
    counted
        .with_account(&user.email_normalized)
        .passed(&state)
        .await;
    let bound = bind_user(&state, &session, &user, FactorKind::Passkey).await?;
    after_bind(
        &state,
        &ctx,
        &bound,
        &user,
        FactorKind::Passkey,
        ar.as_ref().map(|ar| &ar.id),
    )
    .await
}

/// `POST P/mfa/passkey/options[?ar=]`: options for a passkey of the
/// signed-in user, when the sign-in (for the auth request `ar`: a step-up
/// asks for a passkey again although the session proved one) needs a second
/// factor and the account has one.
pub async fn verify_options(
    State(state): State<AppState>,
    session: BrowserSession,
    RawQuery(query): RawQuery,
    CsrfJson(_): CsrfJson<OptionsRequest>,
) -> Result<Response, AppError> {
    let ar = query_param(query.as_deref(), "ar");
    let Ok(step) = load(&state, &session, ar.as_deref()).await? else {
        return Ok(not_now());
    };
    if !needs_second_factor(&step, FactorKind::Passkey) {
        return Ok(not_now());
    }
    match factors::authentication_options(&state, &session, &step.user).await? {
        Some(options) => Ok(json_response(StatusCode::OK, &options)),
        None => Ok(not_now()),
    }
}

/// `POST P/mfa/passkey`: the passkey as the second step. Counted against
/// the sign-in limits; a used ceremony, a foreign origin or RP ID, a
/// credential of someone else and a counter that went backwards all fail.
pub async fn verify(
    State(state): State<AppState>,
    ctx: RequestCtx,
    session: BrowserSession,
    CsrfForm(form): CsrfForm<PasskeyForm>,
) -> Result<Response, AppError> {
    let step = match load(&state, &session, form.ar.as_deref()).await? {
        Ok(step) => step,
        Err(redirect) => return Ok(redirect),
    };
    if !needs_second_factor(&step, FactorKind::Passkey) {
        return Ok(elsewhere(&state, &session, &step).await);
    }
    let page = |status, key: &str| {
        challenge_page(
            &state,
            &ctx,
            &session,
            &step,
            Some("passkey"),
            status,
            Errors::form(key),
        )
    };
    if form.credential.trim().is_empty() {
        return Ok(page(
            StatusCode::BAD_REQUEST,
            passkey_error(PasskeyFailure::Expired),
        ));
    }
    let counted = match limit(&state, &ctx, &session, &step, "passkey").await? {
        Ok(counted) => counted,
        Err(limited) => return Ok(limited),
    };
    match factors::finish_authentication(&state, &ctx, &session, &step.user, &form.credential)
        .await?
    {
        Ok(_) => {
            counted.passed(&state).await;
            second_factor_proven(&state, &ctx, &session, &step, FactorKind::Passkey).await
        }
        Err(failure) => {
            record_failure(&state, session.issuer, &ctx, Some(&step.user), "passkey").await?;
            Ok(page(StatusCode::BAD_REQUEST, passkey_error(failure)))
        }
    }
}

/// `POST P/mfa/enroll/passkey/options[?ar=]`: registration options when the
/// sign-in (for the auth request `ar`, whose `acr_values` may be why) must
/// set up its first second factor, and may (rule 3). Only checks: an options
/// request never moves the sign-in on.
pub async fn enroll_options(
    State(state): State<AppState>,
    session: BrowserSession,
    RawQuery(query): RawQuery,
    CsrfJson(_): CsrfJson<OptionsRequest>,
) -> Result<Response, AppError> {
    let ar = query_param(query.as_deref(), "ar");
    let Ok(step) = load(&state, &session, ar.as_deref()).await? else {
        return Ok(not_now());
    };
    if step.assessment != Assessment::NeedEnrollment
        || !factors::may_enroll(&state, &session, &step.user).await?
    {
        return Ok(not_now());
    }
    let options = factors::registration_options(&state, &session, &step.user).await?;
    Ok(json_response(StatusCode::OK, &options))
}

/// `POST P/mfa/enroll/passkey`: registers the passkey, proves it in this
/// session, and shows the recovery codes.
pub async fn enroll(
    State(state): State<AppState>,
    ctx: RequestCtx,
    session: BrowserSession,
    CsrfForm(form): CsrfForm<PasskeyForm>,
) -> Result<Response, AppError> {
    let step = match load_enrolment(&state, &session, form.ar.as_deref()).await? {
        Ok(step) => step,
        Err(elsewhere) => return Ok(elsewhere),
    };
    if form.credential.trim().is_empty() {
        return Ok(enroll_page(
            &state,
            &ctx,
            &session,
            &step,
            StatusCode::BAD_REQUEST,
            Errors::form(passkey_error(PasskeyFailure::Expired)),
        ));
    }
    match factors::finish_registration(
        &state,
        &ctx,
        &session,
        &step.user,
        &form.credential,
        &form.name,
    )
    .await?
    {
        Ok(registered) => {
            let session = add_factor(&state, &session, FactorKind::Passkey).await?;
            after_enrolment(
                &state,
                &ctx,
                &session,
                &step,
                registered.recovery_codes,
                "notice.passkey_added",
            )
            .await
        }
        Err(failure) => Ok(enroll_page(
            &state,
            &ctx,
            &session,
            &step,
            StatusCode::BAD_REQUEST,
            Errors::form(passkey_error(failure)),
        )),
    }
}
