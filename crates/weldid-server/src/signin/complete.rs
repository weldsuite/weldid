//! [`finish`]: the one path from "a factor was just proven" to "redirect the
//! browser". See ARCHITECTURE.md ("Server internals") and rule 2.

use axum::response::{IntoResponse, Response};
use time::Duration;
use weldid_core::Issuer;
use weldid_core::assessment::{Assessment, Requirement};
use weldid_core::ids::AuthRequestId;
use weldid_store::auth_requests::AuthRequest;

use crate::error::AppError;
use crate::middleware::session::{BrowserSession, assess_session};
use crate::oidc::complete::{SatisfiedInfo, issue_authorization_code, see_other};
use crate::state::AppState;

/// The account page (where a sign-in without an auth request ends).
pub const ACCOUNT_PATH: &str = "/account";
/// Email verification.
pub const VERIFY_PATH: &str = "/verify";
/// Second factor: prove one, or set one up.
pub const MFA_PATH: &str = "/mfa";
/// Sign in (again).
pub const LOGIN_PATH: &str = "/login";

/// What an auth request asks of the session, on top of the issuer's policy:
/// `max_age` (also met by a factor proven since the request was made, so
/// `max_age=0` works), `prompt=login` (a factor proven after the request
/// was made) and `acr_values` that leave only `mfa`. `acr_values` lists the
/// values the client accepts, in order of preference (OIDC Core 3.1.2.1):
/// `mfa` requires a second factor unless `1` is listed too; values WeldID
/// doesn't issue are ignored. Where MFA is needed, `max_age` and
/// `prompt=login` ask for a recent second factor (a step-up; see
/// `weldid_core::assessment::assess`, rule 5). The authorize endpoint and
/// [`finish`] use this same function, so both judge a request alike.
pub fn requirement_for(auth_request: &AuthRequest) -> Requirement {
    let has = |list: &Option<String>, value: &str| {
        list.as_deref()
            .is_some_and(|list| list.split(' ').any(|item| item == value))
    };
    Requirement {
        max_age: auth_request
            .max_age
            .map(|seconds| Duration::seconds(i64::from(seconds.max(0)))),
        requested_at: Some(auth_request.created_at),
        factor_after: has(&auth_request.prompt, "login").then_some(auth_request.created_at),
        require_mfa: has(&auth_request.acr_values, "mfa") && !has(&auth_request.acr_values, "1"),
        recent: None,
    }
}

/// A 303 to `path` under the issuer's prefix, keeping the auth request.
pub fn redirect_to_step(
    issuer: Issuer,
    path: &str,
    auth_request: Option<&AuthRequestId>,
) -> Response {
    let mut location = format!("{}{path}", issuer.path_prefix());
    if let Some(id) = auth_request {
        location.push_str("?ar=");
        location.push_str(id.as_str());
    }
    see_other(&location)
}

/// Where a session that isn't satisfied goes next: `P/verify` (unverified
/// email), `P/mfa` (a second factor to prove or set up, also again when a
/// step-up finds the session's one too old), `P/login` (nothing proven, or
/// too long ago), each with `?ar=` when there is an auth request; a refused
/// (disabled) account gets the "no access" page.
pub fn next_step(
    issuer: Issuer,
    assessment: &Assessment,
    auth_request: Option<&AuthRequestId>,
) -> Response {
    match assessment {
        Assessment::NeedEmailVerification => redirect_to_step(issuer, VERIFY_PATH, auth_request),
        Assessment::NeedSecondFactor { .. } | Assessment::NeedEnrollment => {
            redirect_to_step(issuer, MFA_PATH, auth_request)
        }
        Assessment::NeedFirstFactor | Assessment::NeedReauth => {
            redirect_to_step(issuer, LOGIN_PATH, auth_request)
        }
        Assessment::Refused => {
            AppError::forbidden("account_disabled", "This account is disabled.").into_response()
        }
        Assessment::Satisfied { .. } => redirect_to_step(issuer, ACCOUNT_PATH, None),
    }
}

/// Where a sensitive account action sends a session that isn't recent
/// enough (`Requirement::sensitive_action`): as [`next_step`], except that
/// a second factor that is only too old means signing in again, which
/// starts the session's factors afresh and then asks for the second one.
/// `P/mfa` on its own judges with no window, finds the session's old
/// second factor enough and would send the browser straight back.
pub fn reauth_step(issuer: Issuer, assessment: &Assessment) -> Response {
    match assessment {
        Assessment::NeedSecondFactor { .. } => redirect_to_step(issuer, LOGIN_PATH, None),
        other => next_step(issuer, other, None),
    }
}

/// Finishes a sign-in step: re-reads the session's user, runs the
/// assessment with what `auth_request` asks for ([`requirement_for`]), then
///
/// - satisfied, with an auth request: issues its code and redirects to the
///   client ([`issue_authorization_code`]);
/// - satisfied, without one: redirects to `P/account`;
/// - otherwise: redirects to the next step ([`next_step`]).
///
/// `auth_request` must be the pending request the caller loaded
/// (`Store::find_auth_request`); one of another session or issuer gets the
/// expired page. Call it after every proven factor, never on a GET of the
/// sign-in pages (a `prompt=login` request would loop).
pub async fn finish(
    state: &AppState,
    issuer: Issuer,
    session: &BrowserSession,
    auth_request: Option<&AuthRequest>,
) -> Response {
    match finish_inner(state, issuer, session, auth_request).await {
        Ok(response) => response,
        Err(error) => error.into_response(),
    }
}

async fn finish_inner(
    state: &AppState,
    issuer: Issuer,
    session: &BrowserSession,
    auth_request: Option<&AuthRequest>,
) -> Result<Response, AppError> {
    if session.issuer != issuer {
        return Err(AppError::internal(&"finish: session of another issuer"));
    }
    if let Some(ar) = auth_request
        && (ar.issuer != issuer || ar.session_id != *session.id())
    {
        return Err(AppError::expired());
    }
    let ar_id = auth_request.map(|ar| &ar.id);
    let Some(user_id) = session.user_id() else {
        return Ok(redirect_to_step(issuer, LOGIN_PATH, ar_id));
    };
    let Some(user) = state.store.find_user_by_id(issuer, user_id).await? else {
        return Ok(redirect_to_step(issuer, LOGIN_PATH, ar_id));
    };
    let requirement = auth_request.map(requirement_for).unwrap_or_default();
    let assessment = assess_session(state, issuer, &session.row, &user, &requirement).await?;
    if assessment.is_satisfied() {
        // An outside identity waiting for this user's sign-in (the
        // "connect your account" page) is linked once the sign-in is
        // complete, second factor included (rule 6).
        crate::signin::federation::link_pending(state, session, &user).await?;
    }
    match (assessment, auth_request) {
        (
            Assessment::Satisfied {
                amr,
                acr,
                auth_time,
            },
            Some(ar),
        ) => {
            let satisfied = SatisfiedInfo {
                user_id: user.id.clone(),
                auth_time,
                amr,
                acr,
            };
            Ok(issue_authorization_code(state, session, ar, satisfied).await)
        }
        (Assessment::Satisfied { .. }, None) => Ok(redirect_to_step(issuer, ACCOUNT_PATH, None)),
        (other, _) => Ok(next_step(issuer, &other, ar_id)),
    }
}
