//! [`issue_authorization_code`]: the one place an authorization code is
//! made, for a session the assessment just found good enough. Called by
//! `signin::complete::finish` (after a sign-in step) and by the authorize
//! endpoint (a session that is already satisfied). Rules 2, 8 and 9.

use axum::response::{IntoResponse, Response};
use serde_json::json;
use time::{Duration, OffsetDateTime};
use weldid_core::config::GrantType;
use weldid_core::ids::UserId;
use weldid_store::StoreError;
use weldid_store::auth_requests::AuthRequest;
use weldid_store::authorization_codes::NewAuthorizationCode;

use crate::audit::Audit;
use crate::error::AppError;
use crate::middleware::session::BrowserSession;
use crate::state::AppState;
use crate::tokens::new_authorization_code;

/// How long an authorization code can be redeemed.
pub const AUTHORIZATION_CODE_LIFETIME: Duration = Duration::seconds(60);

/// What the assessment found: `Assessment::Satisfied` of the session's
/// user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SatisfiedInfo {
    pub user_id: UserId,
    pub auth_time: OffsetDateTime,
    pub amr: Vec<String>,
    pub acr: String,
}

/// `redirect_uri` with `params` appended to its query, as given: the
/// registered string is kept exactly (no URL normalisation).
pub fn redirect_with(redirect_uri: &str, params: &[(&str, &str)]) -> String {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    for (name, value) in params {
        query.append_pair(name, value);
    }
    let query = query.finish();
    let separator = if redirect_uri.contains('?') {
        if redirect_uri.ends_with('?') || redirect_uri.ends_with('&') {
            ""
        } else {
            "&"
        }
    } else {
        "?"
    };
    format!("{redirect_uri}{separator}{query}")
}

/// A `303 See Other` to `location`.
pub fn see_other(location: &str) -> Response {
    match http::HeaderValue::from_str(location) {
        Ok(value) => (
            http::StatusCode::SEE_OTHER,
            [(http::header::LOCATION, value)],
        )
            .into_response(),
        Err(_) => {
            AppError::internal(&"redirect target is not a valid header value").into_response()
        }
    }
}

/// Issues the authorization code of `auth_request` for `session` and
/// redirects the browser (303) to the client's `redirect_uri` with `code`,
/// `state` and `iss` (RFC 9207).
///
/// Checked here, whoever calls: the auth request is this session's and of
/// its issuer, the client still exists, still allows the code flow and
/// still has this redirect URI (rule 16), and `satisfied` is about the
/// session's own user. In one transaction the auth request is completed
/// (once: a second call gets the expired page) and the code row is stored:
/// 60 seconds, bound to client, redirect URI, PKCE challenge, nonce,
/// session, user, `auth_time`, `amr` and `acr`. Errors are HTML pages,
/// never a redirect.
pub async fn issue_authorization_code(
    state: &AppState,
    session: &BrowserSession,
    auth_request: &AuthRequest,
    satisfied: SatisfiedInfo,
) -> Response {
    match issue(state, session, auth_request, satisfied).await {
        Ok(location) => see_other(&location),
        Err(error) => error.into_response(),
    }
}

async fn issue(
    state: &AppState,
    session: &BrowserSession,
    auth_request: &AuthRequest,
    satisfied: SatisfiedInfo,
) -> Result<String, AppError> {
    let issuer = session.issuer;
    if auth_request.issuer != issuer || auth_request.session_id != *session.id() {
        return Err(AppError::expired());
    }
    if session.user_id() != Some(&satisfied.user_id) {
        return Err(AppError::internal(
            &"authorization code for a user the session doesn't hold",
        ));
    }
    let client = state
        .clients
        .get(issuer, &auth_request.client_id)
        .filter(|client| client.config.allows_grant(GrantType::AuthorizationCode))
        .filter(|client| client.redirect_uri_matches(&auth_request.redirect_uri))
        .ok_or_else(AppError::invalid_client_page)?;

    let now = state.now();
    let code = new_authorization_code();
    let store = &state.store;
    let mut tx = store.begin().await?;
    let completed = store
        .mark_auth_request_completed(&mut *tx, issuer, &auth_request.id, session.id(), now)
        .await?;
    if !completed {
        return Err(AppError::expired());
    }
    store
        .create_authorization_code(
            &mut *tx,
            issuer,
            &NewAuthorizationCode {
                code_hash: code.hash.clone(),
                client_id: client.id().to_owned(),
                redirect_uri: auth_request.redirect_uri.clone(),
                user_id: satisfied.user_id.clone(),
                session_id: session.id().clone(),
                scope: auth_request.scope.clone(),
                nonce: auth_request.nonce.clone(),
                code_challenge: auth_request.code_challenge.clone(),
                auth_time: satisfied.auth_time,
                amr: satisfied.amr.clone(),
                acr: Some(satisfied.acr.clone()),
                expires_at: now + AUTHORIZATION_CODE_LIFETIME,
            },
            now,
        )
        .await?;
    let audit = Audit::new("code_issued", now, None)
        .user(&satisfied.user_id)
        .session(session.id())
        .client(client.id())
        .data(json!({ "auth_request": auth_request.id.as_str(), "acr": satisfied.acr }))
        .into_event();
    store.append_audit_event(&mut *tx, issuer, &audit).await?;
    tx.commit().await.map_err(StoreError::from)?;
    crate::ops::count_token_issued(issuer, "authorization_code");

    let iss = state.issuer_url(issuer);
    let mut params: Vec<(&str, &str)> = vec![("code", &code.value)];
    if let Some(client_state) = &auth_request.state {
        params.push(("state", client_state));
    }
    params.push(("iss", &iss));
    Ok(redirect_with(&auth_request.redirect_uri, &params))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parameters_are_appended_without_touching_the_uri() {
        assert_eq!(
            redirect_with(
                "https://app.example.com",
                &[("code", "a b"), ("state", "x&y")]
            ),
            "https://app.example.com?code=a+b&state=x%26y"
        );
        assert_eq!(
            redirect_with("https://app.example.com/cb?tenant=1", &[("code", "c")]),
            "https://app.example.com/cb?tenant=1&code=c"
        );
        assert_eq!(
            redirect_with(
                "weldmail://sso-callback",
                &[("code", "c"), ("iss", "https://auth.example.com/staff")]
            ),
            "weldmail://sso-callback?code=c&iss=https%3A%2F%2Fauth.example.com%2Fstaff"
        );
        assert_eq!(
            redirect_with("https://a.example/cb?", &[("code", "c")]),
            "https://a.example/cb?code=c"
        );
    }
}
