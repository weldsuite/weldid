//! `P/oauth/userinfo` (GET and POST). OIDC Core 5.3, RFC 6750.
//!
//! The access token comes in `Authorization: Bearer` (or, for a POST, as
//! `access_token` in a form body, RFC 6750 2.2; never both, never in the
//! query). It must be one this issuer signed (a staff token fails on the
//! platform issuer and the other way round), a user's (not a
//! `client_credentials` token), with scope `openid`, and the user must
//! still be active (rule 16). A token whose client used a code twice in its
//! session since the token was issued is refused (rule 8: a reused code
//! revokes what it issued). The claims are those of the granted scopes,
//! read from the user now, plus `roles` on the staff issuer with scope
//! `roles`. Errors carry `WWW-Authenticate: Bearer` (RFC 6750 3).

use axum::Json;
use axum::extract::{Request, State};
use axum::response::{IntoResponse, Response};
use http::HeaderMap;
use http::header::{AUTHORIZATION, CACHE_CONTROL, HeaderValue, PRAGMA};
use serde_json::Value;
use time::OffsetDateTime;
use weldid_core::ids::UserId;
use weldid_store::users::UserStatus;

use crate::error::{AppError, BearerError, OAuthCode};
use crate::middleware::session::CurrentIssuer;
use crate::oidc::params::{is_form, read_form};
use crate::state::AppState;
use crate::tokens::{staff_roles, user_claims, verify_access_token};

/// The bearer token of the `Authorization` header: `None` without the
/// header (or with another scheme), an error when it is sent twice or
/// malformed.
fn header_token(headers: &HeaderMap) -> Result<Option<String>, AppError> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return if headers.contains_key(AUTHORIZATION) {
            Err(AppError::oauth(
                OAuthCode::InvalidRequest,
                "Send one Authorization header.",
            ))
        } else {
            Ok(None)
        };
    };
    let value = value.to_str().map_err(|_| {
        AppError::oauth(
            OAuthCode::InvalidRequest,
            "The Authorization header is malformed.",
        )
    })?;
    let Some((scheme, token)) = value.trim().split_once(' ') else {
        return Ok(None);
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Ok(None);
    }
    let token = token.trim();
    if token.is_empty() {
        return Err(AppError::oauth(
            OAuthCode::InvalidToken,
            "The access token is invalid or expired.",
        ));
    }
    Ok(Some(token.to_owned()))
}

/// `GET` and `POST P/oauth/userinfo`.
pub async fn userinfo(
    State(state): State<AppState>,
    CurrentIssuer(issuer): CurrentIssuer,
    request: Request,
) -> Result<Response, BearerError> {
    let (parts, body) = request.into_parts();
    let from_header = header_token(&parts.headers)?;
    let from_body = if parts.method == http::Method::POST && is_form(&parts.headers) {
        let params = read_form(&state, &parts.headers, body).await?;
        if params.is_duplicated("access_token") {
            return Err(AppError::oauth(
                OAuthCode::InvalidRequest,
                "A parameter was sent more than once.",
            )
            .into());
        }
        params.get("access_token").map(str::to_owned)
    } else {
        None
    };
    let token = match (from_header, from_body) {
        (Some(_), Some(_)) => {
            return Err(AppError::oauth(
                OAuthCode::InvalidRequest,
                "Send the access token one way only.",
            )
            .into());
        }
        (Some(token), None) | (None, Some(token)) => token,
        (None, None) => return Err(AppError::missing_bearer_token().into()),
    };

    let claims = verify_access_token(&state, issuer, &token)
        .await
        .map_err(AppError::from)?;
    let invalid = || {
        AppError::oauth(
            OAuthCode::InvalidToken,
            "The access token is invalid or expired.",
        )
    };
    if claims.is_client_token() {
        return Err(invalid().into());
    }
    if !claims.has_scope("openid") {
        return Err(AppError::oauth(
            OAuthCode::InsufficientScope,
            "The access token lacks the openid scope.",
        )
        .into());
    }
    let user_id = UserId::parse(&claims.sub).ok_or_else(invalid)?;
    let user = state
        .store
        .find_user_by_id(issuer, &user_id)
        .await?
        .filter(|user| user.status == UserStatus::Active && user.deleted_at.is_none())
        .ok_or_else(invalid)?;
    // A code of this client and session used twice since the token was
    // issued revokes it (RFC 6749 4.1.2). Tokens from the token endpoint
    // always name their session.
    if let Some(sid) = claims.sid.as_deref() {
        let issued_at = OffsetDateTime::from_unix_timestamp(claims.iat).map_err(|_| invalid())?;
        if state
            .store
            .code_reused_since(issuer, sid, &claims.client_id, issued_at)
            .await?
        {
            return Err(invalid().into());
        }
    }

    let mut body = user_claims(&user, &claims.scope, &state.config.public_url);
    body.insert("sub".to_owned(), Value::from(user.id.as_str()));
    if let Some(roles) = staff_roles(issuer, &user, &claims.scope) {
        body.insert("roles".to_owned(), Value::from(roles));
    }
    let mut response = Json(Value::Object(body)).into_response();
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
    Ok(response)
}
