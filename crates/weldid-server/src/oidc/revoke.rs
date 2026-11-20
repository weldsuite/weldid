//! `P/oauth/revoke` (RFC 7009). The client authenticates as at the token
//! endpoint ([`authenticate_client`]). A refresh token of that client is
//! revoked with its whole family. Anything else (unknown, another client's,
//! malformed, an access token) answers `200` all the same: the endpoint is
//! no oracle for which tokens exist. Access tokens are self-contained JWTs
//! and can't be revoked; they expire within `tokens.access_token_minutes`
//! (10 minutes by default).

use axum::extract::{FromRequestParts as _, Request, State};
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use http::header::{CACHE_CONTROL, HeaderValue, PRAGMA};
use serde_json::json;
use weldid_store::StoreError;

use crate::audit::Audit;
use crate::clients::{ClientCredentials, authenticate_client};
use crate::error::{AppError, OAuthCode, OAuthError};
use crate::middleware::client_ip::ClientIp;
use crate::middleware::session::CurrentIssuer;
use crate::oidc::REVOKE_PATH;
use crate::oidc::params::read_form;
use crate::render::RequestCtx;
use crate::state::AppState;
use crate::tokens::hash_opaque;

/// `POST P/oauth/revoke`.
pub async fn revoke(
    State(state): State<AppState>,
    CurrentIssuer(issuer): CurrentIssuer,
    request: Request,
) -> Result<Response, OAuthError> {
    let (mut parts, body) = request.into_parts();
    let ctx = RequestCtx::from_request_parts(&mut parts, &state).await?;
    let params = read_form(&state, &parts.headers, body).await?;
    if !params.duplicated().is_empty() {
        return Err(AppError::oauth(
            OAuthCode::InvalidRequest,
            "A parameter was sent more than once.",
        )
        .into());
    }
    let credentials = ClientCredentials::new(
        &parts.headers,
        params.get("client_id"),
        params.get("client_secret"),
        params.get("client_assertion_type"),
        params.get("client_assertion"),
    );
    let endpoint = format!("{}{REVOKE_PATH}", state.issuer_url(issuer));
    let client = authenticate_client(
        &state,
        issuer,
        &credentials,
        &endpoint,
        &ClientIp(ctx.ip).key(),
    )
    .await?
    .client;
    let token = params
        .get("token")
        .ok_or_else(|| AppError::oauth(OAuthCode::InvalidRequest, "token is required."))?;

    let now = state.now();
    let store = &state.store;
    let mut tx = store.begin().await?;
    if let Some(family) = store
        .revoke_refresh_token(&mut *tx, issuer, &hash_opaque(token), client.id(), now)
        .await?
    {
        let revoked = store
            .revoke_refresh_family(&mut *tx, issuer, &family, now)
            .await?;
        let audit = Audit::new("refresh_revoked", now, Some(&ctx))
            .client(client.id())
            .data(json!({ "family": family.as_str(), "revoked": revoked }))
            .into_event();
        store.append_audit_event(&mut *tx, issuer, &audit).await?;
    }
    tx.commit().await.map_err(StoreError::from)?;

    let mut response = StatusCode::OK.into_response();
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
    Ok(response)
}
