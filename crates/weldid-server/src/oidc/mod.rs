//! The OIDC endpoints of one issuer, under its prefix `P`. See
//! ARCHITECTURE.md ("OIDC").
//!
//! Built: discovery ([`discovery`]), JWKS ([`jwks`]), and
//! [`complete::issue_authorization_code`], the one place an authorization
//! code is made. Stubs answering 501 until the OIDC endpoints land:
//! authorize, token, userinfo, revoke, logout.

pub mod complete;
pub mod discovery;
pub mod jwks;

use axum::Router;
use axum::response::{IntoResponse, Response};
use axum::routing::get;

use crate::error::{AppError, BearerError, OAuthError};
use crate::state::AppState;

/// Paths under the issuer prefix.
pub const AUTHORIZE_PATH: &str = "/oauth/authorize";
pub const TOKEN_PATH: &str = "/oauth/token";
pub const USERINFO_PATH: &str = "/oauth/userinfo";
pub const JWKS_PATH: &str = "/oauth/jwks";
pub const REVOKE_PATH: &str = "/oauth/revoke";
pub const LOGOUT_PATH: &str = "/oauth/logout";

async fn authorize_stub() -> Response {
    AppError::not_implemented().into_response()
}

async fn token_stub() -> Result<Response, OAuthError> {
    Err(OAuthError(AppError::not_implemented()))
}

async fn userinfo_stub() -> Result<Response, BearerError> {
    Err(BearerError(AppError::not_implemented()))
}

async fn revoke_stub() -> Result<Response, OAuthError> {
    Err(OAuthError(AppError::not_implemented()))
}

async fn logout_stub() -> Response {
    AppError::not_implemented().into_response()
}

/// The issuer's OIDC routes (the router carries the issuer).
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(discovery::openid_configuration),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(discovery::openid_configuration),
        )
        .route(JWKS_PATH, get(jwks::jwks))
        .route(AUTHORIZE_PATH, get(authorize_stub))
        .route(TOKEN_PATH, axum::routing::post(token_stub))
        .route(USERINFO_PATH, get(userinfo_stub).post(userinfo_stub))
        .route(REVOKE_PATH, axum::routing::post(revoke_stub))
        .route(LOGOUT_PATH, get(logout_stub).post(logout_stub))
}
