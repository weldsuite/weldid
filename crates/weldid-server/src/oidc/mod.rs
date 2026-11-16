//! The OIDC endpoints of one issuer, under its prefix `P`. See
//! ARCHITECTURE.md ("OIDC").
//!
//! | Route | Module |
//! |---|---|
//! | `P/.well-known/openid-configuration`, `P/.well-known/oauth-authorization-server` | [`discovery`] |
//! | `P/oauth/jwks` | [`jwks`] |
//! | `P/oauth/authorize` (GET, POST) | [`authorize`] |
//! | `P/oauth/token` | [`token`] |
//! | `P/oauth/userinfo` (GET, POST) | [`userinfo`] |
//! | `P/oauth/revoke` | [`revoke`] |
//! | `P/oauth/logout` (GET, POST) | [`logout`] |
//! | `P/register` (RFC 7591; platform, when enabled) | [`crate::registration::register`] |
//!
//! [`complete::issue_authorization_code`] is the one place an
//! authorization code is made. CORS ([`cors`]): discovery and JWKS for any
//! origin; token, revocation and userinfo for the origins of the issuer's
//! public clients; never the HTML routes (authorize, logout).

pub mod authorize;
pub mod complete;
pub mod cors;
pub mod discovery;
pub mod jwks;
pub mod logout;
pub mod params;
pub mod resource;
pub mod revoke;
pub mod token;
pub mod userinfo;

use axum::Router;
use axum::http::StatusCode;
use axum::middleware::{from_fn, from_fn_with_state};
use axum::routing::{get, post};
use weldid_core::Issuer;

use crate::state::AppState;

/// Paths under the issuer prefix.
pub const AUTHORIZE_PATH: &str = "/oauth/authorize";
pub const TOKEN_PATH: &str = "/oauth/token";
pub const USERINFO_PATH: &str = "/oauth/userinfo";
pub const JWKS_PATH: &str = "/oauth/jwks";
pub const REVOKE_PATH: &str = "/oauth/revoke";
pub const LOGOUT_PATH: &str = "/oauth/logout";
/// Discovery documents under the issuer prefix.
pub const OPENID_CONFIGURATION_PATH: &str = "/.well-known/openid-configuration";
pub const OAUTH_METADATA_PATH: &str = "/.well-known/oauth-authorization-server";

/// `OPTIONS` without a preflight (the CORS layers answer preflights).
async fn options() -> StatusCode {
    StatusCode::NO_CONTENT
}

/// The issuer's OIDC routes (the router carries the issuer).
pub fn routes(state: &AppState) -> Router<AppState> {
    let public = from_fn(cors::public);
    let clients = from_fn_with_state(state.clone(), cors::client_origins);
    Router::new()
        .route(
            OPENID_CONFIGURATION_PATH,
            get(discovery::openid_configuration)
                .options(options)
                .layer(public.clone()),
        )
        .route(
            OAUTH_METADATA_PATH,
            get(discovery::openid_configuration)
                .options(options)
                .layer(public.clone()),
        )
        .route(JWKS_PATH, get(jwks::jwks).options(options).layer(public))
        .route(
            AUTHORIZE_PATH,
            get(authorize::authorize_get).post(authorize::authorize_post),
        )
        .route(
            TOKEN_PATH,
            post(token::token).options(options).layer(clients.clone()),
        )
        .route(
            USERINFO_PATH,
            get(userinfo::userinfo)
                .post(userinfo::userinfo)
                .options(options)
                .layer(clients.clone()),
        )
        .route(
            REVOKE_PATH,
            post(revoke::revoke).options(options).layer(clients),
        )
        .route(
            LOGOUT_PATH,
            get(logout::logout_get).post(logout::logout_post),
        )
        .route(
            crate::registration::REGISTER_PATH,
            post(crate::registration::register::register),
        )
}

/// RFC 8414 section 3: the metadata of an issuer with a path lives at
/// `/.well-known/oauth-authorization-server{path}`. For the staff issuer
/// (`{public_url}/staff`) that is outside its own prefix, so it is mounted
/// at the root, carrying the staff issuer.
pub fn root_routes() -> Router<AppState> {
    crate::for_issuer(
        Issuer::Staff,
        Router::new().route(
            &format!("{OAUTH_METADATA_PATH}{}", Issuer::Staff.path_prefix()),
            get(discovery::openid_configuration)
                .options(options)
                .layer(from_fn(cors::public)),
        ),
    )
}
