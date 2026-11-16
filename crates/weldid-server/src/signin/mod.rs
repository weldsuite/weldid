//! The sign-in pages of one issuer, under its prefix `P`. See
//! ARCHITECTURE.md ("Sign-in UI").
//!
//! Built: [`complete::finish`]. Stubs answering 501 until the sign-in flows
//! land: `P/login` (and its POST steps), `P/signup`, `P/verify`, `P/mfa`,
//! `P/forgot`, `P/reset`, `P/logout`. `finish` redirects to `P/verify`,
//! `P/mfa` and `P/login`, each with `?ar=` when there is an auth request.

pub mod complete;

use axum::Router;
use axum::response::{IntoResponse, Response};
use axum::routing::get;

use crate::error::AppError;
use crate::state::AppState;

async fn stub() -> Response {
    AppError::not_implemented().into_response()
}

/// The issuer's sign-in routes (the router carries the issuer).
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/login", get(stub).post(stub))
        .route("/login/password", axum::routing::post(stub))
        .route("/login/code/send", axum::routing::post(stub))
        .route("/login/code", axum::routing::post(stub))
        .route("/signup", get(stub).post(stub))
        .route("/verify", get(stub).post(stub))
        .route("/verify/resend", axum::routing::post(stub))
        .route("/mfa", get(stub).post(stub))
        .route("/forgot", get(stub).post(stub))
        .route("/reset", get(stub).post(stub))
        .route("/reset/resend", axum::routing::post(stub))
        .route("/logout", get(stub).post(stub))
}
