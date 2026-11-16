//! The account pages of one issuer, under its prefix `P`. See
//! ARCHITECTURE.md ("Sign-in UI", `P/account`).
//!
//! Stubs until the account pages land. They already take [`SignedIn`], so a
//! browser without a satisfied session is sent to sign in, and a signed-in
//! one gets 501.

use axum::Router;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};

use crate::error::AppError;
use crate::middleware::session::SignedIn;
use crate::state::AppState;

async fn stub(_: SignedIn) -> Response {
    AppError::not_implemented().into_response()
}

/// The issuer's account routes (the router carries the issuer).
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/account", get(stub))
        .route("/account/profile", post(stub))
        .route("/account/email", post(stub))
        .route("/account/email/verify", post(stub))
        .route("/account/email/resend", post(stub))
        .route("/account/password", get(stub).post(stub))
        .route("/account/sessions", get(stub))
        .route("/account/sessions/revoke", post(stub))
        .route("/account/sessions/revoke-others", post(stub))
        .route("/account/security", get(stub))
}
