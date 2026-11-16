//! The admin API, `/admin/v1/*` (platform issuer only). See ARCHITECTURE.md
//! ("Admin API").
//!
//! A stub answering 501 (WeldSuite JSON) until the admin API lands. The
//! pieces it builds on: [`crate::tokens::verify_access_token`] (the bearer
//! token; `aud` must contain [`ADMIN_AUDIENCE`]), [`AccessClaims::has_scope`]
//! per route, and [`crate::error::AdminError`] for every error.
//!
//! [`AccessClaims::has_scope`]: crate::tokens::AccessClaims::has_scope

use axum::Router;
use axum::response::{IntoResponse, Response};
use axum::routing::any;

use crate::error::{AdminError, AppError};
use crate::state::AppState;

/// The audience admin API tokens must carry.
pub const ADMIN_AUDIENCE: &str = "weldid-admin";
/// Where the admin API is mounted.
pub const ADMIN_PREFIX: &str = "/admin/v1";

async fn stub() -> Response {
    AdminError(AppError::not_implemented()).into_response()
}

/// The admin routes, with their full paths.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(ADMIN_PREFIX, any(stub))
        .route(&format!("{ADMIN_PREFIX}/{{*rest}}"), any(stub))
}
