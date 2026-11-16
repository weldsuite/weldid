//! `P/oauth/jwks`: the issuer's published keys (`created_at <= now <
//! expires_at`), public members only.

use axum::extract::State;
use axum::response::Response;

use crate::error::AppError;
use crate::middleware::session::CurrentIssuer;
use crate::oidc::discovery::public_json;
use crate::state::AppState;

pub async fn jwks(State(state): State<AppState>, CurrentIssuer(issuer): CurrentIssuer) -> Response {
    match state.keys.jwks(issuer, state.now()).await {
        Ok(document) => public_json(document),
        Err(error) => AppError::from(error).into_oauth_response(),
    }
}
