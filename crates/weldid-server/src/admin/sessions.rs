//! `/admin/v1/users/{id}/sessions` and `/admin/v1/sessions/{id}`: a user's
//! signed-in sessions, one session in any state (WeldSuite checks a token's
//! `sid` with it), and revoking one. Anonymous sessions (no user) are not
//! part of the API.

use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use weldid_core::ids::SessionId;
use weldid_store::StoreError;
use weldid_store::sessions::Session;

use super::{ADMIN_ISSUER, AdminAuth, data, list, not_found, scope, session_json};
use crate::account::{session_data, session_revoked_event};
use crate::error::{AdminError, AppError};
use crate::state::AppState;

/// `GET /admin/v1/users/{id}/sessions`: the user's signed-in sessions, most
/// recently seen first: the active ones, and expired ones a native app's
/// refresh token still needs (`active: false`; revoking one signs the app
/// out).
pub async fn list_for_user(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path(id): Path<String>,
) -> Result<Response, AdminError> {
    auth.require(&state, scope::SESSIONS)?;
    let id = weldid_core::ids::UserId::parse(&id).ok_or_else(not_found)?;
    let user = state
        .store
        .find_user_by_id(ADMIN_ISSUER, &id)
        .await?
        .ok_or_else(not_found)?;
    let now = state.now();
    let sessions: Vec<serde_json::Value> = state
        .store
        .list_signed_in_sessions_for_user(
            ADMIN_ISSUER,
            &user.id,
            now,
            &state.config.session_keeping_clients(ADMIN_ISSUER),
        )
        .await?
        .iter()
        .map(|session| session_json(session, now))
        .collect();
    Ok(list(&sessions, false, None))
}

async fn find(state: &AppState, id: &str) -> Result<Session, AdminError> {
    let id = SessionId::parse(id).ok_or_else(not_found)?;
    state
        .store
        .find_session(ADMIN_ISSUER, &id)
        .await?
        .filter(|session| session.user_id.is_some())
        .ok_or_else(not_found)
}

/// `GET /admin/v1/sessions/{id}`: the session in any state (`active`
/// false once revoked or expired).
pub async fn get(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path(id): Path<String>,
) -> Result<Response, AdminError> {
    auth.require(&state, scope::SESSIONS)?;
    let session = find(&state, &id).await?;
    Ok(data(&session_json(&session, state.now())))
}

/// `DELETE /admin/v1/sessions/{id}`: revokes the session and the refresh
/// tokens issued in it; 204 (also when it was revoked already).
pub async fn revoke(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path(id): Path<String>,
) -> Result<Response, AdminError> {
    auth.require(&state, scope::SESSIONS)?;
    let session = find(&state, &id).await?;
    let Some(user_id) = session.user_id.clone() else {
        return Err(not_found());
    };
    let now = state.now();
    let store = &state.store;
    let mut tx = store.begin().await?;
    if store
        .revoke_session(&mut *tx, ADMIN_ISSUER, &session.id, now)
        .await?
    {
        let mut audit = auth.audit("session_revoked", now);
        audit.user_id = Some(user_id.clone());
        audit.data = session_data(&session.id);
        store
            .append_audit_event(&mut *tx, ADMIN_ISSUER, &audit)
            .await?;
        store
            .append_outbox_event(
                &mut *tx,
                ADMIN_ISSUER,
                &session_revoked_event(&user_id, &session.id, "admin", now),
            )
            .await?;
    }
    tx.commit()
        .await
        .map_err(|error| AppError::from(StoreError::from(error)))?;
    Ok(StatusCode::NO_CONTENT.into_response())
}
