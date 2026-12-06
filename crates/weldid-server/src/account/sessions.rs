//! `P/account/sessions`: where the account is signed in; sign out one
//! session or every other one. Only the signed-in user's sessions are
//! listed or revoked (rule 13). Signing out other sessions is a sensitive
//! action.

use axum::extract::State;
use axum::response::Response;
use http::StatusCode;
use serde::Deserialize;
use serde_json::json;
use weldid_core::ids::SessionId;
use weldid_store::StoreError;
use weldid_ui::{AccountSessions, Errors, Page, SessionItem};

use super::device::Device;
use super::{require_recent, session_data, session_revoked_event, show};
use crate::audit::Audit;
use crate::error::AppError;
use crate::middleware::csrf::CsrfForm;
use crate::middleware::session::SignedIn;
use crate::render::RequestCtx;
use crate::signin::mfa::NoFields;
use crate::state::AppState;

/// The revoke-one form.
#[derive(Debug, Deserialize)]
pub struct RevokeForm {
    #[serde(default)]
    pub session_id: String,
}

async fn sessions_page(
    state: &AppState,
    ctx: &RequestCtx,
    signed_in: &SignedIn,
    status: StatusCode,
    notice: Option<&str>,
    errors: Errors,
) -> Result<Response, AppError> {
    let now = state.now();
    let current = signed_in.session.id();
    let issuer = signed_in.session.issuer;
    let mut sessions: Vec<SessionItem> = state
        .store
        .list_signed_in_sessions_for_user(
            issuer,
            &signed_in.user.id,
            now,
            &state.config.session_keeping_clients(issuer),
        )
        .await?
        .into_iter()
        .map(|session| {
            let device = Device::parse(session.user_agent.as_deref());
            SessionItem {
                current: session.id == *current,
                id: session.id.into_string(),
                browser: device.browser.map(str::to_owned),
                os: device.os.map(str::to_owned),
                mobile: device.mobile,
                ip: session.ip,
                signed_in_at: session
                    .auth_time
                    .unwrap_or(session.created_at)
                    .unix_timestamp(),
                last_seen_at: session.last_seen_at.unix_timestamp(),
            }
        })
        .collect();
    // This device first.
    sessions.sort_by_key(|item| !item.current);
    Ok(show(
        state,
        ctx,
        signed_in,
        status,
        Page::AccountSessions(AccountSessions {
            now: now.unix_timestamp(),
            sessions,
            notice: notice.map(str::to_owned),
            errors,
        }),
    ))
}

/// `GET P/account/sessions`.
pub async fn list(
    State(state): State<AppState>,
    ctx: RequestCtx,
    signed_in: SignedIn,
) -> Result<Response, AppError> {
    sessions_page(
        &state,
        &ctx,
        &signed_in,
        StatusCode::OK,
        None,
        Errors::none(),
    )
    .await
}

/// `POST P/account/sessions/revoke`: signs out one other session of the
/// account (this one signs out at `P/logout`).
pub async fn revoke(
    State(state): State<AppState>,
    ctx: RequestCtx,
    signed_in: SignedIn,
    CsrfForm(form): CsrfForm<RevokeForm>,
) -> Result<Response, AppError> {
    if let Some(redirect) = require_recent(&state, &signed_in).await? {
        return Ok(redirect);
    }
    let issuer = signed_in.session.issuer;
    let now = state.now();
    let target = match SessionId::parse(form.session_id.trim()) {
        Some(id) if id != *signed_in.session.id() => Some(id),
        _ => None,
    };
    // Only one of this user's signed-in sessions (as listed).
    let target = match target {
        Some(id) => state
            .store
            .list_signed_in_sessions_for_user(
                issuer,
                &signed_in.user.id,
                now,
                &state.config.session_keeping_clients(issuer),
            )
            .await?
            .into_iter()
            .find(|session| session.id == id)
            .map(|session| session.id),
        None => None,
    };
    let Some(target) = target else {
        return sessions_page(
            &state,
            &ctx,
            &signed_in,
            StatusCode::BAD_REQUEST,
            None,
            Errors::form("err.generic"),
        )
        .await;
    };
    let store = &state.store;
    let mut tx = store.begin().await?;
    if store.revoke_session(&mut *tx, issuer, &target, now).await? {
        store
            .append_audit_event(
                &mut *tx,
                issuer,
                &Audit::new("session_revoked", now, Some(&ctx))
                    .user(&signed_in.user.id)
                    .session(signed_in.session.id())
                    .data(session_data(&target))
                    .into_event(),
            )
            .await?;
        store
            .append_outbox_event(
                &mut *tx,
                issuer,
                &session_revoked_event(&signed_in.user.id, &target, "user", now),
            )
            .await?;
    }
    tx.commit().await.map_err(StoreError::from)?;
    sessions_page(
        &state,
        &ctx,
        &signed_in,
        StatusCode::OK,
        Some("notice.session_revoked"),
        Errors::none(),
    )
    .await
}

/// `POST P/account/sessions/revoke-others`: signs out every other session
/// of the account (and their refresh tokens).
pub async fn revoke_others(
    State(state): State<AppState>,
    ctx: RequestCtx,
    signed_in: SignedIn,
    CsrfForm(_): CsrfForm<NoFields>,
) -> Result<Response, AppError> {
    if let Some(redirect) = require_recent(&state, &signed_in).await? {
        return Ok(redirect);
    }
    let issuer = signed_in.session.issuer;
    let now = state.now();
    let store = &state.store;
    let mut tx = store.begin().await?;
    let revoked = store
        .revoke_user_sessions(
            &mut *tx,
            issuer,
            &signed_in.user.id,
            Some(signed_in.session.id()),
            now,
        )
        .await?;
    store
        .append_audit_event(
            &mut *tx,
            issuer,
            &Audit::new("sessions_revoked", now, Some(&ctx))
                .user(&signed_in.user.id)
                .session(signed_in.session.id())
                .data(json!({ "count": revoked.len() }))
                .into_event(),
        )
        .await?;
    for id in &revoked {
        store
            .append_outbox_event(
                &mut *tx,
                issuer,
                &session_revoked_event(&signed_in.user.id, id, "user", now),
            )
            .await?;
    }
    tx.commit().await.map_err(StoreError::from)?;
    sessions_page(
        &state,
        &ctx,
        &signed_in,
        StatusCode::OK,
        Some("notice.sessions_revoked"),
        Errors::none(),
    )
    .await
}
