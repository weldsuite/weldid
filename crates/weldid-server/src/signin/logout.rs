//! `P/logout`: a confirmation page (GET never signs anyone out), and the
//! POST that revokes this browser's session and its refresh tokens.

use axum::extract::State;
use axum::response::Response;
use http::StatusCode;
use http::header::SET_COOKIE;
use serde_json::json;
use time::Duration;
use weldid_store::StoreError;
use weldid_store::outbox::NewOutboxEvent;
use weldid_ui::{LogoutConfirm, Page};

use super::mfa::NoFields;
use super::{show, step_path};
use crate::audit::Audit;
use crate::error::AppError;
use crate::middleware::csrf::CsrfForm;
use crate::middleware::session::{BrowserSession, session_cookie};
use crate::oidc::complete::see_other;
use crate::render::RequestCtx;
use crate::state::AppState;

/// `GET P/logout`: "Sign out?".
pub async fn page(
    State(state): State<AppState>,
    ctx: RequestCtx,
    session: BrowserSession,
) -> Result<Response, AppError> {
    let email = match session.user_id() {
        Some(id) => state
            .store
            .find_user_by_id(session.issuer, id)
            .await?
            .map(|user| user.email),
        None => None,
    };
    Ok(show(
        &state,
        &ctx,
        &session,
        None,
        StatusCode::OK,
        Page::LogoutConfirm(LogoutConfirm {
            email,
            ..LogoutConfirm::default()
        }),
    ))
}

/// `POST P/logout`: revokes the session (and the refresh tokens issued in
/// it), clears the cookie and goes to `P/login`.
pub async fn submit(
    State(state): State<AppState>,
    ctx: RequestCtx,
    session: BrowserSession,
    CsrfForm(_): CsrfForm<NoFields>,
) -> Result<Response, AppError> {
    let issuer = session.issuer;
    let now = state.now();
    let store = &state.store;
    let mut tx = store.begin().await?;
    let revoked = store
        .revoke_session(&mut *tx, issuer, session.id(), now)
        .await?;
    if revoked && let Some(user_id) = session.user_id() {
        store
            .append_audit_event(
                &mut *tx,
                issuer,
                &Audit::new("sign_out", now, Some(&ctx))
                    .user(user_id)
                    .session(session.id())
                    .into_event(),
            )
            .await?;
        store
            .append_outbox_event(
                &mut *tx,
                issuer,
                &NewOutboxEvent {
                    at: now,
                    kind: "session.revoked".to_owned(),
                    user_id: Some(user_id.clone()),
                    data: json!({ "sessionId": session.id().as_str(), "reason": "sign_out" }),
                },
            )
            .await?;
    }
    tx.commit().await.map_err(StoreError::from)?;
    let mut response = see_other(&step_path(issuer, "/login", None));
    response
        .headers_mut()
        .append(SET_COOKIE, session_cookie(issuer, "", Some(Duration::ZERO)));
    Ok(response)
}
