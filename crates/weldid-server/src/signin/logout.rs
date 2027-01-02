//! `P/logout`: a confirmation page (GET never signs anyone out), and the
//! POST that revokes this browser's session and its refresh tokens.

use axum::extract::State;
use axum::response::Response;
use http::StatusCode;
use http::header::SET_COOKIE;
use time::Duration;
use weldid_store::StoreError;
use weldid_ui::{LogoutConfirm, Page};

use super::accounts::ACCOUNTS_PATH;
use super::mfa::NoFields;
use super::{show, step_path};
use crate::error::AppError;
use crate::middleware::accounts::{self, Ending};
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
/// it), clears the cookie and goes to `P/login`, or to `P/accounts` while the
/// browser is signed in to other accounts.
pub async fn submit(
    State(state): State<AppState>,
    ctx: RequestCtx,
    session: BrowserSession,
    CsrfForm(_): CsrfForm<NoFields>,
) -> Result<Response, AppError> {
    let issuer = session.issuer;
    let now = state.now();
    let mut tx = state.store.begin().await?;
    accounts::end(
        &state.store,
        &mut tx,
        &session.row,
        &Ending::sign_out(&ctx),
        now,
    )
    .await?;
    tx.commit().await.map_err(StoreError::from)?;
    // Still signed in to another account: choose what to do with it.
    let next = if session.has_others() {
        ACCOUNTS_PATH
    } else {
        "/login"
    };
    let mut response = see_other(&step_path(issuer, next, None));
    response
        .headers_mut()
        .append(SET_COOKIE, session_cookie(issuer, "", Some(Duration::ZERO)));
    Ok(response)
}
