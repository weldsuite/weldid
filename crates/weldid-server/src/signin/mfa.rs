//! `P/mfa`: where `finish` sends a session that needs a second factor (to
//! prove one, or to set one up). Second factors arrive in phase 2 (TOTP,
//! passkeys, recovery codes); until then this page says that the account
//! needs two-step verification and that it isn't available yet. The staff
//! issuer requires MFA, so staff can't finish signing in before phase 2.

use axum::extract::{RawQuery, State};
use axum::response::Response;
use http::StatusCode;
use serde::Deserialize;
use weldid_store::auth_requests::AuthRequest;
use weldid_ui::{ErrorAction, ErrorPage, Page};

use super::complete::{LOGIN_PATH, redirect_to_step};
use super::{load_auth_request, show, step_path};
use crate::error::AppError;
use crate::middleware::csrf::CsrfForm;
use crate::middleware::locale::query_param;
use crate::middleware::session::BrowserSession;
use crate::render::RequestCtx;
use crate::state::AppState;

/// A form whose fields don't matter (only its CSRF token is checked).
#[derive(Debug, Deserialize)]
pub struct NoFields {}

fn unavailable(
    state: &AppState,
    ctx: &RequestCtx,
    session: &BrowserSession,
    ar: Option<&AuthRequest>,
) -> Response {
    if !session.is_signed_in() {
        return redirect_to_step(session.issuer, LOGIN_PATH, ar.map(|ar| &ar.id));
    }
    show(
        state,
        ctx,
        session,
        ar,
        StatusCode::FORBIDDEN,
        Page::Error(ErrorPage {
            title: "error.mfa_unavailable.title".to_owned(),
            message: "error.mfa_unavailable.message".to_owned(),
            action: Some(ErrorAction {
                href: step_path(session.issuer, "/logout", None),
                label: "account.sign_out".to_owned(),
            }),
            request_id: None,
        }),
    )
}

/// `GET P/mfa`.
pub async fn page(
    State(state): State<AppState>,
    ctx: RequestCtx,
    session: BrowserSession,
    RawQuery(query): RawQuery,
) -> Result<Response, AppError> {
    let ar = load_auth_request(
        &state,
        &session,
        query_param(query.as_deref(), "ar").as_deref(),
    )
    .await?;
    Ok(unavailable(&state, &ctx, &session, ar.as_ref()))
}

/// `POST P/mfa`: no second factor can be proven yet; the same page.
pub async fn submit(
    State(state): State<AppState>,
    ctx: RequestCtx,
    session: BrowserSession,
    CsrfForm(_): CsrfForm<NoFields>,
) -> Result<Response, AppError> {
    Ok(unavailable(&state, &ctx, &session, None))
}
