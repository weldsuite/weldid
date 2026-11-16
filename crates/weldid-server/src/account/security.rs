//! `P/account/security`: the account's recent security activity, from the
//! audit log. Only kinds meant for people are shown (each has its own
//! message, `event.*`); operator evidence stays out.

use axum::extract::State;
use axum::response::Response;
use http::StatusCode;
use time::Duration;
use weldid_ui::{AccountSecurity, Page, SecurityEvent};

use super::device::Device;
use super::show;
use crate::error::AppError;
use crate::middleware::session::SignedIn;
use crate::render::RequestCtx;
use crate::state::AppState;

/// The audit kinds the page shows (`weldid_ui::SecurityEvent::kind`).
pub const SHOWN_KINDS: [&str; 19] = [
    "consent_given",
    "app_disconnected",
    "identity_linked",
    "identity_unlinked",
    "sign_in",
    "sign_in_failed",
    "sign_out",
    "password_changed",
    "password_reset",
    "email_changed",
    "email_verified",
    "session_revoked",
    "sessions_revoked",
    "profile_updated",
    "account_created",
    "locked_out",
    "second_factor_added",
    "second_factor_removed",
    "recovery_code_used",
];
/// How far back the page looks.
pub const WINDOW: Duration = Duration::days(90);
/// The most events shown.
pub const MAX_EVENTS: i64 = 50;

/// `GET P/account/security`.
pub async fn activity(
    State(state): State<AppState>,
    ctx: RequestCtx,
    signed_in: SignedIn,
) -> Result<Response, AppError> {
    let now = state.now();
    let events = state
        .store
        .list_audit_events_for_user_of_kinds(
            signed_in.session.issuer,
            &signed_in.user.id,
            &SHOWN_KINDS,
            now - WINDOW,
            MAX_EVENTS,
        )
        .await?
        .into_iter()
        .map(|event| {
            let device = Device::parse(event.user_agent.as_deref());
            SecurityEvent {
                kind: event.kind,
                at: event.at.unix_timestamp(),
                ip: event.ip,
                browser: device.browser.map(str::to_owned),
                os: device.os.map(str::to_owned),
            }
        })
        .collect();
    Ok(show(
        &state,
        &ctx,
        &signed_in,
        StatusCode::OK,
        Page::AccountSecurity(AccountSecurity {
            now: now.unix_timestamp(),
            events,
        }),
    ))
}
