//! The account pages of one issuer, under its prefix `P`. See
//! ARCHITECTURE.md ("Sign-in UI", `P/account`) and rules 3, 13 and 14.
//!
//! Every handler takes [`SignedIn`]: the session passes the assessment on
//! every request (never cached), and everything shown or changed is the
//! signed-in user's, taken from the session, never from the request.
//! Sensitive actions (email, password, signing out other sessions) also
//! need a factor proven in the last 10 minutes ([`require_recent`]); a
//! stale session is sent through sign-in again, and lands back on
//! `P/account`.
//!
//! | Route | Module |
//! |---|---|
//! | `P/account`, `P/account/profile` | [`profile`] |
//! | `P/account/email`, `P/account/email/verify`, `P/account/email/resend` | [`email`] |
//! | `P/account/password` | [`password`] |
//! | `P/account/sessions`, `…/revoke`, `…/revoke-others` | [`sessions`] |
//! | `P/account/security` | [`security`] |
//! | `P/account/linked`, `…/unlink` | [`linked`] |
//! | `P/account/apps`, `…/revoke` | [`apps`] |
//! | `P/account/two-step`, `…/totp…`, `…/passkey…`, `…/recovery-codes` | [`two_step`] |

pub mod apps;
pub mod device;
pub mod email;
pub mod linked;
pub mod password;
pub mod profile;
pub mod security;
pub mod sessions;
pub mod two_step;

use axum::Router;
use axum::response::Response;
use axum::routing::{get, post};
use http::StatusCode;
use serde_json::{Value, json};
use time::OffsetDateTime;
use weldid_core::assessment::{Assessment, Requirement};
use weldid_core::avatar::Avatar;
use weldid_core::ids::{SessionId, UserId};
use weldid_store::outbox::NewOutboxEvent;
use weldid_ui::Page;

use crate::error::AppError;
use crate::middleware::session::SignedIn;
use crate::render::{PageCtx, RequestCtx, render_page};
use crate::signin::complete::reauth_step;
use crate::state::AppState;

/// The issuer's account routes (the router carries the issuer).
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/account", get(profile::overview))
        .route("/account/profile", post(profile::update))
        .route("/account/email", post(email::start))
        .route("/account/email/verify", post(email::verify))
        .route("/account/email/resend", post(email::resend))
        .route(
            "/account/password",
            get(password::page).post(password::change),
        )
        .route("/account/sessions", get(sessions::list))
        .route("/account/sessions/revoke", post(sessions::revoke))
        .route(
            "/account/sessions/revoke-others",
            post(sessions::revoke_others),
        )
        .route("/account/security", get(security::activity))
        .route("/account/apps", get(apps::page))
        .route("/account/apps/revoke", post(apps::revoke))
        .route("/account/two-step", get(two_step::page))
        .route("/account/two-step/totp", post(two_step::totp_start))
        .route(
            "/account/two-step/totp/confirm",
            post(two_step::totp_confirm),
        )
        .route("/account/two-step/totp/remove", post(two_step::totp_remove))
        .route(
            "/account/two-step/passkey/options",
            post(two_step::passkey_options),
        )
        .route("/account/two-step/passkey", post(two_step::passkey_add))
        .route(
            "/account/two-step/passkey/rename",
            post(two_step::passkey_rename),
        )
        .route(
            "/account/two-step/passkey/remove",
            post(two_step::passkey_remove),
        )
        .route(
            "/account/two-step/recovery-codes",
            post(two_step::recovery_codes),
        )
}

/// Renders an account page for the signed-in user (the session's CSRF
/// token in the forms; the user's name, email and letter avatar in the
/// account menu, always the letter: a picture of their own is on another
/// host, which the CSP doesn't allow).
pub fn show(
    state: &AppState,
    ctx: &RequestCtx,
    signed_in: &SignedIn,
    status: StatusCode,
    page: Page,
) -> Response {
    let user = &signed_in.user;
    let avatar = Avatar::of(
        user.id.as_str(),
        user.given_name.as_deref(),
        &user.name,
        &user.email,
    )
    .map(|avatar| avatar.path());
    render_page(
        state,
        PageCtx::new(ctx)
            .session(&signed_in.session)
            .user_email(&user.email)
            .user_badge(&user.name, avatar.as_deref())
            .status(status),
        page,
    )
}

/// `None` when the session proved a factor in the last 10 minutes (with
/// MFA, a second factor: the password typed again renews nothing); else
/// where to send the browser (sign in again, then back to `P/account`).
pub async fn require_recent(
    state: &AppState,
    signed_in: &SignedIn,
) -> Result<Option<Response>, AppError> {
    match signed_in
        .assess(state, &Requirement::sensitive_action())
        .await?
    {
        Assessment::Satisfied { .. } => Ok(None),
        other => Ok(Some(reauth_step(signed_in.session.issuer, &other))),
    }
}

/// The `user.updated` / `user.created` / `user.email_changed` outbox event
/// of `user` (its admin API representation, `picture` on `public_url`).
pub fn user_event(
    kind: &str,
    user: &weldid_store::users::User,
    public_url: &str,
    at: OffsetDateTime,
) -> NewOutboxEvent {
    NewOutboxEvent {
        at,
        kind: kind.to_owned(),
        user_id: Some(user.id.clone()),
        data: crate::admin::user_json(user, public_url),
    }
}

/// The `session.revoked` outbox event.
pub fn session_revoked_event(
    user_id: &UserId,
    session_id: &SessionId,
    reason: &str,
    at: OffsetDateTime,
) -> NewOutboxEvent {
    NewOutboxEvent {
        at,
        kind: "session.revoked".to_owned(),
        user_id: Some(user_id.clone()),
        data: json!({ "sessionId": session_id.as_str(), "reason": reason }),
    }
}

/// Audit data naming a session.
pub fn session_data(session_id: &SessionId) -> Value {
    json!({ "sessionId": session_id.as_str() })
}
