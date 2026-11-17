//! `P/account/password`: set or change the password. Needs the current
//! password, or a factor proven in the last 10 minutes; a stale session
//! without the current password is sent through sign-in again (rule 3).
//! A change signs out every other session of the account.

use axum::extract::State;
use axum::response::Response;
use http::StatusCode;
use serde::Deserialize;
use serde_json::json;
use weldid_core::factor::FactorKind;
use weldid_mail::AuthEmail;
use weldid_store::StoreError;
use weldid_ui::{AccountPassword, Errors, Page};

use super::{require_recent, session_revoked_event, show};
use crate::audit::Audit;
use crate::error::AppError;
use crate::middleware::csrf::CsrfForm;
use crate::middleware::session::{SignedIn, add_factor};
use crate::render::RequestCtx;
use crate::signin::{
    email_locale, is_rate_limited, limit_credential_check, password_error, record_failure,
    send_email,
};
use crate::state::AppState;

/// The password form.
#[derive(Deserialize)]
pub struct PasswordForm {
    #[serde(default)]
    pub current_password: String,
    #[serde(default)]
    pub new_password: String,
}

impl std::fmt::Debug for PasswordForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordForm").finish_non_exhaustive()
    }
}

fn password_page(
    state: &AppState,
    ctx: &RequestCtx,
    signed_in: &SignedIn,
    has_password: bool,
    status: StatusCode,
    notice: Option<&str>,
    errors: Errors,
) -> Response {
    show(
        state,
        ctx,
        signed_in,
        status,
        Page::AccountPassword(AccountPassword {
            has_password,
            password_min_length: u32::try_from(
                state.policy(signed_in.session.issuer).password_min_length,
            )
            .unwrap_or(u32::MAX),
            notice: notice.map(str::to_owned),
            errors,
        }),
    )
}

/// `GET P/account/password`.
pub async fn page(State(state): State<AppState>, ctx: RequestCtx, signed_in: SignedIn) -> Response {
    let has_password = signed_in.user.password_hash.is_some();
    password_page(
        &state,
        &ctx,
        &signed_in,
        has_password,
        StatusCode::OK,
        None,
        Errors::none(),
    )
}

/// `POST P/account/password`.
pub async fn change(
    State(state): State<AppState>,
    ctx: RequestCtx,
    signed_in: SignedIn,
    CsrfForm(form): CsrfForm<PasswordForm>,
) -> Result<Response, AppError> {
    let issuer = signed_in.session.issuer;
    let user = &signed_in.user;
    let has_password = user.password_hash.is_some();
    let page = |status, errors| {
        password_page(&state, &ctx, &signed_in, has_password, status, None, errors)
    };

    // Proof: the current password, else a recent factor.
    let proven_now = has_password && !form.current_password.is_empty();
    if proven_now {
        let counted =
            match limit_credential_check(&state, issuer, &ctx, &user.email_normalized).await {
                Ok(counted) => counted,
                Err(error) if is_rate_limited(&error) => {
                    return Ok(page(
                        StatusCode::TOO_MANY_REQUESTS,
                        Errors::form("err.rate_limited"),
                    ));
                }
                Err(error) => return Err(error),
            };
        if !state
            .verify_password(&form.current_password, user.password_hash.as_deref())
            .await
        {
            record_failure(&state, issuer, &ctx, Some(user), "password").await?;
            return Ok(page(
                StatusCode::BAD_REQUEST,
                Errors::field("current_password", "err.current_password"),
            ));
        }
        counted.passed(&state).await;
    } else if let Some(redirect) = require_recent(&state, &signed_in).await? {
        return Ok(redirect);
    }

    if form.new_password.is_empty() {
        return Ok(page(
            StatusCode::BAD_REQUEST,
            Errors::field("new_password", "err.password_required"),
        ));
    }
    let context: Vec<&str> = [
        Some(user.email.as_str()),
        user.given_name.as_deref(),
        user.family_name.as_deref(),
    ]
    .into_iter()
    .flatten()
    .collect();
    if let Err(problem) = state
        .policy(issuer)
        .password_policy()
        .check(&form.new_password, &context)
    {
        return Ok(page(
            StatusCode::BAD_REQUEST,
            Errors::field("new_password", password_error(problem)),
        ));
    }

    let hash = state.hash_password(&form.new_password).await?;
    let now = state.now();
    store_password(&state, &ctx, &signed_in, &hash).await?;
    if proven_now {
        add_factor(&state, &signed_in.session, FactorKind::Password).await?;
    }
    send_email(
        &state,
        &user.email,
        AuthEmail::PasswordChanged { when: now },
        email_locale(Some(user), &ctx),
    );
    Ok(password_page(
        &state,
        &ctx,
        &signed_in,
        true,
        StatusCode::OK,
        Some(if has_password {
            "notice.password_changed"
        } else {
            "notice.password_set"
        }),
        Errors::none(),
    ))
}

/// In one transaction: the new password, every other session (and their
/// refresh tokens) revoked, the audit and outbox events.
async fn store_password(
    state: &AppState,
    ctx: &RequestCtx,
    signed_in: &SignedIn,
    hash: &str,
) -> Result<(), AppError> {
    let issuer = signed_in.session.issuer;
    let user = &signed_in.user;
    let now = state.now();
    let store = &state.store;
    let current = signed_in.session.id();
    let mut tx = store.begin().await?;
    if !store
        .set_user_password(&mut *tx, issuer, &user.id, Some(hash), now)
        .await?
    {
        return Err(crate::signin::expired(issuer));
    }
    let revoked = store
        .revoke_user_sessions(&mut *tx, issuer, &user.id, Some(current), now)
        .await?;
    store
        .append_audit_event(
            &mut *tx,
            issuer,
            &Audit::new("password_changed", now, Some(ctx))
                .user(&user.id)
                .session(current)
                .data(json!({ "sessionsRevoked": revoked.len() }))
                .into_event(),
        )
        .await?;
    for id in &revoked {
        store
            .append_outbox_event(
                &mut *tx,
                issuer,
                &session_revoked_event(&user.id, id, "password_changed", now),
            )
            .await?;
    }
    tx.commit().await.map_err(StoreError::from)?;
    Ok(())
}
