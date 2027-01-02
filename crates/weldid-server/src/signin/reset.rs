//! `P/forgot` and `P/reset`: a new password by emailed code. Rules 4, 15
//! and 16.
//!
//! `P/forgot` answers the same for every address (a decoy code when there
//! is no active account). `P/reset` checks the new password before the
//! code, so a refused password doesn't burn an attempt; the password is
//! checked against the address only (checking it against the account's
//! name would tell whether the account exists). A reset revokes every
//! session and refresh token of the account, and signs this browser in on
//! a fresh session.

use axum::extract::{RawQuery, State};
use axum::response::Response;
use http::StatusCode;
use serde::Deserialize;
use serde_json::json;
use weldid_core::crypto::{hash_token, new_token};
use weldid_core::email::NormalizedEmail;
use weldid_core::factor::FactorKind;
use weldid_core::ids::SessionId;
use weldid_mail::AuthEmail;
use weldid_store::StoreError;
use weldid_store::codes::CodeCheck;
use weldid_store::flows::FlowKind;
use weldid_store::outbox::NewOutboxEvent;
use weldid_store::sessions::NewSession;
use weldid_store::users::User;
use weldid_ui::{Errors, Forgot, Page, Reset};

use super::login::FlowForm;
use super::new_address;
use super::{
    FlowSpec, Step, active_user_by_email, after_bind, check_code, code_errors, code_minutes,
    consume, create_flow, email_error, email_locale, expired, is_rate_limited, limit_code_check,
    limit_code_send, load_auth_request, load_step, mark_verified, password_error, purpose,
    record_failure, send_email, show, step_path, store_code, store_decoy_code,
};
use crate::audit::Audit;
use crate::error::AppError;
use crate::middleware::accounts;
use crate::middleware::csrf::CsrfForm;
use crate::middleware::locale::query_param;
use crate::middleware::session::{ANONYMOUS_SESSION_LIFETIME, BrowserSession, bind_user};
use crate::oidc::complete::see_other;
use crate::render::RequestCtx;
use crate::state::AppState;

/// The forgot-password form.
#[derive(Debug, Deserialize)]
pub struct ForgotForm {
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub ar: Option<String>,
}

/// The reset form.
#[derive(Deserialize)]
pub struct ResetForm {
    #[serde(default)]
    pub flow: String,
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub password: String,
}

impl std::fmt::Debug for ResetForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResetForm")
            .field("flow", &self.flow)
            .finish_non_exhaustive()
    }
}

fn forgot_view(email: String, recovery: bool, errors: Errors) -> Page {
    Page::Forgot(Forgot {
        email,
        recovery,
        errors,
    })
}

fn reset_page(
    state: &AppState,
    ctx: &RequestCtx,
    session: &BrowserSession,
    step: &Step,
    status: StatusCode,
    notice: Option<&str>,
    errors: Errors,
) -> Response {
    show(
        state,
        ctx,
        session,
        step.auth_request.as_ref(),
        status,
        Page::Reset(Reset {
            flow: step.flow.id.to_string(),
            email: step.email_display(),
            password_min_length: u32::try_from(state.policy(session.issuer).password_min_length)
                .unwrap_or(u32::MAX),
            notice: notice.map(str::to_owned),
            errors,
        }),
    )
}

/// `GET P/forgot`.
pub async fn forgot_page(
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
    Ok(show(
        &state,
        &ctx,
        &session,
        ar.as_ref(),
        StatusCode::OK,
        forgot_view(
            String::new(),
            new_address::offered(&state, session.issuer).is_some(),
            Errors::none(),
        ),
    ))
}

/// `POST P/forgot`: starts a `reset_password` flow; a code goes out only
/// when the address has an active account. The reset page follows either
/// way.
pub async fn forgot(
    State(state): State<AppState>,
    ctx: RequestCtx,
    session: BrowserSession,
    CsrfForm(form): CsrfForm<ForgotForm>,
) -> Result<Response, AppError> {
    let issuer = session.issuer;
    let ar = load_auth_request(&state, &session, form.ar.as_deref()).await?;
    let recovery = new_address::offered(&state, issuer);
    let typed: String = form.email.trim().chars().take(254).collect();
    let email = match NormalizedEmail::parse(&form.email) {
        Ok(email) => email,
        Err(problem) => {
            return Ok(show(
                &state,
                &ctx,
                &session,
                ar.as_ref(),
                StatusCode::BAD_REQUEST,
                forgot_view(
                    typed,
                    recovery.is_some(),
                    Errors::field("email", email_error(problem)),
                ),
            ));
        }
    };
    // The mailbox of an address of the install's own opens with this very
    // password: the recovery code, not one sent there.
    if recovery.is_some_and(|api| api.covers(&email.normalized)) {
        return Ok(new_address::recover_view(
            &state,
            &ctx,
            &session,
            ar.as_ref(),
            &typed,
        ));
    }
    // An address that must sign in through SSO has no password to reset
    // here: the SSO page, and no code.
    if let Some(sso) = crate::sso::signin::route_page(
        &state,
        &ctx,
        &session,
        ar.as_ref(),
        &email,
        true,
        StatusCode::OK,
    )
    .await?
    {
        return Ok(sso);
    }
    if let Err(error) = limit_code_send(&state, issuer, &email.normalized).await {
        if is_rate_limited(&error) {
            return Ok(show(
                &state,
                &ctx,
                &session,
                ar.as_ref(),
                StatusCode::TOO_MANY_REQUESTS,
                forgot_view(typed, recovery.is_some(), Errors::form("err.rate_limited")),
            ));
        }
        return Err(error);
    }
    let flow = create_flow(
        &state,
        &session,
        &FlowSpec {
            kind: FlowKind::ResetPassword,
            auth_request: ar.as_ref(),
            email_display: &email.display,
            email_normalized: &email.normalized,
            user: None,
        },
    )
    .await?;
    match active_user_by_email(&state, issuer, &email.normalized).await? {
        Some(user) => {
            let code = store_code(&state, issuer, &flow, purpose::RESET_PASSWORD).await?;
            send_email(
                &state,
                &user.email,
                AuthEmail::PasswordReset {
                    code,
                    minutes: code_minutes(),
                },
                email_locale(Some(&user), &ctx),
            );
        }
        None => store_decoy_code(&state, issuer, &flow, purpose::RESET_PASSWORD).await?,
    }
    let step = Step {
        flow,
        auth_request: ar,
    };
    Ok(reset_page(
        &state,
        &ctx,
        &session,
        &step,
        StatusCode::OK,
        None,
        Errors::none(),
    ))
}

/// `GET P/reset?flow=…`: the reset page of a flow of this session (without
/// one: to `P/forgot`).
pub async fn page(
    State(state): State<AppState>,
    ctx: RequestCtx,
    session: BrowserSession,
    RawQuery(query): RawQuery,
) -> Result<Response, AppError> {
    let Some(flow) = query_param(query.as_deref(), "flow") else {
        return Ok(see_other(&step_path(session.issuer, "/forgot", None)));
    };
    let step = load_step(&state, &session, &flow, &[FlowKind::ResetPassword]).await?;
    Ok(reset_page(
        &state,
        &ctx,
        &session,
        &step,
        StatusCode::OK,
        None,
        Errors::none(),
    ))
}

/// `POST P/reset`.
pub async fn submit(
    State(state): State<AppState>,
    ctx: RequestCtx,
    session: BrowserSession,
    CsrfForm(form): CsrfForm<ResetForm>,
) -> Result<Response, AppError> {
    let issuer = session.issuer;
    let step = load_step(&state, &session, &form.flow, &[FlowKind::ResetPassword]).await?;
    if let Some(sso) = crate::sso::signin::enforced_page(&state, &ctx, &session, &step).await? {
        return Ok(sso);
    }
    let page = |status, errors| reset_page(&state, &ctx, &session, &step, status, None, errors);

    // The password first: a refused one costs no code attempt.
    if form.password.is_empty() {
        return Ok(page(
            StatusCode::BAD_REQUEST,
            Errors::field("password", "err.password_required"),
        ));
    }
    let email_display = step.email_display();
    if let Err(problem) = state
        .policy(issuer)
        .password_policy()
        .check(&form.password, &[email_display.as_str()])
    {
        return Ok(page(
            StatusCode::BAD_REQUEST,
            Errors::field("password", password_error(problem)),
        ));
    }
    if weldid_core::codes::normalize_input(&form.code).is_empty() {
        return Ok(page(StatusCode::BAD_REQUEST, code_errors(None)));
    }
    let counted = match limit_code_check(
        &state,
        issuer,
        &ctx,
        step.email_normalized(),
        &step.flow,
        purpose::RESET_PASSWORD,
    )
    .await
    {
        Ok(counted) => counted,
        Err(error) if is_rate_limited(&error) => {
            return Ok(page(
                StatusCode::TOO_MANY_REQUESTS,
                Errors::form("err.rate_limited"),
            ));
        }
        Err(error) => return Err(error),
    };
    let check = check_code(
        &state,
        issuer,
        &step.flow,
        purpose::RESET_PASSWORD,
        &form.code,
    )
    .await?;
    if check != Some(CodeCheck::Ok) {
        record_failure(&state, issuer, &ctx, None, "reset_password").await?;
        return Ok(page(StatusCode::BAD_REQUEST, code_errors(check)));
    }
    counted.passed(&state).await;
    let Some(user) = active_user_by_email(&state, issuer, step.email_normalized()).await? else {
        return Err(expired(issuer));
    };
    consume(&state, &session, &step.flow).await?;
    let password_hash = state.hash_password(&form.password).await?;
    let now = state.now();
    let fresh = replace_password(&state, &ctx, &session, &user, &password_hash).await?;

    // The code went to the address: it is proven.
    mark_verified(&state, &ctx, &user, step.email_normalized(), now).await?;
    send_email(
        &state,
        &user.email,
        AuthEmail::PasswordChanged { when: now },
        email_locale(Some(&user), &ctx),
    );
    let bound = bind_user(&state, &fresh, &user, FactorKind::EmailCode).await?;
    after_bind(
        &state,
        &ctx,
        &bound,
        &user,
        FactorKind::EmailCode,
        step.auth_request_id(),
    )
    .await
}

/// In one transaction: the new password, every session and refresh token
/// of the account revoked, this browser's session replaced by a fresh one
/// (its pending sign-in moves along; another account's is set aside when
/// the browser is choosing an account), the audit and outbox events.
/// Returns the fresh (anonymous) session.
pub(super) async fn replace_password(
    state: &AppState,
    ctx: &RequestCtx,
    session: &BrowserSession,
    user: &User,
    password_hash: &str,
) -> Result<BrowserSession, AppError> {
    let issuer = session.issuer;
    let now = state.now();
    let store = &state.store;
    let keep = accounts::keeps_account(state, session, &user.id).await?;
    let mut tx = store.begin().await?;
    if !store
        .set_user_password(&mut *tx, issuer, &user.id, Some(password_hash), now)
        .await?
    {
        return Err(expired(issuer));
    }
    let mut revoked = store
        .revoke_user_sessions(&mut *tx, issuer, &user.id, None, now)
        .await?;
    let mut revoked_others: Vec<(weldid_core::ids::UserId, SessionId)> = Vec::new();
    if !keep
        && !revoked.contains(session.id())
        && store
            .revoke_session(&mut *tx, issuer, session.id(), now)
            .await?
    {
        match session.user_id() {
            Some(other) if *other != user.id => {
                revoked_others.push((other.clone(), session.id().clone()));
            }
            Some(_) => revoked.push(session.id().clone()),
            None => {}
        }
    }
    let fresh = store
        .create_session(
            &mut *tx,
            issuer,
            &NewSession {
                id: SessionId::generate(),
                // Replaced when the session is bound below.
                token_hash: hash_token(&new_token()),
                csrf_token: new_token(),
                idle_expires_at: now + ANONYMOUS_SESSION_LIFETIME,
                absolute_expires_at: now + ANONYMOUS_SESSION_LIFETIME,
                ip: ctx.ip.map(|ip| ip.to_string()),
                user_agent: ctx.user_agent.clone(),
            },
            now,
        )
        .await?;
    store
        .move_pending_auth_requests(&mut *tx, issuer, session.id(), &fresh.id, now)
        .await?;
    store
        .append_audit_event(
            &mut *tx,
            issuer,
            &Audit::new("password_reset", now, Some(ctx))
                .user(&user.id)
                .data(json!({ "sessionsRevoked": revoked.len() }))
                .into_event(),
        )
        .await?;
    let revoked_events = revoked
        .iter()
        .map(|id| (user.id.clone(), id.clone()))
        .chain(revoked_others);
    for (user_id, session_id) in revoked_events {
        store
            .append_outbox_event(
                &mut *tx,
                issuer,
                &NewOutboxEvent {
                    at: now,
                    kind: "session.revoked".to_owned(),
                    user_id: Some(user_id),
                    data: json!({ "sessionId": session_id.as_str(), "reason": "password_reset" }),
                },
            )
            .await?;
    }
    tx.commit().await.map_err(StoreError::from)?;
    Ok(session.replaced_by(fresh, keep))
}

/// `POST P/reset/resend`.
pub async fn resend(
    State(state): State<AppState>,
    ctx: RequestCtx,
    session: BrowserSession,
    CsrfForm(form): CsrfForm<FlowForm>,
) -> Result<Response, AppError> {
    let issuer = session.issuer;
    let step = load_step(&state, &session, &form.flow, &[FlowKind::ResetPassword]).await?;
    if let Some(sso) = crate::sso::signin::enforced_page(&state, &ctx, &session, &step).await? {
        return Ok(sso);
    }
    if let Err(error) = limit_code_send(&state, issuer, step.email_normalized()).await {
        if is_rate_limited(&error) {
            return Ok(reset_page(
                &state,
                &ctx,
                &session,
                &step,
                StatusCode::TOO_MANY_REQUESTS,
                None,
                Errors::form("err.rate_limited"),
            ));
        }
        return Err(error);
    }
    match active_user_by_email(&state, issuer, step.email_normalized()).await? {
        Some(user) => {
            let code = store_code(&state, issuer, &step.flow, purpose::RESET_PASSWORD).await?;
            send_email(
                &state,
                &user.email,
                AuthEmail::PasswordReset {
                    code,
                    minutes: code_minutes(),
                },
                email_locale(Some(&user), &ctx),
            );
        }
        None => store_decoy_code(&state, issuer, &step.flow, purpose::RESET_PASSWORD).await?,
    }
    Ok(reset_page(
        &state,
        &ctx,
        &session,
        &step,
        StatusCode::OK,
        Some("notice.code_sent"),
        Errors::none(),
    ))
}
