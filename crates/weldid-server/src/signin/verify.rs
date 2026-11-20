//! `P/verify`: the code that proves an address (rule 14: `email_verified`
//! is set only by a code sent to that address).
//!
//! Two flows end here: a new account's `sign_up` flow (the browser is
//! anonymous; a matching code signs it in), and the `verify_email` flow of
//! a signed-in account whose address isn't verified yet ([`page`], where
//! `finish` sends it), whose code is emailed to the account's address.

use axum::extract::{RawQuery, State};
use axum::response::Response;
use http::StatusCode;
use weldid_core::factor::FactorKind;
use weldid_core::ids::AuthRequestId;
use weldid_mail::AuthEmail;
use weldid_store::codes::CodeCheck;
use weldid_store::flows::{Flow, FlowKind};
use weldid_store::users::User;
use weldid_ui::{Errors, Page, VerifyEmail};

use super::complete::{LOGIN_PATH, finish, redirect_to_step};
use super::login::{CodeForm, FlowForm};
use super::{
    FlowSpec, Step, check_code, code_errors, code_minutes, consume, create_flow, email_locale,
    is_active, is_rate_limited, limit_code_check, limit_code_send, load_auth_request, load_step,
    mark_verified, purpose, record_failure, send_email, show, sign_in, store_code,
    store_decoy_code,
};
use crate::error::AppError;
use crate::middleware::csrf::CsrfForm;
use crate::middleware::locale::query_param;
use crate::middleware::session::{BrowserSession, add_factor};
use crate::render::RequestCtx;
use crate::state::AppState;

const KINDS: [FlowKind; 2] = [FlowKind::SignUp, FlowKind::VerifyEmail];

fn verify_page(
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
        Page::VerifyEmail(VerifyEmail {
            flow: step.flow.id.to_string(),
            email: step.email_display(),
            notice: notice.map(str::to_owned),
            errors,
        }),
    )
}

/// `GET P/verify`: for a signed-in account whose address isn't verified
/// (where `finish` sends it). Emails a code to the account's address, once
/// per session: a reload shows the same flow without another email.
pub async fn page(
    State(state): State<AppState>,
    ctx: RequestCtx,
    session: BrowserSession,
    RawQuery(query): RawQuery,
) -> Result<Response, AppError> {
    let issuer = session.issuer;
    let ar = load_auth_request(
        &state,
        &session,
        query_param(query.as_deref(), "ar").as_deref(),
    )
    .await?;
    let ar_id = ar.as_ref().map(|ar| &ar.id);
    let user = match session.user_id() {
        Some(id) => state
            .store
            .find_user_by_id(issuer, id)
            .await?
            .filter(is_active),
        None => None,
    };
    let Some(user) = user else {
        return Ok(redirect_to_step(issuer, LOGIN_PATH, ar_id));
    };
    if user.email_verified_at.is_some() {
        // Verified meanwhile (another tab): carry on. `finish` never sends a
        // verified account back here, so this can't loop.
        return Ok(finish(&state, issuer, &session, ar.as_ref()).await);
    }

    if let Some(flow) = pending_verification(&state, &session, &user, ar_id).await? {
        let step = Step {
            flow,
            auth_request: ar,
        };
        return Ok(verify_page(
            &state,
            &ctx,
            &session,
            &step,
            StatusCode::OK,
            None,
            Errors::none(),
        ));
    }

    let flow = create_flow(
        &state,
        &session,
        &FlowSpec {
            kind: FlowKind::VerifyEmail,
            auth_request: ar.as_ref(),
            email_display: &user.email,
            email_normalized: &user.email_normalized,
            user: Some(&user),
        },
    )
    .await?;
    let step = Step {
        flow,
        auth_request: ar,
    };
    if let Err(error) = limit_code_send(&state, issuer, &user.email_normalized).await {
        if is_rate_limited(&error) {
            return Ok(verify_page(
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
    let code = store_code(&state, issuer, &step.flow, purpose::VERIFY_EMAIL).await?;
    send_email(
        &state,
        &user.email,
        AuthEmail::VerifyEmail {
            code,
            minutes: code_minutes(),
        },
        email_locale(Some(&user), &ctx),
    );
    Ok(verify_page(
        &state,
        &ctx,
        &session,
        &step,
        StatusCode::OK,
        None,
        Errors::none(),
    ))
}

/// This session's `verify_email` flow for the user's current address and
/// this auth request that still has a usable code (a reload of `P/verify`
/// shows it again rather than sending another email).
async fn pending_verification(
    state: &AppState,
    session: &BrowserSession,
    user: &User,
    ar_id: Option<&AuthRequestId>,
) -> Result<Option<Flow>, AppError> {
    let issuer = session.issuer;
    let now = state.now();
    let pending = state
        .store
        .find_latest_active_flow(
            issuer,
            session.id(),
            FlowKind::VerifyEmail,
            Some(&user.id),
            now,
        )
        .await?
        .filter(|flow| {
            flow.email_normalized.as_deref() == Some(user.email_normalized.as_str())
                && flow.auth_request_id.as_ref() == ar_id
        });
    let Some(flow) = pending else {
        return Ok(None);
    };
    let usable = state
        .store
        .has_usable_code(issuer, &flow.id, purpose::VERIFY_EMAIL, now)
        .await?;
    Ok(usable.then_some(flow))
}

/// `POST P/verify`: a matching code marks the address verified, then signs
/// a new account in (or adds the email code to the signed-in session) and
/// finishes.
pub async fn submit(
    State(state): State<AppState>,
    ctx: RequestCtx,
    session: BrowserSession,
    CsrfForm(form): CsrfForm<CodeForm>,
) -> Result<Response, AppError> {
    let issuer = session.issuer;
    let step = load_step(&state, &session, &form.flow, &KINDS).await?;
    let page = |status, errors| verify_page(&state, &ctx, &session, &step, status, None, errors);
    if weldid_core::codes::normalize_input(&form.code).is_empty() {
        return Ok(page(StatusCode::BAD_REQUEST, code_errors(None)));
    }
    let counted = match limit_code_check(
        &state,
        issuer,
        &ctx,
        step.email_normalized(),
        &step.flow,
        purpose::VERIFY_EMAIL,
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
        purpose::VERIFY_EMAIL,
        &form.code,
    )
    .await?;
    if check != Some(CodeCheck::Ok) {
        record_failure(&state, issuer, &ctx, None, "verify_email").await?;
        return Ok(page(StatusCode::BAD_REQUEST, code_errors(check)));
    }
    counted.passed(&state).await;
    let user = match &step.flow.user_id {
        Some(id) => state
            .store
            .find_user_by_id(issuer, id)
            .await?
            .filter(is_active),
        None => None,
    };
    let Some(user) = user else {
        return Err(super::expired(issuer));
    };
    mark_verified(&state, &ctx, &user, step.email_normalized(), state.now()).await?;
    if session.user_id() == Some(&user.id) {
        consume(&state, &session, &step.flow).await?;
        let updated = add_factor(&state, &session, FactorKind::EmailCode).await?;
        return Ok(finish(&state, issuer, &updated, step.auth_request.as_ref()).await);
    }
    let (_, response) =
        sign_in(&state, &ctx, &session, &step, &user, FactorKind::EmailCode).await?;
    Ok(response)
}

/// `POST P/verify/resend`: a new code to the flow's address (a decoy for a
/// sign-up of an address that already had an account).
pub async fn resend(
    State(state): State<AppState>,
    ctx: RequestCtx,
    session: BrowserSession,
    CsrfForm(form): CsrfForm<FlowForm>,
) -> Result<Response, AppError> {
    let issuer = session.issuer;
    let step = load_step(&state, &session, &form.flow, &KINDS).await?;
    if let Err(error) = limit_code_send(&state, issuer, step.email_normalized()).await {
        if is_rate_limited(&error) {
            return Ok(verify_page(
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
    let user = match &step.flow.user_id {
        Some(id) => state
            .store
            .find_user_by_id(issuer, id)
            .await?
            .filter(|user| is_active(user) && user.email_normalized == step.email_normalized()),
        None => None,
    };
    match user {
        Some(user) => {
            let code = store_code(&state, issuer, &step.flow, purpose::VERIFY_EMAIL).await?;
            send_email(
                &state,
                &user.email,
                AuthEmail::VerifyEmail {
                    code,
                    minutes: code_minutes(),
                },
                email_locale(Some(&user), &ctx),
            );
        }
        None => store_decoy_code(&state, issuer, &step.flow, purpose::VERIFY_EMAIL).await?,
    }
    Ok(verify_page(
        &state,
        &ctx,
        &session,
        &step,
        StatusCode::OK,
        Some("notice.code_sent"),
        Errors::none(),
    ))
}
