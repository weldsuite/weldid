//! Changing the account's email address (rule 14): the code goes to the
//! **new** address, and only a matching code changes the address (and marks
//! it verified). The old address is told afterwards. Starting a change is a
//! sensitive action (a factor in the last 10 minutes); the code then proves
//! the new address.

use axum::extract::State;
use axum::response::Response;
use http::StatusCode;
use serde::Deserialize;
use serde_json::Value;
use weldid_core::Issuer;
use weldid_core::email::NormalizedEmail;
use weldid_mail::AuthEmail;
use weldid_store::StoreError;
use weldid_store::codes::CodeCheck;
use weldid_store::flows::FlowKind;
use weldid_store::users::User;
use weldid_ui::{AccountEmailVerify, Errors, Page};

use super::profile::overview_page;
use super::{require_recent, show, user_event};
use crate::audit::Audit;
use crate::error::AppError;
use crate::middleware::csrf::CsrfForm;
use crate::middleware::session::SignedIn;
use crate::render::RequestCtx;
use crate::signin::login::{CodeForm, FlowForm};
use crate::signin::{
    FlowSpec, Step, check_code, code_errors, code_minutes, consume, create_flow, email_error,
    email_locale, expired, is_rate_limited, limit_code_send, limit_credential_check, load_step,
    purpose, record_failure, send_email, store_code,
};
use crate::state::AppState;

/// The change-email form.
#[derive(Debug, Deserialize)]
pub struct EmailForm {
    #[serde(default)]
    pub new_email: String,
}

fn verify_page(
    state: &AppState,
    ctx: &RequestCtx,
    signed_in: &SignedIn,
    step: &Step,
    status: StatusCode,
    notice: Option<&str>,
    errors: Errors,
) -> Response {
    show(
        state,
        ctx,
        signed_in,
        status,
        Page::AccountEmailVerify(AccountEmailVerify {
            flow: step.flow.id.to_string(),
            new_email: step.email_display(),
            notice: notice.map(str::to_owned),
            errors,
        }),
    )
}

/// `POST P/account/email`: starts a `change_email` flow and emails a code
/// to the new address. Whether another account has that address is not
/// checked here (it would tell); the change itself refuses it.
pub async fn start(
    State(state): State<AppState>,
    ctx: RequestCtx,
    signed_in: SignedIn,
    CsrfForm(form): CsrfForm<EmailForm>,
) -> Result<Response, AppError> {
    if let Some(redirect) = require_recent(&state, &signed_in).await? {
        return Ok(redirect);
    }
    let issuer = signed_in.session.issuer;
    let user = &signed_in.user;
    let refuse = |status, errors| {
        overview_page(
            &state,
            &ctx,
            &signed_in,
            user,
            status,
            None,
            &form.new_email,
            errors,
        )
    };
    let email = match NormalizedEmail::parse(&form.new_email) {
        Ok(email) => email,
        Err(problem) => {
            return Ok(refuse(
                StatusCode::BAD_REQUEST,
                Errors::field("new_email", email_error(problem)),
            ));
        }
    };
    if email.normalized == user.email_normalized {
        return Ok(refuse(
            StatusCode::BAD_REQUEST,
            Errors::field("new_email", "err.email_same"),
        ));
    }
    if leaves_enforced_sso(&state, issuer, &user.email_normalized, &email.normalized).await? {
        return Ok(refuse(
            StatusCode::FORBIDDEN,
            Errors::field("new_email", "err.email_sso_enforced"),
        ));
    }
    if let Err(error) = limit_code_send(&state, issuer, &email.normalized).await {
        if is_rate_limited(&error) {
            return Ok(refuse(
                StatusCode::TOO_MANY_REQUESTS,
                Errors::form("err.rate_limited"),
            ));
        }
        return Err(error);
    }
    let flow = create_flow(
        &state,
        &signed_in.session,
        &FlowSpec {
            kind: FlowKind::ChangeEmail,
            auth_request: None,
            email_display: &email.display,
            email_normalized: &email.normalized,
            user: Some(user),
        },
    )
    .await?;
    let code = store_code(&state, issuer, &flow, purpose::CHANGE_EMAIL).await?;
    send_email(
        &state,
        &email.display,
        AuthEmail::EmailChangeCode {
            code,
            minutes: code_minutes(),
        },
        email_locale(Some(user), &ctx),
    );
    let step = Step {
        flow,
        auth_request: None,
    };
    Ok(verify_page(
        &state,
        &ctx,
        &signed_in,
        &step,
        StatusCode::OK,
        None,
        Errors::none(),
    ))
}

/// Whether changing the address `from` to `to` takes it away from an SSO
/// connection that enforces SSO for it (rule 2): the person would then sign
/// in with a password or a code, out of reach of the workspace's IdP and of
/// its offboarding. Another address on a domain of the same connection
/// stays with it.
async fn leaves_enforced_sso(
    state: &AppState,
    issuer: Issuer,
    from: &str,
    to: &str,
) -> Result<bool, AppError> {
    let Some(current) = crate::sso::route_for(state, issuer, from).await? else {
        return Ok(false);
    };
    if !current.enforce_sso {
        return Ok(false);
    }
    let next = crate::sso::route_for(state, issuer, to).await?;
    Ok(next.is_none_or(|next| next.id != current.id))
}

/// The signed-in user's `change_email` flow named by a form.
async fn load_change(state: &AppState, signed_in: &SignedIn, flow: &str) -> Result<Step, AppError> {
    let step = load_step(state, &signed_in.session, flow, &[FlowKind::ChangeEmail]).await?;
    if step.flow.user_id.as_ref() != Some(&signed_in.user.id) {
        return Err(expired(signed_in.session.issuer));
    }
    Ok(step)
}

/// `POST P/account/email/verify`: a matching code changes the address (and
/// marks it verified), audited, with `user.email_changed` in the outbox;
/// the old address is told. An address another account took meanwhile gets
/// a generic error.
pub async fn verify(
    State(state): State<AppState>,
    ctx: RequestCtx,
    signed_in: SignedIn,
    CsrfForm(form): CsrfForm<CodeForm>,
) -> Result<Response, AppError> {
    let issuer = signed_in.session.issuer;
    let step = load_change(&state, &signed_in, &form.flow).await?;
    let page = |status, errors| verify_page(&state, &ctx, &signed_in, &step, status, None, errors);
    if weldid_core::codes::normalize_input(&form.code).is_empty() {
        return Ok(page(StatusCode::BAD_REQUEST, code_errors(None)));
    }
    let counted = match limit_credential_check(
        &state,
        issuer,
        &ctx,
        &signed_in.user.email_normalized,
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
        purpose::CHANGE_EMAIL,
        &form.code,
    )
    .await?;
    if check != Some(CodeCheck::Ok) {
        record_failure(&state, issuer, &ctx, Some(&signed_in.user), "change_email").await?;
        return Ok(page(StatusCode::BAD_REQUEST, code_errors(check)));
    }
    counted.passed(&state).await;
    consume(&state, &signed_in.session, &step.flow).await?;
    let old = signed_in.user.clone();
    // Asked again: the connection may have started enforcing since the
    // change began.
    if leaves_enforced_sso(
        &state,
        issuer,
        &old.email_normalized,
        step.email_normalized(),
    )
    .await?
    {
        return Ok(overview_page(
            &state,
            &ctx,
            &signed_in,
            &old,
            StatusCode::FORBIDDEN,
            None,
            "",
            Errors::field("new_email", "err.email_sso_enforced"),
        ));
    }
    let Some(updated) = change_address(&state, &ctx, &signed_in, &step).await? else {
        // Another account has the address by now.
        return Ok(overview_page(
            &state,
            &ctx,
            &signed_in,
            &old,
            StatusCode::CONFLICT,
            None,
            "",
            Errors::form("err.generic"),
        ));
    };
    send_email(
        &state,
        &old.email,
        AuthEmail::EmailChanged {
            new_email: updated.email.clone(),
        },
        email_locale(Some(&old), &ctx),
    );
    Ok(overview_page(
        &state,
        &ctx,
        &signed_in,
        &updated,
        StatusCode::OK,
        Some("notice.email_changed"),
        "",
        Errors::none(),
    ))
}

/// In one transaction: the new address (verified now), the audit event and
/// `user.email_changed` (with `previousEmail`). `None` when another account
/// has the address.
async fn change_address(
    state: &AppState,
    ctx: &RequestCtx,
    signed_in: &SignedIn,
    step: &Step,
) -> Result<Option<User>, AppError> {
    let issuer = signed_in.session.issuer;
    let old = &signed_in.user;
    let now = state.now();
    let store = &state.store;
    let mut tx = store.begin().await?;
    let changed = match store
        .change_user_email(
            &mut *tx,
            issuer,
            &old.id,
            &step.email_display(),
            step.email_normalized(),
            Some(now),
            now,
        )
        .await
    {
        Ok(changed) => changed,
        Err(StoreError::EmailTaken) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let Some(updated) = changed else {
        return Err(expired(issuer));
    };
    store
        .append_audit_event(
            &mut *tx,
            issuer,
            &Audit::new("email_changed", now, Some(ctx))
                .user(&updated.id)
                .session(signed_in.session.id())
                .into_event(),
        )
        .await?;
    let mut event = user_event(
        "user.email_changed",
        &updated,
        &state.config.public_url,
        now,
    );
    if let Value::Object(map) = &mut event.data {
        map.insert("previousEmail".to_owned(), Value::from(old.email.clone()));
    }
    store.append_outbox_event(&mut *tx, issuer, &event).await?;
    tx.commit().await.map_err(StoreError::from)?;
    Ok(Some(updated))
}

/// `POST P/account/email/resend`: a new code to the new address.
pub async fn resend(
    State(state): State<AppState>,
    ctx: RequestCtx,
    signed_in: SignedIn,
    CsrfForm(form): CsrfForm<FlowForm>,
) -> Result<Response, AppError> {
    let issuer = signed_in.session.issuer;
    let step = load_change(&state, &signed_in, &form.flow).await?;
    if let Err(error) = limit_code_send(&state, issuer, step.email_normalized()).await {
        if is_rate_limited(&error) {
            return Ok(verify_page(
                &state,
                &ctx,
                &signed_in,
                &step,
                StatusCode::TOO_MANY_REQUESTS,
                None,
                Errors::form("err.rate_limited"),
            ));
        }
        return Err(error);
    }
    let code = store_code(&state, issuer, &step.flow, purpose::CHANGE_EMAIL).await?;
    send_email(
        &state,
        &step.email_display(),
        AuthEmail::EmailChangeCode {
            code,
            minutes: code_minutes(),
        },
        email_locale(Some(&signed_in.user), &ctx),
    );
    Ok(verify_page(
        &state,
        &ctx,
        &signed_in,
        &step,
        StatusCode::OK,
        Some("notice.code_sent"),
        Errors::none(),
    ))
}
