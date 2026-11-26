//! `P/login`: the email first, then a password or an emailed code. Rules 3,
//! 4, 5 and 15.
//!
//! The email step never looks the address up: it starts a `sign_in` flow
//! and shows the methods page, the same for every address. The password
//! step costs one Argon2id verify whether or not the account exists (a
//! dummy one when it doesn't), and every failure reads "email or password
//! is incorrect". "Email me a code" answers the same whether or not a code
//! went out.

use axum::extract::{RawQuery, State};
use axum::response::Response;
use http::StatusCode;
use serde::Deserialize;
use weldid_core::email::NormalizedEmail;
use weldid_core::factor::FactorKind;
use weldid_mail::AuthEmail;
use weldid_store::codes::CodeCheck;
use weldid_store::flows::FlowKind;
use weldid_store::users::User;
use weldid_ui::{Errors, LoginCode, LoginEmail, LoginMethods, Page};

use super::{
    FlowSpec, Step, active_user_by_email, code_errors, code_minutes, create_flow, email_error,
    email_locale, is_rate_limited, limit_code_check, limit_code_send, limit_credential_check,
    load_auth_request, load_step, purpose, record_failure, send_email, show, sign_in, store_code,
    store_decoy_code, verify_by_code,
};
use crate::account::device::Device;
use crate::error::AppError;
use crate::middleware::csrf::CsrfForm;
use crate::middleware::locale::query_param;
use crate::middleware::session::BrowserSession;
use crate::render::RequestCtx;
use crate::state::AppState;

/// Sign-in events compared for "is this a device the person used before".
const KNOWN_DEVICE_EVENTS: i64 = 20;
/// The longest `login_hint` prefilled.
const MAX_HINT_CHARS: usize = 254;

/// The email step's form. `method=other` (from the SSO page of a domain
/// that doesn't enforce SSO) asks for the password and code methods.
#[derive(Debug, Deserialize)]
pub struct EmailForm {
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub ar: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
}

/// The password step's form.
#[derive(Deserialize)]
pub struct PasswordForm {
    #[serde(default)]
    pub flow: String,
    #[serde(default)]
    pub password: String,
}

impl std::fmt::Debug for PasswordForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordForm")
            .field("flow", &self.flow)
            .finish_non_exhaustive()
    }
}

/// A form that only names its flow (send or resend a code).
#[derive(Debug, Deserialize)]
pub struct FlowForm {
    #[serde(default)]
    pub flow: String,
}

/// A code step's form.
#[derive(Debug, Deserialize)]
pub struct CodeForm {
    #[serde(default)]
    pub flow: String,
    #[serde(default)]
    pub code: String,
}

/// `GET P/login`: the email step, prefilled with the auth request's
/// `login_hint`. Never finishes a sign-in (a `prompt=login` request would
/// loop).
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
    let email = ar
        .as_ref()
        .and_then(|ar| ar.login_hint.as_deref())
        .map(|hint| hint.trim().chars().take(MAX_HINT_CHARS).collect())
        .unwrap_or_default();
    Ok(show(
        &state,
        &ctx,
        &session,
        ar.as_ref(),
        StatusCode::OK,
        Page::LoginEmail(LoginEmail {
            email,
            notice: None,
            errors: Errors::none(),
        }),
    ))
}

/// `POST P/login`: starts a `sign_in` flow for the address and shows the
/// methods. The address is not looked up: only its domain, which on the
/// platform issuer may route to an SSO connection (the SSO page instead;
/// the same for every address of the domain).
pub async fn email(
    State(state): State<AppState>,
    ctx: RequestCtx,
    session: BrowserSession,
    CsrfForm(form): CsrfForm<EmailForm>,
) -> Result<Response, AppError> {
    let ar = load_auth_request(&state, &session, form.ar.as_deref()).await?;
    let email = match NormalizedEmail::parse(&form.email) {
        Ok(email) => email,
        Err(problem) => {
            return Ok(show(
                &state,
                &ctx,
                &session,
                ar.as_ref(),
                StatusCode::BAD_REQUEST,
                Page::LoginEmail(LoginEmail {
                    email: form.email.trim().chars().take(MAX_HINT_CHARS).collect(),
                    notice: None,
                    errors: Errors::field("email", email_error(problem)),
                }),
            ));
        }
    };
    let other_method = form.method.as_deref() == Some("other");
    if let Some(sso) = crate::sso::signin::route_page(
        &state,
        &ctx,
        &session,
        ar.as_ref(),
        &email,
        other_method,
        StatusCode::OK,
    )
    .await?
    {
        return Ok(sso);
    }
    let flow = create_flow(
        &state,
        &session,
        &FlowSpec {
            kind: FlowKind::SignIn,
            auth_request: ar.as_ref(),
            email_display: &email.display,
            email_normalized: &email.normalized,
            user: None,
        },
    )
    .await?;
    let step = super::Step {
        flow,
        auth_request: ar,
    };
    Ok(methods_page(
        &state,
        &ctx,
        &session,
        &step,
        StatusCode::OK,
        Errors::none(),
    ))
}

fn methods_page(
    state: &AppState,
    ctx: &RequestCtx,
    session: &BrowserSession,
    step: &Step,
    status: StatusCode,
    errors: Errors,
) -> Response {
    show(
        state,
        ctx,
        session,
        step.auth_request.as_ref(),
        status,
        Page::LoginMethods(LoginMethods {
            flow: step.flow.id.to_string(),
            email: step.email_display(),
            errors,
        }),
    )
}

fn code_page(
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
        Page::LoginCode(LoginCode {
            flow: step.flow.id.to_string(),
            email: step.email_display(),
            notice: notice.map(str::to_owned),
            errors,
        }),
    )
}

/// `POST P/login/password`. Rate-limited per IP and per account; an
/// unknown, disabled or password-less account costs the same dummy verify
/// and gets the same answer as a wrong password.
pub async fn password(
    State(state): State<AppState>,
    ctx: RequestCtx,
    session: BrowserSession,
    CsrfForm(form): CsrfForm<PasswordForm>,
) -> Result<Response, AppError> {
    let issuer = session.issuer;
    let step = load_step(&state, &session, &form.flow, &[FlowKind::SignIn]).await?;
    // An address that must sign in through SSO: the SSO page, before the
    // password is looked at.
    if let Some(sso) = crate::sso::signin::enforced_page(&state, &ctx, &session, &step).await? {
        return Ok(sso);
    }
    let methods = |status, errors| methods_page(&state, &ctx, &session, &step, status, errors);
    if form.password.is_empty() {
        return Ok(methods(
            StatusCode::BAD_REQUEST,
            Errors::field("password", "err.password_required"),
        ));
    }
    let counted = match limit_credential_check(&state, issuer, &ctx, step.email_normalized()).await
    {
        Ok(counted) => counted,
        Err(error) if is_rate_limited(&error) => {
            return Ok(methods(
                StatusCode::TOO_MANY_REQUESTS,
                Errors::form("err.rate_limited"),
            ));
        }
        Err(error) => return Err(error),
    };
    let user = active_user_by_email(&state, issuer, step.email_normalized()).await?;
    let phc = user.as_ref().and_then(|user| user.password_hash.clone());
    let correct = state.verify_password(&form.password, phc.as_deref()).await;
    let user = match user {
        Some(user) if correct => user,
        other => {
            record_failure(&state, issuer, &ctx, other.as_ref(), "password").await?;
            return Ok(methods(
                StatusCode::BAD_REQUEST,
                Errors::form("err.credentials"),
            ));
        }
    };
    counted.passed(&state).await;

    // An upgraded hash replaces only the one just verified: a reset or
    // change since then keeps its password, and the binding below refuses.
    let mut user = user;
    if let Some(phc) = phc.as_deref()
        && state.passwords.needs_rehash(phc)
    {
        let rehashed = state.hash_password(&form.password).await?;
        if state
            .store
            .rehash_user_password(
                state.store.pool(),
                issuer,
                &user.id,
                phc,
                &rehashed,
                state.now(),
            )
            .await?
        {
            user.password_hash = Some(rehashed);
        }
    }
    let known_device = is_known_device(&state, &user, &ctx).await?;
    let (_, response) = sign_in(&state, &ctx, &session, &step, &user, FactorKind::Password).await?;
    if !known_device {
        let locale = email_locale(Some(&user), &ctx);
        send_email(
            &state,
            &user.email,
            AuthEmail::NewSignIn {
                when: state.now(),
                device: Device::parse(ctx.user_agent.as_deref()).describe(locale),
                ip: ctx
                    .ip
                    .map_or_else(|| "unknown".to_owned(), |ip| ip.to_string()),
            },
            locale,
        );
    }
    Ok(response)
}

/// True when one of the user's last sign-ins came from this IP and user
/// agent (also for social sign-in, `federation`).
pub(crate) async fn is_known_device(
    state: &AppState,
    user: &User,
    ctx: &RequestCtx,
) -> Result<bool, AppError> {
    let events = state
        .store
        .list_audit_events_for_user_of_kinds(
            user.issuer,
            &user.id,
            &["sign_in"],
            time::OffsetDateTime::UNIX_EPOCH,
            KNOWN_DEVICE_EVENTS,
        )
        .await?;
    let ip = ctx.ip.map(|ip| ip.to_string());
    Ok(events
        .iter()
        .any(|event| event.ip == ip && event.user_agent == ctx.user_agent))
}

/// `POST P/login/code/send`: emails a sign-in code when the address has an
/// active account, and stores a decoy code otherwise; the page is the same.
pub async fn send_code(
    State(state): State<AppState>,
    ctx: RequestCtx,
    session: BrowserSession,
    CsrfForm(form): CsrfForm<FlowForm>,
) -> Result<Response, AppError> {
    let issuer = session.issuer;
    let step = load_step(&state, &session, &form.flow, &[FlowKind::SignIn]).await?;
    if let Some(sso) = crate::sso::signin::enforced_page(&state, &ctx, &session, &step).await? {
        return Ok(sso);
    }
    let resend = state
        .store
        .has_usable_code(issuer, &step.flow.id, purpose::SIGN_IN, state.now())
        .await?;
    if let Err(error) = limit_code_send(&state, issuer, step.email_normalized()).await {
        if is_rate_limited(&error) {
            return Ok(code_page(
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
            let code = store_code(&state, issuer, &step.flow, purpose::SIGN_IN).await?;
            send_email(
                &state,
                &user.email,
                AuthEmail::SignInCode {
                    code,
                    minutes: code_minutes(),
                },
                email_locale(Some(&user), &ctx),
            );
        }
        None => store_decoy_code(&state, issuer, &step.flow, purpose::SIGN_IN).await?,
    }
    Ok(code_page(
        &state,
        &ctx,
        &session,
        &step,
        StatusCode::OK,
        resend.then_some("notice.code_sent"),
        Errors::none(),
    ))
}

/// `POST P/login/code`: a matching code signs the account in and proves
/// its address.
pub async fn check_code(
    State(state): State<AppState>,
    ctx: RequestCtx,
    session: BrowserSession,
    CsrfForm(form): CsrfForm<CodeForm>,
) -> Result<Response, AppError> {
    let issuer = session.issuer;
    let step = load_step(&state, &session, &form.flow, &[FlowKind::SignIn]).await?;
    if let Some(sso) = crate::sso::signin::enforced_page(&state, &ctx, &session, &step).await? {
        return Ok(sso);
    }
    let page = |status, errors| code_page(&state, &ctx, &session, &step, status, None, errors);
    if weldid_core::codes::normalize_input(&form.code).is_empty() {
        return Ok(page(StatusCode::BAD_REQUEST, code_errors(None)));
    }
    let counted = match limit_code_check(
        &state,
        issuer,
        &ctx,
        step.email_normalized(),
        &step.flow,
        purpose::SIGN_IN,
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
    let check = super::check_code(&state, issuer, &step.flow, purpose::SIGN_IN, &form.code).await?;
    if check != Some(CodeCheck::Ok) {
        record_failure(&state, issuer, &ctx, None, "email_code").await?;
        return Ok(page(StatusCode::BAD_REQUEST, code_errors(check)));
    }
    counted.passed(&state).await;
    let Some(user) = active_user_by_email(&state, issuer, step.email_normalized()).await? else {
        return Err(super::expired(issuer));
    };
    // The code is all this browser proved: an address never verified
    // before loses a password someone else may have chosen (rule 6).
    let user = verify_by_code(
        &state,
        &ctx,
        &session,
        &user,
        step.email_normalized(),
        state.now(),
    )
    .await?;
    let (_, response) =
        sign_in(&state, &ctx, &session, &step, &user, FactorKind::EmailCode).await?;
    Ok(response)
}
