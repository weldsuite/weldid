//! `P/signup`: name, email and password, then a code to the address. Only
//! when the issuer allows self-registration, checked by the handler that
//! creates the account (rule 2), not only by the page.
//!
//! No account-exists oracle (rule 15): for an address that already has an
//! account, its owner gets an email saying someone tried to sign up, and
//! the browser gets the same "verify your email" page, backed by a flow
//! whose code can never match.

use axum::extract::{RawQuery, State};
use axum::response::Response;
use http::StatusCode;
use serde::Deserialize;
use serde_json::json;
use weldid_core::Issuer;
use weldid_core::config::IssuerPolicy;
use weldid_core::email::NormalizedEmail;
use weldid_core::ids::UserId;
use weldid_mail::AuthEmail;
use weldid_store::StoreError;
use weldid_store::auth_requests::AuthRequest;
use weldid_store::flows::{Flow, FlowKind};
use weldid_store::outbox::NewOutboxEvent;
use weldid_store::users::{NewUser, User};
use weldid_ui::{Errors, Page, Signup, VerifyEmail};

use super::new_address;
use super::{
    FlowSpec, clean_name, code_minutes, create_flow, email_error, email_locale, full_name, ip_key,
    is_rate_limited, limit_code_send, load_auth_request, password_error, purpose, send_email, show,
    store_code, store_decoy_code,
};
use crate::audit::Audit;
use crate::error::AppError;
use crate::middleware::csrf::CsrfForm;
use crate::middleware::locale::{LocaleSource, query_param};
use crate::middleware::session::BrowserSession;
use crate::ratelimit::Rule;
use crate::render::RequestCtx;
use crate::state::AppState;

/// The sign-up form.
#[derive(Deserialize)]
pub struct SignupForm {
    #[serde(default)]
    pub given_name: String,
    #[serde(default)]
    pub family_name: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub ar: Option<String>,
}

impl std::fmt::Debug for SignupForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignupForm")
            .field("email", &self.email)
            .finish_non_exhaustive()
    }
}

fn min_length(state: &AppState, issuer: Issuer) -> u32 {
    u32::try_from(state.policy(issuer).password_min_length).unwrap_or(u32::MAX)
}

/// `GET P/signup`.
pub async fn page(
    State(state): State<AppState>,
    ctx: RequestCtx,
    session: BrowserSession,
    RawQuery(query): RawQuery,
) -> Result<Response, AppError> {
    let issuer = session.issuer;
    if !state.policy(issuer).self_registration {
        return Err(AppError::signup_disabled());
    }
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
        Page::Signup(Signup {
            password_min_length: min_length(&state, issuer),
            new_address: new_address::offered(&state, issuer).is_some(),
            ..Signup::default()
        }),
    ))
}

/// `POST P/signup`.
pub async fn submit(
    State(state): State<AppState>,
    ctx: RequestCtx,
    session: BrowserSession,
    CsrfForm(form): CsrfForm<SignupForm>,
) -> Result<Response, AppError> {
    let issuer = session.issuer;
    let policy = *state.policy(issuer);
    if !policy.self_registration {
        return Err(AppError::signup_disabled());
    }
    let ar = load_auth_request(&state, &session, form.ar.as_deref()).await?;
    let form_page = |status, errors| {
        show(
            &state,
            &ctx,
            &session,
            ar.as_ref(),
            status,
            Page::Signup(Signup {
                given_name: form.given_name.trim().chars().take(200).collect(),
                family_name: form.family_name.trim().chars().take(200).collect(),
                email: form.email.trim().chars().take(254).collect(),
                password_min_length: min_length(&state, issuer),
                new_address: new_address::offered(&state, issuer).is_some(),
                errors,
            }),
        )
    };
    let valid = match validate(&policy, &form) {
        Ok(valid) => valid,
        Err(errors) => return Ok(form_page(StatusCode::BAD_REQUEST, errors)),
    };
    // Nobody proves an address of the install's own with a code: it is
    // chosen on its own page.
    if new_address::offered(&state, issuer).is_some_and(|api| api.covers(&valid.email.normalized)) {
        return Ok(form_page(
            StatusCode::BAD_REQUEST,
            Errors::field("email", "err.email_new_address"),
        ));
    }
    // An address that must sign in through SSO gets its account there.
    if let Some(sso) = crate::sso::signin::route_page(
        &state,
        &ctx,
        &session,
        ar.as_ref(),
        &valid.email,
        true,
        StatusCode::OK,
    )
    .await?
    {
        return Ok(sso);
    }
    if let Err(error) = state
        .rate_limit(Rule::SignUpPerIp, issuer, &ip_key(&ctx))
        .await
    {
        if is_rate_limited(&error) {
            return Ok(form_page(
                StatusCode::TOO_MANY_REQUESTS,
                Errors::form("err.rate_limited"),
            ));
        }
        return Err(error);
    }
    // Every sign-up emails the address (its code, or "someone tried to sign
    // up" when it has an account), so it counts against the address's code
    // sends like any other code email: the same count for both branches, or
    // sign-ups from many IPs would mail-bomb an address.
    if let Err(error) = limit_code_send(&state, issuer, &valid.email.normalized).await {
        if is_rate_limited(&error) {
            return Ok(form_page(
                StatusCode::TOO_MANY_REQUESTS,
                Errors::form("err.rate_limited"),
            ));
        }
        return Err(error);
    }
    // Both branches hash the password, so they cost the same.
    let password_hash = state.hash_password(&form.password).await?;
    let flow =
        start_verification(&state, &ctx, &session, ar.as_ref(), &valid, password_hash).await?;
    Ok(show(
        &state,
        &ctx,
        &session,
        ar.as_ref(),
        StatusCode::OK,
        Page::VerifyEmail(VerifyEmail {
            flow: flow.id.to_string(),
            email: valid.email.display,
            notice: None,
            errors: Errors::none(),
        }),
    ))
}

/// A sign-up form that passed validation.
struct Valid {
    given: Option<String>,
    family: Option<String>,
    email: NormalizedEmail,
}

/// Checks the names, the address and the password (against the issuer's
/// policy, with the address and names as what it may not contain).
fn validate(policy: &IssuerPolicy, form: &SignupForm) -> Result<Valid, Errors> {
    let mut errors = Errors::none();
    let given = clean_name(&form.given_name, true).unwrap_or_else(|key| {
        errors = std::mem::take(&mut errors).and_field("given_name", key);
        None
    });
    let family = clean_name(&form.family_name, false).unwrap_or_else(|key| {
        errors = std::mem::take(&mut errors).and_field("family_name", key);
        None
    });
    let email = NormalizedEmail::parse(&form.email)
        .map_err(|problem| {
            errors = std::mem::take(&mut errors).and_field("email", email_error(problem));
        })
        .ok();
    if form.password.is_empty() {
        errors = errors.and_field("password", "err.password_required");
    } else {
        let context: Vec<&str> = [
            Some(form.email.as_str()),
            given.as_deref(),
            family.as_deref(),
        ]
        .into_iter()
        .flatten()
        .collect();
        if let Err(problem) = policy.password_policy().check(&form.password, &context) {
            errors = errors.and_field("password", password_error(problem));
        }
    }
    match email {
        Some(email) if errors.is_empty() => Ok(Valid {
            given,
            family,
            email,
        }),
        _ => Err(errors),
    }
}

/// Creates the account and emails its code; for an address that has an
/// account, tells its owner and starts an identical flow whose code can
/// never match.
async fn start_verification(
    state: &AppState,
    ctx: &RequestCtx,
    session: &BrowserSession,
    ar: Option<&AuthRequest>,
    valid: &Valid,
    password_hash: String,
) -> Result<Flow, AppError> {
    let issuer = session.issuer;
    let email = &valid.email;
    let existing = state
        .store
        .find_user_by_email(issuer, &email.normalized)
        .await?;
    let created = if existing.is_none() {
        let new = NewUser {
            id: UserId::generate(),
            email: email.display.clone(),
            email_normalized: email.normalized.clone(),
            email_verified_at: None,
            name: full_name(valid.given.as_deref(), valid.family.as_deref()),
            given_name: valid.given.clone(),
            family_name: valid.family.clone(),
            picture_url: None,
            locale: (ctx.locale.source != LocaleSource::Default).then_some(ctx.locale.locale),
            password_hash: Some(password_hash),
            metadata: json!({}),
        };
        create_account(state, ctx, issuer, &new).await?
    } else {
        None
    };
    let spec = |user| FlowSpec {
        kind: FlowKind::SignUp,
        auth_request: ar,
        email_display: &email.display,
        email_normalized: &email.normalized,
        user,
    };
    if let Some(user) = created {
        let flow = create_flow(state, session, &spec(Some(&user))).await?;
        let code = store_code(state, issuer, &flow, purpose::VERIFY_EMAIL).await?;
        send_email(
            state,
            &user.email,
            AuthEmail::VerifyEmail {
                code,
                minutes: code_minutes(),
            },
            email_locale(Some(&user), ctx),
        );
        return Ok(flow);
    }
    // The address has an account (or got one from a parallel sign-up a
    // moment ago): tell its owner, answer as for a new one.
    let owner = match existing {
        Some(owner) => Some(owner),
        None => {
            state
                .store
                .find_user_by_email(issuer, &email.normalized)
                .await?
        }
    };
    if let Some(owner) = &owner {
        send_email(
            state,
            &owner.email,
            AuthEmail::SignUpAttempt,
            email_locale(Some(owner), ctx),
        );
    }
    let flow = create_flow(state, session, &spec(None)).await?;
    store_decoy_code(state, issuer, &flow, purpose::VERIFY_EMAIL).await?;
    Ok(flow)
}

/// Creates the account with its audit and `user.created` event in one
/// transaction; `None` when the address was taken meanwhile.
async fn create_account(
    state: &AppState,
    ctx: &RequestCtx,
    issuer: Issuer,
    new: &NewUser,
) -> Result<Option<User>, AppError> {
    let now = state.now();
    let store = &state.store;
    let mut tx = store.begin().await?;
    let user = match store.create_user(&mut *tx, issuer, new, now).await {
        Ok(user) => user,
        Err(StoreError::EmailTaken) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    store
        .append_audit_event(
            &mut *tx,
            issuer,
            &Audit::new("account_created", now, Some(ctx))
                .user(&user.id)
                .data(json!({ "via": "sign_up" }))
                .into_event(),
        )
        .await?;
    store
        .append_outbox_event(
            &mut *tx,
            issuer,
            &NewOutboxEvent {
                at: now,
                kind: "user.created".to_owned(),
                user_id: Some(user.id.clone()),
                data: crate::admin::user_json(&user, &state.config.public_url),
            },
        )
        .await?;
    tx.commit().await.map_err(StoreError::from)?;
    Ok(Some(user))
}
