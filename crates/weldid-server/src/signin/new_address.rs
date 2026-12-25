//! `P/signup/new-address` and `P/recover` (`[new_addresses]`, platform issuer
//! only): signing up without an email address, and getting back in without a
//! mailbox. See ARCHITECTURE.md ("New addresses").
//!
//! Sign-up asks for the name and the address, and once that is free for the
//! password, so nobody types a password again because a name was taken. The
//! second step checks everything again. The address counts as verified: the
//! mail service just gave it to this account, and nobody else can have it.
//!
//! No email can prove these sign-ups or let their owner back in: a daily
//! limit per IP takes the place of the first, a recovery code of the second.
//! The code is one more way to set the password, like an emailed code, so it
//! is limited as one, and the account's second factor is still asked for.

use axum::extract::{RawQuery, State};
use axum::response::Response;
use http::StatusCode;
use serde::Deserialize;
use serde_json::json;
use weldid_core::Issuer;
use weldid_core::email::NormalizedEmail;
use weldid_core::factor::FactorKind;
use weldid_core::ids::{AuthRequestId, UserId};
use weldid_mail::AuthEmail;
use weldid_store::StoreError;
use weldid_store::auth_requests::AuthRequest;
use weldid_store::users::{NewUser, User};
use weldid_ui::{AddressCode, Errors, NewAddress, NewAddressPassword, Page, Recover};
use zeroize::Zeroizing;

use super::{
    active_user_by_email, clean_name, email_error, email_locale, expired, full_name, ip_key,
    is_rate_limited, limit_credential_check, load_auth_request, password_error, record_failure,
    record_sign_in, reload_auth_request, reset, send_email, show,
};
use crate::account::user_event;
use crate::address_api::{AddressApi, Refusal};
use crate::audit::Audit;
use crate::error::AppError;
use crate::middleware::csrf::CsrfForm;
use crate::middleware::locale::{LocaleSource, query_param};
use crate::middleware::session::{BrowserSession, bind_user};
use crate::ratelimit::Rule;
use crate::render::RequestCtx;
use crate::state::AppState;

/// Both steps of the sign-up (the first without a password).
#[derive(Deserialize)]
pub struct NewAddressForm {
    #[serde(default)]
    pub given_name: String,
    #[serde(default)]
    pub family_name: String,
    #[serde(default)]
    pub address: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub ar: Option<String>,
}

/// The recovery form.
#[derive(Deserialize)]
pub struct RecoverForm {
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub ar: Option<String>,
}

impl std::fmt::Debug for NewAddressForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewAddressForm").finish_non_exhaustive()
    }
}

impl std::fmt::Debug for RecoverForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoverForm").finish_non_exhaustive()
    }
}

/// The address API, on the platform issuer of an install that has it; the
/// 404 page elsewhere.
fn api(state: &AppState, issuer: Issuer) -> Result<&AddressApi, AppError> {
    offered(state, issuer).ok_or_else(AppError::not_found)
}

/// The address API when `issuer` has one.
pub fn offered(state: &AppState, issuer: Issuer) -> Option<&AddressApi> {
    state
        .address_api
        .as_deref()
        .filter(|_| issuer == Issuer::Platform)
}

/// The API for a sign-up, checked by every handler (rule 2).
fn sign_up_api(state: &AppState, issuer: Issuer) -> Result<&AddressApi, AppError> {
    if !state.policy(issuer).self_registration {
        return Err(AppError::signup_disabled());
    }
    api(state, issuer)
}

fn min_length(state: &AppState, issuer: Issuer) -> u32 {
    u32::try_from(state.policy(issuer).password_min_length).unwrap_or(u32::MAX)
}

fn typed(text: &str, max: usize) -> String {
    text.trim().chars().take(max).collect()
}

/// What is wrong with a new password (`context`: what it may not contain).
fn password_problem(
    state: &AppState,
    issuer: Issuer,
    password: &str,
    context: &[&str],
) -> Option<&'static str> {
    if password.is_empty() {
        return Some("err.password_required");
    }
    state
        .policy(issuer)
        .password_policy()
        .check(password, context)
        .err()
        .map(password_error)
}

/// One request's page, rendered with what it needs.
struct View<'a> {
    state: &'a AppState,
    ctx: &'a RequestCtx,
    session: &'a BrowserSession,
    ar: Option<&'a AuthRequest>,
}

impl View<'_> {
    fn show(&self, status: StatusCode, page: Page) -> Response {
        show(self.state, self.ctx, self.session, self.ar, status, page)
    }

    fn address(&self, form: &NewAddressForm, status: StatusCode, errors: Errors) -> Response {
        self.show(
            status,
            Page::NewAddress(NewAddress {
                given_name: typed(&form.given_name, 200),
                family_name: typed(&form.family_name, 200),
                address: typed(&form.address, 64),
                domain: offered(self.state, self.session.issuer)
                    .map_or_else(String::new, |api| api.domain().to_owned()),
                errors,
            }),
        )
    }

    fn password(
        &self,
        form: &NewAddressForm,
        email: &str,
        status: StatusCode,
        errors: Errors,
    ) -> Response {
        self.show(
            status,
            Page::NewAddressPassword(NewAddressPassword {
                given_name: typed(&form.given_name, 200),
                family_name: typed(&form.family_name, 200),
                address: typed(&form.address, 64),
                email: email.to_owned(),
                password_min_length: min_length(self.state, self.session.issuer),
                errors,
            }),
        )
    }

    fn recover(&self, email: &str, status: StatusCode, errors: Errors) -> Response {
        self.show(
            status,
            Page::Recover(Recover {
                email: typed(email, 254),
                password_min_length: min_length(self.state, self.session.issuer),
                errors,
            }),
        )
    }
}

/// What a failed call to the API says on the form it belongs to.
fn api_errors(error: &AppError) -> Option<(StatusCode, Errors)> {
    let key = if is_rate_limited(error) {
        "err.rate_limited"
    } else if error.status() == StatusCode::SERVICE_UNAVAILABLE {
        "err.address_unavailable"
    } else {
        return None;
    };
    Some((error.status(), Errors::form(key)))
}

/// `GET P/signup/new-address`.
pub async fn page(
    State(state): State<AppState>,
    ctx: RequestCtx,
    session: BrowserSession,
    RawQuery(query): RawQuery,
) -> Result<Response, AppError> {
    sign_up_api(&state, session.issuer)?;
    let ar = load_auth_request(
        &state,
        &session,
        query_param(query.as_deref(), "ar").as_deref(),
    )
    .await?;
    let view = View {
        state: &state,
        ctx: &ctx,
        session: &session,
        ar: ar.as_ref(),
    };
    let empty = NewAddressForm {
        given_name: String::new(),
        family_name: String::new(),
        address: String::new(),
        password: String::new(),
        ar: None,
    };
    Ok(view.address(&empty, StatusCode::OK, Errors::none()))
}

/// The names of a sign-up that passed the checks.
struct Names {
    given: Option<String>,
    family: Option<String>,
}

fn names(form: &NewAddressForm) -> Result<Names, Errors> {
    let mut errors = Errors::none();
    let given = clean_name(&form.given_name, true).unwrap_or_else(|key| {
        errors = std::mem::take(&mut errors).and_field("given_name", key);
        None
    });
    let family = clean_name(&form.family_name, false).unwrap_or_else(|key| {
        errors = std::mem::take(&mut errors).and_field("family_name", key);
        None
    });
    if form.address.trim().is_empty() {
        errors = errors.and_field("address", "err.address_required");
    } else if form.address.chars().count() > 64 {
        errors = errors.and_field("address", "err.address_invalid");
    }
    if errors.is_empty() {
        Ok(Names { given, family })
    } else {
        Err(errors)
    }
}

/// `form`'s address, when it is free: the API's answer, and no account
/// here has it (one from before the API's list).
async fn free_address(
    state: &AppState,
    ctx: &RequestCtx,
    issuer: Issuer,
    form: &NewAddressForm,
) -> Result<Result<String, Refusal>, AppError> {
    let api = sign_up_api(state, issuer)?;
    state
        .rate_limit(Rule::AddressCheckPerIp, issuer, &ip_key(ctx))
        .await?;
    let email = match api.check(state, form.address.trim()).await? {
        Ok(email) => email,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let taken = state
        .store
        .find_user_by_email(issuer, &email)
        .await?
        .is_some();
    Ok(if taken {
        Err(Refusal::Taken)
    } else {
        Ok(email)
    })
}

/// `POST P/signup/new-address`: the first step. Changes nothing.
pub async fn choose(
    State(state): State<AppState>,
    ctx: RequestCtx,
    session: BrowserSession,
    CsrfForm(form): CsrfForm<NewAddressForm>,
) -> Result<Response, AppError> {
    let issuer = session.issuer;
    let api = sign_up_api(&state, issuer)?;
    let ar = load_auth_request(&state, &session, form.ar.as_deref()).await?;
    let view = View {
        state: &state,
        ctx: &ctx,
        session: &session,
        ar: ar.as_ref(),
    };
    if let Err(errors) = names(&form) {
        return Ok(view.address(&form, StatusCode::BAD_REQUEST, errors));
    }
    let free = async {
        let free = free_address(&state, &ctx, issuer, &form).await?;
        Ok::<_, AppError>((api.is_open(&state).await?, free))
    }
    .await;
    match free {
        Ok((false, _)) => Ok(view.address(
            &form,
            StatusCode::FORBIDDEN,
            Errors::form("err.address_closed"),
        )),
        Ok((true, Ok(email))) => Ok(view.password(&form, &email, StatusCode::OK, Errors::none())),
        Ok((true, Err(refusal))) => Ok(view.address(
            &form,
            StatusCode::BAD_REQUEST,
            Errors::field("address", refusal.key()),
        )),
        Err(error) => match api_errors(&error) {
            Some((status, errors)) => Ok(view.address(&form, status, errors)),
            None => Err(error),
        },
    }
}

/// `POST P/signup/new-address/password`: creates the account, signs this
/// browser in and shows the recovery code; "I've saved my code" goes on
/// (`P/mfa/continue`).
pub async fn submit(
    State(state): State<AppState>,
    ctx: RequestCtx,
    session: BrowserSession,
    CsrfForm(form): CsrfForm<NewAddressForm>,
) -> Result<Response, AppError> {
    let issuer = session.issuer;
    let api = sign_up_api(&state, issuer)?;
    let ar = load_auth_request(&state, &session, form.ar.as_deref()).await?;
    let view = View {
        state: &state,
        ctx: &ctx,
        session: &session,
        ar: ar.as_ref(),
    };
    let names = match names(&form) {
        Ok(names) => names,
        Err(errors) => return Ok(view.address(&form, StatusCode::BAD_REQUEST, errors)),
    };
    let email = format!(
        "{}@{}",
        typed(&form.address, 64).to_lowercase(),
        api.domain()
    );
    let context: Vec<&str> = [
        Some(email.as_str()),
        names.given.as_deref(),
        names.family.as_deref(),
    ]
    .into_iter()
    .flatten()
    .collect();
    if let Some(key) = password_problem(&state, issuer, &form.password, &context) {
        return Ok(view.password(
            &form,
            &email,
            StatusCode::BAD_REQUEST,
            Errors::field("password", key),
        ));
    }
    match create(&state, &ctx, issuer, &form, names).await {
        Ok(Ok((user, code))) => {
            signed_in(
                &state,
                &ctx,
                &session,
                &user,
                ar.as_ref().map(|ar| &ar.id),
                Some(code),
                false,
            )
            .await
        }
        Ok(Err(refusal)) => Ok(view.address(
            &form,
            StatusCode::BAD_REQUEST,
            Errors::field("address", refusal.key()),
        )),
        Err(error) => match api_errors(&error) {
            Some((status, errors)) => Ok(view.password(&form, &email, status, errors)),
            None => Err(error),
        },
    }
}

/// Claims the address and creates its account. The API writes down whose
/// the address is inside this transaction, so there is never an account
/// without its recovery code.
async fn create(
    state: &AppState,
    ctx: &RequestCtx,
    issuer: Issuer,
    form: &NewAddressForm,
    names: Names,
) -> Result<Result<(User, Zeroizing<String>), Refusal>, AppError> {
    let api = sign_up_api(state, issuer)?;
    if let Err(refusal) = free_address(state, ctx, issuer, form).await? {
        return Ok(Err(refusal));
    }
    if !api.is_open(state).await? {
        return Err(AppError::signup_disabled());
    }
    // Counted last: a name that is taken is no sign-up.
    state
        .rate_limit(Rule::NewAddressPerIp, issuer, &ip_key(ctx))
        .await?;
    let password_hash = state.hash_password(&form.password).await?;
    let email = match api.claim(state, form.address.trim()).await? {
        Ok(email) => email,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let created = create_account(state, ctx, issuer, api, &email, names, password_hash).await;
    if !matches!(created, Ok(Ok(_))) {
        api.release(state, &email).await;
    }
    created
}

async fn create_account(
    state: &AppState,
    ctx: &RequestCtx,
    issuer: Issuer,
    api: &AddressApi,
    email: &str,
    names: Names,
    password_hash: String,
) -> Result<Result<(User, Zeroizing<String>), Refusal>, AppError> {
    let now = state.now();
    let store = &state.store;
    let email = NormalizedEmail::parse(email)
        .map_err(|_| AppError::internal(&"the address API gave out an address that isn't one"))?;
    let new = NewUser {
        id: UserId::generate(),
        email: email.display,
        email_normalized: email.normalized,
        email_verified_at: Some(now),
        name: full_name(names.given.as_deref(), names.family.as_deref()),
        given_name: names.given,
        family_name: names.family,
        picture_url: None,
        locale: (ctx.locale.source != LocaleSource::Default).then_some(ctx.locale.locale),
        password_hash: Some(password_hash),
        metadata: json!({}),
    };
    let mut tx = store.begin().await?;
    let user = match store.create_user(&mut *tx, issuer, &new, now).await {
        Ok(user) => user,
        Err(StoreError::EmailTaken) => return Ok(Err(Refusal::Taken)),
        Err(error) => return Err(error.into()),
    };
    store
        .append_audit_event(
            &mut *tx,
            issuer,
            &Audit::new("account_created", now, Some(ctx))
                .user(&user.id)
                .data(json!({ "via": "new_address" }))
                .into_event(),
        )
        .await?;
    store
        .append_outbox_event(
            &mut *tx,
            issuer,
            &user_event("user.created", &user, &state.config.public_url, now),
        )
        .await?;
    let code = api.attach(state, &user.email, &user.id).await?;
    tx.commit().await.map_err(StoreError::from)?;
    Ok(Ok((user, code)))
}

/// Signs this browser in as `user`, whose password was just set, and shows
/// the recovery code. Without one it finishes the sign-in at once.
async fn signed_in(
    state: &AppState,
    ctx: &RequestCtx,
    session: &BrowserSession,
    user: &User,
    auth_request: Option<&AuthRequestId>,
    code: Option<Zeroizing<String>>,
    replaced: bool,
) -> Result<Response, AppError> {
    let bound = bind_user(state, session, user, FactorKind::Password).await?;
    record_sign_in(state, ctx, &bound, user, FactorKind::Password).await?;
    let ar = match auth_request {
        Some(id) => Some(reload_auth_request(state, &bound, id).await?),
        None => None,
    };
    let Some(code) = code else {
        return Ok(super::complete::finish(state, bound.issuer, &bound, ar.as_ref()).await);
    };
    Ok(show(
        state,
        ctx,
        &bound,
        ar.as_ref(),
        StatusCode::OK,
        Page::AddressCode(AddressCode {
            email: user.email.clone(),
            code: code.to_string(),
            replaced,
            download: String::new(),
        }),
    ))
}

/// `GET P/recover`.
pub async fn recover_page(
    State(state): State<AppState>,
    ctx: RequestCtx,
    session: BrowserSession,
    RawQuery(query): RawQuery,
) -> Result<Response, AppError> {
    api(&state, session.issuer)?;
    let ar = load_auth_request(
        &state,
        &session,
        query_param(query.as_deref(), "ar").as_deref(),
    )
    .await?;
    Ok(recover_view(&state, &ctx, &session, ar.as_ref(), ""))
}

/// The recovery page with `email` filled in (`P/forgot` shows it for an
/// address on the domain: a code sent there can't be read).
pub fn recover_view(
    state: &AppState,
    ctx: &RequestCtx,
    session: &BrowserSession,
    ar: Option<&AuthRequest>,
    email: &str,
) -> Response {
    View {
        state,
        ctx,
        session,
        ar,
    }
    .recover(email, StatusCode::OK, Errors::none())
}

/// `POST P/recover`: a new password with the recovery code. An address
/// nobody has is answered like a wrong code. As `P/reset`: the password is
/// checked before the code, and every session and refresh token of the
/// account is revoked.
pub async fn recover(
    State(state): State<AppState>,
    ctx: RequestCtx,
    session: BrowserSession,
    CsrfForm(form): CsrfForm<RecoverForm>,
) -> Result<Response, AppError> {
    let issuer = session.issuer;
    let api = api(&state, issuer)?;
    let ar = load_auth_request(&state, &session, form.ar.as_deref()).await?;
    let view = View {
        state: &state,
        ctx: &ctx,
        session: &session,
        ar: ar.as_ref(),
    };
    let refuse = |status, errors| Ok(view.recover(&form.email, status, errors));
    let email = match NormalizedEmail::parse(&form.email) {
        Ok(email) => email,
        Err(problem) => {
            return refuse(
                StatusCode::BAD_REQUEST,
                Errors::field("email", email_error(problem)),
            );
        }
    };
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
    if let Some(key) = password_problem(&state, issuer, &form.password, &[email.display.as_str()]) {
        return refuse(StatusCode::BAD_REQUEST, Errors::field("password", key));
    }
    let code = Zeroizing::new(form.code.trim().to_owned());
    if code.is_empty() || code.len() > 100 {
        return refuse(
            StatusCode::BAD_REQUEST,
            Errors::field("code", "err.address_code_invalid"),
        );
    }
    let user = match owner_of(&state, &ctx, issuer, api, &email, &code).await {
        Ok(Some(user)) => user,
        Ok(None) => {
            record_failure(&state, issuer, &ctx, None, "address_recovery_code").await?;
            return refuse(
                StatusCode::BAD_REQUEST,
                Errors::field("code", "err.address_code_invalid"),
            );
        }
        Err(error) => {
            return match api_errors(&error) {
                Some((status, errors)) => refuse(status, errors),
                None => Err(error),
            };
        }
    };
    let password_hash = state.hash_password(&form.password).await?;
    let fresh = reset::replace_password(&state, &ctx, &session, &user, &password_hash).await?;
    send_email(
        &state,
        &user.email,
        AuthEmail::PasswordChanged { when: state.now() },
        email_locale(Some(&user), &ctx),
    );
    // The password is set. A code that couldn't be replaced still works, so
    // nothing is shown in its place.
    let next = api
        .replace_code(&state, &user.id, &code)
        .await
        .unwrap_or_else(|_| {
            tracing::error!("new addresses: a used recovery code was not replaced");
            None
        });
    let mut fresh_session = session.clone();
    fresh_session.row = fresh;
    let user = state
        .store
        .find_user_by_id(issuer, &user.id)
        .await?
        .ok_or_else(|| expired(issuer))?;
    signed_in(
        &state,
        &ctx,
        &fresh_session,
        &user,
        ar.as_ref().map(|ar| &ar.id),
        next,
        true,
    )
    .await
}

/// The account `code` recovers: the active one that signs in as `email`
/// still. Counted as a sign-in attempt (rule 4); a right code gives its
/// count back.
async fn owner_of(
    state: &AppState,
    ctx: &RequestCtx,
    issuer: Issuer,
    api: &AddressApi,
    email: &NormalizedEmail,
    code: &str,
) -> Result<Option<User>, AppError> {
    let counted = limit_credential_check(state, issuer, ctx, &email.normalized).await?;
    if !api.covers(&email.normalized) {
        return Ok(None);
    }
    let Some(owner) = api.recovers(state, &email.normalized, code).await? else {
        return Ok(None);
    };
    let user = active_user_by_email(state, issuer, &email.normalized)
        .await?
        .filter(|user| user.id == owner);
    if user.is_some() {
        counted.passed(state).await;
    }
    Ok(user)
}
