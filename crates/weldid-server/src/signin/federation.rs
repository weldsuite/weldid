//! Social sign-in with Google, Microsoft and Apple, on the
//! `weldid-federation` crate. The sign-in and sign-up pages have no provider
//! buttons; the Linked accounts page starts a link. See ARCHITECTURE.md ("Federation"), rules 6, 7
//! and 11, and the contract in `weldid_federation`'s crate documentation,
//! which this module follows step by step.
//!
//! | Route | Handler |
//! |---|---|
//! | `POST P/federation/{provider}/start` | [`start`]: a sign-in (`ar`), or linking (`purpose=link`, signed in with a recent factor) |
//! | `GET P/federation/{provider}/callback` | [`callback_query`]: Google, Microsoft (state, binding cookie and session) |
//! | `POST P/federation/{provider}/callback` | [`callback_form_post`]: Apple's cross-site `form_post` (state and binding cookie; no CSRF token, no session) |
//! | `GET P/federation/{provider}/finish` | [`finish_form_post`]: the same-site step after Apple's POST (session) |
//! | `POST P/federation/verify`, `…/verify/resend` | [`verify`], [`resend`]: the code to an address the provider didn't verify |
//!
//! Outcomes of a verified callback (sign-in):
//!
//! - the identity is linked (by the provider's id of the person, never by
//!   email) to an active user: the session is bound to that user
//!   ([`bind_user`] with [`FactorKind::Federated`]) and [`finish`](super::complete::finish)
//!   decides the rest (second factor, verification, the code);
//! - not linked, and the provider vouches for the email
//!   (`email_verified`): no account with it → a new account (address
//!   verified), linked, signed in; an account with it → **never linked
//!   automatically**: the identity waits on the state row, bound to this
//!   session, and the "connect your account" page asks the person to sign in
//!   to that account (password or code, then any second factor). Once that
//!   sign-in is complete, `finish` links it ([`link_pending`]);
//! - not linked, email not vouched for (always the case for Microsoft):
//!   the address is proven first, with a code, before any account exists or
//!   any link is made, so an outside identity can't be planted on an
//!   address its owner hasn't proven (pre-account takeover). The page is
//!   the same whether or not the address has an account (rule 15): a new
//!   address gets a verification code, and the code creates the account;
//!   an address with an account gets a sign-in code, and the code signs in
//!   to that account (as on the sign-in page) while the identity waits to
//!   be linked when that sign-in is complete, as above; a disabled account
//!   or closed registration gets a code that never matches.

use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use http::header::{CONTENT_TYPE, HeaderValue, SET_COOKIE};
use http::{HeaderMap, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::Duration;
use weldid_core::Issuer;
use weldid_core::assessment::{Assessment, Requirement};
use weldid_core::clock::Clock;
use weldid_core::config::Config;
use weldid_core::crypto::{constant_time_eq, new_token, sha256};
use weldid_core::email::NormalizedEmail;
use weldid_core::factor::FactorKind;
use weldid_core::ids::{AuthRequestId, FlowId, UserId, generate, is_valid};
use weldid_core::locale::Locale;
use weldid_core::social::SocialProvider;
use weldid_federation::{
    Federation, FederationError as ProviderError, MicrosoftTenant, PendingAuthorization,
    ProviderConfig, ProviderKind, ResponseMode, STATE_LIFETIME, SafeHttpClient, Secret,
    WellKnownOrigins, parse_apple_user, state_hash,
};
use weldid_mail::AuthEmail;
use weldid_store::StoreError;
use weldid_store::auth_requests::AuthRequest;
use weldid_store::codes::CodeCheck;
use weldid_store::federation::{
    Awaiting, FederationCompletion, FederationPurpose, FederationState, LINKED_IDENTITY_CONSTRAINT,
    NewFederationState, NewLinkedIdentity,
};
use weldid_store::flows::{FlowKind, NewFlow};
use weldid_store::users::{NewUser, User};
use weldid_ui::{ErrorAction, Errors, FederationConnect, FederationError, FederationVerify, Page};

use super::complete::{LOGIN_PATH, reauth_step, redirect_to_step};
use super::login::{CodeForm, FlowForm};
use super::{
    FLOW_LIFETIME, FlowSpec, Step, after_bind, check_code, clean_name, code_errors, code_minutes,
    consume, create_flow, email_locale, full_name, ip_key, is_active, is_rate_limited,
    limit_code_check, limit_code_send, load_auth_request, load_step, record_failure,
    reload_auth_request, send_email, show, step_path, store_code, store_decoy_code,
};
use crate::account::device::Device;
use crate::audit::Audit;
use crate::error::AppError;
use crate::middleware::csrf::CsrfForm;
use crate::middleware::headers::form_action_source;
use crate::middleware::locale::{LocaleSource, cookie, query_param};
use crate::middleware::session::{
    BrowserSession, OptionalBrowserSession, add_factor, assess_session, bind_user,
};
use crate::oidc::complete::see_other;
use crate::ratelimit::Rule;
use crate::render::{PageCtx, RequestCtx, render_page};
use crate::state::AppState;

/// The cookie that binds a started sign-in to the browser that started it
/// (`HttpOnly; Secure; Path=/; Max-Age=600`; `SameSite=None` for Apple's
/// cross-site `form_post`, else `Lax`). Only its SHA-256 is stored.
pub const BINDING_COOKIE: &str = "__Host-weldid_fed";
/// How long an identity stored by a callback waits for its next step (the
/// finish request, a sign-in to the existing account, or the email code).
pub const PENDING_IDENTITY_LIFETIME: Duration = Duration::minutes(10);
/// The code purpose of an address a provider didn't verify.
pub const CODE_PURPOSE: &str = "federated_sign_up";

// ---- Providers ---------------------------------------------------------------

/// What tests put in place of the production client: a [`Federation`] that
/// reaches a mock identity provider, and the origins it was pointed at.
#[derive(Clone)]
pub struct FederationOverride {
    pub federation: Arc<Federation>,
    pub origins: WellKnownOrigins,
}

impl std::fmt::Debug for FederationOverride {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FederationOverride")
            .field("origins", &self.origins)
            .finish_non_exhaustive()
    }
}

/// One enabled provider of one issuer, ready for the federation client.
#[derive(Debug, Clone)]
pub struct SocialEntry {
    pub issuer: Issuer,
    pub provider: SocialProvider,
    pub config: ProviderConfig,
    /// The CSP `form-action` source of its authorization endpoint: a form
    /// that starts a sign-in ends in a redirect there.
    form_action: Option<String>,
}

/// The social providers of both issuers and the one outbound client
/// (rule 11) they share. Built once at start from the config.
pub struct SocialRuntime {
    federation: Option<Arc<Federation>>,
    providers: Vec<SocialEntry>,
}

impl std::fmt::Debug for SocialRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SocialRuntime")
            .field("federation", &self.federation)
            .field(
                "providers",
                &self
                    .providers
                    .iter()
                    .map(|entry| format!("{}/{}", entry.issuer, entry.provider))
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

/// The federation crate's view of a `[[social]]` provider.
pub fn provider_config(
    social: &weldid_core::social::SocialConfig,
) -> Result<ProviderConfig, String> {
    let label = format!("social {}/{}", social.issuer, social.provider);
    let (kind, client_secret) = match social.provider {
        SocialProvider::Google => (
            ProviderKind::Google,
            Some(Secret::new(social.secret.expose().to_owned())),
        ),
        SocialProvider::Microsoft => {
            let tenant: MicrosoftTenant = social
                .tenant
                .as_deref()
                .unwrap_or("common")
                .parse()
                .map_err(|error: ProviderError| format!("{label}: {error}"))?;
            (
                ProviderKind::Microsoft { tenant },
                Some(Secret::new(social.secret.expose().to_owned())),
            )
        }
        SocialProvider::Apple => (
            ProviderKind::Apple {
                team_id: social.team_id.clone().unwrap_or_default(),
                key_id: social.key_id.clone().unwrap_or_default(),
                private_key_pem: Secret::new(social.secret.expose().to_owned()),
            },
            None,
        ),
    };
    let config = ProviderConfig {
        id: social.provider.as_str().to_owned(),
        kind,
        client_id: social.client_id.clone(),
        client_secret,
        scopes: Vec::new(),
    };
    config
        .validate()
        .map_err(|error| format!("{label}: {error}"))?;
    Ok(config)
}

/// Every problem with the `[[social]]` providers the federation crate finds
/// (an Apple key that doesn't parse), for `weldid check-config`.
pub fn config_problems(config: &Config) -> Vec<String> {
    config
        .social
        .iter()
        .filter_map(|social| provider_config(social).err())
        .collect()
}

impl SocialRuntime {
    /// The providers of `config`, checked, with the production outbound
    /// client (https and public addresses only), or `overridden`'s.
    pub fn from_config(
        config: &Config,
        clock: Arc<dyn Clock>,
        overridden: Option<FederationOverride>,
    ) -> Result<SocialRuntime, String> {
        let origins = overridden
            .as_ref()
            .map_or_else(WellKnownOrigins::default, |o| o.origins.clone());
        let mut providers = Vec::new();
        for social in &config.social {
            let origin = match social.provider {
                SocialProvider::Google => &origins.google,
                SocialProvider::Microsoft => &origins.microsoft,
                SocialProvider::Apple => &origins.apple,
            };
            providers.push(SocialEntry {
                issuer: social.issuer,
                provider: social.provider,
                config: provider_config(social)?,
                form_action: form_action_source(origin),
            });
        }
        let federation = match overridden {
            Some(overridden) => Some(overridden.federation),
            None if providers.is_empty() => None,
            None => Some(Arc::new(Federation::new(
                SafeHttpClient::new().map_err(|error| format!("social sign-in: {error}"))?,
                clock,
            ))),
        };
        Ok(SocialRuntime {
            federation,
            providers,
        })
    }

    /// The providers enabled on `issuer`, in config order.
    pub fn providers(&self, issuer: Issuer) -> Vec<SocialProvider> {
        self.providers
            .iter()
            .filter(|entry| entry.issuer == issuer)
            .map(|entry| entry.provider)
            .collect()
    }

    /// The provider `id` of `issuer`, if it is enabled there.
    pub fn provider(&self, issuer: Issuer, id: &str) -> Option<&SocialEntry> {
        self.providers
            .iter()
            .find(|entry| entry.issuer == issuer && entry.provider.as_str() == id)
    }

    /// `form-action` sources a page with provider buttons needs (the
    /// authorization endpoints the start route redirects to).
    pub fn form_action_sources(&self, issuer: Issuer) -> Vec<String> {
        self.providers
            .iter()
            .filter(|entry| entry.issuer == issuer)
            .filter_map(|entry| entry.form_action.clone())
            .collect()
    }

    fn federation(&self) -> Result<&Federation, AppError> {
        self.federation
            .as_deref()
            .ok_or_else(|| AppError::internal(&"social sign-in without a federation client"))
    }
}

// ---- Routes ------------------------------------------------------------------

/// The issuer's federation routes (the router carries the issuer).
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/federation/{provider}/start", post(start))
        .route(
            "/federation/{provider}/callback",
            get(callback_query).post(callback_form_post),
        )
        .route("/federation/{provider}/finish", get(finish_form_post))
        .route("/federation/verify", post(verify))
        .route("/federation/verify/resend", post(resend))
}

/// WeldID's callback for `provider` on `issuer`, from `public_url` only.
fn callback_uri(state: &AppState, issuer: Issuer, provider: SocialProvider) -> String {
    format!(
        "{}{}/federation/{provider}/callback",
        state.config.public_url,
        issuer.path_prefix()
    )
}

pub(crate) fn binding_cookie(token: &str, mode: ResponseMode) -> HeaderValue {
    let same_site = match mode {
        ResponseMode::FormPost => "None",
        ResponseMode::Query => "Lax",
    };
    let value = format!(
        "{BINDING_COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite={same_site}; Max-Age={}",
        STATE_LIFETIME.whole_seconds()
    );
    // The token is base64url and the rest fixed: always a valid value.
    HeaderValue::from_str(&value).unwrap_or_else(|_| HeaderValue::from_static(""))
}

fn clear_binding_cookie() -> HeaderValue {
    HeaderValue::from_static(
        "__Host-weldid_fed=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0",
    )
}

pub(crate) fn pending_aad(id: &str) -> String {
    format!("weldid:federation-state:{id}")
}

fn identity_aad(id: &str) -> String {
    format!("weldid:federation-identity:{id}")
}

/// The verified identity as the server keeps it between requests (sealed
/// on the state row; never in the browser).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredIdentity {
    provider_id: String,
    issuer: String,
    subject: String,
    email: Option<String>,
    email_verified: bool,
    name: Option<String>,
    given_name: Option<String>,
    family_name: Option<String>,
    picture: Option<String>,
    locale: Option<String>,
}

fn seal_identity(
    state: &AppState,
    id: &str,
    identity: &StoredIdentity,
) -> Result<Vec<u8>, AppError> {
    let bytes = serde_json::to_vec(identity).map_err(|error| AppError::internal(&error))?;
    Ok(state.sealer.seal(&bytes, &identity_aad(id))?)
}

fn open_identity(state: &AppState, row: &FederationState) -> Result<StoredIdentity, AppError> {
    let sealed = row
        .identity_sealed
        .as_deref()
        .ok_or_else(|| AppError::internal(&"federation state without an identity"))?;
    let bytes = state.sealer.open(sealed, &identity_aad(&row.id))?;
    serde_json::from_slice(&bytes).map_err(|error| AppError::internal(&error))
}

// ---- Start -------------------------------------------------------------------

/// The start form: the auth request of a sign-in, or `purpose=link`.
#[derive(Debug, Deserialize)]
pub struct StartForm {
    #[serde(default)]
    pub ar: Option<String>,
    #[serde(default)]
    pub purpose: Option<String>,
}

/// `POST P/federation/{provider}/start`: stores the state row and sends
/// the browser to the provider, with the binding cookie.
pub async fn start(
    State(state): State<AppState>,
    ctx: RequestCtx,
    session: BrowserSession,
    Path(provider): Path<String>,
    CsrfForm(form): CsrfForm<StartForm>,
) -> Result<Response, AppError> {
    let issuer = session.issuer;
    let entry = state
        .social
        .provider(issuer, &provider)
        .ok_or_else(AppError::not_found)?;
    state
        .rate_limit(Rule::AuthorizePerIp, issuer, &ip_key(&ctx))
        .await?;
    let now = state.now();
    let (purpose, auth_request, link_user_id) = if form.purpose.as_deref() == Some("link") {
        // Linking adds a way to sign in: a factor proven in the last 10
        // minutes (rule 3).
        let user = match session.user_id() {
            Some(id) => state
                .store
                .find_user_by_id(issuer, id)
                .await?
                .filter(is_active),
            None => None,
        };
        let Some(user) = user else {
            return Ok(redirect_to_step(issuer, LOGIN_PATH, None));
        };
        // An address that must sign in through SSO gains nothing from a
        // social account.
        if crate::sso::is_enforced(&state, issuer, &user.email_normalized).await? {
            return Err(AppError::sso_required(issuer));
        }
        match assess_session(
            &state,
            issuer,
            &session.row,
            &user,
            &Requirement::sensitive_action(),
        )
        .await?
        {
            Assessment::Satisfied { .. } => {}
            other => return Ok(reauth_step(issuer, &other)),
        }
        (FederationPurpose::Link, None, Some(user.id))
    } else {
        let ar = load_auth_request(&state, &session, form.ar.as_deref()).await?;
        (FederationPurpose::SignIn, ar, None)
    };
    let hint = auth_request
        .as_ref()
        .and_then(|ar| ar.login_hint.as_deref());
    let begun = state
        .social
        .federation()?
        .begin(
            &entry.config,
            &callback_uri(&state, issuer, entry.provider),
            hint,
        )
        .await;
    let started = match begun {
        Ok(started) => started,
        Err(error) => {
            tracing::warn!(%issuer, provider = %entry.provider, error = %error, "social sign-in could not start");
            let retry = retry_path(issuer, purpose, auth_request.as_ref().map(|ar| &ar.id));
            return Ok(failure_page(
                &state,
                &ctx,
                Some(&session),
                entry.provider,
                Failure::Failed,
                retry,
            ));
        }
    };
    let id = generate("fst");
    let pending =
        serde_json::to_vec(&started.pending).map_err(|error| AppError::internal(&error))?;
    let binding = new_token();
    state
        .store
        .create_federation_state(
            state.store.pool(),
            issuer,
            &NewFederationState {
                id: id.clone(),
                state_hash: state_hash(&started.state).to_vec(),
                session_id: session.id().clone(),
                binding_hash: sha256(binding.as_bytes()).to_vec(),
                provider_id: entry.provider.as_str().to_owned(),
                purpose,
                auth_request_id: auth_request.as_ref().map(|ar| ar.id.clone()),
                link_user_id,
                pending_sealed: state.sealer.seal(&pending, &pending_aad(&id))?,
                expires_at: now + STATE_LIFETIME,
            },
            now,
        )
        .await?;
    let mut response = see_other(started.url.as_str());
    response.headers_mut().append(
        SET_COOKIE,
        binding_cookie(&binding, started.pending.response_mode),
    );
    Ok(response)
}

// ---- Callback ----------------------------------------------------------------

/// What a provider sends back (query or form).
#[derive(Debug, Default, Deserialize)]
pub struct CallbackParams {
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    /// Apple's unsigned `user` field (name on the first sign-in only).
    #[serde(default)]
    pub user: Option<String>,
}

/// Why a callback failed, as the error page says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Failure {
    Failed,
    Cancelled,
    NoEmail,
}

fn retry_path(
    issuer: Issuer,
    purpose: FederationPurpose,
    auth_request: Option<&AuthRequestId>,
) -> String {
    match purpose {
        FederationPurpose::SignIn => step_path(issuer, LOGIN_PATH, auth_request),
        FederationPurpose::Link => format!("{}/account/linked", issuer.path_prefix()),
    }
}

/// The error page of a callback (status 400), never a redirect.
fn failure_page(
    state: &AppState,
    ctx: &RequestCtx,
    session: Option<&BrowserSession>,
    provider: SocialProvider,
    failure: Failure,
    retry: String,
) -> Response {
    let (title, message, label) = match failure {
        Failure::Failed => (
            "error.federation_failed.title",
            "error.federation_failed.message",
            "action.try_again",
        ),
        Failure::Cancelled => (
            "error.federation_cancelled.title",
            "error.federation_cancelled.message",
            "action.try_again",
        ),
        Failure::NoEmail => (
            "error.federation_no_email.title",
            "error.federation_no_email.message",
            "action.go_to_sign_in",
        ),
    };
    let mut page = PageCtx::new(ctx).status(StatusCode::BAD_REQUEST);
    if let Some(session) = session {
        page = page.session(session);
    }
    render_page(
        state,
        page,
        Page::FederationError(FederationError {
            title: title.to_owned(),
            message: message.to_owned(),
            provider_name: provider.display_name().to_owned(),
            action: Some(ErrorAction {
                href: retry,
                label: label.to_owned(),
            }),
        }),
    )
}

/// Records a refused callback (operator evidence; never a secret).
async fn record_refusal(
    state: &AppState,
    ctx: &RequestCtx,
    issuer: Issuer,
    provider: &str,
    reason: &'static str,
) -> Result<(), AppError> {
    crate::ops::count_sign_in_failure(issuer);
    Audit::new("federation_failed", state.now(), Some(ctx))
        .data(json!({ "provider": provider, "reason": reason }))
        .record(state, issuer)
        .await?;
    Ok(())
}

/// The reason recorded for a refusal of the federation client.
pub(crate) fn provider_error_reason(error: &ProviderError) -> &'static str {
    match error {
        ProviderError::TokenRefused(_) => "token_refused",
        ProviderError::NonceMismatch => "nonce_mismatch",
        ProviderError::IssuerMismatch
        | ProviderError::TenantMismatch
        | ProviderError::AudienceMismatch
        | ProviderError::AuthorizedPartyMismatch => "id_token_not_for_us",
        ProviderError::MissingClaim(_)
        | ProviderError::InvalidClaim(_)
        | ProviderError::MalformedIdToken
        | ProviderError::Expired
        | ProviderError::NotYetValid
        | ProviderError::IssuedInFuture
        | ProviderError::IssuedTooLongAgo => "id_token_invalid",
        ProviderError::AlgorithmNotAllowed
        | ProviderError::UnknownSigningKey
        | ProviderError::BadSignature => "id_token_signature",
        ProviderError::AddressRefused | ProviderError::UrlRefused(_) => "address_refused",
        ProviderError::ProviderMismatch => "provider_mismatch",
        _ => "provider_unavailable",
    }
}

/// How the callback arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Arrival {
    /// A top-level GET: the session cookie is there.
    Query,
    /// Apple's cross-site POST: no session cookie, the binding cookie only.
    FormPost,
}

/// `GET P/federation/{provider}/callback`.
pub async fn callback_query(
    State(state): State<AppState>,
    ctx: RequestCtx,
    Path(provider): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    OptionalBrowserSession(session): OptionalBrowserSession,
) -> Response {
    let ctx = at_path(&ctx, step_path(ctx.issuer, LOGIN_PATH, None));
    let params = serde_urlencoded::from_str(query.as_deref().unwrap_or_default());
    let response = match params {
        Ok(params) => {
            callback(
                &state,
                &ctx,
                &provider,
                params,
                &headers,
                session,
                Arrival::Query,
            )
            .await
        }
        Err(_) => Ok(unknown_failure(&state, &ctx, &provider)),
    };
    with_binding_cleared(response)
}

/// `POST P/federation/{provider}/callback`: Apple's `form_post`. Exempt
/// from the CSRF check (a cross-site POST carries neither the session
/// cookie nor a token): the state row and the binding cookie do that job.
pub async fn callback_form_post(
    State(state): State<AppState>,
    ctx: RequestCtx,
    Path(provider): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ctx = at_path(&ctx, step_path(ctx.issuer, LOGIN_PATH, None));
    let is_form = headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|mime| {
            mime.trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        });
    let params = is_form
        .then(|| serde_urlencoded::from_bytes::<CallbackParams>(&body).ok())
        .flatten();
    let response = match params {
        Some(params) => {
            callback(
                &state,
                &ctx,
                &provider,
                params,
                &headers,
                None,
                Arrival::FormPost,
            )
            .await
        }
        None => Ok(unknown_failure(&state, &ctx, &provider)),
    };
    with_binding_cleared(response)
}

/// `ctx` as if the page were at `path`: a callback's URL carries the code
/// and state (Apple's finish step the row id), which the pages' language
/// links must not repeat. They point at the sign-in page (or the page to
/// try again from) instead.
pub(crate) fn at_path(ctx: &RequestCtx, path: String) -> RequestCtx {
    let mut ctx = ctx.clone();
    ctx.path_and_query = path;
    ctx
}

/// The binding cookie is single use: every callback response clears it.
pub(crate) fn with_binding_cleared(response: Result<Response, AppError>) -> Response {
    let mut response = response.unwrap_or_else(IntoResponse::into_response);
    response
        .headers_mut()
        .append(SET_COOKIE, clear_binding_cookie());
    response
}

/// The failure page for a request that names no usable state.
fn unknown_failure(state: &AppState, ctx: &RequestCtx, provider: &str) -> Response {
    let issuer = ctx.issuer;
    match SocialProvider::parse(provider) {
        Some(provider) => failure_page(
            state,
            ctx,
            None,
            provider,
            Failure::Failed,
            step_path(issuer, LOGIN_PATH, None),
        ),
        None => AppError::not_found().into_response(),
    }
}

/// Steps 1 to 5 of the crate's contract, then the outcome.
#[allow(
    clippy::too_many_lines,
    reason = "the contract's checks in their order, in one place"
)]
async fn callback(
    state: &AppState,
    ctx: &RequestCtx,
    route_provider: &str,
    params: CallbackParams,
    headers: &HeaderMap,
    session: Option<BrowserSession>,
    arrival: Arrival,
) -> Result<Response, AppError> {
    let issuer = ctx.issuer;
    let now = state.now();
    let Some(page_provider) = SocialProvider::parse(route_provider) else {
        return Err(AppError::not_found());
    };
    // 1. The row of this state, on this issuer.
    let row = match params.state.as_deref() {
        Some(value) if !value.is_empty() && value.len() <= 512 => {
            state
                .store
                .find_federation_state_by_state_hash(issuer, &state_hash(value))
                .await?
        }
        _ => None,
    };
    let Some(row) = row else {
        record_refusal(state, ctx, issuer, route_provider, "unknown_state").await?;
        return Ok(unknown_failure(state, ctx, route_provider));
    };
    let retry = retry_path(issuer, row.purpose, row.auth_request_id.as_ref());
    let ctx = &at_path(ctx, retry.clone());
    let fail = |failure: Failure, session: Option<&BrowserSession>| {
        failure_page(state, ctx, session, page_provider, failure, retry.clone())
    };
    // 2. Consumed first, once, before anything else is looked at.
    if !state
        .store
        .consume_federation_state(state.store.pool(), issuer, &row.id, now)
        .await?
    {
        record_refusal(state, ctx, issuer, route_provider, "replayed_or_expired").await?;
        return Ok(fail(Failure::Failed, session.as_ref()));
    }
    // 3. The route's provider is the one the sign-in started with, and it
    //    is still enabled.
    let entry = match state.social.provider(issuer, route_provider) {
        Some(entry) if entry.provider.as_str() == row.provider_id => entry,
        _ => {
            record_refusal(state, ctx, issuer, route_provider, "provider").await?;
            return Ok(fail(Failure::Failed, session.as_ref()));
        }
    };
    // 4. The browser that started it: the binding cookie, and for a GET
    //    the session too.
    let bound = cookie(headers, BINDING_COOKIE)
        .is_some_and(|token| constant_time_eq(&sha256(token.as_bytes()), &row.binding_hash));
    let same_session = match arrival {
        Arrival::Query => session.as_ref().is_some_and(|s| *s.id() == row.session_id),
        Arrival::FormPost => true,
    };
    if !bound || !same_session {
        record_refusal(state, ctx, issuer, route_provider, "other_browser").await?;
        return Ok(fail(Failure::Failed, session.as_ref()));
    }
    if params.error.is_some() {
        record_refusal(state, ctx, issuer, route_provider, "cancelled").await?;
        return Ok(fail(Failure::Cancelled, session.as_ref()));
    }
    // 5. The pending authorization, then the code at the provider.
    let pending: Option<PendingAuthorization> = state
        .sealer
        .open(&row.pending_sealed, &pending_aad(&row.id))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok());
    let Some(pending) = pending else {
        record_refusal(state, ctx, issuer, route_provider, "pending").await?;
        return Ok(fail(Failure::Failed, session.as_ref()));
    };
    let expected = match pending.response_mode {
        ResponseMode::Query => Arrival::Query,
        ResponseMode::FormPost => Arrival::FormPost,
    };
    let Some(code) = params.code.as_deref().filter(|_| expected == arrival) else {
        record_refusal(state, ctx, issuer, route_provider, "response_mode").await?;
        return Ok(fail(Failure::Failed, session.as_ref()));
    };
    let identity = match state
        .social
        .federation()?
        .complete(&entry.config, &pending, code)
        .await
    {
        Ok(identity) => identity,
        Err(error) => {
            tracing::warn!(%issuer, provider = %entry.provider, error = %error, "social sign-in refused");
            record_refusal(
                state,
                ctx,
                issuer,
                route_provider,
                provider_error_reason(&error),
            )
            .await?;
            return Ok(fail(Failure::Failed, session.as_ref()));
        }
    };
    // Apple's `user` field is unsigned: a name to prefill, nothing more.
    let apple_name = params.user.as_deref().and_then(parse_apple_user);
    let identity = StoredIdentity {
        provider_id: identity.provider_id,
        issuer: identity.issuer,
        subject: identity.subject,
        email: identity.email,
        email_verified: identity.email_verified,
        name: identity.name,
        given_name: identity
            .given_name
            .or_else(|| apple_name.as_ref().and_then(|n| n.given_name.clone())),
        family_name: identity
            .family_name
            .or_else(|| apple_name.as_ref().and_then(|n| n.family_name.clone())),
        picture: identity.picture,
        locale: identity.locale,
    };
    match (arrival, session) {
        (Arrival::FormPost, _) => {
            // The cross-site POST stores the identity; the same-site GET
            // that follows carries the session and finishes.
            let stored = state
                .store
                .complete_federation_state(
                    state.store.pool(),
                    issuer,
                    &row.id,
                    &FederationCompletion {
                        identity_sealed: seal_identity(state, &row.id, &identity)?,
                        awaiting: Awaiting::Finish,
                        link_user_id: None,
                        expires_at: now + PENDING_IDENTITY_LIFETIME,
                    },
                    None,
                    now,
                )
                .await?;
            if !stored {
                return Ok(fail(Failure::Failed, None));
            }
            Ok(see_other(&format!(
                "{}/federation/{}/finish?s={}",
                issuer.path_prefix(),
                entry.provider,
                row.id
            )))
        }
        (Arrival::Query, Some(session)) => {
            conclude(state, ctx, &session, &row, entry, identity, None).await
        }
        (Arrival::Query, None) => Ok(fail(Failure::Failed, None)),
    }
}

/// `GET P/federation/{provider}/finish?s=`: after Apple's POST, in the
/// browser's own session: the row must be completed, unused, of this
/// session and provider; it is used once.
pub async fn finish_form_post(
    State(state): State<AppState>,
    ctx: RequestCtx,
    Path(provider): Path<String>,
    RawQuery(query): RawQuery,
    OptionalBrowserSession(session): OptionalBrowserSession,
) -> Result<Response, AppError> {
    let issuer = ctx.issuer;
    let ctx = at_path(&ctx, step_path(issuer, LOGIN_PATH, None));
    let Some(page_provider) = SocialProvider::parse(&provider) else {
        return Err(AppError::not_found());
    };
    let id = query_param(query.as_deref(), "s").filter(|id| is_valid("fst", id));
    let used = match (&id, &session) {
        (Some(id), Some(session)) => {
            state
                .store
                .use_federation_state(
                    state.store.pool(),
                    issuer,
                    id,
                    session.id(),
                    Awaiting::Finish,
                    state.now(),
                )
                .await?
        }
        _ => None,
    };
    let entry = state.social.provider(issuer, &provider);
    let (Some(row), Some(session), Some(entry)) = (used, session, entry) else {
        record_refusal(&state, &ctx, issuer, &provider, "finish").await?;
        return Ok(failure_page(
            &state,
            &ctx,
            None,
            page_provider,
            Failure::Failed,
            step_path(issuer, LOGIN_PATH, None),
        ));
    };
    let retry = retry_path(issuer, row.purpose, row.auth_request_id.as_ref());
    let ctx = at_path(&ctx, retry.clone());
    if entry.provider.as_str() != row.provider_id {
        record_refusal(&state, &ctx, issuer, &provider, "provider").await?;
        return Ok(failure_page(
            &state,
            &ctx,
            Some(&session),
            page_provider,
            Failure::Failed,
            retry,
        ));
    }
    let identity = open_identity(&state, &row)?;
    conclude(
        &state,
        &ctx,
        &session,
        &row,
        entry,
        identity,
        Some(Awaiting::Finish),
    )
    .await
}

// ---- Outcomes ----------------------------------------------------------------

/// A verified identity, in the session of the browser that started the
/// sign-in. `from` is the stage the row's stored identity was used by, if
/// any (Apple's finish step).
async fn conclude(
    state: &AppState,
    ctx: &RequestCtx,
    session: &BrowserSession,
    row: &FederationState,
    entry: &SocialEntry,
    identity: StoredIdentity,
    from: Option<Awaiting>,
) -> Result<Response, AppError> {
    match row.purpose {
        FederationPurpose::Link => {
            link_to_signed_in(state, ctx, session, row, entry, &identity).await
        }
        FederationPurpose::SignIn => {
            sign_in_with(state, ctx, session, row, entry, identity, from).await
        }
    }
}

/// The outcomes of a verified sign-in (see the module documentation).
#[allow(clippy::too_many_lines, reason = "the outcomes, in their order")]
async fn sign_in_with(
    state: &AppState,
    ctx: &RequestCtx,
    session: &BrowserSession,
    row: &FederationState,
    entry: &SocialEntry,
    identity: StoredIdentity,
    from: Option<Awaiting>,
) -> Result<Response, AppError> {
    let issuer = session.issuer;
    let now = state.now();
    let ar = match &row.auth_request_id {
        Some(id) => Some(reload_auth_request(state, session, id).await?),
        None => None,
    };
    let ar_id = ar.as_ref().map(|ar| &ar.id);

    // Linked: by the provider's own id of the person, never by email.
    if let Some(link) = state
        .store
        .find_linked_identity(
            issuer,
            &identity.provider_id,
            &identity.issuer,
            &identity.subject,
        )
        .await?
    {
        match state.store.find_user_by_id(issuer, &link.user_id).await? {
            Some(user) if is_active(&user) => {
                state
                    .store
                    .touch_linked_identity(
                        state.store.pool(),
                        issuer,
                        &link.id,
                        identity.email.as_deref(),
                        now,
                    )
                    .await?;
                return signed_in(state, ctx, session, &user, ar_id, true).await;
            }
            Some(_) => {
                return Err(AppError::forbidden(
                    "account_disabled",
                    "This account is disabled.",
                ));
            }
            None => {
                // A link to a user that no longer exists: gone with it.
                state
                    .store
                    .delete_linked_identity(state.store.pool(), issuer, &link.id, &link.user_id)
                    .await?;
            }
        }
    }

    let email = identity
        .email
        .as_deref()
        .and_then(|email| NormalizedEmail::parse(email).ok());
    let Some(email) = email else {
        return Ok(failure_page(
            state,
            ctx,
            Some(session),
            entry.provider,
            Failure::NoEmail,
            step_path(issuer, "/signup", ar_id),
        ));
    };
    let existing = state
        .store
        .find_user_by_email(issuer, &email.normalized)
        .await?;

    if !identity.email_verified {
        return verify_first(
            state, ctx, session, row, entry, &identity, &email, existing, ar, from,
        )
        .await;
    }
    if let Some(user) = existing {
        // Never linked by email: the person signs in to that account first.
        let stored = state
            .store
            .complete_federation_state(
                state.store.pool(),
                issuer,
                &row.id,
                &FederationCompletion {
                    identity_sealed: seal_identity(state, &row.id, &identity)?,
                    awaiting: Awaiting::Link,
                    link_user_id: Some(user.id.clone()),
                    expires_at: now + PENDING_IDENTITY_LIFETIME,
                },
                from,
                now,
            )
            .await?;
        if !stored {
            return Err(super::expired(issuer));
        }
        let flow = create_flow(
            state,
            session,
            &FlowSpec {
                kind: FlowKind::SignIn,
                auth_request: ar.as_ref(),
                email_display: &email.display,
                email_normalized: &email.normalized,
                user: None,
            },
        )
        .await?;
        return Ok(show(
            state,
            ctx,
            session,
            ar.as_ref(),
            StatusCode::OK,
            Page::FederationConnect(FederationConnect {
                flow: flow.id.to_string(),
                email: email.display,
                provider_name: entry.provider.display_name().to_owned(),
                errors: Errors::none(),
            }),
        ));
    }
    if !state.policy(issuer).self_registration {
        return Err(AppError::signup_disabled());
    }
    state
        .rate_limit(Rule::SignUpPerIp, issuer, &ip_key(ctx))
        .await?;
    let Some(user) = create_account(state, ctx, issuer, entry.provider, &identity, &email).await?
    else {
        // Taken or linked a moment ago by a parallel request.
        return Err(super::expired(issuer));
    };
    signed_in(state, ctx, session, &user, ar_id, false).await
}

/// Binds the session to `user` with the federated factor and finishes; a
/// "new sign-in" email for a device not among the last sign-ins, as for a
/// password (`notify` false for a brand-new account).
async fn signed_in(
    state: &AppState,
    ctx: &RequestCtx,
    session: &BrowserSession,
    user: &User,
    auth_request: Option<&AuthRequestId>,
    notify: bool,
) -> Result<Response, AppError> {
    let known_device = !notify || super::login::is_known_device(state, user, ctx).await?;
    let bound = bind_user(state, session, user, FactorKind::Federated).await?;
    let response = after_bind(
        state,
        ctx,
        &bound,
        user,
        FactorKind::Federated,
        auth_request,
    )
    .await?;
    if !known_device {
        let locale = email_locale(Some(user), ctx);
        send_email(
            state,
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

/// A new account from a verified identity: the address verified, the
/// identity linked, `user.created`, in one transaction. `None` when the
/// address was taken, or the identity linked, meanwhile.
async fn create_account(
    state: &AppState,
    ctx: &RequestCtx,
    issuer: Issuer,
    provider: SocialProvider,
    identity: &StoredIdentity,
    email: &NormalizedEmail,
) -> Result<Option<User>, AppError> {
    let now = state.now();
    let given = identity
        .given_name
        .as_deref()
        .and_then(|name| clean_name(name, false).ok().flatten());
    let family = identity
        .family_name
        .as_deref()
        .and_then(|name| clean_name(name, false).ok().flatten());
    let name = identity
        .name
        .as_deref()
        .and_then(|name| clean_name(name, false).ok().flatten())
        .unwrap_or_else(|| full_name(given.as_deref(), family.as_deref()));
    let locale = identity
        .locale
        .as_deref()
        .and_then(Locale::parse_tag)
        .or_else(|| (ctx.locale.source != LocaleSource::Default).then_some(ctx.locale.locale));
    let new = NewUser {
        id: UserId::generate(),
        email: email.display.clone(),
        email_normalized: email.normalized.clone(),
        email_verified_at: Some(now),
        name,
        given_name: given,
        family_name: family,
        picture_url: identity.picture.clone(),
        locale,
        password_hash: None,
        metadata: json!({}),
    };
    let store = &state.store;
    let mut tx = store.begin().await?;
    let user = match store.create_user(&mut *tx, issuer, &new, now).await {
        Ok(user) => user,
        Err(StoreError::EmailTaken) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    match store
        .create_linked_identity(&mut *tx, issuer, &new_link(&user.id, identity), now)
        .await
    {
        Ok(_) => {}
        Err(StoreError::Conflict { constraint }) if constraint == LINKED_IDENTITY_CONSTRAINT => {
            return Ok(None);
        }
        Err(error) => return Err(error.into()),
    }
    for event in [
        Audit::new("account_created", now, Some(ctx))
            .user(&user.id)
            .data(json!({ "via": provider.as_str() })),
        Audit::new("identity_linked", now, Some(ctx))
            .user(&user.id)
            .data(json!({ "provider": provider.as_str() })),
    ] {
        store
            .append_audit_event(&mut *tx, issuer, &event.into_event())
            .await?;
    }
    store
        .append_outbox_event(
            &mut *tx,
            issuer,
            &crate::account::user_event("user.created", &user, &state.config.public_url, now),
        )
        .await?;
    tx.commit().await.map_err(StoreError::from)?;
    Ok(Some(user))
}

fn new_link(user_id: &UserId, identity: &StoredIdentity) -> NewLinkedIdentity {
    NewLinkedIdentity {
        id: generate("fid"),
        user_id: user_id.clone(),
        provider_id: identity.provider_id.clone(),
        provider_issuer: identity.issuer.clone(),
        subject: identity.subject.clone(),
        email: identity.email.clone(),
    }
}

/// What linking an identity to a user did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkOutcome {
    Linked,
    AlreadyLinked,
    /// Linked to another user.
    Taken,
}

/// Links `identity` to `user` (audit `identity_linked`, `user.updated`),
/// unless it is linked already.
async fn link_identity(
    state: &AppState,
    ctx: Option<&RequestCtx>,
    issuer: Issuer,
    user: &User,
    identity: &StoredIdentity,
) -> Result<LinkOutcome, AppError> {
    let now = state.now();
    if let Some(existing) = state
        .store
        .find_linked_identity(
            issuer,
            &identity.provider_id,
            &identity.issuer,
            &identity.subject,
        )
        .await?
    {
        return Ok(if existing.user_id == user.id {
            LinkOutcome::AlreadyLinked
        } else {
            LinkOutcome::Taken
        });
    }
    let store = &state.store;
    let mut tx = store.begin().await?;
    match store
        .create_linked_identity(&mut *tx, issuer, &new_link(&user.id, identity), now)
        .await
    {
        Ok(_) => {}
        Err(StoreError::Conflict { constraint }) if constraint == LINKED_IDENTITY_CONSTRAINT => {
            return Ok(LinkOutcome::Taken);
        }
        Err(error) => return Err(error.into()),
    }
    store
        .append_audit_event(
            &mut *tx,
            issuer,
            &Audit::new("identity_linked", now, ctx)
                .user(&user.id)
                .data(json!({ "provider": identity.provider_id }))
                .into_event(),
        )
        .await?;
    store
        .append_outbox_event(
            &mut *tx,
            issuer,
            &crate::account::user_event("user.updated", user, &state.config.public_url, now),
        )
        .await?;
    tx.commit().await.map_err(StoreError::from)?;
    Ok(LinkOutcome::Linked)
}

/// Linking from the account page: the signed-in user who started it, in
/// this session, gets the identity; then back to `P/account/linked`.
async fn link_to_signed_in(
    state: &AppState,
    ctx: &RequestCtx,
    session: &BrowserSession,
    row: &FederationState,
    entry: &SocialEntry,
    identity: &StoredIdentity,
) -> Result<Response, AppError> {
    let issuer = session.issuer;
    let user = match (&row.link_user_id, session.user_id()) {
        (Some(expected), Some(current)) if expected == current => state
            .store
            .find_user_by_id(issuer, current)
            .await?
            .filter(is_active),
        _ => None,
    };
    let Some(user) = user else {
        record_refusal(state, ctx, issuer, entry.provider.as_str(), "link_user").await?;
        return Ok(failure_page(
            state,
            ctx,
            Some(session),
            entry.provider,
            Failure::Failed,
            format!("{}/account/linked", issuer.path_prefix()),
        ));
    };
    let outcome = link_identity(state, Some(ctx), issuer, &user, identity).await?;
    let done = match outcome {
        LinkOutcome::Linked => "linked",
        LinkOutcome::AlreadyLinked => "already",
        LinkOutcome::Taken => "taken",
    };
    Ok(see_other(&format!(
        "{}/account/linked?done={done}",
        issuer.path_prefix()
    )))
}

/// Called by `finish` once a session is satisfied: links an identity that
/// waits for this session's user (the "connect your account" page), when
/// that user proved a first factor after the identity was stored.
pub async fn link_pending(
    state: &AppState,
    session: &BrowserSession,
    user: &User,
) -> Result<(), AppError> {
    let issuer = session.issuer;
    let now = state.now();
    let Some(row) = state
        .store
        .find_pending_federation_link(issuer, session.id(), &user.id, now)
        .await?
    else {
        return Ok(());
    };
    let since = row.completed_at.unwrap_or(row.created_at);
    let proven_since = session
        .factors()
        .iter()
        .any(|factor| factor.kind.is_first_factor() && factor.at >= since);
    if !proven_since {
        return Ok(());
    }
    let Some(row) = state
        .store
        .use_federation_state(
            state.store.pool(),
            issuer,
            &row.id,
            session.id(),
            Awaiting::Link,
            now,
        )
        .await?
    else {
        return Ok(());
    };
    if state.social.provider(issuer, &row.provider_id).is_none() {
        return Ok(());
    }
    let identity = open_identity(state, &row)?;
    let outcome = link_identity(state, None, issuer, user, &identity).await?;
    if outcome == LinkOutcome::Taken {
        tracing::info!(%issuer, provider = %row.provider_id, "pending identity was linked to another user meanwhile");
    }
    Ok(())
}

// ---- Unverified email: the code first ----------------------------------------

/// The data of a federated sign-up flow: the address, the provider, and
/// (only when a real code went out) the state row holding the identity.
fn verify_flow_data(email: &str, provider: SocialProvider, row: Option<&str>) -> Value {
    let mut data = json!({ "email": email, "provider": provider.as_str() });
    if let Some(row) = row {
        data["federation"] = json!(row);
    }
    data
}

#[allow(clippy::too_many_arguments, reason = "one outcome, spelled out")]
async fn verify_first(
    state: &AppState,
    ctx: &RequestCtx,
    session: &BrowserSession,
    row: &FederationState,
    entry: &SocialEntry,
    identity: &StoredIdentity,
    email: &NormalizedEmail,
    existing: Option<User>,
    ar: Option<AuthRequest>,
    from: Option<Awaiting>,
) -> Result<Response, AppError> {
    let issuer = session.issuer;
    let now = state.now();
    limit_code_send(state, issuer, &email.normalized).await?;
    // A real code where the address has an active account (the code then
    // signs in to it, and the identity waits to be linked: never by email
    // alone) or where one can be made for it. A disabled account or closed
    // registration looks the same and gets a code that never matches.
    let owner = existing.as_ref().filter(|user| is_active(user));
    let real = match &existing {
        Some(user) => is_active(user),
        None => state.policy(issuer).self_registration,
    };
    if real {
        let stored = state
            .store
            .complete_federation_state(
                state.store.pool(),
                issuer,
                &row.id,
                &FederationCompletion {
                    identity_sealed: seal_identity(state, &row.id, identity)?,
                    awaiting: Awaiting::Verify,
                    link_user_id: owner.map(|user| user.id.clone()),
                    expires_at: now + PENDING_IDENTITY_LIFETIME,
                },
                from,
                now,
            )
            .await?;
        if !stored {
            return Err(super::expired(issuer));
        }
    }
    let flow = state
        .store
        .create_flow(
            state.store.pool(),
            issuer,
            &NewFlow {
                id: FlowId::generate(),
                session_id: session.id().clone(),
                kind: FlowKind::SignUp,
                auth_request_id: ar.as_ref().map(|ar| ar.id.clone()),
                email_normalized: Some(email.normalized.clone()),
                user_id: None,
                data: verify_flow_data(
                    &email.display,
                    entry.provider,
                    real.then_some(row.id.as_str()),
                ),
                expires_at: now + FLOW_LIFETIME,
            },
            now,
        )
        .await?;
    if real {
        send_code(state, ctx, issuer, &flow, &email.display, owner).await?;
    } else {
        store_decoy_code(state, issuer, &flow, CODE_PURPOSE).await?;
    }
    let step = Step {
        flow,
        auth_request: ar,
    };
    Ok(verify_page(
        state,
        ctx,
        session,
        &step,
        entry.provider,
        StatusCode::OK,
        None,
        Errors::none(),
    ))
}

/// Stores and emails a real code of a federated sign-up flow: a sign-in
/// code to the owner of an existing account (the code signs in to it), a
/// verification code to a new address.
async fn send_code(
    state: &AppState,
    ctx: &RequestCtx,
    issuer: Issuer,
    flow: &weldid_store::flows::Flow,
    to: &str,
    owner: Option<&User>,
) -> Result<(), AppError> {
    let code = store_code(state, issuer, flow, CODE_PURPOSE).await?;
    let minutes = code_minutes();
    let email = if owner.is_some() {
        AuthEmail::SignInCode { code, minutes }
    } else {
        AuthEmail::VerifyEmail { code, minutes }
    };
    send_email(state, to, email, email_locale(owner, ctx));
    Ok(())
}

#[allow(clippy::too_many_arguments, reason = "a page and its state")]
fn verify_page(
    state: &AppState,
    ctx: &RequestCtx,
    session: &BrowserSession,
    step: &Step,
    provider: SocialProvider,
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
        Page::FederationVerify(FederationVerify {
            flow: step.flow.id.to_string(),
            email: step.email_display(),
            provider_name: provider.display_name().to_owned(),
            notice: notice.map(str::to_owned),
            errors,
        }),
    )
}

/// A federated sign-up flow of this session (`data.provider` set), or the
/// expired page.
async fn load_verify_step(
    state: &AppState,
    session: &BrowserSession,
    flow: &str,
) -> Result<(Step, SocialProvider), AppError> {
    let step = load_step(state, session, flow, &[FlowKind::SignUp]).await?;
    let provider = step
        .flow
        .data
        .get("provider")
        .and_then(Value::as_str)
        .and_then(SocialProvider::parse)
        .ok_or_else(|| super::expired(session.issuer))?;
    Ok((step, provider))
}

/// `POST P/federation/verify`: the code proves the address. Without an
/// account, the account is created (verified), the identity linked, and the
/// session bound (federated, plus the email code); with one, the code signs
/// in to it (email code) and the identity waits to be linked once that
/// sign-in is complete.
#[allow(clippy::too_many_lines, reason = "the two outcomes of one code")]
pub async fn verify(
    State(state): State<AppState>,
    ctx: RequestCtx,
    session: BrowserSession,
    CsrfForm(form): CsrfForm<CodeForm>,
) -> Result<Response, AppError> {
    let issuer = session.issuer;
    let (step, provider) = load_verify_step(&state, &session, &form.flow).await?;
    let page = |status, errors| {
        verify_page(
            &state, &ctx, &session, &step, provider, status, None, errors,
        )
    };
    if weldid_core::codes::normalize_input(&form.code).is_empty() {
        return Ok(page(StatusCode::BAD_REQUEST, code_errors(None)));
    }
    let counted = match limit_code_check(
        &state,
        issuer,
        &ctx,
        step.email_normalized(),
        &step.flow,
        CODE_PURPOSE,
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
    let check = check_code(&state, issuer, &step.flow, CODE_PURPOSE, &form.code).await?;
    if check != Some(CodeCheck::Ok) {
        record_failure(&state, issuer, &ctx, None, "federated_email_code").await?;
        return Ok(page(StatusCode::BAD_REQUEST, code_errors(check)));
    }
    counted.passed(&state).await;
    let row_id = step
        .flow
        .data
        .get("federation")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| super::expired(issuer))?;
    consume(&state, &session, &step.flow).await?;
    let row = state
        .store
        .use_federation_state(
            state.store.pool(),
            issuer,
            &row_id,
            session.id(),
            Awaiting::Verify,
            state.now(),
        )
        .await?
        .ok_or_else(|| super::expired(issuer))?;
    let Some(entry) = state.social.provider(issuer, &row.provider_id) else {
        return Ok(failure_page(
            &state,
            &ctx,
            Some(&session),
            provider,
            Failure::Failed,
            step_path(issuer, LOGIN_PATH, step.auth_request_id()),
        ));
    };
    let identity = open_identity(&state, &row)?;
    let ar_id = step.auth_request_id();
    // Linked meanwhile (another tab): sign in as that user.
    if let Some(link) = state
        .store
        .find_linked_identity(
            issuer,
            &identity.provider_id,
            &identity.issuer,
            &identity.subject,
        )
        .await?
    {
        let user = state
            .store
            .find_user_by_id(issuer, &link.user_id)
            .await?
            .filter(is_active)
            .ok_or_else(|| super::expired(issuer))?;
        return signed_in(&state, &ctx, &session, &user, ar_id, true).await;
    }
    if let Some(owner_id) = &row.link_user_id {
        // The address has an account: the code signed in to it (as a code
        // on the sign-in page would), and the identity waits on the row to
        // be linked once that sign-in is complete, second factor included.
        let owner = state
            .store
            .find_user_by_id(issuer, owner_id)
            .await?
            .filter(|user| is_active(user) && user.email_normalized == step.email_normalized())
            .ok_or_else(|| super::expired(issuer))?;
        let now = state.now();
        let waiting = state
            .store
            .complete_federation_state(
                state.store.pool(),
                issuer,
                &row.id,
                &FederationCompletion {
                    identity_sealed: seal_identity(&state, &row.id, &identity)?,
                    awaiting: Awaiting::Link,
                    link_user_id: Some(owner.id.clone()),
                    expires_at: now + PENDING_IDENTITY_LIFETIME,
                },
                Some(Awaiting::Verify),
                now,
            )
            .await?;
        if !waiting {
            return Err(super::expired(issuer));
        }
        // As on the sign-in page: the code is all this browser proved, so a
        // never-verified account loses a password someone else may have
        // chosen before the identity waits to be linked to it.
        let owner =
            super::verify_by_code(&state, &ctx, &session, &owner, step.email_normalized(), now)
                .await?;
        let bound = bind_user(&state, &session, &owner, FactorKind::EmailCode).await?;
        return after_bind(&state, &ctx, &bound, &owner, FactorKind::EmailCode, ar_id).await;
    }
    if !state.policy(issuer).self_registration {
        return Err(AppError::signup_disabled());
    }
    state
        .rate_limit(Rule::SignUpPerIp, issuer, &ip_key(&ctx))
        .await?;
    let email =
        NormalizedEmail::parse(&step.email_display()).map_err(|_| super::expired(issuer))?;
    // The code proved the address, so the provider's word isn't needed.
    let Some(user) =
        create_account(&state, &ctx, issuer, entry.provider, &identity, &email).await?
    else {
        return Err(super::expired(issuer));
    };
    Audit::new("email_verified", state.now(), Some(&ctx))
        .user(&user.id)
        .record(&state, issuer)
        .await?;
    let bound = bind_user(&state, &session, &user, FactorKind::Federated).await?;
    let bound = add_factor(&state, &bound, FactorKind::EmailCode).await?;
    after_bind(&state, &ctx, &bound, &user, FactorKind::Federated, ar_id).await
}

/// `POST P/federation/verify/resend`: a new code (a decoy for an address
/// that can't get an account here).
pub async fn resend(
    State(state): State<AppState>,
    ctx: RequestCtx,
    session: BrowserSession,
    CsrfForm(form): CsrfForm<FlowForm>,
) -> Result<Response, AppError> {
    let issuer = session.issuer;
    let (step, provider) = load_verify_step(&state, &session, &form.flow).await?;
    if let Err(error) = limit_code_send(&state, issuer, step.email_normalized()).await {
        if is_rate_limited(&error) {
            return Ok(verify_page(
                &state,
                &ctx,
                &session,
                &step,
                provider,
                StatusCode::TOO_MANY_REQUESTS,
                None,
                Errors::form("err.rate_limited"),
            ));
        }
        return Err(error);
    }
    if step.flow.data.get("federation").is_some() {
        let owner = super::active_user_by_email(&state, issuer, step.email_normalized()).await?;
        send_code(
            &state,
            &ctx,
            issuer,
            &step.flow,
            &step.email_display(),
            owner.as_ref(),
        )
        .await?;
    } else {
        store_decoy_code(&state, issuer, &step.flow, CODE_PURPOSE).await?;
    }
    Ok(verify_page(
        &state,
        &ctx,
        &session,
        &step,
        provider,
        StatusCode::OK,
        Some("notice.code_sent"),
        Errors::none(),
    ))
}
