//! Signing in through a workspace's identity provider (platform issuer
//! only). See the module documentation of [`crate::sso`] and the contract in
//! `weldid_federation`'s crate documentation, which [`callback`] follows step
//! by step.
//!
//! | Route | Handler |
//! |---|---|
//! | `POST P/sso/start` | [`start`]: the `sign_in` flow of an address whose domain routes to a connection (`flow`, CSRF token) |
//! | `GET P/sso/{connection}/callback` | [`callback`]: the IdP's return (state, binding cookie and session) |
//!
//! The callback, in this order, any failure being the SSO error page (400,
//! never a redirect, never the reason): (1) the state row by `state_hash`
//! on the issuer; (2) consumed in one conditional `UPDATE` before anything
//! else (also when the IdP answered `error=`); (3) the connection is the
//! one the row names, the route names that same connection, and it is
//! still enabled: a callback is only ever validated against the connection
//! its state names (IdP confusion, Zitadel GHSA-x4c7-fpcx-w9q6); (4) the
//! binding cookie and the session are the browser's that started it; (5)
//! the code is redeemed and the ID token validated against that
//! connection's issuer, client id and nonce (rule 7); (6) **the domain
//! rule**: the email the IdP asserts is verified (its `email_verified`, or
//! the connection trusts its emails) and its domain is a verified domain of
//! this connection. Only then is an account used: the one linked to the
//! IdP's (`iss`, `sub`); else the one with that address, linked now (the
//! domain proof allows it); else a new one. The session is bound
//! ([`FactorKind::Sso`]), `sso.signed_in` goes to the outbox, and `finish`
//! decides the rest (a second factor the account or issuer requires, the
//! code).

use axum::Router;
use axum::extract::{Path, RawQuery, State};
use axum::response::Response;
use axum::routing::{get, post};
use http::header::SET_COOKIE;
use http::{HeaderMap, StatusCode};
use serde_json::json;
use weldid_core::Issuer;
use weldid_core::crypto::{constant_time_eq, new_token, sha256};
use weldid_core::email::NormalizedEmail;
use weldid_core::factor::FactorKind;
use weldid_core::ids::{AuthRequestId, SsoConnectionId, UserId, generate};
use weldid_core::locale::Locale;
use weldid_federation::{
    FederatedIdentity, PendingAuthorization, ResponseMode, STATE_LIFETIME, state_hash,
};
use weldid_mail::AuthEmail;
use weldid_store::StoreError;
use weldid_store::auth_requests::AuthRequest;
use weldid_store::federation::{
    FederationPurpose, FederationState, LINKED_IDENTITY_CONSTRAINT, LinkedIdentity,
    NewFederationState, NewLinkedIdentity,
};
use weldid_store::flows::FlowKind;
use weldid_store::outbox::NewOutboxEvent;
use weldid_store::sso::SsoConnection;
use weldid_store::users::{NewUser, User};
use weldid_ui::{Errors, LoginSso, Page};

use crate::account::device::Device;
use crate::account::{session_revoked_event, user_event};
use crate::audit::Audit;
use crate::error::AppError;
use crate::middleware::csrf::CsrfForm;
use crate::middleware::locale::{LocaleSource, cookie};
use crate::middleware::session::{BrowserSession, OptionalBrowserSession, bind_user};
use crate::oidc::complete::see_other;
use crate::ratelimit::Rule;
use crate::render::{PageCtx, RequestCtx, render_page};
use crate::signin::complete::LOGIN_PATH;
use crate::signin::federation::{
    BINDING_COOKIE, CallbackParams, at_path, binding_cookie, pending_aad, provider_error_reason,
    with_binding_cleared,
};
use crate::signin::login::{FlowForm, is_known_device};
use crate::signin::{
    FlowSpec, Step, after_bind, clean_name, create_flow, email_locale, expired, full_name, ip_key,
    is_active, load_step, send_email, step_path,
};
use crate::state::AppState;

/// The SSO routes. Mounted on the platform issuer only: the staff issuer
/// has no SSO, and these paths are 404 there.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/sso/start", post(start))
        .route("/sso/{connection}/callback", get(callback))
}

// ---- The SSO step of sign-in ---------------------------------------------------

/// The SSO page of a sign-in step: "Continue with {connection}", and,
/// unless the connection enforces SSO, another way. Its form ends in a
/// redirect to the connection's IdP, which `form-action` allows.
pub async fn page(
    state: &AppState,
    ctx: &RequestCtx,
    session: &BrowserSession,
    step: &Step,
    connection: &SsoConnection,
    status: StatusCode,
    errors: Errors,
) -> Response {
    let sources = super::form_action_sources(state, connection).await;
    let ctx = match &step.auth_request {
        Some(ar) => ctx.clone().with_auth_request_locale(ar),
        None => ctx.clone(),
    };
    render_page(
        state,
        PageCtx::new(&ctx)
            .session(session)
            .auth_request(step.auth_request.as_ref())
            .status(status)
            .form_action(&sources),
        Page::LoginSso(LoginSso {
            flow: step.flow.id.to_string(),
            email: step.email_display(),
            domain: super::email_domain(step.email_normalized()).to_owned(),
            connection_name: connection.display_name.clone(),
            enforced: connection.enforce_sso,
            errors,
        }),
    )
}

/// The SSO page for `email` when its domain routes to a connection (with
/// `only_enforced`, only when that connection enforces SSO), on a new
/// `sign_in` flow of the address, with `status`. `None` for every other
/// address.
pub async fn route_page(
    state: &AppState,
    ctx: &RequestCtx,
    session: &BrowserSession,
    auth_request: Option<&AuthRequest>,
    email: &NormalizedEmail,
    only_enforced: bool,
    status: StatusCode,
) -> Result<Option<Response>, AppError> {
    let Some(connection) = super::route_for(state, session.issuer, &email.normalized).await? else {
        return Ok(None);
    };
    if only_enforced && !connection.enforce_sso {
        return Ok(None);
    }
    let flow = create_flow(
        state,
        session,
        &FlowSpec {
            kind: FlowKind::SignIn,
            auth_request,
            email_display: &email.display,
            email_normalized: &email.normalized,
            user: None,
        },
    )
    .await?;
    let step = Step {
        flow,
        auth_request: auth_request.cloned(),
    };
    Ok(Some(
        page(
            state,
            ctx,
            session,
            &step,
            &connection,
            status,
            Errors::none(),
        )
        .await,
    ))
}

/// For a step of a flow whose address must sign in through SSO: the SSO
/// page instead (403), before any password or code is looked at, so the
/// answer says nothing about either. `None` when the address may use the
/// step.
pub async fn enforced_page(
    state: &AppState,
    ctx: &RequestCtx,
    session: &BrowserSession,
    step: &Step,
) -> Result<Option<Response>, AppError> {
    let connection = super::route_for(state, session.issuer, step.email_normalized()).await?;
    let Some(connection) = connection.filter(|connection| connection.enforce_sso) else {
        return Ok(None);
    };
    if step.flow.kind == FlowKind::SignIn {
        return Ok(Some(
            page(
                state,
                ctx,
                session,
                step,
                &connection,
                StatusCode::FORBIDDEN,
                Errors::none(),
            )
            .await,
        ));
    }
    let email =
        NormalizedEmail::parse(&step.email_display()).map_err(|_| expired(session.issuer))?;
    route_page(
        state,
        ctx,
        session,
        step.auth_request.as_ref(),
        &email,
        true,
        StatusCode::FORBIDDEN,
    )
    .await
}

// ---- Start -------------------------------------------------------------------------

/// `POST P/sso/start`: the `sign_in` flow of an address whose domain routes
/// to a connection (looked up again now: never a connection the form
/// names). Stores the state row, sets the binding cookie and sends the
/// browser to the IdP with the address as `login_hint`.
pub async fn start(
    State(state): State<AppState>,
    ctx: RequestCtx,
    session: BrowserSession,
    CsrfForm(form): CsrfForm<FlowForm>,
) -> Result<Response, AppError> {
    let issuer = session.issuer;
    let step = load_step(&state, &session, &form.flow, &[FlowKind::SignIn]).await?;
    let Some(connection) = super::route_for(&state, issuer, step.email_normalized()).await? else {
        return Err(expired(issuer));
    };
    state
        .rate_limit(Rule::AuthorizePerIp, issuer, &ip_key(&ctx))
        .await?;
    if connection.is_saml() {
        return super::saml::begin(&state, &ctx, &session, &step, &connection).await;
    }
    let provider = super::provider_config(&state, &connection)?;
    let begun = state
        .sso
        .federation()
        .begin(
            &provider,
            &super::callback_uri(&state, &connection.id),
            Some(&step.email_display()),
        )
        .await;
    let started = match begun {
        Ok(started) => started,
        Err(error) => {
            tracing::warn!(connection = %connection.id, error = %error, "SSO sign-in could not start");
            record_refusal(&state, &ctx, issuer, Some(&connection.id), "start_failed").await?;
            return Err(AppError::sso_failed(issuer));
        }
    };
    let now = state.now();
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
                provider_id: connection.id.as_str().to_owned(),
                purpose: FederationPurpose::SignIn,
                auth_request_id: step.auth_request_id().cloned(),
                link_user_id: None,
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

// ---- Callback ----------------------------------------------------------------------

/// Records a refused SSO sign-in (operator evidence; never a secret, a code
/// or a token).
pub(super) async fn record_refusal(
    state: &AppState,
    ctx: &RequestCtx,
    issuer: Issuer,
    connection: Option<&SsoConnectionId>,
    reason: &'static str,
) -> Result<(), AppError> {
    crate::ops::count_sign_in_failure(issuer);
    Audit::new("sso_failed", state.now(), Some(ctx))
        .data(json!({
            "connectionId": connection.map(SsoConnectionId::as_str),
            "reason": reason,
        }))
        .record(state, issuer)
        .await?;
    Ok(())
}

/// `GET P/sso/{connection}/callback`. Every response clears the binding
/// cookie.
pub async fn callback(
    State(state): State<AppState>,
    ctx: RequestCtx,
    Path(connection): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    OptionalBrowserSession(session): OptionalBrowserSession,
) -> Response {
    // The page's language links never repeat the code or the state.
    let ctx = at_path(&ctx, step_path(ctx.issuer, LOGIN_PATH, None));
    let response =
        match serde_urlencoded::from_str::<CallbackParams>(query.as_deref().unwrap_or_default()) {
            Ok(params) => handle(&state, &ctx, &connection, params, &headers, session).await,
            Err(_) => Err(AppError::sso_failed(ctx.issuer)),
        };
    with_binding_cleared(response)
}

/// Steps 1 to 6 (see the module documentation), then the outcome.
async fn handle(
    state: &AppState,
    ctx: &RequestCtx,
    route_connection: &str,
    params: CallbackParams,
    headers: &HeaderMap,
    session: Option<BrowserSession>,
) -> Result<Response, AppError> {
    let issuer = ctx.issuer;
    let now = state.now();
    let failed = || AppError::sso_failed(issuer);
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
        record_refusal(state, ctx, issuer, None, "unknown_state").await?;
        return Err(failed());
    };
    // 2. Consumed first, once, before anything else is looked at.
    if !state
        .store
        .consume_federation_state(state.store.pool(), issuer, &row.id, now)
        .await?
    {
        record_refusal(state, ctx, issuer, None, "replayed_or_expired").await?;
        return Err(failed());
    }
    // 3. The connection the state names; the route must name the same one,
    //    and it must still be enabled. Nothing is ever checked against
    //    another connection.
    let named = SsoConnectionId::parse(&row.provider_id)
        .filter(|id| id.as_str() == route_connection && row.purpose == FederationPurpose::SignIn);
    let connection = match &named {
        Some(id) => state.store.find_sso_connection_by_id(issuer, id).await?,
        None => None,
    };
    let Some(connection) = connection.filter(|connection| connection.enabled) else {
        record_refusal(state, ctx, issuer, named.as_ref(), "connection").await?;
        return Err(failed());
    };
    // 4. The browser that started it: the binding cookie and the session.
    let bound = cookie(headers, BINDING_COOKIE)
        .is_some_and(|token| constant_time_eq(&sha256(token.as_bytes()), &row.binding_hash));
    let session = session.filter(|session| *session.id() == row.session_id);
    let (true, Some(session)) = (bound, session) else {
        record_refusal(state, ctx, issuer, Some(&connection.id), "other_browser").await?;
        return Err(failed());
    };
    if params.error.is_some() {
        record_refusal(state, ctx, issuer, Some(&connection.id), "cancelled").await?;
        return Err(AppError::sso_cancelled(issuer));
    }
    // 5. The pending authorization, then the code at this connection's IdP.
    let pending: Option<PendingAuthorization> = state
        .sealer
        .open(&row.pending_sealed, &pending_aad(&row.id))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok());
    let code = params.code.as_deref();
    let (Some(pending), Some(code)) = (
        pending.filter(|pending| pending.response_mode == ResponseMode::Query),
        code,
    ) else {
        record_refusal(state, ctx, issuer, Some(&connection.id), "pending").await?;
        return Err(failed());
    };
    let provider = super::provider_config(state, &connection)?;
    let identity = match state
        .sso
        .federation()
        .complete(&provider, &pending, code)
        .await
    {
        Ok(identity) => identity,
        Err(error) => {
            tracing::warn!(connection = %connection.id, error = %error, "SSO sign-in refused");
            record_refusal(
                state,
                ctx,
                issuer,
                Some(&connection.id),
                provider_error_reason(&error),
            )
            .await?;
            return Err(failed());
        }
    };
    // 6. The domain rule.
    match domain_rule(state, &connection, &identity).await? {
        Ok(email) => conclude(state, ctx, &session, &row, &connection, &identity, &email).await,
        Err(reason) => {
            record_refusal(state, ctx, issuer, Some(&connection.id), reason).await?;
            Err(failed())
        }
    }
}

/// The address an SSO sign-in may use: the IdP asserted it, vouches for it
/// (`email_verified`, or the connection trusts its emails and the IdP
/// doesn't dispute it), and its domain is a verified domain of **this**
/// connection. Otherwise the reason of the refusal, and nothing is created,
/// linked or signed in.
///
/// `trustEmails` is for an IdP that says nothing (Entra ID sends no
/// `email_verified`). It never overrides an explicit "not verified", which a
/// self-service profile at a Keycloak, Auth0 or Okta tenant can produce for
/// anyone's address, nor a provider anyone can sign up to (Google's issuer
/// without a matching `hd`, Microsoft's personal accounts).
pub(super) async fn domain_rule(
    state: &AppState,
    connection: &SsoConnection,
    identity: &FederatedIdentity,
) -> Result<Result<NormalizedEmail, &'static str>, AppError> {
    let email = identity
        .email
        .as_deref()
        .and_then(|email| NormalizedEmail::parse(email).ok());
    let Some(email) = email else {
        return Ok(Err("no_email"));
    };
    if !(identity.email_verified || (connection.trust_emails && !identity.email_disputed)) {
        return Ok(Err("email_not_verified"));
    }
    if !state
        .store
        .is_verified_sso_domain_of(connection.issuer, &connection.id, email.domain())
        .await?
    {
        return Ok(Err("email_domain"));
    }
    Ok(Ok(email))
}

/// Whose account this is, and what happened to it.
struct Outcome {
    user: User,
    created: bool,
    linked: bool,
}

/// When the account `link` stands for has an address outside the proven
/// domains of `connection`, drops the link (audited) and says so: the IdP
/// no longer speaks for that account (rule 6).
async fn dropped_off_its_domains(
    state: &AppState,
    ctx: &RequestCtx,
    connection: &SsoConnection,
    link: &LinkedIdentity,
    user: &User,
) -> Result<bool, AppError> {
    let issuer = connection.issuer;
    let domain = user
        .email_normalized
        .rsplit_once('@')
        .map_or("", |(_, domain)| domain);
    if state
        .store
        .is_verified_sso_domain_of(issuer, &connection.id, domain)
        .await?
    {
        return Ok(false);
    }
    state
        .store
        .delete_linked_identity(state.store.pool(), issuer, &link.id, &link.user_id)
        .await?;
    Audit::new("identity_unlinked", state.now(), Some(ctx))
        .user(&user.id)
        .data(json!({
            "provider": "sso",
            "connectionId": connection.id.as_str(),
            "tenantRef": connection.tenant_ref,
            "reason": "outside_the_connections_domains",
        }))
        .record(state, issuer)
        .await?;
    Ok(true)
}

/// The account of a verified identity, then the sign-in.
pub(super) async fn conclude(
    state: &AppState,
    ctx: &RequestCtx,
    session: &BrowserSession,
    row: &FederationState,
    connection: &SsoConnection,
    identity: &FederatedIdentity,
    email: &NormalizedEmail,
) -> Result<Response, AppError> {
    let issuer = session.issuer;
    let now = state.now();
    let disabled = || AppError::forbidden("account_disabled", "This account is disabled.");
    let mut outcome = None;
    // Linked already: by the IdP's own id of the person, so an address
    // changed at the IdP keeps the link. But the IdP speaks only for its
    // connection's proven domains (rule 6): a link whose account has moved
    // off them (its address changed, or the domain is no longer this
    // connection's) stands for nobody any more. It goes, audited, and the
    // sign-in goes on as an unlinked one, by the address the IdP asserts
    // and the domain rule.
    if let Some(link) = state
        .store
        .find_linked_identity(
            issuer,
            connection.id.as_str(),
            &identity.issuer,
            &identity.subject,
        )
        .await?
    {
        match state.store.find_user_by_id(issuer, &link.user_id).await? {
            Some(user)
                if is_active(&user)
                    && dropped_off_its_domains(state, ctx, connection, &link, &user).await? => {}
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
                outcome = Some(Outcome {
                    user,
                    created: false,
                    linked: false,
                });
            }
            Some(_) => return Err(disabled()),
            None => {
                state
                    .store
                    .delete_linked_identity(state.store.pool(), issuer, &link.id, &link.user_id)
                    .await?;
            }
        }
    }
    let outcome = match outcome {
        Some(outcome) => outcome,
        None => match state
            .store
            .find_user_by_email(issuer, &email.normalized)
            .await?
        {
            // The workspace proved it owns the domain: the account of the
            // address is linked (unlike social sign-in, rule 6).
            Some(user) if is_active(&user) => Outcome {
                user: link_existing(state, ctx, session, &user, connection, identity)
                    .await?
                    .ok_or_else(|| expired(issuer))?,
                created: false,
                linked: true,
            },
            Some(_) => return Err(disabled()),
            None => Outcome {
                user: create_account(state, ctx, connection, identity, email)
                    .await?
                    .ok_or_else(|| expired(issuer))?,
                created: true,
                linked: true,
            },
        },
    };
    signed_in(
        state,
        ctx,
        session,
        connection,
        &outcome,
        row.auth_request_id.as_ref(),
    )
    .await
}

fn new_link(
    user_id: &UserId,
    connection: &SsoConnection,
    identity: &FederatedIdentity,
) -> NewLinkedIdentity {
    NewLinkedIdentity {
        id: generate("fid"),
        user_id: user_id.clone(),
        provider_id: connection.id.as_str().to_owned(),
        provider_issuer: identity.issuer.clone(),
        subject: identity.subject.clone(),
        email: identity.email.clone(),
    }
}

fn link_audit(
    kind: &str,
    ctx: &RequestCtx,
    user_id: &UserId,
    connection: &SsoConnection,
    now: time::OffsetDateTime,
) -> weldid_store::audit::NewAuditEvent {
    Audit::new(kind, now, Some(ctx))
        .user(user_id)
        .data(json!({
            "provider": "sso",
            "connectionId": connection.id.as_str(),
            "tenantRef": connection.tenant_ref,
        }))
        .into_event()
}

/// Links the identity to the existing account of its address, and marks
/// the address verified (the IdP vouched for it, on a domain the workspace
/// proved), in one transaction. `None` when the identity was linked
/// meanwhile by a parallel request.
///
/// An account whose address was never verified was never proven by the
/// address's owner: anyone could have signed it up (pre-account takeover).
/// Its password goes, and its sessions and refresh tokens (but this
/// browser's) are revoked, before the IdP's person takes it over.
async fn link_existing(
    state: &AppState,
    ctx: &RequestCtx,
    session: &BrowserSession,
    user: &User,
    connection: &SsoConnection,
    identity: &FederatedIdentity,
) -> Result<Option<User>, AppError> {
    let issuer = user.issuer;
    let now = state.now();
    let store = &state.store;
    let mut tx = store.begin().await?;
    match store
        .create_linked_identity(
            &mut *tx,
            issuer,
            &new_link(&user.id, connection, identity),
            now,
        )
        .await
    {
        Ok(_) => {}
        Err(StoreError::Conflict { constraint }) if constraint == LINKED_IDENTITY_CONSTRAINT => {
            return Ok(None);
        }
        Err(error) => return Err(error.into()),
    }
    let mut user = user.clone();
    store
        .append_audit_event(
            &mut *tx,
            issuer,
            &link_audit("identity_linked", ctx, &user.id, connection, now),
        )
        .await?;
    let mut revoked = Vec::new();
    if user.email_verified_at.is_none()
        && store
            .mark_user_email_verified(&mut *tx, issuer, &user.id, &user.email_normalized, now)
            .await?
    {
        user.email_verified_at = Some(now);
        user.updated_at = now;
        if user.password_hash.is_some() {
            store
                .set_user_password(&mut *tx, issuer, &user.id, None, now)
                .await?;
            user.password_hash = None;
            user.password_changed_at = Some(now);
        }
        revoked = store
            .revoke_user_sessions(&mut *tx, issuer, &user.id, Some(session.id()), now)
            .await?;
        store
            .append_audit_event(
                &mut *tx,
                issuer,
                &Audit::new("email_verified", now, Some(ctx))
                    .user(&user.id)
                    .data(json!({
                        "provider": "sso",
                        "connectionId": connection.id.as_str(),
                        "tenantRef": connection.tenant_ref,
                        "unprovenAccountReset": true,
                    }))
                    .into_event(),
            )
            .await?;
    }
    for session_id in &revoked {
        store
            .append_outbox_event(
                &mut *tx,
                issuer,
                &session_revoked_event(&user.id, session_id, "sso_claimed", now),
            )
            .await?;
    }
    store
        .append_outbox_event(
            &mut *tx,
            issuer,
            &user_event("user.updated", &user, &state.config.public_url, now),
        )
        .await?;
    tx.commit().await.map_err(StoreError::from)?;
    Ok(Some(user))
}

/// A new account for an address on a proven domain: verified, names from
/// the IdP, no password, the identity linked, `user.created`, in one
/// transaction. The issuer's self-registration switch doesn't apply: the
/// workspace provisions its people through its own IdP. `None` when the
/// address was taken, or the identity linked, meanwhile.
async fn create_account(
    state: &AppState,
    ctx: &RequestCtx,
    connection: &SsoConnection,
    identity: &FederatedIdentity,
    email: &NormalizedEmail,
) -> Result<Option<User>, AppError> {
    let issuer = connection.issuer;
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
        .create_linked_identity(
            &mut *tx,
            issuer,
            &new_link(&user.id, connection, identity),
            now,
        )
        .await
    {
        Ok(_) => {}
        Err(StoreError::Conflict { constraint }) if constraint == LINKED_IDENTITY_CONSTRAINT => {
            return Ok(None);
        }
        Err(error) => return Err(error.into()),
    }
    for kind in ["account_created", "identity_linked"] {
        store
            .append_audit_event(
                &mut *tx,
                issuer,
                &link_audit(kind, ctx, &user.id, connection, now),
            )
            .await?;
    }
    store
        .append_outbox_event(
            &mut *tx,
            issuer,
            &user_event("user.created", &user, &state.config.public_url, now),
        )
        .await?;
    tx.commit().await.map_err(StoreError::from)?;
    Ok(Some(user))
}

/// The `sso.signed_in` event WeldSuite reads from the feed: it adds the
/// person to the workspace (`tenantRef`) with the workspace's default role,
/// when they aren't a member yet.
pub fn signed_in_event(
    user: &User,
    connection: &SsoConnection,
    created: bool,
    linked: bool,
    at: time::OffsetDateTime,
) -> NewOutboxEvent {
    NewOutboxEvent {
        at,
        kind: super::SIGNED_IN_EVENT.to_owned(),
        user_id: Some(user.id.clone()),
        data: json!({
            "userId": user.id.as_str(),
            "email": user.email,
            "tenantRef": connection.tenant_ref,
            "connectionId": connection.id.as_str(),
            "created": created,
            "linked": linked,
        }),
    }
}

/// Binds the session (SSO factor), reports the sign-in to WeldSuite, and
/// finishes; a "new sign-in" email for a device not among the last
/// sign-ins of an existing account.
async fn signed_in(
    state: &AppState,
    ctx: &RequestCtx,
    session: &BrowserSession,
    connection: &SsoConnection,
    outcome: &Outcome,
    auth_request: Option<&AuthRequestId>,
) -> Result<Response, AppError> {
    let user = &outcome.user;
    let known_device = outcome.created || is_known_device(state, user, ctx).await?;
    let bound = bind_user(state, session, user, FactorKind::Sso).await?;
    state
        .store
        .append_outbox_event(
            state.store.pool(),
            session.issuer,
            &signed_in_event(
                user,
                connection,
                outcome.created,
                outcome.linked,
                state.now(),
            ),
        )
        .await?;
    let response = after_bind(state, ctx, &bound, user, FactorKind::Sso, auth_request).await?;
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
