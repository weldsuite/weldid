//! Signing in through a workspace's SAML identity provider (phase 5b;
//! platform issuer only). The protocol is `weldid_federation::saml` and its
//! strict profile; this module binds it to the browser and the connection,
//! the way the OpenID Connect callback does (see [`super::signin`]).
//!
//! | Route | Handler |
//! |---|---|
//! | `POST P/sso/start` | [`super::signin::start`], which calls [`begin`] for a SAML connection |
//! | `POST P/sso/{connection}/saml/acs` | [`acs`]: the IdP's cross-site POST (`SAMLResponse`, `RelayState`; the binding cookie, no session, no CSRF token) |
//! | `GET P/sso/{connection}/saml/finish` | [`finish`]: the same-site step after it (the session) |
//! | `GET P/sso/{connection}/saml/metadata` | [`metadata`]: WeldID's SP metadata for the connection (public) |
//!
//! The ACS, in this order, any failure being the SSO error page (400, never
//! a redirect, never the reason, and never anything of the request echoed
//! back: Zitadel's `/saml-post` XSS, GHSA-pr34-2v5x-6qjq): (1) the state
//! row by `RelayState` on the issuer; (2) consumed first, once; (3) the
//! connection is the one the row names, the route names that same one, and
//! it is an enabled SAML connection: a response is only ever checked
//! against the connection its sign-in started with, its IdP's entity id and
//! certificates, its own SP entity id and ACS URL (IdP confusion, Zitadel
//! GHSA-x4c7-fpcx-w9q6); (4) the binding cookie (`SameSite=None`, which the
//! IdP's cross-site POST carries); (5) the response passes the strict
//! profile against the request this sign-in sent (`InResponseTo` is its
//! `ID`, from the sealed pending part, never from the browser); (6) the
//! assertion's ID is used once per connection (the replay cache). Then the
//! identity is sealed on the row and the browser goes to the same-site
//! finish step, which needs the session that started the sign-in, applies
//! the domain rule and signs in like the OpenID Connect callback.

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use http::header::{CACHE_CONTROL, CONTENT_TYPE, SET_COOKIE};
use http::{HeaderMap, HeaderValue, StatusCode};
use serde::{Deserialize, Serialize};
use weldid_core::crypto::{constant_time_eq, new_token, sha256};
use weldid_core::ids::{SsoConnectionId, generate, is_valid};
use weldid_federation::saml::{
    self, Expected, IdpConfig, SamlError, SamlIdentity, SpConfig, authn_request,
};
use weldid_federation::{FederatedIdentity, ResponseMode, STATE_LIFETIME, state_hash};
use weldid_store::federation::{
    Awaiting, FederationCompletion, FederationPurpose, FederationState, NewFederationState,
};
use weldid_store::sso::SsoConnection;

use crate::error::AppError;
use crate::middleware::locale::query_param;
use crate::middleware::session::{BrowserSession, OptionalBrowserSession};
use crate::oidc::complete::see_other;
use crate::render::RequestCtx;
use crate::signin::Step;
use crate::signin::complete::LOGIN_PATH;
use crate::signin::federation::{
    BINDING_COOKIE, PENDING_IDENTITY_LIFETIME, at_path, binding_cookie, pending_aad,
    with_binding_cleared,
};
use crate::signin::step_path;
use crate::state::AppState;

use super::signin::{conclude, domain_rule, record_refusal};

/// The SAML routes of the platform issuer.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/sso/{connection}/saml/acs", post(acs))
        .route("/sso/{connection}/saml/finish", get(finish))
        .route("/sso/{connection}/saml/metadata", get(metadata))
}

/// WeldID's entity id at the connection's IdP: the URL of its metadata,
/// from `public_url` only. One per connection, so an assertion for one
/// connection (its audience) is refused at every other.
pub fn sp_entity_id(state: &AppState, id: &SsoConnectionId) -> String {
    format!("{}/sso/{id}/saml/metadata", state.config.public_url)
}

/// The connection's assertion consumer service (HTTP-POST).
pub fn acs_url(state: &AppState, id: &SsoConnectionId) -> String {
    format!("{}/sso/{id}/saml/acs", state.config.public_url)
}

/// What the sign-in keeps on the server between the request and the
/// response (sealed on the state row): the request's `ID`.
#[derive(Debug, Serialize, Deserialize)]
struct SamlPending {
    saml_request_id: String,
}

/// The verified identity between the ACS and the finish step (sealed on
/// the state row, AAD [`identity_aad`]; never in the browser).
#[derive(Debug, Serialize, Deserialize)]
struct SealedIdentity {
    issuer: String,
    subject: String,
    email: Option<String>,
    name: Option<String>,
    given_name: Option<String>,
    family_name: Option<String>,
}

fn identity_aad(row_id: &str) -> String {
    format!("weldid:sso-saml-identity:{row_id}")
}

impl SealedIdentity {
    fn from_saml(identity: &SamlIdentity) -> SealedIdentity {
        SealedIdentity {
            issuer: identity.issuer.clone(),
            subject: identity.subject.clone(),
            email: identity.email.clone(),
            name: identity.name.clone(),
            given_name: identity.given_name.clone(),
            family_name: identity.family_name.clone(),
        }
    }

    /// The federation crate's view, for the domain rule and the sign-in.
    /// SAML has no `email_verified`: the connection's `trust_emails`
    /// decides (rule 6).
    fn into_federated(self, connection: &SsoConnection) -> FederatedIdentity {
        FederatedIdentity {
            provider_id: connection.id.as_str().to_owned(),
            issuer: self.issuer,
            subject: self.subject,
            email: self.email,
            email_verified: false,
            email_disputed: false,
            name: self.name,
            given_name: self.given_name,
            family_name: self.family_name,
            picture: None,
            locale: None,
        }
    }
}

// ---- Start ---------------------------------------------------------------------

/// The SAML half of `POST P/sso/start`: the state row (its state is the
/// `RelayState`, the request's `ID` sealed in it), the binding cookie for
/// the IdP's cross-site POST, and the browser to the IdP with the request.
pub async fn begin(
    state: &AppState,
    ctx: &RequestCtx,
    session: &BrowserSession,
    step: &Step,
    connection: &SsoConnection,
) -> Result<Response, AppError> {
    let issuer = session.issuer;
    let now = state.now();
    let Some(sso_url) = connection.saml_sso_url.as_deref() else {
        record_refusal(state, ctx, issuer, Some(&connection.id), "start_failed").await?;
        return Err(AppError::sso_failed(issuer));
    };
    let relay_state = new_token();
    // 256 random bits, base64url: an NCName after the underscore.
    let request_id = format!("_{}", new_token());
    let entity_id = sp_entity_id(state, &connection.id);
    let acs = acs_url(state, &connection.id);
    let request = match authn_request(
        &SpConfig {
            entity_id: &entity_id,
            acs_url: &acs,
        },
        sso_url,
        &request_id,
        &relay_state,
        now,
    ) {
        Ok(request) => request,
        Err(error) => {
            tracing::warn!(connection = %connection.id, error = %error, "SAML sign-in could not start");
            record_refusal(state, ctx, issuer, Some(&connection.id), "start_failed").await?;
            return Err(AppError::sso_failed(issuer));
        }
    };
    let id = generate("fst");
    let pending = serde_json::to_vec(&SamlPending {
        saml_request_id: request.request_id,
    })
    .map_err(|error| AppError::internal(&error))?;
    let binding = new_token();
    state
        .store
        .create_federation_state(
            state.store.pool(),
            issuer,
            &NewFederationState {
                id: id.clone(),
                state_hash: state_hash(&relay_state).to_vec(),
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
    let mut response = see_other(request.url.as_str());
    // The response comes back by a cross-site POST: `SameSite=None`.
    response
        .headers_mut()
        .append(SET_COOKIE, binding_cookie(&binding, ResponseMode::FormPost));
    Ok(response)
}

// ---- ACS -----------------------------------------------------------------------

/// The IdP's form (HTTP-POST binding).
#[derive(Debug, Default, Deserialize)]
struct AcsForm {
    #[serde(rename = "SAMLResponse", default)]
    saml_response: Option<String>,
    #[serde(rename = "RelayState", default)]
    relay_state: Option<String>,
}

fn is_form(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|mime| {
            mime.trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        })
}

/// `POST P/sso/{connection}/saml/acs`. Exempt from the CSRF check by
/// design (the IdP posts cross-site, with neither the session cookie nor a
/// token): the single-use state row and the binding cookie do that job.
/// Every response clears the binding cookie.
pub async fn acs(
    State(state): State<AppState>,
    ctx: RequestCtx,
    Path(connection): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ctx = at_path(&ctx, step_path(ctx.issuer, LOGIN_PATH, None));
    let form = is_form(&headers)
        .then(|| serde_urlencoded::from_bytes::<AcsForm>(&body).ok())
        .flatten();
    let response = match form {
        Some(form) => handle_acs(&state, &ctx, &connection, form, &headers).await,
        None => match record_refusal(&state, &ctx, ctx.issuer, None, "saml_malformed").await {
            Ok(()) => Err(AppError::sso_failed(ctx.issuer)),
            Err(error) => Err(error),
        },
    };
    with_binding_cleared(response)
}

/// Steps 1 to 6 (see the module documentation), then the hand-over to the
/// same-site finish step.
async fn handle_acs(
    state: &AppState,
    ctx: &RequestCtx,
    route_connection: &str,
    form: AcsForm,
    headers: &HeaderMap,
) -> Result<Response, AppError> {
    let issuer = ctx.issuer;
    let now = state.now();
    let failed = || AppError::sso_failed(issuer);
    // 1. The row of this RelayState, on this issuer.
    let row = match form.relay_state.as_deref() {
        Some(value) if !value.is_empty() && value.len() <= saml::MAX_RELAY_STATE_BYTES => {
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
    // 2. Consumed first, once.
    if !state
        .store
        .consume_federation_state(state.store.pool(), issuer, &row.id, now)
        .await?
    {
        record_refusal(state, ctx, issuer, None, "replayed_or_expired").await?;
        return Err(failed());
    }
    // 3. The connection the row names, which the route names too: an
    //    enabled SAML connection.
    let connection = connection_of(state, &row, route_connection).await?;
    let Some(connection) = connection else {
        let named = SsoConnectionId::parse(&row.provider_id);
        record_refusal(state, ctx, issuer, named.as_ref(), "connection").await?;
        return Err(failed());
    };
    // 4. The browser that started it (the session cookie doesn't come with
    //    a cross-site POST; the finish step checks it).
    let bound = crate::middleware::locale::cookie(headers, BINDING_COOKIE)
        .is_some_and(|token| constant_time_eq(&sha256(token.as_bytes()), &row.binding_hash));
    if !bound {
        record_refusal(state, ctx, issuer, Some(&connection.id), "other_browser").await?;
        return Err(failed());
    }
    // 5. The strict profile, against this connection and this sign-in's
    //    request.
    let pending: Option<SamlPending> = state
        .sealer
        .open(&row.pending_sealed, &pending_aad(&row.id))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok());
    let (Some(pending), Some(encoded)) = (pending, form.saml_response) else {
        record_refusal(state, ctx, issuer, Some(&connection.id), "pending").await?;
        return Err(failed());
    };
    let identity = match verify(state, &connection, pending.saml_request_id, encoded).await? {
        Ok(identity) => identity,
        Err(error) => {
            tracing::warn!(connection = %connection.id, error = %error, "SAML sign-in refused");
            record_refusal(state, ctx, issuer, Some(&connection.id), error.reason()).await?;
            return Err(failed());
        }
    };
    // 6. Once per connection.
    if !state
        .store
        .use_saml_assertion(
            state.store.pool(),
            issuer,
            &connection.id,
            &identity.assertion_id,
            now,
            identity.replay_until.max(now),
        )
        .await?
    {
        record_refusal(state, ctx, issuer, Some(&connection.id), "saml_replay").await?;
        return Err(failed());
    }
    let sealed = serde_json::to_vec(&SealedIdentity::from_saml(&identity))
        .map_err(|error| AppError::internal(&error))?;
    let stored = state
        .store
        .complete_federation_state(
            state.store.pool(),
            issuer,
            &row.id,
            &FederationCompletion {
                identity_sealed: state.sealer.seal(&sealed, &identity_aad(&row.id))?,
                awaiting: Awaiting::Finish,
                link_user_id: None,
                expires_at: now + PENDING_IDENTITY_LIFETIME,
            },
            None,
            now,
        )
        .await?;
    if !stored {
        return Err(failed());
    }
    Ok(see_other(&format!(
        "{}/sso/{}/saml/finish?s={}",
        issuer.path_prefix(),
        connection.id,
        row.id
    )))
}

/// The enabled SAML connection a row names, when the route names it too.
async fn connection_of(
    state: &AppState,
    row: &FederationState,
    route_connection: &str,
) -> Result<Option<SsoConnection>, AppError> {
    let named = SsoConnectionId::parse(&row.provider_id)
        .filter(|id| id.as_str() == route_connection && row.purpose == FederationPurpose::SignIn);
    let connection = match &named {
        Some(id) => {
            state
                .store
                .find_sso_connection_by_id(row.issuer, id)
                .await?
        }
        None => None,
    };
    Ok(connection.filter(|connection| connection.enabled && connection.is_saml()))
}

/// The strict profile, off the executor (xmlsec is C and CPU work).
async fn verify(
    state: &AppState,
    connection: &SsoConnection,
    request_id: String,
    encoded: String,
) -> Result<Result<SamlIdentity, SamlError>, AppError> {
    let entity_id = sp_entity_id(state, &connection.id);
    let acs = acs_url(state, &connection.id);
    let idp_entity_id = connection.saml_idp_entity_id.clone().unwrap_or_default();
    let certificates = connection.saml_certificates().to_vec();
    let now = state.now();
    tokio::task::spawn_blocking(move || {
        saml::verify_response(
            &encoded,
            &Expected {
                sp: SpConfig {
                    entity_id: &entity_id,
                    acs_url: &acs,
                },
                idp: IdpConfig {
                    entity_id: &idp_entity_id,
                    certificates: &certificates,
                },
                request_id: &request_id,
                now,
            },
        )
    })
    .await
    .map_err(|error| AppError::internal(&error))
}

// ---- Finish --------------------------------------------------------------------

/// `GET P/sso/{connection}/saml/finish?s=`: after the ACS, in the browser's
/// own session: the row must be completed, unused, of this session and
/// this connection; it is used once. Then the domain rule and the sign-in.
pub async fn finish(
    State(state): State<AppState>,
    ctx: RequestCtx,
    Path(connection): Path<String>,
    RawQuery(query): RawQuery,
    OptionalBrowserSession(session): OptionalBrowserSession,
) -> Result<Response, AppError> {
    let issuer = ctx.issuer;
    let ctx = at_path(&ctx, step_path(issuer, LOGIN_PATH, None));
    let failed = || AppError::sso_failed(issuer);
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
    let (Some(row), Some(session)) = (used, session) else {
        record_refusal(&state, &ctx, issuer, None, "finish").await?;
        return Err(failed());
    };
    let Some(connection) = connection_of(&state, &row, &connection).await? else {
        let named = SsoConnectionId::parse(&row.provider_id);
        record_refusal(&state, &ctx, issuer, named.as_ref(), "connection").await?;
        return Err(failed());
    };
    let identity: SealedIdentity = row
        .identity_sealed
        .as_deref()
        .and_then(|sealed| state.sealer.open(sealed, &identity_aad(&row.id)).ok())
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .ok_or_else(|| AppError::internal(&"SAML state without an identity"))?;
    let identity = identity.into_federated(&connection);
    match domain_rule(&state, &connection, &identity).await? {
        Ok(email) => conclude(&state, &ctx, &session, &row, &connection, &identity, &email).await,
        Err(reason) => {
            record_refusal(&state, &ctx, issuer, Some(&connection.id), reason).await?;
            Err(failed())
        }
    }
}

// ---- Metadata ------------------------------------------------------------------

/// `GET P/sso/{connection}/saml/metadata`: what the workspace admin
/// registers at the IdP (entity id, ACS URL). Public, like any SP's
/// metadata; served for a disabled connection too (it is set up at the IdP
/// before it is switched on). 404 for anything but a SAML connection.
pub async fn metadata(
    State(state): State<AppState>,
    ctx: RequestCtx,
    Path(connection): Path<String>,
) -> Result<Response, AppError> {
    let id = SsoConnectionId::parse(&connection).ok_or_else(AppError::not_found)?;
    let connection = state
        .store
        .find_sso_connection_by_id(ctx.issuer, &id)
        .await?
        .filter(SsoConnection::is_saml)
        .ok_or_else(AppError::not_found)?;
    let entity_id = sp_entity_id(&state, &connection.id);
    let acs = acs_url(&state, &connection.id);
    let xml = saml::sp_metadata(&SpConfig {
        entity_id: &entity_id,
        acs_url: &acs,
    });
    let mut response = (StatusCode::OK, xml).into_response();
    let headers = response.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/samlmetadata+xml; charset=utf-8"),
    );
    headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=300"),
    );
    Ok(response)
}
