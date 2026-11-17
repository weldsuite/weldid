//! Enterprise SSO over OpenID Connect (phase 5a) and SAML 2.0 (phase 5b).
//! See ARCHITECTURE.md ("Enterprise SSO") and rules 6, 7, 11 and 13.
//!
//! A workspace of WeldSuite (`tenant_ref`) has connections to its own
//! identity providers, managed through the admin API ([`crate::admin::sso`]).
//! Each serves email domains the workspace proved it owns with a DNS TXT
//! record ([`domains`]). Platform issuer only: the staff issuer has no SSO.
//!
//! - **Routing** ([`route_for`]): at the email step of `P/login`, an address
//!   on a domain verified for an enabled connection gets the SSO page
//!   ("Continue with {connection}"), decided by the domain alone, so the page
//!   says nothing about whether the address has an account.
//! - **Enforce** ([`is_enforced`]): with `enforce_sso` on, an address of the
//!   connection's verified domains signs in through the IdP only. The
//!   assessment counts only an SSO sign-in as its first factor
//!   (`UserState::sso_required`, read at every token, refresh and account
//!   request, so existing sessions stop too), `bind_user` refuses every other
//!   first factor, and the pages that start one (methods, codes, reset,
//!   sign-up) show the SSO page instead.
//! - **Sign-in** ([`signin`]): `POST P/sso/start` and
//!   `GET P/sso/{connection}/callback`, following the federation crate's
//!   contract, plus the domain rule: the email the IdP asserts must be
//!   verified (by the IdP, or the connection trusts its emails) and on a
//!   verified domain of **this** connection. Then the account with that
//!   address is used (created when there is none, linked when it exists:
//!   the domain proof is what allows linking here), the session is bound
//!   ([`FactorKind::Sso`](weldid_core::factor::FactorKind::Sso)) and
//!   `sso.signed_in` goes to the outbox for WeldSuite.
//! - **SAML** ([`saml`]): the same start, then the IdP's cross-site POST at
//!   `P/sso/{connection}/saml/acs`, checked by the strict profile of
//!   `weldid_federation::saml` against this connection and this sign-in's
//!   request, used once (the replay cache), and finished in the browser's
//!   session at `P/sso/{connection}/saml/finish` with the same domain rule
//!   (SAML has no `email_verified`: only `trust_emails` vouches for an
//!   address). WeldID's SP metadata for the connection is at
//!   `P/sso/{connection}/saml/metadata`.

pub mod dns;
pub mod domains;
pub mod saml;
pub mod signin;

use std::sync::Arc;

use weldid_core::Issuer;
use weldid_core::clock::Clock;
use weldid_core::config::Secret;
use weldid_core::ids::SsoConnectionId;
use weldid_federation::{Federation, ProviderConfig, ProviderKind, SafeHttpClient};
use weldid_store::sso::SsoConnection;

use crate::error::AppError;
use crate::middleware::headers::form_action_source;
use crate::state::AppState;

use self::dns::{SystemResolver, TxtResolver};

/// The scopes every SSO sign-in asks for; a connection's extra scopes come
/// after them.
pub const BASE_SCOPES: [&str; 3] = ["openid", "email", "profile"];

/// The outbox kind of a successful SSO sign-in.
pub const SIGNED_IN_EVENT: &str = "sso.signed_in";

/// The outbound client of SSO sign-ins (rule 11) and the DNS resolver of
/// the domain proof. Built once at start.
pub struct SsoRuntime {
    federation: Arc<Federation>,
    dns: Arc<dyn TxtResolver>,
}

impl std::fmt::Debug for SsoRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SsoRuntime")
            .field("federation", &self.federation)
            .finish_non_exhaustive()
    }
}

impl SsoRuntime {
    /// The production outbound client (https and public addresses only)
    /// unless `federation` replaces it, and the system's DNS resolver unless
    /// `dns` replaces it (tests).
    pub fn new(
        clock: Arc<dyn Clock>,
        federation: Option<Arc<Federation>>,
        dns: Option<Arc<dyn TxtResolver>>,
    ) -> Result<SsoRuntime, String> {
        let federation = match federation {
            Some(federation) => federation,
            None => Arc::new(Federation::new(
                SafeHttpClient::new().map_err(|error| format!("enterprise SSO: {error}"))?,
                clock,
            )),
        };
        let dns: Arc<dyn TxtResolver> = match dns {
            Some(dns) => dns,
            None => Arc::new(SystemResolver::new()),
        };
        Ok(SsoRuntime { federation, dns })
    }

    pub fn federation(&self) -> &Federation {
        &self.federation
    }

    pub fn dns(&self) -> &dyn TxtResolver {
        self.dns.as_ref()
    }
}

/// The AAD of a connection's sealed client secret: a secret copied to
/// another connection's row doesn't open.
pub fn secret_aad(id: &SsoConnectionId) -> String {
    format!("weldid:sso-client-secret:{id}")
}

/// A connection's callback (its redirect URI at the IdP), from `public_url`
/// only. Each connection has its own, so the route names the connection a
/// callback is for, and it must be the one its state row names.
pub fn callback_uri(state: &AppState, id: &SsoConnectionId) -> String {
    format!("{}/sso/{id}/callback", state.config.public_url)
}

/// The federation crate's view of an OpenID Connect connection: a generic
/// OpenID Connect provider whose id is the connection id, with the secret
/// opened. An error for a SAML connection.
pub fn provider_config(
    state: &AppState,
    connection: &SsoConnection,
) -> Result<ProviderConfig, AppError> {
    if connection.is_saml() {
        return Err(AppError::internal(
            &"a SAML connection has no OpenID Connect provider",
        ));
    }
    let issuer = connection
        .oidc_issuer
        .clone()
        .ok_or_else(|| AppError::internal(&"SSO connection without an issuer"))?;
    let client_id = connection
        .client_id
        .clone()
        .ok_or_else(|| AppError::internal(&"SSO connection without a client id"))?;
    let client_secret = match &connection.client_secret_sealed {
        Some(sealed) => {
            let bytes = state.sealer.open(sealed, &secret_aad(&connection.id))?;
            let secret = String::from_utf8(bytes)
                .map_err(|_| AppError::internal(&"SSO client secret is not text"))?;
            Some(Secret::new(secret))
        }
        None => None,
    };
    let mut scopes: Vec<String> = BASE_SCOPES.iter().map(|s| (*s).to_owned()).collect();
    for scope in connection.scope_list() {
        if !scopes.contains(&scope) {
            scopes.push(scope);
        }
    }
    let config = ProviderConfig {
        id: connection.id.as_str().to_owned(),
        kind: ProviderKind::GenericOidc { issuer },
        client_id,
        client_secret,
        scopes,
    };
    config
        .validate()
        .map_err(|error| AppError::internal(&error))?;
    Ok(config)
}

/// The domain of a normalised address.
pub fn email_domain(email_normalized: &str) -> &str {
    email_normalized
        .rsplit_once('@')
        .map_or("", |(_, domain)| domain)
}

/// The connection an address signs in through: an enabled connection with
/// the address's domain verified. Platform issuer only.
pub async fn route_for(
    state: &AppState,
    issuer: Issuer,
    email_normalized: &str,
) -> Result<Option<SsoConnection>, AppError> {
    if issuer != Issuer::Platform {
        return Ok(None);
    }
    let domain = email_domain(email_normalized);
    if domain.is_empty() {
        return Ok(None);
    }
    Ok(state.store.find_sso_route(issuer, domain).await?)
}

/// Whether the address must sign in through SSO: its connection enforces
/// it.
pub async fn is_enforced(
    state: &AppState,
    issuer: Issuer,
    email_normalized: &str,
) -> Result<bool, AppError> {
    Ok(route_for(state, issuer, email_normalized)
        .await?
        .is_some_and(|connection| connection.enforce_sso))
}

/// The CSP `form-action` sources of a page whose form starts a sign-in
/// with `connection`: the origin of its authorization endpoint (from its
/// discovery document, cached) and of its issuer; for SAML, the origin of
/// the IdP's single sign-on URL.
pub async fn form_action_sources(state: &AppState, connection: &SsoConnection) -> Vec<String> {
    let mut sources = Vec::new();
    if connection.is_saml() {
        sources.extend(
            connection
                .saml_sso_url
                .as_deref()
                .and_then(form_action_source),
        );
        return sources;
    }
    if let Some(source) = connection
        .oidc_issuer
        .as_deref()
        .and_then(form_action_source)
    {
        sources.push(source);
    }
    if let Ok(provider) = provider_config(state, connection)
        && let Ok(endpoint) = state
            .sso
            .federation()
            .authorization_endpoint(&provider)
            .await
        && let Some(source) = form_action_source(endpoint.as_str())
        && !sources.contains(&source)
    {
        sources.push(source);
    }
    sources
}
