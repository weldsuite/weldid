//! Clients WeldID learns at runtime, for MCP clients that discover the
//! platform issuer: RFC 7591 registration at `P/register` ([`register`]) and
//! client ID metadata documents ([`metadata`]). See ARCHITECTURE.md
//! ("Registered clients") and rules 9, 11 and 17.
//!
//! Both are off unless `[registration.platform]` turns them on, and the
//! staff issuer never takes them ([`Config::registration_of`]). A client
//! learned this way is always public (PKCE S256, no secret), has only the
//! code and refresh grants, at most the configured scopes and audience,
//! and is never first-party: everyone it signs in is asked for consent.
//!
//! [`resolve_client`] is the one lookup of a client by id, for every route
//! that takes one: the config's clients first, then (on an issuer that
//! takes them) a registered `dcr_…` client from the database, or an
//! `https://` client id as a metadata document.
//!
//! [`Config::registration_of`]: weldid_core::config::Config::registration_of

pub mod metadata;
pub mod register;

use std::sync::Arc;

use weldid_core::Issuer;
use weldid_core::client_metadata::{ClientMetadata, is_metadata_document_url};
use weldid_core::config::{ClientConfig, ClientKind, GrantType, IdTokenAlg, RegistrationConfig};
use weldid_core::ids::RegisteredClientId;
use weldid_store::registered_clients::RegisteredClient;

use crate::clients::{Client, ClientSource};
use crate::error::AppError;
use crate::state::AppState;

/// `P/register`, under the issuer prefix.
pub const REGISTER_PATH: &str = "/register";

/// The client `client_id` names on `issuer`, read now (rule 16): a config
/// client; or, where the issuer takes them, a registered client or a
/// metadata document. `fetch_ip` is the key of the browser's IP when the
/// lookup is for an authorization request: a metadata document not in the
/// cache then counts against that IP's fetch limit.
pub async fn resolve_client(
    state: &AppState,
    issuer: Issuer,
    client_id: &str,
    fetch_ip: Option<&str>,
) -> Result<Option<Arc<Client>>, AppError> {
    if let Some(client) = state.clients.get(issuer, client_id) {
        return Ok(Some(client));
    }
    let Some(registration) = state.config.registration_of(issuer) else {
        return Ok(None);
    };
    if registration.dynamic
        && let Some(id) = RegisteredClientId::parse(client_id)
    {
        let row = state.store.find_registered_client(issuer, &id).await?;
        return Ok(row.map(|row| Arc::new(registered_client(&row, registration))));
    }
    if registration.metadata_documents && is_metadata_document_url(client_id) {
        return state
            .metadata_documents
            .resolve(state, client_id, fetch_ip)
            .await;
    }
    Ok(None)
}

/// The scopes of `asked` the registration still allows (the allow-list can
/// shrink after a client registered).
fn allowed_scopes<'a>(
    asked: impl Iterator<Item = &'a str>,
    registration: &RegistrationConfig,
) -> Vec<String> {
    let mut scopes: Vec<String> = Vec::new();
    for scope in asked {
        if registration.scopes.iter().any(|ok| ok == scope) && !scopes.iter().any(|s| s == scope) {
            scopes.push(scope.to_owned());
        }
    }
    scopes
}

/// The client config every runtime client gets: public, PKCE, never
/// first-party, the registration's audience, no logout redirects.
fn runtime_config(
    id: String,
    name: String,
    redirect_uris: Vec<String>,
    grant_types: Vec<GrantType>,
    scopes: Vec<String>,
    id_token_alg: IdTokenAlg,
    registration: &RegistrationConfig,
) -> ClientConfig {
    ClientConfig {
        issuer: Issuer::Platform,
        id,
        name: Some(name),
        kind: ClientKind::Public,
        auth_method: None,
        jwks: None,
        redirect_uris,
        post_logout_redirect_uris: Vec::new(),
        grant_types,
        scopes,
        audience: registration.audience.clone(),
        first_party: false,
        require_pkce: true,
        id_token_alg,
    }
}

/// A registered client as the server uses it.
pub fn registered_client(row: &RegisteredClient, registration: &RegistrationConfig) -> Client {
    let grant_types = row
        .grant_types
        .iter()
        .filter_map(|grant| match grant.as_str() {
            "authorization_code" => Some(GrantType::AuthorizationCode),
            "refresh_token" => Some(GrantType::RefreshToken),
            _ => None,
        })
        .collect();
    let id_token_alg = if row.id_token_alg == "ES256" {
        IdTokenAlg::ES256
    } else {
        IdTokenAlg::RS256
    };
    Client::dynamic(
        runtime_config(
            row.id.as_str().to_owned(),
            row.client_name.clone(),
            row.redirect_uris.clone(),
            grant_types,
            allowed_scopes(row.scope.split(' '), registration),
            id_token_alg,
            registration,
        ),
        ClientSource::Registered,
    )
}

/// A metadata document's client as the server uses it; `url` is its id.
pub fn document_client(
    url: &str,
    metadata: &ClientMetadata,
    registration: &RegistrationConfig,
) -> Client {
    Client::dynamic(
        runtime_config(
            url.to_owned(),
            metadata.client_name.clone(),
            metadata.redirect_uris.clone(),
            metadata.grant_types.clone(),
            allowed_scopes(metadata.scopes.iter().map(String::as_str), registration),
            metadata.id_token_alg,
            registration,
        ),
        ClientSource::MetadataDocument,
    )
}

/// WeldID's own origin (`public_url`), which no runtime client may
/// redirect to.
pub fn own_origin(state: &AppState) -> &str {
    &state.config.public_url
}
