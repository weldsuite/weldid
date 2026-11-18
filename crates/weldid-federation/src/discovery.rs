//! Provider discovery (OpenID Connect Discovery 1.0), cached for an hour.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use serde::Deserialize;
use time::{Duration, OffsetDateTime};
use url::Url;

use crate::error::{FederationError, Result};
use crate::http::SafeHttpClient;
use crate::provider::Authority;

/// How long a discovery document is used before it is fetched again.
pub(crate) const DISCOVERY_TTL: Duration = Duration::hours(1);

/// The parts of a discovery document WeldID uses, checked.
#[derive(Debug)]
pub(crate) struct Discovery {
    pub(crate) authorization_endpoint: Url,
    pub(crate) token_endpoint: Url,
    pub(crate) jwks_uri: Url,
    /// `code_challenge_methods_supported`, when published.
    pub(crate) pkce_methods: Option<Vec<String>>,
    /// `token_endpoint_auth_methods_supported`, when published.
    pub(crate) token_auth_methods: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct RawDiscovery {
    issuer: Option<String>,
    authorization_endpoint: Option<String>,
    token_endpoint: Option<String>,
    jwks_uri: Option<String>,
    #[serde(default)]
    code_challenge_methods_supported: Option<Vec<String>>,
    #[serde(default)]
    token_endpoint_auth_methods_supported: Option<Vec<String>>,
}

/// Discovery documents by URL.
#[derive(Default)]
pub(crate) struct DiscoveryCache {
    entries: Mutex<HashMap<String, (OffsetDateTime, Arc<Discovery>)>>,
}

impl DiscoveryCache {
    /// The provider's discovery document, from the cache when it is younger
    /// than [`DISCOVERY_TTL`]. A failed fetch is never cached and never
    /// falls back to an expired document.
    pub(crate) async fn get(
        &self,
        http: &SafeHttpClient,
        authority: &Authority,
        now: OffsetDateTime,
    ) -> Result<Arc<Discovery>> {
        let key = authority.discovery_url.as_str();
        {
            let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some((fetched_at, doc)) = entries.get(key)
                && now - *fetched_at < DISCOVERY_TTL
            {
                return Ok(Arc::clone(doc));
            }
        }
        let doc = Arc::new(fetch(http, authority).await?);
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key.to_owned(), (now, Arc::clone(&doc)));
        Ok(doc)
    }
}

async fn fetch(http: &SafeHttpClient, authority: &Authority) -> Result<Discovery> {
    let response = http.get(&authority.discovery_url).await?;
    if response.status != 200 {
        return Err(FederationError::HttpStatus(response.status));
    }
    parse(http, &response.body, &authority.discovery_issuer)
}

/// Reads and checks a discovery document fetched for `discovery_issuer`.
pub(crate) fn parse(
    http: &SafeHttpClient,
    body: &[u8],
    discovery_issuer: &str,
) -> Result<Discovery> {
    let raw: RawDiscovery = serde_json::from_slice(body)
        .map_err(|_| FederationError::InvalidDiscovery("not a JSON object"))?;
    // OpenID Connect Discovery 1.0 section 4.3: the issuer in the document
    // must be exactly the issuer the document was fetched for.
    match raw.issuer {
        Some(issuer) if issuer == discovery_issuer => {}
        Some(_) => return Err(FederationError::DiscoveryIssuerMismatch),
        None => return Err(FederationError::InvalidDiscovery("issuer missing")),
    }
    Ok(Discovery {
        authorization_endpoint: endpoint(
            http,
            raw.authorization_endpoint,
            "authorization_endpoint missing or invalid",
        )?,
        token_endpoint: endpoint(
            http,
            raw.token_endpoint,
            "token_endpoint missing or invalid",
        )?,
        jwks_uri: endpoint(http, raw.jwks_uri, "jwks_uri missing or invalid")?,
        pkce_methods: raw.code_challenge_methods_supported,
        token_auth_methods: raw.token_endpoint_auth_methods_supported,
    })
}

/// An endpoint URL from the document: absolute, no fragment, and allowed
/// by the outbound client's policy (https, no credentials, no internal IP
/// literal). The authorization endpoint is never fetched, only sent to the
/// browser, but it gets the same check, so a hostile document can't send
/// people to `http:` or `javascript:` URLs.
fn endpoint(http: &SafeHttpClient, raw: Option<String>, problem: &'static str) -> Result<Url> {
    let url = raw
        .and_then(|raw| Url::parse(&raw).ok())
        .ok_or(FederationError::InvalidDiscovery(problem))?;
    if url.fragment().is_some() {
        return Err(FederationError::InvalidDiscovery(problem));
    }
    http.check_url(&url)?;
    Ok(url)
}
