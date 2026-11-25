//! Client ID metadata documents (draft-ietf-oauth-client-id-metadata-document,
//! recommended by the MCP authorization spec): a client whose `client_id` is
//! an `https://` URL serving its metadata as JSON. See ARCHITECTURE.md
//! ("Registered clients") and rule 11.
//!
//! - Only a URL in the one form [`is_metadata_document_url`] accepts is
//!   fetched: https, default port, a real path, no query, fragment or
//!   credentials, already in canonical form.
//! - The fetch goes through the SSRF-safe client (`SafeHttpClient`: public
//!   addresses only, checked after DNS; no redirects; 5 s to connect, 10 s
//!   in all) and reads at most [`MAX_METADATA_BYTES`]. The answer must be a
//!   `200` with a JSON content type.
//! - The document is checked by the same parser as a registration request
//!   (`weldid_core::client_metadata`), plus: its `client_id` is the URL,
//!   exactly, and it holds no secret.
//! - The result is cached per replica for the document's `max-age` within
//!   [`MIN_TTL`] and [`MAX_TTL`] ([`DEFAULT_TTL`] without one), and a
//!   refusal for [`FAILURE_TTL`], at most [`CACHE_CAPACITY`] entries; a fetch
//!   for an authorization request counts against the browser's IP
//!   (`Rule::MetadataFetchPerIp`).
//! - A document that declares `private_key_jwt` names a `jwks_uri` on its
//!   own origin; the key set there is fetched by the same client and cached
//!   the same way ([`MetadataDocuments::client_keys`], see [`super::jwks`]).
//!
//! [`is_metadata_document_url`]: weldid_core::client_metadata::is_metadata_document_url

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use time::{Duration, OffsetDateTime};
use url::Url;
use weldid_core::Issuer;
use weldid_core::client_metadata::{MAX_METADATA_BYTES, Source, parse};
use weldid_core::config::Config;
use weldid_federation::{FederationError, SafeHttpClient};

use super::jwks::{Fetch, MAX_JWKS_BYTES, REFETCH_INTERVAL};
use crate::clients::{Client, ClientKey};
use crate::error::AppError;
use crate::ratelimit::Rule;
use crate::state::AppState;

/// How long a document is used without a `max-age`.
pub const DEFAULT_TTL: Duration = Duration::minutes(5);
/// The shortest time a document is cached (also for `no-store`).
pub const MIN_TTL: Duration = Duration::minutes(1);
/// The longest time a document is cached, whatever its `max-age`: a
/// client that changes its redirect URIs is seen soon.
pub const MAX_TTL: Duration = Duration::minutes(10);
/// How long a refused document stays refused before it is fetched again.
pub const FAILURE_TTL: Duration = Duration::minutes(1);
/// The most documents a replica keeps, and apart from them the most key sets.
pub const CACHE_CAPACITY: usize = 1000;

/// What tests put in place of the production client: one that reaches a
/// mock on 127.0.0.1, and the `https://` origins it stands in for (a
/// document at `https://app.example/x.json` is fetched from `{mock}/x.json`).
/// Production never has one.
#[derive(Clone)]
pub struct MetadataOverride {
    pub http: SafeHttpClient,
    /// `(https origin, base URL it is fetched from)`.
    pub origins: Vec<(String, String)>,
}

impl std::fmt::Debug for MetadataOverride {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MetadataOverride")
            .field("origins", &self.origins)
            .finish_non_exhaustive()
    }
}

/// What a replica keeps for a while, by URL: documents (their client, or
/// `None` for a refusal) and key sets. At most [`CACHE_CAPACITY`] entries:
/// when full, expired entries go first, then the one that expires first.
struct TtlCache<T> {
    entries: Mutex<HashMap<String, Entry<T>>>,
}

struct Entry<T> {
    fetched_at: OffsetDateTime,
    until: OffsetDateTime,
    value: T,
}

impl<T: Clone> TtlCache<T> {
    fn new() -> TtlCache<T> {
        TtlCache {
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// The value for `url` while it is fresh, and when it was fetched.
    fn get(&self, url: &str, now: OffsetDateTime) -> Option<(T, OffsetDateTime)> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries
            .get(url)
            .filter(|entry| entry.until > now)
            .map(|entry| (entry.value.clone(), entry.fetched_at))
    }

    fn put(&self, url: &str, value: T, now: OffsetDateTime, until: OffsetDateTime) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if entries.len() >= CACHE_CAPACITY {
            entries.retain(|_, entry| entry.until > now);
        }
        if entries.len() >= CACHE_CAPACITY
            && let Some(oldest) = entries
                .iter()
                .min_by_key(|(_, entry)| entry.until)
                .map(|(key, _)| key.clone())
        {
            entries.remove(&oldest);
        }
        entries.insert(
            url.to_owned(),
            Entry {
                fetched_at: now,
                until,
                value,
            },
        );
    }
}

/// The fetcher and its caches. Built once at start.
pub struct MetadataDocuments {
    http: Option<SafeHttpClient>,
    origins: Vec<(String, String)>,
    /// Documents by client id: the client, or `None` (refused).
    cache: TtlCache<Option<Arc<Client>>>,
    /// Key sets of `private_key_jwt` documents by `jwks_uri` (empty:
    /// refused).
    jwks: TtlCache<Arc<[ClientKey]>>,
}

impl std::fmt::Debug for MetadataDocuments {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MetadataDocuments")
            .field("enabled", &self.http.is_some())
            .finish_non_exhaustive()
    }
}

impl MetadataDocuments {
    /// The production client when `config` turns metadata documents on
    /// (none otherwise), or `overridden`'s.
    pub fn new(
        config: &Config,
        overridden: Option<MetadataOverride>,
    ) -> Result<MetadataDocuments, String> {
        let (http, origins) = match overridden {
            Some(overridden) => (Some(overridden.http), overridden.origins),
            None if config.registration.metadata_documents => (
                Some(
                    SafeHttpClient::new()
                        .map_err(|error| format!("client metadata documents: {error}"))?,
                ),
                Vec::new(),
            ),
            None => (None, Vec::new()),
        };
        Ok(MetadataDocuments {
            http,
            origins,
            cache: TtlCache::new(),
            jwks: TtlCache::new(),
        })
    }

    /// The client of the document at `url` (a URL in the accepted form), from
    /// the cache or fetched now; `None` when it can't be fetched or is
    /// refused (the reason is logged). A fetch counts against `fetch_ip`.
    pub async fn resolve(
        &self,
        state: &AppState,
        url: &str,
        fetch_ip: Option<&str>,
    ) -> Result<Option<Arc<Client>>, AppError> {
        let now = state.now();
        if let Some((cached, _)) = self.cache.get(url, now) {
            return Ok(cached);
        }
        if let Some(ip) = fetch_ip {
            state
                .rate_limit(Rule::MetadataFetchPerIp, Issuer::Platform, ip)
                .await?;
        }
        let (client, ttl) = match self.fetch(state, url).await {
            Ok((client, ttl)) => (Some(Arc::new(client)), ttl),
            Err(reason) => {
                tracing::info!(client_id = url, reason, "client metadata document refused");
                (None, FAILURE_TTL)
            }
        };
        self.cache.put(url, client.clone(), now, now + ttl);
        Ok(client)
    }

    /// The signing keys at `jwks_uri`, the key set of a metadata document
    /// that declared `private_key_jwt` (see [`super::jwks`]): from the cache
    /// or fetched now; none when the set can't be fetched or holds no usable
    /// key (the reason is logged, and remembered for [`FAILURE_TTL`]).
    /// [`Fetch::UnknownKid`] fetches a fresh set again when it was fetched
    /// [`REFETCH_INTERVAL`] ago or longer. A fetch counts against
    /// `fetch_ip`, as a document's does.
    pub async fn client_keys(
        &self,
        state: &AppState,
        jwks_uri: &str,
        fetch_ip: &str,
        fetch: Fetch,
    ) -> Result<Arc<[ClientKey]>, AppError> {
        let now = state.now();
        if let Some((keys, fetched_at)) = self.jwks.get(jwks_uri, now)
            && (fetch == Fetch::Cached || now - fetched_at < REFETCH_INTERVAL)
        {
            return Ok(keys);
        }
        state
            .rate_limit(Rule::MetadataFetchPerIp, Issuer::Platform, fetch_ip)
            .await?;
        let (keys, ttl) = match self.fetch_keys(jwks_uri).await {
            Ok((keys, ttl)) => (keys, ttl),
            Err(reason) => {
                tracing::info!(jwks_uri, reason, "client key set refused");
                (Arc::from(Vec::new()), FAILURE_TTL)
            }
        };
        self.jwks.put(jwks_uri, Arc::clone(&keys), now, now + ttl);
        Ok(keys)
    }

    async fn fetch_keys(
        &self,
        jwks_uri: &str,
    ) -> Result<(Arc<[ClientKey]>, Duration), &'static str> {
        let http = self.http.as_ref().ok_or("no outbound client")?;
        let target = Url::parse(&self.target(jwks_uri)).map_err(|_| "not a URL")?;
        let response = http
            .get_document(&target, MAX_JWKS_BYTES)
            .await
            .map_err(|error| fetch_failure(&error))?;
        if response.status != 200 {
            return Err("status is not 200");
        }
        if !response.content_type.as_deref().is_some_and(is_json) {
            return Err("not JSON");
        }
        let keys = super::jwks::parse(&response.body)?;
        Ok((keys.into(), ttl(response.cache_control.as_deref())))
    }

    /// Where `url` is fetched from: itself, or a test mock standing in for
    /// its origin.
    fn target(&self, url: &str) -> String {
        for (origin, base) in &self.origins {
            if let Some(rest) = url.strip_prefix(origin.as_str())
                && rest.starts_with('/')
            {
                return format!("{base}{rest}");
            }
        }
        url.to_owned()
    }

    async fn fetch(&self, state: &AppState, url: &str) -> Result<(Client, Duration), &'static str> {
        let registration = state
            .config
            .registration_of(Issuer::Platform)
            .filter(|registration| registration.metadata_documents)
            .ok_or("metadata documents are off")?;
        let http = self.http.as_ref().ok_or("no outbound client")?;
        let target = Url::parse(&self.target(url)).map_err(|_| "not a URL")?;
        let response = http
            .get_document(&target, MAX_METADATA_BYTES)
            .await
            .map_err(|error| fetch_failure(&error))?;
        if response.status != 200 {
            return Err("status is not 200");
        }
        if !response.content_type.as_deref().is_some_and(is_json) {
            return Err("not JSON");
        }
        let metadata = parse(
            &response.body,
            Source::Document { url },
            &registration.scopes,
            Some(super::own_origin(state)),
        )
        .map_err(weldid_core::client_metadata::MetadataError::description)?;
        Ok((
            super::document_client(url, &metadata, registration),
            ttl(response.cache_control.as_deref()),
        ))
    }
}

/// Why a fetch failed, for the log (never the error's own text).
fn fetch_failure(error: &FederationError) -> &'static str {
    match error {
        FederationError::AddressRefused | FederationError::UrlRefused(_) => "address refused",
        FederationError::ResponseTooLarge => "too large",
        FederationError::Timeout => "timed out",
        _ => "fetch failed",
    }
}

/// `application/json` or `…+json`, with or without parameters.
fn is_json(content_type: &str) -> bool {
    let essence = content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    essence == "application/json"
        || (essence.starts_with("application/") && essence.ends_with("+json"))
}

/// How long to keep a document: its `max-age` within [`MIN_TTL`] and
/// [`MAX_TTL`], [`MIN_TTL`] for `no-store` or `no-cache`, else
/// [`DEFAULT_TTL`].
fn ttl(cache_control: Option<&str>) -> Duration {
    let Some(header) = cache_control else {
        return DEFAULT_TTL;
    };
    let mut max_age = None;
    for directive in header.split(',').map(str::trim) {
        let lower = directive.to_ascii_lowercase();
        if lower == "no-store" || lower == "no-cache" {
            return MIN_TTL;
        }
        if let Some(seconds) = lower.strip_prefix("max-age=") {
            max_age = seconds.trim_matches('"').parse::<i64>().ok();
        }
    }
    max_age.map_or(DEFAULT_TTL, |seconds| {
        Duration::seconds(seconds).clamp(MIN_TTL, MAX_TTL)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_content_types() {
        for good in [
            "application/json",
            "application/json; charset=utf-8",
            "Application/JSON",
            "application/oauth-client-metadata+json",
        ] {
            assert!(is_json(good), "{good}");
        }
        for bad in [
            "text/html",
            "text/json",
            "application/jsonp",
            "",
            "application/xml",
        ] {
            assert!(!is_json(bad), "{bad}");
        }
    }

    #[test]
    fn cache_lifetimes_stay_short() {
        assert_eq!(ttl(None), DEFAULT_TTL);
        assert_eq!(ttl(Some("public, max-age=120")), Duration::seconds(120));
        assert_eq!(ttl(Some("max-age=5")), MIN_TTL);
        assert_eq!(ttl(Some("max-age=86400")), MAX_TTL);
        assert_eq!(ttl(Some("no-store")), MIN_TTL);
        assert_eq!(ttl(Some("max-age=abc")), DEFAULT_TTL);
    }
}
