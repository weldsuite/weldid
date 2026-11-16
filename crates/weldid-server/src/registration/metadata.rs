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

use crate::clients::Client;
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
/// The most documents a replica keeps.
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

/// A cache lookup: nothing fresh, or the client (`None`: refused).
enum Lookup {
    Miss,
    Hit(Option<Arc<Client>>),
}

struct Cached {
    until: OffsetDateTime,
    client: Option<Arc<Client>>,
}

/// The fetcher and its cache. Built once at start.
pub struct MetadataDocuments {
    http: Option<SafeHttpClient>,
    origins: Vec<(String, String)>,
    cache: Mutex<HashMap<String, Cached>>,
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
            cache: Mutex::new(HashMap::new()),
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
        if let Lookup::Hit(cached) = self.cached(url, now) {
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
        self.remember(url, client.clone(), now + ttl, now);
        Ok(client)
    }

    fn cached(&self, url: &str, now: OffsetDateTime) -> Lookup {
        let cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        match cache.get(url).filter(|entry| entry.until > now) {
            Some(entry) => Lookup::Hit(entry.client.clone()),
            None => Lookup::Miss,
        }
    }

    fn remember(
        &self,
        url: &str,
        client: Option<Arc<Client>>,
        until: OffsetDateTime,
        now: OffsetDateTime,
    ) {
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        if cache.len() >= CACHE_CAPACITY {
            cache.retain(|_, entry| entry.until > now);
        }
        if cache.len() >= CACHE_CAPACITY
            && let Some(oldest) = cache
                .iter()
                .min_by_key(|(_, entry)| entry.until)
                .map(|(key, _)| key.clone())
        {
            cache.remove(&oldest);
        }
        cache.insert(url.to_owned(), Cached { until, client });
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
            .map_err(|error| match error {
                FederationError::AddressRefused | FederationError::UrlRefused(_) => {
                    "address refused"
                }
                FederationError::ResponseTooLarge => "document too large",
                FederationError::Timeout => "timed out",
                _ => "fetch failed",
            })?;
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
