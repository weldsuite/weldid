//! Provider signing keys (JWKS), cached for an hour and fetched again on an
//! unknown `kid` at most once a minute.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use jsonwebtoken::DecodingKey;
use serde::Deserialize;
use serde_json::Value;
use time::{Duration, OffsetDateTime};
use url::Url;

use crate::error::{FederationError, Result};
use crate::http::SafeHttpClient;

/// How long a fetched key set is used before it is fetched again.
pub(crate) const JWKS_TTL: Duration = Duration::hours(1);
/// The least time between two fetches of one key set. An unknown `kid`
/// within this time of the last fetch is refused rather than fetched, so a
/// stream of tokens with made-up key ids can't make WeldID hammer the
/// provider (or be used to amplify requests to it).
pub(crate) const JWKS_REFETCH_INTERVAL: Duration = Duration::minutes(1);
/// More keys than any provider publishes; a larger set is refused.
const MAX_KEYS: usize = 100;

/// The two algorithms an outside ID token may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Alg {
    Rs256,
    Es256,
}

impl Alg {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Alg::Rs256 => "RS256",
            Alg::Es256 => "ES256",
        }
    }

    pub(crate) fn jsonwebtoken(self) -> jsonwebtoken::Algorithm {
        match self {
            Alg::Rs256 => jsonwebtoken::Algorithm::RS256,
            Alg::Es256 => jsonwebtoken::Algorithm::ES256,
        }
    }

    fn family(self) -> Family {
        match self {
            Alg::Rs256 => Family::Rsa,
            Alg::Es256 => Family::Ec,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    Rsa,
    Ec,
}

/// One usable public key of a provider.
struct Key {
    kid: Option<String>,
    family: Family,
    alg: Option<String>,
    decoding: DecodingKey,
}

#[derive(Default)]
struct Entry {
    keys: Option<Arc<Vec<Key>>>,
    fetched_at: Option<OffsetDateTime>,
    last_attempt: Option<OffsetDateTime>,
}

/// Key sets by JWKS URL. Each URL has its own async lock, so concurrent
/// sign-ins wait for one fetch instead of each fetching (or, worse, being
/// refused by the refetch limit while the first fetch is still running).
#[derive(Default)]
pub(crate) struct JwksCache {
    entries: Mutex<HashMap<String, Arc<tokio::sync::Mutex<Entry>>>>,
}

impl JwksCache {
    /// The key that verifies a token with header `kid` and `alg`.
    ///
    /// From the cache when the set is younger than [`JWKS_TTL`] and has the
    /// key; otherwise the set is fetched again, unless the last fetch of it
    /// started less than [`JWKS_REFETCH_INTERVAL`] ago, in which case the
    /// token is refused with [`FederationError::UnknownSigningKey`]. An
    /// expired set is never used.
    pub(crate) async fn key_for(
        &self,
        http: &SafeHttpClient,
        jwks_uri: &Url,
        kid: Option<&str>,
        alg: Alg,
        now: OffsetDateTime,
    ) -> Result<DecodingKey> {
        let slot = {
            let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
            Arc::clone(entries.entry(jwks_uri.as_str().to_owned()).or_default())
        };
        let mut entry = slot.lock().await;
        let fresh = entry.fetched_at.is_some_and(|at| now - at < JWKS_TTL);
        if fresh
            && let Some(keys) = &entry.keys
            && let Some(key) = find(keys, kid, alg)
        {
            return Ok(key);
        }
        if entry
            .last_attempt
            .is_some_and(|at| now - at < JWKS_REFETCH_INTERVAL)
        {
            return Err(FederationError::UnknownSigningKey);
        }
        entry.last_attempt = Some(now);
        let keys = Arc::new(fetch(http, jwks_uri).await?);
        entry.keys = Some(Arc::clone(&keys));
        entry.fetched_at = Some(now);
        find(&keys, kid, alg).ok_or(FederationError::UnknownSigningKey)
    }
}

/// The key for `kid` that fits `alg`. Without a `kid`, only a set with
/// exactly one fitting key gives an answer.
fn find(keys: &[Key], kid: Option<&str>, alg: Alg) -> Option<DecodingKey> {
    let fits = |key: &&Key| {
        key.family == alg.family() && key.alg.as_deref().is_none_or(|a| a == alg.name())
    };
    let key = if let Some(kid) = kid {
        keys.iter()
            .filter(fits)
            .find(|key| key.kid.as_deref() == Some(kid))?
    } else {
        let mut fitting = keys.iter().filter(fits);
        let only = fitting.next()?;
        if fitting.next().is_some() {
            return None;
        }
        only
    };
    Some(key.decoding.clone())
}

#[derive(Deserialize)]
struct RawJwks {
    keys: Vec<Value>,
}

async fn fetch(http: &SafeHttpClient, jwks_uri: &Url) -> Result<Vec<Key>> {
    let response = http.get(jwks_uri).await?;
    if response.status != 200 {
        return Err(FederationError::HttpStatus(response.status));
    }
    parse_jwks(&response.body)
}

/// The usable keys of a JWKS document (what a provider's `jwks_uri`
/// returned): at most [`MAX_KEYS`] entries, unusable ones skipped.
fn parse_jwks(body: &[u8]) -> Result<Vec<Key>> {
    let raw: RawJwks = serde_json::from_slice(body).map_err(|_| FederationError::InvalidJwks)?;
    if raw.keys.len() > MAX_KEYS {
        return Err(FederationError::InvalidJwks);
    }
    Ok(raw.keys.iter().filter_map(parse_key).collect())
}

/// Entry points for the fuzz targets (`fuzz/`): the key set as a provider
/// sends it, without the network or the cache.
#[cfg(feature = "testing")]
pub(crate) mod fuzzing {
    use jsonwebtoken::DecodingKey;

    use super::{Alg, Family, find, parse_jwks};
    use crate::error::Result;

    /// One key a parsed set holds: `(RSA or EC, kid, alg)`.
    pub(crate) type KeySummary = (&'static str, Option<String>, Option<String>);

    pub(crate) fn summarize(body: &[u8]) -> Result<Vec<KeySummary>> {
        Ok(parse_jwks(body)?
            .into_iter()
            .map(|key| {
                let family = match key.family {
                    Family::Rsa => "RSA",
                    Family::Ec => "EC",
                };
                (family, key.kid, key.alg)
            })
            .collect())
    }

    /// The key of `body` that would verify a token with this `kid` and
    /// `alg`, as [`super::JwksCache::key_for`] chooses it.
    pub(crate) fn key(body: &[u8], kid: Option<&str>, alg: Alg) -> Result<Option<DecodingKey>> {
        Ok(find(&parse_jwks(body)?, kid, alg))
    }
}

/// A JWK WeldID can verify with: RSA, or EC on P-256, meant for signatures
/// (`use` absent or `sig`), for RS256 or ES256 (`alg` absent or one of
/// them). Anything else (symmetric `oct` keys above all) is skipped, so it
/// can never verify a token.
fn parse_key(jwk: &Value) -> Option<Key> {
    let text = |name: &str| jwk.get(name).and_then(Value::as_str);
    if text("use").is_some_and(|u| u != "sig") {
        return None;
    }
    let alg = match text("alg") {
        None => None,
        Some(alg @ ("RS256" | "ES256")) => Some(alg.to_owned()),
        Some(_) => return None,
    };
    let kid = text("kid").map(str::to_owned);
    match text("kty")? {
        "RSA" => Some(Key {
            kid,
            family: Family::Rsa,
            alg,
            decoding: DecodingKey::from_rsa_components(text("n")?, text("e")?).ok()?,
        }),
        "EC" if text("crv") == Some("P-256") => Some(Key {
            kid,
            family: Family::Ec,
            alg,
            decoding: DecodingKey::from_ec_components(text("x")?, text("y")?).ok()?,
        }),
        _ => None,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use serde_json::json;

    use super::*;

    const N: &str = "sXchDaQebHnPiGvyDOAT4saGEUetSyo9MKLOoWFsueri23bOdgWp4Dy1WlUzewbgBHod5pcM9H95GQRV3JDXboIRROSBigeC5yjU1hGzHHyXss8UDprecbAYxknTcQkhslANGRUZmdTOQ5qTRsLAt6BTYuyvVRdhS8exSZEy_c4gs_7svlJJQ4H9_NxsiIoLwAEk7-Q3UXERGYw_75IDrGA84-lA_-Ct4eTlXHBIY2EaV7t7LjJaynVJCpkv4LKjTTAumiGUIuQhrNhZLuF_RJLqHpM2kgWFLU7-VTdL1VbC2tejvcI2BlMkEpk1BzBZI0KQB0GaDWFLN-aEAw3vRw";

    #[test]
    fn only_rsa_and_p256_signature_keys_are_kept() {
        let rsa = json!({"kty": "RSA", "kid": "r", "n": N, "e": "AQAB"});
        assert!(parse_key(&rsa).is_some());
        for skipped in [
            json!({"kty": "oct", "kid": "h", "k": "c2VjcmV0"}),
            json!({"kty": "RSA", "kid": "r", "use": "enc", "n": N, "e": "AQAB"}),
            json!({"kty": "RSA", "kid": "r", "alg": "RS384", "n": N, "e": "AQAB"}),
            json!({"kty": "RSA", "kid": "r", "alg": "HS256", "n": N, "e": "AQAB"}),
            json!({"kty": "EC", "kid": "e", "crv": "P-384", "x": "AA", "y": "AA"}),
            json!({"kty": "OKP", "kid": "o", "crv": "Ed25519", "x": "AA"}),
            json!({"kid": "nokty"}),
        ] {
            assert!(parse_key(&skipped).is_none(), "{skipped}");
        }
    }

    #[test]
    fn a_key_is_found_by_kid_and_family() {
        let keys: Vec<Key> = [
            json!({"kty": "RSA", "kid": "a", "n": N, "e": "AQAB"}),
            json!({"kty": "RSA", "kid": "b", "alg": "RS256", "n": N, "e": "AQAB"}),
        ]
        .iter()
        .filter_map(parse_key)
        .collect();
        assert!(find(&keys, Some("a"), Alg::Rs256).is_some());
        assert!(find(&keys, Some("b"), Alg::Rs256).is_some());
        assert!(find(&keys, Some("a"), Alg::Es256).is_none());
        assert!(find(&keys, Some("c"), Alg::Rs256).is_none());
        // Without a kid, two fitting keys are ambiguous.
        assert!(find(&keys, None, Alg::Rs256).is_none());
        assert!(find(&keys[..1], None, Alg::Rs256).is_some());
    }
}
