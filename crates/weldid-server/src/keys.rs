//! [`KeyManager`]: the issuers' signing keys. See ARCHITECTURE.md ("Signing
//! keys") and rule 8.
//!
//! Each issuer has two keys at a time: ES256 (access tokens, and ID tokens
//! of clients that choose it) and RS256, RSA 3072 (ID tokens by default, as
//! OIDC Core 15.1 requires). WeldID generates them with aws-lc-rs and stores
//! the private half as PKCS#8, sealed with the master key under the AAD
//! `weldid:signing-key:{kid}`, so a row copied to another id fails to open.
//!
//! Schedule, per issuer and algorithm: a key signs for [`KEY_LIFETIME`]; its
//! successor is created (and published in JWKS) [`PUBLISH_AHEAD`] before it
//! retires, and a retired key stays published for [`RETIRED_PUBLISHED`] so
//! tokens it signed keep verifying. [`KeyManager::ensure_keys`] (at start
//! and hourly) makes the schedule happen; [`KeyManager::rotate`] (`weldid
//! keys rotate`) retires the current keys at once. Replicas take a database
//! lock per issuer while deciding, so only one adds a key.
//!
//! Keys are cached in memory and reloaded when this process changes them,
//! when the cache is an hour old, and when a token names a key the cache
//! doesn't know (at most every [`MISS_RELOAD_INTERVAL`]).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rsa::{KeyPair as RsaKeyPair, KeySize};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::Serialize;
use serde_json::{Map, Value, json};
use time::{Duration, OffsetDateTime};
use weldid_core::Issuer;
use weldid_core::config::IdTokenAlg;
use weldid_core::crypto::Sealer;
use weldid_core::ids::KeyId;
use weldid_store::signing_keys::{NewSigningKey, SigningKey};
use weldid_store::{Store, StoreError};
use zeroize::Zeroizing;

/// How long a key signs.
pub const KEY_LIFETIME: Duration = Duration::days(90);
/// How long before a key retires its successor is created and published.
pub const PUBLISH_AHEAD: Duration = Duration::days(7);
/// How long a retired key stays in JWKS.
pub const RETIRED_PUBLISHED: Duration = Duration::days(1);
/// How old the cache may get before it is reloaded.
pub const CACHE_MAX_AGE: Duration = Duration::hours(1);
/// The least time between two reloads caused by an unknown `kid`.
pub const MISS_RELOAD_INTERVAL: Duration = Duration::seconds(10);
/// Tolerance for `iat` against a key's signing window.
const IAT_SKEW: Duration = Duration::seconds(60);
/// Longest JWT `verify_jwt` looks at.
const MAX_JWT_LEN: usize = 16 * 1024;

/// A signing algorithm WeldID signs with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SigningAlg {
    ES256,
    RS256,
}

impl SigningAlg {
    pub const ALL: [SigningAlg; 2] = [SigningAlg::ES256, SigningAlg::RS256];

    /// The JOSE `alg`, also the `signing_keys.alg` column.
    pub fn as_str(self) -> &'static str {
        match self {
            SigningAlg::ES256 => "ES256",
            SigningAlg::RS256 => "RS256",
        }
    }

    fn jwt(self) -> Algorithm {
        match self {
            SigningAlg::ES256 => Algorithm::ES256,
            SigningAlg::RS256 => Algorithm::RS256,
        }
    }

    fn parse(value: &str) -> Option<SigningAlg> {
        match value {
            "ES256" => Some(SigningAlg::ES256),
            "RS256" => Some(SigningAlg::RS256),
            _ => None,
        }
    }
}

impl From<IdTokenAlg> for SigningAlg {
    fn from(alg: IdTokenAlg) -> SigningAlg {
        match alg {
            IdTokenAlg::RS256 => SigningAlg::RS256,
            IdTokenAlg::ES256 => SigningAlg::ES256,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    /// No key signs for this issuer and algorithm right now.
    #[error("no active {alg} signing key for issuer {issuer}")]
    NoActiveKey { issuer: Issuer, alg: &'static str },
    /// A stored key doesn't open with this master key (a different
    /// `WELDID_MASTER_KEY`, or a tampered row).
    #[error("signing key {0} can't be opened: is WELDID_MASTER_KEY the one it was sealed with?")]
    Unsealable(KeyId),
    #[error("signing key {0} is malformed")]
    Malformed(KeyId),
    #[error("key generation failed")]
    Generate,
    #[error("signing failed")]
    Sign,
    /// A JWT that doesn't verify; the reason is for logs only.
    #[error("invalid token: {0}")]
    InvalidToken(&'static str),
    #[error("store: {0}")]
    Store(#[from] StoreError),
}

/// Makes the PKCS#8 of a fresh RSA 3072 key. The default generates one;
/// tests hand out keys from a pool, because RSA generation is slow.
pub type RsaKeyGenerator = Arc<dyn Fn() -> Result<Vec<u8>, KeyError> + Send + Sync>;

/// Generates an RSA 3072 key with aws-lc-rs, as PKCS#8.
pub fn generate_rsa_pkcs8() -> Result<Vec<u8>, KeyError> {
    let key = RsaKeyPair::generate(KeySize::Rsa3072).map_err(|_| KeyError::Generate)?;
    let der = key.as_der().map_err(|_| KeyError::Generate)?;
    Ok(der.as_ref().to_vec())
}

/// One key, opened.
struct LoadedKey {
    kid: KeyId,
    alg: SigningAlg,
    /// Public members only.
    jwk: Map<String, Value>,
    encoding: EncodingKey,
    decoding: DecodingKey,
    created_at: OffsetDateTime,
    activates_at: OffsetDateTime,
    retires_at: OffsetDateTime,
    expires_at: OffsetDateTime,
}

impl LoadedKey {
    fn published_at(&self, now: OffsetDateTime) -> bool {
        self.created_at <= now && now < self.expires_at
    }

    fn signs_at(&self, now: OffsetDateTime) -> bool {
        self.activates_at <= now && now < self.retires_at
    }
}

struct IssuerKeys {
    loaded_at: OffsetDateTime,
    keys: Vec<Arc<LoadedKey>>,
}

impl IssuerKeys {
    fn fresh_at(&self, now: OffsetDateTime) -> bool {
        self.loaded_at <= now && now - self.loaded_at < CACHE_MAX_AGE
    }

    /// The key that signs `alg` at `now`: the one activated last.
    fn signing(&self, alg: SigningAlg, now: OffsetDateTime) -> Option<Arc<LoadedKey>> {
        self.keys
            .iter()
            .filter(|key| key.alg == alg && key.signs_at(now))
            .max_by(|a, b| (a.activates_at, a.kid.as_str()).cmp(&(b.activates_at, b.kid.as_str())))
            .cloned()
    }

    fn published(&self, kid: &str, alg: SigningAlg, now: OffsetDateTime) -> Option<Arc<LoadedKey>> {
        self.keys
            .iter()
            .find(|key| key.kid.as_str() == kid && key.alg == alg && key.published_at(now))
            .cloned()
    }
}

struct Inner {
    store: Store,
    sealer: Sealer,
    rsa: RsaKeyGenerator,
    cache: RwLock<HashMap<Issuer, Arc<IssuerKeys>>>,
    last_miss_reload: Mutex<HashMap<Issuer, OffsetDateTime>>,
}

/// The signing keys of both issuers. Cheap to clone.
#[derive(Clone)]
pub struct KeyManager {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for KeyManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyManager").finish_non_exhaustive()
    }
}

fn aad(kid: &KeyId) -> String {
    format!("weldid:signing-key:{kid}")
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// The public JWK, encoding and decoding key of an ES256 PKCS#8.
fn open_es256(pkcs8: &[u8]) -> Option<(Map<String, Value>, EncodingKey, DecodingKey)> {
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8).ok()?;
    // Uncompressed point: 0x04 || x || y.
    let point = pair.public_key().as_ref();
    if point.len() != 65 || point.first() != Some(&0x04) {
        return None;
    }
    let (x, y) = (b64(&point[1..33]), b64(&point[33..65]));
    let decoding = DecodingKey::from_ec_components(&x, &y).ok()?;
    let jwk = json!({ "kty": "EC", "crv": "P-256", "x": x, "y": y });
    Some((
        jwk.as_object()?.clone(),
        EncodingKey::from_ec_der(pkcs8),
        decoding,
    ))
}

/// The public JWK, encoding and decoding key of an RS256 PKCS#8.
fn open_rs256(pkcs8: &[u8]) -> Option<(Map<String, Value>, EncodingKey, DecodingKey)> {
    let pair = RsaKeyPair::from_pkcs8(pkcs8).ok()?;
    let public = pair.public_key();
    let n = b64(public.modulus().big_endian_without_leading_zero());
    let e = b64(public.exponent().big_endian_without_leading_zero());
    let decoding = DecodingKey::from_rsa_components(&n, &e).ok()?;
    // jsonwebtoken signs RSA with the RFC 8017 key inside the PKCS#8; its
    // PEM reader takes it out.
    let mut pem = Zeroizing::new(String::from("-----BEGIN PRIVATE KEY-----\n")); // gitleaks:allow (PEM header, key generated at runtime)
    let body = Zeroizing::new(STANDARD.encode(pkcs8));
    for line in body.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).ok()?);
        pem.push('\n');
    }
    pem.push_str("-----END PRIVATE KEY-----\n");
    let encoding = EncodingKey::from_rsa_pem(pem.as_bytes()).ok()?;
    let jwk = json!({ "kty": "RSA", "n": n, "e": e });
    Some((jwk.as_object()?.clone(), encoding, decoding))
}

/// The members a published JWK may have; anything else (a private member,
/// above all) is never served.
const PUBLIC_JWK_MEMBERS: [&str; 9] = ["kty", "kid", "use", "alg", "crv", "x", "y", "n", "e"];

impl KeyManager {
    /// Keys generated with aws-lc-rs.
    pub fn new(store: Store, sealer: Sealer) -> KeyManager {
        KeyManager::with_rsa_generator(store, sealer, Arc::new(generate_rsa_pkcs8))
    }

    pub fn with_rsa_generator(store: Store, sealer: Sealer, rsa: RsaKeyGenerator) -> KeyManager {
        KeyManager {
            inner: Arc::new(Inner {
                store,
                sealer,
                rsa,
                cache: RwLock::new(HashMap::new()),
                last_miss_reload: Mutex::new(HashMap::new()),
            }),
        }
    }

    fn cached(&self, issuer: Issuer) -> Option<Arc<IssuerKeys>> {
        self.inner
            .cache
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&issuer)
            .cloned()
    }

    /// The issuer's keys, reloaded when the cache is stale.
    async fn keys(&self, issuer: Issuer, now: OffsetDateTime) -> Result<Arc<IssuerKeys>, KeyError> {
        match self.cached(issuer) {
            Some(keys) if keys.fresh_at(now) => Ok(keys),
            _ => self.load(issuer, now).await,
        }
    }

    /// Reads the issuer's published keys from the database again (after
    /// another process rotated them, say).
    pub async fn reload(&self, issuer: Issuer, now: OffsetDateTime) -> Result<(), KeyError> {
        self.load(issuer, now).await.map(|_| ())
    }

    /// Reads the issuer's published keys from the database and opens them.
    async fn load(&self, issuer: Issuer, now: OffsetDateTime) -> Result<Arc<IssuerKeys>, KeyError> {
        let rows = self
            .inner
            .store
            .list_published_signing_keys(issuer, now)
            .await?;
        let mut keys = Vec::with_capacity(rows.len());
        for row in rows {
            keys.push(Arc::new(self.open(&row)?));
        }
        let loaded = Arc::new(IssuerKeys {
            loaded_at: now,
            keys,
        });
        self.inner
            .cache
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(issuer, loaded.clone());
        Ok(loaded)
    }

    fn open(&self, row: &SigningKey) -> Result<LoadedKey, KeyError> {
        let alg =
            SigningAlg::parse(&row.alg).ok_or_else(|| KeyError::Malformed(row.kid.clone()))?;
        let pkcs8 = Zeroizing::new(
            self.inner
                .sealer
                .open(&row.private_sealed, &aad(&row.kid))
                .map_err(|_| KeyError::Unsealable(row.kid.clone()))?,
        );
        let (mut jwk, encoding, decoding) = match alg {
            SigningAlg::ES256 => open_es256(&pkcs8),
            SigningAlg::RS256 => open_rs256(&pkcs8),
        }
        .ok_or_else(|| KeyError::Malformed(row.kid.clone()))?;
        jwk.insert("kid".to_owned(), Value::from(row.kid.as_str()));
        jwk.insert("use".to_owned(), Value::from("sig"));
        jwk.insert("alg".to_owned(), Value::from(alg.as_str()));
        Ok(LoadedKey {
            kid: row.kid.clone(),
            alg,
            jwk,
            encoding,
            decoding,
            created_at: row.created_at,
            activates_at: row.activates_at,
            retires_at: row.retires_at,
            expires_at: row.expires_at,
        })
    }

    /// A new key of `alg` that signs from `activates_at`, sealed.
    async fn generate(
        &self,
        alg: SigningAlg,
        activates_at: OffsetDateTime,
    ) -> Result<NewSigningKey, KeyError> {
        let kid = KeyId::generate();
        let pkcs8 = Zeroizing::new(match alg {
            SigningAlg::ES256 => {
                let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING)
                    .map_err(|_| KeyError::Generate)?;
                pair.to_pkcs8v1()
                    .map_err(|_| KeyError::Generate)?
                    .as_ref()
                    .to_vec()
            }
            SigningAlg::RS256 => {
                let rsa = self.inner.rsa.clone();
                tokio::task::spawn_blocking(move || rsa())
                    .await
                    .map_err(|_| KeyError::Generate)??
            }
        });
        let (mut public_jwk, _, _) = match alg {
            SigningAlg::ES256 => open_es256(&pkcs8),
            SigningAlg::RS256 => open_rs256(&pkcs8),
        }
        .ok_or(KeyError::Generate)?;
        public_jwk.insert("kid".to_owned(), Value::from(kid.as_str()));
        let private_sealed = self
            .inner
            .sealer
            .seal(&pkcs8, &aad(&kid))
            .map_err(|_| KeyError::Generate)?;
        let retires_at = activates_at + KEY_LIFETIME;
        Ok(NewSigningKey {
            kid,
            alg: alg.as_str().to_owned(),
            public_jwk: Value::Object(public_jwk),
            private_sealed,
            activates_at,
            retires_at,
            expires_at: retires_at + RETIRED_PUBLISHED,
        })
    }

    /// Brings both issuers' keys up to the schedule: a key signing now for
    /// each algorithm, and its successor once it retires within
    /// [`PUBLISH_AHEAD`]. Returns how many keys were created. Run at start
    /// and hourly.
    pub async fn ensure_keys(&self, now: OffsetDateTime) -> Result<usize, KeyError> {
        let mut created = 0;
        for issuer in Issuer::ALL {
            created += self.ensure_issuer(issuer, now).await?;
        }
        Ok(created)
    }

    async fn ensure_issuer(&self, issuer: Issuer, now: OffsetDateTime) -> Result<usize, KeyError> {
        let store = &self.inner.store;
        let mut tx = store.begin().await?;
        store.lock_signing_keys(&mut *tx, issuer).await?;
        // Read after the lock: another replica's keys are committed by now.
        let rows = store.list_published_signing_keys(issuer, now).await?;
        let mut created = 0;
        for alg in SigningAlg::ALL {
            let of_alg: Vec<&SigningKey> = rows.iter().filter(|k| k.alg == alg.as_str()).collect();
            let signing_now = of_alg
                .iter()
                .any(|k| k.activates_at <= now && now < k.retires_at);
            let latest_retires = of_alg.iter().map(|k| k.retires_at).max();
            let activates_at = match latest_retires {
                _ if !signing_now => Some(now),
                Some(retires) if retires - PUBLISH_AHEAD <= now => Some(retires),
                _ => None,
            };
            if let Some(activates_at) = activates_at {
                let key = self.generate(alg, activates_at).await?;
                store
                    .insert_signing_key(&mut *tx, issuer, &key, now)
                    .await?;
                tracing::info!(%issuer, alg = alg.as_str(), kid = %key.kid, activates_at = %activates_at, "signing key created");
                created += 1;
            }
        }
        tx.commit().await.map_err(StoreError::from)?;
        match self.cached(issuer) {
            Some(keys) if created == 0 && keys.fresh_at(now) => {}
            _ => {
                self.load(issuer, now).await?;
            }
        }
        Ok(created)
    }

    /// Forced rotation (`weldid keys rotate`): the issuer's current keys stop
    /// signing now and stay published for [`RETIRED_PUBLISHED`]; scheduled
    /// successors are dropped; new keys sign from now. Tokens signed with the
    /// old keys keep verifying until they expire.
    pub async fn rotate(&self, issuer: Issuer, now: OffsetDateTime) -> Result<(), KeyError> {
        let store = &self.inner.store;
        let mut tx = store.begin().await?;
        store.lock_signing_keys(&mut *tx, issuer).await?;
        for alg in SigningAlg::ALL {
            store
                .retire_signing_keys(&mut *tx, issuer, alg.as_str(), now, now + RETIRED_PUBLISHED)
                .await?;
            let key = self.generate(alg, now).await?;
            store
                .insert_signing_key(&mut *tx, issuer, &key, now)
                .await?;
            tracing::warn!(%issuer, alg = alg.as_str(), kid = %key.kid, "signing key rotated by force");
        }
        tx.commit().await.map_err(StoreError::from)?;
        self.load(issuer, now).await?;
        Ok(())
    }

    /// The key that signs `alg` for `issuer` now. If none does (the hourly
    /// job didn't run in time), the schedule is brought up to date first.
    async fn signing_key(
        &self,
        issuer: Issuer,
        alg: SigningAlg,
        now: OffsetDateTime,
    ) -> Result<Arc<LoadedKey>, KeyError> {
        if let Some(key) = self.keys(issuer, now).await?.signing(alg, now) {
            return Ok(key);
        }
        if let Some(key) = self.load(issuer, now).await?.signing(alg, now) {
            return Ok(key);
        }
        self.ensure_issuer(issuer, now).await?;
        self.load(issuer, now)
            .await?
            .signing(alg, now)
            .ok_or(KeyError::NoActiveKey {
                issuer,
                alg: alg.as_str(),
            })
    }

    /// Signs `claims` as a JWT with the issuer's current `alg` key; the
    /// header carries `alg`, `kid` and `typ`.
    pub async fn sign<T: Serialize>(
        &self,
        issuer: Issuer,
        alg: SigningAlg,
        typ: &str,
        claims: &T,
        now: OffsetDateTime,
    ) -> Result<String, KeyError> {
        let key = self.signing_key(issuer, alg, now).await?;
        let mut header = Header::new(alg.jwt());
        header.kid = Some(key.kid.as_str().to_owned());
        header.typ = Some(typ.to_owned());
        jsonwebtoken::encode(&header, claims, &key.encoding).map_err(|_| KeyError::Sign)
    }

    /// The issuer's JWK Set: every key with `created_at <= now <
    /// expires_at`, public members only.
    pub async fn jwks(&self, issuer: Issuer, now: OffsetDateTime) -> Result<Value, KeyError> {
        let keys = self.keys(issuer, now).await?;
        let published: Vec<Value> = keys
            .keys
            .iter()
            .filter(|key| key.published_at(now))
            .map(|key| {
                let public: Map<String, Value> = key
                    .jwk
                    .iter()
                    .filter(|(name, _)| PUBLIC_JWK_MEMBERS.contains(&name.as_str()))
                    .map(|(name, value)| (name.clone(), value.clone()))
                    .collect();
                Value::Object(public)
            })
            .collect();
        Ok(json!({ "keys": published }))
    }

    /// True when both issuers have a key signing each algorithm at `now`
    /// (`/readyz`).
    pub async fn ready(&self, now: OffsetDateTime) -> bool {
        for issuer in Issuer::ALL {
            let Ok(keys) = self.keys(issuer, now).await else {
                return false;
            };
            if SigningAlg::ALL
                .iter()
                .any(|alg| keys.signing(*alg, now).is_none())
            {
                return false;
            }
        }
        true
    }

    /// Looks up a published key by `kid`, reloading once (rate-limited) when
    /// the cache doesn't know it: another replica may just have rotated.
    async fn verifying_key(
        &self,
        issuer: Issuer,
        kid: &str,
        alg: SigningAlg,
        now: OffsetDateTime,
    ) -> Result<Option<Arc<LoadedKey>>, KeyError> {
        if let Some(key) = self.keys(issuer, now).await?.published(kid, alg, now) {
            return Ok(Some(key));
        }
        let may_reload = {
            let mut last = self
                .inner
                .last_miss_reload
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let due = last
                .get(&issuer)
                .is_none_or(|at| *at > now || now - *at >= MISS_RELOAD_INTERVAL);
            if due {
                last.insert(issuer, now);
            }
            due
        };
        if !may_reload {
            return Ok(None);
        }
        Ok(self.load(issuer, now).await?.published(kid, alg, now))
    }

    /// Verifies a JWT this issuer signed: header `alg` must be `alg` (never
    /// `none`, never HMAC), `typ` must be `typ` (or `application/{typ}`),
    /// `kid` must name a key of this issuer published at `now`, no `crit`,
    /// the signature must hold, and `iat` must fall inside the key's signing
    /// window (a retired key verifies only what it signed while active).
    /// Returns the claims; `iss`, `exp` and the rest are the caller's to
    /// check.
    pub async fn verify_jwt(
        &self,
        issuer: Issuer,
        token: &str,
        alg: SigningAlg,
        typ: &str,
        now: OffsetDateTime,
    ) -> Result<Map<String, Value>, KeyError> {
        if token.len() > MAX_JWT_LEN {
            return Err(KeyError::InvalidToken("too long"));
        }
        let header =
            jsonwebtoken::decode_header(token).map_err(|_| KeyError::InvalidToken("header"))?;
        if header.alg != alg.jwt() {
            return Err(KeyError::InvalidToken("alg"));
        }
        let typ_ok = header.typ.as_deref().is_some_and(|value| {
            value.eq_ignore_ascii_case(typ)
                || value
                    .strip_prefix("application/")
                    .is_some_and(|rest| rest.eq_ignore_ascii_case(typ))
        });
        if !typ_ok {
            return Err(KeyError::InvalidToken("typ"));
        }
        if header.crit.is_some() {
            return Err(KeyError::InvalidToken("crit"));
        }
        let kid = header.kid.ok_or(KeyError::InvalidToken("kid"))?;
        let key = self
            .verifying_key(issuer, &kid, alg, now)
            .await?
            .ok_or(KeyError::InvalidToken("unknown kid"))?;
        let mut validation = Validation::new(alg.jwt());
        validation.validate_exp = false;
        validation.validate_aud = false;
        validation.required_spec_claims.clear();
        validation.leeway = 0;
        let data = jsonwebtoken::decode::<Map<String, Value>>(token, &key.decoding, &validation)
            .map_err(|_| KeyError::InvalidToken("signature"))?;
        let iat = data
            .claims
            .get("iat")
            .and_then(Value::as_i64)
            .ok_or(KeyError::InvalidToken("iat"))?;
        let window_start = (key.activates_at - IAT_SKEW).unix_timestamp();
        let window_end = (key.retires_at + IAT_SKEW).unix_timestamp();
        if iat < window_start || iat >= window_end {
            return Err(KeyError::InvalidToken("key window"));
        }
        Ok(data.claims)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opened_keys_sign_and_verify() {
        let ec = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        let ec = ec.to_pkcs8v1().unwrap();
        let rsa = generate_rsa_pkcs8().unwrap();
        for (alg, (jwk, encoding, decoding)) in [
            (Algorithm::ES256, open_es256(ec.as_ref()).unwrap()),
            (Algorithm::RS256, open_rs256(&rsa).unwrap()),
        ] {
            let token =
                jsonwebtoken::encode(&Header::new(alg), &json!({"iat": 1}), &encoding).unwrap();
            let mut validation = Validation::new(alg);
            validation.required_spec_claims.clear();
            validation.validate_exp = false;
            jsonwebtoken::decode::<Value>(&token, &decoding, &validation).unwrap();
            for private in ["d", "p", "q", "dp", "dq", "qi"] {
                assert!(!jwk.contains_key(private));
            }
        }
        assert!(open_es256(&rsa).is_none());
        assert!(open_rs256(ec.as_ref()).is_none());
    }
}
