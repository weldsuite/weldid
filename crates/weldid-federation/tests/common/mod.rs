//! A mock identity provider on 127.0.0.1 (axum), signing keys, and helpers
//! to run a sign-in through `Federation` against it.

#![allow(dead_code, unreachable_pub)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use aws_lc_rs::encoding::AsDer as _;
use aws_lc_rs::rsa::{KeyPair as RsaKeyPair, KeySize};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header};
use serde_json::{Value, json};
use time::OffsetDateTime;
use weldid_core::clock::{Clock, FixedClock};
use weldid_core::crypto::pkce_s256;
use weldid_federation::{
    AuthorizationStart, FederatedIdentity, Federation, FederationError, ProviderConfig,
    ProviderKind, SafeHttpClient, Secret, WellKnownOrigins,
};

pub const REDIRECT_URI: &str = "https://auth.example.com/federation/test/callback";
pub const GOOD_CODE: &str = "good-code";
pub const CLIENT_SECRET: &str = "client-secret-value";

/// A request the token endpoint received.
#[derive(Clone, Debug)]
pub struct TokenRequest {
    pub form: HashMap<String, String>,
    pub authorization: Option<String>,
}

#[derive(Default)]
struct MockState {
    discovery: Option<Value>,
    jwks: Value,
    id_token: Option<String>,
    pkce_challenge: Option<String>,
    token_requests: Vec<TokenRequest>,
    hits: HashMap<String, usize>,
}

/// The mock identity provider.
pub struct MockIdp {
    pub base: String,
    state: Arc<Mutex<MockState>>,
}

impl MockIdp {
    pub async fn start() -> MockIdp {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let state = Arc::new(Mutex::new(MockState {
            jwks: json!({ "keys": [] }),
            ..MockState::default()
        }));
        let app = Router::new()
            .fallback(handle)
            .with_state(Arc::clone(&state));
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        MockIdp { base, state }
    }

    /// Serves a discovery document with this `issuer` at every path that
    /// ends in `/.well-known/openid-configuration`.
    pub fn set_discovery(&self, issuer: &str) {
        let base = &self.base;
        self.set_discovery_doc(json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{base}/authorize"),
            "token_endpoint": format!("{base}/token"),
            "jwks_uri": format!("{base}/jwks"),
            "response_types_supported": ["code"],
            "code_challenge_methods_supported": ["S256"],
        }));
    }

    pub fn set_discovery_doc(&self, doc: Value) {
        self.state.lock().unwrap().discovery = Some(doc);
    }

    pub fn set_keys(&self, keys: &[&TestKey]) {
        let keys: Vec<Value> = keys.iter().map(|k| k.jwk.clone()).collect();
        self.state.lock().unwrap().jwks = json!({ "keys": keys });
    }

    pub fn set_jwks(&self, jwks: Value) {
        self.state.lock().unwrap().jwks = jwks;
    }

    pub fn set_id_token(&self, token: String) {
        self.state.lock().unwrap().id_token = Some(token);
    }

    pub fn expect_pkce_challenge(&self, challenge: String) {
        self.state.lock().unwrap().pkce_challenge = Some(challenge);
    }

    pub fn token_requests(&self) -> Vec<TokenRequest> {
        self.state.lock().unwrap().token_requests.clone()
    }

    pub fn hits(&self, path: &str) -> usize {
        self.state
            .lock()
            .unwrap()
            .hits
            .get(path)
            .copied()
            .unwrap_or(0)
    }
}

async fn handle(
    State(state): State<Arc<Mutex<MockState>>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path = uri.path().to_owned();
    let mut state = state.lock().unwrap();
    *state.hits.entry(path.clone()).or_default() += 1;
    if path.ends_with("/.well-known/openid-configuration") {
        return match &state.discovery {
            Some(doc) => json_response(StatusCode::OK, doc),
            None => StatusCode::NOT_FOUND.into_response(),
        };
    }
    match (method, path.as_str()) {
        (Method::GET, "/jwks") => json_response(StatusCode::OK, &state.jwks),
        (Method::POST, "/token") => {
            let form: HashMap<String, String> =
                url::form_urlencoded::parse(&body).into_owned().collect();
            let authorization = headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            state.token_requests.push(TokenRequest {
                form: form.clone(),
                authorization,
            });
            let pkce_ok = state.pkce_challenge.as_ref().is_none_or(|challenge| {
                form.get("code_verifier")
                    .is_some_and(|verifier| &pkce_s256(verifier) == challenge)
            });
            if form.get("code").map(String::as_str) != Some(GOOD_CODE) || !pkce_ok {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    &json!({"error": "invalid_grant", "error_description": "secret detail"}),
                );
            }
            json_response(
                StatusCode::OK,
                &json!({
                    "access_token": "mock-access-token",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "id_token": state.id_token,
                }),
            )
        }
        (_, "/redirect") => {
            (StatusCode::FOUND, [(header::LOCATION, "/internal-secret")]).into_response()
        }
        (Method::GET, "/internal-secret") => "internal".into_response(),
        (Method::GET, "/big") => vec![b'a'; 2 * 1024 * 1024].into_response(),
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

fn json_response(status: StatusCode, body: &Value) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "application/json")],
        body.to_string(),
    )
        .into_response()
}

/// A signing key of the mock (or of an attacker).
pub struct TestKey {
    pub kid: String,
    pub alg: Algorithm,
    encoding: EncodingKey,
    pub jwk: Value,
    /// For EC keys: the PKCS#8 PEM (an Apple `.p8` key) and the public key.
    pub pem: Option<String>,
    pub decoding: DecodingKey,
}

fn pem(der: &[u8]) -> String {
    let body = STANDARD.encode(der);
    let mut pem = String::from("-----BEGIN PRIVATE KEY-----\n"); // gitleaks:allow (PEM header, key generated at runtime)
    for line in body.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).unwrap());
        pem.push('\n');
    }
    pem.push_str("-----END PRIVATE KEY-----\n");
    pem
}

/// RSA generation is slow: the tests share a few keys.
fn rsa_pkcs8(slot: usize) -> Vec<u8> {
    static KEYS: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
    KEYS.get_or_init(|| {
        (0..3)
            .map(|_| {
                let key = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
                key.as_der().unwrap().as_ref().to_vec()
            })
            .collect()
    })[slot]
        .clone()
}

impl TestKey {
    /// RSA key number `slot` (0 to 2), published under `kid`.
    pub fn rsa(slot: usize, kid: &str) -> TestKey {
        let pkcs8 = rsa_pkcs8(slot);
        let pair = RsaKeyPair::from_pkcs8(&pkcs8).unwrap();
        let public = pair.public_key();
        let n = URL_SAFE_NO_PAD.encode(public.modulus().big_endian_without_leading_zero());
        let e = URL_SAFE_NO_PAD.encode(public.exponent().big_endian_without_leading_zero());
        TestKey {
            kid: kid.to_owned(),
            alg: Algorithm::RS256,
            encoding: EncodingKey::from_rsa_pem(pem(&pkcs8).as_bytes()).unwrap(),
            jwk: json!({"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256", "n": n, "e": e}),
            pem: None,
            decoding: DecodingKey::from_rsa_components(&n, &e).unwrap(),
        }
    }

    /// A fresh EC P-256 key, published under `kid`.
    pub fn ec(kid: &str) -> TestKey {
        let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        let pkcs8 = pair.to_pkcs8v1().unwrap();
        let point = pair.public_key().as_ref();
        let x = URL_SAFE_NO_PAD.encode(&point[1..33]);
        let y = URL_SAFE_NO_PAD.encode(&point[33..65]);
        TestKey {
            kid: kid.to_owned(),
            alg: Algorithm::ES256,
            encoding: EncodingKey::from_ec_der(pkcs8.as_ref()),
            jwk: json!({"kty": "EC", "kid": kid, "crv": "P-256", "x": x, "y": y}),
            pem: Some(pem(pkcs8.as_ref())),
            decoding: DecodingKey::from_ec_components(&x, &y).unwrap(),
        }
    }

    /// Signs `claims` with this key, header `kid` and `alg` set.
    pub fn sign(&self, claims: &Value) -> String {
        let mut header = Header::new(self.alg);
        header.kid = Some(self.kid.clone());
        jsonwebtoken::encode(&header, claims, &self.encoding).unwrap()
    }

    /// Signs with this key under any header.
    pub fn sign_with(&self, header: &Header, claims: &Value) -> String {
        jsonwebtoken::encode(header, claims, &self.encoding).unwrap()
    }

    /// Signs with this key but claims another `kid` in the header.
    pub fn sign_as(&self, kid: &str, claims: &Value) -> String {
        let mut header = Header::new(self.alg);
        header.kid = Some(kid.to_owned());
        jsonwebtoken::encode(&header, claims, &self.encoding).unwrap()
    }
}

/// A compact JWS with any header and an arbitrary signature segment.
pub fn raw_token(header: &Value, claims: &Value, signature: &str) -> String {
    format!(
        "{}.{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string()),
        signature
    )
}

/// The test clock: 2026-01-01T00:00:00Z until advanced.
pub fn clock() -> Arc<FixedClock> {
    Arc::new(FixedClock::default())
}

pub fn now(clock: &FixedClock) -> i64 {
    clock.now().unix_timestamp()
}

/// A `Federation` with the test HTTP client (http and loopback allowed),
/// Google, Microsoft and Apple pointed at the mock.
pub fn federation(idp: &MockIdp, clock: &Arc<FixedClock>) -> Federation {
    let clock: Arc<dyn Clock> = Arc::clone(clock) as Arc<dyn Clock>;
    Federation::new(SafeHttpClient::insecure_for_tests().unwrap(), clock).with_origins(
        WellKnownOrigins {
            google: format!("{}/google", idp.base),
            microsoft: idp.base.clone(),
            apple: format!("{}/apple", idp.base),
        },
    )
}

pub fn google() -> ProviderConfig {
    ProviderConfig {
        id: "google".to_owned(),
        kind: ProviderKind::Google,
        client_id: "weldid.apps.googleusercontent.com".to_owned(),
        client_secret: Some(Secret::new(CLIENT_SECRET.to_owned())),
        scopes: Vec::new(),
    }
}

pub fn generic(issuer: &str) -> ProviderConfig {
    ProviderConfig {
        id: "acme-sso".to_owned(),
        kind: ProviderKind::GenericOidc {
            issuer: issuer.to_owned(),
        },
        client_id: "weldid".to_owned(),
        client_secret: Some(Secret::new("s3cr:t&=".to_owned())),
        scopes: Vec::new(),
    }
}

/// Typical ID token claims for `iss`, `aud` and `nonce`, issued `now`.
pub fn claims(iss: &str, aud: &str, nonce: &str, now: i64) -> Value {
    json!({
        "iss": iss,
        "sub": "user-123",
        "aud": aud,
        "exp": now + 600,
        "iat": now,
        "nonce": nonce,
        "email": "ada@example.com",
        "email_verified": true,
        "name": "Ada Lovelace",
        "given_name": "Ada",
        "family_name": "Lovelace",
        "picture": "https://example.com/ada.png",
        "locale": "en-GB",
    })
}

/// The query parameters of the authorization URL.
pub fn query(start: &AuthorizationStart) -> HashMap<String, String> {
    start.url.query_pairs().into_owned().collect()
}

/// Runs a whole sign-in: `begin`, then the mock returns the token that
/// `token_for(nonce)` builds, then `complete`.
pub async fn sign_in(
    federation: &Federation,
    provider: &ProviderConfig,
    idp: &MockIdp,
    token_for: impl FnOnce(&str) -> String,
) -> Result<FederatedIdentity, FederationError> {
    let start = federation
        .begin(provider, REDIRECT_URI, Some("ada@example.com"))
        .await?;
    idp.expect_pkce_challenge(query(&start)["code_challenge"].clone());
    idp.set_id_token(token_for(&start.pending.nonce));
    federation
        .complete(provider, &start.pending, GOOD_CODE)
        .await
}

/// `OffsetDateTime` of a unix time, for readable assertions.
pub fn at(seconds: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(seconds).unwrap()
}
