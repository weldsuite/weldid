//! [`ClientRegistry`]: the registered clients, and client authentication at
//! the token and revocation endpoints. See ARCHITECTURE.md ("Configuration")
//! and rules 8, 9 and 16.
//!
//! Methods:
//! - `client_secret_basic` and `client_secret_post`: the secret from
//!   `WELDID_CLIENT_SECRET_<ID>` is hashed with Argon2id at start; only the
//!   hash stays in memory. A client authenticates with its own method only:
//!   a `client_secret_basic` client's secret in a form body is refused, and
//!   the other way round.
//! - `private_key_jwt` (RFC 7523): `iss` = `sub` = client id, `aud` the token
//!   endpoint, the called endpoint or the issuer URL, `exp` at most
//!   [`MAX_ASSERTION_LIFETIME`] ahead, a `jti` never seen before (recorded in
//!   `client_assertions`), signed with a key of the client's JWKS with
//!   ES256, RS256 or `EdDSA`. Never `none`, never HMAC. A config client's
//!   keys are in the config; a metadata-document client that declared
//!   `private_key_jwt` ([`RemoteKeys`]) has them at its document's
//!   `jwks_uri`, on the document's own origin, fetched and cached by
//!   `registration::jwks` (an unknown `kid` fetches the set once more, at
//!   most once a minute) and checked exactly the same way, with the
//!   document's `token_endpoint_auth_signing_alg` when it names one. A
//!   failed assertion is `invalid_client`: never a fallback to `none`.
//! - none, for public clients: the `client_id` only. A metadata-document
//!   client with `private_key_jwt` comes without an assertion only when its
//!   document lists `none` in `token_endpoint_auth_methods_supported`
//!   (PKCE alone then protects its codes, as for every public client).
//!
//! Redirect URIs match exactly ([`Client::redirect_uri_matches`]).
//!
//! [`ClientRegistry`] holds the config's clients; clients WeldID learns at
//! runtime (registered, metadata documents) are looked up through
//! `registration::resolve_client`, which every route that takes a client id
//! uses. They are public ([`Client::dynamic`]: PKCE, no secret, no
//! per-client rate limit), a metadata-document client with `private_key_jwt`
//! included.

use std::collections::HashMap;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use http::HeaderMap;
use http::header::AUTHORIZATION;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde_json::{Map, Value};
use time::{Duration, OffsetDateTime};
use weldid_core::Issuer;
use weldid_core::config::{ClientAuthMethod, ClientConfig, Config, Secret};
use weldid_core::password::PasswordHasher;

use crate::error::{AppError, OAuthCode};
use crate::ratelimit::Rule;
use crate::registration::jwks::Fetch;
use crate::state::AppState;

/// `client_assertion_type` of `private_key_jwt`.
pub const JWT_BEARER_ASSERTION: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
/// The latest `exp` an assertion may have, from now.
pub const MAX_ASSERTION_LIFETIME: Duration = Duration::minutes(5);
/// Tolerance for `iat` and `nbf` in the future.
const CLOCK_SKEW: Duration = Duration::seconds(60);
/// Longest assertion looked at.
const MAX_ASSERTION_LEN: usize = 8 * 1024;
/// Longest `jti` recorded.
const MAX_JTI_LEN: usize = 256;

/// One verification key of a `private_key_jwt` client.
pub struct ClientKey {
    kid: Option<String>,
    alg: Algorithm,
    key: DecodingKey,
}

impl ClientKey {
    pub fn kid(&self) -> Option<&str> {
        self.kid.as_deref()
    }

    pub fn alg(&self) -> Algorithm {
        self.alg
    }
}

/// Where a metadata-document client that declared `private_key_jwt` keeps
/// its keys, from its document (`weldid_core::client_metadata::TokenEndpointAuth`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteKeys {
    /// On the document's own origin, in canonical form.
    pub jwks_uri: String,
    /// `token_endpoint_auth_signing_alg`: when set, the only algorithm its
    /// assertions may use.
    pub alg: Option<Algorithm>,
    /// `none` is in its `token_endpoint_auth_methods_supported`: it may also
    /// come without an assertion (PKCE only).
    pub none_supported: bool,
}

/// Where WeldID knows a client from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientSource {
    /// `[[clients]]` in `weldid.toml`: the operator's.
    Config,
    /// Registered at `P/register` (RFC 7591), a `dcr_…` id.
    Registered,
    /// A client ID metadata document: the id is the document's https URL.
    MetadataDocument,
}

impl ClientSource {
    /// Registered and metadata-document clients describe themselves: their
    /// name is theirs, not the install's, and the consent page says so.
    pub fn is_self_described(self) -> bool {
        self != ClientSource::Config
    }
}

/// A client, ready to authenticate.
pub struct Client {
    pub config: ClientConfig,
    pub source: ClientSource,
    /// Argon2id PHC string of the `client_secret_basic` or
    /// `client_secret_post` secret.
    secret_hash: Option<String>,
    keys: Vec<ClientKey>,
    /// A metadata-document client with `private_key_jwt`: its keys are at
    /// its `jwks_uri`, not in `keys`.
    remote_keys: Option<RemoteKeys>,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("issuer", &self.config.issuer)
            .field("id", &self.config.id)
            .field("kind", &self.config.kind)
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}

/// Splits `http://` + loopback host + optional `:port` + rest.
fn split_loopback(uri: &str) -> Option<(&str, Option<&str>, &str)> {
    let rest = uri.strip_prefix("http://")?;
    let host_end = if rest.starts_with('[') {
        rest.find(']')? + 1
    } else {
        rest.find([':', '/', '?']).unwrap_or(rest.len())
    };
    let host = &rest[..host_end];
    if !matches!(host, "127.0.0.1" | "[::1]" | "localhost") {
        return None;
    }
    let after = &rest[host_end..];
    match after.strip_prefix(':') {
        Some(port_and_rest) => {
            let port_end = port_and_rest
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(port_and_rest.len());
            let port = &port_and_rest[..port_end];
            Some((host, Some(port), &port_and_rest[port_end..]))
        }
        None => Some((host, None, after)),
    }
}

/// A port as a native app writes it: 1 to 65535, no leading zero.
fn is_port(port: &str) -> bool {
    !port.is_empty()
        && !port.starts_with('0')
        && port.len() <= 5
        && port.parse::<u16>().is_ok_and(|value| value > 0)
}

/// RFC 8252 section 7.3: a loopback redirect of a native (public) client
/// may use any port; everything else (scheme, host, path, query) must be
/// the registered string exactly.
fn loopback_matches(registered: &str, candidate: &str) -> bool {
    let (Some((reg_host, _, reg_rest)), Some((host, port, rest))) =
        (split_loopback(registered), split_loopback(candidate))
    else {
        return false;
    };
    reg_host == host && reg_rest == rest && port.is_none_or(is_port)
}

impl Client {
    /// A public client WeldID learned at runtime (registered, or from a
    /// metadata document): no secret, no keys.
    pub fn dynamic(config: ClientConfig, source: ClientSource) -> Client {
        Client {
            config,
            source,
            secret_hash: None,
            keys: Vec::new(),
            remote_keys: None,
        }
    }

    /// A metadata-document client that declared `private_key_jwt`: its
    /// assertions are verified with the keys at `remote.jwks_uri`.
    #[must_use]
    pub fn with_remote_keys(mut self, remote: RemoteKeys) -> Client {
        self.remote_keys = Some(remote);
        self
    }

    pub fn remote_keys(&self) -> Option<&RemoteKeys> {
        self.remote_keys.as_ref()
    }

    /// A client that must authenticate at the token and revocation
    /// endpoints: a confidential client, or a metadata-document client with
    /// `private_key_jwt` whose document doesn't list `none`.
    pub fn must_authenticate(&self) -> bool {
        !self.config.is_public()
            || self
                .remote_keys
                .as_ref()
                .is_some_and(|remote| !remote.none_supported)
    }

    pub fn issuer(&self) -> Issuer {
        self.config.issuer
    }

    pub fn id(&self) -> &str {
        &self.config.id
    }

    /// `redirect_uri` is one this client registered: an exact string
    /// compare, no normalisation (rule 9). A public client's loopback
    /// redirect (`http://127.0.0.1`, `http://[::1]`, `http://localhost`) may
    /// differ in the port only (RFC 8252 section 7.3).
    pub fn redirect_uri_matches(&self, redirect_uri: &str) -> bool {
        self.config.has_redirect_uri(redirect_uri)
            || (self.config.is_public()
                && self
                    .config
                    .redirect_uris
                    .iter()
                    .any(|registered| loopback_matches(registered, redirect_uri)))
    }

    /// As [`Client::redirect_uri_matches`], for `post_logout_redirect_uri`.
    pub fn post_logout_redirect_uri_matches(&self, uri: &str) -> bool {
        self.config.has_post_logout_redirect_uri(uri)
            || (self.config.is_public()
                && self
                    .config
                    .post_logout_redirect_uris
                    .iter()
                    .any(|registered| loopback_matches(registered, uri)))
    }
}

/// The JWS algorithm and verification key of one JWK, or why not.
pub(crate) fn client_key(jwk: &Map<String, Value>) -> Option<ClientKey> {
    let text = |name: &str| jwk.get(name).and_then(Value::as_str);
    let (alg, key) = match (text("kty")?, text("crv")) {
        ("EC", Some("P-256")) => (
            Algorithm::ES256,
            DecodingKey::from_ec_components(text("x")?, text("y")?).ok()?,
        ),
        ("RSA", _) => (
            Algorithm::RS256,
            DecodingKey::from_rsa_components(text("n")?, text("e")?).ok()?,
        ),
        ("OKP", Some("Ed25519")) => (
            Algorithm::EdDSA,
            DecodingKey::from_ed_components(text("x")?).ok()?,
        ),
        _ => return None,
    };
    // A key that names an algorithm is used with that one only.
    if let Some(named) = text("alg")
        && named != alg_name(alg)
    {
        return None;
    }
    Some(ClientKey {
        kid: text("kid").map(str::to_owned),
        alg,
        key,
    })
}

fn alg_name(alg: Algorithm) -> &'static str {
    match alg {
        Algorithm::ES256 => "ES256",
        Algorithm::RS256 => "RS256",
        Algorithm::EdDSA => "EdDSA",
        _ => "",
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ClientRegistryError {
    #[error("client {0}: secret could not be hashed")]
    Hash(String),
    #[error("client {0}: jwks key {1} is not a usable ES256 (P-256), RS256 or EdDSA (Ed25519) key")]
    Key(String, usize),
}

/// Every registered client, by issuer and id.
#[derive(Debug, Default)]
pub struct ClientRegistry {
    clients: HashMap<(Issuer, String), Arc<Client>>,
}

impl ClientRegistry {
    /// Builds the registry: hashes client secrets (the raw
    /// secrets stay in the config's `Secrets` only) and parses JWKS keys.
    pub fn from_config(
        config: &Config,
        hasher: &PasswordHasher,
    ) -> Result<ClientRegistry, ClientRegistryError> {
        let mut clients = HashMap::new();
        for client in &config.clients {
            let label = format!("{}/{}", client.issuer, client.id);
            let secret_hash = match config.secrets.client_secret(client.issuer, &client.id) {
                Some(secret)
                    if client
                        .auth_method
                        .is_some_and(ClientAuthMethod::uses_secret) =>
                {
                    Some(
                        hasher
                            .hash(secret.expose())
                            .map_err(|_| ClientRegistryError::Hash(label.clone()))?,
                    )
                }
                _ => None,
            };
            let mut keys = Vec::new();
            if let Some(jwks) = &client.jwks {
                for (index, jwk) in jwks.keys.iter().enumerate() {
                    keys.push(
                        client_key(jwk)
                            .ok_or_else(|| ClientRegistryError::Key(label.clone(), index))?,
                    );
                }
            }
            clients.insert(
                (client.issuer, client.id.clone()),
                Arc::new(Client {
                    config: client.clone(),
                    source: ClientSource::Config,
                    secret_hash,
                    keys,
                    remote_keys: None,
                }),
            );
        }
        Ok(ClientRegistry { clients })
    }

    /// The client, read fresh from the registry at every use (rule 16: a
    /// client removed from the config can no longer redeem or refresh).
    pub fn get(&self, issuer: Issuer, client_id: &str) -> Option<Arc<Client>> {
        self.clients.get(&(issuer, client_id.to_owned())).cloned()
    }

    pub fn of_issuer(&self, issuer: Issuer) -> impl Iterator<Item = &Arc<Client>> {
        self.clients
            .iter()
            .filter(move |((of, _), _)| *of == issuer)
            .map(|(_, client)| client)
    }
}

/// How a client proved who it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMethodUsed {
    /// A public client: nothing to prove.
    None,
    ClientSecretBasic,
    ClientSecretPost,
    PrivateKeyJwt,
}

/// A client that authenticated (or a public client that named itself).
#[derive(Debug, Clone)]
pub struct AuthenticatedClient {
    pub client: Arc<Client>,
    pub method: AuthMethodUsed,
}

/// The client credentials of a token or revocation request, as sent.
/// Build it from the headers and the form fields.
#[derive(Clone, Default)]
pub struct ClientCredentials {
    /// From `Authorization: Basic`, decoded.
    basic: Option<(String, String)>,
    /// `Authorization` was there but not a valid Basic header.
    malformed_basic: bool,
    pub client_id: Option<String>,
    /// `client_secret` in the body (`client_secret_post`). Wiped on drop,
    /// redacted in `Debug`.
    client_secret: Option<Secret>,
    pub client_assertion_type: Option<String>,
    pub client_assertion: Option<String>,
}

impl std::fmt::Debug for ClientCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientCredentials")
            .field("basic_client_id", &self.basic.as_ref().map(|(id, _)| id))
            .field("client_id", &self.client_id)
            .field("has_client_secret", &self.client_secret.is_some())
            .field("has_assertion", &self.client_assertion.is_some())
            .finish_non_exhaustive()
    }
}

/// RFC 6749 section 2.3.1: Basic credentials are form-urlencoded before
/// base64.
fn form_decode(value: &str) -> Option<String> {
    let mut out = Vec::with_capacity(value.len());
    let bytes = value.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' => {
                let hex = value.get(i + 1..i + 3)?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 2;
            }
            byte => out.push(byte),
        }
        i += 1;
    }
    String::from_utf8(out).ok()
}

fn parse_basic(value: &str) -> Option<(String, String)> {
    let (scheme, encoded) = value.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = STANDARD.decode(encoded.trim()).ok()?;
    let decoded = String::from_utf8(decoded).ok()?;
    let (id, secret) = decoded.split_once(':')?;
    Some((form_decode(id)?, form_decode(secret)?))
}

impl ClientCredentials {
    /// From the request headers and the form's `client_id`,
    /// `client_secret`, `client_assertion_type` and `client_assertion`.
    pub fn new(
        headers: &HeaderMap,
        client_id: Option<&str>,
        client_secret: Option<&str>,
        client_assertion_type: Option<&str>,
        client_assertion: Option<&str>,
    ) -> ClientCredentials {
        let authorizations: Vec<_> = headers.get_all(AUTHORIZATION).iter().collect();
        let (basic, malformed_basic) = match authorizations.as_slice() {
            [] => (None, false),
            [one] => match one.to_str().ok().and_then(parse_basic) {
                Some(basic) => (Some(basic), false),
                None => (None, true),
            },
            _ => (None, true),
        };
        let non_empty = |value: Option<&str>| value.filter(|v| !v.is_empty()).map(str::to_owned);
        ClientCredentials {
            basic,
            malformed_basic,
            client_id: non_empty(client_id),
            client_secret: non_empty(client_secret).map(Secret::new),
            client_assertion_type: non_empty(client_assertion_type),
            client_assertion: non_empty(client_assertion),
        }
    }
}

fn invalid_client(description: &'static str) -> AppError {
    AppError::oauth(OAuthCode::InvalidClient, description)
}

/// The claims of a JWT before its signature is checked: only to learn which
/// client it claims to be. Nothing read here is trusted.
fn unverified_claims(token: &str) -> Result<Map<String, Value>, AppError> {
    let payload = token
        .split('.')
        .nth(1)
        .ok_or_else(|| invalid_client("The client assertion is malformed."))?;
    let bytes = URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| invalid_client("The client assertion is malformed."))?;
    serde_json::from_slice(&bytes).map_err(|_| invalid_client("The client assertion is malformed."))
}

/// The audiences an assertion may name: the token endpoint, the endpoint it
/// is sent to, and the issuer URL.
fn accepted_audiences(state: &AppState, issuer: Issuer, endpoint_url: &str) -> [String; 3] {
    let issuer_url = state.config.issuer_url(issuer);
    [
        format!("{issuer_url}/oauth/token"),
        endpoint_url.to_owned(),
        issuer_url,
    ]
}

/// Authenticates the client of a token or revocation request. `ip` is the
/// caller's rate-limit key: the request counts against it
/// ([`Rule::TokenPerIp`]) first, before any secret is checked, since a
/// secret check costs an Argon2id verify even for a made-up client id. A
/// confidential client then counts against its own limit
/// ([`Rule::TokenPerClient`]) once it has authenticated; nothing is counted
/// against a client id nobody has proven, or anyone could spend a shared
/// client's budget (the web app's) for every user. A client id that names a
/// metadata document not cached yet is fetched, and the fetch counts
/// against `ip` too ([`Rule::MetadataFetchPerIp`], as at authorize); so
/// does fetching such a client's key set for its assertion.
/// `endpoint_url` is the absolute URL of the endpoint being called (from
/// `public_url`), an accepted assertion audience.
///
/// Errors are OAuth `invalid_client` (401; with a Basic challenge when Basic
/// was tried), `invalid_request` for a request that uses two methods, or a
/// 429.
pub async fn authenticate_client(
    state: &AppState,
    issuer: Issuer,
    credentials: &ClientCredentials,
    endpoint_url: &str,
    ip: &str,
) -> Result<AuthenticatedClient, AppError> {
    state.rate_limit(Rule::TokenPerIp, issuer, ip).await?;
    let authenticated =
        authenticate_credentials(state, issuer, credentials, endpoint_url, ip).await?;
    if !authenticated.client.config.is_public() {
        state
            .rate_limit(Rule::TokenPerClient, issuer, authenticated.client.id())
            .await?;
    }
    Ok(authenticated)
}

/// [`authenticate_client`] without the rate limits.
async fn authenticate_credentials(
    state: &AppState,
    issuer: Issuer,
    credentials: &ClientCredentials,
    endpoint_url: &str,
    ip: &str,
) -> Result<AuthenticatedClient, AppError> {
    if credentials.malformed_basic {
        return Err(
            invalid_client("The Authorization header is not valid Basic.").with_basic_challenge(),
        );
    }
    let has_assertion =
        credentials.client_assertion.is_some() || credentials.client_assertion_type.is_some();
    // RFC 6749 2.3: one method per request.
    let methods = [
        credentials.basic.is_some(),
        credentials.client_secret.is_some(),
        has_assertion,
    ];
    if methods.into_iter().filter(|used| *used).count() > 1 {
        return Err(AppError::oauth(
            OAuthCode::InvalidRequest,
            "Use one client authentication method.",
        ));
    }
    match (&credentials.basic, &credentials.client_secret) {
        (Some((id, secret)), _) => {
            authenticate_basic(state, issuer, credentials.client_id.as_deref(), id, secret).await
        }
        (None, Some(secret)) => {
            authenticate_post(
                state,
                issuer,
                credentials.client_id.as_deref(),
                secret.expose(),
            )
            .await
        }
        (None, None) if has_assertion => {
            authenticate_assertion(state, issuer, credentials, endpoint_url, ip).await
        }
        (None, None) => {
            // Config clients, and on an issuer that takes them, registered
            // and metadata-document clients (all public).
            let client = match credentials.client_id.as_deref() {
                Some(id) => {
                    crate::registration::resolve_client(state, issuer, id, Some(ip)).await?
                }
                None => None,
            }
            .ok_or_else(|| invalid_client("Unknown client."))?;
            // A metadata-document client with `private_key_jwt` comes
            // without an assertion only when its document lists `none`.
            if client.must_authenticate() {
                return Err(invalid_client("This client must authenticate."));
            }
            Ok(AuthenticatedClient {
                client,
                method: AuthMethodUsed::None,
            })
        }
    }
}

async fn authenticate_basic(
    state: &AppState,
    issuer: Issuer,
    form_client_id: Option<&str>,
    id: &str,
    secret: &str,
) -> Result<AuthenticatedClient, AppError> {
    let refused = || invalid_client("Client authentication failed.").with_basic_challenge();
    let client = verify_secret(
        state,
        issuer,
        id,
        secret,
        ClientAuthMethod::ClientSecretBasic,
    )
    .await
    .ok_or_else(refused)?;
    if form_client_id.is_some_and(|form_id| form_id != id) {
        return Err(refused());
    }
    Ok(AuthenticatedClient {
        client,
        method: AuthMethodUsed::ClientSecretBasic,
    })
}

/// `client_secret_post`: `client_id` and `client_secret` in the form body.
async fn authenticate_post(
    state: &AppState,
    issuer: Issuer,
    client_id: Option<&str>,
    secret: &str,
) -> Result<AuthenticatedClient, AppError> {
    let client = verify_secret(
        state,
        issuer,
        client_id.unwrap_or_default(),
        secret,
        ClientAuthMethod::ClientSecretPost,
    )
    .await
    .ok_or_else(|| invalid_client("Client authentication failed."))?;
    Ok(AuthenticatedClient {
        client,
        method: AuthMethodUsed::ClientSecretPost,
    })
}

/// The config client `id` when it uses `method` and `secret` is its secret.
/// An unknown client, or one with another method, costs the same Argon2id
/// verify as a wrong secret.
async fn verify_secret(
    state: &AppState,
    issuer: Issuer,
    id: &str,
    secret: &str,
    method: ClientAuthMethod,
) -> Option<Arc<Client>> {
    let client = state
        .clients
        .get(issuer, id)
        .filter(|client| client.config.auth_method == Some(method));
    let hash = client.as_ref().and_then(|c| c.secret_hash.clone());
    let verified = state.verify_password(secret, hash.as_deref()).await;
    client.filter(|_| verified)
}

/// `private_key_jwt`: a config client with keys in the config, or a
/// metadata-document client with keys at its `jwks_uri`. Fetching a
/// document or a key set not in the cache counts against `ip`
/// ([`Rule::MetadataFetchPerIp`]).
async fn authenticate_assertion(
    state: &AppState,
    issuer: Issuer,
    credentials: &ClientCredentials,
    endpoint_url: &str,
    ip: &str,
) -> Result<AuthenticatedClient, AppError> {
    if credentials.client_assertion_type.as_deref() != Some(JWT_BEARER_ASSERTION) {
        return Err(invalid_client("Unsupported client_assertion_type."));
    }
    let assertion = credentials
        .client_assertion
        .as_deref()
        .filter(|a| a.len() <= MAX_ASSERTION_LEN)
        .ok_or_else(|| invalid_client("The client assertion is missing or too long."))?;
    let header = jsonwebtoken::decode_header(assertion)
        .map_err(|_| invalid_client("The client assertion is malformed."))?;
    if !matches!(
        header.alg,
        Algorithm::ES256 | Algorithm::RS256 | Algorithm::EdDSA
    ) {
        return Err(invalid_client(
            "The client assertion's algorithm is not allowed.",
        ));
    }
    if header.crit.is_some() {
        return Err(invalid_client("The client assertion is malformed."));
    }
    let claimed = unverified_claims(assertion)?;
    let iss = claimed
        .get("iss")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if credentials.client_id.as_deref().is_some_and(|id| id != iss) {
        return Err(invalid_client("client_id and the assertion disagree."));
    }
    // The config's clients first, then (on an issuer that takes them) a
    // metadata document: the one lookup every client id goes through.
    let client = crate::registration::resolve_client(state, issuer, iss, Some(ip))
        .await?
        .ok_or_else(|| invalid_client("Client authentication failed."))?;
    let claims = if client.config.auth_method == Some(ClientAuthMethod::PrivateKeyJwt) {
        verify_signature(assertion, &header, &client.keys)
    } else if let Some(remote) = client.remote_keys() {
        if remote.alg.is_some_and(|alg| alg != header.alg) {
            return Err(invalid_client(
                "The client assertion's algorithm is not the one the client named.",
            ));
        }
        remote_signature(state, remote, assertion, &header, ip).await?
    } else {
        None
    }
    .ok_or_else(|| invalid_client("Client authentication failed."))?;

    let accepted = accepted_audiences(state, issuer, endpoint_url);
    let (jti, expires_at) = check_assertion_claims(&claims, client.id(), &accepted, state.now())?;
    let first_use = state
        .store
        .record_client_assertion(state.store.pool(), issuer, client.id(), jti, expires_at)
        .await?;
    if !first_use {
        return Err(invalid_client("The assertion was used before."));
    }
    Ok(AuthenticatedClient {
        client,
        method: AuthMethodUsed::PrivateKeyJwt,
    })
}

/// The assertion's claims when a key of `keys` with the header's algorithm
/// (and its `kid`, when both name one) verifies its signature. The claims
/// are checked afterwards ([`check_assertion_claims`]).
fn verify_signature(
    assertion: &str,
    header: &jsonwebtoken::Header,
    keys: &[ClientKey],
) -> Option<Map<String, Value>> {
    let mut validation = Validation::new(header.alg);
    validation.validate_exp = false;
    validation.validate_aud = false;
    validation.required_spec_claims.clear();
    validation.leeway = 0;
    keys.iter()
        .filter(|key| key.alg == header.alg)
        .filter(|key| match (&header.kid, &key.kid) {
            (Some(wanted), Some(kid)) => wanted == kid,
            (Some(_), None) | (None, _) => true,
        })
        .find_map(|key| {
            jsonwebtoken::decode::<Map<String, Value>>(assertion, &key.key, &validation).ok()
        })
        .map(|data| data.claims)
}

/// [`verify_signature`] with the keys a metadata-document client publishes
/// at its `jwks_uri` (cached; see `registration::jwks`). When the header
/// names a `kid` the cached set doesn't have (the client rotated its key),
/// the set is fetched once more, at most once a minute per `jwks_uri`,
/// before the assertion is refused.
async fn remote_signature(
    state: &AppState,
    remote: &RemoteKeys,
    assertion: &str,
    header: &jsonwebtoken::Header,
    ip: &str,
) -> Result<Option<Map<String, Value>>, AppError> {
    let documents = &state.metadata_documents;
    let keys = documents
        .client_keys(state, &remote.jwks_uri, ip, Fetch::Cached)
        .await?;
    if let Some(claims) = verify_signature(assertion, header, &keys) {
        return Ok(Some(claims));
    }
    let unknown_kid = header
        .kid
        .as_deref()
        .is_some_and(|wanted| !keys.iter().any(|key| key.kid() == Some(wanted)));
    if !unknown_kid {
        return Ok(None);
    }
    let keys = documents
        .client_keys(state, &remote.jwks_uri, ip, Fetch::UnknownKid)
        .await?;
    Ok(verify_signature(assertion, header, &keys))
}

/// The claim checks of a client assertion whose signature held: `iss` and
/// `sub` are the client, `aud` names an accepted audience, `exp` is in the
/// next [`MAX_ASSERTION_LIFETIME`], `iat` and `nbf` aren't in the future,
/// and there is a `jti`. Returns the `jti` and when it may be forgotten.
fn check_assertion_claims<'c>(
    claims: &'c Map<String, Value>,
    client_id: &str,
    accepted: &[String],
    now: OffsetDateTime,
) -> Result<(&'c str, OffsetDateTime), AppError> {
    let text = |name: &str| claims.get(name).and_then(Value::as_str);
    if text("iss") != Some(client_id) || text("sub") != Some(client_id) {
        return Err(invalid_client(
            "The assertion's iss and sub must be the client id.",
        ));
    }
    let audience_ok = match claims.get("aud") {
        Some(Value::String(aud)) => accepted.contains(aud),
        Some(Value::Array(list)) => list
            .iter()
            .filter_map(Value::as_str)
            .any(|aud| accepted.iter().any(|ok| ok == aud)),
        _ => false,
    };
    if !audience_ok {
        return Err(invalid_client("The assertion's audience is wrong."));
    }
    let time = |name: &str| claims.get(name).and_then(Value::as_i64);
    let exp = time("exp").ok_or_else(|| invalid_client("The assertion has no exp."))?;
    let now_secs = now.unix_timestamp();
    if exp <= now_secs {
        return Err(invalid_client("The assertion has expired."));
    }
    if exp > (now + MAX_ASSERTION_LIFETIME).unix_timestamp() {
        return Err(invalid_client("The assertion lives too long."));
    }
    let skew = (now + CLOCK_SKEW).unix_timestamp();
    if time("iat").is_some_and(|iat| iat > skew) || time("nbf").is_some_and(|nbf| nbf > skew) {
        return Err(invalid_client("The assertion is not valid yet."));
    }
    let jti = text("jti")
        .filter(|jti| !jti.is_empty() && jti.len() <= MAX_JTI_LEN)
        .ok_or_else(|| invalid_client("The assertion needs a jti."))?;
    let expires_at = OffsetDateTime::from_unix_timestamp(exp)
        .map_err(|_| invalid_client("The assertion has expired."))?;
    Ok((jti, expires_at))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_redirects_may_change_the_port_only() {
        let registered = "http://127.0.0.1:9000/callback";
        assert!(loopback_matches(
            registered,
            "http://127.0.0.1:51234/callback"
        ));
        assert!(loopback_matches(registered, "http://127.0.0.1/callback"));
        assert!(loopback_matches(
            "http://127.0.0.1/callback",
            "http://127.0.0.1:8080/callback"
        ));
        assert!(loopback_matches(
            "http://[::1]:1/cb?x=1",
            "http://[::1]:65535/cb?x=1"
        ));
        for bad in [
            "http://127.0.0.1:9000/callback/",
            "http://127.0.0.1:9000/Callback",
            "http://127.0.0.1:9000/callback?x",
            "http://127.0.0.2:9000/callback",
            "http://localhost:9000/callback",
            "https://127.0.0.1:9000/callback",
            "http://127.0.0.1:0/callback",
            "http://127.0.0.1:65536/callback",
            "http://127.0.0.1:09000/callback",
            "http://127.0.0.1:/callback",
            "http://127.0.0.1@evil.example:9000/callback",
            "http://127.0.0.1.evil.example/callback",
        ] {
            assert!(!loopback_matches(registered, bad), "{bad}");
        }
        // Non-loopback registrations never vary.
        assert!(!loopback_matches(
            "https://app.example.com/cb",
            "https://app.example.com:444/cb"
        ));
    }

    #[test]
    fn basic_credentials_are_form_decoded() {
        let header = format!("Basic {}", STANDARD.encode("my%20client:p%3Ass+word"));
        assert_eq!(
            parse_basic(&header),
            Some(("my client".to_owned(), "p:ss word".to_owned()))
        );
        assert_eq!(parse_basic("Bearer abc"), None);
        assert_eq!(parse_basic("Basic !!!"), None);
        assert_eq!(
            parse_basic(&format!("Basic {}", STANDARD.encode("nocolon"))),
            None
        );
        assert_eq!(form_decode("%zz"), None);
        assert_eq!(form_decode("%4"), None);
    }

    #[test]
    fn client_keys_by_type() {
        let ec: Map<String, Value> = serde_json::from_value(serde_json::json!({
            "kty": "EC", "crv": "P-256",
            "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
            "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"
        }))
        .unwrap();
        assert_eq!(client_key(&ec).unwrap().alg, Algorithm::ES256);
        let mut wrong_alg = ec.clone();
        wrong_alg.insert("alg".to_owned(), Value::from("HS256"));
        assert!(client_key(&wrong_alg).is_none());
        let mut p384 = ec.clone();
        p384.insert("crv".to_owned(), Value::from("P-384"));
        assert!(client_key(&p384).is_none());
        let oct: Map<String, Value> =
            serde_json::from_value(serde_json::json!({ "kty": "oct", "k": "c2VjcmV0" })).unwrap();
        assert!(client_key(&oct).is_none());
    }
}
