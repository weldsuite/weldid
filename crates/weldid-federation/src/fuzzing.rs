//! Entry points for the fuzz targets in `fuzz/` (feature `testing`, never
//! in a release build): the parsers that read what an outside identity
//! provider sends, run the way [`crate::Federation::complete`] runs them,
//! without the network, the caches or the clock.

use std::sync::OnceLock;

use serde_json::{Map, Value};
use time::OffsetDateTime;
use url::Url;

use crate::error::{FederationError, Result};
use crate::http::{HttpResponse, SafeHttpClient};
use crate::id_token::{self, Expected};
use crate::provider::IssuerRule;

/// What a valid ID token names, and every claim it carried.
#[derive(Debug)]
pub struct CheckedIdToken {
    pub issuer: String,
    pub subject: String,
    pub claims: Map<String, Value>,
}

/// Validates `token` as a provider's ID token: the header, the key from
/// `jwks` (a JWKS document) chosen by `kid` and `alg`, the signature, then
/// every claim against `issuer` (exactly), `client_id` and `nonce` at
/// `now`.
pub fn id_token(
    token: &str,
    jwks: &[u8],
    issuer: &str,
    client_id: &str,
    nonce: &str,
    now: OffsetDateTime,
) -> Result<CheckedIdToken> {
    let header = id_token::parse_header(token)?;
    let key = crate::jwks::fuzzing::key(jwks, header.kid.as_deref(), header.alg)?
        .ok_or(FederationError::UnknownSigningKey)?;
    let claims = id_token::verify_signature(token, &key, header.alg)?;
    let rule = IssuerRule::Exact(vec![issuer.to_owned()]);
    let checked = id_token::check_claims(
        &claims,
        &Expected {
            issuer: &rule,
            client_id,
            nonce,
            now,
        },
    )?;
    Ok(CheckedIdToken {
        issuer: checked.issuer,
        subject: checked.subject,
        claims,
    })
}

/// One usable key of a JWKS document: `(RSA or EC, kid, alg)`.
pub type KeySummary = (&'static str, Option<String>, Option<String>);

/// The usable keys of a JWKS document.
pub fn jwks(body: &[u8]) -> Result<Vec<KeySummary>> {
    crate::jwks::fuzzing::summarize(body)
}

/// The endpoints of a checked discovery document.
#[derive(Debug)]
pub struct CheckedDiscovery {
    pub authorization_endpoint: Url,
    pub token_endpoint: Url,
    pub jwks_uri: Url,
}

/// Reads a discovery document fetched for `issuer`, with the production
/// outbound policy (https, no credentials, no internal address literal).
pub fn discovery(body: &[u8], issuer: &str) -> Result<CheckedDiscovery> {
    // One client for the process: building one loads the root store, which
    // would otherwise cost more than parsing the document.
    static HTTP: OnceLock<Option<SafeHttpClient>> = OnceLock::new();
    let http = HTTP
        .get_or_init(|| SafeHttpClient::new().ok())
        .as_ref()
        .ok_or(FederationError::InvalidDiscovery("no HTTP client"))?;
    let discovery = crate::discovery::parse(http, body, issuer)?;
    Ok(CheckedDiscovery {
        authorization_endpoint: discovery.authorization_endpoint,
        token_endpoint: discovery.token_endpoint,
        jwks_uri: discovery.jwks_uri,
    })
}

/// The `id_token` of a token endpoint's answer.
pub fn token_response(status: u16, body: &[u8]) -> Result<String> {
    crate::flow::id_token_from(&HttpResponse {
        status,
        body: body.to_vec(),
    })
}
