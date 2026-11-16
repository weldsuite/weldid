//! Minting WeldID's tokens and verifying its access tokens. See
//! ARCHITECTURE.md ("OIDC") and rule 8.
//!
//! - Access token: a JWT, `typ: at+jwt` (RFC 9068), ES256, claims `iss sub
//!   aud exp iat jti client_id sid auth_time amr acr scope`. `aud` is the
//!   client's configured audience, or the issuer URL when it has none.
//! - ID token: a JWT, `typ: JWT`, RS256 unless the client chose ES256,
//!   claims `iss sub aud exp iat auth_time nonce sid amr acr azp at_hash`,
//!   plus `email email_verified` (scope `email`) and `name given_name
//!   family_name picture locale` (scope `profile`).
//! - Refresh tokens (`wrt_…`) and authorization codes: opaque 256-bit random
//!   handles; only the SHA-256 of the whole presented value is stored and
//!   looked up.

use serde::de::{self, Deserializer};
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use time::OffsetDateTime;
use weldid_core::Issuer;
use weldid_core::config::ClientConfig;
use weldid_core::crypto::{hash_token, new_token, sha256};
use weldid_core::ids::SessionId;
use weldid_store::users::User;

use crate::error::{AppError, OAuthCode};
use crate::keys::{KeyError, SigningAlg};
use crate::state::AppState;

/// `typ` of access tokens.
pub const ACCESS_TOKEN_TYP: &str = "at+jwt";
/// `typ` of ID tokens.
pub const ID_TOKEN_TYP: &str = "JWT";
/// Prefix of refresh tokens.
pub const REFRESH_TOKEN_PREFIX: &str = "wrt_";
/// Tolerance for `iat` in the future when verifying.
const CLOCK_SKEW_SECS: i64 = 60;

/// One audience or several. Serialised as a string when there is one (what
/// most relying parties expect of an ID token), as an array otherwise;
/// both forms are read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Audience(pub Vec<String>);

impl Audience {
    pub fn contains(&self, audience: &str) -> bool {
        self.0.iter().any(|value| value == audience)
    }
}

impl Serialize for Audience {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0.as_slice() {
            [one] => serializer.serialize_str(one),
            many => many.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for Audience {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Audience, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            One(String),
            Many(Vec<String>),
        }
        match Raw::deserialize(deserializer)? {
            Raw::One(one) => Ok(Audience(vec![one])),
            Raw::Many(many) if !many.is_empty() => Ok(Audience(many)),
            Raw::Many(_) => Err(de::Error::custom("empty audience")),
        }
    }
}

/// The claims of a WeldID access token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessClaims {
    pub iss: String,
    /// The user id, or the client id for `client_credentials`.
    pub sub: String,
    pub aud: Audience,
    pub exp: i64,
    pub iat: i64,
    pub jti: String,
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_time: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amr: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acr: Option<String>,
    /// Space-separated.
    pub scope: String,
}

impl AccessClaims {
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scope.split(' ').any(|granted| granted == scope)
    }

    /// True for a token from `client_credentials` (no user).
    pub fn is_client_token(&self) -> bool {
        self.sid.is_none() && self.sub == self.client_id
    }
}

/// What an access token is minted for.
#[derive(Debug, Clone)]
pub struct AccessTokenRequest<'a> {
    pub issuer: Issuer,
    pub client: &'a ClientConfig,
    /// `sub`: the user id, or the client id for `client_credentials`.
    pub subject: &'a str,
    /// Space-separated granted scopes.
    pub scope: &'a str,
    pub session_id: Option<&'a SessionId>,
    pub auth_time: Option<OffsetDateTime>,
    pub amr: Option<&'a [String]>,
    pub acr: Option<&'a str>,
}

/// A minted access token.
#[derive(Clone)]
pub struct MintedAccessToken {
    pub token: String,
    pub claims: AccessClaims,
    /// Seconds, for the token response's `expires_in`.
    pub expires_in: i64,
}

impl std::fmt::Debug for MintedAccessToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MintedAccessToken")
            .field("claims", &self.claims)
            .finish_non_exhaustive()
    }
}

/// The `aud` of a client's access tokens.
pub fn access_token_audience(state: &AppState, issuer: Issuer, client: &ClientConfig) -> Audience {
    if client.audience.is_empty() {
        Audience(vec![state.config.issuer_url(issuer)])
    } else {
        Audience(client.audience.clone())
    }
}

/// Mints an access token (ES256, `typ: at+jwt`), valid for
/// `tokens.access_token_minutes`.
pub async fn mint_access_token(
    state: &AppState,
    request: &AccessTokenRequest<'_>,
) -> Result<MintedAccessToken, AppError> {
    let now = state.now();
    let lifetime = state.config.tokens.access_token();
    let claims = AccessClaims {
        iss: state.config.issuer_url(request.issuer),
        sub: request.subject.to_owned(),
        aud: access_token_audience(state, request.issuer, request.client),
        exp: (now + lifetime).unix_timestamp(),
        iat: now.unix_timestamp(),
        jti: weldid_core::ids::generate("at"),
        client_id: request.client.id.clone(),
        sid: request.session_id.map(|id| id.as_str().to_owned()),
        auth_time: request.auth_time.map(OffsetDateTime::unix_timestamp),
        amr: request.amr.map(<[String]>::to_vec),
        acr: request.acr.map(str::to_owned),
        scope: request.scope.to_owned(),
    };
    let token = state
        .keys
        .sign(
            request.issuer,
            SigningAlg::ES256,
            ACCESS_TOKEN_TYP,
            &claims,
            now,
        )
        .await?;
    crate::ops::count_token_issued(request.issuer, "access_token");
    Ok(MintedAccessToken {
        token,
        claims,
        expires_in: lifetime.whole_seconds(),
    })
}

/// The claims of a WeldID ID token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdTokenClaims {
    pub iss: String,
    pub sub: String,
    pub aud: Audience,
    pub exp: i64,
    pub iat: i64,
    pub auth_time: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    pub amr: Vec<String>,
    pub acr: String,
    pub azp: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub given_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub picture: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
}

/// What an ID token is minted for.
#[derive(Debug, Clone)]
pub struct IdTokenRequest<'a> {
    pub issuer: Issuer,
    pub client: &'a ClientConfig,
    pub user: &'a User,
    /// Space-separated granted scopes; `email` and `profile` add claims.
    pub scope: &'a str,
    pub nonce: Option<&'a str>,
    pub session_id: Option<&'a SessionId>,
    pub auth_time: OffsetDateTime,
    pub amr: &'a [String],
    pub acr: &'a str,
    /// The access token issued with it, for `at_hash`.
    pub access_token: Option<&'a str>,
}

/// OIDC Core 3.1.3.6 `at_hash`: the left half of the SHA-256 of the access
/// token, base64url. SHA-256 for both RS256 and ES256.
pub fn at_hash(access_token: &str) -> String {
    use base64::Engine as _;
    let digest = sha256(access_token.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&digest[..16])
}

/// The identity claims a scope grants, from the user as stored.
pub fn user_claims(user: &User, scope: &str) -> Map<String, Value> {
    let scopes: Vec<&str> = scope.split(' ').collect();
    let mut claims = Map::new();
    if scopes.contains(&"email") {
        claims.insert("email".to_owned(), Value::from(user.email.clone()));
        claims.insert(
            "email_verified".to_owned(),
            Value::from(user.email_verified_at.is_some()),
        );
    }
    if scopes.contains(&"profile") {
        if !user.name.is_empty() {
            claims.insert("name".to_owned(), Value::from(user.name.clone()));
        }
        let optional = [
            ("given_name", user.given_name.clone()),
            ("family_name", user.family_name.clone()),
            ("picture", user.picture_url.clone()),
            (
                "locale",
                user.locale.map(|locale| locale.as_str().to_owned()),
            ),
        ];
        for (name, value) in optional {
            if let Some(value) = value.filter(|value| !value.is_empty()) {
                claims.insert(name.to_owned(), Value::from(value));
            }
        }
    }
    claims
}

/// Mints an ID token with the algorithm the client chose (RS256 by
/// default), valid as long as an access token.
pub async fn mint_id_token(
    state: &AppState,
    request: &IdTokenRequest<'_>,
) -> Result<String, AppError> {
    let now = state.now();
    let identity = user_claims(request.user, request.scope);
    let text = |name: &str| {
        identity
            .get(name)
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    let claims = IdTokenClaims {
        iss: state.config.issuer_url(request.issuer),
        sub: request.user.id.as_str().to_owned(),
        aud: Audience(vec![request.client.id.clone()]),
        exp: (now + state.config.tokens.access_token()).unix_timestamp(),
        iat: now.unix_timestamp(),
        auth_time: request.auth_time.unix_timestamp(),
        nonce: request.nonce.map(str::to_owned),
        sid: request.session_id.map(|id| id.as_str().to_owned()),
        amr: request.amr.to_vec(),
        acr: request.acr.to_owned(),
        azp: request.client.id.clone(),
        at_hash: request.access_token.map(at_hash),
        email: text("email"),
        email_verified: identity.get("email_verified").and_then(Value::as_bool),
        name: text("name"),
        given_name: text("given_name"),
        family_name: text("family_name"),
        picture: text("picture"),
        locale: text("locale"),
    };
    let alg = SigningAlg::from(request.client.id_token_alg);
    let token = state
        .keys
        .sign(request.issuer, alg, ID_TOKEN_TYP, &claims, now)
        .await?;
    crate::ops::count_token_issued(request.issuer, "id_token");
    Ok(token)
}

/// An opaque token: the value goes to the client once, the hash to the
/// database. `Debug` never shows the value.
#[derive(Clone, PartialEq, Eq)]
pub struct OpaqueToken {
    pub value: String,
    /// SHA-256 of `value`, as stored and looked up.
    pub hash: Vec<u8>,
}

impl std::fmt::Debug for OpaqueToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OpaqueToken(<redacted>)")
    }
}

/// A new refresh token: `wrt_` + 256 random bits.
pub fn new_refresh_token() -> OpaqueToken {
    let value = format!("{REFRESH_TOKEN_PREFIX}{}", new_token());
    let hash = hash_opaque(&value);
    OpaqueToken { value, hash }
}

/// A new authorization code: 256 random bits.
pub fn new_authorization_code() -> OpaqueToken {
    let value = new_token();
    let hash = hash_opaque(&value);
    OpaqueToken { value, hash }
}

/// The lookup hash of a presented opaque token: the SHA-256 of the whole
/// value as presented, so a truncated or altered token finds nothing.
pub fn hash_opaque(presented: &str) -> Vec<u8> {
    hash_token(presented)
}

/// Why an access token was refused.
#[derive(Debug, thiserror::Error)]
pub enum TokenError {
    /// Bad signature, wrong issuer, expired, …; the reason is for logs.
    #[error("invalid access token: {0}")]
    Invalid(&'static str),
    /// The keys couldn't be read.
    #[error("{0}")]
    Internal(KeyError),
}

impl From<TokenError> for AppError {
    fn from(error: TokenError) -> AppError {
        match error {
            TokenError::Invalid(reason) => {
                tracing::debug!(reason, "access token refused");
                AppError::oauth(
                    OAuthCode::InvalidToken,
                    "The access token is invalid or expired.",
                )
            }
            TokenError::Internal(error) => AppError::internal(&error),
        }
    }
}

/// Verifies an access token this issuer signed: signature with the issuer's
/// own ES256 keys, `typ: at+jwt`, `iss` = this issuer, `exp` in the
/// future, `iat` not in the future. Audience and scope are the caller's to
/// check ([`AccessClaims::aud`], [`AccessClaims::has_scope`]).
pub async fn verify_access_token(
    state: &AppState,
    issuer: Issuer,
    token: &str,
) -> Result<AccessClaims, TokenError> {
    let now = state.now();
    let claims = state
        .keys
        .verify_jwt(issuer, token, SigningAlg::ES256, ACCESS_TOKEN_TYP, now)
        .await
        .map_err(|error| match error {
            KeyError::InvalidToken(reason) => TokenError::Invalid(reason),
            other => TokenError::Internal(other),
        })?;
    let claims: AccessClaims =
        serde_json::from_value(Value::Object(claims)).map_err(|_| TokenError::Invalid("claims"))?;
    if claims.iss != state.config.issuer_url(issuer) {
        return Err(TokenError::Invalid("iss"));
    }
    let now_secs = now.unix_timestamp();
    if claims.exp <= now_secs {
        return Err(TokenError::Invalid("expired"));
    }
    if claims.iat > now_secs + CLOCK_SKEW_SECS {
        return Err(TokenError::Invalid("iat in the future"));
    }
    Ok(claims)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audience_serialises_one_as_a_string() {
        let one = Audience(vec!["a".to_owned()]);
        assert_eq!(serde_json::to_value(&one).unwrap(), Value::from("a"));
        let two = Audience(vec!["a".to_owned(), "b".to_owned()]);
        assert_eq!(
            serde_json::to_value(&two).unwrap(),
            serde_json::json!(["a", "b"])
        );
        assert_eq!(
            serde_json::from_value::<Audience>(Value::from("a")).unwrap(),
            one
        );
        assert_eq!(
            serde_json::from_value::<Audience>(serde_json::json!(["a", "b"])).unwrap(),
            two
        );
        assert!(serde_json::from_value::<Audience>(serde_json::json!([])).is_err());
    }

    #[test]
    fn at_hash_matches_oidc_example() {
        // OIDC Core A.3 (RS256 example, SHA-256).
        assert_eq!(
            at_hash("jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y"),
            "77QmUPtjPfzWtF2AnpK9RQ"
        );
    }

    #[test]
    fn opaque_tokens() {
        let refresh = new_refresh_token();
        assert!(refresh.value.starts_with("wrt_"));
        assert_eq!(refresh.value.len(), 4 + 43);
        assert_eq!(refresh.hash, hash_opaque(&refresh.value));
        assert_ne!(
            refresh.hash,
            hash_opaque(&refresh.value[..refresh.value.len() - 1])
        );
        assert!(!format!("{refresh:?}").contains(&refresh.value));
        let code = new_authorization_code();
        assert_eq!(code.value.len(), 43);
        assert_ne!(code, new_authorization_code());
    }
}
