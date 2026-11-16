//! Sign in with Apple specifics: the client secret, and the `user` form
//! field of the first sign-in.

use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use weldid_core::config::Secret;
use zeroize::Zeroizing;

use crate::error::{FederationError, Result};

/// Lifetime of a client secret. Apple allows six months; WeldID signs a new
/// one for every token request, so five minutes is plenty and a leaked one
/// is useless almost at once.
pub(crate) const CLIENT_SECRET_LIFETIME_SECONDS: i64 = 300;

#[derive(Serialize)]
struct ClientSecretClaims<'a> {
    iss: &'a str,
    sub: &'a str,
    aud: &'a str,
    iat: i64,
    exp: i64,
}

/// Apple's client secret: an ES256 JWT signed with the `.p8` key, `kid` the
/// key id, `iss` the team id, `sub` the client id (Services ID), `aud`
/// Apple's issuer, valid for [`CLIENT_SECRET_LIFETIME_SECONDS`].
pub(crate) fn client_secret(
    team_id: &str,
    key_id: &str,
    client_id: &str,
    audience: &str,
    private_key_pem: &Secret,
    now: OffsetDateTime,
) -> Result<Zeroizing<String>> {
    let key = EncodingKey::from_ec_pem(private_key_pem.expose().as_bytes())
        .map_err(|_| FederationError::ClientSecret)?;
    let mut header = Header::new(Algorithm::ES256);
    header.kid = Some(key_id.to_owned());
    let iat = now.unix_timestamp();
    let claims = ClientSecretClaims {
        iss: team_id,
        sub: client_id,
        aud: audience,
        iat,
        exp: iat.saturating_add(CLIENT_SECRET_LIFETIME_SECONDS),
    };
    jsonwebtoken::encode(&header, &claims, &key)
        .map(Zeroizing::new)
        .map_err(|_| FederationError::ClientSecret)
}

/// Checks that the `.p8` key is an EC P-256 PKCS#8 key that can sign.
pub(crate) fn check_private_key(private_key_pem: &Secret) -> Result<()> {
    client_secret(
        "TEAMID0000",
        "KEYID00000",
        "check",
        "check",
        private_key_pem,
        OffsetDateTime::UNIX_EPOCH,
    )
    .map(drop)
    .map_err(|_| FederationError::InvalidConfig("Apple private key is not an EC P-256 PKCS#8 PEM"))
}

/// The name in the `user` form field Apple posts on a person's first
/// sign-in only.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AppleUserName {
    pub given_name: Option<String>,
    pub family_name: Option<String>,
}

#[derive(Deserialize)]
struct AppleUser {
    name: Option<AppleUserNameParts>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AppleUserNameParts {
    first_name: Option<String>,
    last_name: Option<String>,
}

/// Reads the name from Apple's `user` form field (`{"name": {"firstName",
/// "lastName"}, "email"}`), sent with the callback on the first sign-in
/// only, because Apple's ID token never carries a name.
///
/// That field is **not signed**: anyone can post any value. Use the name
/// only to prefill a profile, never to identify or match anyone, and ignore
/// the `email` in it (this function drops it); the email that counts is the
/// one in the verified ID token.
pub fn parse_apple_user(user: &str) -> Option<AppleUserName> {
    if user.len() > 4096 {
        return None;
    }
    let parsed: AppleUser = serde_json::from_str(user).ok()?;
    let parts = parsed.name?;
    let name = AppleUserName {
        given_name: parts
            .first_name
            .and_then(|s| crate::flow::profile_text(&s, 256)),
        family_name: parts
            .last_name
            .and_then(|s| crate::flow::profile_text(&s, 256)),
    };
    (name.given_name.is_some() || name.family_name.is_some()).then_some(name)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn apple_user_gives_names_only() {
        let name = parse_apple_user(
            r#"{"name":{"firstName":"Ada","lastName":"Lovelace"},"email":"someone-else@example.com"}"#,
        )
        .unwrap();
        assert_eq!(name.given_name.as_deref(), Some("Ada"));
        assert_eq!(name.family_name.as_deref(), Some("Lovelace"));
        assert_eq!(parse_apple_user(r#"{"email":"a@example.com"}"#), None);
        assert_eq!(parse_apple_user("not json"), None);
        assert_eq!(parse_apple_user(&"x".repeat(5000)), None);
    }

    #[test]
    fn a_key_that_is_not_ec_pkcs8_is_refused() {
        let bad = Secret::new(
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n".to_owned(),
        );
        assert!(check_private_key(&bad).is_err());
    }
}
