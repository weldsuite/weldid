//! Validation of an outside provider's ID token (rule 7).
//!
//! In order: the compact form and size; the header's `alg`, which must be
//! RS256 or ES256 (never `none`, HMAC or anything else, whatever the key
//! set says); the signature, with a key from the provider's JWKS chosen by
//! `kid`; then every claim, each required: `iss` exactly as the provider's
//! rule says, `sub`, `aud` containing WeldID's client id (and `azp` equal to
//! it when `aud` has several values or `azp` is present), `exp` in the
//! future, `iat` neither in the future nor older than ten minutes, `nbf` (if
//! present) passed, and `nonce` equal to the one sent, compared in constant
//! time. A missing claim is a rejection, never a skipped check (Zitadel
//! GHSA-wxg7-w2v3-w38g, GHSA-v77h-2w3m-94hx, GHSA-g5h5-m4hm-xjrr).

use std::collections::HashSet;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::{DecodingKey, Validation};
use serde_json::{Map, Value};
use time::OffsetDateTime;
use weldid_core::crypto::constant_time_eq;

use crate::error::{FederationError, Result};
use crate::jwks::Alg;
use crate::provider::{IssuerRule, is_guid};

/// Clock difference tolerated between WeldID and a provider, for `exp`,
/// `nbf` and an `iat` slightly in the future.
pub const CLOCK_SKEW_SECONDS: i64 = 60;
/// The oldest `iat` accepted. A provider mints the ID token at the token
/// request WeldID just made, so anything older is a replayed token.
pub const MAX_ID_TOKEN_AGE_SECONDS: i64 = 600;
/// Larger than any real ID token.
const MAX_ID_TOKEN_LEN: usize = 16 * 1024;

/// The parts of the JOSE header WeldID reads.
pub(crate) struct JoseHeader {
    pub(crate) alg: Alg,
    pub(crate) kid: Option<String>,
}

/// Reads the header of a compact JWS, refusing every algorithm but RS256 and
/// ES256 before any key is looked at.
pub(crate) fn parse_header(token: &str) -> Result<JoseHeader> {
    if token.len() > MAX_ID_TOKEN_LEN || token.split('.').count() != 3 {
        return Err(FederationError::MalformedIdToken);
    }
    let encoded = token.split('.').next().unwrap_or_default();
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| FederationError::MalformedIdToken)?;
    let header: Map<String, Value> =
        serde_json::from_slice(&bytes).map_err(|_| FederationError::MalformedIdToken)?;
    let alg = match header.get("alg").and_then(Value::as_str) {
        Some("RS256") => Alg::Rs256,
        Some("ES256") => Alg::Es256,
        Some(_) => return Err(FederationError::AlgorithmNotAllowed),
        None => return Err(FederationError::MalformedIdToken),
    };
    // RFC 7515 4.1.11: a `crit` extension WeldID doesn't know means the
    // token must be refused.
    if header.contains_key("crit") {
        return Err(FederationError::MalformedIdToken);
    }
    let kid = match header.get("kid") {
        None => None,
        Some(Value::String(kid)) => Some(kid.clone()),
        Some(_) => return Err(FederationError::MalformedIdToken),
    };
    Ok(JoseHeader { alg, kid })
}

/// Verifies the signature with `key` and returns the claims. jsonwebtoken
/// checks the signature only: every claim is checked by [`check_claims`]
/// with WeldID's clock.
pub(crate) fn verify_signature(
    token: &str,
    key: &DecodingKey,
    alg: Alg,
) -> Result<Map<String, Value>> {
    let mut validation = Validation::new(alg.jsonwebtoken());
    validation.required_spec_claims = HashSet::new();
    validation.validate_exp = false;
    validation.validate_nbf = false;
    validation.validate_aud = false;
    validation.leeway = 0;
    match jsonwebtoken::decode::<Map<String, Value>>(token, key, &validation) {
        Ok(data) => Ok(data.claims),
        Err(err) if matches!(err.kind(), ErrorKind::InvalidSignature) => {
            Err(FederationError::BadSignature)
        }
        Err(_) => Err(FederationError::MalformedIdToken),
    }
}

/// What the claims must match.
pub(crate) struct Expected<'a> {
    pub(crate) issuer: &'a IssuerRule,
    pub(crate) client_id: &'a str,
    pub(crate) nonce: &'a str,
    pub(crate) now: OffsetDateTime,
}

/// The identity a valid token names.
pub(crate) struct Checked {
    /// The canonical issuer (Microsoft: the token's tenant issuer).
    pub(crate) issuer: String,
    pub(crate) subject: String,
}

/// Checks every claim. See the module documentation for the rules.
pub(crate) fn check_claims(
    claims: &Map<String, Value>,
    expected: &Expected<'_>,
) -> Result<Checked> {
    let issuer = check_issuer(claims, expected.issuer)?;
    let subject = required_str(claims, "sub")?;
    if subject.is_empty() || subject.len() > 255 {
        return Err(FederationError::InvalidClaim("sub"));
    }
    check_audience(claims, expected.client_id)?;
    let now = expected.now.unix_timestamp();
    let exp = required_time(claims, "exp")?;
    if now >= exp.saturating_add(CLOCK_SKEW_SECONDS) {
        return Err(FederationError::Expired);
    }
    let iat = required_time(claims, "iat")?;
    if iat > now.saturating_add(CLOCK_SKEW_SECONDS) {
        return Err(FederationError::IssuedInFuture);
    }
    if iat < now.saturating_sub(MAX_ID_TOKEN_AGE_SECONDS) {
        return Err(FederationError::IssuedTooLongAgo);
    }
    if let Some(nbf) = claims.get("nbf") {
        let nbf = numeric_date(nbf).ok_or(FederationError::InvalidClaim("nbf"))?;
        if nbf > now.saturating_add(CLOCK_SKEW_SECONDS) {
            return Err(FederationError::NotYetValid);
        }
    }
    let nonce = required_str(claims, "nonce")?;
    if expected.nonce.is_empty() || !constant_time_eq(nonce.as_bytes(), expected.nonce.as_bytes()) {
        return Err(FederationError::NonceMismatch);
    }
    Ok(Checked {
        issuer,
        subject: subject.to_owned(),
    })
}

/// `iss` against the provider's rule; returns the canonical issuer.
fn check_issuer(claims: &Map<String, Value>, rule: &IssuerRule) -> Result<String> {
    let iss = required_str(claims, "iss")?;
    match rule {
        IssuerRule::Exact(allowed) => {
            if allowed.iter().any(|a| a == iss) {
                // The first spelling is canonical, so one person has one
                // identity even if the provider varies its spelling.
                allowed
                    .first()
                    .cloned()
                    .ok_or(FederationError::IssuerMismatch)
            } else {
                Err(FederationError::IssuerMismatch)
            }
        }
        IssuerRule::Microsoft { origin, tenants } => {
            // Multi-tenant Microsoft: the issuer is per tenant, so it is
            // rebuilt from the token's own `tid` (a GUID, so it can't add
            // path segments) and compared exactly.
            let tid = required_str(claims, "tid")?;
            if !is_guid(tid) {
                return Err(FederationError::InvalidClaim("tid"));
            }
            if !tenants.accepts(tid) {
                return Err(FederationError::TenantMismatch);
            }
            let expected = format!("{origin}/{tid}/v2.0");
            if iss == expected {
                Ok(expected)
            } else {
                Err(FederationError::IssuerMismatch)
            }
        }
    }
}

/// `aud` must contain the client id. With several audiences, `azp` must be
/// present and be the client id (OpenID Connect Core 3.1.3.7); a present
/// `azp` is always checked.
fn check_audience(claims: &Map<String, Value>, client_id: &str) -> Result<()> {
    let audiences: Vec<&str> = match claims.get("aud") {
        None | Some(Value::Null) => return Err(FederationError::MissingClaim("aud")),
        Some(Value::String(aud)) => vec![aud.as_str()],
        Some(Value::Array(items)) if !items.is_empty() => items
            .iter()
            .map(Value::as_str)
            .collect::<Option<Vec<&str>>>()
            .ok_or(FederationError::InvalidClaim("aud"))?,
        Some(_) => return Err(FederationError::InvalidClaim("aud")),
    };
    if !audiences.contains(&client_id) {
        return Err(FederationError::AudienceMismatch);
    }
    let several = audiences.iter().any(|aud| *aud != client_id);
    match claims.get("azp") {
        None if several => Err(FederationError::AuthorizedPartyMismatch),
        None => Ok(()),
        Some(Value::String(azp)) if azp == client_id => Ok(()),
        Some(_) => Err(FederationError::AuthorizedPartyMismatch),
    }
}

fn required_str<'a>(claims: &'a Map<String, Value>, name: &'static str) -> Result<&'a str> {
    match claims.get(name) {
        None | Some(Value::Null) => Err(FederationError::MissingClaim(name)),
        Some(Value::String(value)) => Ok(value),
        Some(_) => Err(FederationError::InvalidClaim(name)),
    }
}

fn required_time(claims: &Map<String, Value>, name: &'static str) -> Result<i64> {
    match claims.get(name) {
        None | Some(Value::Null) => Err(FederationError::MissingClaim(name)),
        Some(value) => numeric_date(value).ok_or(FederationError::InvalidClaim(name)),
    }
}

/// A JWT `NumericDate`: a JSON number of seconds, possibly fractional.
fn numeric_date(value: &Value) -> Option<i64> {
    let number = value.as_number()?;
    if let Some(seconds) = number.as_i64() {
        return Some(seconds);
    }
    let seconds = number.as_f64()?;
    // Ten thousand years either way: far outside any real date, and well
    // inside i64, so the conversion below can't overflow.
    if !(seconds.is_finite() && seconds.abs() < 3.2e11) {
        return None;
    }
    #[allow(clippy::cast_possible_truncation)]
    let whole = seconds.floor() as i64;
    Some(whole)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use serde_json::json;

    use super::*;

    fn header(json: &Value) -> String {
        format!(
            "{}.e30.c2ln",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(json).unwrap())
        )
    }

    #[test]
    fn rule_07_header_allows_only_rs256_and_es256() {
        assert!(parse_header(&header(&json!({"alg": "RS256", "kid": "k"}))).is_ok());
        assert!(parse_header(&header(&json!({"alg": "ES256"}))).is_ok());
        for alg in [
            "none", "None", "HS256", "HS512", "RS384", "PS256", "ES384", "EdDSA", "",
        ] {
            assert!(
                matches!(
                    parse_header(&header(&json!({"alg": alg}))),
                    Err(FederationError::AlgorithmNotAllowed)
                ),
                "{alg}"
            );
        }
    }

    #[test]
    fn rule_07_header_shapes_that_are_refused() {
        for token in [
            header(&json!({"kid": "k"})),
            header(&json!({"alg": "RS256", "crit": ["exp"]})),
            header(&json!({"alg": "RS256", "kid": 7})),
            "a.b".to_owned(),
            "a.b.c.d.e".to_owned(),
            "!!.e30.c2ln".to_owned(),
            format!("{}.e30.c2ln", "e".repeat(MAX_ID_TOKEN_LEN)),
        ] {
            assert!(
                matches!(parse_header(&token), Err(FederationError::MalformedIdToken)),
                "{token}"
            );
        }
    }

    #[test]
    fn numeric_dates() {
        assert_eq!(numeric_date(&json!(1_767_225_600)), Some(1_767_225_600));
        assert_eq!(numeric_date(&json!(1_767_225_600.9)), Some(1_767_225_600));
        assert_eq!(numeric_date(&json!("1767225600")), None);
        assert_eq!(numeric_date(&json!(1e300)), None);
    }

    #[test]
    fn rule_07_audience_rules() {
        let claims = |v: Value| v.as_object().unwrap().clone();
        assert!(check_audience(&claims(json!({"aud": "me"})), "me").is_ok());
        assert!(check_audience(&claims(json!({"aud": ["me"]})), "me").is_ok());
        assert!(
            check_audience(&claims(json!({"aud": ["me", "other"], "azp": "me"})), "me").is_ok()
        );
        assert_eq!(
            check_audience(&claims(json!({"aud": "other"})), "me"),
            Err(FederationError::AudienceMismatch)
        );
        assert_eq!(
            check_audience(&claims(json!({"aud": ["me", "other"]})), "me"),
            Err(FederationError::AuthorizedPartyMismatch)
        );
        assert_eq!(
            check_audience(&claims(json!({"aud": "me", "azp": "other"})), "me"),
            Err(FederationError::AuthorizedPartyMismatch)
        );
        assert_eq!(
            check_audience(&claims(json!({"aud": []})), "me"),
            Err(FederationError::InvalidClaim("aud"))
        );
        assert_eq!(
            check_audience(&claims(json!({"aud": ["me", 3]})), "me"),
            Err(FederationError::InvalidClaim("aud"))
        );
    }
}
