//! The keys of a metadata-document client that authenticates with
//! `private_key_jwt`: the JWK Set at the `jwks_uri` its document names, on
//! the document's own origin (`weldid_core::client_metadata`). See
//! ARCHITECTURE.md ("Registered clients", "Client authentication") and
//! rules 8 and 11.
//!
//! - Fetched by the client ID metadata documents' fetcher
//!   (`MetadataDocuments::client_keys`), through the one outbound client
//!   (`SafeHttpClient`: public addresses only, checked after DNS; no
//!   redirects; 5 s to connect, 10 s in all), at most [`MAX_JWKS_BYTES`];
//!   the answer must be a `200` with a JSON content type.
//! - A JSON object whose `keys` is an array ([`parse`]). Only keys WeldID
//!   verifies an assertion with are kept: `use` absent or `sig` (and
//!   `key_ops`, if present, holding `verify`), a P-256 key (ES256), an RSA
//!   key of 2048 to 8192 bits (RS256) or an Ed25519 key (`EdDSA`), an `alg`,
//!   if named, matching, no private members
//!   (`weldid_core::config::validate_public_jwk`). Every other key
//!   (encryption keys, other curves, symmetric keys) is skipped; a set with
//!   none left is refused.
//! - Cached per replica by `jwks_uri` like documents: the answer's
//!   `max-age` within 1 and 10 minutes (5 without one), a refusal for a
//!   minute, at most 1000 sets.
//! - An assertion whose `kid` the cached set doesn't have fetches the set
//!   again ([`Fetch::UnknownKid`]) before it is refused, so a client that
//!   rotated its key isn't locked out until the cache expires; at most once
//!   per [`REFETCH_INTERVAL`] per `jwks_uri`, so made-up `kid`s can't make
//!   WeldID fetch on every request.
//! - Every fetch counts against the caller's IP (`Rule::MetadataFetchPerIp`,
//!   the documents' rule).

use serde_json::Value;
use time::Duration;
use weldid_core::config::validate_public_jwk;

use crate::clients::{ClientKey, client_key};

/// The largest key set read.
pub const MAX_JWKS_BYTES: usize = 64 * 1024;
/// The shortest time between two fetches of a fresh set for an unknown
/// `kid`.
pub const REFETCH_INTERVAL: Duration = Duration::minutes(1);

/// What a key lookup may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fetch {
    /// The cached set while it is fresh; a fetch when there is none.
    Cached,
    /// An assertion named a `kid` the cached set doesn't have: fetch again,
    /// unless the set was fetched less than [`REFETCH_INTERVAL`] ago.
    UnknownKid,
}

/// The signing keys of a JWK Set (see the module docs), or why it is
/// refused.
pub fn parse(body: &[u8]) -> Result<Vec<ClientKey>, &'static str> {
    let Ok(Value::Object(set)) = serde_json::from_slice::<Value>(body) else {
        return Err("not a JSON object");
    };
    let Some(Value::Array(keys)) = set.get("keys") else {
        return Err("no keys array");
    };
    let keys: Vec<ClientKey> = keys
        .iter()
        .filter_map(Value::as_object)
        .filter(|jwk| validate_public_jwk(jwk).is_ok())
        .filter(|jwk| match jwk.get("key_ops") {
            None => true,
            Some(Value::Array(ops)) => ops.iter().any(|op| op.as_str() == Some("verify")),
            Some(_) => false,
        })
        .filter_map(client_key)
        .collect();
    if keys.is_empty() {
        Err("no usable signing key")
    } else {
        Ok(keys)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use aws_lc_rs::rsa::{KeyPair as RsaKeyPair, KeySize};
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use jsonwebtoken::Algorithm;
    use serde_json::json;

    use super::*;

    fn b64(bytes: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(bytes)
    }

    /// RFC 7517 appendix A.1's P-256 key.
    fn ec() -> Value {
        json!({
            "kty": "EC", "crv": "P-256",
            "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
            "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
            "kid": "ec-1"
        })
    }

    fn rsa(size: KeySize) -> Value {
        let pair = RsaKeyPair::generate(size).unwrap();
        let public = pair.public_key();
        json!({
            "kty": "RSA",
            "n": b64(public.modulus().big_endian_without_leading_zero()),
            "e": b64(public.exponent().big_endian_without_leading_zero()),
            "kid": "rsa-1",
        })
    }

    fn ed25519() -> Value {
        let pair = Ed25519KeyPair::generate().unwrap();
        json!({
            "kty": "OKP", "crv": "Ed25519",
            "x": b64(pair.public_key().as_ref()),
            "kid": "ed-1",
        })
    }

    fn with(mut key: Value, name: &str, value: Value) -> Value {
        key[name] = value;
        key
    }

    fn kids(body: &Value) -> Vec<(Option<String>, Algorithm)> {
        parse(body.to_string().as_bytes())
            .unwrap()
            .iter()
            .map(|key| (key.kid().map(str::to_owned), key.alg()))
            .collect()
    }

    #[test]
    fn signing_keys_of_the_three_algorithms_are_kept() {
        let set = json!({ "keys": [
            ec(),
            with(rsa(KeySize::Rsa2048), "use", json!("sig")),
            with(ed25519(), "alg", json!("EdDSA")),
        ]});
        assert_eq!(
            kids(&set),
            [
                (Some("ec-1".to_owned()), Algorithm::ES256),
                (Some("rsa-1".to_owned()), Algorithm::RS256),
                (Some("ed-1".to_owned()), Algorithm::EdDSA),
            ]
        );
    }

    #[test]
    fn keys_weldid_cannot_verify_with_are_skipped() {
        let set = json!({ "keys": [
            with(ec(), "use", json!("enc")),
            with(rsa(KeySize::Rsa2048), "use", json!("enc")),
            with(ec(), "key_ops", json!(["encrypt"])),
            with(ec(), "alg", json!("ES384")),
            with(ec(), "crv", json!("P-384")),
            with(ec(), "d", json!("private")),
            with(rsa(KeySize::Rsa2048), "alg", json!("PS256")),
            json!({ "kty": "oct", "k": "c2VjcmV0", "kid": "hmac" }),
            json!({ "kty": "EC", "crv": "P-256", "x": "AAAA", "y": "AAAA" }),
            json!("not a key"),
            with(ec(), "kid", json!("kept")),
        ]});
        assert_eq!(kids(&set), [(Some("kept".to_owned()), Algorithm::ES256)]);
        // Encryption keys only: nothing to verify with.
        assert_eq!(
            parse(
                json!({ "keys": [with(ec(), "use", json!("enc"))] })
                    .to_string()
                    .as_bytes()
            )
            .err(),
            Some("no usable signing key")
        );
    }

    #[test]
    fn sets_that_are_not_jwk_sets_are_refused() {
        for body in [
            json!({ "keys": [] }),
            json!({ "keys": {} }),
            json!({ "key": [ec()] }),
            json!([ec()]),
            json!("keys"),
        ] {
            assert!(parse(body.to_string().as_bytes()).is_err(), "{body}");
        }
        assert!(parse(b"{\"keys\":").is_err());
    }
}
