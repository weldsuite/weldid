//! An outside provider's ID token (rule 7), checked as `Federation::complete`
//! checks it. The input's first byte picks what is fuzzed:
//!
//! - **the token** against a key set holding only a key made in this
//!   process (its private half never leaves it): nothing may be accepted,
//!   since nobody else can sign;
//! - **the claims**, signed with that key: whatever is accepted names the
//!   expected issuer, audience and nonce, and is inside its time limits;
//! - **the key set**, with a valid token signed with that key: never a
//!   panic, and a token is accepted only through an EC key.
#![no_main]

use std::sync::OnceLock;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use libfuzzer_sys::fuzz_target;
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::macros::datetime;
use weldid_federation::fuzzing::{id_token, jwks};

const ISSUER: &str = "https://idp.example.com";
const CLIENT: &str = "weldid-client";
const NONCE: &str = "n-0S6_WzA2Mj";
const NOW: OffsetDateTime = datetime!(2026-06-01 12:00:00 UTC);
const SKEW: i64 = weldid_federation::CLOCK_SKEW_SECONDS;
const MAX_AGE: i64 = weldid_federation::MAX_ID_TOKEN_AGE_SECONDS;

struct Signer {
    key: EcdsaKeyPair,
    jwks: Vec<u8>,
}

fn signer() -> &'static Signer {
    static SIGNER: OnceLock<Signer> = OnceLock::new();
    SIGNER.get_or_init(|| {
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
                .expect("key");
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref())
            .expect("key");
        // Uncompressed point: 0x04 || x || y.
        let point = key.public_key().as_ref().to_vec();
        let jwks = json!({ "keys": [{
            "kty": "EC", "crv": "P-256", "kid": "k1", "use": "sig", "alg": "ES256",
            "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
            "y": URL_SAFE_NO_PAD.encode(&point[33..65]),
        }]});
        Signer {
            key,
            jwks: jwks.to_string().into_bytes(),
        }
    })
}

/// A compact ES256 JWS of `payload` (any bytes), signed with the process's
/// key.
fn sign(header: &[u8], payload: &[u8]) -> String {
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header),
        URL_SAFE_NO_PAD.encode(payload)
    );
    let signature = signer()
        .key
        .sign(&SystemRandom::new(), input.as_bytes())
        .expect("sign");
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.as_ref()))
}

fn number(value: Option<&Value>) -> Option<i64> {
    let number = value?.as_number()?;
    number.as_i64().or_else(|| {
        number
            .as_f64()
            .filter(|f| f.is_finite())
            .map(|f| f.floor() as i64)
    })
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 3 {
        0 => {
            let Ok(token) = std::str::from_utf8(rest) else {
                return;
            };
            let result = id_token(token, &signer().jwks, ISSUER, CLIENT, NONCE, NOW);
            assert!(
                result.is_err(),
                "accepted a token nobody signed: {result:?}"
            );
        }
        1 => {
            let token = sign(br#"{"alg":"ES256","kid":"k1","typ":"JWT"}"#, rest);
            let Ok(checked) = id_token(&token, &signer().jwks, ISSUER, CLIENT, NONCE, NOW) else {
                return;
            };
            let claims = &checked.claims;
            assert_eq!(claims.get("iss").and_then(Value::as_str), Some(ISSUER));
            assert_eq!(checked.issuer, ISSUER);
            let subject = claims.get("sub").and_then(Value::as_str).expect("sub");
            assert!(!subject.is_empty() && subject == checked.subject);
            let audiences: Vec<&str> = match claims.get("aud") {
                Some(Value::String(aud)) => vec![aud.as_str()],
                Some(Value::Array(items)) => items.iter().filter_map(Value::as_str).collect(),
                other => panic!("accepted aud {other:?}"),
            };
            assert!(audiences.contains(&CLIENT), "aud {audiences:?}");
            if audiences.iter().any(|aud| *aud != CLIENT) {
                assert_eq!(claims.get("azp").and_then(Value::as_str), Some(CLIENT));
            }
            assert_eq!(claims.get("nonce").and_then(Value::as_str), Some(NONCE));
            let now = NOW.unix_timestamp();
            let exp = number(claims.get("exp")).expect("exp");
            assert!(now < exp + SKEW, "expired {exp}");
            let iat = number(claims.get("iat")).expect("iat");
            assert!(iat <= now + SKEW && iat >= now - MAX_AGE, "iat {iat}");
            if let Some(nbf) = claims.get("nbf") {
                assert!(number(Some(nbf)).expect("nbf") <= now + SKEW);
            }
        }
        _ => {
            static TOKEN: OnceLock<String> = OnceLock::new();
            let token = TOKEN.get_or_init(|| {
                let now = NOW.unix_timestamp();
                let claims = json!({
                    "iss": ISSUER, "sub": "248289761001", "aud": CLIENT, "nonce": NONCE,
                    "iat": now - 5, "exp": now + 600,
                });
                sign(
                    br#"{"alg":"ES256","kid":"k1"}"#,
                    claims.to_string().as_bytes(),
                )
            });
            let result = id_token(token, rest, ISSUER, CLIENT, NONCE, NOW);
            if result.is_ok() {
                let keys = jwks(rest).expect("a set that verified a token parses");
                assert!(
                    keys.iter().any(|(family, _, _)| *family == "EC"),
                    "{keys:?}"
                );
            }
        }
    }
});
