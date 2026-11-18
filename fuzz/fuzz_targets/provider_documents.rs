//! The other documents an outside provider sends (rules 7 and 11): its key
//! set (`jwks_uri`), its discovery document, its token response, and
//! Apple's unsigned `user` form field. The first byte picks one. Never a
//! panic, and what is accepted holds the limits:
//!
//! - a key set holds at most 100 keys, each RSA or EC, for RS256 or ES256
//!   (never a symmetric key);
//! - a discovery document names the issuer it was fetched for, and
//!   endpoints that are https, without credentials or a fragment, and not
//!   an internal address literal;
//! - a token response gives an ID token only from a 200 JSON object's
//!   `id_token` string;
//! - Apple's name parts are trimmed, short and free of control characters.
#![no_main]

use libfuzzer_sys::fuzz_target;
use url::Host;
use weldid_federation::fuzzing::{discovery, jwks, token_response};
use weldid_federation::{is_forbidden_address, parse_apple_user};

const ISSUER: &str = "https://idp.example.com";

fn check_endpoint(url: &url::Url) {
    assert_eq!(url.scheme(), "https", "{url}");
    assert!(url.fragment().is_none(), "{url}");
    assert!(
        url.username().is_empty() && url.password().is_none(),
        "{url}"
    );
    match url.host() {
        Some(Host::Ipv4(ip)) => assert!(!is_forbidden_address(ip.into()), "{url}"),
        Some(Host::Ipv6(ip)) => assert!(!is_forbidden_address(ip.into()), "{url}"),
        Some(Host::Domain(_)) => {}
        None => panic!("no host: {url}"),
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 4 {
        0 => {
            if let Ok(keys) = jwks(rest) {
                assert!(keys.len() <= 100);
                for (family, _, alg) in keys {
                    assert!(family == "RSA" || family == "EC");
                    assert!(
                        matches!(alg.as_deref(), None | Some("RS256" | "ES256")),
                        "{alg:?}"
                    );
                }
            }
        }
        1 => {
            if let Ok(document) = discovery(rest, ISSUER) {
                // serde skips the members WeldID doesn't read without
                // checking them (invalid UTF-8 there is accepted), so the
                // whole document need not be valid JSON; where it is, it
                // names the expected issuer.
                if let Ok(raw) = serde_json::from_slice::<serde_json::Value>(rest) {
                    assert_eq!(raw["issuer"], ISSUER);
                }
                check_endpoint(&document.authorization_endpoint);
                check_endpoint(&document.token_endpoint);
                check_endpoint(&document.jwks_uri);
            }
        }
        2 => {
            let Some((&status, body)) = rest.split_first() else {
                return;
            };
            let status = match status % 5 {
                0 | 1 => 200,
                2 => 400,
                3 => 401,
                _ => 500 + u16::from(status),
            };
            if let Ok(token) = token_response(status, body) {
                assert_eq!(status, 200);
                let raw: serde_json::Value = serde_json::from_slice(body).expect("JSON");
                assert_eq!(raw["id_token"].as_str(), Some(token.as_str()));
            }
        }
        _ => {
            let Ok(user) = std::str::from_utf8(rest) else {
                return;
            };
            if let Some(name) = parse_apple_user(user) {
                for part in [name.given_name, name.family_name].into_iter().flatten() {
                    assert!(!part.is_empty() && part.chars().count() <= 256);
                    assert_eq!(part.trim(), part);
                    assert!(!part.chars().any(char::is_control));
                }
            }
        }
    }
});
