//! The parameters of the OAuth endpoints and the cookies of a request
//! (rules 5, 8 and 9), as `weldid-server` reads them. The first byte picks
//! one. Never a panic, and:
//!
//! - **parameters** (a query string or form body of authorize, token,
//!   revoke, logout): a name sent twice never yields a value, so no
//!   handler can read one of two `redirect_uri`s or `client_id`s (RFC 6749
//!   section 3.1); a value is returned only for a name sent once with a
//!   non-empty value, and it is that value;
//! - **cookies** (the session, binding and language cookies): the value
//!   read is the first cookie of that exact name, trimmed, and never holds
//!   a `;` (a cookie can't smuggle another).
#![no_main]

use std::collections::HashMap;

use http::header::{COOKIE, HeaderMap, HeaderValue};
use libfuzzer_sys::fuzz_target;
use weldid_server::middleware::locale::cookie;
use weldid_server::oidc::params::Params;

const NAMES: [&str; 8] = [
    "client_id",
    "redirect_uri",
    "response_type",
    "scope",
    "state",
    "code",
    "grant_type",
    "post_logout_redirect_uri",
];

const COOKIES: [&str; 4] = [
    "__Host-weldid_session",
    "__Host-weldid_staff_session",
    "__Host-weldid_fed",
    "weldid_locale",
];

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    if mode % 2 == 0 {
        let params = Params::parse(rest);
        // The reference: every pair, in order.
        let mut seen: HashMap<String, Vec<String>> = HashMap::new();
        for (name, value) in url::form_urlencoded::parse(rest) {
            if !value.is_empty() {
                seen.entry(name.into_owned())
                    .or_default()
                    .push(value.into_owned());
            }
        }
        for (name, values) in &seen {
            match values.as_slice() {
                [only] => {
                    assert_eq!(params.get(name), Some(only.as_str()), "{name}");
                    assert!(!params.is_duplicated(name));
                }
                _ => {
                    assert_eq!(params.get(name), None, "{name} sent {} times", values.len());
                    assert!(params.is_duplicated(name), "{name}");
                }
            }
            assert!(params.has(name));
        }
        for name in NAMES {
            if !seen.contains_key(name) {
                assert_eq!(params.get(name), None);
                assert!(!params.has(name));
            }
        }
    } else {
        // Up to three Cookie headers, split on 0xff.
        let mut headers = HeaderMap::new();
        let mut sent = Vec::new();
        for part in rest.split(|b| *b == 0xff).take(3) {
            if let Ok(value) = HeaderValue::from_bytes(part) {
                if let Ok(text) = value.to_str() {
                    sent.push(text.to_owned());
                }
                headers.append(COOKIE, value);
            }
        }
        for name in COOKIES {
            let Some(value) = cookie(&headers, name) else {
                continue;
            };
            assert!(!value.contains(';'), "{name}={value:?}");
            assert_eq!(value.trim(), value);
            // The first pair of exactly this name, in header order.
            let first = sent
                .iter()
                .flat_map(|header| header.split(';'))
                .filter_map(|pair| pair.trim().split_once('='))
                .find(|(key, _)| *key == name)
                .map(|(_, value)| value.trim());
            assert_eq!(first, Some(value.as_str()), "{name}");
        }
    }
});
