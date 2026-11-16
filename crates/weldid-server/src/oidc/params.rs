//! Request parameters of the OAuth endpoints: a query string or a
//! form-encoded body, parsed once.
//!
//! - RFC 6749 section 3.1: a parameter sent without a value is treated as
//!   omitted, and no parameter may appear more than once
//!   ([`Params::duplicated`]).
//! - The body of a POST must be `application/x-www-form-urlencoded`
//!   ([`read_form`]).

use std::collections::HashMap;

use axum::body::{Body, Bytes};
use axum::extract::FromRequest as _;
use http::HeaderMap;
use http::header::CONTENT_TYPE;

use crate::error::{AppError, OAuthCode};
use crate::state::AppState;

/// Parsed parameters.
#[derive(Debug, Clone, Default)]
pub struct Params {
    values: HashMap<String, String>,
    duplicated: Vec<String>,
}

impl Params {
    /// Parses a query string or a form body. Pairs without a value are
    /// dropped; a name seen twice is remembered as duplicated (and its value
    /// dropped, so nobody reads one of the two by accident).
    pub fn parse(input: &[u8]) -> Params {
        let mut params = Params::default();
        for (name, value) in url::form_urlencoded::parse(input) {
            if value.is_empty() {
                continue;
            }
            let name = name.into_owned();
            if params.duplicated.contains(&name) {
                continue;
            }
            if params.values.remove(&name).is_some() {
                params.duplicated.push(name);
            } else {
                params.values.insert(name, value.into_owned());
            }
        }
        params
    }

    /// The value of `name`, unless it was missing, empty or duplicated.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.values.get(name).map(String::as_str)
    }

    pub fn has(&self, name: &str) -> bool {
        self.values.contains_key(name) || self.is_duplicated(name)
    }

    pub fn is_duplicated(&self, name: &str) -> bool {
        self.duplicated.iter().any(|duplicate| duplicate == name)
    }

    /// The names sent more than once.
    pub fn duplicated(&self) -> &[String] {
        &self.duplicated
    }
}

/// True when the request says its body is a form.
pub fn is_form(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|mime| {
            mime.trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        })
}

/// Reads a form body (`application/x-www-form-urlencoded`). Anything else,
/// or a body that can't be read, is an OAuth `invalid_request`.
pub async fn read_form(
    state: &AppState,
    headers: &HeaderMap,
    body: Body,
) -> Result<Params, AppError> {
    if !is_form(headers) {
        return Err(AppError::oauth(
            OAuthCode::InvalidRequest,
            "The body must be application/x-www-form-urlencoded.",
        ));
    }
    let request = http::Request::new(body);
    let bytes = Bytes::from_request(request, state)
        .await
        .map_err(|rejection| {
            if rejection.status() == http::StatusCode::PAYLOAD_TOO_LARGE {
                AppError::payload_too_large()
            } else {
                AppError::oauth(OAuthCode::InvalidRequest, "The body could not be read.")
            }
        })?;
    Ok(Params::parse(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_values_are_omitted_and_duplicates_are_dropped() {
        let params = Params::parse(b"a=1&b=&c=x%20y&a=2&d=3&a=4");
        assert_eq!(params.get("a"), None);
        assert!(params.is_duplicated("a"));
        assert!(params.has("a"));
        assert_eq!(params.get("b"), None);
        assert!(!params.has("b"));
        assert_eq!(params.get("c"), Some("x y"));
        assert_eq!(params.get("d"), Some("3"));
        assert_eq!(params.duplicated(), ["a".to_owned()]);
        // An empty duplicate doesn't count.
        let params = Params::parse(b"a=1&a=");
        assert_eq!(params.get("a"), Some("1"));
    }
}
