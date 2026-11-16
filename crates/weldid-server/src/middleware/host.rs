//! Rule 1: a request for any host but `public_url`'s gets `421 Misdirected
//! Request`, on every route of the public listener.
//!
//! The `Host` header must be present once and equal `public_url`'s authority
//! (`host[:port]`), compared case-insensitively and otherwise exactly: a
//! different or default port, userinfo (`user@host`), a trailing dot or any
//! other spelling fails. An absolute-form request target must name the
//! same authority.

use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use http::header::{CACHE_CONTROL, CONTENT_TYPE, HOST};

use crate::state::AppState;

/// True when the request is addressed to `public_host` and nothing else.
pub fn is_public_host(request: &Request, public_host: &str) -> bool {
    let mut hosts = request.headers().get_all(HOST).iter();
    let (Some(host), None) = (hosts.next(), hosts.next()) else {
        return false;
    };
    let Ok(host) = host.to_str() else {
        return false;
    };
    if !host.eq_ignore_ascii_case(public_host) {
        return false;
    }
    request
        .uri()
        .authority()
        .is_none_or(|authority| authority.as_str().eq_ignore_ascii_case(public_host))
}

pub async fn check_host(State(state): State<AppState>, request: Request, next: Next) -> Response {
    if is_public_host(&request, state.config.public_host()) {
        next.run(request).await
    } else {
        (
            StatusCode::MISDIRECTED_REQUEST,
            [
                (CONTENT_TYPE, "text/plain; charset=utf-8"),
                (CACHE_CONTROL, "no-store"),
            ],
            "Misdirected Request",
        )
            .into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;

    fn request(uri: &str, hosts: &[&str]) -> Request {
        let mut builder = http::Request::builder().uri(uri);
        for host in hosts {
            builder = builder.header(HOST, *host);
        }
        builder.body(Body::empty()).unwrap()
    }

    #[test]
    fn only_the_public_host() {
        let public = "auth.example.com";
        assert!(is_public_host(
            &request("/login", &["auth.example.com"]),
            public
        ));
        assert!(is_public_host(
            &request("/login", &["Auth.Example.COM"]),
            public
        ));
        for forged in [
            "evil.example",
            "auth.example.com.",
            "auth.example.com:443",
            "auth.example.com:8443",
            "user@auth.example.com",
            "auth.example.com@evil.example",
            "auth.example.com.evil.example",
            "",
        ] {
            assert!(
                !is_public_host(&request("/login", &[forged]), public),
                "{forged}"
            );
        }
        assert!(!is_public_host(&request("/login", &[]), public));
        assert!(!is_public_host(
            &request("/login", &["auth.example.com", "evil.example"]),
            public
        ));
        assert!(!is_public_host(
            &request("http://evil.example/login", &["auth.example.com"]),
            public
        ));
        assert!(is_public_host(
            &request("http://auth.example.com/login", &["auth.example.com"]),
            public
        ));
        // With a port in public_url, the port is part of the authority.
        assert!(is_public_host(
            &request("/", &["localhost:8080"]),
            "localhost:8080"
        ));
        assert!(!is_public_host(
            &request("/", &["localhost"]),
            "localhost:8080"
        ));
    }
}
