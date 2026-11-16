//! Security headers on every response of the public listener (rule 10):
//! the CSP of ARCHITECTURE.md with a fresh script nonce per request,
//! `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`,
//! `X-Frame-Options: DENY` (besides `frame-ancestors 'none'`), HSTS on an
//! https install, and `Cache-Control: no-store` unless the handler chose a
//! cache policy (hashed assets, discovery, JWKS).
//!
//! The nonce is a request extension, [`CspNonce`]; `render_page` puts it on
//! the page's script. A page whose forms lead to a client's redirect URI
//! (a sign-in that ends in a 303 to the client) adds that target to
//! `form-action` by attaching [`FormActionSources`] to its response;
//! `render_page` does so for the page's auth request.

use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::Response;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, HeaderValue, REFERRER_POLICY,
    STRICT_TRANSPORT_SECURITY, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use url::{Host, Url};
use weldid_core::crypto::random_bytes;

use crate::state::AppState;

/// The CSP nonce of this request (a request extension).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CspNonce(pub String);

impl CspNonce {
    /// 128 random bits, base64url.
    pub fn generate() -> CspNonce {
        CspNonce(URL_SAFE_NO_PAD.encode(random_bytes::<16>()))
    }
}

/// Extra `form-action` sources for this response (a response extension):
/// build them with [`form_action_source`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FormActionSources(pub Vec<String>);

/// Schemes that are never a `form-action` source.
const DENIED_SCHEMES: [&str; 9] = [
    "javascript",
    "data",
    "file",
    "vbscript",
    "blob",
    "about",
    "filesystem",
    "ws",
    "wss",
];

/// The CSP source that allows a form to end up at `redirect_uri`: the origin
/// of an https URL or of an http loopback URL (a desktop app), `scheme:` for
/// a custom scheme (a mobile app). `None` for anything else, which then
/// stays blocked.
pub fn form_action_source(redirect_uri: &str) -> Option<String> {
    let url = Url::parse(redirect_uri).ok()?;
    let source = match url.scheme() {
        "https" => url.origin().ascii_serialization(),
        "http" => {
            let loopback = match url.host()? {
                Host::Domain(domain) => domain == "localhost",
                Host::Ipv4(ip) => ip.is_loopback(),
                Host::Ipv6(ip) => ip.is_loopback(),
            };
            if !loopback {
                return None;
            }
            url.origin().ascii_serialization()
        }
        scheme if !DENIED_SCHEMES.contains(&scheme) => format!("{scheme}:"),
        _ => return None,
    };
    // A source never carries what would end or extend the directive.
    let clean = !source.is_empty()
        && source
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b';' | b',' | b'\'' | b'"'));
    clean.then_some(source)
}

/// The Content-Security-Policy of a response.
pub fn content_security_policy(nonce: &str, form_action: &[String]) -> String {
    let mut form = String::from("'self'");
    for source in form_action {
        form.push(' ');
        form.push_str(source);
    }
    format!(
        "default-src 'none'; script-src 'nonce-{nonce}'; style-src 'self'; img-src 'self' data:; \
         font-src 'self'; connect-src 'self'; form-action {form}; frame-ancestors 'none'; \
         base-uri 'none'"
    )
}

pub async fn security_headers(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Response {
    let nonce = CspNonce::generate();
    request.extensions_mut().insert(nonce.clone());
    let mut response = next.run(request).await;
    let form_action = response
        .extensions()
        .get::<FormActionSources>()
        .map(|sources| sources.0.clone())
        .unwrap_or_default();
    let headers = response.headers_mut();
    if let Ok(csp) = HeaderValue::from_str(&content_security_policy(&nonce.0, &form_action)) {
        headers.insert(CONTENT_SECURITY_POLICY, csp);
    }
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    // same-origin, not no-referrer: under no-referrer browsers send `Origin: null`
    // on every POST, even same-origin ones (Fetch, "append a request Origin
    // header"), and the CSRF check rightly refuses null, so no form would work.
    // same-origin still sends nothing to other sites.
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("same-origin"));
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    if !headers.contains_key(CACHE_CONTROL) {
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    if state.config.public_url.starts_with("https://") {
        headers.insert(
            STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=63072000"),
        );
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn form_action_sources_of_redirect_uris() {
        let cases = [
            (
                "https://app.example.com/auth/sso-callback?x=1",
                Some("https://app.example.com"),
            ),
            (
                "https://app.example.com:8443/cb",
                Some("https://app.example.com:8443"),
            ),
            (
                "http://127.0.0.1:9000/callback",
                Some("http://127.0.0.1:9000"),
            ),
            ("http://[::1]:51234/cb", Some("http://[::1]:51234")),
            ("http://localhost:3000/cb", Some("http://localhost:3000")),
            ("weldmail://sso-callback", Some("weldmail:")),
            ("com.example.app:/oauth", Some("com.example.app:")),
            ("http://app.example.com/cb", None),
            ("javascript:alert(1)", None),
            ("data:text/html,x", None),
            ("not a url", None),
        ];
        for (uri, expected) in cases {
            assert_eq!(form_action_source(uri).as_deref(), expected, "{uri}");
        }
    }

    #[test]
    fn csp_matches_the_architecture() {
        let csp = content_security_policy("abc", &["https://app.example.com".to_owned()]);
        assert_eq!(
            csp,
            "default-src 'none'; script-src 'nonce-abc'; style-src 'self'; img-src 'self' data:; \
             font-src 'self'; connect-src 'self'; form-action 'self' https://app.example.com; \
             frame-ancestors 'none'; base-uri 'none'"
        );
        let a = CspNonce::generate();
        assert_ne!(a, CspNonce::generate());
        assert_eq!(a.0.len(), 22);
    }
}
