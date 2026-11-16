//! CORS for the endpoints browser apps call from their own origin (the
//! platform SPA redeems codes and refreshes tokens from the browser with
//! oidc-client-ts). Never on HTML routes.
//!
//! - Token, revocation and userinfo ([`client_origins`] layer): an `Origin`
//!   is allowed when it is exactly the origin of a redirect URI of one of
//!   the issuer's **public** clients (https, or http on a loopback host;
//!   custom schemes have no origin). The allowed origin is echoed, never
//!   `*`, never with credentials; every response carries `Vary: Origin`.
//! - Discovery and JWKS ([`public`] layer): public documents, `*`.
//!
//! Both answer preflights (`OPTIONS` with `Access-Control-Request-Method`)
//! themselves with `204`: allowed methods and headers for an allowed origin,
//! no CORS headers otherwise (the browser then blocks the call).

use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use http::header::{
    ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN,
    ACCESS_CONTROL_EXPOSE_HEADERS, ACCESS_CONTROL_MAX_AGE, ACCESS_CONTROL_REQUEST_METHOD,
    HeaderValue, ORIGIN, VARY,
};
use http::{HeaderMap, Method, StatusCode};
use weldid_core::Issuer;

use crate::middleware::headers::form_action_source;
use crate::state::AppState;

/// Methods a preflight may ask for.
const ALLOWED_METHODS: &str = "GET, POST, OPTIONS";
/// Request headers a preflight may ask for (`DPoP` is not supported).
const ALLOWED_HEADERS: &str = "Authorization, Content-Type";
/// Response headers scripts may read.
const EXPOSED_HEADERS: &str = "WWW-Authenticate";
/// How long a browser may cache a preflight.
const PREFLIGHT_MAX_AGE: &str = "600";

/// The origins allowed to call the token, revocation and userinfo endpoints
/// of `issuer`: the http(s) origins of its public clients' redirect URIs.
pub fn allowed_origins(state: &AppState, issuer: Issuer) -> Vec<String> {
    let mut origins: Vec<String> = Vec::new();
    for client in state
        .clients
        .of_issuer(issuer)
        .filter(|client| client.config.is_public())
    {
        for uri in &client.config.redirect_uris {
            // https origins and loopback http origins; `form_action_source`
            // turns a custom scheme into `scheme:`, which is no origin.
            if let Some(origin) = form_action_source(uri).filter(|o| o.starts_with("http"))
                && !origins.contains(&origin)
            {
                origins.push(origin);
            }
        }
    }
    origins
}

/// The request's `Origin`, when it sent exactly one.
fn origin_of(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all(ORIGIN).iter();
    match (values.next(), values.next()) {
        (Some(value), None) => value.to_str().ok(),
        _ => None,
    }
}

fn is_preflight(request: &Request) -> bool {
    request.method() == Method::OPTIONS
        && request
            .headers()
            .contains_key(ACCESS_CONTROL_REQUEST_METHOD)
}

fn vary_origin(response: &mut Response) {
    response
        .headers_mut()
        .append(VARY, HeaderValue::from_static("Origin"));
}

fn preflight(allow_origin: Option<HeaderValue>) -> Response {
    let mut response = StatusCode::NO_CONTENT.into_response();
    if let Some(origin) = allow_origin {
        let headers = response.headers_mut();
        headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, origin);
        headers.insert(
            ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static(ALLOWED_METHODS),
        );
        headers.insert(
            ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static(ALLOWED_HEADERS),
        );
        headers.insert(
            ACCESS_CONTROL_MAX_AGE,
            HeaderValue::from_static(PREFLIGHT_MAX_AGE),
        );
    }
    response
}

/// Middleware for the token, revocation and userinfo endpoints.
pub async fn client_origins(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let allow = match request.extensions().get::<Issuer>().copied() {
        Some(issuer) => origin_of(request.headers())
            .filter(|origin| {
                allowed_origins(&state, issuer)
                    .iter()
                    .any(|allowed| allowed == origin)
            })
            .and_then(|origin| HeaderValue::from_str(origin).ok()),
        None => None,
    };
    let mut response = if is_preflight(&request) {
        preflight(allow.clone())
    } else {
        let mut response = next.run(request).await;
        if let Some(origin) = allow {
            let headers = response.headers_mut();
            headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, origin);
            headers.insert(
                ACCESS_CONTROL_EXPOSE_HEADERS,
                HeaderValue::from_static(EXPOSED_HEADERS),
            );
        }
        response
    };
    vary_origin(&mut response);
    response
}

/// Middleware for discovery and JWKS: public, any origin.
pub async fn public(request: Request, next: Next) -> Response {
    if is_preflight(&request) {
        return preflight(Some(HeaderValue::from_static("*")));
    }
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    response
}
