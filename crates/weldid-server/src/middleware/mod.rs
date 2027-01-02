//! Middleware and extractors of the public listener. See ARCHITECTURE.md
//! ("HTTP surface") and rules 1, 5, 10 and 12.
//!
//! Order, outermost first (see `build_app`): tracing, [`headers`] (CSP nonce
//! and security headers on every response), [`host`] (421 for a foreign
//! `Host`), timeout, body limit, [`request_context`] ([`client_ip`],
//! [`locale`], the full path), the response-cookie slot of [`session`], the
//! error-page renderer, then the routes.

pub mod accounts;
pub mod client_ip;
pub mod csrf;
pub mod headers;
pub mod host;
pub mod locale;
pub mod session;

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Request, State};
use axum::middleware::Next;
use axum::response::Response;

use crate::state::AppState;

/// The request's path and query as the browser sent them (before nested
/// routers strip the issuer prefix): for the language links.
#[derive(Debug, Clone)]
pub struct FullPath(pub String);

/// Puts [`client_ip::ClientIp`], [`locale::RequestLocale`] and [`FullPath`]
/// into the request's extensions, and sets the language cookie when the
/// request asked for a language with `?lang=`.
pub async fn request_context(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Response {
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(addr)| addr.ip());
    let ip = client_ip::client_ip(request.headers(), peer, state.config.trusted_proxy_hops);
    let full_path = request.uri().path_and_query().map_or_else(
        || request.uri().path().to_owned(),
        |pq| pq.as_str().to_owned(),
    );
    let negotiated = locale::negotiate(request.uri().query(), request.headers());
    request.extensions_mut().insert(client_ip::ClientIp(ip));
    request.extensions_mut().insert(negotiated);
    request.extensions_mut().insert(FullPath(full_path));
    let mut response = next.run(request).await;
    if negotiated.source == locale::LocaleSource::LangParam {
        locale::set_cookie(&mut response, negotiated.locale);
    }
    response
}
