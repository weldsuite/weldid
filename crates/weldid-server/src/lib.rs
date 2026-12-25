//! WeldID's HTTP layer: the public listener (OIDC endpoints, sign-in and
//! account pages, admin API) and the ops listener. See ARCHITECTURE.md
//! ("Server internals").
//!
//! - [`build_app`]: the public listener's router;
//! - [`build_ops_app`]: `/healthz`, `/readyz`, `/metrics`;
//! - [`serve`]: connects, checks, starts both listeners and the background
//!   jobs, and stops on SIGTERM or Ctrl-C.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod account;
pub mod address_api;
pub mod admin;
pub mod audit;
pub mod avatar;
pub mod clients;
pub mod error;
pub mod factors;
pub mod jobs;
pub mod keys;
pub mod middleware;
pub mod oidc;
pub mod ops;
pub mod ratelimit;
pub mod registration;
pub mod render;
pub mod security_txt;
pub mod signin;
pub mod sso;
pub mod startup;
pub mod state;
#[cfg(feature = "testing")]
pub mod testing;
pub mod tokens;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, Request};
use axum::middleware::{from_fn, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Router};
use http::StatusCode;
use tokio::sync::watch;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;
use weldid_core::Issuer;
use weldid_core::clock::{Clock, SystemClock};
use weldid_core::config::Config;
use weldid_mail::SmtpMailer;
use weldid_store::Store;

pub use error::AppError;
pub use ops::build_ops_app;
pub use state::{AppOptions, AppState, StartupError};

use crate::middleware::{headers, host, session};
use crate::ratelimit::{Limiter, MemoryLimiter, ValkeyLimiter};

/// The largest request body accepted (forms and token requests are tiny).
pub const BODY_LIMIT: usize = 64 * 1024;
/// How long one request may take.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Serves `/dev/preview` when `1`.
pub const DEV_PREVIEW_ENV: &str = "WELDID_DEV_PREVIEW";
/// Database connections per replica.
pub const DATABASE_POOL_SIZE: u32 = 20;

async fn not_found() -> Response {
    AppError::not_found().into_response()
}

/// Marks every route of `routes` as a route of `issuer` (the extractors
/// read it). Paths stay as given: nest the result under the issuer's
/// prefix.
pub fn for_issuer(issuer: Issuer, routes: Router<AppState>) -> Router<AppState> {
    routes.layer(Extension(issuer))
}

/// The routes of one issuer plus `extra`, without its prefix.
fn issuer_routes(state: &AppState, issuer: Issuer, extra: Router<AppState>) -> Router<AppState> {
    let mut routes = Router::new()
        .merge(oidc::routes(state))
        .merge(signin::routes())
        .merge(signin::federation::routes())
        .merge(account::routes())
        .merge(account::linked::routes())
        .route("/assets/{name}", get(render::asset));
    // Enterprise SSO is the platform issuer's only: the staff issuer has
    // no such routes at all.
    if issuer == Issuer::Platform {
        routes = routes
            .merge(sso::signin::routes())
            .merge(sso::saml::routes());
    }
    for_issuer(issuer, routes.merge(extra))
}

/// Every route of the public listener: both issuers' routes (platform at
/// `/`, staff at `/staff`), the letter avatars, the admin API, and
/// `/dev/preview` when enabled.
pub fn routes(state: &AppState) -> Router<AppState> {
    routes_with(state, Router::new(), Router::new())
}

/// [`routes`] plus extra routes for each issuer (given without the prefix;
/// they get the issuer like the built-in ones). For tests of extractors and
/// helpers.
pub fn routes_with(
    state: &AppState,
    platform_extra: Router<AppState>,
    staff_extra: Router<AppState>,
) -> Router<AppState> {
    let mut router = Router::new()
        .merge(issuer_routes(state, Issuer::Platform, platform_extra))
        .nest(
            Issuer::Staff.path_prefix(),
            issuer_routes(state, Issuer::Staff, staff_extra),
        )
        .merge(oidc::root_routes())
        .merge(security_txt::routes())
        .merge(avatar::routes())
        .merge(admin::routes());
    if state.dev_preview {
        router = router
            .route("/dev/preview", get(render::preview_index))
            .route("/dev/preview/{name}", get(render::preview_page));
    }
    router
}

/// The public listener's router: [`routes`] behind [`with_middleware`].
pub fn build_app(state: AppState) -> Router {
    with_middleware(routes(&state), state)
}

/// Puts the public listener's middleware around `router`, outermost first:
/// tracing (method and path only, never the query), security headers, the
/// Host check (421), a 30-second timeout, a 64 KiB body limit, the request
/// context (client IP, language), the response-cookie slot, and the
/// error-page renderer; unknown paths get the 404 page.
pub fn with_middleware(router: Router<AppState>, state: AppState) -> Router {
    router
        .fallback(not_found)
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .layer(from_fn_with_state(
            state.clone(),
            render::render_error_pages,
        ))
        .layer(from_fn(session::apply_response_cookies))
        .layer(from_fn_with_state(
            state.clone(),
            middleware::request_context,
        ))
        .layer(RequestBodyLimitLayer::new(BODY_LIMIT))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            REQUEST_TIMEOUT,
        ))
        .layer(from_fn_with_state(state.clone(), host::check_host))
        .layer(from_fn_with_state(state.clone(), headers::security_headers))
        .layer(
            TraceLayer::new_for_http().make_span_with(|request: &Request| {
                tracing::info_span!(
                    "request",
                    method = %request.method(),
                    path = %request.uri().path(),
                )
            }),
        )
        .with_state(state)
}

/// Resolves on SIGTERM or Ctrl-C.
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}

async fn stopped(mut shutdown: watch::Receiver<bool>) {
    while !*shutdown.borrow() {
        if shutdown.changed().await.is_err() {
            return;
        }
    }
}

/// Runs WeldID: connects to the database, checks the passkey RP ID, builds
/// the state, brings the signing keys up to date, binds the public and ops
/// listeners, starts the background jobs, and serves until SIGTERM or
/// Ctrl-C (in-flight requests finish first). Migrations are not run here
/// (`weldid migrate` does that).
pub async fn serve(config: Config) -> Result<(), StartupError> {
    let listen = config.listen;
    let ops_listen = config.ops_listen;
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let store = Store::connect(config.secrets.database_url.expose(), DATABASE_POOL_SIZE).await?;
    let allow_rp_id_change =
        std::env::var(startup::ALLOW_RP_ID_CHANGE_ENV).is_ok_and(|value| value == "1");
    startup::check_passkey_rp_id(&store, &config, allow_rp_id_change, clock.now()).await?;

    let mailer = SmtpMailer::from_url(config.secrets.smtp_url.expose(), &config.mail.from)?;
    let limiter: Arc<dyn Limiter> = if let Some(url) = &config.secrets.valkey_url {
        Arc::new(
            ValkeyLimiter::new(url.expose(), clock.clone())
                .map_err(|_| StartupError::Valkey("not a usable Valkey URL".to_owned()))?,
        )
    } else {
        tracing::warn!("WELDID_VALKEY_URL is not set: rate limits are counted per replica");
        Arc::new(MemoryLimiter::new(clock.clone()))
    };
    for client in config.clients.iter().filter(|client| !client.require_pkce) {
        tracing::warn!(issuer = %client.issuer, client = %client.id, "client may skip PKCE (require_pkce = false)");
    }
    let dev_preview = std::env::var(DEV_PREVIEW_ENV).is_ok_and(|value| value == "1");
    if dev_preview {
        tracing::warn!("{DEV_PREVIEW_ENV}=1: /dev/preview is served");
    }
    let options = AppOptions {
        dev_preview,
        ..AppOptions::default()
    };
    let state = AppState::with_options(config, store, Arc::new(mailer), clock, limiter, options)?;
    ops::init_metrics();
    state.keys.ensure_keys(state.now()).await?;

    let public = tokio::net::TcpListener::bind(listen)
        .await
        .map_err(|error| StartupError::Listen {
            addr: listen,
            error,
        })?;
    let ops = tokio::net::TcpListener::bind(ops_listen)
        .await
        .map_err(|error| StartupError::Listen {
            addr: ops_listen,
            error,
        })?;
    tracing::info!(%listen, %ops_listen, "WeldID listening");

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let jobs = jobs::spawn(&state, &shutdown_rx);
    tokio::spawn(async move {
        shutdown_signal().await;
        tracing::info!("shutting down");
        let _ = shutdown_tx.send(true);
    });

    let public_app = build_app(state.clone()).into_make_service_with_connect_info::<SocketAddr>();
    let public_server =
        axum::serve(public, public_app).with_graceful_shutdown(stopped(shutdown_rx.clone()));
    let ops_server =
        axum::serve(ops, build_ops_app(state)).with_graceful_shutdown(stopped(shutdown_rx));
    let (public_result, ops_result) = tokio::join!(public_server, ops_server);
    for job in jobs {
        job.abort();
    }
    public_result.map_err(|error| StartupError::Listen {
        addr: listen,
        error,
    })?;
    ops_result.map_err(|error| StartupError::Listen {
        addr: ops_listen,
        error,
    })?;
    Ok(())
}
