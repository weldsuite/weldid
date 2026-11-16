//! The ops listener (no Host check, never routed from the ingress):
//! `/healthz` (the process is up), `/readyz` (the database answers and
//! both issuers have signing keys), `/metrics` (Prometheus). And the
//! counters the rest of the server increments.

use std::sync::OnceLock;

use axum::Router;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use http::StatusCode;
use http::header::CONTENT_TYPE;
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use weldid_core::Issuer;

use crate::ratelimit::Rule;
use crate::state::AppState;

/// Successful sign-ins (a first factor proven), by issuer and factor.
pub const SIGN_INS: &str = "weldid_sign_ins_total";
/// Failed sign-in attempts (wrong password or code), by issuer.
pub const SIGN_IN_FAILURES: &str = "weldid_sign_in_failures_total";
/// Tokens issued, by issuer and kind (`access_token`, `id_token`,
/// `refresh_token`, `authorization_code`).
pub const TOKENS_ISSUED: &str = "weldid_tokens_issued_total";
/// Requests refused by a rate limit, by rule.
pub const RATE_LIMITED: &str = "weldid_rate_limited_total";

static PROMETHEUS: OnceLock<Option<PrometheusHandle>> = OnceLock::new();

/// The process-wide Prometheus recorder, installed on first use. `None` when
/// another recorder was installed first (then `/metrics` is empty).
fn prometheus() -> Option<&'static PrometheusHandle> {
    PROMETHEUS
        .get_or_init(|| {
            let recorder = PrometheusBuilder::new().build_recorder();
            let handle = recorder.handle();
            metrics::set_global_recorder(recorder).ok()?;
            describe();
            Some(handle)
        })
        .as_ref()
}

fn describe() {
    metrics::describe_counter!(SIGN_INS, "Successful sign-ins (first factor proven).");
    metrics::describe_counter!(SIGN_IN_FAILURES, "Failed sign-in attempts.");
    metrics::describe_counter!(TOKENS_ISSUED, "Tokens and authorization codes issued.");
    metrics::describe_counter!(RATE_LIMITED, "Requests refused by a rate limit.");
}

/// Installs the recorder; call once at start so counters are recorded from
/// the first request.
pub fn init_metrics() {
    let _ = prometheus();
}

pub fn count_sign_in(issuer: Issuer, factor: &'static str) {
    metrics::counter!(SIGN_INS, "issuer" => issuer.as_str(), "factor" => factor).increment(1);
}

pub fn count_sign_in_failure(issuer: Issuer) {
    metrics::counter!(SIGN_IN_FAILURES, "issuer" => issuer.as_str()).increment(1);
}

pub fn count_token_issued(issuer: Issuer, kind: &'static str) {
    metrics::counter!(TOKENS_ISSUED, "issuer" => issuer.as_str(), "kind" => kind).increment(1);
}

pub fn count_rate_limited(rule: Rule) {
    metrics::counter!(RATE_LIMITED, "rule" => rule.name()).increment(1);
}

async fn healthz() -> &'static str {
    "ok"
}

async fn readyz(State(state): State<AppState>) -> Response {
    let database = state.store.ping().await.is_ok();
    let keys = database && state.keys.ready(state.now()).await;
    let body = format!(
        "database: {}\nkeys: {}\n",
        if database { "ok" } else { "unavailable" },
        if keys { "ok" } else { "unavailable" }
    );
    let status = if database && keys {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (status, body).into_response()
}

async fn metrics_page() -> Response {
    let body = prometheus()
        .map(PrometheusHandle::render)
        .unwrap_or_default();
    (
        [(CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")],
        body,
    )
        .into_response()
}

/// The ops listener's router.
pub fn build_ops_app(state: AppState) -> Router {
    init_metrics();
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics_page))
        .with_state(state)
}
