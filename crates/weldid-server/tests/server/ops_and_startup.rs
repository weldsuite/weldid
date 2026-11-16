//! The ops listener, the passkey RP ID guard and the background jobs.

use axum::body::{Body, to_bytes};
use http::{Request, StatusCode};
use serde_json::json;
use time::Duration;
use tower::ServiceExt as _;
use weldid_core::Issuer;
use weldid_core::config::Config;
use weldid_server::state::StartupError;
use weldid_server::testing::TestApp;
use weldid_server::{build_ops_app, jobs, startup};
use weldid_store::outbox::NewOutboxEvent;

async fn get(app: &axum::Router, path: &str) -> (StatusCode, String) {
    // No Host check on the ops listener: any Host (or none) is fine.
    let response = app
        .clone()
        .oneshot(
            Request::get(path)
                .header("host", "10.0.0.7:9090")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, String::from_utf8_lossy(&body).into_owned())
}

#[tokio::test]
async fn health_readiness_and_metrics() {
    let app = TestApp::new().await;
    let ops = build_ops_app(app.state.clone());
    assert_eq!(
        get(&ops, "/healthz").await,
        (StatusCode::OK, "ok".to_owned())
    );
    let (status, body) = get(&ops, "/readyz").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("database: ok") && body.contains("keys: ok"));

    app.mint_access_token(
        Issuer::Platform,
        TestApp::JWT_CLIENT,
        TestApp::JWT_CLIENT,
        "weldid:users.read",
    )
    .await;
    let (status, metrics) = get(&ops, "/metrics").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        metrics.contains("weldid_tokens_issued_total{issuer=\"platform\",kind=\"access_token\"}"),
        "{metrics}"
    );
    // The ops routes are not on the public listener.
    let mut client = app.client();
    assert_eq!(client.get("/metrics").await.status, StatusCode::NOT_FOUND);
    assert_eq!(client.get("/readyz").await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn readiness_fails_without_keys() {
    let app = TestApp::new().await;
    let ops = build_ops_app(app.state.clone());
    // A year on with no key job: nothing signs.
    app.advance(Duration::days(365));
    let (status, body) = get(&ops, "/readyz").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(body.contains("keys: unavailable"));
    jobs::check_keys(&app.state).await;
    assert_eq!(get(&ops, "/readyz").await.0, StatusCode::OK);
}

fn config_with_rp_id(rp_id: &str) -> Config {
    let toml =
        TestApp::default_toml().replace("rp_id = \"localhost\"", &format!("rp_id = \"{rp_id}\""));
    let env = TestApp::test_env();
    Config::from_toml_str(&toml, &|name| env.get(name).cloned()).unwrap()
}

#[tokio::test]
async fn the_passkey_rp_id_is_recorded_and_kept() {
    let app = TestApp::new().await;
    let store = app.store();
    let now = app.now();
    let first = config_with_rp_id("localhost");
    startup::check_passkey_rp_id(store, &first, false, now)
        .await
        .unwrap();
    // The same again: fine.
    startup::check_passkey_rp_id(store, &first, false, now)
        .await
        .unwrap();

    // Public URL http://localhost:8080 only allows `localhost` as RP ID, so
    // simulate an operator's change by recording another value first.
    store
        .replace_instance_setting(store.pool(), "passkeys.rp_id", "auth.example.com", now)
        .await
        .unwrap();
    let error = startup::check_passkey_rp_id(store, &first, false, now)
        .await
        .unwrap_err();
    assert!(matches!(error, StartupError::RpIdChanged { .. }));
    let message = error.to_string();
    assert!(message.contains("orphans every passkey"), "{message}");
    assert!(message.contains("WELDID_ALLOW_RP_ID_CHANGE=1"), "{message}");
    assert!(message.contains("auth.example.com") && message.contains("localhost"));

    // The explicit override records the new value.
    startup::check_passkey_rp_id(store, &first, true, now)
        .await
        .unwrap();
    assert_eq!(
        store
            .instance_setting("passkeys.rp_id")
            .await
            .unwrap()
            .as_deref(),
        Some("localhost")
    );
    startup::check_passkey_rp_id(store, &first, false, now)
        .await
        .unwrap();
}

#[tokio::test]
async fn jobs_purge_and_apply_retention() {
    let app = TestApp::new().await;
    let store = app.store();
    let mut client = app.client();
    app.anonymous_session(&mut client, Issuer::Platform).await;
    store
        .append_outbox_event(
            store.pool(),
            Issuer::Platform,
            &NewOutboxEvent {
                at: app.now(),
                kind: "user.created".to_owned(),
                user_id: None,
                data: json!({}),
            },
        )
        .await
        .unwrap();
    app.advance(Duration::days(31));
    jobs::purge(&app.state).await;
    jobs::retention(&app.state).await;
    jobs::check_keys(&app.state).await;
    assert!(
        store
            .list_outbox_events_after(Issuer::Platform, 0, 10)
            .await
            .unwrap()
            .is_empty()
    );
}
