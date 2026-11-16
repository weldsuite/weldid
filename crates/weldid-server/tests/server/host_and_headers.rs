//! Rule 1 (Host) and rule 10 (security headers) on real routes.

use axum::body::Body;
use http::{Request, StatusCode};
use weldid_core::Issuer;
use weldid_server::testing::TestApp;

use crate::support::browser;

const ROUTES: [&str; 8] = [
    "/.well-known/openid-configuration",
    "/oauth/jwks",
    "/oauth/authorize",
    "/login",
    "/account",
    "/staff/.well-known/openid-configuration",
    "/admin/v1/users",
    "/no-such-page",
];

#[tokio::test]
async fn forged_hosts_get_421_on_every_route() {
    let app = TestApp::new().await;
    let mut client = app.client();
    for path in ROUTES {
        for host in [
            "evil.example",
            "localhost",
            "localhost:8081",
            "localhost.:8080",
            "user@localhost:8080",
            "localhost:8080.evil.example",
        ] {
            let response = client
                .request(
                    Request::get(path)
                        .header("host", host)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await;
            assert_eq!(
                response.status,
                StatusCode::MISDIRECTED_REQUEST,
                "{host} {path}"
            );
            assert_eq!(response.header("x-content-type-options"), Some("nosniff"));
        }
        // Forwarded headers change nothing.
        let response = client
            .request(
                Request::get(path)
                    .header("host", "evil.example")
                    .header("x-forwarded-host", TestApp::HOST)
                    .header("forwarded", "host=localhost:8080")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(response.status, StatusCode::MISDIRECTED_REQUEST, "{path}");
    }
    // The public host gets through.
    let response = client.get("/.well-known/openid-configuration").await;
    assert_eq!(response.status, StatusCode::OK);
}

#[tokio::test]
async fn every_response_has_the_security_headers() {
    let app = TestApp::new().await;
    let mut client = app.client();
    let mut nonces = Vec::new();
    for path in ROUTES {
        let response = client.get(path).await;
        let csp = response.header("content-security-policy").expect("CSP");
        assert!(
            csp.starts_with("default-src 'none'; script-src 'nonce-"),
            "{path}: {csp}"
        );
        assert!(csp.contains("frame-ancestors 'none'"));
        assert!(csp.contains("base-uri 'none'"));
        assert!(csp.contains("form-action 'self'"));
        nonces.push(
            csp.split("'nonce-")
                .nth(1)
                .unwrap()
                .split('\'')
                .next()
                .unwrap()
                .to_owned(),
        );
        assert_eq!(
            response.header("x-content-type-options"),
            Some("nosniff"),
            "{path}"
        );
        assert_eq!(
            response.header("referrer-policy"),
            // Not no-referrer: that makes browsers send Origin: null on same-origin POSTs.
            Some("same-origin"),
            "{path}"
        );
        assert_eq!(response.header("x-frame-options"), Some("DENY"), "{path}");
        assert!(response.header("cache-control").is_some(), "{path}");
        // http://localhost: no HSTS.
        assert_eq!(response.header("strict-transport-security"), None);
    }
    nonces.sort();
    nonces.dedup();
    assert_eq!(nonces.len(), ROUTES.len(), "a fresh nonce per response");

    // HTML is never cached.
    let page = client.get("/no-such-page").await;
    assert_eq!(page.header("cache-control"), Some("no-store"));
}

#[tokio::test]
async fn pages_carry_the_nonce_csrf_and_the_auth_requests_form_action() {
    let app = TestApp::new().await;
    let mut client = browser(&app);
    let session = app.anonymous_session(&mut client, Issuer::Platform).await;

    let page = client.get("/t/page").await;
    assert_eq!(page.status, StatusCode::OK);
    let csp = page.header("content-security-policy").unwrap().to_owned();
    let nonce = csp
        .split("'nonce-")
        .nth(1)
        .unwrap()
        .split('\'')
        .next()
        .unwrap();
    assert!(page.text().contains(&format!("nonce=\"{nonce}\"")));
    assert_eq!(
        page.form_field("csrf").as_deref(),
        Some(session.csrf_token.as_str())
    );
    assert!(csp.contains("form-action 'self'; "), "{csp}");

    // With an auth request, its redirect target may receive the form's
    // final redirect.
    let request = app.new_auth_request(Issuer::Platform, TestApp::SECRET_CLIENT, &session, "c");
    let ar = app.store_auth_request(Issuer::Platform, &request).await;
    let page = client.get(&format!("/t/page?ar={}", ar.id)).await;
    let csp = page.header("content-security-policy").unwrap();
    assert!(
        csp.contains("form-action 'self' https://rp.example.com;"),
        "{csp}"
    );
    assert!(
        page.text().contains(ar.id.as_str()),
        "links keep the auth request"
    );

    let request = app.new_auth_request(Issuer::Platform, TestApp::PUBLIC_CLIENT, &session, "c");
    let ar = app.store_auth_request(Issuer::Platform, &request).await;
    let page = client.get(&format!("/t/page?ar={}", ar.id)).await;
    let csp = page.header("content-security-policy").unwrap();
    assert!(
        csp.contains("form-action 'self' http://127.0.0.1:9000;"),
        "{csp}"
    );
}

#[tokio::test]
async fn client_ip_comes_from_the_trusted_hop_only() {
    let app = TestApp::new().await;
    let mut client = browser(&app);
    // One trusted hop: the rightmost X-Forwarded-For entry is the client.
    let response = client
        .request(
            Request::get("/t/session")
                .header("x-forwarded-for", "6.6.6.6, 203.0.113.7")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(response.status, StatusCode::OK);
    let id = response.json()["id"].as_str().unwrap().to_owned();
    let ip: Option<String> = stored_ip(&app, &id).await;
    assert_eq!(ip.as_deref(), Some("203.0.113.7"));
}

/// The IP stored on a session, read through the store's session lookup.
async fn stored_ip(app: &TestApp, id: &str) -> Option<String> {
    let id = weldid_core::ids::SessionId::parse(id).unwrap();
    app.store()
        .find_active_session(Issuer::Platform, &id, app.now())
        .await
        .unwrap()
        .and_then(|session| session.ip)
}
