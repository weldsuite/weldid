//! Error renderings (rule 19), discovery (rules 1 and 17), assets, the
//! language, the stubs and the dev previews.

use axum::body::Body;
use http::{Request, StatusCode};
use weldid_server::testing::TestApp;

use crate::support::browser;

#[tokio::test]
async fn internal_errors_show_a_reference_and_nothing_else() {
    let app = TestApp::new().await;
    let mut client = browser(&app);
    let response = client.get("/t/internal").await;
    assert_eq!(response.status, StatusCode::INTERNAL_SERVER_ERROR);
    let page = response.text();
    assert!(page.contains("<html"));
    assert!(page.contains("err_"), "the reference");
    for leak in ["database", "password authentication", "db.internal", "5432"] {
        assert!(!page.contains(leak), "{leak} leaked");
    }
    // The page carries the response's nonce and the CSP.
    let csp = response.header("content-security-policy").unwrap();
    let nonce = csp
        .split("'nonce-")
        .nth(1)
        .unwrap()
        .split('\'')
        .next()
        .unwrap();
    assert!(page.contains(&format!("nonce=\"{nonce}\"")));
    assert_eq!(response.header("cache-control"), Some("no-store"));
}

#[tokio::test]
async fn error_pages_speak_the_requests_language() {
    let app = TestApp::new().await;
    let mut client = browser(&app);
    let english = client.get("/no-such-page").await;
    assert_eq!(english.status, StatusCode::NOT_FOUND);
    assert!(english.text().contains("lang=\"en\""));
    let dutch = client
        .request(
            Request::get("/no-such-page")
                .header("accept-language", "nl-NL,nl;q=0.9")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert!(dutch.text().contains("lang=\"nl\""));
    // ?lang= switches and is remembered.
    let switched = client.get("/no-such-page?lang=nl").await;
    assert!(switched.text().contains("lang=\"nl\""));
    let cookie = switched.header("set-cookie").unwrap();
    assert!(cookie.starts_with("weldid_locale=nl;"), "{cookie}");
    assert!(
        client
            .get("/no-such-page")
            .await
            .text()
            .contains("lang=\"nl\"")
    );
    // Staff error pages link the staff assets.
    let staff = client.get("/staff/no-such-page").await;
    assert!(staff.text().contains("/staff/assets/"));
}

#[tokio::test]
async fn oauth_and_admin_errors_are_json() {
    let app = TestApp::new().await;
    let mut client = browser(&app);
    let response = client.get("/t/oauth-error").await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert_eq!(response.json()["error"], "invalid_grant");
    assert_eq!(response.json()["error_description"], "The code is invalid.");
    assert_eq!(response.header("cache-control"), Some("no-store"));
    assert_eq!(response.header("pragma"), Some("no-cache"));

    // Token (OAuth JSON), userinfo (bearer), admin (WeldSuite).
    let token = client
        .post_form_raw("/oauth/token", &[("grant_type", "authorization_code")], &[])
        .await;
    assert_eq!(token.status, StatusCode::UNAUTHORIZED);
    assert_eq!(token.json()["error"], "invalid_client");
    assert_eq!(token.header("cache-control"), Some("no-store"));
    let userinfo = client.get("/oauth/userinfo").await;
    assert_eq!(userinfo.status, StatusCode::UNAUTHORIZED);
    assert!(userinfo.header("www-authenticate").is_some());
    assert!(userinfo.json()["error"].is_string());
    let admin = client.get("/admin/v1/users?email=a@b.c").await;
    assert_eq!(admin.status, StatusCode::UNAUTHORIZED);
    assert_eq!(admin.json()["error"]["code"], "missing_token");
    assert!(admin.json()["error"]["message"].is_string());
    // Browser endpoints answer with a page.
    let authorize = client.get("/oauth/authorize?client_id=x").await;
    assert_eq!(authorize.status, StatusCode::BAD_REQUEST);
    assert!(authorize.text().contains("<html"));

    let limited = client.get("/t/rate-limited").await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.header("retry-after"), Some("42"));
}

#[tokio::test]
async fn discovery_comes_from_public_url_only() {
    let app = TestApp::new().await;
    let mut client = app.client();
    for (path, issuer) in [
        ("/.well-known/openid-configuration", "http://localhost:8080"),
        (
            "/.well-known/oauth-authorization-server",
            "http://localhost:8080",
        ),
        (
            "/staff/.well-known/openid-configuration",
            "http://localhost:8080/staff",
        ),
    ] {
        let response = client
            .request(
                Request::get(path)
                    .header("x-forwarded-host", "evil.example")
                    .header("x-forwarded-proto", "https")
                    .header("forwarded", "host=evil.example;proto=https")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(response.header("access-control-allow-origin"), Some("*"));
        let document = response.json();
        assert_eq!(document["issuer"], issuer);
        assert_eq!(document["jwks_uri"], format!("{issuer}/oauth/jwks"));
        assert_eq!(document["token_endpoint"], format!("{issuer}/oauth/token"));
        assert!(!response.text().contains("evil.example"));
        assert_eq!(
            document["response_types_supported"],
            serde_json::json!(["code"])
        );
        assert_eq!(
            document["grant_types_supported"],
            serde_json::json!(["authorization_code", "refresh_token", "client_credentials"])
        );
        assert_eq!(
            document["code_challenge_methods_supported"],
            serde_json::json!(["S256"])
        );
        assert_eq!(
            document["id_token_signing_alg_values_supported"],
            serde_json::json!(["RS256", "ES256"])
        );
        assert_eq!(
            document["authorization_response_iss_parameter_supported"],
            true
        );
    }
}

#[tokio::test]
async fn assets_are_hashed_and_cached_for_a_year() {
    let app = TestApp::new().await;
    let mut client = browser(&app);
    let page = client.get("/t/page").await.text();
    let css = page
        .split("href=\"/assets/")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .map(ToOwned::to_owned)
        .unwrap();
    for path in [format!("/assets/{css}"), format!("/staff/assets/{css}")] {
        let response = client.get(&path).await;
        assert_eq!(response.status, StatusCode::OK, "{path}");
        assert_eq!(
            response.header("cache-control"),
            Some("public, max-age=31536000, immutable")
        );
        assert!(response.header("content-type").is_some());
        assert_eq!(response.header("x-content-type-options"), Some("nosniff"));
    }
    assert_eq!(
        client.get("/assets/nope.css").await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        client.get("/assets/..%2fCargo.toml").await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn previews_only_when_enabled() {
    let app = TestApp::new().await;
    assert_eq!(
        app.client().get("/dev/preview").await.status,
        StatusCode::NOT_FOUND
    );
    let app = TestApp::with_toml_and_options(&TestApp::default_toml(), true).await;
    let mut client = app.client();
    let index = client.get("/dev/preview").await;
    assert_eq!(index.status, StatusCode::OK);
    assert!(index.text().contains("/dev/preview/login_email"));
    let page = client.get("/dev/preview/login_email?lang=nl").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.text().contains("lang=\"nl\""));
    assert_eq!(
        client.get("/dev/preview/nope").await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn bodies_over_64_kib_are_refused() {
    let app = TestApp::new().await;
    let mut client = browser(&app);
    client.get("/t/page").await;
    let big = "x".repeat(70 * 1024);
    let response = client.post_form("/t/form", &[("value", &big)]).await;
    assert_eq!(response.status, StatusCode::PAYLOAD_TOO_LARGE);
}
