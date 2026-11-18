//! Class 19: internal details in responses (GHSA-q5qj-x2h5-3945: a failed
//! database connection returned the database's name, user and host).

use std::time::Duration;

use http::{Method, StatusCode};
use weldid_server::testing::{TestApp, TestResponse};

use crate::signin_support::{ALL_SCOPES, P, admin, admin_token, browser};

/// Text that must never reach a response: the names in the database URL
/// below, and what database, pool, socket and parser errors say.
const LEAKS: [&str; 14] = [
    "leaky",
    "127.0.0.1:9",
    "postgres",
    "sqlx",
    "refused",
    "pool",
    "timed out",
    "os error",
    "error returned from",
    "panicked",
    "src/",
    ".rs:",
    "backtrace",
    "zz_marker_zz",
];

fn assert_no_leak(response: &TestResponse, what: &str) {
    let body = response.text().to_ascii_lowercase();
    for leak in LEAKS {
        assert!(!body.contains(leak), "{what}: `{leak}` in {body}");
    }
    for (name, value) in &response.headers {
        let value = value.to_str().unwrap_or_default().to_ascii_lowercase();
        for leak in LEAKS {
            assert!(
                !value.contains(leak),
                "{what}: `{leak}` in header {name}: {value}"
            );
        }
    }
}

/// The codes of RFC 6749, 6750, 7009, 7591 and 8707 and OpenID Connect
/// Core: the only `error` values a client may see.
const OAUTH_CODES: [&str; 22] = [
    "invalid_request",
    "invalid_client",
    "invalid_grant",
    "unauthorized_client",
    "unsupported_grant_type",
    "unsupported_response_type",
    "unsupported_token_type",
    "invalid_scope",
    "access_denied",
    "invalid_token",
    "insufficient_scope",
    "login_required",
    "interaction_required",
    "consent_required",
    "request_not_supported",
    "request_uri_not_supported",
    "registration_not_supported",
    "invalid_target",
    "invalid_redirect_uri",
    "invalid_client_metadata",
    "server_error",
    "temporarily_unavailable",
];

/// Rule 19 (GHSA-q5qj-x2h5-3945): with the database unreachable, every
/// kind of endpoint answers with its generic error (the error page with a
/// reference, `server_error`, the admin API's `internal_error`, a bare
/// 503 from `/readyz`) and nothing about the database: not its host, user
/// or name, and not the driver's message.
#[tokio::test]
async fn database_down_gives_a_generic_error() {
    let app = TestApp::new().await;
    let user = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let access_token = app
        .mint_access_token(P, TestApp::PUBLIC_CLIENT, user.id.as_str(), "openid email")
        .await;
    let admin_token = admin_token(&app, ALL_SCOPES).await;

    let mut down = app.state.clone();
    let pool = sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(300))
        .connect_lazy("postgres://leaky_user:leaky_password@127.0.0.1:9/leaky_database")
        .unwrap();
    down.store = weldid_store::Store::from_pool(pool);
    let mut client = TestApp::client_for(weldid_server::build_app(down.clone()));

    // Browser pages: the error page with a reference.
    for path in ["/login", "/signup", "/account", "/staff/login"] {
        let response = client.get(path).await;
        let what = format!("GET {path}");
        assert_eq!(response.status, StatusCode::INTERNAL_SERVER_ERROR, "{what}");
        assert!(response.text().contains("<html"), "{what}");
        assert!(response.text().contains("err_"), "{what}: the reference");
        assert_no_leak(&response, &what);
    }
    // OAuth JSON.
    let token = client
        .post_form_raw(
            "/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", "zz_marker_zz"),
                ("redirect_uri", TestApp::SECRET_REDIRECT),
                ("code_verifier", "zz_marker_zz"),
            ],
            &[(
                "authorization",
                &TestApp::basic_auth(TestApp::SECRET_CLIENT, TestApp::SECRET_CLIENT_SECRET),
            )],
        )
        .await;
    assert_eq!(token.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(token.json()["error"], "server_error");
    assert_no_leak(&token, "POST /oauth/token");
    // Userinfo (bearer).
    let userinfo = client
        .request(
            http::Request::get("/oauth/userinfo")
                .header("authorization", format!("Bearer {access_token}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await;
    assert!(userinfo.status.is_server_error(), "{}", userinfo.status);
    assert_no_leak(&userinfo, "GET /oauth/userinfo");
    // The admin API.
    let users = admin(
        &mut client,
        Method::GET,
        "/admin/v1/users?email=ada@example.com",
        Some(&admin_token),
        None,
    )
    .await;
    assert_eq!(users.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(users.json()["error"]["code"], "internal_error");
    assert_no_leak(&users, "GET /admin/v1/users");
    // Readiness: down, and nothing more.
    let mut ops = TestApp::client_for(weldid_server::build_ops_app(down));
    let ready = ops.get("/readyz").await;
    assert_eq!(ready.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_no_leak(&ready, "GET /readyz");
}

/// Rule 19: every error a client can provoke at the JSON endpoints carries
/// a public code (an OAuth code from the RFCs, or a `snake_case` admin API
/// code) and a fixed message: no echo of the request, no internal text.
#[tokio::test]
async fn error_bodies_contain_only_public_codes() {
    let app = TestApp::new().await;
    let mut client = browser(&app);
    let marker = "zz_marker_zz";
    let basic = TestApp::basic_auth(TestApp::SECRET_CLIENT, TestApp::SECRET_CLIENT_SECRET);
    let wrong_basic = TestApp::basic_auth(TestApp::SECRET_CLIENT, marker);
    let mut oauth: Vec<(String, TestResponse)> = Vec::new();
    for (fields, headers) in [
        (
            vec![("grant_type", marker)],
            vec![("authorization", basic.as_str())],
        ),
        (vec![("grant_type", "authorization_code")], vec![]),
        (
            vec![("grant_type", "authorization_code"), ("code", marker)],
            vec![("authorization", wrong_basic.as_str())],
        ),
        (
            vec![
                ("grant_type", "authorization_code"),
                ("code", marker),
                ("redirect_uri", marker),
                ("code_verifier", marker),
            ],
            vec![("authorization", basic.as_str())],
        ),
        (
            vec![("grant_type", "refresh_token"), ("refresh_token", marker)],
            vec![("authorization", basic.as_str())],
        ),
        (
            vec![("grant_type", "client_credentials"), ("scope", marker)],
            vec![("authorization", basic.as_str())],
        ),
        (
            vec![
                ("grant_type", "authorization_code"),
                ("client_id", marker),
                ("client_assertion_type", marker),
                ("client_assertion", marker),
            ],
            vec![],
        ),
        (
            vec![
                ("grant_type", "authorization_code"),
                ("resource", marker),
                ("code", marker),
            ],
            vec![("authorization", basic.as_str())],
        ),
    ] {
        let response = client
            .post_form_raw("/oauth/token", &fields, &headers)
            .await;
        oauth.push((format!("POST /oauth/token {fields:?}"), response));
    }
    for fields in [
        vec![("token", marker)],
        vec![("token", marker), ("token_type_hint", marker)],
    ] {
        let response = client
            .post_form_raw(
                "/oauth/revoke",
                &fields,
                &[("authorization", wrong_basic.as_str())],
            )
            .await;
        oauth.push((format!("POST /oauth/revoke {fields:?}"), response));
    }
    for authorization in [
        None,
        Some(format!("Bearer {marker}")),
        Some(format!("Basic {marker}")),
    ] {
        let mut request = http::Request::get("/oauth/userinfo");
        if let Some(value) = &authorization {
            request = request.header("authorization", value);
        }
        let response = client
            .request(request.body(axum::body::Body::empty()).unwrap())
            .await;
        oauth.push((format!("GET /oauth/userinfo {authorization:?}"), response));
    }
    let registration = client
        .post(
            "/register",
            "application/json",
            format!("{{\"redirect_uris\":[\"{marker}\"]}}"),
            &[],
        )
        .await;
    if registration
        .header("content-type")
        .is_some_and(|t| t.starts_with("application/json"))
        && registration.json().get("error").is_some()
    {
        oauth.push(("POST /register".to_owned(), registration));
    }
    for (what, response) in &oauth {
        assert!(
            response.status.is_client_error(),
            "{what}: {}",
            response.status
        );
        let body = response.json();
        let code = body["error"]
            .as_str()
            .unwrap_or_else(|| panic!("{what}: {body}"));
        assert!(OAUTH_CODES.contains(&code), "{what}: {code}");
        if let Some(description) = body.get("error_description") {
            let description = description.as_str().unwrap();
            assert!(
                description.is_ascii() && description.len() < 200,
                "{what}: {description}"
            );
        }
        let keys: Vec<&String> = body.as_object().unwrap().keys().collect();
        assert!(
            keys.iter()
                .all(|key| ["error", "error_description"].contains(&key.as_str())),
            "{what}: {keys:?}"
        );
        assert_no_leak(response, what);
    }

    // The admin API: `{ "error": { "code", "message" } }`.
    let token = admin_token(&app, "weldid:users.read").await;
    let mut admin_errors = Vec::new();
    for (method, path, token, body) in [
        (Method::GET, "/admin/v1/users".to_owned(), None, None),
        (
            Method::GET,
            "/admin/v1/users".to_owned(),
            Some(marker.to_owned()),
            None,
        ),
        (
            Method::GET,
            format!("/admin/v1/users/{marker}"),
            Some(token.clone()),
            None,
        ),
        (
            Method::DELETE,
            "/admin/v1/users/usr_00000000000000000000000000".to_owned(),
            Some(token.clone()),
            None,
        ),
        (
            Method::POST,
            "/admin/v1/users".to_owned(),
            Some(token.clone()),
            Some(serde_json::json!({ marker: 1 })),
        ),
        (
            Method::GET,
            format!("/admin/v1/{marker}"),
            Some(token.clone()),
            None,
        ),
        (
            Method::GET,
            format!("/admin/v1/sessions/{marker}"),
            Some(token.clone()),
            None,
        ),
        (
            Method::GET,
            format!("/admin/v1/tenants/{marker}/sso/connections"),
            Some(token.clone()),
            None,
        ),
    ] {
        let response = admin(
            &mut client,
            method.clone(),
            &path,
            token.as_deref(),
            body.as_ref(),
        )
        .await;
        admin_errors.push((format!("{method} {path}"), response));
    }
    for (what, response) in &admin_errors {
        assert!(
            response.status.is_client_error(),
            "{what}: {}",
            response.status
        );
        let body = response.json();
        let code = body["error"]["code"]
            .as_str()
            .unwrap_or_else(|| panic!("{what}: {body}"));
        assert!(
            !code.is_empty() && code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
            "{what}: {code}"
        );
        let message = body["error"]["message"].as_str().unwrap();
        assert!(
            message.is_ascii() && message.len() < 200,
            "{what}: {message}"
        );
        assert_no_leak(response, what);
    }
}
