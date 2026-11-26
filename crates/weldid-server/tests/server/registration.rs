//! Dynamic client registration (RFC 7591, `P/register`) and resource
//! indicators (RFC 8707): platform only and off unless enabled; public
//! clients with the code flow, https or loopback redirects and the scope
//! allow-list only; rate-limited; unused registrations expire. Rules 9, 13
//! and 17.

use http::StatusCode;
use serde_json::{Value, json};
use time::Duration;
use weldid_server::testing::{TestApp, TestClient, pkce_pair};

use crate::consent_support::{
    MCP_RESOURCE, P, S, app, code_with_consent, consent_page, decide, register, tokens, toml_with,
};
use crate::oidc_support::{
    AuthorizeRequest, assert_oauth_error, authorize, code_for, payload, refresh_public,
    token_request,
};

const LOOPBACK: &str = "http://127.0.0.1:33418/callback";

fn claude_code() -> Value {
    json!({
        "client_name": "Claude Code",
        "redirect_uris": [LOOPBACK],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
        "scope": "openid email offline_access",
        "application_type": "native",
        "software_id": "claude-code",
    })
}

async fn registered_clients(app: &TestApp) -> i64 {
    sqlx::query_scalar("select count(*) from registered_clients")
        .fetch_one(app.store().pool())
        .await
        .unwrap()
}

/// Registers [`claude_code`] and returns its client id.
async fn register_claude_code(browser: &mut TestClient) -> String {
    let response = register(browser, P, &claude_code()).await;
    assert_eq!(response.status, StatusCode::CREATED, "{}", response.text());
    response.json()["client_id"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn a_registered_client_signs_in_with_consent_pkce_and_refresh() {
    let app = app().await;
    let mut browser = app.client();
    let discovery = browser
        .get("/.well-known/openid-configuration")
        .await
        .json();
    assert_eq!(
        discovery["registration_endpoint"],
        format!("{}/register", TestApp::PUBLIC_URL)
    );
    assert_eq!(discovery["client_id_metadata_document_supported"], true);
    let staff = browser
        .get("/staff/.well-known/openid-configuration")
        .await
        .json();
    assert!(staff.get("registration_endpoint").is_none());
    assert!(staff.get("client_id_metadata_document_supported").is_none());

    let response = register(&mut browser, P, &claude_code()).await;
    assert_eq!(response.status, StatusCode::CREATED, "{}", response.text());
    assert_eq!(response.header("cache-control"), Some("no-store"));
    let body = response.json();
    let client_id = body["client_id"].as_str().unwrap().to_owned();
    assert!(client_id.starts_with("dcr_"), "{client_id}");
    assert_eq!(body["token_endpoint_auth_method"], "none");
    assert_eq!(body["client_name"], "Claude Code");
    assert_eq!(body["redirect_uris"], json!([LOOPBACK]));
    assert_eq!(
        body["grant_types"],
        json!(["authorization_code", "refresh_token"])
    );
    assert_eq!(body["response_types"], json!(["code"]));
    assert_eq!(body["scope"], "openid email offline_access");
    assert!(body["client_id_issued_at"].is_i64());
    assert!(body.get("client_secret").is_none());
    assert!(
        body.get("registration_access_token").is_none(),
        "no RFC 7592"
    );
    // Registered on the platform issuer only.
    let row = app
        .store()
        .find_registered_client(
            P,
            &weldid_core::ids::RegisteredClientId::parse(&client_id).unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.client_name, "Claude Code");

    // PKCE is required; before consent the error is a page, not a
    // redirect to a URI anyone could have registered.
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    app.sign_in_as(&mut browser, P, &ada).await;
    let request = AuthorizeRequest::new(P, &client_id, LOOPBACK).scope("openid");
    let response = authorize(&mut browser, &request).await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert!(response.location().is_none(), "{:?}", response.location());

    // Any loopback port (RFC 8252 7.3); the page shows the host and says
    // the app named itself.
    let redirect = "http://127.0.0.1:51000/callback";
    let (verifier, challenge) = pkce_pair();
    let request = AuthorizeRequest::new(P, &client_id, redirect)
        .scope("openid email offline_access")
        .challenge(&challenge)
        .with("resource", MCP_RESOURCE);
    let page = {
        let response = authorize(&mut browser, &request).await;
        consent_page(&mut browser, &response).await
    };
    let text = page.text();
    assert!(text.contains("Claude Code"));
    assert!(text.contains("127.0.0.1"));
    assert!(
        text.contains("made by WeldSuite"),
        "not made by the install's owner"
    );
    assert!(text.contains("on this computer"), "loopback warning");
    let response = decide(&mut browser, &page, "allow").await;
    assert!(response.location().unwrap().starts_with(redirect));
    let code = response.location_param("code").unwrap();
    let response = token_request(
        &mut browser,
        P,
        &[
            ("grant_type", "authorization_code"),
            ("client_id", &client_id),
            ("redirect_uri", redirect),
            ("code", &code),
            ("code_verifier", &verifier),
            ("resource", MCP_RESOURCE),
        ],
        &[],
    )
    .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    let body = response.json();
    let access = payload(body["access_token"].as_str().unwrap());
    assert_eq!(access["aud"], "weldsuite-api");
    assert_eq!(access["client_id"], client_id.as_str());
    let refreshed = refresh_public(
        &mut browser,
        P,
        &client_id,
        body["refresh_token"].as_str().unwrap(),
        None,
    )
    .await;
    assert_eq!(refreshed.status, StatusCode::OK, "{}", refreshed.text());
    // Used: the registration's last use is recorded.
    let row = app
        .store()
        .find_registered_client(
            P,
            &weldid_core::ids::RegisteredClientId::parse(&client_id).unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
    assert!(row.last_used_at.is_some());
}

#[tokio::test]
async fn registration_is_refused_where_it_is_off_and_on_the_staff_issuer() {
    // Metadata documents on, registration off.
    let off = TestApp::with_toml(&toml_with("metadata_documents = true")).await;
    let mut browser = off.client();
    let response = register(&mut browser, P, &claude_code()).await;
    assert_eq!(response.status, StatusCode::NOT_FOUND);
    assert_eq!(response.json()["error"], "invalid_request");
    let discovery = browser
        .get("/.well-known/openid-configuration")
        .await
        .json();
    assert!(discovery.get("registration_endpoint").is_none());

    // On, but never on the staff issuer.
    let app = app().await;
    let mut browser = app.client();
    let response = register(&mut browser, S, &claude_code()).await;
    assert_eq!(response.status, StatusCode::NOT_FOUND);
    assert_eq!(registered_clients(&app).await, 0);
    // A dcr_ id registered on the platform means nothing on staff.
    let client_id = register_claude_code(&mut browser).await;
    let (_, challenge) = pkce_pair();
    let request = AuthorizeRequest::new(S, &client_id, LOOPBACK)
        .scope("openid")
        .challenge(&challenge);
    let response = authorize(&mut browser, &request).await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert!(
        response.location().is_none(),
        "an error page, never a redirect"
    );
}

#[tokio::test]
async fn registration_refuses_what_a_public_mcp_client_does_not_need() {
    let app = app().await;
    let mut browser = app.client();
    let with = |name: &str, value: Value| {
        let mut body = claude_code();
        body[name] = value;
        body
    };
    for (body, error) in [
        (
            with("token_endpoint_auth_method", json!("client_secret_basic")),
            "invalid_client_metadata",
        ),
        (
            with("token_endpoint_auth_method", json!("private_key_jwt")),
            "invalid_client_metadata",
        ),
        (
            with("grant_types", json!(["implicit"])),
            "invalid_client_metadata",
        ),
        (
            with(
                "grant_types",
                json!(["authorization_code", "client_credentials"]),
            ),
            "invalid_client_metadata",
        ),
        (
            with("response_types", json!(["token"])),
            "invalid_client_metadata",
        ),
        (
            with("redirect_uris", json!(["http://app.example.com/callback"])),
            "invalid_redirect_uri",
        ),
        (
            with(
                "redirect_uris",
                json!(["cursor://anysphere.cursor-mcp/oauth/callback"]),
            ),
            "invalid_redirect_uri",
        ),
        (
            with("redirect_uris", json!(["https://*.example.com/callback"])),
            "invalid_redirect_uri",
        ),
        (
            with(
                "redirect_uris",
                json!(["https://app.example.com/callback#x"]),
            ),
            "invalid_redirect_uri",
        ),
        (
            with(
                "redirect_uris",
                json!(["http://localhost:8080/oauth/authorize"]),
            ),
            "invalid_redirect_uri",
        ),
        (with("redirect_uris", json!([])), "invalid_redirect_uri"),
        (
            with("scope", json!("openid weldid:users.write")),
            "invalid_client_metadata",
        ),
        (
            with("scope", json!("openid roles")),
            "invalid_client_metadata",
        ),
        (
            with("jwks_uri", json!("https://evil.example/jwks.json")),
            "invalid_client_metadata",
        ),
        (
            with("client_name", json!("Weld\u{200B}Suite")),
            "invalid_client_metadata",
        ),
        (
            with("software_statement", json!("eyJhbGciOi.x.y")),
            "invalid_software_statement",
        ),
        (
            with(
                "client_uri",
                json!(format!("https://a.example.com/{}", "x".repeat(9000))),
            ),
            "invalid_client_metadata",
        ),
    ] {
        let response = register(&mut browser, P, &body).await;
        assert_oauth_error(&response, 400, error);
        assert!(response.json()["error_description"].is_string());
    }
    // Not JSON at all.
    let response = browser
        .post(
            "/register",
            "application/x-www-form-urlencoded",
            "client_name=x".to_owned(),
            &[],
        )
        .await;
    assert_oauth_error(&response, 400, "invalid_client_metadata");
    let response = browser
        .post("/register", "application/json", "{not json".to_owned(), &[])
        .await;
    assert_oauth_error(&response, 400, "invalid_client_metadata");
    assert_eq!(registered_clients(&app).await, 0, "nothing was stored");
}

/// An extension grant type (an absolute URI, such as Claude's
/// `jwt-bearer`) is not granted, and the answer says so by leaving it out
/// (RFC 7591 section 3.2.1); alone, without the code flow, it is refused.
#[tokio::test]
async fn extension_grant_types_are_left_out_of_the_registration() {
    let app = app().await;
    let mut browser = app.client();
    let mut body = claude_code();
    body["grant_types"] = json!([
        "authorization_code",
        "refresh_token",
        "urn:ietf:params:oauth:grant-type:jwt-bearer",
    ]);
    let response = register(&mut browser, P, &body).await;
    assert_eq!(response.status, StatusCode::CREATED, "{}", response.text());
    assert_eq!(
        response.json()["grant_types"],
        json!(["authorization_code", "refresh_token"])
    );

    body["grant_types"] = json!(["urn:ietf:params:oauth:grant-type:jwt-bearer"]);
    let response = register(&mut browser, P, &body).await;
    assert_oauth_error(&response, 400, "invalid_client_metadata");
    assert_eq!(registered_clients(&app).await, 1);
}

#[tokio::test]
async fn registration_is_rate_limited_per_ip() {
    let app = app().await;
    let mut attacker = app.client();
    attacker.set_client_ip("203.0.113.7");
    for _ in 0..20 {
        register_claude_code(&mut attacker).await;
    }
    let response = register(&mut attacker, P, &claude_code()).await;
    assert_eq!(response.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(response.header("retry-after").is_some());
    assert_eq!(registered_clients(&app).await, 20);
    // Another address isn't affected.
    let mut other = app.client();
    other.set_client_ip("198.51.100.9");
    register_claude_code(&mut other).await;
}

#[tokio::test]
async fn unused_registrations_expire_with_their_grants() {
    let app = app().await;
    let mut browser = app.client();
    let unused = register_claude_code(&mut browser).await;
    let used = register_claude_code(&mut browser).await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    app.sign_in_as(&mut browser, P, &ada).await;
    code_with_consent(&mut browser, &unused, LOOPBACK, "openid").await;
    code_with_consent(&mut browser, &used, LOOPBACK, "openid").await;

    // Day 20: `used` is used again; day 31: `unused` wasn't for 31 days.
    app.advance(Duration::days(20));
    app.sign_in_as(&mut browser, P, &ada).await;
    code_for(
        &mut browser,
        &AuthorizeRequest::new(P, &used, LOOPBACK)
            .scope("openid")
            .challenge(&pkce_pair().1),
        &P.url(TestApp::PUBLIC_URL),
    )
    .await;
    app.advance(Duration::days(11));
    weldid_server::jobs::purge(&app.state).await;

    assert!(
        app.store()
            .find_client_grant(P, &ada.id, &unused)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        app.store()
            .find_client_grant(P, &ada.id, &used)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(registered_clients(&app).await, 1);
    app.sign_in_as(&mut browser, P, &ada).await;
    let request = AuthorizeRequest::new(P, &unused, LOOPBACK)
        .scope("openid")
        .challenge(&pkce_pair().1);
    let response = authorize(&mut browser, &request).await;
    assert_eq!(
        response.status,
        StatusCode::BAD_REQUEST,
        "an unknown client now"
    );
    assert!(response.location().is_none());
}

#[tokio::test]
async fn an_allowed_resource_gets_the_mcp_audience() {
    let app = app().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut browser = app.client();
    app.sign_in_as(&mut browser, P, &ada).await;
    // Under the configured prefix, as the MCP server names a workspace.
    let resource = "https://mcp.example.com/workspaces/ws_1/mcp";
    let (verifier, challenge) = pkce_pair();
    let request = AuthorizeRequest::new(P, TestApp::PUBLIC_CLIENT, TestApp::PUBLIC_REDIRECT)
        .scope("openid offline_access")
        .challenge(&challenge)
        .with("resource", resource);
    let code = code_for(&mut browser, &request, &P.url(TestApp::PUBLIC_URL)).await;
    let response = token_request(
        &mut browser,
        P,
        &[
            ("grant_type", "authorization_code"),
            ("client_id", TestApp::PUBLIC_CLIENT),
            ("redirect_uri", TestApp::PUBLIC_REDIRECT),
            ("code", &code),
            ("code_verifier", &verifier),
            ("resource", resource),
        ],
        &[],
    )
    .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    let body = response.json();
    assert_eq!(
        payload(body["access_token"].as_str().unwrap())["aud"],
        "weldsuite-api"
    );
    let refreshed = token_request(
        &mut browser,
        P,
        &[
            ("grant_type", "refresh_token"),
            ("client_id", TestApp::PUBLIC_CLIENT),
            ("refresh_token", body["refresh_token"].as_str().unwrap()),
            ("resource", MCP_RESOURCE),
        ],
        &[],
    )
    .await;
    assert_eq!(refreshed.status, StatusCode::OK, "{}", refreshed.text());
    assert_eq!(
        payload(refreshed.json()["access_token"].as_str().unwrap())["aud"],
        "weldsuite-api"
    );
}

#[tokio::test]
async fn an_unknown_resource_is_invalid_target() {
    let app = app().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut browser = app.client();
    app.sign_in_as(&mut browser, P, &ada).await;
    for resource in [
        "https://evil.example.com/mcp",
        "https://mcp.example.com.evil.com/",
        "http://mcp.example.com/",
        "https://mcp.example.com/#x",
        "mcp",
    ] {
        let (_, challenge) = pkce_pair();
        let request = AuthorizeRequest::new(P, TestApp::PUBLIC_CLIENT, TestApp::PUBLIC_REDIRECT)
            .scope("openid")
            .challenge(&challenge)
            .with("resource", resource);
        let response = authorize(&mut browser, &request).await;
        assert!(
            response
                .location()
                .unwrap()
                .starts_with(TestApp::PUBLIC_REDIRECT)
        );
        assert_eq!(
            response.location_param("error").as_deref(),
            Some("invalid_target"),
            "{resource}"
        );
    }
    // At the token endpoint: refused before the code is used.
    let (verifier, challenge) = pkce_pair();
    let request = AuthorizeRequest::new(P, TestApp::PUBLIC_CLIENT, TestApp::PUBLIC_REDIRECT)
        .scope("openid")
        .challenge(&challenge);
    let code = code_for(&mut browser, &request, &P.url(TestApp::PUBLIC_URL)).await;
    let response = token_request(
        &mut browser,
        P,
        &[
            ("grant_type", "authorization_code"),
            ("client_id", TestApp::PUBLIC_CLIENT),
            ("redirect_uri", TestApp::PUBLIC_REDIRECT),
            ("code", &code),
            ("code_verifier", &verifier),
            ("resource", "https://evil.example.com/"),
        ],
        &[],
    )
    .await;
    assert_oauth_error(&response, 400, "invalid_target");
    let body = tokens(
        &mut browser,
        TestApp::PUBLIC_CLIENT,
        TestApp::PUBLIC_REDIRECT,
        &code,
        &verifier,
    )
    .await;
    assert!(body["access_token"].is_string(), "the code still works");
}

#[tokio::test]
async fn the_staff_issuer_takes_no_resource() {
    let app = app().await;
    let grace = app
        .create_user(S, "grace@example.com", TestApp::PASSWORD)
        .await;
    let mut browser = app.client();
    app.sign_in_as(&mut browser, S, &grace).await;
    let (_, challenge) = pkce_pair();
    let request = AuthorizeRequest::new(S, TestApp::STAFF_CLIENT, TestApp::STAFF_REDIRECT)
        .scope("openid")
        .challenge(&challenge)
        .with("resource", MCP_RESOURCE);
    let response = authorize(&mut browser, &request).await;
    assert!(
        response
            .location()
            .unwrap()
            .starts_with(TestApp::STAFF_REDIRECT)
    );
    assert_eq!(
        response.location_param("error").as_deref(),
        Some("invalid_target")
    );
    let response = token_request(
        &mut browser,
        S,
        &[
            ("grant_type", "refresh_token"),
            ("client_id", TestApp::STAFF_CLIENT),
            ("refresh_token", "wrt_unknown"),
            ("resource", MCP_RESOURCE),
        ],
        &[],
    )
    .await;
    assert_oauth_error(&response, 400, "invalid_target");
}
