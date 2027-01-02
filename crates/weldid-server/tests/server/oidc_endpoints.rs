//! Userinfo, revocation, RP-initiated logout, discovery, CORS and the staff
//! `roles` claim (rules 8, 9, 13 and 17).

use axum::body::Body;
use http::{Request, StatusCode};
use serde_json::json;
use weldid_core::factor::FactorKind;
use weldid_server::testing::{TestApp, TestClient, TestResponse};
use weldid_store::users::{ProfileUpdate, UserStatus};

use crate::oidc_support::{
    GRAFANA_CLIENT, GRAFANA_REDIRECT, P, S, SPA_CLIENT, SPA_ORIGIN, app, assert_oauth_error,
    public_code, redeem_public, refresh_public, user, verify_with_jwks,
};

async fn userinfo(client: &mut TestClient, prefix: &str, token: &str) -> TestResponse {
    client
        .request(
            Request::get(format!("{prefix}/oauth/userinfo"))
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
}

/// A signed-in browser's tokens for the harness's SPA client.
async fn tokens(browser: &mut TestClient, scope: &str) -> serde_json::Value {
    let (code, verifier) = public_code(
        browser,
        P,
        TestApp::PUBLIC_CLIENT,
        TestApp::PUBLIC_REDIRECT,
        scope,
    )
    .await;
    redeem_public(
        browser,
        P,
        TestApp::PUBLIC_CLIENT,
        TestApp::PUBLIC_REDIRECT,
        &code,
        &verifier,
    )
    .await
    .json()
}

#[tokio::test]
async fn userinfo_returns_the_claims_of_the_granted_scopes() {
    let app = app().await;
    let ada = user(&app, P, "ada@example.com").await;
    let mut browser = app.client();
    app.sign_in_as(&mut browser, P, &ada).await;

    let body = tokens(&mut browser, "openid email").await;
    let access = body["access_token"].as_str().unwrap();
    let response = userinfo(&mut browser, "", access).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    assert_eq!(response.header("cache-control"), Some("no-store"));
    assert_eq!(
        response.json(),
        json!({ "sub": ada.id.as_str(), "email": "ada@example.com", "email_verified": true })
    );
    // POST with the header works too; as a form field as well.
    let response = browser
        .request(
            Request::post("/oauth/userinfo")
                .header("authorization", format!("Bearer {access}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(response.status, StatusCode::OK);
    let response = browser
        .post_form_raw("/oauth/userinfo", &[("access_token", access)], &[])
        .await;
    assert_eq!(response.status, StatusCode::OK);

    let body = tokens(&mut browser, "openid profile").await;
    let response = userinfo(&mut browser, "", body["access_token"].as_str().unwrap()).await;
    let claims = response.json();
    assert_eq!(claims["name"], "Test User");
    assert!(claims.get("email").is_none());

    // Without openid: insufficient_scope.
    let body = tokens(&mut browser, "email").await;
    let response = userinfo(&mut browser, "", body["access_token"].as_str().unwrap()).await;
    assert_eq!(response.status, StatusCode::FORBIDDEN);
    assert!(
        response
            .header("www-authenticate")
            .unwrap()
            .contains("insufficient_scope")
    );

    // No token: a bare challenge.
    let response = browser.get("/oauth/userinfo").await;
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        response.header("www-authenticate"),
        Some("Bearer realm=\"weldid\"")
    );

    // A disabled user's token stops working at once.
    app.store()
        .set_user_status(
            app.store().pool(),
            P,
            &ada.id,
            UserStatus::Disabled,
            app.now(),
        )
        .await
        .unwrap();
    let response = userinfo(&mut browser, "", access).await;
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
    assert!(
        response
            .header("www-authenticate")
            .unwrap()
            .contains("error=\"invalid_token\"")
    );
}

#[tokio::test]
async fn platform_token_rejected_by_staff_issuer() {
    let app = app().await;
    let ada = user(&app, P, "ada@example.com").await;
    let ops = user(&app, S, "ops@example.com").await;
    let mut client = app.client();
    let platform = app
        .mint_access_token(P, TestApp::PUBLIC_CLIENT, ada.id.as_str(), "openid email")
        .await;
    let staff = app
        .mint_access_token(S, TestApp::STAFF_CLIENT, ops.id.as_str(), "openid email")
        .await;
    assert_eq!(
        userinfo(&mut client, "", &platform).await.status,
        StatusCode::OK
    );
    assert_eq!(
        userinfo(&mut client, "/staff", &staff).await.status,
        StatusCode::OK
    );
    for (prefix, token) in [("/staff", &platform), ("", &staff)] {
        let response = userinfo(&mut client, prefix, token).await;
        assert_eq!(response.status, StatusCode::UNAUTHORIZED, "{prefix}");
        assert!(
            response
                .header("www-authenticate")
                .unwrap()
                .contains("invalid_token")
        );
    }
    // A client_credentials token has no user.
    let machine = app
        .mint_access_token(P, TestApp::JWT_CLIENT, TestApp::JWT_CLIENT, "openid")
        .await;
    assert_eq!(
        userinfo(&mut client, "", &machine).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn revocation_revokes_the_family_and_is_no_oracle() {
    let app = app().await;
    let ada = user(&app, P, "ada@example.com").await;
    let mut browser = app.client();
    app.sign_in_as(&mut browser, P, &ada).await;
    let body = tokens(&mut browser, "openid offline_access").await;
    let first = body["refresh_token"].as_str().unwrap().to_owned();
    let second = refresh_public(&mut browser, P, TestApp::PUBLIC_CLIENT, &first, None)
        .await
        .json()["refresh_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // Another client's attempt: 200, and nothing happens.
    let response = revoke(&mut browser, &second, crate::oidc_support::ES_CLIENT).await;
    assert_eq!(response.status, StatusCode::OK);
    // Unknown and access tokens: 200 as well.
    for token in [
        "wrt_unknown".to_owned(),
        body["access_token"].as_str().unwrap().to_owned(),
    ] {
        let response = revoke(&mut browser, &token, TestApp::PUBLIC_CLIENT).await;
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(response.header("cache-control"), Some("no-store"));
    }
    let still = refresh_public(&mut browser, P, TestApp::PUBLIC_CLIENT, &second, None).await;
    assert_eq!(still.status, StatusCode::OK, "{}", still.text());
    let third = still.json()["refresh_token"].as_str().unwrap().to_owned();

    // The token's own client: the whole family goes.
    let response = revoke(&mut browser, &first, TestApp::PUBLIC_CLIENT).await;
    assert_eq!(response.status, StatusCode::OK);
    let response = refresh_public(&mut browser, P, TestApp::PUBLIC_CLIENT, &third, None).await;
    assert_oauth_error(&response, 400, "invalid_grant");

    // A confidential client must authenticate; a missing token is a bad
    // request.
    let response = browser
        .post_form_raw(
            "/oauth/revoke",
            &[("token", "x"), ("client_id", TestApp::SECRET_CLIENT)],
            &[],
        )
        .await;
    assert_oauth_error(&response, 401, "invalid_client");
    let response = browser
        .post_form_raw(
            "/oauth/revoke",
            &[("client_id", TestApp::PUBLIC_CLIENT)],
            &[],
        )
        .await;
    assert_oauth_error(&response, 400, "invalid_request");
}

async fn session_is_active(app: &TestApp, session: &weldid_store::sessions::Session) -> bool {
    app.store()
        .find_active_session(P, &session.id, app.now())
        .await
        .unwrap()
        .is_some()
}

#[tokio::test]
async fn logout_with_a_hint_for_this_session_signs_out_at_once() {
    let app = app().await;
    let ada = user(&app, P, "ada@example.com").await;
    let mut browser = app.client();
    let session = app.sign_in_as(&mut browser, P, &ada).await;
    let body = tokens(&mut browser, "openid offline_access").await;
    let id_token = body["id_token"].as_str().unwrap();
    let refresh = body["refresh_token"].as_str().unwrap();
    // Even an expired ID token is a valid hint.
    app.advance(time::Duration::hours(2));

    let response = browser
        .get(&format!(
            "/oauth/logout?id_token_hint={id_token}&post_logout_redirect_uri={}&state=bye",
            url_encode(TestApp::PUBLIC_POST_LOGOUT)
        ))
        .await;
    assert_eq!(
        response.status,
        StatusCode::SEE_OTHER,
        "{}",
        response.text()
    );
    assert_eq!(
        response.location(),
        Some(format!("{}?state=bye", TestApp::PUBLIC_POST_LOGOUT).as_str())
    );
    assert!(
        browser.cookie(P.session_cookie()).is_none(),
        "cookie cleared"
    );
    assert!(!session_is_active(&app, &session).await);
    let response = refresh_public(&mut browser, P, TestApp::PUBLIC_CLIENT, refresh, None).await;
    assert_oauth_error(&response, 400, "invalid_grant");
    let events = app
        .store()
        .list_outbox_events_after(P, 0, 50)
        .await
        .unwrap();
    assert!(
        events.iter().any(|event| event.kind == "session.revoked"
            && event.data["sessionId"] == session.id.as_str())
    );
    let audit = app
        .store()
        .list_audit_events_for_user(P, &ada.id, 50)
        .await
        .unwrap();
    assert!(audit.iter().any(|event| event.kind == "sign_out"));

    // Not signed in any more: straight to the client.
    let response = browser
        .get(&format!(
            "/oauth/logout?client_id={}&post_logout_redirect_uri={}",
            TestApp::PUBLIC_CLIENT,
            url_encode(TestApp::PUBLIC_POST_LOGOUT)
        ))
        .await;
    assert_eq!(response.location(), Some(TestApp::PUBLIC_POST_LOGOUT));
    // Nothing at all: the sign-in page.
    let response = browser.get("/oauth/logout").await;
    assert_eq!(response.location(), Some("/login"));
}

#[tokio::test]
async fn logout_without_a_hint_asks_first() {
    let app = app().await;
    let ada = user(&app, P, "ada@example.com").await;
    let mut browser = app.client();
    let session = app.sign_in_as(&mut browser, P, &ada).await;
    let page = browser
        .get(&format!(
            "/oauth/logout?client_id={SPA_CLIENT}&post_logout_redirect_uri={}&state=s1",
            url_encode(&format!("{SPA_ORIGIN}/"))
        ))
        .await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text());
    let html = page.text();
    assert!(
        html.contains("action=\"/oauth/logout\"")
            || html.contains("action=\"&#x2f;oauth&#x2f;logout\""),
        "{html}"
    );
    assert!(html.contains("asked to sign you out"), "{html}");
    assert!(
        page.header("content-security-policy")
            .unwrap()
            .contains(&format!("form-action 'self' {SPA_ORIGIN}"))
    );
    assert!(
        session_is_active(&app, &session).await,
        "a GET signs nobody out"
    );

    // Without the CSRF token: refused.
    let response = browser
        .post_form_raw(
            "/oauth/logout",
            &[("confirm", "1"), ("client_id", SPA_CLIENT)],
            &[],
        )
        .await;
    assert_eq!(response.status, StatusCode::FORBIDDEN);
    assert!(session_is_active(&app, &session).await);

    // The confirmation, with the token and the request.
    let csrf = page.form_field("csrf").unwrap();
    let post_logout = format!("{SPA_ORIGIN}/");
    let response = browser
        .post_form_raw(
            "/oauth/logout",
            &[
                ("csrf", &csrf),
                ("confirm", "1"),
                ("client_id", SPA_CLIENT),
                ("post_logout_redirect_uri", &post_logout),
                ("state", "s1"),
            ],
            &[],
        )
        .await;
    assert_eq!(
        response.status,
        StatusCode::SEE_OTHER,
        "{}",
        response.text()
    );
    assert_eq!(
        response.location(),
        Some(format!("{SPA_ORIGIN}/?state=s1").as_str())
    );
    assert!(!session_is_active(&app, &session).await);
}

#[tokio::test]
async fn logout_never_redirects_to_an_unregistered_uri() {
    let app = app().await;
    let ada = user(&app, P, "ada@example.com").await;
    let mut browser = app.client();
    let session = app.sign_in_as(&mut browser, P, &ada).await;
    for query in [
        // No client to check it against.
        format!(
            "post_logout_redirect_uri={}",
            url_encode("https://evil.example.com/")
        ),
        // Not registered for that client.
        format!(
            "client_id={}&post_logout_redirect_uri={}",
            TestApp::PUBLIC_CLIENT,
            url_encode("https://evil.example.com/")
        ),
        format!(
            "client_id={}&post_logout_redirect_uri={}",
            TestApp::PUBLIC_CLIENT,
            url_encode(&format!("{}x", TestApp::PUBLIC_POST_LOGOUT))
        ),
        // Unknown client, a forged hint.
        "client_id=nobody".to_owned(),
        "id_token_hint=eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0.".to_owned(), // gitleaks:allow (forged alg-none token, must be refused)
    ] {
        let response = browser.get(&format!("/oauth/logout?{query}")).await;
        assert_eq!(response.status, StatusCode::BAD_REQUEST, "{query}");
        assert!(response.location().is_none(), "{query}");
    }
    assert!(session_is_active(&app, &session).await);

    // A hint from another session of the user asks for confirmation.
    let mut other = app.client();
    app.sign_in_as(&mut other, P, &ada).await;
    let body = tokens(&mut other, "openid").await;
    let response = browser
        .get(&format!(
            "/oauth/logout?id_token_hint={}",
            body["id_token"].as_str().unwrap()
        ))
        .await;
    assert_eq!(response.status, StatusCode::OK);
    assert!(session_is_active(&app, &session).await);
}

#[tokio::test]
async fn cors_allows_only_public_client_origins() {
    let app = app().await;
    let mut client = app.client();
    let preflight = |path: &str, origin: &str| {
        Request::options(path.to_owned())
            .header("origin", origin)
            .header("access-control-request-method", "POST")
            .header("access-control-request-headers", "content-type")
            .body(Body::empty())
            .unwrap()
    };
    for path in ["/oauth/token", "/oauth/revoke", "/oauth/userinfo"] {
        for origin in [SPA_ORIGIN, "http://127.0.0.1:9000"] {
            let response = client.request(preflight(path, origin)).await;
            assert_eq!(response.status, StatusCode::NO_CONTENT, "{path}");
            assert_eq!(response.header("access-control-allow-origin"), Some(origin));
            assert!(
                response
                    .header("access-control-allow-methods")
                    .unwrap()
                    .contains("POST")
            );
            assert!(
                response
                    .header("access-control-allow-credentials")
                    .is_none()
            );
            assert_eq!(response.header("vary"), Some("Origin"));
        }
        // A foreign origin, a confidential client's origin, a lookalike.
        for origin in [
            "https://evil.example.com",
            "https://rp.example.com",
            "https://app.example.com.evil.example",
            "https://app.example.com:444",
            "http://app.example.com",
            "null",
            "weldmail://sso-callback",
        ] {
            let response = client.request(preflight(path, origin)).await;
            assert!(
                response.header("access-control-allow-origin").is_none(),
                "{path} {origin}"
            );
            assert_eq!(response.header("vary"), Some("Origin"));
        }
    }

    // An actual token request from the SPA's origin carries the header.
    let response = client
        .request(
            Request::post("/oauth/token")
                .header("origin", SPA_ORIGIN)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=refresh_token&client_id={SPA_CLIENT}&refresh_token=x"
                )))
                .unwrap(),
        )
        .await;
    assert_oauth_error(&response, 400, "invalid_grant");
    assert_eq!(
        response.header("access-control-allow-origin"),
        Some(SPA_ORIGIN)
    );
    assert!(
        response
            .header("access-control-allow-credentials")
            .is_none()
    );

    // Discovery and JWKS: any origin.
    for path in ["/.well-known/openid-configuration", "/oauth/jwks"] {
        let response = client
            .request(preflight(path, "https://anyone.example"))
            .await;
        assert_eq!(response.header("access-control-allow-origin"), Some("*"));
        let response = client.get(path).await;
        assert_eq!(response.header("access-control-allow-origin"), Some("*"));
    }

    // Never the HTML routes.
    for path in ["/oauth/authorize", "/oauth/logout", "/login"] {
        let response = client.request(preflight(path, SPA_ORIGIN)).await;
        assert!(
            response.header("access-control-allow-origin").is_none(),
            "{path}"
        );
    }
}

#[tokio::test]
async fn discovery_lists_only_supported_features() {
    let app = app().await;
    let mut client = app.client();
    let doc = client.get("/.well-known/openid-configuration").await.json();
    let iss = TestApp::PUBLIC_URL;
    assert_eq!(doc["issuer"], iss);
    for (key, path) in [
        ("authorization_endpoint", "/oauth/authorize"),
        ("token_endpoint", "/oauth/token"),
        ("userinfo_endpoint", "/oauth/userinfo"),
        ("jwks_uri", "/oauth/jwks"),
        ("revocation_endpoint", "/oauth/revoke"),
        ("end_session_endpoint", "/oauth/logout"),
    ] {
        assert_eq!(doc[key], format!("{iss}{path}"), "{key}");
    }
    assert_eq!(doc["response_types_supported"], json!(["code"]));
    assert_eq!(doc["response_modes_supported"], json!(["query"]));
    assert_eq!(
        doc["grant_types_supported"],
        json!(["authorization_code", "refresh_token", "client_credentials"])
    );
    assert_eq!(doc["subject_types_supported"], json!(["public"]));
    assert_eq!(
        doc["id_token_signing_alg_values_supported"],
        json!(["RS256", "ES256"])
    );
    assert_eq!(
        doc["token_endpoint_auth_methods_supported"],
        json!([
            "client_secret_basic",
            "client_secret_post",
            "private_key_jwt",
            "none"
        ])
    );
    assert_eq!(doc["code_challenge_methods_supported"], json!(["S256"]));
    assert_eq!(
        doc["prompt_values_supported"],
        json!(["none", "login", "select_account", "create", "consent"])
    );
    assert_eq!(doc["ui_locales_supported"], json!(["en", "nl"]));
    assert_eq!(
        doc["scopes_supported"],
        json!(["openid", "profile", "email", "offline_access"])
    );
    for flag in [
        "request_parameter_supported",
        "request_uri_parameter_supported",
        "claims_parameter_supported",
        "backchannel_logout_supported",
        "frontchannel_logout_supported",
    ] {
        assert_eq!(doc[flag], false, "{flag}");
    }
    assert_eq!(doc["authorization_response_iss_parameter_supported"], true);
    assert!(doc.get("registration_endpoint").is_none());
    assert!(doc.get("device_authorization_endpoint").is_none());
    // RFC 8414 at both places.
    assert_eq!(
        client
            .get("/.well-known/oauth-authorization-server")
            .await
            .json(),
        doc
    );

    let staff = client
        .get("/staff/.well-known/openid-configuration")
        .await
        .json();
    assert_eq!(staff["issuer"], format!("{iss}/staff"));
    assert_eq!(staff["token_endpoint"], format!("{iss}/staff/oauth/token"));
    assert!(
        staff["scopes_supported"]
            .as_array()
            .unwrap()
            .contains(&json!("roles"))
    );
    assert!(
        staff["claims_supported"]
            .as_array()
            .unwrap()
            .contains(&json!("roles"))
    );
    assert_eq!(
        client
            .get("/.well-known/oauth-authorization-server/staff")
            .await
            .json(),
        staff
    );
}

#[tokio::test]
async fn staff_roles_claim() {
    let app = app().await;
    let ops = user(&app, S, "ops@example.com").await;
    app.store()
        .update_user_profile(
            app.store().pool(),
            S,
            &ops.id,
            &ProfileUpdate {
                metadata: Some(json!({
                    "roles": ["grafana:admin", "support", "Admin", "../x", 7, "support", ""],
                    "team": "ops",
                })),
                ..ProfileUpdate::default()
            },
            app.now(),
        )
        .await
        .unwrap();
    let mut browser = app.client();
    let session = app.sign_in_as(&mut browser, S, &ops).await;
    app.add_session_factor(S, &session, FactorKind::Totp).await;
    let (code, verifier) = public_code(
        &mut browser,
        S,
        GRAFANA_CLIENT,
        GRAFANA_REDIRECT,
        "openid email roles",
    )
    .await;
    let response = redeem_public(
        &mut browser,
        S,
        GRAFANA_CLIENT,
        GRAFANA_REDIRECT,
        &code,
        &verifier,
    )
    .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    let body = response.json();
    let (_, id) = verify_with_jwks(
        &mut browser,
        S,
        body["id_token"].as_str().unwrap(),
        GRAFANA_CLIENT,
    )
    .await;
    assert_eq!(id["roles"], json!(["grafana:admin", "support"]));
    let access = body["access_token"].as_str().unwrap();
    let (_, claims) = verify_with_jwks(
        &mut browser,
        S,
        access,
        &format!("{}/staff", TestApp::PUBLIC_URL),
    )
    .await;
    assert_eq!(claims["roles"], json!(["grafana:admin", "support"]));
    let info = userinfo(&mut browser, "/staff", access).await.json();
    assert_eq!(info["roles"], json!(["grafana:admin", "support"]));

    // Without the scope, no claim.
    let (code, verifier) =
        public_code(&mut browser, S, GRAFANA_CLIENT, GRAFANA_REDIRECT, "openid").await;
    let body = redeem_public(
        &mut browser,
        S,
        GRAFANA_CLIENT,
        GRAFANA_REDIRECT,
        &code,
        &verifier,
    )
    .await
    .json();
    assert!(
        crate::oidc_support::payload(body["id_token"].as_str().unwrap())
            .get("roles")
            .is_none()
    );

    // Never on the platform issuer, whatever the metadata says.
    let ada = user(&app, P, "ada@example.com").await;
    app.store()
        .update_user_profile(
            app.store().pool(),
            P,
            &ada.id,
            &ProfileUpdate {
                metadata: Some(json!({ "roles": ["admin"] })),
                ..ProfileUpdate::default()
            },
            app.now(),
        )
        .await
        .unwrap();
    let token = app
        .mint_access_token(P, TestApp::PUBLIC_CLIENT, ada.id.as_str(), "openid roles")
        .await;
    let info = userinfo(&mut browser, "", &token).await.json();
    assert!(info.get("roles").is_none());
}

fn url_encode(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

async fn revoke(browser: &mut TestClient, token: &str, client_id: &str) -> TestResponse {
    browser
        .post_form_raw(
            "/oauth/revoke",
            &[("token", token), ("client_id", client_id)],
            &[],
        )
        .await
}
