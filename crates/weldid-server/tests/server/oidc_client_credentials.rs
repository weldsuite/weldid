//! Client authentication at `P/oauth/token` through the HTTP endpoint, the
//! `client_credentials` grant, and grants WeldID refuses (rules 8 and 17).

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::StatusCode;
use serde_json::json;
use weldid_core::crypto::new_token;
use weldid_server::clients::JWT_BEARER_ASSERTION;
use weldid_server::testing::TestApp;

use crate::oidc_support::{P, app, assert_oauth_error, token_request, url, verify_with_jwks};

fn assertion_fields<'a>(assertion: &'a str, scope: Option<&'a str>) -> Vec<(&'a str, &'a str)> {
    let mut fields = vec![
        ("grant_type", "client_credentials"),
        ("client_assertion_type", JWT_BEARER_ASSERTION),
        ("client_assertion", assertion),
    ];
    if let Some(scope) = scope {
        fields.push(("scope", scope));
    }
    fields
}

#[tokio::test]
async fn client_credentials_with_private_key_jwt() {
    let app = app().await;
    let mut client = app.client();
    let assertion = app.client_assertion(&url("/oauth/token"));
    let response = token_request(&mut client, P, &assertion_fields(&assertion, None), &[]).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    let body = response.json();
    assert_eq!(
        body["scope"],
        "weldid:users.read weldid:users.write weldid:sessions weldid:events.read weldid:sso weldid:tenants"
    );
    assert!(body.get("refresh_token").is_none());
    assert!(body.get("id_token").is_none());
    let (_, claims) = verify_with_jwks(
        &mut client,
        P,
        body["access_token"].as_str().unwrap(),
        "weldid-admin",
    )
    .await;
    assert_eq!(claims["sub"], TestApp::JWT_CLIENT);
    assert_eq!(claims["client_id"], TestApp::JWT_CLIENT);
    assert!(claims.get("sid").is_none());

    // Narrowed to what was asked; unknown scopes dropped; none left refused.
    let assertion = app.client_assertion(&url("/oauth/token"));
    let body = token_request(
        &mut client,
        P,
        &assertion_fields(&assertion, Some("weldid:users.read openid admin")),
        &[],
    )
    .await
    .json();
    assert_eq!(body["scope"], "weldid:users.read");
    let assertion = app.client_assertion(&url("/oauth/token"));
    let response = token_request(
        &mut client,
        P,
        &assertion_fields(&assertion, Some("openid admin")),
        &[],
    )
    .await;
    assert_oauth_error(&response, 400, "invalid_scope");

    // The issuer URL is an accepted audience as well.
    let assertion = app.client_assertion(TestApp::PUBLIC_URL);
    let response = token_request(&mut client, P, &assertion_fields(&assertion, None), &[]).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
}

#[tokio::test]
async fn client_assertion_replay_is_refused() {
    let app = app().await;
    let mut client = app.client();
    let assertion = app.client_assertion(&url("/oauth/token"));
    let first = token_request(&mut client, P, &assertion_fields(&assertion, None), &[]).await;
    assert_eq!(first.status, StatusCode::OK);
    let replay = token_request(&mut client, P, &assertion_fields(&assertion, None), &[]).await;
    assert_oauth_error(&replay, 401, "invalid_client");
}

#[tokio::test]
async fn client_assertions_with_a_wrong_audience_or_algorithm_are_refused() {
    let app = app().await;
    let mut client = app.client();
    let now = app.now().unix_timestamp();
    let claims = |aud: &str| {
        json!({
            "iss": TestApp::JWT_CLIENT, "sub": TestApp::JWT_CLIENT, "aud": aud,
            "iat": now, "exp": now + 60, "jti": new_token(),
        })
    };
    // Another server's token endpoint, the staff issuer's, another path.
    for aud in [
        "https://evil.example.com/oauth/token",
        &url("/staff/oauth/token"),
        &url("/oauth/userinfo"),
    ] {
        let assertion = app.sign_client_assertion(&claims(aud));
        let response =
            token_request(&mut client, P, &assertion_fields(&assertion, None), &[]).await;
        assert_oauth_error(&response, 401, "invalid_client");
    }

    // alg none, and HS256 keyed with the public key's bytes.
    let b64 = |value: &serde_json::Value| URL_SAFE_NO_PAD.encode(value.to_string());
    let body = b64(&claims(&url("/oauth/token")));
    let unsigned = format!("{}.{body}.", b64(&json!({ "alg": "none", "typ": "JWT" })));
    let hmac = jsonwebtoken::encode(
        &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
        &claims(&url("/oauth/token")),
        &jsonwebtoken::EncodingKey::from_secret(TestApp::JWT_CLIENT_KID.as_bytes()),
    )
    .unwrap();
    for assertion in [unsigned, hmac] {
        let response =
            token_request(&mut client, P, &assertion_fields(&assertion, None), &[]).await;
        assert_oauth_error(&response, 401, "invalid_client");
    }
}

#[tokio::test]
async fn client_secret_basic_needs_the_right_secret() {
    let app = app().await;
    let mut client = app.client();
    let fields = [("grant_type", "client_credentials")];
    for (id, secret) in [
        (TestApp::SECRET_CLIENT, "wrong-secret"),
        (TestApp::SECRET_CLIENT, ""),
        ("nobody", TestApp::SECRET_CLIENT_SECRET),
    ] {
        let response = token_request(
            &mut client,
            P,
            &fields,
            &[("authorization", &TestApp::basic_auth(id, secret))],
        )
        .await;
        assert_oauth_error(&response, 401, "invalid_client");
        assert!(
            response
                .header("www-authenticate")
                .is_some_and(|value| value.starts_with("Basic")),
            "{id}"
        );
    }
    // A client_secret_basic client's secret is refused in the body.
    let response = token_request(
        &mut client,
        P,
        &[
            ("grant_type", "authorization_code"),
            ("client_id", TestApp::SECRET_CLIENT),
            ("client_secret", TestApp::SECRET_CLIENT_SECRET),
            ("code", "x"),
            ("redirect_uri", TestApp::SECRET_REDIRECT),
        ],
        &[],
    )
    .await;
    assert_oauth_error(&response, 401, "invalid_client");
    // The right secret, but a grant the client doesn't have.
    let response = token_request(
        &mut client,
        P,
        &fields,
        &[(
            "authorization",
            &TestApp::basic_auth(TestApp::SECRET_CLIENT, TestApp::SECRET_CLIENT_SECRET),
        )],
    )
    .await;
    assert_oauth_error(&response, 400, "unauthorized_client");
}

#[tokio::test]
async fn other_grant_types_are_refused() {
    let app = app().await;
    let mut client = app.client();
    let basic = TestApp::basic_auth(TestApp::SECRET_CLIENT, TestApp::SECRET_CLIENT_SECRET);
    for grant in [
        "password",
        "implicit",
        "urn:ietf:params:oauth:grant-type:token-exchange",
        "urn:ietf:params:oauth:grant-type:device_code",
        "urn:ietf:params:oauth:grant-type:jwt-bearer",
    ] {
        let response = token_request(
            &mut client,
            P,
            &[
                ("grant_type", grant),
                ("username", "ada@example.com"),
                ("password", TestApp::PASSWORD),
            ],
            &[("authorization", &basic)],
        )
        .await;
        assert_oauth_error(&response, 400, "unsupported_grant_type");
    }
    // A public client can't use client_credentials.
    let response = token_request(
        &mut client,
        P,
        &[
            ("grant_type", "client_credentials"),
            ("client_id", TestApp::PUBLIC_CLIENT),
        ],
        &[],
    )
    .await;
    assert_oauth_error(&response, 400, "unauthorized_client");
    // Not a form, no grant type, a parameter twice.
    let response = client
        .request(
            http::Request::post("/oauth/token")
                .header("content-type", "application/json")
                .body(axum::body::Body::from("{}"))
                .unwrap(),
        )
        .await;
    assert_oauth_error(&response, 400, "invalid_request");
    let response = token_request(
        &mut client,
        P,
        &[("client_id", TestApp::PUBLIC_CLIENT)],
        &[],
    )
    .await;
    assert_oauth_error(&response, 400, "invalid_request");
    let response = token_request(
        &mut client,
        P,
        &[
            ("grant_type", "refresh_token"),
            ("grant_type", "client_credentials"),
            ("client_id", TestApp::PUBLIC_CLIENT),
        ],
        &[],
    )
    .await;
    assert_oauth_error(&response, 400, "invalid_request");
}

/// Every Argon2id run (a client secret here, a password at sign-in) waits
/// for one of `ARGON2_CONCURRENCY` permits, so a burst of requests with
/// made-up client ids can't hold more than that many runs' memory at once
/// and get the replica killed.
#[tokio::test]
async fn argon2_runs_wait_for_a_permit() {
    use std::time::Duration;
    use weldid_server::state::ARGON2_CONCURRENCY;

    let app = TestApp::new().await;
    let state = &app.state;
    let all = u32::try_from(ARGON2_CONCURRENCY).unwrap();
    let held = state
        .argon2_slots
        .clone()
        .acquire_many_owned(all)
        .await
        .unwrap();
    let waiting = tokio::time::timeout(
        Duration::from_millis(200),
        state.verify_password("anything", None),
    )
    .await;
    assert!(waiting.is_err(), "no permit, no Argon2id run");
    drop(held);
    assert!(!state.verify_password("anything", None).await);
    assert_eq!(state.argon2_slots.available_permits(), ARGON2_CONCURRENCY);
}
