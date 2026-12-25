//! The authorization code flow end to end: `P/oauth/authorize` and the
//! `authorization_code` grant of `P/oauth/token` (rules 2, 8 and 9).

use http::StatusCode;
use time::Duration;
use weldid_core::Issuer;
use weldid_core::factor::FactorKind;
use weldid_server::testing::{TestApp, pkce_pair};
use weldid_server::tokens::at_hash;

use crate::oidc_support::{
    AuthorizeRequest, ES_CLIENT, ES_REDIRECT, NO_PKCE_CLIENT, NO_PKCE_REDIRECT, P, app,
    app_without_client, assert_oauth_error, assertion_for, authorize, code_for, public_code,
    redeem_public, refresh_public, token_request, url, user, verify_with_jwks,
};

const ISS: &str = TestApp::PUBLIC_URL;

#[tokio::test]
async fn code_flow_issues_verifiable_tokens() {
    let app = app().await;
    let ada = user(&app, P, "ada@example.com").await;
    let mut browser = app.client();
    let session = app.sign_in_as(&mut browser, P, &ada).await;
    app.advance(Duration::seconds(30));

    // RS256 (the default) for the public SPA client of the harness.
    let (code, verifier) = public_code(
        &mut browser,
        P,
        TestApp::PUBLIC_CLIENT,
        TestApp::PUBLIC_REDIRECT,
        "openid profile email offline_access",
    )
    .await;
    let response = redeem_public(
        &mut browser,
        P,
        TestApp::PUBLIC_CLIENT,
        TestApp::PUBLIC_REDIRECT,
        &code,
        &verifier,
    )
    .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    assert_eq!(response.header("cache-control"), Some("no-store"));
    assert_eq!(response.header("pragma"), Some("no-cache"));
    let body = response.json();
    assert_eq!(body["token_type"], "Bearer");
    assert_eq!(body["expires_in"], 600);
    assert_eq!(body["scope"], "openid profile email offline_access");
    assert!(body["refresh_token"].as_str().unwrap().starts_with("wrt_"));
    let access_token = body["access_token"].as_str().unwrap();
    let id_token = body["id_token"].as_str().unwrap();

    let (header, id) = verify_with_jwks(&mut browser, P, id_token, TestApp::PUBLIC_CLIENT).await;
    assert_eq!(header.alg, jsonwebtoken::Algorithm::RS256);
    assert_eq!(header.typ.as_deref(), Some("JWT"));
    assert_eq!(id["sub"], ada.id.as_str());
    assert_eq!(id["nonce"], "n-456");
    assert_eq!(id["azp"], TestApp::PUBLIC_CLIENT);
    assert_eq!(id["sid"], session.id.as_str());
    assert_eq!(
        id["auth_time"],
        session.auth_time.unwrap().unix_timestamp(),
        "the sign-in, not the token request"
    );
    assert_eq!(id["amr"], serde_json::json!(["pwd"]));
    assert_eq!(id["acr"], "1");
    assert_eq!(id["at_hash"], at_hash(access_token));
    assert_eq!(id["email"], "ada@example.com");
    assert_eq!(id["email_verified"], true);
    assert_eq!(id["given_name"], "Test");

    let (header, access) = verify_with_jwks(&mut browser, P, access_token, "weldsuite-api").await;
    assert_eq!(header.alg, jsonwebtoken::Algorithm::ES256);
    assert_eq!(header.typ.as_deref(), Some("at+jwt"));
    assert_eq!(access["sub"], ada.id.as_str());
    assert_eq!(access["client_id"], TestApp::PUBLIC_CLIENT);
    assert_eq!(access["scope"], "openid profile email offline_access");
    assert!(access.get("email").is_none(), "no identity claims");

    // ES256 for a client that chose it.
    let (code, verifier) =
        public_code(&mut browser, P, ES_CLIENT, ES_REDIRECT, "openid email").await;
    let body = redeem_public(&mut browser, P, ES_CLIENT, ES_REDIRECT, &code, &verifier)
        .await
        .json();
    let (header, id) = verify_with_jwks(
        &mut browser,
        P,
        body["id_token"].as_str().unwrap(),
        ES_CLIENT,
    )
    .await;
    assert_eq!(header.alg, jsonwebtoken::Algorithm::ES256);
    assert_eq!(
        id["at_hash"],
        at_hash(body["access_token"].as_str().unwrap())
    );
    assert!(id.get("given_name").is_none(), "no profile scope");
    assert!(
        body.get("refresh_token").is_none(),
        "no offline_access, no refresh token"
    );

    // Without openid it is plain OAuth: no ID token.
    let (code, verifier) = public_code(&mut browser, P, ES_CLIENT, ES_REDIRECT, "email").await;
    let body = redeem_public(&mut browser, P, ES_CLIENT, ES_REDIRECT, &code, &verifier)
        .await
        .json();
    assert!(body.get("id_token").is_none());
    assert_eq!(body["scope"], "email");

    // Audited, without secrets.
    let events = app
        .store()
        .list_audit_events_for_user(P, &ada.id, 50)
        .await
        .unwrap();
    let issued = events
        .iter()
        .find(|event| event.kind == "tokens_issued")
        .unwrap();
    assert!(!issued.data.to_string().contains(access_token));
}

#[tokio::test]
async fn code_carries_the_user_who_signed_in() {
    let app = app().await;
    let ada = user(&app, P, "ada@example.com").await;
    let bob = user(&app, P, "bob@example.com").await;
    let mut browser = app.client();
    app.sign_in_as(&mut browser, P, &ada).await;
    let (code, verifier) = public_code(
        &mut browser,
        P,
        TestApp::PUBLIC_CLIENT,
        TestApp::PUBLIC_REDIRECT,
        "openid",
    )
    .await;
    // Another user signs in on the same browser before the code is redeemed.
    app.sign_in_as(&mut browser, P, &bob).await;
    let body = redeem_public(
        &mut browser,
        P,
        TestApp::PUBLIC_CLIENT,
        TestApp::PUBLIC_REDIRECT,
        &code,
        &verifier,
    )
    .await
    .json();
    let (_, id) = verify_with_jwks(
        &mut browser,
        P,
        body["id_token"].as_str().unwrap(),
        TestApp::PUBLIC_CLIENT,
    )
    .await;
    assert_eq!(
        id["sub"],
        ada.id.as_str(),
        "the code's user, not the browser's"
    );

    // An id_token_hint for someone else than the session's user is not
    // satisfied silently.
    let hint = body["id_token"].as_str().unwrap();
    let (_, challenge) = pkce_pair();
    let request = AuthorizeRequest::new(P, TestApp::PUBLIC_CLIENT, TestApp::PUBLIC_REDIRECT)
        .scope("openid")
        .challenge(&challenge)
        .with("prompt", "none")
        .with("id_token_hint", hint);
    let response = authorize(&mut browser, &request).await;
    assert_eq!(response.status, StatusCode::SEE_OTHER);
    assert_eq!(
        response.location_param("error").as_deref(),
        Some("login_required")
    );
}

#[tokio::test]
async fn pkce_verifier_must_match() {
    let app = app().await;
    let ada = user(&app, P, "ada@example.com").await;
    let mut browser = app.client();
    app.sign_in_as(&mut browser, P, &ada).await;

    for wrong in [None, Some("x".repeat(43)), Some(pkce_pair().0)] {
        let (code, _) = public_code(
            &mut browser,
            P,
            TestApp::PUBLIC_CLIENT,
            TestApp::PUBLIC_REDIRECT,
            "openid",
        )
        .await;
        let mut fields = vec![
            ("grant_type", "authorization_code"),
            ("client_id", TestApp::PUBLIC_CLIENT),
            ("redirect_uri", TestApp::PUBLIC_REDIRECT),
            ("code", code.as_str()),
        ];
        if let Some(verifier) = &wrong {
            fields.push(("code_verifier", verifier));
        }
        let response = token_request(&mut browser, P, &fields, &[]).await;
        assert_oauth_error(&response, 400, "invalid_grant");
    }

    // A public client must send a challenge, and only S256.
    for extra in [
        vec![],
        vec![
            ("code_challenge", "a".repeat(43)),
            ("code_challenge_method", "plain".to_owned()),
        ],
        vec![
            ("code_challenge", "short".to_owned()),
            ("code_challenge_method", "S256".to_owned()),
        ],
    ] {
        let mut request =
            AuthorizeRequest::new(P, TestApp::PUBLIC_CLIENT, TestApp::PUBLIC_REDIRECT);
        for (name, value) in &extra {
            request = request.with(name, value);
        }
        let response = authorize(&mut browser, &request).await;
        assert_eq!(response.status, StatusCode::SEE_OTHER);
        assert_eq!(
            response.location_param("error").as_deref(),
            Some("invalid_request"),
            "{extra:?}"
        );
        assert_eq!(response.location_param("state").as_deref(), Some("st-123"));
        assert_eq!(response.location_param("iss").as_deref(), Some(ISS));
    }
}

#[tokio::test]
async fn a_confidential_client_may_skip_pkce_when_configured() {
    let app = app().await;
    let ada = user(&app, P, "ada@example.com").await;
    let mut browser = app.client();
    app.sign_in_as(&mut browser, P, &ada).await;
    let request = AuthorizeRequest::new(P, NO_PKCE_CLIENT, NO_PKCE_REDIRECT).scope("openid");
    let code = code_for(&mut browser, &request, ISS).await;
    let token_url = url("/oauth/token");
    let redeem = |verifier: Option<String>| {
        let mut fields = vec![
            ("grant_type".to_owned(), "authorization_code".to_owned()),
            ("redirect_uri".to_owned(), NO_PKCE_REDIRECT.to_owned()),
            ("code".to_owned(), code.clone()),
            (
                "client_assertion_type".to_owned(),
                weldid_server::clients::JWT_BEARER_ASSERTION.to_owned(),
            ),
            (
                "client_assertion".to_owned(),
                assertion_for(&app, NO_PKCE_CLIENT, &token_url),
            ),
        ];
        if let Some(verifier) = verifier {
            fields.push(("code_verifier".to_owned(), verifier));
        }
        fields
    };
    // A verifier for a code issued without a challenge is a downgrade.
    let fields = redeem(Some(pkce_pair().0));
    let pairs: Vec<(&str, &str)> = fields
        .iter()
        .map(|(a, b)| (a.as_str(), b.as_str()))
        .collect();
    let response = token_request(&mut browser, P, &pairs, &[]).await;
    assert_oauth_error(&response, 400, "invalid_grant");

    // A fresh code without a verifier works.
    let code = code_for(&mut browser, &request, ISS).await;
    let fields = {
        let mut fields = redeem(None);
        fields[2].1 = code;
        fields
    };
    let pairs: Vec<(&str, &str)> = fields
        .iter()
        .map(|(a, b)| (a.as_str(), b.as_str()))
        .collect();
    let response = token_request(&mut browser, P, &pairs, &[]).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
}

#[tokio::test]
async fn a_client_secret_post_client_redeems_its_code() {
    let app = app().await;
    let ada = user(&app, P, "ada@example.com").await;
    let mut browser = app.client();
    app.sign_in_as(&mut browser, P, &ada).await;
    let (code, verifier) = public_code(
        &mut browser,
        P,
        TestApp::POST_CLIENT,
        TestApp::POST_REDIRECT,
        "openid email",
    )
    .await;
    let redeem = |secret: &'static str| {
        [
            ("grant_type", "authorization_code"),
            ("client_id", TestApp::POST_CLIENT),
            ("client_secret", secret),
            ("redirect_uri", TestApp::POST_REDIRECT),
            ("code", code.as_str()),
            ("code_verifier", verifier.as_str()),
        ]
    };
    // A wrong secret: invalid_client (no Basic challenge), and the code is
    // still unused.
    let response = token_request(&mut browser, P, &redeem("wrong-secret"), &[]).await;
    assert_oauth_error(&response, 401, "invalid_client");
    assert!(response.header("www-authenticate").is_none());

    let response = token_request(&mut browser, P, &redeem(TestApp::POST_CLIENT_SECRET), &[]).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    let body = response.json();
    let (_, id) = verify_with_jwks(
        &mut browser,
        P,
        body["id_token"].as_str().unwrap(),
        TestApp::POST_CLIENT,
    )
    .await;
    assert_eq!(id["sub"], ada.id.as_str());
}

#[tokio::test]
async fn reused_code_revokes_issued_tokens() {
    let app = app().await;
    let ada = user(&app, P, "ada@example.com").await;
    let mut browser = app.client();
    app.sign_in_as(&mut browser, P, &ada).await;
    let (code, verifier) = public_code(
        &mut browser,
        P,
        TestApp::PUBLIC_CLIENT,
        TestApp::PUBLIC_REDIRECT,
        "openid offline_access",
    )
    .await;
    let first = redeem_public(
        &mut browser,
        P,
        TestApp::PUBLIC_CLIENT,
        TestApp::PUBLIC_REDIRECT,
        &code,
        &verifier,
    )
    .await;
    assert_eq!(first.status, StatusCode::OK);
    let refresh = first.json()["refresh_token"].as_str().unwrap().to_owned();
    let access = first.json()["access_token"].as_str().unwrap().to_owned();
    let userinfo = |token: String| {
        let mut browser = app.client();
        async move {
            browser
                .request(
                    http::Request::get("/oauth/userinfo")
                        .header("authorization", format!("Bearer {token}"))
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
        }
    };
    assert_eq!(userinfo(access.clone()).await.status, StatusCode::OK);
    app.advance(Duration::seconds(30));

    let second = redeem_public(
        &mut browser,
        P,
        TestApp::PUBLIC_CLIENT,
        TestApp::PUBLIC_REDIRECT,
        &code,
        &verifier,
    )
    .await;
    assert_oauth_error(&second, 400, "invalid_grant");
    // The refresh token the first redemption got is revoked, and userinfo
    // no longer takes its access token (RFC 6749 4.1.2).
    let response = refresh_public(&mut browser, P, TestApp::PUBLIC_CLIENT, &refresh, None).await;
    assert_oauth_error(&response, 400, "invalid_grant");
    let refused = userinfo(access).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    assert!(
        refused
            .header("www-authenticate")
            .is_some_and(|value| value.contains("invalid_token"))
    );
    // A token from a later code of the same client and session works.
    app.advance(Duration::seconds(1));
    let (later, later_verifier) = public_code(
        &mut browser,
        P,
        TestApp::PUBLIC_CLIENT,
        TestApp::PUBLIC_REDIRECT,
        "openid",
    )
    .await;
    let later = redeem_public(
        &mut browser,
        P,
        TestApp::PUBLIC_CLIENT,
        TestApp::PUBLIC_REDIRECT,
        &later,
        &later_verifier,
    )
    .await;
    let later_access = later.json()["access_token"].as_str().unwrap().to_owned();
    assert_eq!(userinfo(later_access).await.status, StatusCode::OK);
    let events = app
        .store()
        .list_audit_events_for_user(P, &ada.id, 50)
        .await
        .unwrap();
    assert!(events.iter().any(|event| event.kind == "code_reused"));

    // Expired codes (60 seconds) are refused too.
    let (code, verifier) = public_code(
        &mut browser,
        P,
        TestApp::PUBLIC_CLIENT,
        TestApp::PUBLIC_REDIRECT,
        "openid",
    )
    .await;
    app.advance(Duration::seconds(61));
    let response = redeem_public(
        &mut browser,
        P,
        TestApp::PUBLIC_CLIENT,
        TestApp::PUBLIC_REDIRECT,
        &code,
        &verifier,
    )
    .await;
    assert_oauth_error(&response, 400, "invalid_grant");
}

#[tokio::test]
async fn code_redeemed_by_another_client_is_refused() {
    let app = app().await;
    let ada = user(&app, P, "ada@example.com").await;
    let mut browser = app.client();
    app.sign_in_as(&mut browser, P, &ada).await;
    let (code, verifier) = public_code(&mut browser, P, ES_CLIENT, ES_REDIRECT, "openid").await;
    // The harness's SPA client, with the right verifier and redirect URI.
    let response = redeem_public(
        &mut browser,
        P,
        TestApp::PUBLIC_CLIENT,
        ES_REDIRECT,
        &code,
        &verifier,
    )
    .await;
    assert_oauth_error(&response, 400, "invalid_grant");

    // A redirect URI other than the one the code was issued for.
    let (code, verifier) = public_code(&mut browser, P, ES_CLIENT, ES_REDIRECT, "openid").await;
    let response = redeem_public(
        &mut browser,
        P,
        ES_CLIENT,
        "https://es.example.com/cb/",
        &code,
        &verifier,
    )
    .await;
    assert_oauth_error(&response, 400, "invalid_grant");

    // A code of the staff issuer means nothing to the platform issuer.
    let staff = user(&app, Issuer::Staff, "ops@example.com").await;
    let mut staff_browser = app.client();
    let session = app
        .sign_in_as(&mut staff_browser, Issuer::Staff, &staff)
        .await;
    app.add_session_factor(Issuer::Staff, &session, FactorKind::Totp)
        .await;
    let (code, verifier) = public_code(
        &mut staff_browser,
        Issuer::Staff,
        TestApp::STAFF_CLIENT,
        TestApp::STAFF_REDIRECT,
        "openid",
    )
    .await;
    let response = redeem_public(
        &mut staff_browser,
        P,
        TestApp::STAFF_CLIENT,
        TestApp::STAFF_REDIRECT,
        &code,
        &verifier,
    )
    .await;
    assert_oauth_error(&response, 401, "invalid_client");
}

#[tokio::test]
async fn truncated_or_altered_token_is_refused() {
    let app = app().await;
    let ada = user(&app, P, "ada@example.com").await;
    let mut browser = app.client();
    app.sign_in_as(&mut browser, P, &ada).await;
    let (code, verifier) = public_code(
        &mut browser,
        P,
        TestApp::PUBLIC_CLIENT,
        TestApp::PUBLIC_REDIRECT,
        "openid offline_access",
    )
    .await;
    for altered in [
        code[..code.len() - 1].to_owned(),
        format!("{code}A"),
        code.to_uppercase(),
    ] {
        let response = redeem_public(
            &mut browser,
            P,
            TestApp::PUBLIC_CLIENT,
            TestApp::PUBLIC_REDIRECT,
            &altered,
            &verifier,
        )
        .await;
        assert_oauth_error(&response, 400, "invalid_grant");
    }
    // The real code still works: the altered ones touched nothing.
    let body = redeem_public(
        &mut browser,
        P,
        TestApp::PUBLIC_CLIENT,
        TestApp::PUBLIC_REDIRECT,
        &code,
        &verifier,
    )
    .await
    .json();
    let refresh = body["refresh_token"].as_str().unwrap();
    let truncated = &refresh[..refresh.len() - 1];
    let response = refresh_public(&mut browser, P, TestApp::PUBLIC_CLIENT, truncated, None).await;
    assert_oauth_error(&response, 400, "invalid_grant");
    let response = refresh_public(&mut browser, P, TestApp::PUBLIC_CLIENT, refresh, None).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());

    // An access token whose payload was edited no longer verifies.
    let access = body["access_token"].as_str().unwrap();
    let mut parts: Vec<String> = access.split('.').map(str::to_owned).collect();
    parts[1] = parts[1].replacen('e', "f", 1);
    let forged = parts.join(".");
    let response = browser
        .request(
            http::Request::get("/oauth/userinfo")
                .header("authorization", format!("Bearer {forged}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn bad_redirect_gets_an_error_page() {
    let app = app().await;
    let mut browser = app.client();
    let (_, challenge) = pkce_pair();
    for (client, redirect) in [
        (TestApp::PUBLIC_CLIENT, "https://evil.example.com/callback"),
        (TestApp::PUBLIC_CLIENT, "http://127.0.0.1:9000/callback/"),
        (TestApp::PUBLIC_CLIENT, "http://127.0.0.1:9000/Callback"),
        (
            TestApp::SECRET_CLIENT,
            "https://rp.example.com/callback?x=1",
        ),
        (TestApp::SECRET_CLIENT, "https://RP.example.com/callback"),
        ("unknown-client", TestApp::SECRET_REDIRECT),
        // The client of another issuer.
        (TestApp::STAFF_CLIENT, TestApp::STAFF_REDIRECT),
        // A client_credentials client has no code flow.
        (TestApp::JWT_CLIENT, TestApp::SECRET_REDIRECT),
    ] {
        let request = AuthorizeRequest::new(P, client, redirect).challenge(&challenge);
        let response = authorize(&mut browser, &request).await;
        assert_eq!(
            response.status,
            StatusCode::BAD_REQUEST,
            "{client} {redirect}"
        );
        assert!(response.location().is_none(), "never a redirect");
        let html = response.text();
        assert!(html.contains("<!doctype html") || html.contains("<!DOCTYPE html"));
        // The language links keep the query, but only as a local path.
        assert!(!html.contains("href=\"https://evil"));
        assert!(!html.contains("href=\"http://127"));
    }
    // No redirect_uri at all: the page too.
    let response = browser
        .get(&format!(
            "/oauth/authorize?response_type=code&client_id={}&scope=openid",
            TestApp::PUBLIC_CLIENT
        ))
        .await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert!(response.location().is_none());
}

#[tokio::test]
async fn error_page_links_stay_on_weldid() {
    let app = app().await;
    let mut browser = app.client();
    let request = AuthorizeRequest::new(P, "unknown", "https://evil.example.com/cb");
    let html = authorize(&mut browser, &request).await.text();
    for href in html.split("href=\"").skip(1) {
        let target = &href[..href.find('"').unwrap()];
        assert!(
            target.starts_with('/') && !target.starts_with("//"),
            "link off WeldID: {target}"
        );
    }
}

#[tokio::test]
async fn authorize_errors_go_back_to_the_client() {
    let app = app().await;
    let ada = user(&app, P, "ada@example.com").await;
    let mut browser = app.client();
    app.sign_in_as(&mut browser, P, &ada).await;
    let (_, challenge) = pkce_pair();
    let cases: Vec<(Vec<(&str, &str)>, &str)> = vec![
        (vec![("request", "eyJ...")], "request_not_supported"),
        (
            vec![("request_uri", "https://x.example/r")],
            "request_uri_not_supported",
        ),
        (vec![("registration", "{}")], "registration_not_supported"),
        (vec![("response_mode", "fragment")], "invalid_request"),
        (vec![("prompt", "none login")], "invalid_request"),
        (vec![("prompt", "bogus")], "invalid_request"),
        (vec![("max_age", "-1")], "invalid_request"),
        (vec![("id_token_hint", "not.a.token")], "invalid_request"),
    ];
    for (extra, error) in cases {
        let mut request =
            AuthorizeRequest::new(P, TestApp::PUBLIC_CLIENT, TestApp::PUBLIC_REDIRECT)
                .challenge(&challenge);
        for (name, value) in &extra {
            request = request.with(name, value);
        }
        let response = authorize(&mut browser, &request).await;
        assert_eq!(response.status, StatusCode::SEE_OTHER, "{extra:?}");
        assert!(
            response
                .location()
                .unwrap()
                .starts_with(TestApp::PUBLIC_REDIRECT),
            "{extra:?}"
        );
        assert_eq!(
            response.location_param("error").as_deref(),
            Some(error),
            "{extra:?}"
        );
        assert!(response.location_param("error_description").is_some());
        assert_eq!(response.location_param("iss").as_deref(), Some(ISS));
    }

    // response_type other than code.
    let path = AuthorizeRequest::new(P, TestApp::PUBLIC_CLIENT, TestApp::PUBLIC_REDIRECT)
        .challenge(&challenge)
        .path()
        .replace("response_type=code", "response_type=token");
    let response = browser.get(&path).await;
    assert_eq!(
        response.location_param("error").as_deref(),
        Some("unsupported_response_type")
    );

    // Unknown scopes are dropped; none left is invalid_scope.
    let request = AuthorizeRequest::new(P, TestApp::PUBLIC_CLIENT, TestApp::PUBLIC_REDIRECT)
        .scope("admin weldid:users.write")
        .challenge(&challenge);
    let response = authorize(&mut browser, &request).await;
    assert_eq!(
        response.location_param("error").as_deref(),
        Some("invalid_scope")
    );
    let (code, verifier) = public_code(
        &mut browser,
        P,
        TestApp::PUBLIC_CLIENT,
        TestApp::PUBLIC_REDIRECT,
        "openid admin email",
    )
    .await;
    let body = redeem_public(
        &mut browser,
        P,
        TestApp::PUBLIC_CLIENT,
        TestApp::PUBLIC_REDIRECT,
        &code,
        &verifier,
    )
    .await
    .json();
    assert_eq!(body["scope"], "openid email");

    // A parameter sent twice.
    let path = format!(
        "{}&client_id={}",
        AuthorizeRequest::new(P, TestApp::PUBLIC_CLIENT, TestApp::PUBLIC_REDIRECT)
            .challenge(&challenge)
            .path(),
        TestApp::PUBLIC_CLIENT
    );
    let response = browser.get(&path).await;
    assert_eq!(
        response.status,
        StatusCode::BAD_REQUEST,
        "client_id twice: no client"
    );
}

#[tokio::test]
async fn authorize_by_post_works_like_get() {
    let app = app().await;
    let ada = user(&app, P, "ada@example.com").await;
    let mut browser = app.client();
    app.sign_in_as(&mut browser, P, &ada).await;
    let (_, challenge) = pkce_pair();
    let response = browser
        .post_form_raw(
            "/oauth/authorize",
            &[
                ("response_type", "code"),
                ("client_id", TestApp::PUBLIC_CLIENT),
                ("redirect_uri", TestApp::PUBLIC_REDIRECT),
                ("scope", "openid"),
                ("state", "posted"),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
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
    assert!(response.location_param("code").is_some());
    assert_eq!(response.location_param("state").as_deref(), Some("posted"));
}

#[tokio::test]
async fn sign_in_is_asked_for_when_needed() {
    let app = app().await;
    let ada = user(&app, P, "ada@example.com").await;
    let (_, challenge) = pkce_pair();
    let request = |extra: &[(&'static str, &str)]| {
        let mut request =
            AuthorizeRequest::new(P, TestApp::PUBLIC_CLIENT, TestApp::PUBLIC_REDIRECT)
                .challenge(&challenge);
        for (name, value) in extra {
            request = request.with(name, value);
        }
        request
    };

    // Nobody signed in: the sign-in page, keeping the auth request.
    let mut browser = app.client();
    let response = authorize(&mut browser, &request(&[("login_hint", "ada@example.com")])).await;
    assert_eq!(response.status, StatusCode::SEE_OTHER);
    let location = response.location().unwrap();
    assert!(location.starts_with("/login?ar=ar_"), "{location}");
    assert!(
        browser.cookie(P.session_cookie()).is_some(),
        "a session now"
    );

    // prompt=create: the sign-up page.
    let response = authorize(&mut browser, &request(&[("prompt", "create")])).await;
    assert!(response.location().unwrap().starts_with("/signup?ar=ar_"));

    // prompt=none: login_required, no session created.
    let mut fresh = app.client();
    let response = authorize(&mut fresh, &request(&[("prompt", "none")])).await;
    assert_eq!(response.status, StatusCode::SEE_OTHER);
    assert_eq!(
        response.location_param("error").as_deref(),
        Some("login_required")
    );
    assert_eq!(response.location_param("state").as_deref(), Some("st-123"));
    assert_eq!(response.location_param("iss").as_deref(), Some(ISS));
    assert!(fresh.cookie(P.session_cookie()).is_none());

    // Signed in: prompt=none gets the code at once.
    app.sign_in_as(&mut browser, P, &ada).await;
    app.advance(Duration::minutes(10));
    let response = authorize(&mut browser, &request(&[("prompt", "none")])).await;
    assert!(
        response.location_param("code").is_some(),
        "{:?}",
        response.location()
    );

    // prompt=login: a factor proven after the request, so sign in again.
    let response = authorize(&mut browser, &request(&[("prompt", "login")])).await;
    assert!(response.location().unwrap().starts_with("/login?ar="));
    // max_age: the sign-in was ten minutes ago.
    let response = authorize(&mut browser, &request(&[("max_age", "60")])).await;
    assert!(response.location().unwrap().starts_with("/login?ar="));
    let response = authorize(
        &mut browser,
        &request(&[("max_age", "60"), ("prompt", "none")]),
    )
    .await;
    assert_eq!(
        response.location_param("error").as_deref(),
        Some("login_required")
    );
    let response = authorize(&mut browser, &request(&[("max_age", "3600")])).await;
    assert!(response.location_param("code").is_some());
}

#[tokio::test]
async fn acr_values_mfa_needs_a_second_factor() {
    let app = app().await;
    let ada = user(&app, P, "ada@example.com").await;
    let mut browser = app.client();
    let session = app.sign_in_as(&mut browser, P, &ada).await;
    let (verifier, challenge) = pkce_pair();
    let request = |extra: Option<(&'static str, &'static str)>| {
        let mut request =
            AuthorizeRequest::new(P, TestApp::PUBLIC_CLIENT, TestApp::PUBLIC_REDIRECT)
                .scope("openid")
                .challenge(&challenge)
                .with("acr_values", "mfa");
        if let Some((name, value)) = extra {
            request = request.with(name, value);
        }
        request
    };
    let response = authorize(&mut browser, &request(None)).await;
    assert!(
        response.location().unwrap().starts_with("/mfa?ar="),
        "{:?}",
        response.location()
    );
    let response = authorize(&mut browser, &request(Some(("prompt", "none")))).await;
    assert_eq!(
        response.location_param("error").as_deref(),
        Some("interaction_required")
    );

    app.add_session_factor(P, &session, FactorKind::Totp).await;
    let code = code_for(&mut browser, &request(None), ISS).await;
    let body = redeem_public(
        &mut browser,
        P,
        TestApp::PUBLIC_CLIENT,
        TestApp::PUBLIC_REDIRECT,
        &code,
        &verifier,
    )
    .await
    .json();
    let (_, id) = verify_with_jwks(
        &mut browser,
        P,
        body["id_token"].as_str().unwrap(),
        TestApp::PUBLIC_CLIENT,
    )
    .await;
    assert_eq!(id["acr"], "mfa");
    let amr: Vec<&str> = id["amr"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(amr.contains(&"mfa") && amr.contains(&"otp") && amr.contains(&"pwd"));
}

#[tokio::test]
async fn removed_client_cannot_redeem_or_refresh() {
    let app = app().await;
    let ada = user(&app, P, "ada@example.com").await;
    let mut browser = app.client();
    app.sign_in_as(&mut browser, P, &ada).await;
    let (code, verifier) = public_code(
        &mut browser,
        P,
        ES_CLIENT,
        ES_REDIRECT,
        "openid offline_access",
    )
    .await;
    let (other_code, other_verifier) = public_code(
        &mut browser,
        P,
        ES_CLIENT,
        ES_REDIRECT,
        "openid offline_access",
    )
    .await;
    let body = redeem_public(&mut browser, P, ES_CLIENT, ES_REDIRECT, &code, &verifier)
        .await
        .json();
    let refresh = body["refresh_token"].as_str().unwrap();

    // The operator removes the client from weldid.toml and restarts.
    let mut after = TestApp::client_for(app_without_client(&app, ES_CLIENT));
    let response = redeem_public(
        &mut after,
        P,
        ES_CLIENT,
        ES_REDIRECT,
        &other_code,
        &other_verifier,
    )
    .await;
    assert_oauth_error(&response, 401, "invalid_client");
    let response = refresh_public(&mut after, P, ES_CLIENT, refresh, None).await;
    assert_oauth_error(&response, 401, "invalid_client");
}

#[tokio::test]
async fn a_client_may_hide_the_sign_up_link() {
    let app = app().await;
    let (_, challenge) = pkce_pair();
    let mut browser = app.client();

    let request = AuthorizeRequest::new(P, TestApp::PUBLIC_CLIENT, TestApp::PUBLIC_REDIRECT)
        .challenge(&challenge);
    let login = authorize(&mut browser, &request).await;
    let page = browser.get(login.location().unwrap()).await;
    assert!(page.text().contains("/signup?ar="), "{}", page.text());

    let request = AuthorizeRequest::new(P, ES_CLIENT, ES_REDIRECT).challenge(&challenge);
    let login = authorize(&mut browser, &request).await;
    let page = browser.get(login.location().unwrap()).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(!page.text().contains("/signup"), "{}", page.text());

    // Only the link goes: prompt=create still opens the sign-up page.
    let create = authorize(&mut browser, &request.with("prompt", "create")).await;
    let location = create.location().unwrap();
    assert!(location.starts_with("/signup?ar=ar_"), "{location}");
    assert_eq!(browser.get(location).await.status, StatusCode::OK);
}
