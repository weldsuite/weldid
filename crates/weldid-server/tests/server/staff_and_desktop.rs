//! Phase 4's other clients: the staff issuer's tokens and the platform's
//! never stand in for each other (rule 13), and the desktop app's loopback
//! redirect takes any port and nothing else (RFC 8252 7.3, rule 9).

use http::StatusCode;
use weldid_server::testing::{TestApp, pkce_pair};
use weldid_server::tokens::{TokenError, verify_access_token};

use crate::consent_support::{DESKTOP, DESKTOP_REDIRECT, P, S, app, tokens};
use crate::oidc_support::{AuthorizeRequest, authorize, code_for};

#[tokio::test]
async fn staff_and_platform_tokens_are_refused_by_each_other() {
    let app = app().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let grace = app
        .create_user(S, "grace@example.com", TestApp::PASSWORD)
        .await;
    let platform = app
        .mint_access_token(P, TestApp::PUBLIC_CLIENT, ada.id.as_str(), "openid email")
        .await;
    let staff = app
        .mint_access_token(S, TestApp::STAFF_CLIENT, grace.id.as_str(), "openid email")
        .await;
    assert!(verify_access_token(&app.state, P, &platform).await.is_ok());
    assert!(verify_access_token(&app.state, S, &staff).await.is_ok());
    for (issuer, token) in [(S, &platform), (P, &staff)] {
        assert!(
            matches!(
                verify_access_token(&app.state, issuer, token).await,
                Err(TokenError::Invalid(_))
            ),
            "{issuer}"
        );
    }
    let mut client = app.client();
    for (prefix, token) in [("/staff", &platform), ("", &staff)] {
        let response = client
            .request(
                http::Request::builder()
                    .uri(format!("{prefix}/oauth/userinfo"))
                    .header("authorization", format!("Bearer {token}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(response.status, StatusCode::UNAUTHORIZED, "{prefix}");
    }
    // The admin API (platform) refuses a staff token.
    let response = client
        .request(
            http::Request::builder()
                .uri("/admin/v1/events")
                .header("authorization", format!("Bearer {staff}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);

    // An ID token of one issuer is no hint at the other.
    let mut browser = app.client();
    let (verifier, challenge) = pkce_pair();
    let request = AuthorizeRequest::new(S, TestApp::STAFF_CLIENT, TestApp::STAFF_REDIRECT)
        .scope("openid")
        .challenge(&challenge);
    // Staff needs a second factor: a session with one proven.
    let session = app.sign_in_as(&mut browser, S, &grace).await;
    app.add_session_factor(S, &session, weldid_core::factor::FactorKind::Totp)
        .await;
    let code = code_for(&mut browser, &request, &S.url(TestApp::PUBLIC_URL)).await;
    let body = crate::oidc_support::redeem_public(
        &mut browser,
        S,
        TestApp::STAFF_CLIENT,
        TestApp::STAFF_REDIRECT,
        &code,
        &verifier,
    )
    .await
    .json();
    let id_token = body["id_token"].as_str().unwrap();
    let mut platform_browser = app.client();
    app.sign_in_as(&mut platform_browser, P, &ada).await;
    let (_, challenge) = pkce_pair();
    let request = AuthorizeRequest::new(P, TestApp::PUBLIC_CLIENT, TestApp::PUBLIC_REDIRECT)
        .scope("openid")
        .challenge(&challenge)
        .with("id_token_hint", id_token);
    let response = authorize(&mut platform_browser, &request).await;
    assert_eq!(
        response.location_param("error").as_deref(),
        Some("invalid_request")
    );
}

#[tokio::test]
async fn the_desktop_loopback_redirect_takes_any_port_and_nothing_else() {
    let app = app().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut browser = app.client();
    app.sign_in_as(&mut browser, P, &ada).await;
    let issuer_url = P.url(TestApp::PUBLIC_URL);
    // Any port, the registered one (none) included; first-party: no consent.
    for redirect in [
        DESKTOP_REDIRECT,
        "http://127.0.0.1:49152/callback",
        "http://127.0.0.1:1/callback",
        "http://127.0.0.1:65535/callback",
    ] {
        let (verifier, challenge) = pkce_pair();
        let request = AuthorizeRequest::new(P, DESKTOP, redirect)
            .scope("openid profile email offline_access")
            .challenge(&challenge);
        let code = code_for(&mut browser, &request, &issuer_url).await;
        // The code is bound to the exact redirect URI it was issued for.
        let body = tokens(&mut browser, DESKTOP, redirect, &code, &verifier).await;
        assert!(body["refresh_token"].is_string(), "{redirect}");
    }
    // Another path, host, scheme or a bad port: the error page, never a
    // redirect. `localhost` is another host than `127.0.0.1` (RFC 8252 8.3
    // prefers the IP literal; WeldID matches the registered host exactly).
    for redirect in [
        "http://127.0.0.1:49152/callback/",
        "http://127.0.0.1:49152/other",
        "http://127.0.0.1:49152/callback?x=1",
        "http://localhost:49152/callback",
        "http://[::1]:49152/callback",
        "http://127.0.0.2:49152/callback",
        "https://127.0.0.1:49152/callback",
        "http://127.0.0.1:0/callback",
        "http://127.0.0.1:65536/callback",
        "http://127.0.0.1:049152/callback",
        "http://127.0.0.1@evil.example:49152/callback",
    ] {
        let (_, challenge) = pkce_pair();
        let request = AuthorizeRequest::new(P, DESKTOP, redirect)
            .scope("openid")
            .challenge(&challenge);
        let response = authorize(&mut browser, &request).await;
        assert_eq!(response.status, StatusCode::BAD_REQUEST, "{redirect}");
        assert!(response.location().is_none(), "{redirect}");
    }
    // PKCE is required of the desktop app, like every public client.
    let request = AuthorizeRequest::new(P, DESKTOP, DESKTOP_REDIRECT).scope("openid");
    let response = authorize(&mut browser, &request).await;
    assert_eq!(
        response.location_param("error").as_deref(),
        Some("invalid_request")
    );
}
