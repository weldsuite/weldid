//! The `refresh_token` grant (rules 2, 8 and 16): rotation, reuse and its
//! grace window, scopes, and the user and session checked again.

use http::StatusCode;
use time::Duration;
use weldid_core::factor::FactorKind;
use weldid_server::testing::{TestApp, TestClient};
use weldid_store::users::UserStatus;

use crate::oidc_support::{
    ES_CLIENT, P, app, assert_oauth_error, payload, public_code, redeem_public, refresh_public,
    user,
};

/// A signed-in browser and a refresh token of the harness's SPA client.
async fn signed_in_with_refresh(app: &TestApp, email: &str) -> (TestClient, String) {
    let ada = user(app, P, email).await;
    let mut browser = app.client();
    app.sign_in_as(&mut browser, P, &ada).await;
    let (code, verifier) = public_code(
        &mut browser,
        P,
        TestApp::PUBLIC_CLIENT,
        TestApp::PUBLIC_REDIRECT,
        "openid email offline_access",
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
    let refresh = body["refresh_token"].as_str().unwrap().to_owned();
    (browser, refresh)
}

async fn refresh(browser: &mut TestClient, token: &str) -> crate::oidc_support::RefreshOutcome {
    let response = refresh_public(browser, P, TestApp::PUBLIC_CLIENT, token, None).await;
    crate::oidc_support::RefreshOutcome::from(response)
}

#[tokio::test]
async fn refresh_rotates_and_keeps_the_sign_in() {
    let app = app().await;
    let (mut browser, first) = signed_in_with_refresh(&app, "ada@example.com").await;
    let original = app.now();
    app.advance(Duration::minutes(5));
    let response = refresh_public(&mut browser, P, TestApp::PUBLIC_CLIENT, &first, None).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    assert_eq!(response.header("cache-control"), Some("no-store"));
    let body = response.json();
    let second = body["refresh_token"].as_str().unwrap();
    assert_ne!(second, first);
    assert_eq!(body["scope"], "openid email offline_access");
    // OIDC Core 12.2: the original sign-in, a new iat, no nonce.
    let id = payload(body["id_token"].as_str().unwrap());
    assert_eq!(id["auth_time"], original.unix_timestamp());
    assert_eq!(id["iat"], app.now().unix_timestamp());
    assert!(id.get("nonce").is_none());
    let access = payload(body["access_token"].as_str().unwrap());
    assert_eq!(access["auth_time"], original.unix_timestamp());

    // The successor works; the rotated token, after the grace window, is
    // reuse: the whole family goes, the successor included.
    app.advance(Duration::seconds(11));
    assert!(
        refresh(&mut browser, &first)
            .await
            .is_error("invalid_grant")
    );
    assert!(
        refresh(&mut browser, second)
            .await
            .is_error("invalid_grant")
    );
}

#[tokio::test]
async fn refresh_reused_within_the_grace_window_rotates_again() {
    let app = app().await;
    let (mut browser, first) = signed_in_with_refresh(&app, "ada@example.com").await;
    // Two tabs refresh with the same token at the same moment.
    let tab_a = refresh(&mut browser, &first).await.token();
    app.advance(Duration::seconds(9));
    let tab_b = refresh(&mut browser, &first).await.token();
    assert_ne!(tab_a, tab_b);
    // Both tabs carry on.
    let tab_a = refresh(&mut browser, &tab_a).await.token();
    let _ = refresh(&mut browser, &tab_b).await.token();
    let _ = refresh(&mut browser, &tab_a).await.token();

    let events = app
        .store()
        .find_user_by_email(P, "ada@example.com")
        .await
        .unwrap()
        .unwrap();
    let events = app
        .store()
        .list_audit_events_for_user(P, &events.id, 50)
        .await
        .unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|event| event.kind == "refresh.reuse_within_grace")
            .count(),
        1
    );
}

#[tokio::test]
async fn refresh_reused_outside_the_grace_window_revokes_the_family() {
    let app = app().await;
    let (mut browser, first) = signed_in_with_refresh(&app, "ada@example.com").await;
    let second = refresh(&mut browser, &first).await.token();
    app.advance(Duration::seconds(10));
    assert!(
        refresh(&mut browser, &first)
            .await
            .is_error("invalid_grant")
    );
    assert!(
        refresh(&mut browser, &second)
            .await
            .is_error("invalid_grant")
    );

    // With the grace window off, even an immediate replay is reuse.
    let toml = crate::oidc_support::toml().replace(
        "[mail]",
        "[tokens]\nrefresh_reuse_grace_seconds = 0\n\n[mail]",
    );
    let app = TestApp::with_toml(&toml).await;
    let (mut browser, first) = signed_in_with_refresh(&app, "bob@example.com").await;
    let second = refresh(&mut browser, &first).await.token();
    assert!(
        refresh(&mut browser, &first)
            .await
            .is_error("invalid_grant")
    );
    assert!(
        refresh(&mut browser, &second)
            .await
            .is_error("invalid_grant")
    );
}

#[tokio::test]
async fn refresh_may_narrow_the_scope_never_widen_it() {
    let app = app().await;
    let (mut browser, first) = signed_in_with_refresh(&app, "ada@example.com").await;
    for wider in [
        "openid email profile",
        "admin",
        "openid offline_access weldid:users.read",
    ] {
        let response =
            refresh_public(&mut browser, P, TestApp::PUBLIC_CLIENT, &first, Some(wider)).await;
        assert_oauth_error(&response, 400, "invalid_scope");
    }
    // The refused requests changed nothing.
    let response = refresh_public(
        &mut browser,
        P,
        TestApp::PUBLIC_CLIENT,
        &first,
        Some("email"),
    )
    .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    let body = response.json();
    assert_eq!(body["scope"], "email");
    assert!(body.get("id_token").is_none(), "no openid, no ID token");
    // The new refresh token keeps the full grant (RFC 6749 section 6).
    let next = body["refresh_token"].as_str().unwrap();
    let response = refresh_public(&mut browser, P, TestApp::PUBLIC_CLIENT, next, None).await;
    assert_eq!(response.json()["scope"], "openid email offline_access");
}

#[tokio::test]
async fn refresh_by_another_client_is_refused() {
    let app = app().await;
    let (mut browser, first) = signed_in_with_refresh(&app, "ada@example.com").await;
    let response = refresh_public(&mut browser, P, ES_CLIENT, &first, None).await;
    assert_oauth_error(&response, 400, "invalid_grant");
    // A confidential client with its secret fares no better.
    let response = crate::oidc_support::token_request(
        &mut browser,
        P,
        &[("grant_type", "refresh_token"), ("refresh_token", &first)],
        &[(
            "authorization",
            &TestApp::basic_auth(TestApp::SECRET_CLIENT, TestApp::SECRET_CLIENT_SECRET),
        )],
    )
    .await;
    assert_oauth_error(&response, 400, "invalid_grant");
    // And the token's own client still can: nothing was revoked.
    assert!(refresh(&mut browser, &first).await.is_ok());
}

#[tokio::test]
async fn refresh_after_logout_fails() {
    let app = app().await;
    let (mut browser, first) = signed_in_with_refresh(&app, "ada@example.com").await;
    // RP-initiated logout, confirmed (no hint).
    let page = browser
        .get(&format!(
            "/oauth/logout?client_id={}&post_logout_redirect_uri={}",
            TestApp::PUBLIC_CLIENT,
            TestApp::PUBLIC_POST_LOGOUT
        ))
        .await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text());
    let csrf = page.form_field("csrf").unwrap();
    let response = browser
        .post_form_raw(
            "/oauth/logout",
            &[
                ("csrf", &csrf),
                ("confirm", "1"),
                ("client_id", TestApp::PUBLIC_CLIENT),
                ("post_logout_redirect_uri", TestApp::PUBLIC_POST_LOGOUT),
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
    assert!(
        refresh(&mut browser, &first)
            .await
            .is_error("invalid_grant")
    );
}

#[tokio::test]
async fn deleted_user_cannot_refresh() {
    let app = app().await;
    let (mut browser, first) = signed_in_with_refresh(&app, "ada@example.com").await;
    let ada = app
        .store()
        .find_user_by_email(P, "ada@example.com")
        .await
        .unwrap()
        .unwrap();
    // Disabled: refused, and the family is revoked for good.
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
    assert!(
        refresh(&mut browser, &first)
            .await
            .is_error("invalid_grant")
    );
    app.store()
        .set_user_status(
            app.store().pool(),
            P,
            &ada.id,
            UserStatus::Active,
            app.now(),
        )
        .await
        .unwrap();
    app.advance(Duration::minutes(1));
    assert!(
        refresh(&mut browser, &first)
            .await
            .is_error("invalid_grant")
    );

    // Deleted.
    let (mut browser, token) = signed_in_with_refresh(&app, "bob@example.com").await;
    let bob = app
        .store()
        .find_user_by_email(P, "bob@example.com")
        .await
        .unwrap()
        .unwrap();
    app.store()
        .soft_delete_user(app.store().pool(), P, &bob.id, app.now())
        .await
        .unwrap();
    assert!(
        refresh(&mut browser, &token)
            .await
            .is_error("invalid_grant")
    );
}

#[tokio::test]
async fn refresh_reruns_the_assessment() {
    // The staff issuer requires MFA: a session that had it keeps refreshing;
    // once the second factor is gone from the session (a new sign-in with
    // the password only), the old family stops.
    let app = app().await;
    let ops = user(&app, crate::oidc_support::S, "ops@example.com").await;
    let mut browser = app.client();
    let session = app
        .sign_in_as(&mut browser, crate::oidc_support::S, &ops)
        .await;
    app.add_session_factor(crate::oidc_support::S, &session, FactorKind::Totp)
        .await;
    let (code, verifier) = public_code(
        &mut browser,
        crate::oidc_support::S,
        TestApp::STAFF_CLIENT,
        TestApp::STAFF_REDIRECT,
        "openid offline_access",
    )
    .await;
    let body = redeem_public(
        &mut browser,
        crate::oidc_support::S,
        TestApp::STAFF_CLIENT,
        TestApp::STAFF_REDIRECT,
        &code,
        &verifier,
    )
    .await
    .json();
    let token = body["refresh_token"].as_str().unwrap().to_owned();
    let response = refresh_public(
        &mut browser,
        crate::oidc_support::S,
        TestApp::STAFF_CLIENT,
        &token,
        None,
    )
    .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    let next = response.json()["refresh_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // The same user signs in again in that session with a password only:
    // the session's factors are now [pwd], which staff policy refuses.
    app.store()
        .bind_session_user_and_rotate(
            app.store().pool(),
            crate::oidc_support::S,
            &session.id,
            &weldid_store::sessions::SessionBinding {
                user_id: ops.id.clone(),
                new_token_hash: weldid_core::crypto::hash_token("x"),
                new_csrf_token: "y".to_owned(),
                factor: weldid_core::factor::ProvenFactor {
                    kind: FactorKind::Password,
                    at: app.now(),
                },
                idle_expires_at: app.now() + Duration::days(7),
                absolute_expires_at: app.now() + Duration::days(30),
            },
            app.now(),
        )
        .await
        .unwrap()
        .unwrap();
    let response = refresh_public(
        &mut browser,
        crate::oidc_support::S,
        TestApp::STAFF_CLIENT,
        &next,
        None,
    )
    .await;
    assert_oauth_error(&response, 400, "invalid_grant");
}

#[tokio::test]
async fn a_refresh_keeps_the_session_alive() {
    let app = app().await;
    let (mut browser, mut token) = signed_in_with_refresh(&app, "ada@example.com").await;
    // Eight days of refreshing every day: past the 7-day idle expiry of a
    // session nobody touched, still within its 30-day absolute expiry.
    for _ in 0..8 {
        app.advance(Duration::days(1));
        token = refresh(&mut browser, &token).await.token();
    }
}
