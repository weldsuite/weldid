//! The `refresh_token` grant (rules 2, 8 and 16): rotation, reuse and its
//! grace window, a retry after a lost reply, scopes, the user and session checked again, and a native
//! app whose own refresh lifetimes outlive the browser session's expiry.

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

/// How many audit events of `kind` the user has.
async fn audited(app: &TestApp, email: &str, kind: &str) -> usize {
    let user = app
        .store()
        .find_user_by_email(P, email)
        .await
        .unwrap()
        .unwrap();
    app.store()
        .list_audit_events_for_user(P, &user.id, 50)
        .await
        .unwrap()
        .iter()
        .filter(|event| event.kind == kind)
        .count()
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
    // reuse: the whole family goes, the successor's successor included.
    let third = refresh(&mut browser, second).await.token();
    app.advance(Duration::seconds(11));
    assert!(
        refresh(&mut browser, &first)
            .await
            .is_error("invalid_grant")
    );
    assert!(
        refresh(&mut browser, &third)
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

    assert_eq!(
        audited(&app, "ada@example.com", "refresh.reuse_within_grace").await,
        1
    );
}

#[tokio::test]
async fn refresh_reused_outside_the_grace_window_revokes_the_family() {
    // Without the retry after a lost reply, the grace window is all there is.
    let toml = crate::oidc_support::toml().replace(
        "[mail]",
        "[tokens]\nrefresh_lost_reply_minutes = 0\n\n[mail]",
    );
    let app = TestApp::with_toml(&toml).await;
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

    // With the grace window off too, even an immediate replay is reuse.
    let toml = toml.replace(
        "refresh_lost_reply_minutes = 0",
        "refresh_lost_reply_minutes = 0\nrefresh_reuse_grace_seconds = 0",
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
async fn a_retry_after_a_lost_reply_keeps_the_sign_in() {
    let app = app().await;
    let (mut browser, first) = signed_in_with_refresh(&app, "ada@example.com").await;
    // The token is rotated, but the reply never reaches the app: it gives
    // up after its own timeout and tries again with the only token it has.
    let _lost = refresh(&mut browser, &first).await.token();
    app.advance(Duration::seconds(30));
    let retried = refresh(&mut browser, &first).await.token();
    // The app carries on with what the retry gave it.
    app.advance(Duration::minutes(10));
    let next = refresh(&mut browser, &retried).await.token();
    app.advance(Duration::minutes(10));
    let next = refresh(&mut browser, &next).await.token();
    assert_eq!(
        audited(&app, "ada@example.com", "refresh.lost_reply_retry").await,
        1
    );

    // A bad connection loses two replies in a row, and the family keeps its
    // grace window for two tabs afterwards.
    let _lost = refresh(&mut browser, &next).await.token();
    app.advance(Duration::seconds(30));
    let _lost = refresh(&mut browser, &next).await.token();
    app.advance(Duration::seconds(30));
    let retried = refresh(&mut browser, &next).await.token();
    let tab_a = refresh(&mut browser, &retried).await.token();
    let tab_b = refresh(&mut browser, &retried).await.token();
    let _ = refresh(&mut browser, &tab_a).await.token();
    let _ = refresh(&mut browser, &tab_b).await.token();
    assert_eq!(audited(&app, "ada@example.com", "refresh_reused").await, 0);
}

#[tokio::test]
async fn reuse_after_the_successor_was_used_revokes_the_family() {
    let app = app().await;
    let (mut browser, first) = signed_in_with_refresh(&app, "ada@example.com").await;
    let second = refresh(&mut browser, &first).await.token();
    // The app has the reply: it uses the successor. A copy of the old token
    // is a copy, well within the time a lost reply gets.
    app.advance(Duration::seconds(15));
    let third = refresh(&mut browser, &second).await.token();
    app.advance(Duration::seconds(15));
    assert!(
        refresh(&mut browser, &first)
            .await
            .is_error("invalid_grant")
    );
    assert!(
        refresh(&mut browser, &third)
            .await
            .is_error("invalid_grant")
    );
    assert_eq!(
        audited(&app, "ada@example.com", "refresh.lost_reply_retry").await,
        0
    );
}

#[tokio::test]
async fn a_superseded_token_is_reuse_and_ends_the_retry_too() {
    let app = app().await;
    let (mut browser, first) = signed_in_with_refresh(&app, "ada@example.com").await;
    // The reply did arrive, and the app keeps the successor for its next
    // refresh. Meanwhile a thief presents a copy of the old token, and even
    // refreshes once more with what it gets.
    let second = refresh(&mut browser, &first).await.token();
    app.advance(Duration::seconds(30));
    let stolen = refresh(&mut browser, &first).await.token();
    let stolen = refresh(&mut browser, &stolen).await.token();
    // The app's next refresh shows it: both are out.
    app.advance(Duration::minutes(10));
    assert!(
        refresh(&mut browser, &second)
            .await
            .is_error("invalid_grant")
    );
    assert_eq!(audited(&app, "ada@example.com", "refresh_reused").await, 1);
    assert!(
        refresh(&mut browser, &stolen)
            .await
            .is_error("invalid_grant")
    );
}

#[tokio::test]
async fn a_lost_reply_retry_has_a_time_limit() {
    let app = app().await;
    let (mut browser, first) = signed_in_with_refresh(&app, "ada@example.com").await;
    let _lost = refresh(&mut browser, &first).await.token();
    app.advance(Duration::seconds(10 * 60 - 1));
    let retried = refresh(&mut browser, &first).await.token();
    // Ten minutes after the first rotation; the retry in between did not
    // extend it.
    app.advance(Duration::seconds(1));
    assert!(
        refresh(&mut browser, &first)
            .await
            .is_error("invalid_grant")
    );
    assert!(
        refresh(&mut browser, &retried)
            .await
            .is_error("invalid_grant")
    );
}

#[tokio::test]
async fn a_lost_reply_retry_is_for_the_same_client_only() {
    let app = app().await;
    let (mut browser, first) = signed_in_with_refresh(&app, "ada@example.com").await;
    let _lost = refresh(&mut browser, &first).await.token();
    app.advance(Duration::seconds(30));
    let response = refresh_public(&mut browser, P, ES_CLIENT, &first, None).await;
    assert_oauth_error(&response, 400, "invalid_grant");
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
    // Neither changed anything: the token's own client still can.
    assert!(refresh(&mut browser, &first).await.is_ok());
}

#[tokio::test]
async fn a_lost_reply_retry_needs_the_sign_in_still() {
    let app = TestApp::with_toml(&native_toml()).await;
    let NativeSignIn {
        mut browser,
        session,
        native,
        spa,
    } = native_sign_in(&app, "ada@example.com").await;
    let _lost = refresh_native(&mut browser, &native).await.token();
    let _lost = refresh(&mut browser, &spa).await.token();
    // Signed out before the retry: neither app gets back in.
    assert!(
        app.store()
            .revoke_session(app.store().pool(), P, &session.id, app.now())
            .await
            .unwrap()
    );
    app.advance(Duration::seconds(30));
    assert!(
        refresh_native(&mut browser, &native)
            .await
            .is_error("invalid_grant")
    );
    assert!(refresh(&mut browser, &spa).await.is_error("invalid_grant"));

    // Disabled before the retry: the assessment runs on it like on any
    // refresh, and ends the family for good.
    let (mut browser, first) = signed_in_with_refresh(&app, "bob@example.com").await;
    let bob = app
        .store()
        .find_user_by_email(P, "bob@example.com")
        .await
        .unwrap()
        .unwrap();
    let _lost = refresh(&mut browser, &first).await.token();
    app.advance(Duration::seconds(30));
    for status in [UserStatus::Disabled, UserStatus::Active] {
        app.store()
            .set_user_status(app.store().pool(), P, &bob.id, status, app.now())
            .await
            .unwrap();
        assert!(
            refresh(&mut browser, &first)
                .await
                .is_error("invalid_grant")
        );
    }
    assert_eq!(audited(&app, "bob@example.com", "refresh_refused").await, 1);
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

/// A native app with its own refresh lifetimes: 90 days idle, a year at
/// most. Its tokens outlive the browser session's 7/30 days.
const NATIVE_CLIENT: &str = "test-native";
const NATIVE_REDIRECT: &str = "com.example.native://sso-callback";

fn native_toml() -> String {
    format!(
        r#"{base}
[[clients]]
issuer = "platform"
id = "{NATIVE_CLIENT}"
kind = "public"
redirect_uris = ["{NATIVE_REDIRECT}"]
grant_types = ["authorization_code", "refresh_token"]
scopes = ["openid", "email", "offline_access"]
first_party = true
refresh_idle_days = 90
refresh_absolute_days = 365
"#,
        base = crate::oidc_support::toml()
    )
}

/// One browser sign-in, and the refresh tokens the native app and the SPA
/// got through it.
struct NativeSignIn {
    browser: TestClient,
    session: weldid_store::sessions::Session,
    native: String,
    spa: String,
}

async fn native_sign_in(app: &TestApp, email: &str) -> NativeSignIn {
    let ada = user(app, P, email).await;
    let mut browser = app.client();
    let session = app.sign_in_as(&mut browser, P, &ada).await;
    let mut tokens = Vec::new();
    for (client, redirect) in [
        (NATIVE_CLIENT, NATIVE_REDIRECT),
        (TestApp::PUBLIC_CLIENT, TestApp::PUBLIC_REDIRECT),
    ] {
        let (code, verifier) = public_code(
            &mut browser,
            P,
            client,
            redirect,
            "openid email offline_access",
        )
        .await;
        let body = redeem_public(&mut browser, P, client, redirect, &code, &verifier)
            .await
            .json();
        tokens.push(body["refresh_token"].as_str().unwrap().to_owned());
    }
    let spa = tokens.pop().unwrap();
    let native = tokens.pop().unwrap();
    NativeSignIn {
        browser,
        session,
        native,
        spa,
    }
}

async fn refresh_native(
    browser: &mut TestClient,
    token: &str,
) -> crate::oidc_support::RefreshOutcome {
    let response = refresh_public(browser, P, NATIVE_CLIENT, token, None).await;
    crate::oidc_support::RefreshOutcome::from(response)
}

#[tokio::test]
async fn a_native_app_outlives_the_browser_session_until_its_own_expiry() {
    let app = TestApp::with_toml(&native_toml()).await;
    let NativeSignIn {
        mut browser,
        session,
        native,
        spa,
    } = native_sign_in(&app, "ada@example.com").await;

    // Eight days without a request: the browser session went idle at day 7.
    // The SPA's sign-in ended with it; the app's didn't.
    app.advance(Duration::days(8));
    assert!(refresh(&mut browser, &spa).await.is_error("invalid_grant"));
    let mut native = refresh_native(&mut browser, &native).await.token();
    // The app's refresh doesn't bring the browser session back, but it is
    // recorded as activity of it (for the account page).
    let stored = app
        .store()
        .find_session(P, &session.id)
        .await
        .unwrap()
        .unwrap();
    assert!(
        app.store()
            .find_active_session(P, &session.id, app.now())
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        stored.last_seen_at.unix_timestamp(),
        app.now().unix_timestamp()
    );

    // Past the browser session's 30-day absolute expiry, refreshing every
    // 60 days (under the 90-day idle expiry): days 68 to 308.
    for _ in 0..5 {
        app.advance(Duration::days(60));
        native = refresh_native(&mut browser, &native).await.token();
    }
    // Day 368: past the app's one year since the sign-in.
    app.advance(Duration::days(60));
    assert!(
        refresh_native(&mut browser, &native)
            .await
            .is_error("invalid_grant")
    );
}

#[tokio::test]
async fn a_native_apps_sign_in_ends_after_90_unused_days() {
    let app = TestApp::with_toml(&native_toml()).await;
    let NativeSignIn {
        mut browser,
        native,
        ..
    } = native_sign_in(&app, "ada@example.com").await;
    app.advance(Duration::days(91));
    assert!(
        refresh_native(&mut browser, &native)
            .await
            .is_error("invalid_grant")
    );
}

#[tokio::test]
async fn signing_the_session_out_still_ends_a_native_apps_sign_in() {
    let app = TestApp::with_toml(&native_toml()).await;
    let NativeSignIn {
        mut browser,
        session,
        native,
        ..
    } = native_sign_in(&app, "ada@example.com").await;
    app.advance(Duration::days(8));
    let native = refresh_native(&mut browser, &native).await.token();
    // Signed out on the account page (or by "sign out everywhere", a
    // password reset, the admin API): the expired session is revoked, and
    // the app's sign-in with it.
    assert!(
        app.store()
            .revoke_session(app.store().pool(), P, &session.id, app.now())
            .await
            .unwrap()
    );
    assert!(
        refresh_native(&mut browser, &native)
            .await
            .is_error("invalid_grant")
    );
}

#[tokio::test]
async fn a_native_apps_refresh_still_reruns_the_assessment() {
    // A disabled user: the app's refresh is refused like any other, the
    // browser session's expiry notwithstanding.
    let app = TestApp::with_toml(&native_toml()).await;
    let NativeSignIn {
        mut browser,
        native,
        ..
    } = native_sign_in(&app, "ada@example.com").await;
    app.advance(Duration::days(8));
    let ada = app
        .store()
        .find_user_by_email(P, "ada@example.com")
        .await
        .unwrap()
        .unwrap();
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
        refresh_native(&mut browser, &native)
            .await
            .is_error("invalid_grant")
    );
}
