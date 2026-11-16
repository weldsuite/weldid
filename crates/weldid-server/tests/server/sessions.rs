//! Browser sessions, CSRF and the `SignedIn` extractor (rules 3, 5, 12).

use axum::body::Body;
use http::{Request, StatusCode};
use serde_json::json;
use time::Duration;
use weldid_core::Issuer;
use weldid_core::ids::SessionId;
use weldid_server::testing::{TestApp, TestClient};
use weldid_store::users::UserStatus;

use crate::support::browser;

const P: Issuer = Issuer::Platform;
const COOKIE: &str = "__Host-weldid_session";
const STAFF_COOKIE: &str = "__Host-weldid_staff_session";

async fn session_of(client: &mut TestClient, path: &str) -> serde_json::Value {
    let response = client.get(path).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    response.json()
}

#[tokio::test]
async fn a_browser_gets_an_anonymous_session_with_a_host_cookie() {
    let app = TestApp::new().await;
    let mut client = browser(&app);
    let response = client.get("/t/session").await;
    assert_eq!(response.status, StatusCode::OK);
    let set_cookie = response.header("set-cookie").unwrap().to_owned();
    assert!(
        set_cookie.starts_with("__Host-weldid_session="),
        "{set_cookie}"
    );
    for attribute in ["Path=/", "Secure", "HttpOnly", "SameSite=Lax"] {
        assert!(set_cookie.contains(attribute), "{set_cookie}");
    }
    assert!(!set_cookie.contains("Domain"), "{set_cookie}");
    assert!(
        !set_cookie.contains("Max-Age"),
        "anonymous: a browser-session cookie"
    );
    let first = response.json();
    assert!(first["user"].is_null());

    // The cookie brings the same session back, without a new cookie.
    let again = client.get("/t/session").await;
    assert_eq!(again.json()["id"], first["id"]);
    assert!(again.header("set-cookie").is_none());

    // The staff issuer has its own cookie and session.
    let staff = client.get("/staff/t/session").await;
    assert!(
        staff
            .header("set-cookie")
            .unwrap()
            .starts_with("__Host-weldid_staff_session=")
    );
    assert_ne!(staff.json()["id"], first["id"]);
    assert!(client.cookie(STAFF_COOKIE).is_some());

    // The token is 256 random bits; only its hash is stored.
    let token = client.cookie(COOKIE).unwrap().to_owned();
    assert_eq!(token.len(), 43);
    let id = SessionId::parse(first["id"].as_str().unwrap()).unwrap();
    let row = app
        .store()
        .find_active_session(P, &id, app.now())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.token_hash, weldid_core::crypto::hash_token(&token));
    assert_eq!(row.absolute_expires_at - row.created_at, Duration::hours(1));
}

#[tokio::test]
async fn an_optional_session_is_never_created() {
    let app = TestApp::new().await;
    let mut client = browser(&app);
    let response = client.get("/t/optional").await;
    assert_eq!(response.json()["present"], false);
    assert!(response.header("set-cookie").is_none());
    app.anonymous_session(&mut client, P).await;
    assert_eq!(client.get("/t/optional").await.json()["present"], true);
}

#[tokio::test]
async fn a_session_id_or_a_stale_token_grants_nothing() {
    let app = TestApp::new().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    let session = app.sign_in_as(&mut client, P, &ada).await;
    // The session id as cookie value is not a token.
    client.set_cookie(COOKIE, session.id.as_str());
    let anonymous = session_of(&mut client, "/t/session").await;
    assert!(anonymous["user"].is_null());
    assert_ne!(anonymous["id"], session.id.as_str());
    // Neither is a truncated token.
    let mut other = browser(&app);
    app.sign_in_as(&mut other, P, &ada).await;
    let token = other.cookie(COOKIE).unwrap().to_owned();
    other.set_cookie(COOKIE, &token[..42]);
    assert!(session_of(&mut other, "/t/session").await["user"].is_null());
}

#[tokio::test]
async fn activity_slides_the_idle_expiry_at_most_once_a_minute() {
    let app = TestApp::new().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    let session = app.sign_in_as(&mut client, P, &ada).await;
    let read = |app: &TestApp| {
        let id = session.id.clone();
        let store = app.store().clone();
        let now = app.now();
        async move {
            store
                .find_active_session(P, &id, now)
                .await
                .unwrap()
                .unwrap()
        }
    };

    app.advance(Duration::seconds(30));
    session_of(&mut client, "/t/session").await;
    assert_eq!(read(&app).await.last_seen_at, session.last_seen_at);

    app.advance(Duration::minutes(2));
    session_of(&mut client, "/t/session").await;
    let touched = read(&app).await;
    assert_eq!(touched.last_seen_at, app.now());
    assert_eq!(touched.idle_expires_at, app.now() + Duration::days(7));

    // Seven idle days later the session is gone.
    app.advance(Duration::days(7));
    let after = session_of(&mut client, "/t/session").await;
    assert!(after["user"].is_null());
}

#[tokio::test]
async fn forms_need_the_session_csrf_token_and_our_origin() {
    let app = TestApp::new().await;
    let mut client = browser(&app);
    let page = client.get("/t/page").await;
    let csrf = page.form_field("csrf").unwrap();
    assert_eq!(client.csrf(), Some(csrf.as_str()));

    let ok = client.post_form("/t/form", &[("value", "hello")]).await;
    assert_eq!((ok.status, ok.text()), (StatusCode::OK, "hello".to_owned()));

    for fields in [
        vec![("value", "x"), ("csrf", "wrong")],
        vec![("value", "x"), ("csrf", "")],
    ] {
        let refused = client.post_form("/t/form", &fields).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{fields:?}");
        assert!(refused.text().contains("<html"), "an error page");
    }
    let missing = client
        .post_form_raw("/t/form", &[("value", "x")], &[])
        .await;
    assert_eq!(missing.status, StatusCode::FORBIDDEN);

    for origin in [
        "https://evil.example",
        "null",
        "http://localhost:8081",
        "http://localhost:8080/",
    ] {
        client.set_origin(Some(origin));
        let refused = client
            .post_form("/t/form", &[("value", "x"), ("csrf", &csrf)])
            .await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{origin}");
    }
    // No Origin at all: the token alone decides.
    client.set_origin(None);
    let ok = client
        .post_form("/t/form", &[("value", "y"), ("csrf", &csrf)])
        .await;
    assert_eq!(ok.status, StatusCode::OK);

    // Another session's token doesn't work.
    let mut other = browser(&app);
    other.get("/t/page").await;
    let other_csrf = other.csrf().unwrap().to_owned();
    let refused = client
        .post_form("/t/form", &[("value", "x"), ("csrf", &other_csrf)])
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);

    // Not a form.
    let json = client
        .request(
            Request::post("/t/form")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "value": "x", "csrf": csrf }).to_string(),
                ))
                .unwrap(),
        )
        .await;
    assert_eq!(json.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn the_first_factor_rotates_the_token_and_the_csrf_token() {
    let app = TestApp::new().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    let anonymous = session_of(&mut client, "/t/session").await;
    let old_token = client.cookie(COOKIE).unwrap().to_owned();

    let response = client
        .post_form_raw(&format!("/t/bind?user={}", ada.id), &[], &[])
        .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    let bound = response.json();
    assert_eq!(bound["id"], anonymous["id"], "same row");
    assert_eq!(bound["user"], ada.id.as_str());
    assert_ne!(bound["csrf"], anonymous["csrf"]);
    assert_eq!(bound["factors"], json!(["Password"]));
    let set_cookie = response.header("set-cookie").unwrap();
    assert!(set_cookie.contains("Max-Age=2592000"), "{set_cookie}");
    let new_token = client.cookie(COOKIE).unwrap().to_owned();
    assert_ne!(new_token, old_token);

    // The old token is dead.
    let mut stale = browser(&app);
    stale.set_cookie(COOKIE, &old_token);
    assert_ne!(
        session_of(&mut stale, "/t/session").await["id"],
        anonymous["id"]
    );
    // The new one signs in.
    let signed_in = client.get("/t/signed-in").await;
    assert_eq!(signed_in.status, StatusCode::OK);
    assert_eq!(signed_in.json()["amr"], json!(["pwd"]));
}

#[tokio::test]
async fn factors_never_carry_over_between_users() {
    let app = TestApp::new().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let bob = app
        .create_user(P, "bob@example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    let ada_session = app.sign_in_as(&mut client, P, &ada).await;
    app.add_session_factor(P, &ada_session, weldid_core::factor::FactorKind::Totp)
        .await;
    let request = app.new_auth_request(P, TestApp::PUBLIC_CLIENT, &ada_session, "challenge");
    let ar = app.store_auth_request(P, &request).await;

    let response = client
        .post_form_raw(&format!("/t/bind?user={}&factor=email", bob.id), &[], &[])
        .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    let bound = response.json();
    assert_ne!(bound["id"], ada_session.id.as_str(), "a new session");
    assert_eq!(bound["user"], bob.id.as_str());
    assert_eq!(
        bound["factors"],
        json!(["EmailCode"]),
        "Ada's TOTP stays behind"
    );

    // Ada's session is revoked, and the feed says so.
    assert!(
        app.store()
            .find_active_session(P, &ada_session.id, app.now())
            .await
            .unwrap()
            .is_none()
    );
    let events = app
        .store()
        .list_outbox_events_after(P, 0, 10)
        .await
        .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, "session.revoked");
    assert_eq!(events[0].user_id.as_ref(), Some(&ada.id));
    // The pending sign-in moved to the new session (same browser).
    let moved = app
        .store()
        .find_auth_request(P, &ar.id, app.now())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(moved.session_id.as_str(), bound["id"].as_str().unwrap());
}

#[tokio::test]
async fn factors_attach_only_to_a_signed_in_session() {
    let app = TestApp::new().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    session_of(&mut client, "/t/session").await;
    let refused = client
        .post_form_raw("/t/add-factor?factor=totp", &[], &[])
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    let session = session_of(&mut client, "/t/session").await;
    assert_eq!(session["factors"], json!([]));

    app.sign_in_as(&mut client, P, &ada).await;
    let added = client
        .post_form_raw("/t/add-factor?factor=totp", &[], &[])
        .await;
    assert_eq!(added.status, StatusCode::OK);
    assert_eq!(added.json()["factors"], json!(["Password", "Totp"]));
    assert!(
        added.header("set-cookie").is_none(),
        "no rotation for a further factor"
    );
}

#[tokio::test]
async fn signed_in_runs_the_assessment() {
    let app = TestApp::new().await;
    let mut client = browser(&app);
    // No session: to sign-in.
    let response = client.get("/t/signed-in").await;
    assert_eq!(response.status, StatusCode::SEE_OTHER);
    assert_eq!(response.location(), Some("/login"));

    // Unverified email: to verification.
    let ann = app
        .create_unverified_user(P, "ann@example.com", TestApp::PASSWORD)
        .await;
    app.sign_in_as(&mut client, P, &ann).await;
    let response = client.get("/t/signed-in").await;
    assert_eq!(response.location(), Some("/verify"));
    // An email code proves the address: satisfied.
    let mut by_code = browser(&app);
    app.sign_in_with(
        &mut by_code,
        P,
        &ann,
        weldid_core::factor::FactorKind::EmailCode,
    )
    .await;
    assert_eq!(
        by_code.get("/t/signed-in").await.json()["amr"],
        json!(["email"])
    );

    // Disabled: no access.
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    app.sign_in_as(&mut client, P, &ada).await;
    assert_eq!(client.get("/t/signed-in").await.status, StatusCode::OK);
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
    let response = client.get("/t/signed-in").await;
    assert_eq!(response.status, StatusCode::FORBIDDEN);

    // Staff requires MFA: to the second factor.
    let eve = app
        .create_user(Issuer::Staff, "eve@example.com", TestApp::PASSWORD)
        .await;
    let mut staff = browser(&app);
    app.sign_in_as(&mut staff, Issuer::Staff, &eve).await;
    let response = staff.get("/staff/t/signed-in").await;
    assert_eq!(response.location(), Some("/staff/mfa"));
    // The account pages (stubs) are behind the same extractor.
    let response = staff.get("/staff/account").await;
    assert_eq!(response.location(), Some("/staff/mfa"));

    // A platform session is nothing to the staff issuer.
    let bob = app
        .create_user(P, "bob@example.com", TestApp::PASSWORD)
        .await;
    let mut both = browser(&app);
    app.sign_in_as(&mut both, P, &bob).await;
    assert_eq!(both.get("/t/signed-in").await.status, StatusCode::OK);
    assert_eq!(
        both.get("/staff/t/signed-in").await.location(),
        Some("/staff/login")
    );
    assert_eq!(
        both.get("/account").await.status,
        StatusCode::NOT_IMPLEMENTED
    );
}

#[tokio::test]
async fn anonymous_sessions_are_rate_limited_per_ip() {
    let app = TestApp::new().await;
    let mut client = browser(&app);
    client.set_client_ip("203.0.113.9");
    for _ in 0..600 {
        client.remove_cookie(COOKIE);
        assert_eq!(client.get("/t/session").await.status, StatusCode::OK);
    }
    client.remove_cookie(COOKIE);
    let refused = client.get("/t/session").await;
    assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(refused.header("retry-after").is_some());
    // Another IP, or a browser that kept its cookie, is not affected.
    let mut other = browser(&app);
    other.set_client_ip("203.0.113.10");
    assert_eq!(other.get("/t/session").await.status, StatusCode::OK);
    assert_eq!(other.get("/t/session").await.status, StatusCode::OK);
}
