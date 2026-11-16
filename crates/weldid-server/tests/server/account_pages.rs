//! The account pages: sign-in required, profile, email change (the code to
//! the new address), password change (current password or a recent
//! factor; other sessions signed out), sessions (only the user's own;
//! revoke one, revoke the others), security activity; and that a GET never
//! changes anything (rules 3, 13, 14).

use http::StatusCode;
use time::Duration;
use weldid_core::factor::FactorKind;
use weldid_server::testing::{TestApp, TestClient};
use weldid_store::users::User;

use crate::signin_support::{
    NEW_PASSWORD, P, browser, code_for, flow_of, mails_to, password_login,
};

async fn signed_in(app: &TestApp, email: &str) -> (User, TestClient) {
    let user = app.create_user(P, email, TestApp::PASSWORD).await;
    let mut client = browser(app);
    app.sign_in_as(&mut client, P, &user).await;
    (user, client)
}

async fn reload(app: &TestApp, user: &User) -> User {
    app.store()
        .find_user_by_id(P, &user.id)
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn account_pages_require_sign_in() {
    let app = TestApp::new().await;
    let mut client = browser(&app);
    for path in [
        "/account",
        "/account/password",
        "/account/sessions",
        "/account/security",
        "/staff/account",
        "/staff/account/sessions",
    ] {
        let response = client.get(path).await;
        assert_eq!(response.status, StatusCode::SEE_OTHER, "{path}");
        let expected = if path.starts_with("/staff") {
            "/staff/login"
        } else {
            "/login"
        };
        assert_eq!(response.location(), Some(expected), "{path}");
    }
    client.get("/login").await;
    for path in [
        "/account/profile",
        "/account/email",
        "/account/email/verify",
        "/account/email/resend",
        "/account/password",
        "/account/sessions/revoke",
        "/account/sessions/revoke-others",
    ] {
        let response = client.post_form(path, &[]).await;
        assert_eq!(response.location(), Some("/login"), "{path}");
    }
}

#[tokio::test]
async fn profile_update_is_audited_and_published() {
    let app = TestApp::new().await;
    let (ada, mut client) = signed_in(&app, "ada@example.com").await;
    let page = client.get("/account").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.text().contains("ada@example.com"));
    let saved = client
        .post_form(
            "/account/profile",
            &[("given_name", " Ada "), ("family_name", "Lovelace")],
        )
        .await;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.text());
    assert!(saved.text().contains("alert-success"));
    let user = reload(&app, &ada).await;
    assert_eq!(user.given_name.as_deref(), Some("Ada"));
    assert_eq!(user.family_name.as_deref(), Some("Lovelace"));
    assert_eq!(user.name, "Ada Lovelace");
    let outbox = app
        .store()
        .list_outbox_events_after(P, 0, 10)
        .await
        .unwrap();
    let event = outbox.iter().find(|e| e.kind == "user.updated").unwrap();
    assert_eq!(event.data["givenName"], "Ada");
    let audit = app
        .store()
        .list_audit_events_for_user(P, &ada.id, 10)
        .await
        .unwrap();
    assert!(audit.iter().any(|e| e.kind == "profile_updated"));
    // Validation.
    let refused = client
        .post_form(
            "/account/profile",
            &[("given_name", ""), ("family_name", "X")],
        )
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert!(refused.text().contains("f-given_name-error"));
}

#[tokio::test]
async fn change_email_code_goes_to_new_address() {
    let app = TestApp::new().await;
    let (ada, mut client) = signed_in(&app, "ada@example.com").await;
    client.get("/account").await;
    let verify = client
        .post_form("/account/email", &[("new_email", "Ada@New.example.com")])
        .await;
    assert_eq!(verify.status, StatusCode::OK, "{}", verify.text());
    let flow = flow_of(&verify);
    let code = code_for(&app, "ada@new.example.com").await;
    assert!(app.mailer().last_code_for("ada@example.com").is_none());
    // Not changed before the code.
    assert_eq!(reload(&app, &ada).await.email, "ada@example.com");
    let done = client
        .post_form("/account/email/verify", &[("flow", &flow), ("code", &code)])
        .await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.text());
    let user = reload(&app, &ada).await;
    assert_eq!(user.email, "Ada@New.example.com");
    assert_eq!(user.email_normalized, "ada@new.example.com");
    assert!(user.email_verified_at.is_some());
    // The old address is told; the outbox and audit have it.
    let old = mails_to(&app, "ada@example.com", 1).await;
    assert_eq!(old.len(), 1);
    let outbox = app
        .store()
        .list_outbox_events_after(P, 0, 10)
        .await
        .unwrap();
    let event = outbox
        .iter()
        .find(|e| e.kind == "user.email_changed")
        .unwrap();
    assert_eq!(event.data["previousEmail"], "ada@example.com");
    // Same address, and an address another account has.
    app.create_user(P, "bob@example.com", TestApp::PASSWORD)
        .await;
    let same = client
        .post_form("/account/email", &[("new_email", "ada@new.example.com")])
        .await;
    assert_eq!(same.status, StatusCode::BAD_REQUEST);
    let taken = client
        .post_form("/account/email", &[("new_email", "bob@example.com")])
        .await;
    assert_eq!(taken.status, StatusCode::OK, "no oracle at the start");
    let code = code_for(&app, "bob@example.com").await;
    let conflict = client
        .post_form(
            "/account/email/verify",
            &[("flow", &flow_of(&taken)), ("code", &code)],
        )
        .await;
    assert_eq!(conflict.status, StatusCode::CONFLICT);
    assert_eq!(reload(&app, &ada).await.email, "Ada@New.example.com");
}

#[tokio::test]
async fn enrolment_needs_a_recent_factor() {
    let app = TestApp::new().await;
    let (ada, mut client) = signed_in(&app, "ada@example.com").await;
    app.advance(Duration::minutes(11));
    client.get("/account/password").await;
    // A stale session: sensitive actions send it through sign-in again.
    let password = client
        .post_form("/account/password", &[("new_password", NEW_PASSWORD)])
        .await;
    assert_eq!(password.status, StatusCode::SEE_OTHER);
    assert_eq!(password.location(), Some("/login"));
    let email = client
        .post_form("/account/email", &[("new_email", "ada@new.example.com")])
        .await;
    assert_eq!(email.location(), Some("/login"));
    let others = client
        .post_form("/account/sessions/revoke-others", &[])
        .await;
    assert_eq!(others.location(), Some("/login"));
    assert_eq!(reload(&app, &ada).await.password_hash, ada.password_hash);
    // The profile isn't sensitive.
    let profile = client
        .post_form("/account/profile", &[("given_name", "Ada")])
        .await;
    assert_eq!(profile.status, StatusCode::OK);

    // The current password is proof enough.
    let wrong = client
        .post_form(
            "/account/password",
            &[
                ("current_password", "not it at all"),
                ("new_password", NEW_PASSWORD),
            ],
        )
        .await;
    assert_eq!(wrong.status, StatusCode::BAD_REQUEST);
    assert!(wrong.text().contains("f-current_password-error"));
    let changed = client
        .post_form(
            "/account/password",
            &[
                ("current_password", TestApp::PASSWORD),
                ("new_password", NEW_PASSWORD),
            ],
        )
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.text());

    // Signing in again makes the session recent: back on the account page.
    let mut again = browser(&app);
    app.sign_in_as(&mut again, P, &ada).await;
    app.advance(Duration::minutes(11));
    let done = password_login(&mut again, "", "ada@example.com", NEW_PASSWORD).await;
    assert_eq!(done.location(), Some("/account"));
    again.get("/account").await;
    let ok = again
        .post_form("/account/email", &[("new_email", "ada@new.example.com")])
        .await;
    assert_eq!(ok.status, StatusCode::OK);
}

#[tokio::test]
async fn password_change_signs_out_other_sessions() {
    let app = TestApp::new().await;
    let (ada, mut client) = signed_in(&app, "ada@example.com").await;
    let mut phone = browser(&app);
    let phone_session = app.sign_in_as(&mut phone, P, &ada).await;
    let page = client.get("/account/password").await;
    assert!(page.text().contains("current_password"));
    let weak = client
        .post_form("/account/password", &[("new_password", "password")])
        .await;
    assert_eq!(weak.status, StatusCode::BAD_REQUEST);
    let changed = client
        .post_form("/account/password", &[("new_password", NEW_PASSWORD)])
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.text());
    assert!(changed.text().contains("alert-success"));
    assert_eq!(client.get("/account").await.status, StatusCode::OK);
    assert_eq!(phone.get("/account").await.location(), Some("/login"));
    assert!(
        app.store()
            .find_active_session(P, &phone_session.id, app.now())
            .await
            .unwrap()
            .is_none()
    );
    assert_ne!(mails_to(&app, "ada@example.com", 1).await.len(), 0);
    let audit = app
        .store()
        .list_audit_events_for_user(P, &ada.id, 10)
        .await
        .unwrap();
    assert!(audit.iter().any(|e| e.kind == "password_changed"));
    let mut fresh = browser(&app);
    assert_eq!(
        password_login(&mut fresh, "", "ada@example.com", NEW_PASSWORD)
            .await
            .status,
        StatusCode::SEE_OTHER
    );

    // An account without a password sets one (a recent factor suffices).
    let cody = app
        .create_user(P, "cody@example.com", TestApp::PASSWORD)
        .await;
    app.store()
        .set_user_password(app.store().pool(), P, &cody.id, None, app.now())
        .await
        .unwrap();
    let mut code_only = browser(&app);
    app.sign_in_with(&mut code_only, P, &cody, FactorKind::EmailCode)
        .await;
    let page = code_only.get("/account/password").await;
    assert!(!page.text().contains("name=\"current_password\""));
    let set = code_only
        .post_form("/account/password", &[("new_password", NEW_PASSWORD)])
        .await;
    assert_eq!(set.status, StatusCode::OK);
    assert!(reload(&app, &cody).await.password_hash.is_some());
}

#[tokio::test]
async fn account_lists_only_own_sessions() {
    let app = TestApp::new().await;
    let (ada, mut client) = signed_in(&app, "ada@example.com").await;
    let mut laptop = browser(&app);
    let laptop_session = app.sign_in_as(&mut laptop, P, &ada).await;
    let mut phone = browser(&app);
    let phone_session = app.sign_in_as(&mut phone, P, &ada).await;
    let (_, mut bob) = signed_in(&app, "bob@example.com").await;
    let bob_page = bob.get("/account/sessions").await;
    assert!(!bob_page.text().contains(laptop_session.id.as_str()));

    let page = client.get("/account/sessions").await;
    assert_eq!(page.status, StatusCode::OK);
    let text = page.text();
    assert!(text.contains(laptop_session.id.as_str()));
    assert!(text.contains(phone_session.id.as_str()));
    assert!(text.contains("This device"));

    // Sign out one.
    let revoked = client
        .post_form(
            "/account/sessions/revoke",
            &[("session_id", laptop_session.id.as_str())],
        )
        .await;
    assert_eq!(revoked.status, StatusCode::OK, "{}", revoked.text());
    assert_eq!(laptop.get("/account").await.location(), Some("/login"));
    assert_eq!(phone.get("/account").await.status, StatusCode::OK);
    // Then every other.
    client.get("/account/sessions").await;
    let others = client
        .post_form("/account/sessions/revoke-others", &[])
        .await;
    assert_eq!(others.status, StatusCode::OK);
    assert_eq!(phone.get("/account").await.location(), Some("/login"));
    assert_eq!(client.get("/account").await.status, StatusCode::OK);
    let outbox = app
        .store()
        .list_outbox_events_after(P, 0, 20)
        .await
        .unwrap();
    let revoked: Vec<_> = outbox
        .iter()
        .filter(|e| e.kind == "session.revoked")
        .map(|e| e.data["sessionId"].as_str().unwrap().to_owned())
        .collect();
    assert!(revoked.contains(&laptop_session.id.to_string()));
    assert!(revoked.contains(&phone_session.id.to_string()));
    // Bob is untouched.
    assert_eq!(bob.get("/account").await.status, StatusCode::OK);
}

#[tokio::test]
async fn security_activity_shows_user_facing_events() {
    let app = TestApp::new().await;
    app.create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut attacker = browser(&app);
    password_login(&mut attacker, "", "ada@example.com", "wrong password here").await;
    let mut client = browser(&app);
    password_login(&mut client, "", "ada@example.com", TestApp::PASSWORD).await;
    let page = client.get("/account/security").await;
    assert_eq!(page.status, StatusCode::OK);
    let text = page.text();
    assert!(text.contains("Signed in"), "{text}");
    assert!(text.contains("Failed sign-in attempt"));
    // Another user's events never show.
    let (_, mut bob) = signed_in(&app, "bob@example.com").await;
    let bob_page = bob.get("/account/security").await;
    assert!(!bob_page.text().contains("Failed sign-in attempt"));
}

#[tokio::test]
async fn get_requests_never_change_state() {
    let app = TestApp::new().await;
    let (ada, mut client) = signed_in(&app, "ada@example.com").await;
    let cookie = client
        .cookie(crate::signin_support::COOKIE)
        .unwrap()
        .to_owned();
    let before = reload(&app, &ada).await;
    let session_before = app
        .store()
        .find_active_session_by_token_hash(P, &weldid_core::crypto::hash_token(&cookie), app.now())
        .await
        .unwrap()
        .unwrap();
    for path in [
        "/login",
        "/login/password",
        "/login/code",
        "/login/code/send",
        "/signup",
        "/verify/resend",
        "/forgot",
        "/reset",
        "/reset/resend",
        "/mfa",
        "/logout",
        "/account",
        "/account/profile",
        "/account/email",
        "/account/email/verify",
        "/account/password",
        "/account/sessions",
        "/account/sessions/revoke?session_id=x",
        "/account/sessions/revoke-others",
        "/account/security",
    ] {
        let response = client.get(path).await;
        assert!(
            response.status != StatusCode::INTERNAL_SERVER_ERROR,
            "{path}: {}",
            response.status
        );
    }
    let after = reload(&app, &ada).await;
    assert_eq!(after.updated_at, before.updated_at);
    assert_eq!(after.password_hash, before.password_hash);
    let session_after = app
        .store()
        .find_active_session_by_token_hash(P, &weldid_core::crypto::hash_token(&cookie), app.now())
        .await
        .unwrap()
        .expect("still signed in: GET /logout signs nobody out");
    assert_eq!(session_after.factors, session_before.factors);
    assert_eq!(session_after.csrf_token, session_before.csrf_token);
    let outbox = app
        .store()
        .list_outbox_events_after(P, 0, 10)
        .await
        .unwrap();
    assert!(outbox.is_empty(), "{outbox:?}");
}
