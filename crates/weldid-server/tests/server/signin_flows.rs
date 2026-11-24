//! Every sign-in flow end to end through the pages: password, email code,
//! sign-up and verification, verification of a signed-in account, password
//! reset, the second-factor page, sign-out, and the language cookie.

use http::StatusCode;
use time::Duration;
use weldid_core::factor::FactorKind;
use weldid_server::testing::{TestApp, pkce_pair};

use crate::signin_support::{
    COOKIE, NEW_PASSWORD, P, S, STAFF_COOKIE, browser, code_for, flow_of, mails_to, password_login,
    settle, start_login,
};

#[tokio::test]
async fn password_sign_in_lands_on_the_account_page() {
    let app = TestApp::new().await;
    app.create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    let done = password_login(&mut client, "", "ADA@example.com", TestApp::PASSWORD).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.text());
    assert_eq!(done.location(), Some("/account"));
    let account = client.get("/account").await;
    assert_eq!(account.status, StatusCode::OK);
    assert!(account.text().contains("ada@example.com"));

    // Audited, with the method.
    let user = app
        .store()
        .find_user_by_email(P, "ada@example.com")
        .await
        .unwrap()
        .unwrap();
    let events = app
        .store()
        .list_audit_events_for_user(P, &user.id, 10)
        .await
        .unwrap();
    assert!(
        events
            .iter()
            .any(|e| e.kind == "sign_in" && e.data["method"] == "password")
    );
}

#[tokio::test]
async fn password_sign_in_with_an_auth_request_redirects_to_the_client() {
    let app = TestApp::new().await;
    app.create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    let session = app.anonymous_session(&mut client, P).await;
    let (_, challenge) = pkce_pair();
    let mut request = app.new_auth_request(P, TestApp::SECRET_CLIENT, &session, &challenge);
    request.login_hint = Some("ada@example.com".to_owned());
    let ar = app.store_auth_request(P, &request).await;

    let login = client.get(&format!("/login?ar={}", ar.id)).await;
    assert_eq!(login.status, StatusCode::OK);
    // The login hint is prefilled, the auth request carried.
    assert_eq!(login.form_field("ar").as_deref(), Some(ar.id.as_str()));
    assert!(login.text().contains("value=\"ada@example.com\""));
    let csp = login.header("content-security-policy").unwrap();
    assert!(
        csp.contains("form-action 'self' https://rp.example.com"),
        "{csp}"
    );

    let methods = client
        .post_form(
            "/login",
            &[("email", "ada@example.com"), ("ar", ar.id.as_str())],
        )
        .await;
    assert_eq!(methods.status, StatusCode::OK, "{}", methods.text());
    let flow = flow_of(&methods);
    let done = client
        .post_form(
            "/login/password",
            &[("flow", &flow), ("password", TestApp::PASSWORD)],
        )
        .await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.text());
    let location = done.location().unwrap();
    assert!(
        location.starts_with("https://rp.example.com/callback?code="),
        "{location}"
    );
    assert_eq!(done.location_param("state").as_deref(), Some("test-state"));
}

#[tokio::test]
async fn a_wrong_password_reads_like_an_unknown_account() {
    let app = TestApp::new().await;
    app.create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    let wrong = password_login(&mut client, "", "ada@example.com", "not the password").await;
    assert_eq!(wrong.status, StatusCode::BAD_REQUEST);
    assert!(wrong.text().contains("don&#x27;t match") || wrong.text().contains("don't match"));
    assert!(client.cookie(COOKIE).is_some());
    // Still anonymous.
    assert_eq!(client.get("/account").await.location(), Some("/login"));

    // A disabled account answers the same, even with the right password.
    let bob = app
        .create_user(P, "bob@example.com", TestApp::PASSWORD)
        .await;
    app.store()
        .set_user_status(
            app.store().pool(),
            P,
            &bob.id,
            weldid_store::users::UserStatus::Disabled,
            app.now(),
        )
        .await
        .unwrap();
    let mut other = browser(&app);
    let refused = password_login(&mut other, "", "bob@example.com", TestApp::PASSWORD).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);

    // An empty password is not a guess.
    let methods = start_login(&mut other, "", "ada@example.com").await;
    let empty = other
        .post_form(
            "/login/password",
            &[("flow", &flow_of(&methods)), ("password", "")],
        )
        .await;
    assert_eq!(empty.status, StatusCode::BAD_REQUEST);
    assert!(empty.text().contains("f-password-error"));
}

#[tokio::test]
async fn a_new_device_gets_a_new_sign_in_email_once() {
    let app = TestApp::new().await;
    app.create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    client.set_client_ip("198.51.100.7");
    password_login(&mut client, "", "ada@example.com", TestApp::PASSWORD).await;
    let sent = mails_to(&app, "ada@example.com", 1).await;
    assert_eq!(sent.len(), 1);
    assert!(sent[0].text.contains("198.51.100.7"), "{}", sent[0].text);

    // The same browser and IP again: nothing new.
    let mut again = browser(&app);
    again.set_client_ip("198.51.100.7");
    password_login(&mut again, "", "ada@example.com", TestApp::PASSWORD).await;
    assert_eq!(settle(&app).await.len(), 1);

    // Another IP: a new email.
    let mut elsewhere = browser(&app);
    elsewhere.set_client_ip("203.0.113.50");
    password_login(&mut elsewhere, "", "ada@example.com", TestApp::PASSWORD).await;
    assert_eq!(mails_to(&app, "ada@example.com", 2).await.len(), 2);
}

#[tokio::test]
async fn an_emailed_code_signs_in_and_verifies_the_address() {
    let app = TestApp::new().await;
    let ann = app
        .create_unverified_user(P, "ann@example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    let methods = start_login(&mut client, "", "ann@example.com").await;
    let flow = flow_of(&methods);
    let sent = client
        .post_form("/login/code/send", &[("flow", &flow)])
        .await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.text());
    let code = code_for(&app, "ann@example.com").await;
    assert!(!sent.text().contains("alert-success"), "the first send");

    // A resend says so and replaces the code.
    let resent = client
        .post_form("/login/code/send", &[("flow", &flow)])
        .await;
    assert!(resent.text().contains("alert-success"));
    assert_eq!(mails_to(&app, "ann@example.com", 2).await.len(), 2);
    let fresh = app.mailer().last_code_for("ann@example.com").unwrap();
    if fresh != code {
        let old = client
            .post_form("/login/code", &[("flow", &flow), ("code", &code)])
            .await;
        assert_eq!(old.status, StatusCode::BAD_REQUEST, "the replaced code");
    }

    let done = client
        .post_form("/login/code", &[("flow", &flow), ("code", &fresh)])
        .await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.text());
    assert_eq!(done.location(), Some("/account"));
    let user = app
        .store()
        .find_user_by_id(P, &ann.id)
        .await
        .unwrap()
        .unwrap();
    assert!(
        user.email_verified_at.is_some(),
        "the code proved the address"
    );
    assert_eq!(client.get("/account").await.status, StatusCode::OK);
}

/// Pre-account takeover (rule 6): someone signs an address up with a
/// password of their own, signs in with it and waits for the address's
/// owner. When the owner proves the address with an emailed code, that
/// password and that session die; the owner's sign-in stays.
#[tokio::test]
async fn a_password_chosen_before_the_address_was_proven_dies_with_the_owners_code() {
    let app = TestApp::new().await;
    let target = app
        .create_unverified_user(P, "owner@example.com", TestApp::PASSWORD)
        .await;
    // Whoever signed it up signs in with their password: the session is the
    // account's, waiting for the address to be verified.
    let mut squatter = browser(&app);
    let waiting = password_login(&mut squatter, "", "owner@example.com", TestApp::PASSWORD).await;
    assert_eq!(waiting.status, StatusCode::SEE_OTHER, "{}", waiting.text());

    // The address's owner signs in with an emailed code.
    let mut owner = browser(&app);
    let methods = start_login(&mut owner, "", "owner@example.com").await;
    let flow = flow_of(&methods);
    owner
        .post_form("/login/code/send", &[("flow", &flow)])
        .await;
    let code = code_for(&app, "owner@example.com").await;
    let done = owner
        .post_form("/login/code", &[("flow", &flow), ("code", &code)])
        .await;
    assert_eq!(done.location(), Some("/account"), "{}", done.text());

    let user = app
        .store()
        .find_user_by_id(P, &target.id)
        .await
        .unwrap()
        .unwrap();
    assert!(
        user.email_verified_at.is_some(),
        "the code proved the address"
    );
    assert!(
        user.password_hash.is_none(),
        "a password chosen before the address was proven is gone"
    );
    assert_ne!(
        squatter.get("/account").await.status,
        StatusCode::OK,
        "the session that waited is revoked"
    );
    let mut again = browser(&app);
    let refused = password_login(&mut again, "", "owner@example.com", TestApp::PASSWORD).await;
    assert_eq!(
        refused.status,
        StatusCode::BAD_REQUEST,
        "{}",
        refused.text()
    );
    assert_eq!(
        owner.get("/account").await.status,
        StatusCode::OK,
        "the owner stays signed in"
    );
    let events = app
        .store()
        .list_audit_events_for_user(P, &target.id, 20)
        .await
        .unwrap();
    assert!(
        events
            .iter()
            .any(|e| e.kind == "email_verified" && e.data["unprovenAccountReset"] == true)
    );
}

/// A verified account keeps its password when its owner signs in with a
/// code: only an address never proven is claimed.
#[tokio::test]
async fn a_code_sign_in_keeps_the_password_of_a_verified_account() {
    let app = TestApp::new().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut other = browser(&app);
    let signed_in = password_login(&mut other, "", "ada@example.com", TestApp::PASSWORD).await;
    assert_eq!(signed_in.location(), Some("/account"));

    let mut client = browser(&app);
    let methods = start_login(&mut client, "", "ada@example.com").await;
    let flow = flow_of(&methods);
    client
        .post_form("/login/code/send", &[("flow", &flow)])
        .await;
    let code = code_for(&app, "ada@example.com").await;
    let done = client
        .post_form("/login/code", &[("flow", &flow), ("code", &code)])
        .await;
    assert_eq!(done.location(), Some("/account"), "{}", done.text());
    let user = app
        .store()
        .find_user_by_id(P, &ada.id)
        .await
        .unwrap()
        .unwrap();
    assert!(user.password_hash.is_some());
    assert_eq!(
        other.get("/account").await.status,
        StatusCode::OK,
        "other sessions of a verified account stay"
    );
}

#[tokio::test]
async fn sign_up_then_verify_signs_the_new_account_in() {
    let app = TestApp::new().await;
    let mut client = browser(&app);
    let page = client.get("/signup").await;
    assert_eq!(page.status, StatusCode::OK);
    let verify = client
        .post_form(
            "/signup",
            &[
                ("given_name", "Grace"),
                ("family_name", "Hopper"),
                ("email", "Grace@Example.com"),
                ("password", NEW_PASSWORD),
            ],
        )
        .await;
    assert_eq!(verify.status, StatusCode::OK, "{}", verify.text());
    let flow = flow_of(&verify);
    let user = app
        .store()
        .find_user_by_email(P, "grace@example.com")
        .await
        .unwrap()
        .expect("created");
    assert!(user.email_verified_at.is_none());
    assert_eq!(user.name, "Grace Hopper");
    assert!(user.password_hash.is_some());
    // Not signed in before the code.
    assert_eq!(client.get("/account").await.location(), Some("/login"));

    let code = code_for(&app, "Grace@Example.com").await;
    let wrong = client
        .post_form("/verify", &[("flow", &flow), ("code", "000000")])
        .await;
    if code != "000000" {
        assert_eq!(wrong.status, StatusCode::BAD_REQUEST);
    }
    let done = client
        .post_form("/verify", &[("flow", &flow), ("code", &code)])
        .await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.text());
    assert_eq!(done.location(), Some("/account"));
    let user = app
        .store()
        .find_user_by_id(P, &user.id)
        .await
        .unwrap()
        .unwrap();
    assert!(user.email_verified_at.is_some());
    // user.created in the outbox.
    let events = app
        .store()
        .list_outbox_events_after(P, 0, 10)
        .await
        .unwrap();
    assert!(events.iter().any(|e| e.kind == "user.created"));

    // Sign-up validates: names, address, password policy.
    let mut other = browser(&app);
    other.get("/signup").await;
    let invalid = other
        .post_form(
            "/signup",
            &[
                ("given_name", " "),
                ("email", "not-an-email"),
                ("password", "short"),
            ],
        )
        .await;
    assert_eq!(invalid.status, StatusCode::BAD_REQUEST);
    for field in ["f-given_name-error", "f-email-error", "f-password-error"] {
        assert!(invalid.text().contains(field), "{field}");
    }
    let personal = other
        .post_form(
            "/signup",
            &[
                ("given_name", "Margaret"),
                ("email", "margaret@example.com"),
                ("password", "margaret is the best of all"),
            ],
        )
        .await;
    assert_eq!(personal.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn signup_refused_when_self_registration_off() {
    let app = TestApp::new().await;
    // The staff issuer has no self-registration: page and handler refuse.
    let mut client = browser(&app);
    assert_eq!(
        client.get("/staff/signup").await.status,
        StatusCode::FORBIDDEN
    );
    client.get("/staff/login").await;
    let refused = client
        .post_form(
            "/staff/signup",
            &[
                ("given_name", "Eve"),
                ("email", "eve@example.com"),
                ("password", NEW_PASSWORD),
            ],
        )
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert!(
        app.store()
            .find_user_by_email(S, "eve@example.com")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn a_signed_in_unverified_account_verifies_by_code() {
    let app = TestApp::new().await;
    let ann = app
        .create_unverified_user(P, "ann@example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    let done = password_login(&mut client, "", "ann@example.com", TestApp::PASSWORD).await;
    assert_eq!(done.location(), Some("/verify"));
    let page = client.get("/verify").await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text());
    let flow = flow_of(&page);
    // A reload shows the same flow and sends no second code.
    let code = code_for(&app, "ann@example.com").await;
    let reload = client.get("/verify").await;
    assert_eq!(flow_of(&reload), flow);
    let with_code = settle(&app)
        .await
        .into_iter()
        .filter(|mail| mail.text.lines().any(|line| line.trim() == code))
        .count();
    assert_eq!(with_code, 1, "one code email");
    let verified = client
        .post_form("/verify", &[("flow", &flow), ("code", &code)])
        .await;
    assert_eq!(
        verified.status,
        StatusCode::SEE_OTHER,
        "{}",
        verified.text()
    );
    assert_eq!(verified.location(), Some("/account"));
    let user = app
        .store()
        .find_user_by_id(P, &ann.id)
        .await
        .unwrap()
        .unwrap();
    assert!(user.email_verified_at.is_some());
    let account = client.get("/account").await;
    assert_eq!(account.status, StatusCode::OK);

    // Without a session, /verify sends to sign in.
    let mut anonymous = browser(&app);
    assert_eq!(anonymous.get("/verify").await.location(), Some("/login"));
}

#[tokio::test]
async fn password_reset_revokes_other_sessions() {
    let app = TestApp::new().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    // Ada is signed in elsewhere, with a refresh token there.
    let mut laptop = browser(&app);
    let laptop_session = app.sign_in_as(&mut laptop, P, &ada).await;
    let token = weldid_server::tokens::new_refresh_token();
    app.store()
        .create_refresh_token(
            app.store().pool(),
            P,
            &weldid_store::refresh_tokens::NewRefreshToken {
                id: weldid_core::ids::RefreshTokenId::generate(),
                token_hash: token.hash.clone(),
                family_id: weldid_core::ids::RefreshFamilyId::generate(),
                client_id: TestApp::PUBLIC_CLIENT.to_owned(),
                user_id: ada.id.clone(),
                session_id: Some(laptop_session.id.clone()),
                authorization_code_hash: None,
                scope: "openid offline_access".to_owned(),
                auth_time: app.now(),
                amr: vec!["pwd".to_owned()],
                acr: Some("1".to_owned()),
                expires_at: app.now() + Duration::days(30),
                idle_expires_at: app.now() + Duration::days(30),
                tenant_ref: None,
            },
            app.now(),
        )
        .await
        .unwrap();

    let mut client = browser(&app);
    client.get("/forgot").await;
    let reset = client
        .post_form("/forgot", &[("email", "ada@example.com")])
        .await;
    assert_eq!(reset.status, StatusCode::OK, "{}", reset.text());
    let flow = flow_of(&reset);
    let code = code_for(&app, "ada@example.com").await;

    // A refused password costs no code attempt.
    for _ in 0..6 {
        let weak = client
            .post_form(
                "/reset",
                &[("flow", &flow), ("code", &code), ("password", "password")],
            )
            .await;
        assert_eq!(weak.status, StatusCode::BAD_REQUEST);
        assert!(weak.text().contains("f-password-error"));
    }
    let old_cookie = client.cookie(COOKIE).unwrap().to_owned();
    let done = client
        .post_form(
            "/reset",
            &[("flow", &flow), ("code", &code), ("password", NEW_PASSWORD)],
        )
        .await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.text());
    assert_eq!(done.location(), Some("/account"));
    assert_ne!(
        client.cookie(COOKIE).unwrap(),
        old_cookie,
        "a fresh session"
    );
    assert_eq!(client.get("/account").await.status, StatusCode::OK);

    // The laptop is signed out and its refresh token revoked.
    assert_eq!(laptop.get("/account").await.location(), Some("/login"));
    assert!(
        app.store()
            .find_active_session(P, &laptop_session.id, app.now())
            .await
            .unwrap()
            .is_none()
    );
    let refreshed = app
        .store()
        .find_refresh_token(P, &token.hash)
        .await
        .unwrap()
        .unwrap();
    assert!(refreshed.revoked_at.is_some());
    // The new password works, the old one doesn't.
    let mut fresh = browser(&app);
    assert_eq!(
        password_login(&mut fresh, "", "ada@example.com", NEW_PASSWORD)
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    let mut stale = browser(&app);
    assert_eq!(
        password_login(&mut stale, "", "ada@example.com", TestApp::PASSWORD)
            .await
            .status,
        StatusCode::BAD_REQUEST
    );
    // Told by email; outbox and audit.
    let mails = mails_to(&app, "ada@example.com", 2).await;
    assert!(mails.len() >= 2);
    let outbox = app
        .store()
        .list_outbox_events_after(P, 0, 50)
        .await
        .unwrap();
    assert!(
        outbox
            .iter()
            .any(|e| e.kind == "session.revoked"
                && e.data["sessionId"] == laptop_session.id.as_str())
    );
    let audit = app
        .store()
        .list_audit_events_for_user(P, &ada.id, 20)
        .await
        .unwrap();
    assert!(audit.iter().any(|e| e.kind == "password_reset"));
    // The used flow is gone.
    let again = client
        .post_form(
            "/reset",
            &[("flow", &flow), ("code", &code), ("password", NEW_PASSWORD)],
        )
        .await;
    assert_eq!(again.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn staff_must_set_up_a_second_factor() {
    let app = TestApp::new().await;
    app.create_user(S, "eve@example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    let done = password_login(&mut client, "/staff", "eve@example.com", TestApp::PASSWORD).await;
    assert_eq!(done.location(), Some("/staff/mfa"));
    assert!(client.cookie(STAFF_COOKIE).is_some());
    // MFA is required and nothing is set up: the enrolment page.
    let mfa = client.get("/staff/mfa").await;
    assert_eq!(mfa.status, StatusCode::SEE_OTHER);
    assert_eq!(mfa.location(), Some("/staff/mfa/enroll"));
    let enroll = client.get("/staff/mfa/enroll").await;
    assert_eq!(enroll.status, StatusCode::OK, "{}", enroll.text());
    assert!(enroll.text().contains("action=\"/staff/mfa/enroll/totp\""));
    // The account pages stay closed.
    assert_eq!(
        client.get("/staff/account").await.location(),
        Some("/staff/mfa")
    );
    // Without a session: to sign in.
    let mut anonymous = browser(&app);
    assert_eq!(
        anonymous.get("/staff/mfa").await.location(),
        Some("/staff/login")
    );
}

#[tokio::test]
async fn sign_out_needs_a_post_and_revokes_the_session() {
    let app = TestApp::new().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    let session = app.sign_in_as(&mut client, P, &ada).await;
    let confirm = client.get("/logout").await;
    assert_eq!(confirm.status, StatusCode::OK);
    assert!(confirm.text().contains("ada@example.com"));
    // The GET signed nobody out.
    assert_eq!(client.get("/account").await.status, StatusCode::OK);
    client.get("/logout").await;
    let done = client.post_form("/logout", &[]).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER);
    assert_eq!(done.location(), Some("/login"));
    let cleared = done.header("set-cookie").unwrap();
    assert!(cleared.contains("Max-Age=0"), "{cleared}");
    assert!(
        app.store()
            .find_active_session(P, &session.id, app.now())
            .await
            .unwrap()
            .is_none()
    );
    let outbox = app
        .store()
        .list_outbox_events_after(P, 0, 10)
        .await
        .unwrap();
    assert!(outbox.iter().any(|e| e.kind == "session.revoked"));
    assert_eq!(client.get("/account").await.location(), Some("/login"));
}

#[tokio::test]
async fn the_chosen_language_is_remembered() {
    let app = TestApp::new().await;
    let mut client = browser(&app);
    let page = client.get("/login?lang=nl").await;
    let set = page
        .headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("weldid_locale="))
        .unwrap()
        .to_owned();
    for attribute in [
        "weldid_locale=nl",
        "Max-Age=31536000",
        "SameSite=Lax",
        "Path=/",
    ] {
        assert!(set.contains(attribute), "{set}");
    }
    assert!(page.text().contains("lang=\"nl\""));
    let again = client.get("/login").await;
    assert!(again.text().contains("lang=\"nl\""), "the cookie keeps it");
}

#[tokio::test]
async fn a_second_sign_in_in_the_same_browser_switches_users_cleanly() {
    let app = TestApp::new().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    app.create_user(P, "bob@example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    let first = app
        .sign_in_with(&mut client, P, &ada, FactorKind::EmailCode)
        .await;
    let done = password_login(&mut client, "", "bob@example.com", TestApp::PASSWORD).await;
    assert_eq!(done.location(), Some("/account"));
    let account = client.get("/account").await;
    assert!(account.text().contains("bob@example.com"));
    assert!(
        app.store()
            .find_active_session(P, &first.id, app.now())
            .await
            .unwrap()
            .is_none(),
        "Ada's session was revoked, not reused"
    );
}

/// Each sign-up emails its address (the code, or "someone tried to sign up"
/// when the address has an account), so sign-ups count against the
/// address's code sends (5 an hour) like every code email, the same for a
/// taken and a free address: sign-ups from many IPs can't mail-bomb anyone.
#[tokio::test]
async fn sign_ups_count_against_the_addresses_code_sends() {
    let app = TestApp::new().await;
    app.create_user(P, "taken@example.com", TestApp::PASSWORD)
        .await;
    for address in ["taken@example.com", "free@example.com"] {
        for i in 0..6 {
            let mut client = browser(&app);
            // A new IP each time: the per-IP sign-up limit isn't what stops it.
            client.set_client_ip(&format!("198.51.100.{}", 10 + i));
            client.get("/signup").await;
            let response = client
                .post_form(
                    "/signup",
                    &[
                        ("given_name", "Mallory"),
                        ("email", address),
                        ("password", NEW_PASSWORD),
                    ],
                )
                .await;
            let expected = if i < 5 {
                StatusCode::OK
            } else {
                StatusCode::TOO_MANY_REQUESTS
            };
            assert_eq!(response.status, expected, "{address}, sign-up {i}");
        }
    }
    let sent = settle(&app).await;
    for address in ["taken@example.com", "free@example.com"] {
        assert_eq!(
            sent.iter().filter(|mail| mail.to == address).count(),
            5,
            "{address}"
        );
    }
}
