//! Rules 3, 5 and 14 through the sign-in pages: the session token and CSRF
//! token rotate at the first factor; cookie attributes; a session id grants
//! nothing; factors never carry over between users; an identify-only flow
//! proves nothing; flows of another session are refused; forms need the
//! CSRF token and our origin; `email_verified` only after a code check.

use http::StatusCode;
use weldid_core::factor::FactorKind;
use weldid_server::testing::TestApp;

use crate::signin_support::{
    COOKIE, NEW_PASSWORD, P, browser, code_for, flow_of, password_login, start_login,
};

#[tokio::test]
async fn token_rotates_at_first_factor() {
    let app = TestApp::new().await;
    app.create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    let methods = start_login(&mut client, "", "ada@example.com").await;
    let anonymous_cookie = client.cookie(COOKIE).unwrap().to_owned();
    let anonymous_csrf = client.csrf().unwrap().to_owned();
    let done = client
        .post_form(
            "/login/password",
            &[
                ("flow", &flow_of(&methods)),
                ("password", TestApp::PASSWORD),
            ],
        )
        .await;
    assert_eq!(done.status, StatusCode::SEE_OTHER);
    let signed_in_cookie = client.cookie(COOKIE).unwrap().to_owned();
    assert_ne!(
        signed_in_cookie, anonymous_cookie,
        "the cookie token rotated"
    );
    let account = client.get("/account").await;
    assert_eq!(account.status, StatusCode::OK);
    assert_ne!(
        client.csrf().unwrap(),
        anonymous_csrf,
        "the CSRF token rotated"
    );

    // The pre-sign-in cookie (planted by an attacker, say) is worth nothing.
    let mut fixated = browser(&app);
    fixated.set_cookie(COOKIE, &anonymous_cookie);
    assert_eq!(fixated.get("/account").await.location(), Some("/login"));
}

#[tokio::test]
async fn cookie_attributes() {
    let app = TestApp::new().await;
    app.create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    let done = password_login(&mut client, "", "ada@example.com", TestApp::PASSWORD).await;
    let cookie = done
        .headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|value| value.starts_with("__Host-weldid_session="))
        .unwrap()
        .to_owned();
    for attribute in ["Path=/", "Secure", "HttpOnly", "SameSite=Lax"] {
        assert!(cookie.contains(attribute), "{cookie}");
    }
    assert!(!cookie.contains("Domain"), "{cookie}");
    // Signed in: lasts until the absolute expiry (30 days).
    assert!(
        cookie.contains(&format!("Max-Age={}", 30 * 24 * 3600)),
        "{cookie}"
    );
    let token = cookie.split(';').next().unwrap().split_once('=').unwrap().1;
    assert_eq!(token.len(), 43, "256 random bits");
}

#[tokio::test]
async fn session_id_alone_grants_nothing() {
    let app = TestApp::new().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    let session = app.sign_in_as(&mut client, P, &ada).await;
    let mut thief = browser(&app);
    thief.set_cookie(COOKIE, session.id.as_str());
    assert_eq!(thief.get("/account").await.location(), Some("/login"));
    // Nor posting it as a session to revoke from another account.
    let mut eve_browser = browser(&app);
    let eve = app
        .create_user(P, "eve@example.com", TestApp::PASSWORD)
        .await;
    app.sign_in_as(&mut eve_browser, P, &eve).await;
    eve_browser.get("/account/sessions").await;
    let refused = eve_browser
        .post_form(
            "/account/sessions/revoke",
            &[("session_id", session.id.as_str())],
        )
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert!(
        app.store()
            .find_active_session(P, &session.id, app.now())
            .await
            .unwrap()
            .is_some(),
        "Ada's session survives"
    );
}

#[tokio::test]
async fn factors_never_carry_over_between_users() {
    let app = TestApp::new().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    app.create_user(P, "bob@example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    let ada_session = app
        .sign_in_with(&mut client, P, &ada, FactorKind::EmailCode)
        .await;
    app.add_session_factor(P, &ada_session, FactorKind::Totp)
        .await;
    password_login(&mut client, "", "bob@example.com", TestApp::PASSWORD).await;
    let cookie = client.cookie(COOKIE).unwrap().to_owned();
    let bob_session = app
        .store()
        .find_active_session_by_token_hash(P, &weldid_core::crypto::hash_token(&cookie), app.now())
        .await
        .unwrap()
        .unwrap();
    assert_ne!(bob_session.id, ada_session.id);
    let kinds: Vec<_> = bob_session.factors.iter().map(|f| f.kind).collect();
    assert_eq!(kinds, vec![FactorKind::Password]);
    assert!(
        app.store()
            .find_active_session(P, &ada_session.id, app.now())
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn identify_only_flow_cannot_enrol_a_factor() {
    let app = TestApp::new().await;
    app.create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    // Typing an email binds nothing to the session.
    start_login(&mut client, "", "ada@example.com").await;
    let cookie = client.cookie(COOKIE).unwrap().to_owned();
    let session = app
        .store()
        .find_active_session_by_token_hash(P, &weldid_core::crypto::hash_token(&cookie), app.now())
        .await
        .unwrap()
        .unwrap();
    assert!(session.user_id.is_none());
    assert_eq!(session.factors.len(), 0);
    // Every account page and change is out of reach.
    for path in ["/account", "/account/password", "/account/sessions"] {
        assert_eq!(client.get(path).await.location(), Some("/login"), "{path}");
    }
    client.get("/login").await;
    for (path, fields) in [
        ("/account/password", vec![("new_password", NEW_PASSWORD)]),
        ("/account/email", vec![("new_email", "evil@example.com")]),
        ("/account/profile", vec![("given_name", "Eve")]),
        ("/account/sessions/revoke-others", vec![]),
    ] {
        let response = client.post_form(path, &fields).await;
        assert_eq!(response.location(), Some("/login"), "{path}");
    }
    let user = app
        .store()
        .find_user_by_email(P, "ada@example.com")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(user.given_name.as_deref(), Some("Test"));
}

#[tokio::test]
async fn flow_of_another_session_is_refused() {
    let app = TestApp::new().await;
    app.create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut victim = browser(&app);
    let methods = start_login(&mut victim, "", "ada@example.com").await;
    let flow = flow_of(&methods);
    victim
        .post_form("/login/code/send", &[("flow", &flow)])
        .await;
    let code = code_for(&app, "ada@example.com").await;
    // The attacker has the flow id and even the code, but another session.
    let mut attacker = browser(&app);
    attacker.get("/login").await;
    for (path, fields) in [
        (
            "/login/password",
            vec![("flow", flow.as_str()), ("password", TestApp::PASSWORD)],
        ),
        (
            "/login/code",
            vec![("flow", flow.as_str()), ("code", code.as_str())],
        ),
        ("/login/code/send", vec![("flow", flow.as_str())]),
        (
            "/verify",
            vec![("flow", flow.as_str()), ("code", code.as_str())],
        ),
        (
            "/reset",
            vec![
                ("flow", flow.as_str()),
                ("code", code.as_str()),
                ("password", NEW_PASSWORD),
            ],
        ),
    ] {
        let response = attacker.post_form(path, &fields).await;
        assert_eq!(response.status, StatusCode::BAD_REQUEST, "{path}");
        assert!(response.text().contains("expired"), "{path}");
    }
    assert_eq!(attacker.get("/account").await.location(), Some("/login"));
    // A sign-in flow isn't a reset flow either.
    let wrong_kind = victim
        .post_form(
            "/reset",
            &[("flow", &flow), ("code", &code), ("password", NEW_PASSWORD)],
        )
        .await;
    assert_eq!(wrong_kind.status, StatusCode::BAD_REQUEST);
    // The victim's flow still works.
    let done = victim
        .post_form("/login/code", &[("flow", &flow), ("code", &code)])
        .await;
    assert_eq!(done.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn forms_need_csrf_and_our_origin() {
    let app = TestApp::new().await;
    app.create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    client.get("/login").await;
    let missing = client
        .post_form_raw("/login", &[("email", "ada@example.com")], &[])
        .await;
    assert_eq!(missing.status, StatusCode::FORBIDDEN);
    let wrong = client
        .post_form("/login", &[("email", "ada@example.com"), ("csrf", "wrong")])
        .await;
    assert_eq!(wrong.status, StatusCode::FORBIDDEN);
    client.set_origin(Some("https://evil.example"));
    let foreign = client
        .post_form("/login", &[("email", "ada@example.com")])
        .await;
    assert_eq!(foreign.status, StatusCode::FORBIDDEN);
    client.set_origin(Some("null"));
    let null = client
        .post_form("/login", &[("email", "ada@example.com")])
        .await;
    assert_eq!(null.status, StatusCode::FORBIDDEN);
    client.set_origin(Some(TestApp::PUBLIC_URL));
    let ok = client
        .post_form("/login", &[("email", "ada@example.com")])
        .await;
    assert_eq!(ok.status, StatusCode::OK);
}

#[tokio::test]
async fn email_verified_only_after_code_check() {
    let app = TestApp::new().await;
    let ann = app
        .create_unverified_user(P, "ann@example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    // A password sign-in doesn't verify the address.
    let done = password_login(&mut client, "", "ann@example.com", TestApp::PASSWORD).await;
    assert_eq!(done.location(), Some("/verify"));
    let page = client.get("/verify").await;
    let flow = flow_of(&page);
    let code = code_for(&app, "ann@example.com").await;
    let unverified = || async {
        app.store()
            .find_user_by_id(P, &ann.id)
            .await
            .unwrap()
            .unwrap()
            .email_verified_at
            .is_none()
    };
    assert!(unverified().await);
    // A wrong code doesn't either.
    let wrong = if code == "000000" { "000001" } else { "000000" };
    client
        .post_form("/verify", &[("flow", &flow), ("code", wrong)])
        .await;
    assert!(unverified().await);
    // Sign-up with an address that has an account doesn't touch it.
    let mut squatter = browser(&app);
    squatter.get("/signup").await;
    let fake = squatter
        .post_form(
            "/signup",
            &[
                ("given_name", "Mallory"),
                ("email", "ann@example.com"),
                ("password", NEW_PASSWORD),
            ],
        )
        .await;
    for guess in ["000000", "111111", "123456", "999999", "424242"] {
        squatter
            .post_form("/verify", &[("flow", &flow_of(&fake)), ("code", guess)])
            .await;
    }
    assert!(unverified().await);
    // The right code does.
    let ok = client
        .post_form("/verify", &[("flow", &flow), ("code", &code)])
        .await;
    assert_eq!(ok.status, StatusCode::SEE_OTHER);
    assert!(!unverified().await);
}
