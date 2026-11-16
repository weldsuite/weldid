//! Passkeys end to end with a software authenticator (`passkey_support`):
//! registration from the account page and during forced enrolment, a
//! passkey as the second step, signing in with a passkey alone, and what
//! must fail: another origin or RP ID, no user verification, a signature
//! counter that went backwards (a cloned authenticator), a ceremony used
//! twice or in another browser, another account's passkey. See rules 2, 3
//! and 12 and THREAT-MODEL.md (passkey RP ID, sealed ceremony state).

use http::StatusCode;
use time::Duration;
use weldid_core::Issuer;
use weldid_server::testing::{TestApp, TestClient, TestResponse, pkce_pair};
use weldid_store::users::User;

use crate::mfa_support::recovery_codes_on_page;
use crate::oidc_support::{AuthorizeRequest, payload, redeem_public};
use crate::passkey_support::{Ceremony, SoftPasskey, options, post_answer};
use crate::signin_support::{P, S, browser, mails_to, password_login};

async fn signed_in(app: &TestApp, issuer: Issuer, email: &str) -> (User, TestClient) {
    let user = app.create_user(issuer, email, TestApp::PASSWORD).await;
    let mut client = browser(app);
    app.sign_in_as(&mut client, issuer, &user).await;
    (user, client)
}

/// Adds a passkey from the account page; returns it and the response.
async fn add_passkey(
    client: &mut TestClient,
    ceremony: &Ceremony<'_>,
) -> (SoftPasskey, TestResponse) {
    let page = client.get("/account/two-step").await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text());
    let offered = options(client, "/account/two-step/passkey/options", None).await;
    assert_eq!(offered.status, StatusCode::OK, "{}", offered.text());
    let (passkey, answer) = SoftPasskey::register(&offered.json(), ceremony, true);
    let done = post_answer(
        client,
        "/account/two-step/passkey",
        &answer,
        &[("name", "Laptop")],
    )
    .await;
    (passkey, done)
}

async fn passkeys_of(app: &TestApp, issuer: Issuer, user: &User) -> usize {
    app.store()
        .list_webauthn_credentials(issuer, &user.id)
        .await
        .unwrap()
        .len()
}

#[tokio::test]
async fn passkey_registration_and_second_step_end_to_end() {
    let app = TestApp::new().await;
    let (ada, mut client) = signed_in(&app, P, "ada@example.com").await;
    let (mut passkey, page) = add_passkey(&mut client, &Ceremony::default()).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text());
    // The first second factor comes with recovery codes, shown once.
    assert_eq!(recovery_codes_on_page(&page).len(), 10, "{}", page.text());
    let listed = client.get("/account/two-step").await.text();
    assert!(listed.contains("Laptop"), "{listed}");
    let stored = app
        .store()
        .list_webauthn_credentials(P, &ada.id)
        .await
        .unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].credential_id, passkey.credential_id);
    assert!(stored[0].backup_eligible && stored[0].backup_state);
    // Audited, published and emailed.
    let audit = app
        .store()
        .list_audit_events_for_user(P, &ada.id, 20)
        .await
        .unwrap();
    assert!(audit.iter().any(|e| e.kind == "second_factor_added"));
    let outbox = app
        .store()
        .list_outbox_events_after(P, 0, 20)
        .await
        .unwrap();
    assert!(outbox.iter().any(|e| e.kind == "user.updated"));
    let mails = mails_to(&app, "ada@example.com", 1).await;
    assert!(
        mails
            .iter()
            .any(|m| m.subject.contains("passkey was added")),
        "{mails:?}"
    );

    // Signing in again: the password, then the passkey.
    let mut other = browser(&app);
    let first = password_login(&mut other, "", "ada@example.com", TestApp::PASSWORD).await;
    assert_eq!(first.location(), Some("/mfa"));
    let challenge = other.get("/mfa").await;
    assert_eq!(challenge.status, StatusCode::OK);
    assert!(
        challenge
            .text()
            .contains("data-options=\"/mfa/passkey/options\"")
    );
    assert_eq!(
        other.get("/account").await.location(),
        Some("/mfa"),
        "one factor isn't enough once a passkey is set up"
    );
    let offered = options(&mut other, "/mfa/passkey/options", None).await;
    assert_eq!(offered.status, StatusCode::OK, "{}", offered.text());
    let allowed = offered.json()["publicKey"]["allowCredentials"].clone();
    assert_eq!(allowed.as_array().map(Vec::len), Some(1), "{allowed}");
    let answer = passkey.assert(&offered.json(), &Ceremony::default());
    let done = post_answer(&mut other, "/mfa/passkey", &answer, &[]).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.text());
    assert_eq!(done.location(), Some("/account"));
    assert_eq!(other.get("/account").await.status, StatusCode::OK);
    let used = app
        .store()
        .list_webauthn_credentials(P, &ada.id)
        .await
        .unwrap();
    assert_eq!(used[0].sign_count, 2);
    assert!(used[0].last_used_at.is_some());
}

#[tokio::test]
async fn passkey_sign_in_is_both_factors() {
    let app = TestApp::new().await;
    let (ada, mut setup) = signed_in(&app, P, "ada@example.com").await;
    let (mut passkey, _) = add_passkey(&mut setup, &Ceremony::default()).await;

    // An app asks; the person picks their passkey, no email typed.
    let mut client = browser(&app);
    let (verifier, challenge) = pkce_pair();
    let request = AuthorizeRequest::new(P, TestApp::PUBLIC_CLIENT, TestApp::PUBLIC_REDIRECT)
        .scope("openid email")
        .challenge(&challenge);
    let start = client.get(&request.path()).await;
    let login = start.location().unwrap().to_owned();
    assert!(login.starts_with("/login?ar="), "{login}");
    let page = client.get(&login).await;
    assert!(page.text().contains("autocomplete=\"username webauthn\""));
    let ar = page.form_field("ar").unwrap();
    let offered = options(&mut client, "/passkey/login/options", None).await;
    assert_eq!(offered.status, StatusCode::OK, "{}", offered.text());
    let empty = offered.json()["publicKey"]["allowCredentials"].clone();
    assert!(
        empty.is_null() || empty.as_array().is_some_and(Vec::is_empty),
        "discoverable: {empty}"
    );
    let answer = passkey.assert(&offered.json(), &Ceremony::default());
    let done = post_answer(&mut client, "/passkey/login", &answer, &[("ar", &ar)]).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.text());
    let location = done.location().unwrap();
    assert!(
        location.starts_with(&format!("{}?code=", TestApp::PUBLIC_REDIRECT)),
        "{location}"
    );
    let code = done.location_param("code").unwrap();
    let tokens = redeem_public(
        &mut client,
        P,
        TestApp::PUBLIC_CLIENT,
        TestApp::PUBLIC_REDIRECT,
        &code,
        &verifier,
    )
    .await;
    assert_eq!(tokens.status, StatusCode::OK, "{}", tokens.text());
    let claims = payload(tokens.json()["id_token"].as_str().unwrap());
    assert_eq!(claims["sub"], ada.id.as_str());
    assert_eq!(claims["acr"], "mfa");
    let amr: Vec<&str> = claims["amr"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        amr.contains(&"hwk") && amr.contains(&"user") && amr.contains(&"mfa"),
        "{amr:?}"
    );
}

#[tokio::test]
async fn a_staff_member_sets_up_a_passkey_during_sign_in() {
    let app = TestApp::new().await;
    let eve = app
        .create_user(S, "eve@example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    let first = password_login(&mut client, "/staff", "eve@example.com", TestApp::PASSWORD).await;
    assert_eq!(first.location(), Some("/staff/mfa"));
    assert_eq!(
        client.get("/staff/mfa").await.location(),
        Some("/staff/mfa/enroll")
    );
    let page = client.get("/staff/mfa/enroll").await;
    assert_eq!(page.status, StatusCode::OK);
    let offered = options(&mut client, "/staff/mfa/enroll/passkey/options", None).await;
    assert_eq!(offered.status, StatusCode::OK, "{}", offered.text());
    let (_, answer) = SoftPasskey::register(&offered.json(), &Ceremony::default(), false);
    let codes = post_answer(&mut client, "/staff/mfa/enroll/passkey", &answer, &[]).await;
    assert_eq!(codes.status, StatusCode::OK, "{}", codes.text());
    assert_eq!(recovery_codes_on_page(&codes).len(), 10);
    assert_eq!(passkeys_of(&app, S, &eve).await, 1);
    let done = client.post_form("/staff/mfa/continue", &[]).await;
    assert_eq!(done.location(), Some("/staff/account"));
    assert_eq!(client.get("/staff/account").await.status, StatusCode::OK);
}

#[tokio::test]
async fn registration_from_another_origin_or_rp_id_is_refused() {
    let app = TestApp::new().await;
    let (ada, mut client) = signed_in(&app, P, "ada@example.com").await;
    for ceremony in [
        Ceremony {
            origin: "https://evil.example",
            ..Ceremony::default()
        },
        Ceremony {
            origin: "http://localhost:8081",
            ..Ceremony::default()
        },
        Ceremony {
            rp_id: "evil.example",
            ..Ceremony::default()
        },
        Ceremony {
            user_verified: false,
            ..Ceremony::default()
        },
    ] {
        let (_, page) = add_passkey(&mut client, &ceremony).await;
        assert_eq!(
            page.status,
            StatusCode::BAD_REQUEST,
            "{ceremony:?}: {}",
            page.text()
        );
        assert!(
            page.text().contains("passkey couldn"),
            "{ceremony:?}: {}",
            page.text()
        );
    }
    assert_eq!(passkeys_of(&app, P, &ada).await, 0);
}

/// Ada with a passkey, and a browser that proved her password and is at the
/// passkey step with options in hand.
async fn at_passkey_step(app: &TestApp) -> (User, SoftPasskey, TestClient, serde_json::Value) {
    let (ada, mut setup) = signed_in(app, P, "ada@example.com").await;
    let (passkey, page) = add_passkey(&mut setup, &Ceremony::default()).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text());
    let mut client = browser(app);
    password_login(&mut client, "", "ada@example.com", TestApp::PASSWORD).await;
    client.get("/mfa").await;
    let offered = options(&mut client, "/mfa/passkey/options", None).await;
    assert_eq!(offered.status, StatusCode::OK, "{}", offered.text());
    (ada, passkey, client, offered.json())
}

#[tokio::test]
async fn assertions_from_another_origin_or_rp_id_are_refused() {
    let app = TestApp::new().await;
    let (_, mut passkey, mut client, _) = at_passkey_step(&app).await;
    for ceremony in [
        Ceremony {
            origin: "https://evil.example",
            ..Ceremony::default()
        },
        Ceremony {
            rp_id: "evil.example",
            ..Ceremony::default()
        },
        Ceremony {
            user_verified: false,
            ..Ceremony::default()
        },
    ] {
        let offered = options(&mut client, "/mfa/passkey/options", None).await;
        let answer = passkey.assert(&offered.json(), &ceremony);
        let refused = post_answer(&mut client, "/mfa/passkey", &answer, &[]).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{ceremony:?}");
        assert!(refused.text().contains("passkey couldn"), "{ceremony:?}");
        assert_eq!(client.get("/account").await.location(), Some("/mfa"));
    }
}

#[tokio::test]
async fn a_cloned_authenticator_is_refused_and_audited() {
    let app = TestApp::new().await;
    let (ada, mut passkey, mut client, offered) = at_passkey_step(&app).await;
    let answer = passkey.assert(&offered, &Ceremony::default());
    let done = post_answer(&mut client, "/mfa/passkey", &answer, &[]).await;
    assert_eq!(done.location(), Some("/account"));
    // A copy of the key that missed the last use reports an old counter.
    let mut clone = browser(&app);
    password_login(&mut clone, "", "ada@example.com", TestApp::PASSWORD).await;
    clone.get("/mfa").await;
    let offered = options(&mut clone, "/mfa/passkey/options", None).await;
    let stale = passkey.assert_with_counter(&offered.json(), &Ceremony::default(), passkey.counter);
    let refused = post_answer(&mut clone, "/mfa/passkey", &stale, &[]).await;
    assert_eq!(
        refused.status,
        StatusCode::BAD_REQUEST,
        "{}",
        refused.text()
    );
    assert_eq!(clone.get("/account").await.location(), Some("/mfa"));
    let audit = app
        .store()
        .list_audit_events_for_user(P, &ada.id, 30)
        .await
        .unwrap();
    assert!(
        audit.iter().any(|e| e.kind == "passkey_counter_regressed"),
        "{:?}",
        audit.iter().map(|e| e.kind.as_str()).collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn a_ceremony_works_once_in_its_own_browser_for_five_minutes() {
    let app = TestApp::new().await;
    let (_, mut passkey, mut client, offered) = at_passkey_step(&app).await;
    let answer = passkey.assert(&offered, &Ceremony::default());

    // Another browser at the same step can't finish this one's ceremony.
    let mut other = browser(&app);
    password_login(&mut other, "", "ada@example.com", TestApp::PASSWORD).await;
    other.get("/mfa").await;
    let elsewhere = post_answer(&mut other, "/mfa/passkey", &answer, &[]).await;
    assert_eq!(elsewhere.status, StatusCode::BAD_REQUEST);
    assert!(elsewhere.text().contains("passkey request expired"));

    // Used once; the same answer again finds no ceremony.
    let done = post_answer(&mut client, "/mfa/passkey", &answer, &[]).await;
    assert_eq!(done.location(), Some("/account"));
    let mut again = browser(&app);
    password_login(&mut again, "", "ada@example.com", TestApp::PASSWORD).await;
    again.get("/mfa").await;
    let replayed = post_answer(&mut again, "/mfa/passkey", &answer, &[]).await;
    assert_eq!(replayed.status, StatusCode::BAD_REQUEST);

    // A ceremony expires after five minutes.
    let offered = options(&mut again, "/mfa/passkey/options", None).await;
    let late = passkey.assert(&offered.json(), &Ceremony::default());
    app.advance(Duration::minutes(5) + Duration::seconds(1));
    let expired = post_answer(&mut again, "/mfa/passkey", &late, &[]).await;
    assert!(
        expired.text().contains("passkey request expired"),
        "{}",
        expired.text()
    );
}

#[tokio::test]
async fn another_accounts_passkey_is_not_a_second_factor() {
    let app = TestApp::new().await;
    let (_, mut ada_key, _, _) = at_passkey_step(&app).await;
    let (bob, mut bob_setup) = signed_in(&app, P, "bob@example.com").await;
    let (_, page) = add_passkey(&mut bob_setup, &Ceremony::default()).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text());
    let mut client = browser(&app);
    password_login(&mut client, "", "bob@example.com", TestApp::PASSWORD).await;
    client.get("/mfa").await;
    let offered = options(&mut client, "/mfa/passkey/options", None).await;
    // Ada's key answers Bob's challenge.
    let answer = ada_key.assert(&offered.json(), &Ceremony::default());
    let refused = post_answer(&mut client, "/mfa/passkey", &answer, &[]).await;
    assert_eq!(
        refused.status,
        StatusCode::BAD_REQUEST,
        "{}",
        refused.text()
    );
    assert_eq!(client.get("/account").await.location(), Some("/mfa"));
    // Nor does it sign in to the other issuer, where Ada has no account.
    let mut staff = browser(&app);
    staff.get("/staff/login").await;
    let offered = options(&mut staff, "/staff/passkey/login/options", None).await;
    let answer = ada_key.assert(&offered.json(), &Ceremony::default());
    let unknown = post_answer(&mut staff, "/staff/passkey/login", &answer, &[]).await;
    assert_eq!(unknown.status, StatusCode::BAD_REQUEST);
    assert!(staff.cookie("__Host-weldid_staff_session").is_some());
    assert_eq!(passkeys_of(&app, P, &bob).await, 1);
}

#[tokio::test]
async fn passkey_options_need_the_csrf_header_and_the_right_step() {
    let app = TestApp::new().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    client.get("/login").await;
    // No token, a wrong token: refused before anything is stored.
    for csrf in [Some(""), Some("not-the-token")] {
        let refused = options(&mut client, "/passkey/login/options", csrf).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN);
    }
    // Identify-only (an email typed, nothing proven): no registration and no
    // passkey check for that account.
    client
        .post_form("/login", &[("email", "ada@example.com")])
        .await;
    for path in ["/mfa/enroll/passkey/options", "/mfa/passkey/options"] {
        let refused = options(&mut client, path, None).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{path}");
        assert_eq!(refused.json()["error"], "not_allowed", "{path}");
    }
    // The account page's options need a signed-in session.
    let anonymous = options(&mut client, "/account/two-step/passkey/options", None).await;
    assert_eq!(anonymous.status, StatusCode::SEE_OTHER);
    // A stale signed-in session: "sign in again" for the script.
    app.sign_in_as(&mut client, P, &ada).await;
    client.get("/account/two-step").await;
    app.advance(Duration::minutes(11));
    let stale = options(&mut client, "/account/two-step/passkey/options", None).await;
    assert_eq!(stale.status, StatusCode::FORBIDDEN);
    assert_eq!(stale.json()["error"], "reauth_required");
    let posted = client
        .post_form("/account/two-step/passkey", &[("credential", "")])
        .await;
    assert_eq!(posted.location(), Some("/login"));
    assert_eq!(passkeys_of(&app, P, &ada).await, 0);
}
