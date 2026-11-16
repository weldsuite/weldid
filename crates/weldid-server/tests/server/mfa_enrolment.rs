//! Setting up and changing second factors (rule 3): forced enrolment during
//! sign-in (an authenticator app, then the recovery codes shown once, then
//! the app); the account's two-step page (add, remove, new codes); and
//! everything that must be refused: an identify-only or stale session, a
//! session that hasn't proved the factor the account already has, a setup
//! of another session, a GET, another account's passkey id, and removing
//! the last factor where the issuer requires one. Zitadel's
//! GHSA-45f2-5q3r-xgg6, GHSA-pq2q-2c6r-75c4, GHSA-72q5-mv5c-vxv4 and
//! GHSA-9vfg-mj6p-vwjc.

use http::StatusCode;
use time::Duration;
use weldid_core::Issuer;
use weldid_core::factor::FactorKind;
use weldid_server::testing::{TestApp, TestClient, pkce_pair};
use weldid_store::second_factors::EnrolledFactors;
use weldid_store::users::User;

use crate::mfa_support::{
    code_now, enrol_totp, give_recovery_codes, key_on_page, recovery_codes_on_page, wrong_code,
};
use crate::oidc_support::{AuthorizeRequest, authorize};
use crate::passkey_support::{Ceremony, SoftPasskey, options, post_answer};
use crate::signin_support::{P, S, browser, mails_to, password_login};

async fn enrolled(app: &TestApp, issuer: Issuer, user: &User) -> EnrolledFactors {
    app.store()
        .enrolled_second_factors(issuer, &user.id)
        .await
        .unwrap()
}

/// `user` signed in with the password and, when they have one, the second
/// factor `extra`, both proven now.
async fn signed_in(
    app: &TestApp,
    issuer: Issuer,
    user: &User,
    extra: Option<FactorKind>,
) -> TestClient {
    let mut client = browser(app);
    let session = app.sign_in_as(&mut client, issuer, user).await;
    if let Some(kind) = extra {
        app.add_session_factor(issuer, &session, kind).await;
    }
    client
}

#[tokio::test]
async fn forced_enrolment_sets_up_an_app_shows_the_codes_once_then_finishes() {
    let app = TestApp::new().await;
    let eve = app
        .create_user(S, "eve@example.com", TestApp::PASSWORD)
        .await;
    let (_, challenge) = pkce_pair();
    let request = AuthorizeRequest::new(S, TestApp::STAFF_CLIENT, TestApp::STAFF_REDIRECT)
        .scope("openid email")
        .challenge(&challenge);
    let mut client = browser(&app);
    let start = authorize(&mut client, &request).await;
    let login = client.get(start.location().unwrap()).await;
    let ar = login.form_field("ar").unwrap();
    let methods = client
        .post_form("/staff/login", &[("email", "eve@example.com"), ("ar", &ar)])
        .await;
    let flow = methods.form_field("flow").unwrap();
    let first = client
        .post_form(
            "/staff/login/password",
            &[("flow", &flow), ("password", TestApp::PASSWORD)],
        )
        .await;
    let mfa = client.get(first.location().unwrap()).await;
    let enroll_path = mfa.location().unwrap().to_owned();
    assert_eq!(enroll_path, format!("/staff/mfa/enroll?ar={ar}"));
    let choose = client.get(&enroll_path).await;
    assert_eq!(choose.status, StatusCode::OK);
    // Loading the page set nothing up.
    assert_eq!(enrolled(&app, S, &eve).await, EnrolledFactors::default());

    let setup = client
        .post_form("/staff/mfa/enroll/totp", &[("ar", &ar)])
        .await;
    assert_eq!(setup.status, StatusCode::OK, "{}", setup.text());
    let secret = key_on_page(&setup);
    let setup_id = setup.form_field("setup").unwrap();
    assert!(setup.text().contains("<svg class=\"qr\""));
    let wrong = client
        .post_form(
            "/staff/mfa/enroll/totp/confirm",
            &[
                ("setup", &setup_id),
                ("code", &wrong_code(&app, &secret)),
                ("ar", &ar),
            ],
        )
        .await;
    assert_eq!(wrong.status, StatusCode::BAD_REQUEST);
    assert!(wrong.text().contains("f-code-error"));
    assert!(!enrolled(&app, S, &eve).await.totp);

    let codes_page = client
        .post_form(
            "/staff/mfa/enroll/totp/confirm",
            &[
                ("setup", &setup_id),
                ("code", &code_now(&app, &secret)),
                ("ar", &ar),
            ],
        )
        .await;
    assert_eq!(codes_page.status, StatusCode::OK, "{}", codes_page.text());
    let codes = recovery_codes_on_page(&codes_page);
    assert_eq!(codes.len(), 10);
    assert!(codes_page.text().contains("data:text/plain"));
    let now = enrolled(&app, S, &eve).await;
    assert!(now.totp);
    assert_eq!(now.unused_recovery_codes, 10);
    let mails = mails_to(&app, "eve@example.com", 1).await;
    assert!(
        mails
            .iter()
            .any(|m| m.subject.contains("authenticator app was added"))
    );
    // Nothing of the codes is in a mail.
    assert!(mails.iter().all(|m| !m.text.contains(&codes[0])));

    let done = client
        .post_form("/staff/mfa/continue", &[("ar", &ar)])
        .await;
    assert!(
        done.location_param("code").is_some(),
        "{:?}",
        done.location()
    );
    // The setup can't be confirmed twice.
    let again = client
        .post_form(
            "/staff/mfa/enroll/totp/confirm",
            &[("setup", &setup_id), ("code", &code_now(&app, &secret))],
        )
        .await;
    assert_ne!(again.status, StatusCode::OK);
}

#[tokio::test]
async fn enrolment_refuses_identify_only_stale_and_unproven_sessions() {
    let app = TestApp::new().await;
    let eve = app
        .create_user(S, "eve@example.com", TestApp::PASSWORD)
        .await;
    // Identify-only: an email typed, nothing proven.
    let mut client = browser(&app);
    client.get("/staff/login").await;
    client
        .post_form("/staff/login", &[("email", "eve@example.com")])
        .await;
    assert_eq!(
        client.get("/staff/mfa/enroll").await.location(),
        Some("/staff/login")
    );
    let refused = client.post_form("/staff/mfa/enroll/totp", &[]).await;
    assert_eq!(refused.location(), Some("/staff/login"));
    assert!(refused.form_field("setup").is_none());

    // A first factor older than ten minutes: prove it again first.
    let mut stale = browser(&app);
    password_login(&mut stale, "/staff", "eve@example.com", TestApp::PASSWORD).await;
    assert_eq!(stale.get("/staff/mfa/enroll").await.status, StatusCode::OK);
    app.advance(Duration::minutes(11));
    assert_eq!(
        stale.get("/staff/mfa/enroll").await.location(),
        Some("/staff/login")
    );
    let refused = stale.post_form("/staff/mfa/enroll/totp", &[]).await;
    assert_eq!(refused.location(), Some("/staff/login"));
    assert_eq!(enrolled(&app, S, &eve).await, EnrolledFactors::default());

    // An account that has a second factor adds the next one only after
    // proving it: the sign-in enrolment sends a password-only session to
    // the code step.
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    enrol_totp(&app, P, &ada).await;
    let mut password_only = signed_in(&app, P, &ada, None).await;
    let page = password_only.get("/mfa").await;
    assert_eq!(page.status, StatusCode::OK);
    let refused = password_only.post_form("/mfa/enroll/totp", &[]).await;
    assert_eq!(refused.location(), Some("/mfa"));
    let refused = password_only.post_form("/account/two-step/totp", &[]).await;
    assert_eq!(refused.location(), Some("/mfa"));
    let refused = options(&mut password_only, "/mfa/enroll/passkey/options", None).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(enrolled(&app, P, &ada).await.passkeys, 0);
}

#[tokio::test]
async fn a_setup_works_only_in_the_session_that_started_it() {
    let app = TestApp::new().await;
    let eve = app
        .create_user(S, "eve@example.com", TestApp::PASSWORD)
        .await;
    let mut first = browser(&app);
    password_login(&mut first, "/staff", "eve@example.com", TestApp::PASSWORD).await;
    first.get("/staff/mfa/enroll").await;
    let setup = first.post_form("/staff/mfa/enroll/totp", &[]).await;
    let secret = key_on_page(&setup);
    let setup_id = setup.form_field("setup").unwrap();
    // Eve's other browser (also past the password) posts the first one's
    // setup with the right code.
    let mut second = browser(&app);
    password_login(&mut second, "/staff", "eve@example.com", TestApp::PASSWORD).await;
    second.get("/staff/mfa/enroll").await;
    let refused = second
        .post_form(
            "/staff/mfa/enroll/totp/confirm",
            &[("setup", &setup_id), ("code", &code_now(&app, &secret))],
        )
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert!(
        refused.text().contains("This setup has expired"),
        "{}",
        refused.text()
    );
    assert!(!enrolled(&app, S, &eve).await.totp);
    // A setup expires after 15 minutes; the first factor must be recent
    // anyway, so sign in again before trying.
    app.advance(Duration::minutes(16));
    password_login(&mut first, "/staff", "eve@example.com", TestApp::PASSWORD).await;
    first.get("/staff/mfa/enroll").await;
    let late = first
        .post_form(
            "/staff/mfa/enroll/totp/confirm",
            &[("setup", &setup_id), ("code", &code_now(&app, &secret))],
        )
        .await;
    assert_eq!(late.status, StatusCode::BAD_REQUEST);
    assert!(!enrolled(&app, S, &eve).await.totp);
}

#[tokio::test]
async fn get_requests_never_set_up_a_factor() {
    let app = TestApp::new().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut client = signed_in(&app, P, &ada, None).await;
    for path in [
        "/account/two-step",
        "/account/two-step/totp",
        "/account/two-step/passkey",
        "/account/two-step/recovery-codes",
        "/mfa/enroll",
        "/mfa/enroll/totp",
        "/mfa/enroll/totp/confirm",
        "/mfa/enroll/passkey/options",
        "/passkey/login/options",
        "/mfa?method=totp",
    ] {
        let response = client.get(path).await;
        assert!(
            !response.status.is_server_error(),
            "{path}: {}",
            response.status
        );
    }
    assert_eq!(enrolled(&app, P, &ada).await, EnrolledFactors::default());
}

#[tokio::test]
async fn the_account_page_sets_up_and_removes_an_authenticator_app() {
    let app = TestApp::new().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut client = signed_in(&app, P, &ada, None).await;
    let page = client.get("/account/two-step").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.text().contains("badge-warning"), "off");

    let setup = client.post_form("/account/two-step/totp", &[]).await;
    assert_eq!(setup.status, StatusCode::OK, "{}", setup.text());
    assert!(
        setup
            .text()
            .contains("action=\"/account/two-step/totp/confirm\"")
    );
    let secret = key_on_page(&setup);
    let setup_id = setup.form_field("setup").unwrap();
    let codes = client
        .post_form(
            "/account/two-step/totp/confirm",
            &[("setup", &setup_id), ("code", &code_now(&app, &secret))],
        )
        .await;
    assert_eq!(codes.status, StatusCode::OK, "{}", codes.text());
    assert_eq!(recovery_codes_on_page(&codes).len(), 10);
    // The session proved the app while setting it up: the account stays open.
    let page = client.get("/account/two-step").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.text().contains("badge-success"), "on");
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
    let security = client.get("/account/security").await.text();
    assert!(security.contains("method added"), "{security}");

    let removed = client.post_form("/account/two-step/totp/remove", &[]).await;
    assert_eq!(removed.status, StatusCode::OK, "{}", removed.text());
    assert!(removed.text().contains("has been removed"));
    // No app or passkey left: the recovery codes went with it.
    assert_eq!(enrolled(&app, P, &ada).await, EnrolledFactors::default());
    let mails = mails_to(&app, "ada@example.com", 2).await;
    assert!(
        mails
            .iter()
            .any(|m| m.subject.contains("authenticator app was removed")),
        "{:?}",
        mails.iter().map(|m| m.subject.as_str()).collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn account_changes_need_a_recent_factor() {
    let app = TestApp::new().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    enrol_totp(&app, P, &ada).await;
    give_recovery_codes(&app, P, &ada.id).await;
    let mut client = signed_in(&app, P, &ada, Some(FactorKind::Totp)).await;
    let page = client.get("/account/two-step").await;
    assert_eq!(page.status, StatusCode::OK);
    app.advance(Duration::minutes(11));
    client.get("/account/two-step").await;
    for (path, fields) in [
        ("/account/two-step/totp", vec![]),
        ("/account/two-step/totp/remove", vec![]),
        ("/account/two-step/recovery-codes", vec![]),
        ("/account/two-step/passkey", vec![("credential", "{}")]),
        (
            "/account/two-step/passkey/rename",
            vec![("passkey", "pk_00000000000000000000000000"), ("name", "x")],
        ),
        (
            "/account/two-step/passkey/remove",
            vec![("passkey", "pk_00000000000000000000000000")],
        ),
    ] {
        let response = client.post_form(path, &fields).await;
        assert_eq!(response.status, StatusCode::SEE_OTHER, "{path}");
        assert_eq!(response.location(), Some("/login"), "{path}");
    }
    let still = enrolled(&app, P, &ada).await;
    assert!(still.totp);
    assert_eq!(still.unused_recovery_codes, 10);
}

#[tokio::test]
async fn the_last_factor_stays_where_the_issuer_requires_one() {
    let app = TestApp::new().await;
    let eve = app
        .create_user(S, "eve@example.com", TestApp::PASSWORD)
        .await;
    enrol_totp(&app, S, &eve).await;
    let mut client = signed_in(&app, S, &eve, Some(FactorKind::Totp)).await;
    let page = client.get("/staff/account/two-step").await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text());
    let refused = client
        .post_form("/staff/account/two-step/totp/remove", &[])
        .await;
    assert_eq!(refused.status, StatusCode::CONFLICT);
    assert!(
        refused
            .text()
            .contains("must keep two-step verification on")
    );
    assert!(enrolled(&app, S, &eve).await.totp);

    // With a passkey added, the app can go; then the passkey is the last.
    let offered = options(&mut client, "/staff/account/two-step/passkey/options", None).await;
    assert_eq!(offered.status, StatusCode::OK, "{}", offered.text());
    let (_, answer) = SoftPasskey::register(&offered.json(), &Ceremony::default(), false);
    let added = post_answer(
        &mut client,
        "/staff/account/two-step/passkey",
        &answer,
        &[("name", "YubiKey")],
    )
    .await;
    assert_eq!(added.status, StatusCode::OK, "{}", added.text());
    let removed = client
        .post_form("/staff/account/two-step/totp/remove", &[])
        .await;
    assert_eq!(removed.status, StatusCode::OK, "{}", removed.text());
    let passkey_id = app
        .store()
        .list_webauthn_credentials(S, &eve.id)
        .await
        .unwrap()[0]
        .id
        .as_str()
        .to_owned();
    let last = client
        .post_form(
            "/staff/account/two-step/passkey/remove",
            &[("passkey", &passkey_id)],
        )
        .await;
    assert_eq!(last.status, StatusCode::CONFLICT);
    assert_eq!(enrolled(&app, S, &eve).await.passkeys, 1);
}

#[tokio::test]
async fn new_recovery_codes_replace_the_old_ones() {
    let app = TestApp::new().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    enrol_totp(&app, P, &ada).await;
    let old = give_recovery_codes(&app, P, &ada.id).await;
    let mut client = signed_in(&app, P, &ada, Some(FactorKind::Totp)).await;
    client.get("/account/two-step").await;
    let page = client
        .post_form("/account/two-step/recovery-codes", &[])
        .await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text());
    let new = recovery_codes_on_page(&page);
    assert_eq!(new.len(), 10);
    assert!(new.iter().all(|code| !old.contains(code)));
    let mut later = browser(&app);
    password_login(&mut later, "", "ada@example.com", TestApp::PASSWORD).await;
    later.get("/mfa?method=recovery").await;
    let refused = later.post_form("/mfa/recovery", &[("code", &old[0])]).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    let done = later.post_form("/mfa/recovery", &[("code", &new[0])]).await;
    assert_eq!(done.location(), Some("/account"));
}

#[tokio::test]
async fn another_accounts_passkey_ids_change_nothing() {
    let app = TestApp::new().await;
    let bob = app
        .create_user(P, "bob@example.com", TestApp::PASSWORD)
        .await;
    let mut bobs = signed_in(&app, P, &bob, None).await;
    bobs.get("/account/two-step").await;
    let offered = options(&mut bobs, "/account/two-step/passkey/options", None).await;
    let (_, answer) = SoftPasskey::register(&offered.json(), &Ceremony::default(), false);
    post_answer(
        &mut bobs,
        "/account/two-step/passkey",
        &answer,
        &[("name", "Bob's key")],
    )
    .await;
    let bob_key = app
        .store()
        .list_webauthn_credentials(P, &bob.id)
        .await
        .unwrap()[0]
        .id
        .as_str()
        .to_owned();

    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut client = signed_in(&app, P, &ada, None).await;
    client.get("/account/two-step").await;
    let renamed = client
        .post_form(
            "/account/two-step/passkey/rename",
            &[("passkey", &bob_key), ("name", "Mine now")],
        )
        .await;
    assert_eq!(renamed.status, StatusCode::BAD_REQUEST);
    let removed = client
        .post_form("/account/two-step/passkey/remove", &[("passkey", &bob_key)])
        .await;
    assert_eq!(removed.status, StatusCode::BAD_REQUEST);
    let keys = app
        .store()
        .list_webauthn_credentials(P, &bob.id)
        .await
        .unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].name, "Bob's key");
    // Renaming one's own passkey works, within the length limit.
    let mine = bobs
        .post_form(
            "/account/two-step/passkey/rename",
            &[("passkey", &bob_key), ("name", "  Work   laptop ")],
        )
        .await;
    assert_eq!(mine.status, StatusCode::OK, "{}", mine.text());
    let too_long = bobs
        .post_form(
            "/account/two-step/passkey/rename",
            &[("passkey", &bob_key), ("name", "\u{7}bell")],
        )
        .await;
    assert_eq!(too_long.status, StatusCode::BAD_REQUEST);
    let keys = app
        .store()
        .list_webauthn_credentials(P, &bob.id)
        .await
        .unwrap();
    assert_eq!(keys[0].name, "Work laptop");
}
