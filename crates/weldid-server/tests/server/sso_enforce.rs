//! Enforced SSO (rule 2: checked by the handler that does the work, and by
//! the assessment): an address of a connection that enforces SSO signs in
//! through its IdP only. The other methods disappear from the pages and are
//! refused by their handlers before a password or code is looked at;
//! binding a session with any other first factor is refused; existing
//! sessions and refresh tokens stop; the SSO sign-in can't be disconnected.
//! Turning enforcement off through the admin API is the way back.

use http::StatusCode;
use serde_json::json;
use weldid_core::Issuer;
use weldid_server::testing::TestApp;
use weldid_store::federation::NewLinkedIdentity;

use crate::federation_support::{MockIdp, Person, app_with, sign_in_with, social_toml};
use crate::oidc_support::{public_code, redeem_public, refresh_public};
use crate::signin_support::{code_for, flow_of, mails_to, settle, start_login};
use crate::sso_support::{
    ACME, connect, email_step, is_sso_page, patch_connection, sso_app, sso_sign_in,
};

const P: Issuer = Issuer::Platform;

#[tokio::test]
async fn enforced_sso_offers_no_other_way_to_sign_in() {
    let (idp, app) = sso_app().await;
    let acme = connect(&app, &idp, ACME, "acme", "acme.com", json!({})).await;
    let id = acme["id"].as_str().unwrap();
    app.create_user(P, "ada@acme.com", TestApp::PASSWORD).await;
    // A sign-in started before enforcement: the methods page.
    let mut early = app.client();
    email_step(&mut early, "ada@acme.com").await;
    let methods = early
        .post_form("/login", &[("email", "ada@acme.com"), ("method", "other")])
        .await;
    assert!(methods.text().contains("/login/password"));
    let early_flow = flow_of(&methods);

    patch_connection(&app, ACME, id, &json!({ "enforceSso": true })).await;

    // The email step: SSO only, also when another method is asked for.
    let mut browser = app.client();
    let page = email_step(&mut browser, "ada@acme.com").await;
    assert!(is_sso_page(&page));
    let text = page.text();
    assert!(text.contains("requires single sign-on"));
    assert!(!text.contains("name=\"method\""));
    let other = browser
        .post_form("/login", &[("email", "ada@acme.com"), ("method", "other")])
        .await;
    assert!(is_sso_page(&other));
    assert!(!other.text().contains("/login/password"));

    // The handlers refuse before looking at the password or sending a code
    // (the right password and a wrong one get the same page).
    for password in [TestApp::PASSWORD, "wrong password"] {
        let refused = early
            .post_form(
                "/login/password",
                &[("flow", &early_flow), ("password", password)],
            )
            .await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN);
        assert!(is_sso_page(&refused), "{}", refused.text());
    }
    let send = early
        .post_form("/login/code/send", &[("flow", &early_flow)])
        .await;
    assert!(is_sso_page(&send));
    let code = early
        .post_form("/login/code", &[("flow", &early_flow), ("code", "123456")])
        .await;
    assert!(is_sso_page(&code));
    // No password reset and no sign-up for the address either.
    let mut browser = app.client();
    browser.get("/forgot").await;
    let forgot = browser
        .post_form("/forgot", &[("email", "ada@acme.com")])
        .await;
    assert!(is_sso_page(&forgot));
    let mut browser = app.client();
    browser.get("/signup").await;
    let signup = browser
        .post_form(
            "/signup",
            &[
                ("given_name", "Bob"),
                ("family_name", ""),
                ("email", "bob@acme.com"),
                ("password", crate::signin_support::NEW_PASSWORD),
            ],
        )
        .await;
    assert!(is_sso_page(&signup));
    settle(&app).await;
    assert!(
        mails_to(&app, "ada@acme.com", 0).await.is_empty(),
        "no code or reset email"
    );
    assert!(
        app.store()
            .find_user_by_email(P, "bob@acme.com")
            .await
            .unwrap()
            .is_none()
    );
    // The SSO sign-in still works, and signs in the existing account.
    let mut browser = app.client();
    let done = sso_sign_in(&app, &idp, &mut browser, "ada@acme.com", "idp-ada").await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.text());
    assert_eq!(browser.get("/account").await.status, StatusCode::OK);

    // Turned off again (a broken IdP's recovery): the password works.
    patch_connection(&app, ACME, id, &json!({ "enforceSso": false })).await;
    let mut browser = app.client();
    email_step(&mut browser, "ada@acme.com").await;
    let methods = browser
        .post_form("/login", &[("email", "ada@acme.com"), ("method", "other")])
        .await;
    let signed = browser
        .post_form(
            "/login/password",
            &[
                ("flow", &flow_of(&methods)),
                ("password", TestApp::PASSWORD),
            ],
        )
        .await;
    assert_eq!(signed.status, StatusCode::SEE_OTHER);
    assert_eq!(signed.location(), Some("/account"));
}

#[tokio::test]
async fn enforcing_sso_stops_existing_sessions_and_refresh_tokens() {
    let (idp, app) = sso_app().await;
    let acme = connect(&app, &idp, ACME, "acme", "acme.com", json!({})).await;
    let ada = app.create_user(P, "ada@acme.com", TestApp::PASSWORD).await;
    let mut browser = app.client();
    let login = start_login(&mut browser, "", "ada@acme.com").await;
    assert!(is_sso_page(&login));
    app.sign_in_as(&mut browser, P, &ada).await;
    let (code, verifier) = public_code(
        &mut browser,
        P,
        TestApp::PUBLIC_CLIENT,
        TestApp::PUBLIC_REDIRECT,
        "openid email offline_access",
    )
    .await;
    let tokens = redeem_public(
        &mut browser,
        P,
        TestApp::PUBLIC_CLIENT,
        TestApp::PUBLIC_REDIRECT,
        &code,
        &verifier,
    )
    .await
    .json();
    let refresh = tokens["refresh_token"].as_str().unwrap().to_owned();
    assert_eq!(browser.get("/account").await.status, StatusCode::OK);

    patch_connection(
        &app,
        ACME,
        acme["id"].as_str().unwrap(),
        &json!({ "enforceSso": true }),
    )
    .await;
    // The password session no longer opens the account pages, nor refreshes.
    let account = browser.get("/account").await;
    assert_eq!(account.status, StatusCode::SEE_OTHER);
    assert_eq!(account.location(), Some("/login"));
    let refused = refresh_public(&mut browser, P, TestApp::PUBLIC_CLIENT, &refresh, None).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert_eq!(refused.json()["error"], "invalid_grant");
}

#[tokio::test]
async fn a_social_sign_in_is_refused_where_sso_is_enforced() {
    let idp = MockIdp::start().await;
    let app = app_with(&idp, &social_toml(&["google"])).await;
    let acme = connect(
        &app,
        &idp,
        ACME,
        "acme",
        "acme.com",
        json!({ "enforceSso": true }),
    )
    .await;
    let ada = app.create_user(P, "ada@acme.com", TestApp::PASSWORD).await;
    // Google linked before the workspace turned SSO on.
    app.store()
        .create_linked_identity(
            app.store().pool(),
            P,
            &NewLinkedIdentity {
                id: weldid_core::ids::generate("fid"),
                user_id: ada.id.clone(),
                provider_id: "google".to_owned(),
                provider_issuer: idp.issuer("google"),
                subject: "g-ada".to_owned(),
                email: Some("ada@acme.com".to_owned()),
            },
            app.now(),
        )
        .await
        .unwrap();
    let mut browser = app.client();
    let refused = sign_in_with(
        &app,
        &idp,
        &mut browser,
        "google",
        &Person::new("g-ada", "ada@acme.com", true),
    )
    .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.text());
    assert!(refused.text().contains("Sign in through your organization"));
    let sessions: i64 = sqlx::query_scalar(
        "select count(*) from sessions where user_id = $1 and revoked_at is null",
    )
    .bind(ada.id.as_str())
    .fetch_one(app.store().pool())
    .await
    .unwrap();
    assert_eq!(sessions, 0);
    // The SSO sign-in works; the linked page offers no social account.
    let done = sso_sign_in(&app, &idp, &mut browser, "ada@acme.com", "idp-ada").await;
    assert_eq!(done.status, StatusCode::SEE_OTHER);
    let linked = browser.get("/account/linked").await;
    assert!(!linked.text().contains("/federation/google/start"));
    let _ = acme;
}

#[tokio::test]
async fn an_sso_sign_in_the_organization_requires_cannot_be_disconnected() {
    let (idp, app) = sso_app().await;
    let acme = connect(
        &app,
        &idp,
        ACME,
        "acme",
        "acme.com",
        json!({ "enforceSso": true }),
    )
    .await;
    let ada = app.create_user(P, "ada@acme.com", TestApp::PASSWORD).await;
    let mut browser = app.client();
    let done = sso_sign_in(&app, &idp, &mut browser, "ada@acme.com", "idp-ada").await;
    assert_eq!(done.status, StatusCode::SEE_OTHER);
    let page = browser.get("/account/linked").await;
    assert_eq!(page.status, StatusCode::OK);
    let text = page.text().replace("&#x2f;", "/");
    assert!(text.contains("acme SSO") && text.contains("Single sign-on"));
    assert!(text.contains("Required by your organization"));
    assert!(!text.contains("/account/linked/unlink"));
    let identity = &app
        .store()
        .list_linked_identities(P, &ada.id)
        .await
        .unwrap()[0];
    let refused = browser
        .post_form("/account/linked/unlink", &[("identity", &identity.id)])
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert!(refused.text().contains("can&#x27;t be disconnected"));
    assert_eq!(
        app.store()
            .list_linked_identities(P, &ada.id)
            .await
            .unwrap()
            .len(),
        1
    );

    // Not enforced: an ordinary linked sign-in (the account has a password).
    patch_connection(
        &app,
        ACME,
        acme["id"].as_str().unwrap(),
        &json!({ "enforceSso": false }),
    )
    .await;
    let page = browser.get("/account/linked").await;
    assert!(
        page.text()
            .replace("&#x2f;", "/")
            .contains("/account/linked/unlink")
    );
    let unlinked = browser
        .post_form("/account/linked/unlink", &[("identity", &identity.id)])
        .await;
    assert_eq!(unlinked.status, StatusCode::OK, "{}", unlinked.text());
    assert!(
        app.store()
            .list_linked_identities(P, &ada.id)
            .await
            .unwrap()
            .is_empty()
    );
}

/// An address whose connection enforces SSO can't be changed to an address
/// outside that connection (rule 2): the person would keep signing in with a
/// password or a code after the workspace's IdP offboards them. Checked when
/// the change starts and again when its code is entered.
#[tokio::test]
async fn an_address_under_enforced_sso_cannot_move_off_its_connection() {
    let (idp, app) = sso_app().await;
    let acme = connect(&app, &idp, ACME, "acme", "acme.com", json!({})).await;
    let id = acme["id"].as_str().unwrap();
    let ada = app.create_user(P, "ada@acme.com", TestApp::PASSWORD).await;
    let mut browser = app.client();
    let done = sso_sign_in(&app, &idp, &mut browser, "ada@acme.com", "idp-ada").await;
    assert_eq!(done.status, StatusCode::SEE_OTHER);

    // Not enforced yet: a change starts (the code goes to the new address).
    browser.get("/account").await;
    let started = browser
        .post_form("/account/email", &[("new_email", "ada@gmail.example")])
        .await;
    assert_eq!(started.status, StatusCode::OK, "{}", started.text());
    let flow = flow_of(&started);
    let code = code_for(&app, "ada@gmail.example").await;

    // Enforcement starts before the code is entered: no change.
    patch_connection(&app, ACME, id, &json!({ "enforceSso": true })).await;
    let refused = browser
        .post_form("/account/email/verify", &[("flow", &flow), ("code", &code)])
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.text());
    // Nor does a new change start.
    browser.get("/account").await;
    let again = browser
        .post_form("/account/email", &[("new_email", "ada@gmail.example")])
        .await;
    assert_eq!(again.status, StatusCode::FORBIDDEN, "{}", again.text());
    let user = app
        .store()
        .find_user_by_id(P, &ada.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(user.email_normalized, "ada@acme.com");
}
