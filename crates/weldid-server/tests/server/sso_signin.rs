//! Signing in through a workspace's identity provider: routing at the email
//! step, the first sign-in (a new account, or the existing account of the
//! address linked), later sign-ins by the IdP's id of the person, the
//! `sso.signed_in` event for WeldSuite, the account's second factor, and no
//! SSO on the staff issuer.

use http::StatusCode;
use serde_json::json;
use weldid_core::Issuer;
use weldid_server::testing::TestApp;

use crate::oidc_support::{AuthorizeRequest, authorize, payload, redeem_public};
use crate::signin_support::{flow_of, password_login, shape};
use crate::sso_support::{
    ACME, add_domain, begin_sso, connect, email_step, events_of, is_sso_page, patch_connection,
    sso_app, sso_callback, sso_claims, sso_sign_in, start_sso,
};

const P: Issuer = Issuer::Platform;

#[tokio::test]
async fn a_verified_domain_of_an_enabled_connection_routes_to_its_idp() {
    let (idp, app) = sso_app().await;
    let connection = connect(&app, &idp, ACME, "acme", "acme.com", json!({})).await;
    let id = connection["id"].as_str().unwrap();
    app.create_user(P, "known@acme.com", TestApp::PASSWORD)
        .await;

    // Known and unknown addresses of the domain get the same page: the
    // domain uses SSO, nothing about the account.
    let mut browser = app.client();
    let known = email_step(&mut browser, "known@acme.com").await;
    let mut browser = app.client();
    let unknown = email_step(&mut browser, "kim@acme.com").await;
    assert!(is_sso_page(&known) && is_sso_page(&unknown));
    assert_eq!(
        shape(&known, &["known@acme.com"]),
        shape(&unknown, &["kim@acme.com"])
    );
    let text = known.text();
    assert!(text.contains("Continue with acme SSO"));
    assert!(
        !text.contains(id) && !text.contains(ACME),
        "nothing names the workspace"
    );
    // The page may send the form on to the IdP.
    let csp = known.header("content-security-policy").unwrap();
    assert!(
        csp.contains(&format!("form-action 'self' {}", idp.base)),
        "{csp}"
    );

    // "Another way" (SSO not enforced): the usual methods.
    let mut browser = app.client();
    email_step(&mut browser, "known@acme.com").await;
    let other = browser
        .post_form(
            "/login",
            &[("email", "known@acme.com"), ("method", "other")],
        )
        .await;
    assert!(other.text().contains("/login/password"), "{}", other.text());

    // Another domain: the usual methods.
    let mut browser = app.client();
    let elsewhere = email_step(&mut browser, "ada@example.com").await;
    assert!(!is_sso_page(&elsewhere));

    // A pending domain routes nowhere.
    add_domain(&app, ACME, id, "acme.org").await;
    let mut browser = app.client();
    assert!(!is_sso_page(
        &email_step(&mut browser, "ada@acme.org").await
    ));

    // A disabled connection routes nowhere, its domain still verified.
    patch_connection(&app, ACME, id, &json!({ "enabled": false })).await;
    let mut browser = app.client();
    assert!(!is_sso_page(
        &email_step(&mut browser, "known@acme.com").await
    ));
}

#[tokio::test]
async fn the_start_goes_to_the_connection_of_the_flows_address() {
    let (idp, app) = sso_app().await;
    let connection = connect(&app, &idp, ACME, "acme", "acme.com", json!({})).await;
    let mut browser = app.client();
    let started = begin_sso(&mut browser, "ada@acme.com").await;
    assert_eq!(started.connection, connection["id"].as_str().unwrap());
    assert_eq!(started.provider, "sso-acme");
    assert_eq!(
        started.redirect_uri,
        connection["redirectUri"].as_str().unwrap()
    );
    assert_eq!(started.login_hint.as_deref(), Some("ada@acme.com"));
    // A flow of an address that doesn't route: no start.
    let mut browser = app.client();
    let page = email_step(&mut browser, "ada@example.com").await;
    let refused = browser
        .post_form("/sso/start", &[("flow", &flow_of(&page))])
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert!(refused.location().is_none());
}

#[tokio::test]
async fn the_first_sso_sign_in_creates_the_account_and_tells_weldsuite() {
    let (idp, app) = sso_app().await;
    let connection = connect(&app, &idp, ACME, "acme", "acme.com", json!({})).await;
    let mut browser = app.client();
    let done = sso_sign_in(&app, &idp, &mut browser, "Ada@acme.com", "idp-ada").await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.text());
    assert_eq!(done.location(), Some("/account"));

    let user = app
        .store()
        .find_user_by_email(P, "ada@acme.com")
        .await
        .unwrap()
        .unwrap();
    assert!(user.email_verified_at.is_some());
    assert!(user.password_hash.is_none());
    assert_eq!(user.given_name.as_deref(), Some("Ada"));
    let links = app
        .store()
        .list_linked_identities(P, &user.id)
        .await
        .unwrap();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].provider_id, connection["id"].as_str().unwrap());
    assert_eq!(links[0].subject, "idp-ada");

    // Signed in, with the SSO factor (amr fed).
    let account = browser.get("/account").await;
    assert_eq!(account.status, StatusCode::OK);
    let factors: serde_json::Value = sqlx::query_scalar(
        "select factors from sessions where user_id = $1 and revoked_at is null",
    )
    .bind(user.id.as_str())
    .fetch_one(app.store().pool())
    .await
    .unwrap();
    assert_eq!(factors[0]["kind"], "sso");

    // The event, after user.created.
    let created = events_of(&app, "user.created").await;
    let signed_in = events_of(&app, "sso.signed_in").await;
    assert_eq!(signed_in.len(), 1);
    assert!(created[0]["id"].as_i64() < signed_in[0]["id"].as_i64());
    let event = &signed_in[0];
    assert_eq!(event["userId"], user.id.as_str());
    assert_eq!(
        event["data"],
        json!({
            "userId": user.id.as_str(),
            "email": "Ada@acme.com",
            "tenantRef": ACME,
            "connectionId": connection["id"],
            "created": true,
            "linked": true,
        })
    );

    // A later sign-in: the same account, by the IdP's id of the person
    // (even with the address changed at the IdP), neither created nor
    // linked.
    let mut browser = app.client();
    let started = begin_sso(&mut browser, "ada@acme.com").await;
    let claims = sso_claims(
        &idp,
        &started,
        "idp-ada",
        "ada.lovelace@acme.com",
        true,
        app.now().unix_timestamp(),
    );
    let code = idp.issue(&claims);
    let again = sso_callback(&mut browser, &started.connection, &started.state, &code).await;
    assert_eq!(again.status, StatusCode::SEE_OTHER, "{}", again.text());
    let events = events_of(&app, "sso.signed_in").await;
    assert_eq!(events.len(), 2);
    assert_eq!(events[1]["userId"], user.id.as_str());
    assert_eq!(events[1]["data"]["created"], false);
    assert_eq!(events[1]["data"]["linked"], false);
    assert_eq!(events_of(&app, "user.created").await.len(), 1);
}

#[tokio::test]
async fn an_existing_account_of_the_address_is_linked() {
    let (idp, app) = sso_app().await;
    let connection = connect(&app, &idp, ACME, "acme", "acme.com", json!({})).await;
    let ada = app.create_user(P, "ada@acme.com", TestApp::PASSWORD).await;
    let mut browser = app.client();
    let done = sso_sign_in(&app, &idp, &mut browser, "ada@acme.com", "idp-ada").await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.text());
    // The domain proof lets the IdP's address link to the account, with no
    // "sign in first" step as for social sign-in.
    assert_eq!(
        app.store()
            .list_linked_identities(P, &ada.id)
            .await
            .unwrap()
            .len(),
        1
    );
    let event = &events_of(&app, "sso.signed_in").await[0];
    assert_eq!(event["data"]["userId"], ada.id.as_str());
    assert_eq!(event["data"]["created"], false);
    assert_eq!(event["data"]["linked"], true);
    assert_eq!(event["data"]["connectionId"], connection["id"]);
    // A proven account keeps its password: without enforcement it still
    // signs in with it.
    let mut other = app.client();
    let password = password_login(&mut other, "", "ada@acme.com", TestApp::PASSWORD).await;
    assert_eq!(password.status, StatusCode::SEE_OTHER);
    assert_eq!(password.location(), Some("/account"));
}

#[tokio::test]
async fn an_unproven_account_is_reset_when_sso_claims_it() {
    let (idp, app) = sso_app().await;
    connect(&app, &idp, ACME, "acme", "acme.com", json!({})).await;
    // Someone signed the address up with their own password and never
    // proved the mailbox (pre-account takeover).
    let squatted = app
        .create_unverified_user(P, "ada@acme.com", TestApp::PASSWORD)
        .await;
    let mut other_browser = app.client();
    let squatter_session = app.sign_in_as(&mut other_browser, P, &squatted).await;
    let mut browser = app.client();
    let done = sso_sign_in(&app, &idp, &mut browser, "ada@acme.com", "idp-ada").await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.text());
    let user = app
        .store()
        .find_user_by_id(P, &squatted.id)
        .await
        .unwrap()
        .unwrap();
    assert!(user.email_verified_at.is_some());
    assert!(
        user.password_hash.is_none(),
        "the unproven password is gone"
    );
    let revoked: Option<time::OffsetDateTime> =
        sqlx::query_scalar("select revoked_at from sessions where id = $1")
            .bind(squatter_session.id.as_str())
            .fetch_one(app.store().pool())
            .await
            .unwrap();
    assert!(revoked.is_some(), "the squatter's session is revoked");
    assert_eq!(browser.get("/account").await.status, StatusCode::OK);
    let updated = events_of(&app, "user.updated").await;
    assert_eq!(updated.last().unwrap()["data"]["emailVerified"], true);
    assert!(
        events_of(&app, "session.revoked")
            .await
            .iter()
            .any(|event| event["data"]["sessionId"] == squatter_session.id.as_str())
    );
}

#[tokio::test]
async fn the_accounts_second_factor_still_applies_after_sso() {
    let (idp, app) = sso_app().await;
    connect(&app, &idp, ACME, "acme", "acme.com", json!({})).await;
    let ada = app.create_user(P, "ada@acme.com", TestApp::PASSWORD).await;
    crate::mfa_support::enrol_totp(&app, P, &ada).await;
    let mut browser = app.client();
    let done = sso_sign_in(&app, &idp, &mut browser, "ada@acme.com", "idp-ada").await;
    assert_eq!(done.status, StatusCode::SEE_OTHER);
    assert_eq!(done.location(), Some("/mfa"));
    // Not signed in yet: the account page sends it to the second step.
    let account = browser.get("/account").await;
    assert_eq!(account.location(), Some("/mfa"));
    // WeldSuite heard of the sign-in at the IdP; the session still needs
    // the second factor before any token.
    assert_eq!(events_of(&app, "sso.signed_in").await.len(), 1);
}

#[tokio::test]
async fn an_sso_sign_in_for_an_auth_request_ends_at_the_client() {
    let (idp, app) = sso_app().await;
    connect(&app, &idp, ACME, "acme", "acme.com", json!({})).await;
    let mut browser = app.client();
    let (verifier, challenge) = weldid_server::testing::pkce_pair();
    let request = AuthorizeRequest::new(P, TestApp::PUBLIC_CLIENT, TestApp::PUBLIC_REDIRECT)
        .challenge(&challenge);
    let authorize = authorize(&mut browser, &request).await;
    assert_eq!(authorize.status, StatusCode::SEE_OTHER);
    let ar = authorize.location_param("ar").unwrap();
    browser.get(authorize.location().unwrap()).await;
    let page = browser
        .post_form("/login", &[("email", "ada@acme.com"), ("ar", &ar)])
        .await;
    assert!(is_sso_page(&page));
    let (_, started) = start_sso(&mut browser, &page).await;
    let started = started.unwrap();
    let code = idp.issue(&sso_claims(
        &idp,
        &started,
        "idp-ada",
        "ada@acme.com",
        true,
        app.now().unix_timestamp(),
    ));
    let done = sso_callback(&mut browser, &started.connection, &started.state, &code).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.text());
    assert_eq!(done.location_param("state").as_deref(), Some("st-123"));
    let code = done.location_param("code").unwrap();
    let tokens = redeem_public(
        &mut browser,
        P,
        TestApp::PUBLIC_CLIENT,
        TestApp::PUBLIC_REDIRECT,
        &code,
        &verifier,
    )
    .await;
    assert_eq!(tokens.status, StatusCode::OK, "{}", tokens.text());
    let claims = payload(tokens.json()["access_token"].as_str().unwrap());
    assert_eq!(claims["amr"], json!(["fed"]));
}

#[tokio::test]
async fn the_staff_issuer_has_no_sso() {
    let (idp, app) = sso_app().await;
    connect(&app, &idp, ACME, "acme", "acme.com", json!({})).await;
    app.create_user(Issuer::Staff, "ada@acme.com", TestApp::PASSWORD)
        .await;
    let mut browser = app.client();
    browser.get("/staff/login").await;
    let page = browser
        .post_form("/staff/login", &[("email", "ada@acme.com")])
        .await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(!page.text().contains("/sso/start"));
    assert!(page.text().contains("/staff/login/password"));
    let start = browser
        .post_form("/staff/sso/start", &[("flow", &flow_of(&page))])
        .await;
    assert_eq!(start.status, StatusCode::NOT_FOUND);
    let id = "ssc_00000000000000000000000000";
    let callback = browser
        .get(&format!("/staff/sso/{id}/callback?state=x&code=y"))
        .await;
    assert_eq!(callback.status, StatusCode::NOT_FOUND);
    // A staff session never needs SSO, whatever the platform's connections.
    let staff = app
        .store()
        .find_user_by_email(Issuer::Staff, "ada@acme.com")
        .await
        .unwrap()
        .unwrap();
    let state = app.state.user_state(Issuer::Staff, &staff).await.unwrap();
    assert!(!state.sso_required);
}

/// Rule 6: a link stands for its account only while that account's address
/// is on a proven domain of the connection. Once Ada's address has moved off
/// acme.com, Acme's IdP asserting her subject (with another acme.com
/// address) doesn't sign in as Ada: the stale link goes, audited, and the
/// asserted address gets its own account.
#[tokio::test]
async fn a_link_stands_only_while_its_account_is_on_the_connections_domains() {
    let (idp, app) = sso_app().await;
    connect(&app, &idp, ACME, "acme", "acme.com", json!({})).await;
    let mut first = app.client();
    let done = sso_sign_in(&app, &idp, &mut first, "ada@acme.com", "idp-ada").await;
    assert_eq!(done.location(), Some("/account"), "{}", done.text());
    let ada = app
        .store()
        .find_user_by_email(P, "ada@acme.com")
        .await
        .unwrap()
        .unwrap();
    // Ada's address moves off the connection's domain.
    app.store()
        .change_user_email(
            app.store().pool(),
            P,
            &ada.id,
            "ada@personal.example",
            "ada@personal.example",
            Some(app.now()),
            app.now(),
        )
        .await
        .unwrap()
        .unwrap();

    // The IdP asserts Ada's subject with another address of its domain.
    let mut browser = app.client();
    let done = sso_sign_in(&app, &idp, &mut browser, "eve@acme.com", "idp-ada").await;
    assert_eq!(done.location(), Some("/account"), "{}", done.text());
    let account = browser.get("/account").await;
    assert!(
        account.text().contains("eve@acme.com"),
        "{}",
        account.text()
    );
    assert!(!account.text().contains("ada@personal.example"));
    assert!(
        app.store()
            .list_linked_identities(P, &ada.id)
            .await
            .unwrap()
            .is_empty(),
        "the stale link is gone"
    );
    let events = app
        .store()
        .list_audit_events_for_user(P, &ada.id, 20)
        .await
        .unwrap();
    assert!(
        events.iter().any(|e| e.kind == "identity_unlinked"
            && e.data["reason"] == "outside_the_connections_domains")
    );
}
