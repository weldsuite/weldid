//! The SSO callback's refusals (rules 6 and 7): a callback is only ever
//! validated against the connection its state names (IdP confusion,
//! Zitadel GHSA-x4c7-fpcx-w9q6); the state works once, in the browser that
//! started it; the ID token must be the connection's IdP's; and the domain
//! rule: the asserted email is verified and on a verified domain of this
//! connection, or nothing is created, linked or signed in. Every refusal is
//! the same page, never a redirect, never the reason.

use http::StatusCode;
use serde_json::json;
use weldid_core::Issuer;
use weldid_server::testing::TestApp;

use crate::federation_support::FED_COOKIE;
use crate::sso_support::{
    ACME, GLOBEX, begin_sso, connect, events_of, is_sso_refused, patch_connection, sso_app,
    sso_callback, sso_claims,
};

const P: Issuer = Issuer::Platform;

/// Nothing was created, linked or signed in, and no event went out.
async fn nothing_happened(app: &TestApp, browser: &weldid_server::testing::TestClient) {
    let users: i64 = sqlx::query_scalar("select count(*) from users")
        .fetch_one(app.store().pool())
        .await
        .unwrap();
    let links: i64 = sqlx::query_scalar("select count(*) from federated_identities")
        .fetch_one(app.store().pool())
        .await
        .unwrap();
    assert_eq!((users, links), (0, 0));
    assert_eq!(
        events_of(app, "sso.signed_in").await,
        Vec::<serde_json::Value>::new()
    );
    let signed_in: i64 = sqlx::query_scalar(
        "select count(*) from sessions where user_id is not null and revoked_at is null",
    )
    .fetch_one(app.store().pool())
    .await
    .unwrap();
    assert_eq!(signed_in, 0);
    assert!(
        browser.cookie(FED_COOKIE).is_none(),
        "the binding cookie is cleared"
    );
}

async fn reasons(app: &TestApp) -> Vec<String> {
    let rows: Vec<serde_json::Value> =
        sqlx::query_scalar("select data from audit_events where kind = 'sso_failed' order by id")
            .fetch_all(app.store().pool())
            .await
            .unwrap();
    rows.iter()
        .map(|data| data["reason"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn a_callback_is_validated_only_against_the_connection_its_state_names() {
    let (idp, app) = sso_app().await;
    let acme = connect(&app, &idp, ACME, "acme", "acme.com", json!({})).await;
    let globex = connect(&app, &idp, GLOBEX, "globex", "globex.com", json!({})).await;
    let globex_id = globex["id"].as_str().unwrap();

    // A sign-in started with Globex for its own person, finished at Acme's
    // callback route: refused, and the state is spent.
    let mut browser = app.client();
    let started = begin_sso(&mut browser, "ada@globex.com").await;
    assert_eq!(started.connection, globex_id);
    let code = idp.issue(&sso_claims(
        &idp,
        &started,
        "ada",
        "ada@globex.com",
        true,
        app.now().unix_timestamp(),
    ));
    let refused = sso_callback(
        &mut browser,
        acme["id"].as_str().unwrap(),
        &started.state,
        &code,
    )
    .await;
    assert!(is_sso_refused(&refused), "{}", refused.text());
    let replay = sso_callback(&mut browser, globex_id, &started.state, &code).await;
    assert!(is_sso_refused(&replay));

    // A token of Acme's IdP presented to a sign-in Globex's state names:
    // checked against Globex's issuer only, refused.
    let mut browser = app.client();
    let started = begin_sso(&mut browser, "ada@globex.com").await;
    let mut claims = sso_claims(
        &idp,
        &started,
        "ada",
        "ada@globex.com",
        true,
        app.now().unix_timestamp(),
    );
    claims["iss"] = json!(idp.issuer("sso-acme"));
    let code = idp.issue(&claims);
    let refused = sso_callback(&mut browser, globex_id, &started.state, &code).await;
    assert!(is_sso_refused(&refused));

    // A token for another client id at the right IdP: refused.
    let mut browser = app.client();
    let started = begin_sso(&mut browser, "ada@globex.com").await;
    let mut claims = sso_claims(
        &idp,
        &started,
        "ada",
        "ada@globex.com",
        true,
        app.now().unix_timestamp(),
    );
    claims["aud"] = json!("another-client");
    let refused = sso_callback(&mut browser, globex_id, &started.state, &idp.issue(&claims)).await;
    assert!(is_sso_refused(&refused));

    nothing_happened(&app, &browser).await;
    assert_eq!(
        reasons(&app).await,
        [
            "connection",
            "replayed_or_expired",
            "id_token_not_for_us",
            "id_token_not_for_us"
        ]
    );
}

#[tokio::test]
async fn an_email_the_idp_did_not_verify_is_refused_unless_the_connection_trusts_it() {
    let (idp, app) = sso_app().await;
    let acme = connect(&app, &idp, ACME, "acme", "acme.com", json!({})).await;
    let id = acme["id"].as_str().unwrap();
    for verified in [json!(false), json!("true"), serde_json::Value::Null] {
        let mut browser = app.client();
        let started = begin_sso(&mut browser, "ada@acme.com").await;
        let mut claims = sso_claims(
            &idp,
            &started,
            "ada",
            "ada@acme.com",
            true,
            app.now().unix_timestamp(),
        );
        claims["email_verified"] = verified.clone();
        let refused = sso_callback(&mut browser, id, &started.state, &idp.issue(&claims)).await;
        assert!(is_sso_refused(&refused), "{verified}");
        nothing_happened(&app, &browser).await;
    }
    assert!(
        reasons(&app)
            .await
            .iter()
            .all(|reason| reason == "email_not_verified")
    );

    // An IdP that sends no email_verified (Entra ID), trusted by its
    // connection: accepted, the domain rule still applying.
    patch_connection(&app, ACME, id, &json!({ "trustEmails": true })).await;
    let mut browser = app.client();
    let started = begin_sso(&mut browser, "ada@acme.com").await;
    let mut claims = sso_claims(
        &idp,
        &started,
        "ada",
        "ada@acme.com",
        true,
        app.now().unix_timestamp(),
    );
    claims.as_object_mut().unwrap().remove("email_verified");
    let done = sso_callback(&mut browser, id, &started.state, &idp.issue(&claims)).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.text());
}

/// `trustEmails` stands in for an IdP that says nothing about the address,
/// never for one that says it isn't verified: a self-service profile at a
/// Keycloak, Auth0 or Okta tenant could otherwise claim anyone's address on
/// the organisation's domain.
#[tokio::test]
async fn trusted_emails_never_override_an_idp_that_says_unverified() {
    let (idp, app) = sso_app().await;
    let acme = connect(
        &app,
        &idp,
        ACME,
        "acme",
        "acme.com",
        json!({ "trustEmails": true }),
    )
    .await;
    let id = acme["id"].as_str().unwrap();
    for verified in [json!(false), json!("false")] {
        let mut browser = app.client();
        let started = begin_sso(&mut browser, "admin@acme.com").await;
        let mut claims = sso_claims(
            &idp,
            &started,
            "self-service",
            "admin@acme.com",
            true,
            app.now().unix_timestamp(),
        );
        claims["email_verified"] = verified.clone();
        let refused = sso_callback(&mut browser, id, &started.state, &idp.issue(&claims)).await;
        assert!(is_sso_refused(&refused), "{verified}");
        nothing_happened(&app, &browser).await;
    }
    assert_eq!(
        reasons(&app).await,
        ["email_not_verified", "email_not_verified"]
    );
}

#[tokio::test]
async fn an_email_outside_the_connections_verified_domains_is_refused() {
    let (idp, app) = sso_app().await;
    let acme = connect(
        &app,
        &idp,
        ACME,
        "acme",
        "acme.com",
        json!({ "trustEmails": true }),
    )
    .await;
    connect(&app, &idp, GLOBEX, "globex", "globex.com", json!({})).await;
    let acme_id = acme["id"].as_str().unwrap();
    // A Globex person with an account: Acme's IdP must never reach it.
    let victim = app
        .create_user(P, "victim@globex.com", TestApp::PASSWORD)
        .await;
    crate::sso_support::add_domain(&app, ACME, acme_id, "acme.org").await;
    for email in [
        "victim@globex.com", // verified for another connection
        "someone@gmail.com", // nobody's
        "ada@acme.org",      // Acme's, but pending
        "ada@sub.acme.com",  // a subdomain is another domain
    ] {
        let mut browser = app.client();
        let started = begin_sso(&mut browser, "ada@acme.com").await;
        let claims = sso_claims(
            &idp,
            &started,
            "attacker",
            email,
            true,
            app.now().unix_timestamp(),
        );
        let refused =
            sso_callback(&mut browser, acme_id, &started.state, &idp.issue(&claims)).await;
        assert!(is_sso_refused(&refused), "{email}");
        assert!(browser.cookie(FED_COOKIE).is_none());
    }
    assert!(
        reasons(&app)
            .await
            .iter()
            .all(|reason| reason == "email_domain")
    );
    assert!(
        app.store()
            .list_linked_identities(P, &victim.id)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        events_of(&app, "sso.signed_in").await,
        Vec::<serde_json::Value>::new()
    );
}

#[tokio::test]
async fn an_sso_state_works_once_in_the_browser_that_started_it() {
    let (idp, app) = sso_app().await;
    let acme = connect(&app, &idp, ACME, "acme", "acme.com", json!({})).await;
    let id = acme["id"].as_str().unwrap();

    // Another browser (no binding cookie, another session): refused, and
    // the state is spent for the right browser too.
    let mut victim = app.client();
    let started = begin_sso(&mut victim, "ada@acme.com").await;
    let code = idp.issue(&sso_claims(
        &idp,
        &started,
        "ada",
        "ada@acme.com",
        true,
        app.now().unix_timestamp(),
    ));
    let mut attacker = app.client();
    attacker.get("/login").await;
    let refused = sso_callback(&mut attacker, id, &started.state, &code).await;
    assert!(is_sso_refused(&refused));
    let late = sso_callback(&mut victim, id, &started.state, &code).await;
    assert!(is_sso_refused(&late));

    // The right browser without its binding cookie: refused.
    let mut browser = app.client();
    let started = begin_sso(&mut browser, "ada@acme.com").await;
    browser.remove_cookie(FED_COOKIE);
    let code = idp.issue(&sso_claims(
        &idp,
        &started,
        "ada",
        "ada@acme.com",
        true,
        app.now().unix_timestamp(),
    ));
    assert!(is_sso_refused(
        &sso_callback(&mut browser, id, &started.state, &code).await
    ));

    // Expired.
    let mut browser = app.client();
    let started = begin_sso(&mut browser, "ada@acme.com").await;
    app.advance(time::Duration::minutes(11));
    let code = idp.issue(&sso_claims(
        &idp,
        &started,
        "ada",
        "ada@acme.com",
        true,
        app.now().unix_timestamp(),
    ));
    assert!(is_sso_refused(
        &sso_callback(&mut browser, id, &started.state, &code).await
    ));

    // Replayed after a success.
    let mut browser = app.client();
    let started = begin_sso(&mut browser, "ada@acme.com").await;
    let code = idp.issue(&sso_claims(
        &idp,
        &started,
        "ada",
        "ada@acme.com",
        true,
        app.now().unix_timestamp(),
    ));
    let done = sso_callback(&mut browser, id, &started.state, &code).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER);
    let code = idp.issue(&sso_claims(
        &idp,
        &started,
        "ada",
        "ada@acme.com",
        true,
        app.now().unix_timestamp(),
    ));
    assert!(is_sso_refused(
        &sso_callback(&mut browser, id, &started.state, &code).await
    ));
    assert_eq!(events_of(&app, "sso.signed_in").await.len(), 1);
    assert_eq!(
        reasons(&app).await,
        [
            "other_browser",
            "replayed_or_expired",
            "other_browser",
            "replayed_or_expired",
            "replayed_or_expired"
        ]
    );
}

#[tokio::test]
async fn a_disabled_connection_is_refused_at_the_callback() {
    let (idp, app) = sso_app().await;
    let acme = connect(&app, &idp, ACME, "acme", "acme.com", json!({})).await;
    let id = acme["id"].as_str().unwrap();
    let mut browser = app.client();
    let started = begin_sso(&mut browser, "ada@acme.com").await;
    patch_connection(&app, ACME, id, &json!({ "enabled": false })).await;
    let code = idp.issue(&sso_claims(
        &idp,
        &started,
        "ada",
        "ada@acme.com",
        true,
        app.now().unix_timestamp(),
    ));
    assert!(is_sso_refused(
        &sso_callback(&mut browser, id, &started.state, &code).await
    ));
    nothing_happened(&app, &browser).await;
}

#[tokio::test]
async fn a_cancelled_sso_sign_in_uses_up_the_state() {
    let (idp, app) = sso_app().await;
    let acme = connect(&app, &idp, ACME, "acme", "acme.com", json!({})).await;
    let id = acme["id"].as_str().unwrap();
    let mut browser = app.client();
    let started = begin_sso(&mut browser, "ada@acme.com").await;
    let cancelled = browser
        .get(&format!(
            "/sso/{id}/callback?error=access_denied&state={}",
            started.state
        ))
        .await;
    assert_eq!(cancelled.status, StatusCode::BAD_REQUEST);
    assert!(cancelled.location().is_none());
    assert!(cancelled.text().contains("Single sign-on was cancelled"));
    let code = idp.issue(&sso_claims(
        &idp,
        &started,
        "ada",
        "ada@acme.com",
        true,
        app.now().unix_timestamp(),
    ));
    assert!(is_sso_refused(
        &sso_callback(&mut browser, id, &started.state, &code).await
    ));
    nothing_happened(&app, &browser).await;
}

#[tokio::test]
async fn an_sso_state_is_never_finished_at_a_social_callback() {
    let (idp, app) = sso_app().await;
    let acme = connect(&app, &idp, ACME, "acme", "acme.com", json!({})).await;
    let id = acme["id"].as_str().unwrap();
    // The state of an SSO sign-in at a social provider's callback: refused
    // there (the route names another provider), and spent.
    let mut browser = app.client();
    let started = begin_sso(&mut browser, "ada@acme.com").await;
    let code = idp.issue(&sso_claims(
        &idp,
        &started,
        "ada",
        "ada@acme.com",
        true,
        app.now().unix_timestamp(),
    ));
    let at_social = browser
        .get(&format!(
            "/federation/google/callback?state={}&code={code}",
            started.state
        ))
        .await;
    assert_eq!(at_social.status, StatusCode::BAD_REQUEST);
    assert!(at_social.location().is_none());
    assert!(is_sso_refused(
        &sso_callback(&mut browser, id, &started.state, &code).await
    ));
    // An unknown state: the same page.
    assert!(is_sso_refused(
        &sso_callback(&mut browser, id, "not-a-state", &code).await
    ));
    nothing_happened(&app, &browser).await;
}
