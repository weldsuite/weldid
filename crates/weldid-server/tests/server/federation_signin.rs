//! Social sign-in outcomes (rule 6): a new account from a provider that
//! vouches for the email, a code first when it doesn't, a linked identity
//! signing straight in, and never a link by email: an existing account is
//! signed in to first. Driven through the pages with the mock provider.

use http::StatusCode;
use weldid_core::factor::FactorKind;
use weldid_server::testing::{TestApp, pkce_pair};

use crate::federation_support::{
    MICROSOFT_CLIENT, MockIdp, Person, app_with, callback, is_refused, social_app, social_toml,
    start, start_sign_in,
};
use crate::oidc_support::{AuthorizeRequest, authorize, redeem_public};
use crate::signin_support::{P, browser, code_for, flow_of, mails_to, settle};

#[tokio::test]
async fn new_user_via_google_is_signed_in_and_gets_tokens() {
    let (idp, app) = social_app().await;
    let mut client = browser(&app);
    // An app sends the person to WeldID; the sign-in page offers Google.
    let (verifier, challenge) = pkce_pair();
    let request = AuthorizeRequest::new(P, TestApp::PUBLIC_CLIENT, TestApp::PUBLIC_REDIRECT)
        .challenge(&challenge);
    let to_login = authorize(&mut client, &request).await;
    let ar = to_login.location_param("ar").unwrap();
    let login = client.get(to_login.location().unwrap()).await;
    assert!(login.text().contains("/federation/google/start"));
    assert!(login.text().contains("Continue with Google"));

    let (_, started) = start(&mut client, "", "google", &[("ar", &ar)]).await;
    let started = started.unwrap();
    // Nothing that proves the sign-in is in the browser: a state, a nonce
    // and a PKCE challenge go to Google; only the binding cookie comes back.
    assert!(
        started
            .binding_cookie
            .contains("HttpOnly; SameSite=Lax; Max-Age=600"),
        "{}",
        started.binding_cookie
    );
    assert!(started.binding_cookie.starts_with("__Host-weldid_fed="));
    assert!(started.binding_cookie.contains("Path=/; Secure"));
    assert_eq!(
        started.redirect_uri,
        format!("{}/federation/google/callback", TestApp::PUBLIC_URL)
    );
    let code = idp.approve(
        &started,
        &Person::new("g-ada", "Ada@Example.com", true),
        app.now().unix_timestamp(),
    );
    let done = callback(&mut client, "google", &started.state, &code).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.text());
    let location = done.location().unwrap();
    assert!(
        location.starts_with(&format!("{}?code=", TestApp::PUBLIC_REDIRECT)),
        "{location}"
    );
    // The binding cookie is single use.
    assert!(client.cookie("__Host-weldid_fed").is_none());

    // The account: the provider's address, verified; its names; linked.
    let user = app
        .store()
        .find_user_by_email(P, "ada@example.com")
        .await
        .unwrap()
        .unwrap();
    assert!(user.email_verified_at.is_some());
    assert!(user.password_hash.is_none());
    assert_eq!(user.given_name.as_deref(), Some("Ada"));
    assert_eq!(user.name, "Ada Lovelace");
    let linked = app
        .store()
        .list_linked_identities(P, &user.id)
        .await
        .unwrap();
    assert_eq!(linked.len(), 1);
    assert_eq!(linked[0].provider_id, "google");
    assert_eq!(linked[0].subject, "g-ada");
    assert_eq!(linked[0].provider_issuer, idp.issuer("google"));

    // Tokens for the app, for that user, signed in with the provider.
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
    let id_token = tokens.json()["id_token"].as_str().unwrap().to_owned();
    let claims = crate::oidc_support::payload(&id_token);
    assert_eq!(claims["sub"], user.id.as_str());
    assert_eq!(claims["email"], "Ada@Example.com");
    assert_eq!(claims["email_verified"], true);

    // Audit and outbox; no "new sign-in" email for a brand-new account.
    let audit = app
        .store()
        .list_audit_events_for_user(P, &user.id, 20)
        .await
        .unwrap();
    for kind in ["account_created", "identity_linked", "sign_in"] {
        assert!(audit.iter().any(|e| e.kind == kind), "{kind}");
    }
    let sign_in = audit.iter().find(|e| e.kind == "sign_in").unwrap();
    assert_eq!(sign_in.data["method"], "federated");
    let outbox = app
        .store()
        .list_outbox_events_after(P, 0, 10)
        .await
        .unwrap();
    assert!(outbox.iter().any(|e| e.kind == "user.created"));
    assert_eq!(settle(&app).await.len(), 0);
    // The token request carried the PKCE verifier and Google's secret.
    let request = &idp.token_requests()[0];
    assert_eq!(request["client_secret"], "google-client-secret");
    assert!(request["code_verifier"].len() >= 43);
}

#[tokio::test]
async fn microsoft_unverified_email_must_be_verified_by_code() {
    let (idp, app) = social_app().await;
    let mut client = browser(&app);
    let started = start_sign_in(&mut client, "microsoft").await;
    assert_eq!(started.client_id, MICROSOFT_CLIENT);
    // Microsoft's email is never taken as verified.
    let code = idp.approve(
        &started,
        &Person::new("ms-grace", "grace@example.com", true),
        app.now().unix_timestamp(),
    );
    let verify = callback(&mut client, "microsoft", &started.state, &code).await;
    assert_eq!(verify.status, StatusCode::OK, "{}", verify.text());
    assert!(verify.text().contains("/federation/verify"));
    assert!(verify.text().contains("grace@example.com"));
    // The page never repeats the callback's code or state (its language
    // links go to the sign-in page).
    assert!(!verify.text().contains(&started.state));
    assert!(!verify.text().contains(&code));
    assert!(verify.text().contains("href=\"/login?lang=nl\""));
    // No account and no link until the address is proven.
    assert!(
        app.store()
            .find_user_by_email(P, "grace@example.com")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(client.get("/account").await.status, StatusCode::SEE_OTHER);

    let flow = flow_of(&verify);
    let wrong = client
        .post_form("/federation/verify", &[("flow", &flow), ("code", "000000")])
        .await;
    assert_eq!(wrong.status, StatusCode::BAD_REQUEST);
    let emailed = code_for(&app, "grace@example.com").await;
    let done = client
        .post_form("/federation/verify", &[("flow", &flow), ("code", &emailed)])
        .await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.text());
    assert_eq!(done.location(), Some("/account"));
    let user = app
        .store()
        .find_user_by_email(P, "grace@example.com")
        .await
        .unwrap()
        .unwrap();
    assert!(user.email_verified_at.is_some());
    let linked = app
        .store()
        .list_linked_identities(P, &user.id)
        .await
        .unwrap();
    assert_eq!(linked.len(), 1);
    assert_eq!(linked[0].provider_id, "microsoft");
    assert_eq!(linked[0].provider_issuer, idp.issuer("microsoft"));
    assert_eq!(client.get("/account").await.status, StatusCode::OK);
    // The code is spent with the flow.
    let again = client
        .post_form("/federation/verify", &[("flow", &flow), ("code", &emailed)])
        .await;
    assert_ne!(again.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn linked_identity_signs_in() {
    let (idp, app) = social_app().await;
    let ada = Person::new("g-ada", "ada@example.com", true);
    let mut first = browser(&app);
    let started = start_sign_in(&mut first, "google").await;
    let code = idp.approve(&started, &ada, app.now().unix_timestamp());
    callback(&mut first, "google", &started.state, &code).await;
    let user = app
        .store()
        .find_user_by_email(P, "ada@example.com")
        .await
        .unwrap()
        .unwrap();

    // Later, another browser, and the provider now reports a new address:
    // the link is the provider's id of the person, so it's the same user.
    app.advance(time::Duration::hours(2));
    let mut second = browser(&app);
    second.set_client_ip("203.0.113.9");
    let started = start_sign_in(&mut second, "google").await;
    let code = idp.approve(
        &started,
        &Person::new("g-ada", "ada.lovelace@example.org", true),
        app.now().unix_timestamp(),
    );
    let done = callback(&mut second, "google", &started.state, &code).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.text());
    assert_eq!(done.location(), Some("/account"));
    assert_eq!(second.get("/account").await.status, StatusCode::OK);
    assert!(
        app.store()
            .find_user_by_email(P, "ada.lovelace@example.org")
            .await
            .unwrap()
            .is_none(),
        "no second account"
    );
    let linked = app
        .store()
        .list_linked_identities(P, &user.id)
        .await
        .unwrap();
    assert_eq!(linked.len(), 1);
    assert_eq!(linked[0].email.as_deref(), Some("ada.lovelace@example.org"));
    assert_eq!(linked[0].last_used_at, Some(app.now()));
    // A device not seen before: the account's owner is told, as for a
    // password.
    let mails = mails_to(&app, "ada@example.com", 1).await;
    assert_eq!(mails.len(), 1, "a new sign-in email");
}

#[tokio::test]
async fn existing_email_needs_sign_in_before_linking() {
    let (idp, app) = social_app().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    let started = start_sign_in(&mut client, "google").await;
    // Google vouches for the address, and still nothing is linked.
    let code = idp.approve(
        &started,
        &Person::new("g-attacker-or-ada", "ada@example.com", true),
        app.now().unix_timestamp(),
    );
    let connect = callback(&mut client, "google", &started.state, &code).await;
    assert_eq!(connect.status, StatusCode::OK, "{}", connect.text());
    assert!(connect.text().contains("You already have an account"));
    assert!(connect.text().contains("Sign in and connect Google"));
    assert!(
        app.store()
            .list_linked_identities(P, &ada.id)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(client.get("/account").await.status, StatusCode::SEE_OTHER);

    // A wrong password links nothing.
    let flow = flow_of(&connect);
    let wrong = client
        .post_form(
            "/login/password",
            &[("flow", &flow), ("password", "not the password")],
        )
        .await;
    assert_eq!(wrong.status, StatusCode::BAD_REQUEST);
    assert!(
        app.store()
            .list_linked_identities(P, &ada.id)
            .await
            .unwrap()
            .is_empty()
    );

    // Signing in to that account links it.
    let done = client
        .post_form(
            "/login/password",
            &[("flow", &flow), ("password", TestApp::PASSWORD)],
        )
        .await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.text());
    assert_eq!(done.location(), Some("/account"));
    let linked = app
        .store()
        .list_linked_identities(P, &ada.id)
        .await
        .unwrap();
    assert_eq!(linked.len(), 1);
    assert_eq!(linked[0].subject, "g-attacker-or-ada");
    let audit = app
        .store()
        .list_audit_events_for_user(P, &ada.id, 20)
        .await
        .unwrap();
    assert!(audit.iter().any(|e| e.kind == "identity_linked"));
    let outbox = app
        .store()
        .list_outbox_events_after(P, 0, 10)
        .await
        .unwrap();
    assert!(outbox.iter().any(|e| e.kind == "user.updated"));

    // From now on Google signs straight in.
    let mut other = browser(&app);
    let started = start_sign_in(&mut other, "google").await;
    let code = idp.approve(
        &started,
        &Person::new("g-attacker-or-ada", "ada@example.com", true),
        app.now().unix_timestamp(),
    );
    let direct = callback(&mut other, "google", &started.state, &code).await;
    assert_eq!(direct.location(), Some("/account"));
}

#[tokio::test]
async fn a_pending_link_never_goes_to_another_account() {
    let (idp, app) = social_app().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let bob = app
        .create_user(P, "bob@example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    let started = start_sign_in(&mut client, "google").await;
    let code = idp.approve(
        &started,
        &Person::new("g-ada", "ada@example.com", true),
        app.now().unix_timestamp(),
    );
    let connect = callback(&mut client, "google", &started.state, &code).await;
    assert_eq!(connect.status, StatusCode::OK);
    // "Use another account": Bob signs in instead. Neither gets the link.
    let done = crate::signin_support::password_login(
        &mut client,
        "",
        "bob@example.com",
        TestApp::PASSWORD,
    )
    .await;
    assert_eq!(done.location(), Some("/account"));
    assert!(
        app.store()
            .list_linked_identities(P, &bob.id)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        app.store()
            .list_linked_identities(P, &ada.id)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn signed_in_as_someone_else_the_link_waits_for_the_right_account() {
    let (idp, app) = social_app().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let bob = app
        .create_user(P, "bob@example.com", TestApp::PASSWORD)
        .await;
    // The browser is signed in as Bob, and signs in with Ada's Google.
    let mut client = browser(&app);
    app.sign_in_with(&mut client, P, &bob, FactorKind::Password)
        .await;
    let started = start_sign_in(&mut client, "google").await;
    let code = idp.approve(
        &started,
        &Person::new("g-ada", "ada@example.com", true),
        app.now().unix_timestamp(),
    );
    let connect = callback(&mut client, "google", &started.state, &code).await;
    assert_eq!(connect.status, StatusCode::OK, "{}", connect.text());
    assert!(
        app.store()
            .list_linked_identities(P, &bob.id)
            .await
            .unwrap()
            .is_empty()
    );
    // Ada signs in (Bob's session is replaced): the link goes to Ada.
    let flow = flow_of(&connect);
    let done = client
        .post_form(
            "/login/password",
            &[("flow", &flow), ("password", TestApp::PASSWORD)],
        )
        .await;
    assert_eq!(done.location(), Some("/account"));
    assert_eq!(
        app.store()
            .list_linked_identities(P, &ada.id)
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(
        app.store()
            .list_linked_identities(P, &bob.id)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn existing_email_unverified_by_the_provider_signs_in_by_code_then_links() {
    let (idp, app) = social_app().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    // An address with an account and one without get the same page.
    let mut client = browser(&app);
    let started = start_sign_in(&mut client, "microsoft").await;
    let code = idp.approve(
        &started,
        &Person::new("ms-ada", "ada@example.com", false),
        app.now().unix_timestamp(),
    );
    let page = callback(&mut client, "microsoft", &started.state, &code).await;
    let mut stranger = browser(&app);
    let started = start_sign_in(&mut stranger, "microsoft").await;
    let code = idp.approve(
        &started,
        &Person::new("ms-zed", "zed@example.com", false),
        app.now().unix_timestamp(),
    );
    let unknown = callback(&mut stranger, "microsoft", &started.state, &code).await;
    assert_eq!(page.status, unknown.status);
    assert_eq!(
        crate::signin_support::shape(&page, &["ada@example.com"]),
        crate::signin_support::shape(&unknown, &["zed@example.com"]),
    );
    assert!(!page.text().contains("You already have an account"));

    // The code went to the account's owner; it signs in to that account,
    // and then the identity is linked.
    let flow = flow_of(&page);
    let emailed = code_for(&app, "ada@example.com").await;
    let done = client
        .post_form("/federation/verify", &[("flow", &flow), ("code", &emailed)])
        .await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.text());
    assert_eq!(done.location(), Some("/account"));
    let linked = app
        .store()
        .list_linked_identities(P, &ada.id)
        .await
        .unwrap();
    assert_eq!(linked.len(), 1);
    assert_eq!(linked[0].provider_id, "microsoft");
    let audit = app
        .store()
        .list_audit_events_for_user(P, &ada.id, 20)
        .await
        .unwrap();
    let sign_in = audit.iter().find(|e| e.kind == "sign_in").unwrap();
    assert_eq!(sign_in.data["method"], "email_code");
}

#[tokio::test]
async fn closed_registration_gets_a_code_that_never_works() {
    let idp = MockIdp::start().await;
    // Registration closed: an address without an account can't get one.
    let toml = social_toml(&["google", "microsoft", "apple"]).replace(
        "[mail]",
        "[issuers.platform]\nself_registration = false\n\n[mail]",
    );
    let app2 = app_with(&idp, &toml).await;
    let mut client = browser(&app2);
    let started = start_sign_in(&mut client, "microsoft").await;
    let code = idp.approve(
        &started,
        &Person::new("ms-zed", "zed@example.com", false),
        app2.now().unix_timestamp(),
    );
    let page = callback(&mut client, "microsoft", &started.state, &code).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text());
    let flow = flow_of(&page);
    assert_eq!(settle(&app2).await.len(), 0, "no code went out");
    let guess = client
        .post_form("/federation/verify", &[("flow", &flow), ("code", "123456")])
        .await;
    assert_eq!(guess.status, StatusCode::BAD_REQUEST);
    assert!(
        app2.store()
            .find_user_by_email(P, "zed@example.com")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn no_email_from_the_provider_creates_nothing() {
    let (idp, app) = social_app().await;
    let mut client = browser(&app);
    let started = start_sign_in(&mut client, "google").await;
    let code = idp.approve(
        &started,
        &Person {
            sub: "g-anon".to_owned(),
            email: None,
            email_verified: false,
            hosted_domain: None,
        },
        app.now().unix_timestamp(),
    );
    let page = callback(&mut client, "google", &started.state, &code).await;
    assert!(is_refused(&page), "{}", page.text());
    assert!(page.text().contains("didn&#x27;t share an email address"));
}

#[tokio::test]
async fn provider_buttons_show_only_enabled_providers() {
    let idp = MockIdp::start().await;
    let app = app_with(&idp, &social_toml(&["microsoft"])).await;
    let mut client = browser(&app);
    let login = client.get("/login").await.text();
    assert!(login.contains("/federation/microsoft/start"));
    assert!(login.contains("Sign in with Microsoft"));
    assert!(!login.contains("/federation/google/start"));
    assert!(!login.contains("/federation/apple/start"));
    let signup = client.get("/signup").await.text();
    assert!(signup.contains("/federation/microsoft/start"));
    // The staff issuer has none.
    let staff = client.get("/staff/login").await.text();
    assert!(!staff.contains("/federation/"));
    // A provider that isn't enabled can't be started.
    client.get("/login").await;
    let (refused, started) = start(&mut client, "", "google", &[]).await;
    assert_eq!(refused.status, StatusCode::NOT_FOUND);
    assert!(started.is_none());
    let (refused, _) = start(&mut client, "/staff", "microsoft", &[]).await;
    assert_ne!(refused.status, StatusCode::SEE_OTHER);
    // The sign-in page's CSP lets its forms go to the provider.
    let csp = client
        .get("/login")
        .await
        .header("content-security-policy")
        .unwrap()
        .to_owned();
    assert!(csp.contains(&idp.base), "{csp}");
}

/// Rule 6: Google vouches only for addresses it hosts. A consumer Google
/// account made with another domain's address (an ex-employee's, say) is
/// proven by a code to that address, like a Microsoft one: no account and
/// no link before.
#[tokio::test]
async fn a_consumer_google_account_with_another_domains_address_is_verified_by_code() {
    let (idp, app) = social_app().await;
    let mut client = browser(&app);
    let started = start_sign_in(&mut client, "google").await;
    let code = idp.approve(
        &started,
        &Person::new("g-former", "grace@example.com", true).consumer(),
        app.now().unix_timestamp(),
    );
    let verify = callback(&mut client, "google", &started.state, &code).await;
    assert_eq!(verify.status, StatusCode::OK, "{}", verify.text());
    assert!(verify.text().contains("/federation/verify"));
    assert!(
        app.store()
            .find_user_by_email(P, "grace@example.com")
            .await
            .unwrap()
            .is_none(),
        "no account before the code"
    );
    let flow = flow_of(&verify);
    let emailed = code_for(&app, "grace@example.com").await;
    let done = client
        .post_form("/federation/verify", &[("flow", &flow), ("code", &emailed)])
        .await;
    assert_eq!(done.location(), Some("/account"), "{}", done.text());
}
