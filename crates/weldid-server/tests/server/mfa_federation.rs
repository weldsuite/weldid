//! Rule 2 for social sign-in: an outside sign-in proves one factor
//! (`Federated`). An account with a second factor, or on an issuer that
//! requires one, still has to pass it: a sign-in with a provider doesn't
//! finish, gets no code and links no identity until the second factor (or
//! its enrolment) is done. Social sign-in reaches the same `finish` as every
//! other first factor; these tests drive it with the mock provider.

use http::StatusCode;
use weldid_core::Issuer;
use weldid_server::testing::{TestApp, TestClient, TestResponse, pkce_pair};

use crate::federation_support::{
    MockIdp, Person, app_with, callback, social_app, social_tables, start, start_sign_in,
};
use crate::mfa_support::{code_now, enrol_totp, key_on_page, wrong_code};
use crate::oidc_support::{AuthorizeRequest, authorize, payload, redeem_public};
use crate::signin_support::{P, S, browser, flow_of};

async fn linked_count(app: &TestApp, issuer: Issuer, email: &str) -> usize {
    let user = app
        .store()
        .find_user_by_email(issuer, email)
        .await
        .unwrap()
        .unwrap();
    app.store()
        .list_linked_identities(issuer, &user.id)
        .await
        .unwrap()
        .len()
}

#[tokio::test]
async fn a_federated_sign_in_needs_the_accounts_second_factor() {
    let (idp, app) = social_app().await;
    let ada = Person::new("g-ada", "ada@example.com", true);
    // Ada's account comes from Google; later she sets up an authenticator app.
    let mut first = browser(&app);
    let started = start_sign_in(&mut first, "google").await;
    let code = idp.approve(&started, &ada, app.now().unix_timestamp());
    let done = callback(&mut first, "google", &started.state, &code).await;
    assert_eq!(done.location(), Some("/account"));
    let user = app
        .store()
        .find_user_by_email(P, "ada@example.com")
        .await
        .unwrap()
        .unwrap();
    let secret = enrol_totp(&app, P, &user).await;

    // An app asks; Ada picks Google again: the code step, not a code.
    let mut client = browser(&app);
    let (verifier, challenge) = pkce_pair();
    let request = AuthorizeRequest::new(P, TestApp::PUBLIC_CLIENT, TestApp::PUBLIC_REDIRECT)
        .scope("openid email")
        .challenge(&challenge);
    let to_login = authorize(&mut client, &request).await;
    let ar = to_login.location_param("ar").unwrap();
    client.get(to_login.location().unwrap()).await;
    let (_, started) = start(&mut client, "", "google", &[("ar", &ar)]).await;
    let started = started.unwrap();
    let code = idp.approve(&started, &ada, app.now().unix_timestamp());
    let step = callback(&mut client, "google", &started.state, &code).await;
    assert_eq!(step.status, StatusCode::SEE_OTHER, "{}", step.text());
    assert_eq!(step.location(), Some(format!("/mfa?ar={ar}").as_str()));
    assert!(step.location_param("code").is_none());
    // Neither a new request, `prompt=none`, nor the account pages get past it.
    let again = authorize(&mut client, &request).await;
    assert!(
        again.location().unwrap().starts_with("/mfa?ar="),
        "{:?}",
        again.location()
    );
    let silent = authorize(
        &mut client,
        &AuthorizeRequest::new(P, TestApp::PUBLIC_CLIENT, TestApp::PUBLIC_REDIRECT)
            .scope("openid email")
            .challenge(&challenge)
            .with("prompt", "none"),
    )
    .await;
    assert_eq!(
        silent.location_param("error").as_deref(),
        Some("interaction_required")
    );
    assert_eq!(client.get("/account").await.location(), Some("/mfa"));

    // The code from the app finishes the sign-in: `fed`, `otp`, `mfa`.
    client.get(step.location().unwrap()).await;
    let done = client
        .post_form("/mfa", &[("code", &code_now(&app, &secret)), ("ar", &ar)])
        .await;
    let code = done
        .location_param("code")
        .unwrap_or_else(|| panic!("{:?} {}", done.location(), done.text()));
    let tokens = redeem_public(
        &mut client,
        P,
        TestApp::PUBLIC_CLIENT,
        TestApp::PUBLIC_REDIRECT,
        &code,
        &verifier,
    )
    .await;
    let claims = payload(tokens.json()["id_token"].as_str().unwrap());
    let amr: Vec<&str> = claims["amr"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        amr.contains(&"fed") && amr.contains(&"otp") && amr.contains(&"mfa"),
        "{amr:?}"
    );
    assert_eq!(claims["acr"], "mfa");
}

/// Google vouches for `email`, which has an account: the "connect" page,
/// then the account's password. Returns the password step's response.
async fn connect_with_password(
    app: &TestApp,
    idp: &MockIdp,
    client: &mut TestClient,
    prefix: &str,
    email: &str,
) -> TestResponse {
    let login = client.get(&format!("{prefix}/login")).await;
    assert_eq!(login.status, StatusCode::OK);
    let (_, started) = start(client, prefix, "google", &[]).await;
    let started = started.unwrap();
    let code = idp.approve(
        &started,
        &Person::new("g-owner", email, true),
        app.now().unix_timestamp(),
    );
    let path = started
        .redirect_uri
        .strip_prefix(TestApp::PUBLIC_URL)
        .unwrap()
        .to_owned();
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("code", &code)
        .append_pair("state", &started.state)
        .finish();
    let connect = client.get(&format!("{path}?{query}")).await;
    assert_eq!(connect.status, StatusCode::OK, "{}", connect.text());
    assert!(connect.text().contains("You already have an account"));
    client
        .post_form(
            &format!("{prefix}/login/password"),
            &[
                ("flow", &flow_of(&connect)),
                ("password", TestApp::PASSWORD),
            ],
        )
        .await
}

#[tokio::test]
async fn linking_waits_for_the_second_factor() {
    let (idp, app) = social_app().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let secret = enrol_totp(&app, P, &ada).await;
    let mut client = browser(&app);
    let first = connect_with_password(&app, &idp, &mut client, "", "ada@example.com").await;
    // The password is right, and still nothing is linked: the account has a
    // second factor.
    assert_eq!(first.location(), Some("/mfa"), "{}", first.text());
    assert_eq!(linked_count(&app, P, "ada@example.com").await, 0);
    assert_eq!(client.get("/account").await.location(), Some("/mfa"));
    let page = client.get("/mfa").await;
    assert_eq!(page.status, StatusCode::OK);
    // A wrong code links nothing either.
    let wrong = client
        .post_form("/mfa", &[("code", &wrong_code(&app, &secret))])
        .await;
    assert_eq!(wrong.status, StatusCode::BAD_REQUEST);
    assert_eq!(linked_count(&app, P, "ada@example.com").await, 0);
    let done = client
        .post_form("/mfa", &[("code", &code_now(&app, &secret))])
        .await;
    assert_eq!(done.location(), Some("/account"), "{}", done.text());
    assert_eq!(linked_count(&app, P, "ada@example.com").await, 1);
}

#[tokio::test]
async fn linking_on_an_mfa_required_issuer_waits_for_enrolment() {
    let idp = MockIdp::start().await;
    let toml = format!(
        "{}{}",
        TestApp::default_toml(),
        social_tables(Issuer::Staff, &["google"])
    );
    let app = app_with(&idp, &toml).await;
    app.create_user(S, "eve@example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    let first = connect_with_password(&app, &idp, &mut client, "/staff", "eve@example.com").await;
    assert_eq!(first.location(), Some("/staff/mfa"), "{}", first.text());
    assert_eq!(linked_count(&app, S, "eve@example.com").await, 0);
    assert_eq!(
        client.get("/staff/mfa").await.location(),
        Some("/staff/mfa/enroll")
    );
    client.get("/staff/mfa/enroll").await;
    let setup = client.post_form("/staff/mfa/enroll/totp", &[]).await;
    let secret = key_on_page(&setup);
    let setup_id = setup.form_field("setup").unwrap();
    let codes = client
        .post_form(
            "/staff/mfa/enroll/totp/confirm",
            &[("setup", &setup_id), ("code", &code_now(&app, &secret))],
        )
        .await;
    assert_eq!(codes.status, StatusCode::OK, "{}", codes.text());
    // Linked once the sign-in is complete.
    let done = client.post_form("/staff/mfa/continue", &[]).await;
    assert_eq!(done.location(), Some("/staff/account"));
    assert_eq!(linked_count(&app, S, "eve@example.com").await, 1);
}
