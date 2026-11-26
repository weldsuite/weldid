//! Step-up (rule 2): an app that asks for a fresh sign-in with a second
//! factor (`prompt=login`, `max_age=0` and `acr_values=mfa`, as WeldSuite
//! does before a sensitive action) gets its code only once a second factor
//! was proven for that request. Typing the password again doesn't stand in
//! for it: a session with a fresh password next to an old authenticator
//! code or passkey is asked for the second factor again at `P/mfa` (not
//! sent back to the password page, which would loop), the passkey options
//! of that step follow the auth request, and `auth_time` is the fresh
//! second factor. An account without a second factor signs in again, as
//! before. The clock moves between the steps, as it does for a person.

use http::StatusCode;
use serde_json::Value;
use time::Duration;
use weldid_core::totp::TotpSecret;
use weldid_server::testing::{TestApp, TestClient, TestResponse, pkce_pair};

use crate::mfa_support::{code_now, enrol_totp};
use crate::oidc_support::{AuthorizeRequest, authorize, payload, redeem_public};
use crate::passkey_support::{Ceremony, SoftPasskey, options, post_answer};
use crate::signin_support::{NEW_PASSWORD, P, browser, password_login};

const EMAIL: &str = "ada@example.com";

/// WeldSuite's step-up: sign in again now, with a second factor.
fn step_up(challenge: &str) -> AuthorizeRequest<'static> {
    AuthorizeRequest::new(P, TestApp::PUBLIC_CLIENT, TestApp::PUBLIC_REDIRECT)
        .scope("openid email")
        .challenge(challenge)
        .with("prompt", "login")
        .with("max_age", "0")
        .with("acr_values", "mfa")
}

/// The code of a redirect back to the app.
fn code_of(response: &TestResponse) -> String {
    response
        .location_param("code")
        .unwrap_or_else(|| panic!("no code: {:?} {}", response.location(), response.text()))
}

/// The claims of the ID token that `code` is redeemed for.
async fn id_token_claims(client: &mut TestClient, code: &str, verifier: &str) -> Value {
    let tokens = redeem_public(
        client,
        P,
        TestApp::PUBLIC_CLIENT,
        TestApp::PUBLIC_REDIRECT,
        code,
        verifier,
    )
    .await;
    assert_eq!(tokens.status, StatusCode::OK, "{}", tokens.text());
    payload(tokens.json()["id_token"].as_str().unwrap())
}

fn amr_of(claims: &Value) -> Vec<String> {
    claims["amr"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect()
}

fn assert_amr_has(claims: &Value, values: &[&str]) {
    let amr = amr_of(claims);
    for value in values {
        assert!(amr.iter().any(|a| a == value), "{value} not in {amr:?}");
    }
}

/// Ada, signed in through the pages with her password and her
/// authenticator app; the app's secret.
async fn signed_in_with_app(app: &TestApp) -> (TotpSecret, TestClient) {
    let ada = app.create_user(P, EMAIL, TestApp::PASSWORD).await;
    let secret = enrol_totp(app, P, &ada).await;
    let mut client = browser(app);
    let first = password_login(&mut client, "", EMAIL, TestApp::PASSWORD).await;
    assert_eq!(first.location(), Some("/mfa"));
    client.get("/mfa").await;
    let done = client
        .post_form("/mfa", &[("code", &code_now(app, &secret))])
        .await;
    assert_eq!(done.location(), Some("/account"), "{}", done.text());
    (secret, client)
}

/// Ada, signed in with her password, with a passkey set up from the
/// account page (which proves it in this session).
async fn signed_in_with_passkey(app: &TestApp) -> (SoftPasskey, TestClient) {
    let ada = app.create_user(P, EMAIL, TestApp::PASSWORD).await;
    let mut client = browser(app);
    app.sign_in_as(&mut client, P, &ada).await;
    client.get("/account/two-step").await;
    let offered = options(&mut client, "/account/two-step/passkey/options", None).await;
    assert_eq!(offered.status, StatusCode::OK, "{}", offered.text());
    let (passkey, answer) = SoftPasskey::register(&offered.json(), &Ceremony::default(), true);
    let added = post_answer(
        &mut client,
        "/account/two-step/passkey",
        &answer,
        &[("name", "Laptop")],
    )
    .await;
    assert_eq!(added.status, StatusCode::OK, "{}", added.text());
    (passkey, client)
}

/// Starts the step-up; returns the auth request id from the sign-in page it
/// leads to (a session signed in long ago signs in again first).
async fn start_step_up(client: &mut TestClient, challenge: &str) -> String {
    let start = authorize(client, &step_up(challenge)).await;
    let login = start.location().unwrap().to_owned();
    assert!(login.starts_with("/login?ar="), "{login}");
    let page = client.get(&login).await;
    page.form_field("ar").unwrap()
}

/// Ada types her current password on the account page (to change it):
/// her session gets a fresh password next to its old second factor.
async fn password_typed_on_the_account_page(client: &mut TestClient) {
    let page = client.get("/account/password").await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text());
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
}

#[tokio::test]
async fn a_step_up_asks_for_the_password_and_then_the_app_again() {
    let app = TestApp::new().await;
    let (secret, mut client) = signed_in_with_app(&app).await;
    app.advance(Duration::minutes(30));
    let (verifier, challenge) = pkce_pair();
    let ar = start_step_up(&mut client, &challenge).await;

    app.advance(Duration::seconds(10));
    let methods = client
        .post_form("/login", &[("email", EMAIL), ("ar", &ar)])
        .await;
    let flow = methods.form_field("flow").unwrap();
    app.advance(Duration::seconds(10));
    let password = client
        .post_form(
            "/login/password",
            &[("flow", &flow), ("password", TestApp::PASSWORD)],
        )
        .await;
    // The password is not the step-up: the code step, not the app.
    assert_eq!(
        password.location(),
        Some(format!("/mfa?ar={ar}").as_str()),
        "{}",
        password.text()
    );
    app.advance(Duration::seconds(30));
    let step = client.get(&format!("/mfa?ar={ar}")).await;
    assert_eq!(step.status, StatusCode::OK, "{}", step.text());
    assert_eq!(step.form_field("ar").as_deref(), Some(ar.as_str()));
    let proven_at = app.now();
    let done = client
        .post_form("/mfa", &[("code", &code_now(&app, &secret)), ("ar", &ar)])
        .await;
    let claims = id_token_claims(&mut client, &code_of(&done), &verifier).await;
    assert_eq!(claims["acr"], "mfa");
    assert_amr_has(&claims, &["pwd", "otp", "mfa"]);
    // auth_time is the fresh code: the app reads it as "second factor
    // verified just now".
    assert_eq!(claims["auth_time"], proven_at.unix_timestamp());
}

#[tokio::test]
async fn a_fresh_password_next_to_an_old_code_is_asked_for_the_code_again() {
    let app = TestApp::new().await;
    let (secret, mut client) = signed_in_with_app(&app).await;
    app.advance(Duration::minutes(30));
    let (verifier, challenge) = pkce_pair();
    let ar = start_step_up(&mut client, &challenge).await;

    // While the app waits, Ada types her password on the account page. Her
    // session now has a password from after the request and a code from 30
    // minutes ago: the code step again, not the app (a password typed again
    // is no second factor) and not the password page (which would loop).
    app.advance(Duration::seconds(10));
    password_typed_on_the_account_page(&mut client).await;
    let step = client.get(&format!("/mfa?ar={ar}")).await;
    assert_eq!(
        step.status,
        StatusCode::OK,
        "{:?} {}",
        step.location(),
        step.text()
    );
    assert!(step.location_param("code").is_none());
    let finished = client.post_form("/mfa/continue", &[("ar", &ar)]).await;
    assert_eq!(finished.location(), Some(format!("/mfa?ar={ar}").as_str()));
    // An app asking with max_age alone goes straight to the code step too.
    let (_, other) = pkce_pair();
    let recent = authorize(
        &mut client,
        &AuthorizeRequest::new(P, TestApp::PUBLIC_CLIENT, TestApp::PUBLIC_REDIRECT)
            .scope("openid")
            .challenge(&other)
            .with("max_age", "600")
            .with("acr_values", "mfa"),
    )
    .await;
    assert!(
        recent.location().unwrap().starts_with("/mfa?ar="),
        "{:?}",
        recent.location()
    );

    // A fresh code: the app gets its code, with auth_time that code.
    app.advance(Duration::seconds(30));
    client.get(&format!("/mfa?ar={ar}")).await;
    let proven_at = app.now();
    let done = client
        .post_form("/mfa", &[("code", &code_now(&app, &secret)), ("ar", &ar)])
        .await;
    let claims = id_token_claims(&mut client, &code_of(&done), &verifier).await;
    assert_eq!(claims["acr"], "mfa");
    assert_amr_has(&claims, &["pwd", "otp", "mfa"]);
    assert_eq!(claims["auth_time"], proven_at.unix_timestamp());
}

#[tokio::test]
async fn a_fresh_password_next_to_an_old_passkey_is_asked_for_the_passkey_again() {
    let app = TestApp::new().await;
    let (mut passkey, mut client) = signed_in_with_passkey(&app).await;
    app.advance(Duration::minutes(30));
    let (verifier, challenge) = pkce_pair();
    let ar = start_step_up(&mut client, &challenge).await;
    app.advance(Duration::seconds(10));
    password_typed_on_the_account_page(&mut client).await;

    // The passkey step again; the page asks for its options for this
    // request (without it, the session needs nothing more: no options).
    let step = client.get(&format!("/mfa?ar={ar}")).await;
    assert_eq!(step.status, StatusCode::OK, "{}", step.text());
    let options_path = format!("/mfa/passkey/options?ar={ar}");
    assert!(
        step.text()
            .contains(&format!("data-options=\"{options_path}\"")),
        "{}",
        step.text()
    );
    let refused = options(&mut client, "/mfa/passkey/options", None).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.text());
    let offered = options(&mut client, &options_path, None).await;
    assert_eq!(offered.status, StatusCode::OK, "{}", offered.text());
    app.advance(Duration::seconds(10));
    let proven_at = app.now();
    let answer = passkey.assert(&offered.json(), &Ceremony::default());
    let done = post_answer(&mut client, "/mfa/passkey", &answer, &[("ar", &ar)]).await;
    let claims = id_token_claims(&mut client, &code_of(&done), &verifier).await;
    assert_eq!(claims["acr"], "mfa");
    assert_amr_has(&claims, &["pwd", "hwk", "user", "mfa"]);
    assert_eq!(claims["auth_time"], proven_at.unix_timestamp());
}

/// The password typed again on the account page renews no sensitive
/// action of a session with a second factor: whoever stole the session and
/// knows the password can't then change the address or add a passkey of
/// their own without the app. Account actions send them to sign in again,
/// which asks for the app.
#[tokio::test]
async fn a_password_typed_again_renews_no_sensitive_action() {
    let app = TestApp::new().await;
    let (secret, mut client) = signed_in_with_app(&app).await;
    app.advance(Duration::minutes(30));
    password_typed_on_the_account_page(&mut client).await;

    client.get("/account").await;
    let email = client
        .post_form("/account/email", &[("new_email", "ada@new.example.com")])
        .await;
    assert_eq!(email.location(), Some("/login"), "{}", email.text());
    client.get("/account/two-step").await;
    let offered = options(&mut client, "/account/two-step/passkey/options", None).await;
    assert_eq!(offered.status, StatusCode::FORBIDDEN, "{}", offered.text());

    // Signing in again, with the app: the action goes through.
    let again = password_login(&mut client, "", EMAIL, NEW_PASSWORD).await;
    assert_eq!(again.location(), Some("/mfa"), "{}", again.text());
    client.get("/mfa").await;
    let done = client
        .post_form("/mfa", &[("code", &code_now(&app, &secret))])
        .await;
    assert_eq!(done.location(), Some("/account"), "{}", done.text());
    client.get("/account").await;
    let changed = client
        .post_form("/account/email", &[("new_email", "ada@new.example.com")])
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.text());
}

#[tokio::test]
async fn signing_in_again_with_the_passkey_is_the_whole_step_up() {
    let app = TestApp::new().await;
    let (mut passkey, mut client) = signed_in_with_passkey(&app).await;
    app.advance(Duration::minutes(30));
    let (verifier, challenge) = pkce_pair();
    let ar = start_step_up(&mut client, &challenge).await;

    app.advance(Duration::seconds(10));
    let offered = options(&mut client, "/passkey/login/options", None).await;
    assert_eq!(offered.status, StatusCode::OK, "{}", offered.text());
    let answer = passkey.assert(&offered.json(), &Ceremony::default());
    let proven_at = app.now();
    let done = post_answer(&mut client, "/passkey/login", &answer, &[("ar", &ar)]).await;
    let claims = id_token_claims(&mut client, &code_of(&done), &verifier).await;
    assert_eq!(claims["acr"], "mfa");
    assert_amr_has(&claims, &["hwk", "user", "mfa"]);
    assert!(!amr_of(&claims).contains(&"pwd".to_owned()));
    assert_eq!(claims["auth_time"], proven_at.unix_timestamp());
}

#[tokio::test]
async fn without_a_second_factor_a_step_up_is_a_fresh_sign_in() {
    let app = TestApp::new().await;
    let ada = app.create_user(P, EMAIL, TestApp::PASSWORD).await;
    let mut client = browser(&app);
    app.sign_in_as(&mut client, P, &ada).await;
    app.advance(Duration::minutes(30));
    let (verifier, challenge) = pkce_pair();
    // The re-sign-in WeldSuite asks of an account without a second factor:
    // prompt=login and max_age=0, no acr_values.
    let request = AuthorizeRequest::new(P, TestApp::PUBLIC_CLIENT, TestApp::PUBLIC_REDIRECT)
        .scope("openid email")
        .challenge(&challenge)
        .with("prompt", "login")
        .with("max_age", "0");
    let start = authorize(&mut client, &request).await;
    let login = start.location().unwrap().to_owned();
    assert!(login.starts_with("/login?ar="), "{login}");
    let ar = client.get(&login).await.form_field("ar").unwrap();
    app.advance(Duration::seconds(10));
    let methods = client
        .post_form("/login", &[("email", EMAIL), ("ar", &ar)])
        .await;
    let flow = methods.form_field("flow").unwrap();
    app.advance(Duration::seconds(10));
    let proven_at = app.now();
    let done = client
        .post_form(
            "/login/password",
            &[("flow", &flow), ("password", TestApp::PASSWORD)],
        )
        .await;
    let claims = id_token_claims(&mut client, &code_of(&done), &verifier).await;
    assert_eq!(claims["acr"], "1");
    assert_eq!(amr_of(&claims), ["pwd"]);
    assert_eq!(claims["auth_time"], proven_at.unix_timestamp());
}
