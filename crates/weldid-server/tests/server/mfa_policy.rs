//! Rule 2 for second factors: an issuer that requires two-step
//! verification, an account that has it, or an app that asks for it
//! (`acr_values=mfa`) gets no authorization code and no refreshed token from
//! a session that proved only one factor. Every path is tried: a
//! password-only session at authorize, `prompt=none`, `max_age`, an
//! abandoned second step reused for a new request (Zitadel's
//! GHSA-9993-rfwp-rhwf, GHSA-cfjq-28r2-4jv5, GHSA-3gwf-ph53-v73c) and a
//! refresh after the account got a second factor.

use http::StatusCode;
use time::Duration;
use weldid_core::Issuer;
use weldid_server::testing::{TestApp, TestClient, pkce_pair};

use crate::mfa_support::{code_now, enrol_totp};
use crate::oidc_support::{AuthorizeRequest, authorize, payload, redeem_public, refresh_public};
use crate::signin_support::{P, S, browser, password_login};

fn amr_of(id_token: &str) -> Vec<String> {
    payload(id_token)["amr"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect()
}

fn staff_request(challenge: &str) -> AuthorizeRequest<'static> {
    AuthorizeRequest::new(S, TestApp::STAFF_CLIENT, TestApp::STAFF_REDIRECT)
        .scope("openid email offline_access")
        .challenge(challenge)
}

fn platform_request(challenge: &str) -> AuthorizeRequest<'static> {
    AuthorizeRequest::new(P, TestApp::PUBLIC_CLIENT, TestApp::PUBLIC_REDIRECT)
        .scope("openid email offline_access")
        .challenge(challenge)
}

/// Asserts the browser was sent to the second step, not back to the app.
fn assert_second_step(response: &weldid_server::testing::TestResponse, prefix: &str) {
    assert_eq!(
        response.status,
        StatusCode::SEE_OTHER,
        "{}",
        response.text()
    );
    let location = response.location().unwrap();
    assert!(
        location.starts_with(&format!("{prefix}/mfa?ar=")),
        "{location}"
    );
    assert!(response.location_param("code").is_none());
}

#[tokio::test]
async fn mfa_required_issuer_gives_no_code_without_a_second_factor() {
    let app = TestApp::new().await;
    let eve = app
        .create_user(S, "eve@example.com", TestApp::PASSWORD)
        .await;
    let (verifier, challenge) = pkce_pair();
    let mut client = browser(&app);
    app.sign_in_as(&mut client, S, &eve).await;

    // A password-only session: the second step (set one up), never a code.
    let request = staff_request(&challenge);
    let step = authorize(&mut client, &request).await;
    assert_second_step(&step, "/staff");
    let enroll = client.get(step.location().unwrap()).await;
    assert_eq!(enroll.status, StatusCode::SEE_OTHER);
    assert!(
        enroll
            .location()
            .unwrap()
            .starts_with("/staff/mfa/enroll?ar="),
        "{:?}",
        enroll.location()
    );
    // Silently: interaction required, back to the app with an error only.
    let silent = authorize(
        &mut client,
        &staff_request(&challenge).with("prompt", "none"),
    )
    .await;
    assert_eq!(
        silent.location_param("error").as_deref(),
        Some("interaction_required")
    );
    assert!(silent.location_param("code").is_none());
    // max_age doesn't help either.
    let fresh = authorize(
        &mut client,
        &staff_request(&challenge).with("max_age", "600"),
    )
    .await;
    assert_second_step(&fresh, "/staff");
    // Finishing the sign-in steps without the factor ends on the enrolment.
    let page = client.get(enroll.location().unwrap()).await;
    assert_eq!(page.status, StatusCode::OK);
    let continued = client.post_form("/staff/mfa/continue", &[]).await;
    assert_eq!(continued.location(), Some("/staff/mfa"));

    // With an authenticator app: the password, then the code, then a code
    // for the app with `otp` and `mfa` in amr.
    let secret = enrol_totp(&app, S, &eve).await;
    let mut signed_in = browser(&app);
    let start = authorize(&mut signed_in, &request).await;
    let login = signed_in.get(start.location().unwrap()).await;
    let ar = login.form_field("ar").unwrap();
    let methods = signed_in
        .post_form("/staff/login", &[("email", "eve@example.com"), ("ar", &ar)])
        .await;
    let flow = methods.form_field("flow").unwrap();
    let first = signed_in
        .post_form(
            "/staff/login/password",
            &[("flow", &flow), ("password", TestApp::PASSWORD)],
        )
        .await;
    assert_second_step(&first, "/staff");
    signed_in.get(first.location().unwrap()).await;
    let done = signed_in
        .post_form(
            "/staff/mfa",
            &[("code", &code_now(&app, &secret)), ("ar", &ar)],
        )
        .await;
    let code = done.location_param("code").unwrap_or_else(|| {
        panic!("{:?} {}", done.location(), done.text());
    });
    let tokens = redeem_public(
        &mut signed_in,
        S,
        TestApp::STAFF_CLIENT,
        TestApp::STAFF_REDIRECT,
        &code,
        &verifier,
    )
    .await;
    assert_eq!(tokens.status, StatusCode::OK, "{}", tokens.text());
    let amr = amr_of(tokens.json()["id_token"].as_str().unwrap());
    assert!(
        amr.contains(&"pwd".to_owned())
            && amr.contains(&"otp".to_owned())
            && amr.contains(&"mfa".to_owned()),
        "{amr:?}"
    );
    assert_eq!(
        payload(tokens.json()["id_token"].as_str().unwrap())["acr"],
        "mfa"
    );
}

#[tokio::test]
async fn an_abandoned_second_step_does_not_complete_a_new_request() {
    let app = TestApp::new().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    enrol_totp(&app, P, &ada).await;
    let (_, challenge) = pkce_pair();
    let mut client = browser(&app);
    // The password, then the browser walks away from the code step.
    let first = password_login(&mut client, "", "ada@example.com", TestApp::PASSWORD).await;
    assert_eq!(first.location(), Some("/mfa"));
    // A new request on the same session: the code step again, not a code.
    let again = authorize(&mut client, &platform_request(&challenge)).await;
    assert_second_step(&again, "");
    let silent = authorize(
        &mut client,
        &platform_request(&challenge).with("prompt", "none"),
    )
    .await;
    assert_eq!(
        silent.location_param("error").as_deref(),
        Some("interaction_required")
    );
    // Nor do the account pages open.
    assert_eq!(client.get("/account").await.location(), Some("/mfa"));
    assert_eq!(
        client.get("/account/two-step").await.location(),
        Some("/mfa")
    );
}

/// Signs in to the platform app with the password only; returns the refresh
/// token.
async fn password_only_tokens(app: &TestApp, client: &mut TestClient) -> String {
    let (verifier, challenge) = pkce_pair();
    let request = platform_request(&challenge);
    let start = authorize(client, &request).await;
    let login = client.get(start.location().unwrap()).await;
    let ar = login.form_field("ar").unwrap();
    let methods = client
        .post_form("/login", &[("email", "ada@example.com"), ("ar", &ar)])
        .await;
    let flow = methods.form_field("flow").unwrap();
    let done = client
        .post_form(
            "/login/password",
            &[("flow", &flow), ("password", TestApp::PASSWORD)],
        )
        .await;
    let code = done.location_param("code").unwrap();
    let tokens = redeem_public(
        client,
        P,
        TestApp::PUBLIC_CLIENT,
        TestApp::PUBLIC_REDIRECT,
        &code,
        &verifier,
    )
    .await;
    assert_eq!(tokens.status, StatusCode::OK, "{}", tokens.text());
    let _ = app;
    tokens.json()["refresh_token"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn refresh_stops_once_the_account_has_a_second_factor() {
    let app = TestApp::new().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    let refresh = password_only_tokens(&app, &mut client).await;
    let ok = refresh_public(&mut client, P, TestApp::PUBLIC_CLIENT, &refresh, None).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text());
    let refresh = ok.json()["refresh_token"].as_str().unwrap().to_owned();

    // Ada sets up an authenticator app (elsewhere). This session proved
    // only her password: the assessment at refresh now asks for more.
    enrol_totp(&app, P, &ada).await;
    let refused = refresh_public(&mut client, P, TestApp::PUBLIC_CLIENT, &refresh, None).await;
    assert_eq!(
        refused.status,
        StatusCode::BAD_REQUEST,
        "{}",
        refused.text()
    );
    assert_eq!(refused.json()["error"], "invalid_grant");
}

#[tokio::test]
async fn refresh_stops_when_the_issuer_starts_requiring_mfa() {
    let app = TestApp::new().await;
    app.create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    let refresh = password_only_tokens(&app, &mut client).await;
    // The operator turns MFA on for the platform issuer: a second server on
    // the same database and keys with the new policy.
    let required = TestApp::default_toml()
        + "
[issuers.platform]
mfa = \"required\"
";
    let mut env = TestApp::test_env();
    env.insert(
        "WELDID_MASTER_KEY".to_owned(),
        app.state.config.secrets.master_key.to_base64().to_string(),
    );
    let config =
        weldid_core::config::Config::from_toml_str(&required, &|name| env.get(name).cloned())
            .unwrap();
    let clock = std::sync::Arc::new(weldid_core::clock::FixedClock::new(app.now()));
    let state = weldid_server::state::AppState::with_options(
        config,
        app.store().clone(),
        std::sync::Arc::new(weldid_mail::MemoryMailer::new()),
        clock.clone(),
        std::sync::Arc::new(weldid_server::ratelimit::MemoryLimiter::new(clock)),
        weldid_server::state::AppOptions {
            password_params: weldid_core::password::PasswordParams {
                memory_kib: 64,
                iterations: 1,
                parallelism: 1,
            },
            ..weldid_server::state::AppOptions::default()
        },
    )
    .unwrap();
    let mut strict = TestApp::client_for(weldid_server::build_app(state));
    let refused = refresh_public(&mut strict, P, TestApp::PUBLIC_CLIENT, &refresh, None).await;
    assert_eq!(
        refused.status,
        StatusCode::BAD_REQUEST,
        "{}",
        refused.text()
    );
    assert_eq!(refused.json()["error"], "invalid_grant");
}

#[tokio::test]
async fn acr_values_mfa_steps_up_through_the_second_step() {
    let app = TestApp::new().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let (verifier, challenge) = pkce_pair();
    let mut client = browser(&app);
    app.sign_in_as(&mut client, P, &ada).await;
    let request = platform_request(&challenge).with("acr_values", "mfa");
    // Nothing set up: the app asks, so the person sets a factor up.
    let step = authorize(&mut client, &request).await;
    assert_second_step(&step, "");
    let enroll = client.get(step.location().unwrap()).await;
    let page = client.get(enroll.location().unwrap()).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text());
    assert!(page.text().contains("The app you"), "{}", page.text());

    // With an app set up: the code step, then a code with acr `mfa`.
    let secret = enrol_totp(&app, P, &ada).await;
    let step = authorize(&mut client, &request).await;
    assert_second_step(&step, "");
    let challenge_page = client.get(step.location().unwrap()).await;
    let ar = challenge_page.form_field("ar").unwrap();
    let done = client
        .post_form("/mfa", &[("code", &code_now(&app, &secret)), ("ar", &ar)])
        .await;
    let code = done.location_param("code").unwrap_or_else(|| {
        panic!("{:?} {}", done.location(), done.text());
    });
    let tokens = redeem_public(
        &mut client,
        P,
        TestApp::PUBLIC_CLIENT,
        TestApp::PUBLIC_REDIRECT,
        &code,
        &verifier,
    )
    .await;
    assert_eq!(
        payload(tokens.json()["id_token"].as_str().unwrap())["acr"],
        "mfa"
    );

    // max_age: a second step long ago doesn't count as recent.
    app.advance(Duration::minutes(30));
    let old = authorize(&mut client, &request.with("max_age", "60")).await;
    assert!(
        old.location().unwrap().starts_with("/login?ar="),
        "{:?}",
        old.location()
    );
    let _ = Issuer::Platform;
}
