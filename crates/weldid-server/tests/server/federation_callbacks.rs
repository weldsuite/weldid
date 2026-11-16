//! The callback of an outside sign-in (rules 6, 7 and 11, Zitadel
//! GHSA-fphg-99ff-7qrp, GHSA-g4r8-mp7g-85fq, GHSA-jh3m-cr2x-qp88,
//! GHSA-j4g7-v4m4-77px): the state works once, for 10 minutes, in the
//! browser that started it, for the provider it was started with while that
//! provider is enabled; the ID token is checked; Apple's cross-site
//! `form_post` is finished by a same-site request of the same session; and
//! every provider call goes through the guarded outbound client.

use http::StatusCode;
use serde_json::json;
use weldid_federation::WellKnownOrigins;
use weldid_server::testing::{TestApp, TestClient};

use crate::federation_support::{
    FED_COOKIE, MockIdp, Person, SESSION_COOKIE, app_reconfigured, apple_post, callback,
    is_refused, set_cookies, social_app, social_env, social_toml, start, start_sign_in,
};
use crate::signin_support::{P, browser};

fn ada() -> Person {
    Person::new("g-ada", "ada@example.com", true)
}

async fn user_count(app: &TestApp, email: &str) -> usize {
    usize::from(
        app.store()
            .find_user_by_email(P, email)
            .await
            .unwrap()
            .is_some(),
    )
}

/// A browser on `router` with `client`'s session and binding cookies.
fn same_browser(client: &TestClient, router: axum::Router) -> TestClient {
    let mut other = TestApp::client_for(router);
    for name in [SESSION_COOKIE, FED_COOKIE] {
        if let Some(value) = client.cookie(name) {
            other.set_cookie(name, value);
        }
    }
    other
}

#[tokio::test]
async fn state_is_single_use() {
    let (idp, app) = social_app().await;
    let mut client = browser(&app);
    let started = start_sign_in(&mut client, "google").await;
    let code = idp.approve(&started, &ada(), app.now().unix_timestamp());
    let done = callback(&mut client, "google", &started.state, &code).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.text());

    // The same callback again, even with the binding cookie put back and a
    // fresh code: refused, before the provider is asked.
    let mut replay = browser(&app);
    replay.get("/login").await;
    replay.set_cookie(
        FED_COOKIE,
        started
            .binding_cookie
            .split(';')
            .next()
            .unwrap()
            .split_once('=')
            .unwrap()
            .1,
    );
    let fresh = idp.approve(&started, &ada(), app.now().unix_timestamp());
    let again = callback(&mut replay, "google", &started.state, &fresh).await;
    assert!(is_refused(&again), "{}", again.text());
    assert_eq!(idp.token_requests().len(), 1);
    let again = callback(&mut client, "google", &started.state, &fresh).await;
    assert!(is_refused(&again), "{}", again.text());
    assert_eq!(idp.token_requests().len(), 1);
}

#[tokio::test]
async fn callback_in_another_browser_is_refused() {
    let (idp, app) = social_app().await;
    // The victim's browser finishes a sign-in the attacker started (login
    // CSRF): no binding cookie.
    let mut attacker = browser(&app);
    let started = start_sign_in(&mut attacker, "google").await;
    let code = idp.approve(
        &started,
        &Person::new("g-eve", "eve@example.com", true),
        app.now().unix_timestamp(),
    );
    let mut victim = browser(&app);
    victim.get("/login").await;
    let refused = callback(&mut victim, "google", &started.state, &code).await;
    assert!(is_refused(&refused), "{}", refused.text());
    assert_eq!(victim.get("/account").await.status, StatusCode::SEE_OTHER);
    // The state is spent: the attacker can't use it either.
    let late = callback(&mut attacker, "google", &started.state, &code).await;
    assert!(is_refused(&late));

    // The victim's own binding cookie (from a sign-in of their own) doesn't
    // fit the attacker's state.
    let theirs = start_sign_in(&mut attacker, "google").await;
    let code = idp.approve(&theirs, &ada(), app.now().unix_timestamp());
    start_sign_in(&mut victim, "google").await;
    let refused = callback(&mut victim, "google", &theirs.state, &code).await;
    assert!(is_refused(&refused));

    // The right binding cookie in another session: refused too (a query
    // callback is a top-level GET, which carries the session cookie).
    let mine = start_sign_in(&mut attacker, "google").await;
    let code = idp.approve(&mine, &ada(), app.now().unix_timestamp());
    let mut copied = browser(&app);
    copied.get("/login").await;
    copied.set_cookie(FED_COOKIE, attacker.cookie(FED_COOKIE).unwrap());
    let refused = callback(&mut copied, "google", &mine.state, &code).await;
    assert!(is_refused(&refused));
    assert_eq!(user_count(&app, "ada@example.com").await, 0);
    assert_eq!(user_count(&app, "eve@example.com").await, 0);
    assert_eq!(idp.token_requests().len(), 0, "the code was never redeemed");
}

#[tokio::test]
async fn provider_in_the_route_must_match_the_state() {
    let (idp, app) = social_app().await;
    let mut client = browser(&app);
    let started = start_sign_in(&mut client, "google").await;
    let code = idp.approve(&started, &ada(), app.now().unix_timestamp());
    let refused = callback(&mut client, "microsoft", &started.state, &code).await;
    assert!(is_refused(&refused), "{}", refused.text());
    // An unknown provider is not a route at all.
    let unknown = callback(&mut client, "facebook", &started.state, &code).await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    // The state was used up by the first try.
    let late = callback(&mut client, "google", &started.state, &code).await;
    assert!(is_refused(&late));
    assert_eq!(idp.token_requests().len(), 0);
    assert_eq!(user_count(&app, "ada@example.com").await, 0);
}

#[tokio::test]
async fn disabled_provider_refused_at_callback() {
    let (idp, app) = social_app().await;
    let mut client = browser(&app);
    let started = start_sign_in(&mut client, "google").await;
    let code = idp.approve(&started, &ada(), app.now().unix_timestamp());
    // The operator removes Google while the person is at Google.
    let without_google = app_reconfigured(&app, &idp, &social_toml(&["microsoft", "apple"]));
    let mut same = same_browser(&client, without_google);
    let refused = callback(&mut same, "google", &started.state, &code).await;
    assert!(is_refused(&refused), "{}", refused.text());
    assert_eq!(idp.token_requests().len(), 0);
    assert_eq!(user_count(&app, "ada@example.com").await, 0);
    // Its button is gone and it can't be started.
    let login = same.get("/login").await;
    assert!(!login.text().contains("/federation/google/start"));
    let (response, started) = start(&mut same, "", "google", &[]).await;
    assert_eq!(response.status, StatusCode::NOT_FOUND);
    assert!(started.is_none());
}

#[tokio::test]
async fn expired_state_is_refused() {
    let (idp, app) = social_app().await;
    let mut client = browser(&app);
    let started = start_sign_in(&mut client, "google").await;
    app.advance(time::Duration::minutes(10) + time::Duration::seconds(1));
    let code = idp.approve(&started, &ada(), app.now().unix_timestamp());
    let refused = callback(&mut client, "google", &started.state, &code).await;
    assert!(is_refused(&refused), "{}", refused.text());
    assert!(refused.text().contains("took too long"));
    assert_eq!(idp.token_requests().len(), 0);
}

#[tokio::test]
async fn cancelled_sign_in_uses_up_the_state() {
    let (idp, app) = social_app().await;
    let mut client = browser(&app);
    let started = start_sign_in(&mut client, "google").await;
    let cancelled = client
        .get(&format!(
            "/federation/google/callback?error=access_denied&state={}",
            started.state
        ))
        .await;
    assert!(is_refused(&cancelled), "{}", cancelled.text());
    assert!(cancelled.text().contains("was cancelled"));
    let code = idp.approve(&started, &ada(), app.now().unix_timestamp());
    let late = callback(&mut client, "google", &started.state, &code).await;
    assert!(is_refused(&late));
    assert_eq!(idp.token_requests().len(), 0);
}

#[tokio::test]
async fn missing_exp_iat_aud_or_nonce_is_refused() {
    let (idp, app) = social_app().await;
    let now = app.now().unix_timestamp();
    for broken in [
        "exp",
        "iat",
        "aud",
        "nonce",
        "wrong_nonce",
        "wrong_aud",
        "wrong_iss",
    ] {
        let mut client = browser(&app);
        let started = start_sign_in(&mut client, "google").await;
        let mut claims = idp.claims(&started, &ada(), now);
        match broken {
            "wrong_nonce" => claims["nonce"] = json!("a-nonce-of-another-sign-in"),
            "wrong_aud" => claims["aud"] = json!("another-client.apps.googleusercontent.com"),
            "wrong_iss" => claims["iss"] = json!("https://accounts.example.com"),
            claim => {
                claims.as_object_mut().unwrap().remove(claim);
            }
        }
        let code = idp.issue(&claims);
        let refused = callback(&mut client, "google", &started.state, &code).await;
        assert!(is_refused(&refused), "{broken}: {}", refused.text());
        assert_eq!(client.get("/account").await.status, StatusCode::SEE_OTHER);
    }
    assert_eq!(user_count(&app, "ada@example.com").await, 0);
}

#[tokio::test]
async fn apple_form_post_signs_in_in_two_steps() {
    let (idp, app) = social_app().await;
    let mut client = browser(&app);
    let started = start_sign_in(&mut client, "apple").await;
    assert!(started.form_post);
    // The binding cookie must reach WeldID on Apple's cross-site POST.
    assert!(
        started.binding_cookie.contains("SameSite=None"),
        "{}",
        started.binding_cookie
    );
    let code = idp.approve(
        &started,
        &Person::new("apple.001", "ada@privaterelay.appleid.com", true),
        app.now().unix_timestamp(),
    );
    let binding = client.cookie(FED_COOKIE).unwrap().to_owned();
    // Apple posts the code with the (unsigned) name of a first sign-in. No
    // CSRF token, Apple's Origin, no session cookie: the state and the
    // binding cookie stand in.
    let posted = apple_post(
        &mut client,
        Some(&binding),
        &[
            ("state", &started.state),
            ("code", &code),
            (
                "user",
                r#"{"name":{"firstName":"Ada","lastName":"Lovelace"},"email":"ada@privaterelay.appleid.com"}"#,
            ),
        ],
    )
    .await;
    assert_eq!(posted.status, StatusCode::SEE_OTHER, "{}", posted.text());
    let finish = posted.location().unwrap().to_owned();
    assert!(
        finish.starts_with("/federation/apple/finish?s=fst_"),
        "{finish}"
    );
    // The POST stored the identity and created nothing yet.
    assert_eq!(user_count(&app, "ada@privaterelay.appleid.com").await, 0);
    assert!(set_cookies(&posted)[FED_COOKIE].contains("Max-Age=0"));

    // The same-site GET carries the session and finishes.
    let done = client.get(&finish).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.text());
    assert_eq!(done.location(), Some("/account"));
    let user = app
        .store()
        .find_user_by_email(P, "ada@privaterelay.appleid.com")
        .await
        .unwrap()
        .unwrap();
    assert!(user.email_verified_at.is_some());
    assert_eq!(user.given_name.as_deref(), Some("Ada"));
    assert_eq!(user.family_name.as_deref(), Some("Lovelace"));
    let linked = app
        .store()
        .list_linked_identities(P, &user.id)
        .await
        .unwrap();
    assert_eq!(linked[0].provider_id, "apple");
    // Apple's client secret is a JWT signed per request.
    let request = &idp.token_requests()[0];
    assert_eq!(request["client_id"], "com.example.weldid");
    assert_eq!(request["client_secret"].split('.').count(), 3);

    // The finish step works once.
    let again = client.get(&finish).await;
    assert!(is_refused(&again), "{}", again.text());
}

#[tokio::test]
async fn apple_finish_from_another_session_is_refused() {
    let (idp, app) = social_app().await;
    let mut client = browser(&app);
    let started = start_sign_in(&mut client, "apple").await;
    let code = idp.approve(
        &started,
        &Person::new("apple.002", "eve@example.com", true),
        app.now().unix_timestamp(),
    );
    let binding = client.cookie(FED_COOKIE).unwrap().to_owned();
    let posted = apple_post(
        &mut client,
        Some(&binding),
        &[("state", &started.state), ("code", &code)],
    )
    .await;
    let finish = posted.location().unwrap().to_owned();
    // Someone who learns the finish URL can't take the identity into their
    // session, with or without one.
    let mut other = browser(&app);
    other.get("/login").await;
    let refused = other.get(&finish).await;
    assert!(is_refused(&refused), "{}", refused.text());
    assert_eq!(other.get("/account").await.status, StatusCode::SEE_OTHER);
    let mut cookieless = browser(&app);
    assert!(is_refused(&cookieless.get(&finish).await));
    assert_eq!(user_count(&app, "eve@example.com").await, 0);
    // The browser that started it still finishes.
    let done = client.get(&finish).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.text());
    assert_eq!(user_count(&app, "eve@example.com").await, 1);
}

#[tokio::test]
async fn apple_post_without_the_binding_cookie_is_refused() {
    let (idp, app) = social_app().await;
    let mut client = browser(&app);
    let started = start_sign_in(&mut client, "apple").await;
    let code = idp.approve(
        &started,
        &Person::new("apple.003", "ada@example.com", true),
        app.now().unix_timestamp(),
    );
    let refused = apple_post(
        &mut client,
        None,
        &[("state", &started.state), ("code", &code)],
    )
    .await;
    assert!(is_refused(&refused), "{}", refused.text());
    // Used up: the right cookie afterwards doesn't revive it.
    let binding = client.cookie(FED_COOKIE).map(str::to_owned);
    let late = apple_post(
        &mut client,
        binding.as_deref(),
        &[("state", &started.state), ("code", &code)],
    )
    .await;
    assert!(is_refused(&late));
    assert_eq!(idp.token_requests().len(), 0);
}

#[tokio::test]
async fn a_callback_must_arrive_the_way_it_was_asked_for() {
    let (idp, app) = social_app().await;
    // Google's state, posted: refused (Google answers by GET).
    let mut client = browser(&app);
    let started = start_sign_in(&mut client, "google").await;
    let code = idp.approve(&started, &ada(), app.now().unix_timestamp());
    let binding = client.cookie(FED_COOKIE).unwrap().to_owned();
    let posted = client
        .post_form_raw(
            "/federation/google/callback",
            &[("state", &started.state), ("code", &code)],
            &[("cookie", &format!("{FED_COOKIE}={binding}"))],
        )
        .await;
    assert!(is_refused(&posted), "{}", posted.text());
    // Apple's state as a GET: refused (Apple answers by form_post).
    let started = start_sign_in(&mut client, "apple").await;
    let code = idp.approve(&started, &ada(), app.now().unix_timestamp());
    let got = callback(&mut client, "apple", &started.state, &code).await;
    assert!(is_refused(&got), "{}", got.text());
    assert_eq!(idp.token_requests().len(), 0);
}

#[tokio::test]
async fn internal_addresses_refused_after_dns() {
    // The production outbound client, with the providers at a name that
    // resolves to this machine: refused before any request is sent.
    let idp = MockIdp::start().await;
    let port = idp.base.rsplit(':').next().unwrap().to_owned();
    let env = social_env();
    let env: Vec<(&str, &str)> = env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let app = TestApp::with_social_production_client(
        &social_toml(&["google"]),
        &env,
        WellKnownOrigins {
            google: format!("https://localhost:{port}/google"),
            microsoft: format!("https://localhost:{port}"),
            apple: format!("https://localhost:{port}/apple"),
        },
    )
    .await;
    let mut client = browser(&app);
    client.get("/login").await;
    let (refused, started) = start(&mut client, "", "google", &[]).await;
    assert!(started.is_none());
    assert!(is_refused(&refused), "{}", refused.text());
    assert_eq!(idp.hits("/google/.well-known/openid-configuration"), 0);
}

#[tokio::test]
async fn internal_endpoint_from_a_provider_is_refused() {
    // Even the test client (which allows the mock on loopback) refuses an
    // endpoint a provider's discovery document points at another internal
    // address: nothing the provider sends chooses where WeldID connects.
    let (idp, app) = social_app().await;
    idp.set_token_endpoint("http://169.254.169.254/latest/meta-data");
    let mut client = browser(&app);
    client.get("/login").await;
    let (refused, started) = start(&mut client, "", "google", &[]).await;
    assert!(started.is_none());
    assert!(is_refused(&refused), "{}", refused.text());
    assert_eq!(user_count(&app, "ada@example.com").await, 0);
}
