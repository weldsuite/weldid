//! `P/account/linked` (rules 3, 6 and 13, Zitadel GHSA-g8gj-gq47-xgf4):
//! connecting a provider is a sensitive action of the signed-in user (a
//! factor proven in the last 10 minutes, a POST with the CSRF token), the
//! identity goes to the user who started it, an identity linked to someone
//! else stays there, and disconnecting never leaves an account without a
//! way to sign in.

use http::StatusCode;
use time::Duration;
use weldid_core::factor::FactorKind;
use weldid_server::testing::{TestApp, TestClient};

use crate::federation_support::{
    MockIdp, Person, Started, callback, sign_in_with, social_app, start,
};
use crate::signin_support::{NEW_PASSWORD, P, browser, password_login};

/// `POST P/federation/{provider}/start` with `purpose=link` from the
/// linked accounts page.
async fn start_link(
    client: &mut TestClient,
    provider: &str,
) -> (http::StatusCode, Option<String>, Option<Started>) {
    let page = client.get("/account/linked").await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text());
    let (response, started) = start(client, "", provider, &[("purpose", "link")]).await;
    (
        response.status,
        response.location().map(str::to_owned),
        started,
    )
}

async fn link(
    app: &TestApp,
    idp: &MockIdp,
    client: &mut TestClient,
    provider: &str,
    person: &Person,
) -> String {
    let (status, location, started) = start_link(client, provider).await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{location:?}");
    let started = started.expect("sent to the provider");
    let code = idp.approve(&started, person, app.now().unix_timestamp());
    let done = callback(client, provider, &started.state, &code).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.text());
    done.location().unwrap().to_owned()
}

#[tokio::test]
async fn link_from_the_account_page() {
    let (idp, app) = social_app().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    app.sign_in_as(&mut client, P, &ada).await;
    let page = client.get("/account/linked").await;
    assert!(page.text().contains("No accounts are connected yet."));
    for provider in ["google", "microsoft", "apple"] {
        assert!(
            page.text()
                .contains(&format!("/federation/{provider}/start"))
        );
    }
    // A Google account with another address: linking is the person's
    // choice, by signing in there, never by matching addresses.
    let done = link(
        &app,
        &idp,
        &mut client,
        "google",
        &Person::new("g-ada", "ada.lovelace@gmail.com", true),
    )
    .await;
    assert_eq!(done, "/account/linked?done=linked");
    let page = client.get(&done).await;
    assert!(page.text().contains("The account is connected."));
    assert!(page.text().contains("ada.lovelace@gmail.com"));
    assert!(page.text().contains("/account/linked/unlink"));
    let linked = app
        .store()
        .list_linked_identities(P, &ada.id)
        .await
        .unwrap();
    assert_eq!(linked.len(), 1);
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
    // The security page shows it.
    let security = client.get("/account/security").await;
    assert!(security.text().contains("Account connected"));

    // Linking the same identity again changes nothing.
    let again = link(
        &app,
        &idp,
        &mut client,
        "google",
        &Person::new("g-ada", "ada.lovelace@gmail.com", true),
    )
    .await;
    assert_eq!(again, "/account/linked?done=already");
}

#[tokio::test]
async fn linking_needs_a_recent_factor() {
    let (idp, app) = social_app().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    app.sign_in_as(&mut client, P, &ada).await;
    app.advance(Duration::minutes(11));
    let (status, location, started) = start_link(&mut client, "google").await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location.as_deref(), Some("/login"));
    assert!(started.is_none());
    assert_eq!(idp.hits("/google/.well-known/openid-configuration"), 0);
    // An anonymous session can't link anything.
    let mut anonymous = browser(&app);
    anonymous.get("/login").await;
    let (response, started) = start(&mut anonymous, "", "google", &[("purpose", "link")]).await;
    assert_eq!(response.status, StatusCode::SEE_OTHER);
    assert_eq!(response.location(), Some("/login"));
    assert!(started.is_none());
    // Nor a GET.
    let get = anonymous.get("/federation/google/start?purpose=link").await;
    assert_eq!(get.status, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn an_identity_linked_to_someone_else_stays_there() {
    let (idp, app) = social_app().await;
    let ada_google = Person::new("g-ada", "ada@example.com", true);
    let mut ada = browser(&app);
    sign_in_with(&app, &idp, &mut ada, "google", &ada_google).await;
    let ada_user = app
        .store()
        .find_user_by_email(P, "ada@example.com")
        .await
        .unwrap()
        .unwrap();
    let bob = app
        .create_user(P, "bob@example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    app.sign_in_as(&mut client, P, &bob).await;
    let done = link(&app, &idp, &mut client, "google", &ada_google).await;
    assert_eq!(done, "/account/linked?done=taken");
    let page = client.get(&done).await;
    assert!(page.text().contains("already connected to another account"));
    assert!(
        app.store()
            .list_linked_identities(P, &bob.id)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        app.store()
            .list_linked_identities(P, &ada_user.id)
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn a_link_goes_only_to_the_user_who_started_it() {
    let (idp, app) = social_app().await;
    let bob = app
        .create_user(P, "bob@example.com", TestApp::PASSWORD)
        .await;
    app.create_user(P, "carol@example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    app.sign_in_as(&mut client, P, &bob).await;
    let (_, _, started) = start_link(&mut client, "google").await;
    let started = started.unwrap();
    // Meanwhile the browser signs in as Carol.
    password_login(&mut client, "", "carol@example.com", TestApp::PASSWORD).await;
    let code = idp.approve(
        &started,
        &Person::new("g-bob", "bob@gmail.com", true),
        app.now().unix_timestamp(),
    );
    let refused = callback(&mut client, "google", &started.state, &code).await;
    assert_eq!(
        refused.status,
        StatusCode::BAD_REQUEST,
        "{}",
        refused.text()
    );
    let carol = app
        .store()
        .find_user_by_email(P, "carol@example.com")
        .await
        .unwrap()
        .unwrap();
    assert!(
        app.store()
            .list_linked_identities(P, &carol.id)
            .await
            .unwrap()
            .is_empty()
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
async fn unlink_last_method_is_refused() {
    let (idp, app) = social_app().await;
    // An account made with Google: no password, no passkey.
    let mut client = browser(&app);
    sign_in_with(
        &app,
        &idp,
        &mut client,
        "google",
        &Person::new("g-ada", "ada@example.com", true),
    )
    .await;
    let user = app
        .store()
        .find_user_by_email(P, "ada@example.com")
        .await
        .unwrap()
        .unwrap();
    let identity = app
        .store()
        .list_linked_identities(P, &user.id)
        .await
        .unwrap()[0]
        .id
        .clone();
    client.get("/account/linked").await;
    let refused = client
        .post_form("/account/linked/unlink", &[("identity", &identity)])
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert!(refused.text().contains("only way you sign in"));
    assert_eq!(
        app.store()
            .list_linked_identities(P, &user.id)
            .await
            .unwrap()
            .len(),
        1
    );

    // With a password set, it can go.
    client.get("/account/password").await;
    let set = client
        .post_form("/account/password", &[("new_password", NEW_PASSWORD)])
        .await;
    assert_eq!(set.status, StatusCode::OK, "{}", set.text());
    client.get("/account/linked").await;
    let done = client
        .post_form("/account/linked/unlink", &[("identity", &identity)])
        .await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.text());
    assert!(done.text().contains("The account has been disconnected."));
    assert!(
        app.store()
            .list_linked_identities(P, &user.id)
            .await
            .unwrap()
            .is_empty()
    );
    let audit = app
        .store()
        .list_audit_events_for_user(P, &user.id, 30)
        .await
        .unwrap();
    assert!(audit.iter().any(|e| e.kind == "identity_unlinked"));
    let outbox = app
        .store()
        .list_outbox_events_after(P, 0, 20)
        .await
        .unwrap();
    assert!(outbox.iter().filter(|e| e.kind == "user.updated").count() >= 1);
    // Google no longer signs in to it: it starts a new sign-up, which
    // finds the address taken and asks to sign in first.
    let mut later = browser(&app);
    let connect = sign_in_with(
        &app,
        &idp,
        &mut later,
        "google",
        &Person::new("g-ada", "ada@example.com", true),
    )
    .await;
    assert_eq!(connect.status, StatusCode::OK);
    assert!(connect.text().contains("You already have an account"));
}

#[tokio::test]
async fn unlink_with_another_method_left() {
    let (idp, app) = social_app().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    app.sign_in_as(&mut client, P, &ada).await;
    link(
        &app,
        &idp,
        &mut client,
        "google",
        &Person::new("g-ada", "ada@example.com", true),
    )
    .await;
    let identity = app
        .store()
        .list_linked_identities(P, &ada.id)
        .await
        .unwrap()[0]
        .id
        .clone();
    // Not recent any more: sign in again first.
    app.advance(Duration::minutes(11));
    client.get("/account/linked").await;
    let stale = client
        .post_form("/account/linked/unlink", &[("identity", &identity)])
        .await;
    assert_eq!(stale.status, StatusCode::SEE_OTHER);
    assert_eq!(stale.location(), Some("/login"));
    assert_eq!(
        app.store()
            .list_linked_identities(P, &ada.id)
            .await
            .unwrap()
            .len(),
        1
    );
    app.sign_in_with(&mut client, P, &ada, FactorKind::Password)
        .await;
    client.get("/account/linked").await;
    let done = client
        .post_form("/account/linked/unlink", &[("identity", &identity)])
        .await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.text());
    assert!(
        app.store()
            .list_linked_identities(P, &ada.id)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn account_lists_and_unlinks_only_own_identities() {
    let (idp, app) = social_app().await;
    let mut ada = browser(&app);
    sign_in_with(
        &app,
        &idp,
        &mut ada,
        "google",
        &Person::new("g-ada", "ada@example.com", true),
    )
    .await;
    let ada_user = app
        .store()
        .find_user_by_email(P, "ada@example.com")
        .await
        .unwrap()
        .unwrap();
    let ada_identity = app
        .store()
        .list_linked_identities(P, &ada_user.id)
        .await
        .unwrap()[0]
        .id
        .clone();
    let bob = app
        .create_user(P, "bob@example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    app.sign_in_as(&mut client, P, &bob).await;
    let page = client.get("/account/linked").await;
    assert!(!page.text().contains(&ada_identity));
    assert!(!page.text().contains("ada@example.com"));
    let refused = client
        .post_form("/account/linked/unlink", &[("identity", &ada_identity)])
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        app.store()
            .list_linked_identities(P, &ada_user.id)
            .await
            .unwrap()
            .len(),
        1
    );
}
