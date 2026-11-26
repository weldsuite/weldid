//! `issue_authorization_code` and `finish` (rules 2, 8, 9).

use http::StatusCode;
use time::Duration;
use weldid_core::Issuer;
use weldid_core::factor::FactorKind;
use weldid_server::testing::{TestApp, TestClient, pkce_pair};
use weldid_server::tokens::hash_opaque;
use weldid_store::auth_requests::{AuthRequest, NewAuthRequest};
use weldid_store::authorization_codes::ConsumeResult;
use weldid_store::sessions::Session;
use weldid_store::users::User;

use crate::support::browser;

const P: Issuer = Issuer::Platform;

struct Setup {
    app: TestApp,
    client: TestClient,
    ada: User,
    session: Session,
    challenge: String,
}

async fn signed_in() -> Setup {
    let app = TestApp::new().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    let session = app.sign_in_as(&mut client, P, &ada).await;
    let (_, challenge) = pkce_pair();
    Setup {
        app,
        client,
        ada,
        session,
        challenge,
    }
}

async fn auth_request(
    setup: &Setup,
    client_id: &str,
    edit: impl FnOnce(&mut NewAuthRequest),
) -> AuthRequest {
    let mut request = setup
        .app
        .new_auth_request(P, client_id, &setup.session, &setup.challenge);
    edit(&mut request);
    setup.app.store_auth_request(P, &request).await
}

#[tokio::test]
async fn a_satisfied_session_gets_a_code_bound_to_everything() {
    let mut s = signed_in().await;
    s.app.advance(Duration::minutes(2));
    let ar = auth_request(&s, TestApp::SECRET_CLIENT, |_| {}).await;
    let response = s.client.get(&format!("/t/finish?ar={}", ar.id)).await;
    assert_eq!(
        response.status,
        StatusCode::SEE_OTHER,
        "{}",
        response.text()
    );
    let location = response.location().unwrap();
    assert!(
        location.starts_with("https://rp.example.com/callback?code="),
        "{location}"
    );
    assert_eq!(
        response.location_param("state").as_deref(),
        Some("test-state")
    );
    assert_eq!(
        response.location_param("iss").as_deref(),
        Some(TestApp::PUBLIC_URL)
    );
    let code = response.location_param("code").unwrap();
    assert_eq!(code.len(), 43);

    // The auth request is done.
    assert!(
        s.app
            .store()
            .find_auth_request(P, &ar.id, s.app.now())
            .await
            .unwrap()
            .is_none()
    );

    // The code row carries what it was issued for, and lives 60 seconds.
    let consumed = s
        .app
        .store()
        .consume_authorization_code(s.app.store().pool(), P, &hash_opaque(&code), s.app.now())
        .await
        .unwrap();
    let ConsumeResult::Consumed(row) = consumed else {
        panic!("not consumed: {consumed:?}");
    };
    assert_eq!(row.client_id, TestApp::SECRET_CLIENT);
    assert_eq!(row.redirect_uri, TestApp::SECRET_REDIRECT);
    assert_eq!(row.user_id, s.ada.id);
    assert_eq!(row.session_id, s.session.id);
    assert_eq!(row.code_challenge, s.challenge);
    assert_eq!(row.nonce.as_deref(), Some("test-nonce"));
    assert_eq!(row.scope, "openid profile email");
    assert_eq!(row.auth_time, s.session.auth_time.unwrap());
    assert_eq!(row.amr, vec!["pwd".to_owned()]);
    assert_eq!(row.acr.as_deref(), Some("1"));
    assert_eq!(row.expires_at - row.created_at, Duration::seconds(60));

    // Audited, with the client.
    let events = s
        .app
        .store()
        .list_audit_events_for_user(P, &s.ada.id, 10)
        .await
        .unwrap();
    assert!(
        events
            .iter()
            .any(|e| e.kind == "code_issued"
                && e.client_id.as_deref() == Some(TestApp::SECRET_CLIENT))
    );
}

#[tokio::test]
async fn an_auth_request_completes_once() {
    let mut s = signed_in().await;
    let ar = auth_request(&s, TestApp::PUBLIC_CLIENT, |_| {}).await;
    let response = s.client.get(&format!("/t/issue-twice?ar={}", ar.id)).await;
    assert!(
        response
            .header("x-first-location")
            .unwrap()
            .starts_with("http://127.0.0.1:9000/callback?code=")
    );
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert!(
        response.location().is_none(),
        "an error page, never a redirect"
    );
}

#[tokio::test]
async fn a_code_is_only_for_the_sessions_own_user() {
    let mut s = signed_in().await;
    let ar = auth_request(&s, TestApp::PUBLIC_CLIENT, |_| {}).await;
    let response = s
        .client
        .get(&format!("/t/issue-for-other?ar={}", ar.id))
        .await;
    assert_eq!(response.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(response.location().is_none());
    assert!(
        s.app
            .store()
            .find_auth_request(P, &ar.id, s.app.now())
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn another_sessions_auth_request_is_refused() {
    let mut s = signed_in().await;
    let ar = auth_request(&s, TestApp::PUBLIC_CLIENT, |_| {}).await;
    // Another browser, signed in as the same user, presents Ada's request.
    let mut other = browser(&s.app);
    s.app.sign_in_as(&mut other, P, &s.ada).await;
    let response = other.get(&format!("/t/finish?ar={}", ar.id)).await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert!(response.location().is_none());
    // Ada's own browser still can.
    let response = s.client.get(&format!("/t/finish?ar={}", ar.id)).await;
    assert_eq!(response.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn an_unregistered_redirect_or_client_gets_an_error_page() {
    let mut s = signed_in().await;
    for edit in [
        (|r: &mut NewAuthRequest| r.redirect_uri = "https://rp.example.com/callback/".to_owned())
            as fn(&mut NewAuthRequest),
        |r: &mut NewAuthRequest| r.redirect_uri = "https://evil.example/callback".to_owned(),
        |r: &mut NewAuthRequest| r.client_id = "removed-client".to_owned(),
        // A client without the code flow.
        |r: &mut NewAuthRequest| {
            r.client_id = TestApp::JWT_CLIENT.to_owned();
            r.redirect_uri = "https://rp.example.com/callback".to_owned();
        },
    ] {
        let ar = auth_request(&s, TestApp::SECRET_CLIENT, edit).await;
        let response = s.client.get(&format!("/t/finish?ar={}", ar.id)).await;
        assert_eq!(
            response.status,
            StatusCode::BAD_REQUEST,
            "{}",
            ar.redirect_uri
        );
        assert!(response.location().is_none());
        assert!(response.text().contains("<html"));
    }
    // A public client's loopback redirect may use another port.
    let ar = auth_request(&s, TestApp::PUBLIC_CLIENT, |r| {
        r.redirect_uri = "http://127.0.0.1:51789/callback".to_owned();
    })
    .await;
    let response = s.client.get(&format!("/t/finish?ar={}", ar.id)).await;
    assert!(
        response
            .location()
            .unwrap()
            .starts_with("http://127.0.0.1:51789/callback?code=")
    );
}

#[tokio::test]
async fn finish_sends_an_unsatisfied_session_to_its_next_step() {
    let s = signed_in().await;
    let app = &s.app;

    // Not signed in: to the login page, keeping the auth request.
    let mut anonymous = browser(app);
    let session = app.anonymous_session(&mut anonymous, P).await;
    let ar = app
        .store_auth_request(
            P,
            &app.new_auth_request(P, TestApp::PUBLIC_CLIENT, &session, &s.challenge),
        )
        .await;
    let response = anonymous.get(&format!("/t/finish?ar={}", ar.id)).await;
    assert_eq!(response.status, StatusCode::SEE_OTHER);
    assert_eq!(
        response.location(),
        Some(format!("/login?ar={}", ar.id).as_str())
    );

    // Unverified email: to verification.
    let ann = app
        .create_unverified_user(P, "ann@example.com", TestApp::PASSWORD)
        .await;
    let mut browser_ann = browser(app);
    let session = app.sign_in_as(&mut browser_ann, P, &ann).await;
    let ar = app
        .store_auth_request(
            P,
            &app.new_auth_request(P, TestApp::PUBLIC_CLIENT, &session, &s.challenge),
        )
        .await;
    let response = browser_ann.get(&format!("/t/finish?ar={}", ar.id)).await;
    assert_eq!(
        response.location(),
        Some(format!("/verify?ar={}", ar.id).as_str())
    );

    // Staff (MFA required, nothing enrolled): to the second factor, under
    // the staff prefix.
    let eve = app
        .create_user(Issuer::Staff, "eve@example.com", TestApp::PASSWORD)
        .await;
    let mut staff = browser(app);
    let session = app.sign_in_as(&mut staff, Issuer::Staff, &eve).await;
    let ar = app
        .store_auth_request(
            Issuer::Staff,
            &app.new_auth_request(Issuer::Staff, TestApp::STAFF_CLIENT, &session, &s.challenge),
        )
        .await;
    let response = staff.get(&format!("/staff/t/finish?ar={}", ar.id)).await;
    assert_eq!(
        response.location(),
        Some(format!("/staff/mfa?ar={}", ar.id).as_str())
    );
    // Proving a second factor satisfies it: a code for the staff client.
    app.add_session_factor(Issuer::Staff, &session, FactorKind::Totp)
        .await;
    let response = staff.get(&format!("/staff/t/finish?ar={}", ar.id)).await;
    assert!(
        response
            .location()
            .unwrap()
            .starts_with(TestApp::STAFF_REDIRECT)
    );
    assert_eq!(
        response.location_param("iss").as_deref(),
        Some("http://localhost:8080/staff")
    );

    // Without an auth request: the account page.
    let mut ada = browser(app);
    app.sign_in_as(&mut ada, P, &s.ada).await;
    let response = ada.get("/t/finish").await;
    assert_eq!(response.location(), Some("/account"));
}

#[tokio::test]
async fn prompt_login_needs_a_factor_proven_after_the_request() {
    let mut s = signed_in().await;
    s.app.advance(Duration::minutes(5));
    let ar = auth_request(&s, TestApp::PUBLIC_CLIENT, |r| {
        r.prompt = Some("login".to_owned());
    })
    .await;
    let response = s.client.get(&format!("/t/finish?ar={}", ar.id)).await;
    assert_eq!(
        response.location(),
        Some(format!("/login?ar={}", ar.id).as_str())
    );

    // The password again, in this browser: satisfied.
    s.app.advance(Duration::seconds(1));
    let rebound = s
        .client
        .post_form_raw(&format!("/t/bind?user={}", s.ada.id), &[], &[])
        .await;
    assert_eq!(rebound.status, StatusCode::OK);
    let response = s.client.get(&format!("/t/finish?ar={}", ar.id)).await;
    assert!(
        response
            .location()
            .unwrap()
            .starts_with(TestApp::PUBLIC_REDIRECT),
        "{:?}",
        response.location()
    );
}

#[tokio::test]
async fn max_age_bounds_the_age_of_the_sign_in() {
    let mut s = signed_in().await;
    s.app.advance(Duration::minutes(10));
    let too_old = auth_request(&s, TestApp::PUBLIC_CLIENT, |r| r.max_age = Some(300)).await;
    let response = s.client.get(&format!("/t/finish?ar={}", too_old.id)).await;
    assert_eq!(
        response.location(),
        Some(format!("/login?ar={}", too_old.id).as_str())
    );
    let recent_enough = auth_request(&s, TestApp::PUBLIC_CLIENT, |r| r.max_age = Some(3600)).await;
    let response = s
        .client
        .get(&format!("/t/finish?ar={}", recent_enough.id))
        .await;
    assert!(
        response
            .location()
            .unwrap()
            .starts_with(TestApp::PUBLIC_REDIRECT)
    );
}

#[tokio::test]
async fn max_age_is_met_by_a_sign_in_made_for_the_request() {
    // max_age=0 (WeldSuite's step-up sends it): signed in before the
    // request, so sign in again.
    let mut s = signed_in().await;
    s.app.advance(Duration::minutes(10));
    let ar = auth_request(&s, TestApp::PUBLIC_CLIENT, |r| r.max_age = Some(0)).await;
    let response = s.client.get(&format!("/t/finish?ar={}", ar.id)).await;
    assert_eq!(
        response.location(),
        Some(format!("/login?ar={}", ar.id).as_str())
    );
    // The sign-in made for the request counts though time has passed since
    // (a real clock always moves between proving and finishing), so the
    // person is never sent back to sign in again and again.
    s.app.advance(Duration::seconds(20));
    s.app
        .add_session_factor(P, &s.session, FactorKind::Password)
        .await;
    s.app.advance(Duration::minutes(1));
    let response = s.client.get(&format!("/t/finish?ar={}", ar.id)).await;
    assert!(
        response
            .location()
            .unwrap()
            .starts_with(TestApp::PUBLIC_REDIRECT),
        "{:?}",
        response.location()
    );
}

#[tokio::test]
async fn acr_values_that_accept_1_need_no_second_factor() {
    // acr_values lists what the client accepts (OIDC Core 3.1.2.1): with
    // `1` among them, a password is enough, whatever the order.
    for values in ["1 mfa", "mfa 1", "urn:x 1 mfa"] {
        let mut s = signed_in().await;
        let ar = auth_request(&s, TestApp::PUBLIC_CLIENT, |r| {
            r.acr_values = Some(values.to_owned());
        })
        .await;
        let response = s.client.get(&format!("/t/finish?ar={}", ar.id)).await;
        assert!(
            response
                .location()
                .unwrap()
                .starts_with(TestApp::PUBLIC_REDIRECT),
            "{values}: {:?}",
            response.location()
        );
    }
}

#[tokio::test]
async fn acr_values_mfa_asks_for_a_second_factor() {
    let mut s = signed_in().await;
    let ar = auth_request(&s, TestApp::PUBLIC_CLIENT, |r| {
        r.acr_values = Some("urn:x mfa".to_owned());
    })
    .await;
    let response = s.client.get(&format!("/t/finish?ar={}", ar.id)).await;
    assert_eq!(
        response.location(),
        Some(format!("/mfa?ar={}", ar.id).as_str())
    );
    s.app
        .add_session_factor(P, &s.session, FactorKind::Totp)
        .await;
    let response = s.client.get(&format!("/t/finish?ar={}", ar.id)).await;
    assert!(
        response
            .location()
            .unwrap()
            .starts_with(TestApp::PUBLIC_REDIRECT)
    );
}
