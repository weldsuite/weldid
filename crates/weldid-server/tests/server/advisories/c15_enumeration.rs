//! Class 15: user enumeration (GHSA-pvm5-9frx-264r, GHSA-g9c3-xh6v-fr86,
//! GHSA-67m4-8g4w-633q, GHSA-567v-6hmg-6qg7, GHSA-v683-rcxx-vpff).

use http::StatusCode;
use weldid_server::testing::TestApp;

use crate::signin_support::{P, S, browser, flow_of, start_login};

/// Rule 15: an address with no account, a disabled one and one without a
/// password each cost exactly one Argon2id verification at the password
/// step, like a wrong password for a real account, so response time says
/// nothing about which accounts exist. The same holds for client secrets
/// at the token endpoint. (Counted, not timed: the hasher counts every
/// Argon2id run, the dummy ones included.)
#[tokio::test]
async fn unknown_user_runs_a_dummy_verify() {
    let app = TestApp::new().await;
    app.create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    app.create_user(S, "staff@example.com", TestApp::PASSWORD)
        .await;
    let disabled = app
        .create_user(P, "archived@example.com", TestApp::PASSWORD)
        .await;
    app.store()
        .set_user_status(
            app.store().pool(),
            P,
            &disabled.id,
            weldid_store::users::UserStatus::Disabled,
            app.now(),
        )
        .await
        .unwrap();
    let passwordless = app
        .create_user(P, "social@example.com", TestApp::PASSWORD)
        .await;
    app.store()
        .set_user_password(app.store().pool(), P, &passwordless.id, None, app.now())
        .await
        .unwrap();
    let verifications = || app.state.passwords.verifications();

    let mut statuses = Vec::new();
    for (prefix, email, password) in [
        ("", "ada@example.com", "wrong password"),
        ("", "nobody@example.com", "wrong password"),
        ("", "archived@example.com", TestApp::PASSWORD),
        ("", "social@example.com", TestApp::PASSWORD),
        // An account of the other issuer is no account here.
        ("", "staff@example.com", TestApp::PASSWORD),
        ("/staff", "nobody@example.com", "wrong password"),
        ("/staff", "ada@example.com", TestApp::PASSWORD),
    ] {
        let mut client = browser(&app);
        let methods = start_login(&mut client, prefix, email).await;
        let flow = flow_of(&methods);
        let before = verifications();
        let response = client
            .post_form(
                &format!("{prefix}/login/password"),
                &[("flow", &flow), ("password", password)],
            )
            .await;
        assert_eq!(
            verifications() - before,
            1,
            "{prefix}/login/password for {email}: one Argon2id verification"
        );
        statuses.push(response.status);
    }
    assert!(
        statuses
            .iter()
            .all(|status| *status == StatusCode::BAD_REQUEST),
        "{statuses:?}"
    );

    // The right password costs the same one verification.
    let mut client = browser(&app);
    let methods = start_login(&mut client, "", "ada@example.com").await;
    let before = verifications();
    let signed_in = client
        .post_form(
            "/login/password",
            &[
                ("flow", &flow_of(&methods)),
                ("password", TestApp::PASSWORD),
            ],
        )
        .await;
    assert_eq!(signed_in.status, StatusCode::SEE_OTHER);
    assert_eq!(verifications() - before, 1);

    // Client secrets: an unknown client costs what a wrong secret costs.
    for (client_id, secret) in [
        (
            TestApp::SECRET_CLIENT,
            "wrong-secret-0123456789abcdefghijklmnop",
        ),
        ("no-such-client", "wrong-secret-0123456789abcdefghijklmnop"),
    ] {
        let mut client = browser(&app);
        let before = verifications();
        let response = client
            .post_form_raw(
                "/oauth/token",
                &[("grant_type", "authorization_code"), ("code", "x")],
                &[("authorization", &TestApp::basic_auth(client_id, secret))],
            )
            .await;
        assert_eq!(response.status, StatusCode::UNAUTHORIZED, "{client_id}");
        assert_eq!(response.json()["error"], "invalid_client", "{client_id}");
        assert_eq!(verifications() - before, 1, "{client_id}: one verification");
    }
}
