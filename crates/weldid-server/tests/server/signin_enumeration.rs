//! Rule 15: known and unknown addresses get the same status and the same
//! page (per-request values and the address masked), on sign-in, the code
//! step, sign-up and forgot password; codes for an unknown address are not
//! sent, but checking them answers like a wrong code.

use http::StatusCode;
use weldid_server::testing::{TestApp, TestClient, TestResponse};

use crate::signin_support::{
    NEW_PASSWORD, P, browser, code_for, flow_of, mails_to, settle, shape, start_login,
};

const KNOWN: &str = "ada@example.com";
// Same first letter: the methods page shows it as the avatar.
const UNKNOWN: &str = "anybody@example.com";
const DISABLED: &str = "archived@example.com";

async fn setup() -> TestApp {
    let app = TestApp::new().await;
    app.create_user(P, KNOWN, TestApp::PASSWORD).await;
    let old = app.create_user(P, DISABLED, TestApp::PASSWORD).await;
    app.store()
        .set_user_status(
            app.store().pool(),
            P,
            &old.id,
            weldid_store::users::UserStatus::Disabled,
            app.now(),
        )
        .await
        .unwrap();
    app
}

fn assert_same(known: &TestResponse, other: &TestResponse, what: &str) {
    assert_eq!(known.status, other.status, "{what}: status");
    assert_eq!(
        shape(known, &[KNOWN]),
        shape(other, &[UNKNOWN, DISABLED]),
        "{what}: page"
    );
}

fn each(app: &TestApp) -> [(TestClient, &'static str); 3] {
    [
        (browser(app), KNOWN),
        (browser(app), UNKNOWN),
        (browser(app), DISABLED),
    ]
}

#[tokio::test]
async fn same_response_for_known_and_unknown_email() {
    let app = setup().await;

    // Sign-in: the email step and a wrong password.
    let mut pages = Vec::new();
    for (mut client, email) in each(&app) {
        let methods = start_login(&mut client, "", email).await;
        let flow = flow_of(&methods);
        let wrong = client
            .post_form(
                "/login/password",
                &[("flow", &flow), ("password", "wrong password here")],
            )
            .await;
        pages.push((methods, wrong));
    }
    for (other, what) in [(1, "unknown"), (2, "disabled")] {
        assert_same(&pages[0].0, &pages[other].0, &format!("methods ({what})"));
        assert_same(&pages[0].1, &pages[other].1, &format!("password ({what})"));
    }

    // "Email me a code": the same page; only the account gets an email, and
    // a guess answers like a wrong code.
    let mut pages = Vec::new();
    for (mut client, email) in each(&app) {
        let methods = start_login(&mut client, "", email).await;
        let flow = flow_of(&methods);
        let sent = client
            .post_form("/login/code/send", &[("flow", &flow)])
            .await;
        let guess = client
            .post_form("/login/code", &[("flow", &flow), ("code", "123456")])
            .await;
        pages.push((sent, guess));
    }
    let code = code_for(&app, KNOWN).await;
    for (other, what) in [(1, "unknown"), (2, "disabled")] {
        assert_same(&pages[0].0, &pages[other].0, &format!("code sent ({what})"));
        if code != "123456" {
            assert_same(
                &pages[0].1,
                &pages[other].1,
                &format!("code guess ({what})"),
            );
        }
    }
    settle(&app).await;
    assert_eq!(app.mailer().sent_to(UNKNOWN).len(), 0);
    assert_eq!(app.mailer().sent_to(DISABLED).len(), 0);

    // Forgot password: the reset page either way.
    let mut pages = Vec::new();
    for (mut client, email) in each(&app) {
        client.get("/forgot").await;
        let reset = client.post_form("/forgot", &[("email", email)]).await;
        let flow = flow_of(&reset);
        let guess = client
            .post_form(
                "/reset",
                &[
                    ("flow", &flow),
                    ("code", "123456"),
                    ("password", NEW_PASSWORD),
                ],
            )
            .await;
        let resend = client.post_form("/reset/resend", &[("flow", &flow)]).await;
        pages.push((reset, guess, resend));
    }
    for (other, what) in [(1, "unknown"), (2, "disabled")] {
        assert_same(&pages[0].0, &pages[other].0, &format!("forgot ({what})"));
        assert_same(
            &pages[0].2,
            &pages[other].2,
            &format!("reset resend ({what})"),
        );
        assert_eq!(
            pages[0].1.status, pages[other].1.status,
            "reset guess ({what})"
        );
    }
    settle(&app).await;
    assert_eq!(app.mailer().sent_to(UNKNOWN).len(), 0);
    assert_eq!(app.mailer().sent_to(DISABLED).len(), 0);

    // Sign-up (last: it creates the unknown account): the verify page
    // either way; the owner of the existing address is told instead.
    let mut pages = Vec::new();
    for (mut client, email) in [(browser(&app), KNOWN), (browser(&app), UNKNOWN)] {
        client.get("/signup").await;
        let verify = client
            .post_form(
                "/signup",
                &[
                    ("given_name", "Sam"),
                    ("family_name", "Doe"),
                    ("email", email),
                    ("password", NEW_PASSWORD),
                ],
            )
            .await;
        let flow = flow_of(&verify);
        let guess = client
            .post_form("/verify", &[("flow", &flow), ("code", "123456")])
            .await;
        let resend = client.post_form("/verify/resend", &[("flow", &flow)]).await;
        pages.push((verify, guess, resend));
    }
    assert_same(&pages[0].0, &pages[1].0, "sign-up");
    assert_same(&pages[0].2, &pages[1].2, "sign-up resend");
    assert_eq!(pages[0].1.status, pages[1].1.status, "sign-up guess");
    let to_owner = mails_to(&app, KNOWN, 2).await;
    assert!(
        to_owner.iter().any(|mail| !mail
            .text
            .lines()
            .any(|line| line.trim().len() == 6 && line.trim().bytes().all(|b| b.is_ascii_digit()))),
        "the owner got the sign-up attempt notice"
    );
    assert_eq!(
        mails_to(&app, UNKNOWN, 2).await.len(),
        2,
        "the new address got its code and the resent one"
    );
}

#[tokio::test]
async fn a_decoy_code_runs_out_like_a_real_one() {
    let app = setup().await;
    let mut results = Vec::new();
    for (mut client, email) in [(browser(&app), KNOWN), (browser(&app), UNKNOWN)] {
        let methods = start_login(&mut client, "", email).await;
        let flow = flow_of(&methods);
        client
            .post_form("/login/code/send", &[("flow", &flow)])
            .await;
        let mut statuses = Vec::new();
        for _ in 0..6 {
            let guess = client
                .post_form("/login/code", &[("flow", &flow), ("code", "000001")])
                .await;
            statuses.push((guess.status, shape(&guess, &[KNOWN, UNKNOWN])));
        }
        results.push(statuses);
    }
    let code = code_for(&app, KNOWN).await;
    if code != "000001" {
        assert_eq!(results[0], results[1]);
    }
}

#[tokio::test]
async fn the_email_step_never_looks_the_address_up() {
    let app = setup().await;
    let mut client = browser(&app);
    // An address that isn't valid gets a field error, any valid one the
    // methods page, with nothing in the session.
    let invalid = start_login(&mut client, "", "not an address").await;
    assert_eq!(invalid.status, StatusCode::BAD_REQUEST);
    assert!(invalid.text().contains("f-email-error"));
    let methods = start_login(&mut client, "", UNKNOWN).await;
    assert_eq!(methods.status, StatusCode::OK);
    assert_eq!(client.get("/account").await.location(), Some("/login"));
}
