//! The second step with an authenticator app and with recovery codes: the
//! right code signs in; a wrong, replayed or too old code doesn't; one step
//! of clock skew either way is fine; a time step and a recovery code work
//! once, even when two requests race; every check counts against the
//! sign-in limits (rules 2 and 4).

use http::StatusCode;
use time::Duration;
use weldid_server::testing::{TestApp, TestClient};
use weldid_store::users::User;

use crate::mfa_support::{code_at_step, code_now, enrol_totp, give_recovery_codes, wrong_code};
use crate::signin_support::{P, browser, password_login};

/// Ada, with an authenticator app (and recovery codes when asked).
async fn ada(app: &TestApp) -> User {
    app.create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await
}

/// A browser that proved Ada's password and is at the second step.
async fn at_second_step(app: &TestApp) -> TestClient {
    let mut client = browser(app);
    let first = password_login(&mut client, "", "ada@example.com", TestApp::PASSWORD).await;
    assert_eq!(first.location(), Some("/mfa"), "{}", first.text());
    let page = client.get("/mfa").await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text());
    client
}

#[tokio::test]
async fn totp_second_step_signs_in() {
    let app = TestApp::new().await;
    let user = ada(&app).await;
    let secret = enrol_totp(&app, P, &user).await;
    let mut client = at_second_step(&app).await;
    // The password alone opens nothing.
    assert_eq!(client.get("/account").await.location(), Some("/mfa"));
    let page = client.get("/mfa").await;
    assert!(page.text().contains("action=\"/mfa\""));
    assert!(page.text().contains("autocomplete=\"one-time-code\""));
    let done = client
        .post_form("/mfa", &[("code", &code_now(&app, &secret))])
        .await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.text());
    assert_eq!(done.location(), Some("/account"));
    assert_eq!(client.get("/account").await.status, StatusCode::OK);
    let audit = app
        .store()
        .list_audit_events_for_user(P, &user.id, 10)
        .await
        .unwrap();
    assert!(audit.iter().any(|e| e.kind == "mfa_verified"));
    // A GET of the step after it is done goes on to the account.
    assert_eq!(client.get("/mfa").await.location(), Some("/account"));
}

#[tokio::test]
async fn wrong_and_replayed_totp_codes_are_refused() {
    let app = TestApp::new().await;
    let user = ada(&app).await;
    let secret = enrol_totp(&app, P, &user).await;
    let mut client = at_second_step(&app).await;
    for bad in [wrong_code(&app, &secret).as_str(), "", "12345"] {
        let refused = client.post_form("/mfa", &[("code", bad)]).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{bad:?}");
        assert!(refused.text().contains("f-code-error"), "{bad:?}");
    }
    assert_eq!(client.get("/account").await.location(), Some("/mfa"));
    let code = code_now(&app, &secret);
    let done = client.post_form("/mfa", &[("code", &code)]).await;
    assert_eq!(done.location(), Some("/account"));

    // Someone who saw the code over Ada's shoulder, in the same 30 seconds.
    let mut thief = at_second_step(&app).await;
    let replayed = thief.post_form("/mfa", &[("code", &code)]).await;
    assert_eq!(replayed.status, StatusCode::BAD_REQUEST);
    assert!(
        replayed.text().contains("used already"),
        "{}",
        replayed.text()
    );
    // An older step than the one used is a replay too.
    let older = thief
        .post_form("/mfa", &[("code", &code_at_step(&app, &secret, -1))])
        .await;
    assert_eq!(older.status, StatusCode::BAD_REQUEST);
    assert_eq!(thief.get("/account").await.location(), Some("/mfa"));
    // The next code works.
    app.advance(Duration::seconds(30));
    let next = thief
        .post_form("/mfa", &[("code", &code_now(&app, &secret))])
        .await;
    assert_eq!(next.location(), Some("/account"));
}

#[tokio::test]
async fn totp_allows_one_step_of_clock_skew() {
    let app = TestApp::new().await;
    let user = ada(&app).await;
    let secret = enrol_totp(&app, P, &user).await;
    let mut client = at_second_step(&app).await;
    for steps in [-2, 2] {
        let code = code_at_step(&app, &secret, steps);
        let near: Vec<String> = (-1..=1).map(|s| code_at_step(&app, &secret, s)).collect();
        if near.contains(&code) {
            continue; // the same six digits by chance
        }
        let refused = client.post_form("/mfa", &[("code", &code)]).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{steps}");
    }
    // A phone 30 seconds slow.
    let slow = client
        .post_form("/mfa", &[("code", &code_at_step(&app, &secret, -1))])
        .await;
    assert_eq!(slow.location(), Some("/account"));
    // A phone 30 seconds fast, signing in again.
    let mut again = at_second_step(&app).await;
    let fast = again
        .post_form("/mfa", &[("code", &code_at_step(&app, &secret, 1))])
        .await;
    assert_eq!(fast.location(), Some("/account"));
}

#[tokio::test]
async fn parallel_uses_of_one_totp_code_succeed_once() {
    let app = TestApp::new().await;
    let user = ada(&app).await;
    let secret = enrol_totp(&app, P, &user).await;
    let code = code_now(&app, &secret);
    let mut clients = Vec::new();
    for _ in 0..4 {
        clients.push(at_second_step(&app).await);
    }
    let fields = [("code", code.as_str())];
    let attempts = clients
        .iter_mut()
        .map(|client| client.post_form("/mfa", &fields));
    let results = futures_join_all(attempts).await;
    let signed_in = results
        .iter()
        .filter(|response| response.location() == Some("/account"))
        .count();
    assert_eq!(signed_in, 1, "one time step, one sign-in");
}

/// Runs the futures concurrently on the test's runtime.
async fn futures_join_all<F: std::future::Future>(
    futures: impl Iterator<Item = F>,
) -> Vec<F::Output> {
    let mut pending: Vec<std::pin::Pin<Box<F>>> = futures.map(Box::pin).collect();
    let mut outputs: Vec<Option<F::Output>> = pending.iter().map(|_| None).collect();
    std::future::poll_fn(|cx| {
        let mut done = true;
        for (future, output) in pending.iter_mut().zip(outputs.iter_mut()) {
            if output.is_none() {
                match future.as_mut().poll(cx) {
                    std::task::Poll::Ready(value) => *output = Some(value),
                    std::task::Poll::Pending => done = false,
                }
            }
        }
        if done {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    })
    .await;
    outputs.into_iter().map(Option::unwrap).collect()
}

#[tokio::test]
async fn recovery_codes_work_once() {
    let app = TestApp::new().await;
    let user = ada(&app).await;
    enrol_totp(&app, P, &user).await;
    let codes = give_recovery_codes(&app, P, &user.id).await;
    let mut client = at_second_step(&app).await;
    let page = client.get("/mfa?method=recovery").await;
    assert!(page.text().contains("action=\"/mfa/recovery\""));
    // Case, spaces and dashes don't matter.
    let typed = codes[3].to_uppercase().replace('-', " ");
    let done = client.post_form("/mfa/recovery", &[("code", &typed)]).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.text());
    assert_eq!(done.location(), Some("/account"));
    assert_eq!(
        app.store()
            .count_unused_recovery_codes(P, &user.id)
            .await
            .unwrap(),
        9
    );
    let audit = app
        .store()
        .list_audit_events_for_user(P, &user.id, 10)
        .await
        .unwrap();
    assert!(audit.iter().any(|e| e.kind == "recovery_code_used"));

    // The same code again, later, in another browser.
    let mut again = at_second_step(&app).await;
    let reused = again
        .post_form("/mfa/recovery", &[("code", &codes[3])])
        .await;
    assert_eq!(reused.status, StatusCode::BAD_REQUEST);
    assert!(reused.text().contains("used already"), "{}", reused.text());
    // Another of the set works.
    let other = again
        .post_form("/mfa/recovery", &[("code", &codes[4])])
        .await;
    assert_eq!(other.location(), Some("/account"));
}

#[tokio::test]
async fn parallel_uses_of_one_recovery_code_succeed_once() {
    let app = TestApp::new().await;
    let user = ada(&app).await;
    enrol_totp(&app, P, &user).await;
    let codes = give_recovery_codes(&app, P, &user.id).await;
    let mut clients = Vec::new();
    for _ in 0..4 {
        clients.push(at_second_step(&app).await);
    }
    let fields = [("code", codes[0].as_str())];
    let attempts = clients
        .iter_mut()
        .map(|client| client.post_form("/mfa/recovery", &fields));
    let results = futures_join_all(attempts).await;
    let signed_in = results
        .iter()
        .filter(|response| response.location() == Some("/account"))
        .count();
    assert_eq!(signed_in, 1, "one code, one sign-in");
    assert_eq!(
        app.store()
            .count_unused_recovery_codes(P, &user.id)
            .await
            .unwrap(),
        9
    );
}

#[tokio::test]
async fn another_accounts_recovery_code_is_refused() {
    let app = TestApp::new().await;
    let user = ada(&app).await;
    enrol_totp(&app, P, &user).await;
    give_recovery_codes(&app, P, &user.id).await;
    let bob = app
        .create_user(P, "bob@example.com", TestApp::PASSWORD)
        .await;
    let bobs = give_recovery_codes(&app, P, &bob.id).await;
    let mut client = at_second_step(&app).await;
    let refused = client
        .post_form("/mfa/recovery", &[("code", &bobs[0])])
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert_eq!(client.get("/account").await.location(), Some("/mfa"));
}

#[tokio::test]
async fn second_factor_checks_are_rate_limited_per_account() {
    let app = TestApp::new().await;
    let user = ada(&app).await;
    let secret = enrol_totp(&app, P, &user).await;
    let codes = give_recovery_codes(&app, P, &user.id).await;
    let mut client = at_second_step(&app).await;
    let wrong = wrong_code(&app, &secret);
    let mut limited = false;
    for _ in 0..12 {
        let response = client.post_form("/mfa", &[("code", &wrong)]).await;
        if response.status == StatusCode::TOO_MANY_REQUESTS {
            limited = true;
            break;
        }
        assert_eq!(response.status, StatusCode::BAD_REQUEST);
    }
    assert!(limited, "10 checks per account per 15 minutes");
    // Over the limit, the right code and a recovery code don't get through
    // either, from any browser.
    let right = client
        .post_form("/mfa", &[("code", &code_now(&app, &secret))])
        .await;
    assert_eq!(right.status, StatusCode::TOO_MANY_REQUESTS);
    let mut other = browser(&app);
    app.sign_in_as(&mut other, P, &user).await;
    other.get("/mfa").await;
    let recovery = other
        .post_form("/mfa/recovery", &[("code", &codes[0])])
        .await;
    assert_eq!(recovery.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        app.store()
            .count_unused_recovery_codes(P, &user.id)
            .await
            .unwrap(),
        10,
        "a refused attempt uses no code"
    );
    // The lockout is temporary.
    app.advance(Duration::minutes(16));
    let mut later = browser(&app);
    app.sign_in_as(&mut later, P, &user).await;
    later.get("/mfa").await;
    let done = later
        .post_form("/mfa", &[("code", &code_now(&app, &secret))])
        .await;
    assert_eq!(done.location(), Some("/account"));
}

/// Rule 4: a password sign-in makes its network familiar, but that buys no
/// budget of code guesses of its own. Whoever has the password could
/// otherwise sign in from network after network and guess on each.
#[tokio::test]
async fn networks_made_familiar_with_the_password_share_one_code_budget() {
    let app = TestApp::new().await;
    let user = ada(&app).await;
    let secret = enrol_totp(&app, P, &user).await;
    let wrong = wrong_code(&app, &secret);
    let mut first = browser(&app);
    first.set_client_ip("198.51.100.20");
    let at_mfa = password_login(&mut first, "", "ada@example.com", TestApp::PASSWORD).await;
    assert_eq!(at_mfa.location(), Some("/mfa"), "{}", at_mfa.text());
    first.get("/mfa").await;
    for _ in 0..10 {
        let guess = first.post_form("/mfa", &[("code", &wrong)]).await;
        assert_eq!(guess.status, StatusCode::BAD_REQUEST, "{}", guess.text());
    }
    // Another network, made familiar the same way: the budget is spent.
    let mut second = browser(&app);
    second.set_client_ip("203.0.113.77");
    let at_mfa = password_login(&mut second, "", "ada@example.com", TestApp::PASSWORD).await;
    assert_eq!(at_mfa.location(), Some("/mfa"), "{}", at_mfa.text());
    second.get("/mfa").await;
    let guess = second.post_form("/mfa", &[("code", &wrong)]).await;
    assert_eq!(guess.status, StatusCode::TOO_MANY_REQUESTS);
    // And so is the first network's, home or not.
    let guess = first.post_form("/mfa", &[("code", &wrong)]).await;
    assert_eq!(guess.status, StatusCode::TOO_MANY_REQUESTS);
}

/// Rule 4: second-factor checks have a cap for the day as well, so a fresh
/// 15 minutes doesn't bring fresh guesses forever (an authenticator code's
/// odds stay at a few percent a year for someone holding the password).
#[tokio::test]
async fn second_factor_checks_have_a_cap_for_the_day() {
    let app = TestApp::new().await;
    let user = ada(&app).await;
    let secret = enrol_totp(&app, P, &user).await;
    for _ in 0..5 {
        let mut client = at_second_step(&app).await;
        let wrong = wrong_code(&app, &secret);
        for _ in 0..10 {
            let guess = client.post_form("/mfa", &[("code", &wrong)]).await;
            assert_eq!(guess.status, StatusCode::BAD_REQUEST, "{}", guess.text());
        }
        app.advance(Duration::minutes(16));
    }
    // A fresh 15 minutes, but the day's 50 are spent: not even the right
    // code gets through.
    let mut client = at_second_step(&app).await;
    let right = client
        .post_form("/mfa", &[("code", &code_now(&app, &secret))])
        .await;
    assert_eq!(right.status, StatusCode::TOO_MANY_REQUESTS);
    // The next day it does.
    app.advance(Duration::days(1));
    let mut client = at_second_step(&app).await;
    let done = client
        .post_form("/mfa", &[("code", &code_now(&app, &secret))])
        .await;
    assert_eq!(done.location(), Some("/account"));
}
