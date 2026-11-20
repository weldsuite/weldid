//! Rule 4: codes allow 5 attempts, even in parallel; they expire and stay
//! expired; no response carries a code; every credential check is
//! rate-limited per account and per IP.

use http::StatusCode;
use time::Duration;
use weldid_server::testing::{TestApp, TestClient};

use crate::signin_support::{
    COOKIE, NEW_PASSWORD, P, browser, code_for, flow_of, mails_to, password_login, settle,
    start_login,
};

/// A browser at the sign-in code step for `email`; returns the flow.
async fn at_code_step(app: &TestApp, client: &mut TestClient, email: &str) -> String {
    let methods = start_login(client, "", email).await;
    let flow = flow_of(&methods);
    let sent = client
        .post_form("/login/code/send", &[("flow", &flow)])
        .await;
    assert_eq!(sent.status, StatusCode::OK);
    code_for(app, email).await;
    flow
}

/// A code that isn't `code`.
fn other_than(code: &str) -> &'static str {
    if code == "000000" { "000001" } else { "000000" }
}

#[tokio::test]
async fn sixth_attempt_fails_even_with_the_right_code() {
    let app = TestApp::new().await;
    app.create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    let flow = at_code_step(&app, &mut client, "ada@example.com").await;
    let code = code_for(&app, "ada@example.com").await;
    let wrong = other_than(&code);
    let mut messages = Vec::new();
    for _ in 0..5 {
        let response = client
            .post_form("/login/code", &[("flow", &flow), ("code", wrong)])
            .await;
        assert_eq!(response.status, StatusCode::BAD_REQUEST);
        messages.push(response.text());
    }
    // The fourth wrong code warns that one try is left; the fifth used it.
    assert!(messages[3].contains("one more try"), "{}", messages[3]);
    assert!(messages[4].contains("Too many wrong codes"));
    let right = client
        .post_form("/login/code", &[("flow", &flow), ("code", &code)])
        .await;
    assert_eq!(right.status, StatusCode::BAD_REQUEST);
    assert!(right.text().contains("Too many wrong codes"));
    assert_eq!(client.get("/account").await.location(), Some("/login"));
}

#[tokio::test]
async fn parallel_attempts_cannot_exceed_the_limit() {
    let app = TestApp::new().await;
    app.create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    let flow = at_code_step(&app, &mut client, "ada@example.com").await;
    let code = code_for(&app, "ada@example.com").await;
    let wrong = other_than(&code);
    let cookie = client.cookie(COOKIE).unwrap().to_owned();
    let csrf = client.csrf().unwrap().to_owned();
    // Seven browsers with the same cookie guess at once: their requests
    // interleave at every database round trip.
    let mut twins: Vec<TestClient> = (0..7)
        .map(|_| {
            let mut twin = app.client();
            twin.set_cookie(COOKIE, &cookie);
            twin
        })
        .collect();
    let fields = [
        ("flow", flow.as_str()),
        ("code", wrong),
        ("csrf", csrf.as_str()),
    ];
    let [t1, t2, t3, t4, t5, t6, t7] = twins.as_mut_slice() else {
        panic!("seven browsers");
    };
    let responses = tokio::join!(
        t1.post_form("/login/code", &fields),
        t2.post_form("/login/code", &fields),
        t3.post_form("/login/code", &fields),
        t4.post_form("/login/code", &fields),
        t5.post_form("/login/code", &fields),
        t6.post_form("/login/code", &fields),
        t7.post_form("/login/code", &fields),
    );
    for response in [
        responses.0,
        responses.1,
        responses.2,
        responses.3,
        responses.4,
        responses.5,
        responses.6,
    ] {
        assert_eq!(response.status, StatusCode::BAD_REQUEST);
    }
    // At most five attempts were counted: the right code is now refused.
    let right = client
        .post_form("/login/code", &[("flow", &flow), ("code", &code)])
        .await;
    assert_eq!(right.status, StatusCode::BAD_REQUEST);
    assert!(right.text().contains("Too many wrong codes"));
}

#[tokio::test]
async fn expired_code_stays_expired() {
    let app = TestApp::new().await;
    app.create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    let flow = at_code_step(&app, &mut client, "ada@example.com").await;
    let code = code_for(&app, "ada@example.com").await;
    app.advance(Duration::minutes(10));
    for _ in 0..2 {
        let late = client
            .post_form("/login/code", &[("flow", &flow), ("code", &code)])
            .await;
        assert_eq!(late.status, StatusCode::BAD_REQUEST);
        assert!(late.text().contains("expired"), "{}", late.text());
    }
    // A check never extends a code: only a new one helps, and it replaces
    // the old one.
    let resent = client
        .post_form("/login/code/send", &[("flow", &flow)])
        .await;
    assert_eq!(resent.status, StatusCode::OK);
    assert_eq!(mails_to(&app, "ada@example.com", 2).await.len(), 2);
    let fresh = app.mailer().last_code_for("ada@example.com").unwrap();
    if fresh != code {
        let old = client
            .post_form("/login/code", &[("flow", &flow), ("code", &code)])
            .await;
        assert_eq!(old.status, StatusCode::BAD_REQUEST);
    }
    let done = client
        .post_form("/login/code", &[("flow", &flow), ("code", &fresh)])
        .await;
    assert_eq!(done.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn no_response_body_contains_a_code() {
    let app = TestApp::new().await;
    app.create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    let mut bodies = Vec::new();
    let methods = start_login(&mut client, "", "ada@example.com").await;
    let flow = flow_of(&methods);
    bodies.push(methods.text());
    let sent = client
        .post_form("/login/code/send", &[("flow", &flow)])
        .await;
    bodies.push(sent.text());
    let code = code_for(&app, "ada@example.com").await;
    let wrong = client
        .post_form(
            "/login/code",
            &[("flow", &flow), ("code", other_than(&code))],
        )
        .await;
    bodies.push(wrong.text());
    let mut reset = browser(&app);
    reset.get("/forgot").await;
    let page = reset
        .post_form("/forgot", &[("email", "ada@example.com")])
        .await;
    bodies.push(page.text());
    assert_eq!(mails_to(&app, "ada@example.com", 2).await.len(), 2);
    let reset_code = app.mailer().last_code_for("ada@example.com").unwrap();
    let weak = reset
        .post_form(
            "/reset",
            &[
                ("flow", &flow_of(&page)),
                ("code", &reset_code),
                ("password", "x"),
            ],
        )
        .await;
    bodies.push(weak.text());
    for body in &bodies {
        assert!(!body.contains(&code), "a page carried the code");
        assert!(!body.contains(&reset_code), "a page carried the code");
    }
    // The audit trail and outbox hold no code either.
    let user = app
        .store()
        .find_user_by_email(P, "ada@example.com")
        .await
        .unwrap()
        .unwrap();
    for event in app
        .store()
        .list_audit_events_for_user(P, &user.id, 100)
        .await
        .unwrap()
    {
        assert!(!event.data.to_string().contains(&code));
    }
}

#[tokio::test]
async fn successful_checks_give_their_count_back() {
    let app = TestApp::new().await;
    app.create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    // Thirty sign-ins of one account from one address in one window: each
    // is counted before the check and given back when it succeeds.
    for n in 0..30 {
        let mut client = browser(&app);
        client.set_client_ip("203.0.113.7");
        let ok = password_login(&mut client, "", "ada@example.com", TestApp::PASSWORD).await;
        assert_eq!(ok.status, StatusCode::SEE_OTHER, "sign-in {n}");
    }
    // Failed guesses still count: ten, then the account is closed, even to
    // the right password.
    let mut client = browser(&app);
    client.set_client_ip("203.0.113.7");
    for _ in 0..10 {
        let wrong = password_login(&mut client, "", "ada@example.com", "wrong password here").await;
        assert_eq!(wrong.status, StatusCode::BAD_REQUEST);
    }
    let limited = password_login(&mut client, "", "ada@example.com", TestApp::PASSWORD).await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);

    // Per IP: successful sign-ins of many people behind one address (an
    // office) don't add up either; fifty failures still close it.
    let app = TestApp::new().await;
    for n in 0..60 {
        let email = format!("user{n}@example.com");
        app.create_user(P, &email, TestApp::PASSWORD).await;
        let mut client = browser(&app);
        client.set_client_ip("198.51.100.4");
        let ok = password_login(&mut client, "", &email, TestApp::PASSWORD).await;
        assert_eq!(ok.status, StatusCode::SEE_OTHER, "{email}");
    }
    let mut client = browser(&app);
    client.set_client_ip("198.51.100.4");
    for n in 0..50 {
        let email = format!("user{n}@example.com");
        let wrong = password_login(&mut client, "", &email, "wrong password here").await;
        assert_eq!(wrong.status, StatusCode::BAD_REQUEST, "{n}");
    }
    let limited = password_login(&mut client, "", "user59@example.com", TestApp::PASSWORD).await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn every_factor_check_is_rate_limited() {
    let app = TestApp::new().await;
    app.create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    // Passwords: 10 per account per 15 minutes, then 429 even when right.
    let mut client = browser(&app);
    for _ in 0..10 {
        let wrong = password_login(&mut client, "", "ada@example.com", "wrong password here").await;
        assert_eq!(wrong.status, StatusCode::BAD_REQUEST);
    }
    let limited = password_login(&mut client, "", "ada@example.com", TestApp::PASSWORD).await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(limited.text().contains("Too many attempts"));
    // Codes count against the same account limit (once a code was sent:
    // a guess at a flow without one costs nothing).
    let methods = start_login(&mut client, "", "ada@example.com").await;
    let flow = flow_of(&methods);
    client
        .post_form("/login/code/send", &[("flow", &flow)])
        .await;
    let code_check = client
        .post_form("/login/code", &[("flow", &flow), ("code", "123456")])
        .await;
    assert_eq!(code_check.status, StatusCode::TOO_MANY_REQUESTS);
    // So do reset codes.
    let mut reset = browser(&app);
    reset.get("/forgot").await;
    let page = reset
        .post_form("/forgot", &[("email", "ada@example.com")])
        .await;
    let check = reset
        .post_form(
            "/reset",
            &[
                ("flow", &flow_of(&page)),
                ("code", "123456"),
                ("password", NEW_PASSWORD),
            ],
        )
        .await;
    assert_eq!(check.status, StatusCode::TOO_MANY_REQUESTS);
    // The window passes.
    app.advance(Duration::minutes(16));
    let mut later = browser(&app);
    assert_eq!(
        password_login(&mut later, "", "ada@example.com", TestApp::PASSWORD)
            .await
            .status,
        StatusCode::SEE_OTHER
    );

    // Per IP: 50 checks across accounts.
    let app = TestApp::new().await;
    let mut client = browser(&app);
    client.set_client_ip("203.0.113.9");
    for n in 0..50 {
        let email = format!("user{n}@example.com");
        let wrong = password_login(&mut client, "", &email, "wrong password here").await;
        assert_eq!(wrong.status, StatusCode::BAD_REQUEST, "{n}");
    }
    let limited = password_login(&mut client, "", "fresh@example.com", "wrong password").await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);

    // Code emails: 5 per address per hour.
    let app = TestApp::new().await;
    app.create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut client = browser(&app);
    let methods = start_login(&mut client, "", "ada@example.com").await;
    let flow = flow_of(&methods);
    for _ in 0..5 {
        let sent = client
            .post_form("/login/code/send", &[("flow", &flow)])
            .await;
        assert_eq!(sent.status, StatusCode::OK);
    }
    let limited = client
        .post_form("/login/code/send", &[("flow", &flow)])
        .await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
}

/// Rule 4: a code guess at a flow that holds no code can't succeed, so it
/// costs nothing. Counted, it would let anyone lock an account out without
/// a code ever being sent, and without its owner hearing of it.
#[tokio::test]
async fn a_code_guess_without_a_code_sent_costs_nothing() {
    let app = TestApp::new().await;
    app.create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut attacker = browser(&app);
    attacker.set_client_ip("203.0.113.66");
    for _ in 0..20 {
        let methods = start_login(&mut attacker, "", "ada@example.com").await;
        let guess = attacker
            .post_form(
                "/login/code",
                &[("flow", &flow_of(&methods)), ("code", "000000")],
            )
            .await;
        assert_eq!(guess.status, StatusCode::BAD_REQUEST, "{}", guess.text());
    }
    // Nothing was sent, and Ada's password still works, from anywhere.
    assert_eq!(settle(&app).await.len(), 0, "no email was sent");
    let mut ada = browser(&app);
    let done = password_login(&mut ada, "", "ada@example.com", TestApp::PASSWORD).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.text());
}

/// Rule 4: a network the account signed in from lately has a per-account
/// budget of its own. Someone guessing from elsewhere uses up the budget of
/// every other network, as before, but can't lock the person out where
/// they usually sign in.
#[tokio::test]
async fn guesses_from_elsewhere_dont_lock_out_a_familiar_network() {
    let app = TestApp::new().await;
    app.create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    // Ada signs in from home once.
    let mut home = browser(&app);
    home.set_client_ip("198.51.100.20");
    let first = password_login(&mut home, "", "ada@example.com", TestApp::PASSWORD).await;
    assert_eq!(first.status, StatusCode::SEE_OTHER);

    // Someone elsewhere guesses ten times: the shared budget is spent.
    let mut attacker = browser(&app);
    attacker.set_client_ip("203.0.113.77");
    for _ in 0..10 {
        let wrong =
            password_login(&mut attacker, "", "ada@example.com", "wrong password here").await;
        assert_eq!(wrong.status, StatusCode::BAD_REQUEST);
    }
    let limited = password_login(&mut attacker, "", "ada@example.com", TestApp::PASSWORD).await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    // Another unfamiliar network shares that budget.
    let mut cafe = browser(&app);
    cafe.set_client_ip("192.0.2.99");
    let limited = password_login(&mut cafe, "", "ada@example.com", TestApp::PASSWORD).await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    // From home Ada still signs in (another address of the same IPv4 is
    // not home).
    let mut again = browser(&app);
    again.set_client_ip("198.51.100.20");
    let done = password_login(&mut again, "", "ada@example.com", TestApp::PASSWORD).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.text());
}
