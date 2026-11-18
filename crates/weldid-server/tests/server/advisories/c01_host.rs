//! Class 1: trusting `Host` and forwarded headers (GHSA-mchc-246r-6m76,
//! GHSA-qvxq-53gh-64f6, GHSA-mwmh-7px9-4c23, GHSA-2wmj-46rj-qm2w,
//! GHSA-93m4-mfpg-c3xf, GHSA-pfrf-9r5f-73f5).

use axum::body::Body;
use axum::extract::Request;
use http::{HeaderValue, Method, StatusCode};
use weldid_server::testing::TestApp;

use crate::signin_routes::{concrete, listed};
use crate::signin_support::{NEW_PASSWORD, code_for, flow_of, mails_to, password_login};

/// `Host` values that name another authority than `public_url`'s
/// (`localhost:8080` in the tests): another host, port or scheme's
/// default port, userinfo, a trailing dot, a suffix, an IP of the same
/// machine.
const FORGED_HOSTS: [&str; 12] = [
    "evil.example",
    "evil.example:8080",
    "localhost",
    "localhost:8081",
    "localhost:80",
    "localhost.:8080",
    "user@localhost:8080",
    "localhost:8080@evil.example",
    "localhost:8080.evil.example",
    "127.0.0.1:8080",
    "[::1]:8080",
    "localhost:8080:8080",
];

/// The forwarded headers a proxy (or an attacker in front of a careless
/// one) adds, all claiming the public host or another one.
const FORWARDED: [(&str, &str); 7] = [
    ("x-forwarded-host", "localhost:8080"),
    ("x-forwarded-proto", "https"),
    ("x-forwarded-port", "443"),
    (
        "forwarded",
        "for=203.0.113.9;host=localhost:8080;proto=https",
    ),
    ("x-original-host", "localhost:8080"),
    ("x-host", "localhost:8080"),
    ("x-forwarded-server", "localhost:8080"),
];

/// Rule 1: every route of the public listener, with every method it
/// serves, on both issuers, answers a forged `Host` with `421` before any
/// handler runs (no session cookie, nothing reflected), whatever the
/// forwarded headers claim.
#[tokio::test]
async fn forged_host_headers_get_421_on_every_route() {
    let app = TestApp::new().await;
    let routes = listed();
    assert!(routes.len() > 150, "{}", routes.len());
    let mut client = app.client();
    let mut checked = 0;
    for (method, path, _) in routes {
        let path = concrete(&path);
        let method = if method == "ANY" {
            "GET".to_owned()
        } else {
            method
        };
        for host in FORGED_HOSTS {
            let mut builder = Request::builder()
                .method(Method::from_bytes(method.as_bytes()).unwrap())
                .uri(&path)
                .header("host", host)
                .header("content-type", "application/x-www-form-urlencoded");
            for (name, value) in FORWARDED {
                builder = builder.header(name, value);
            }
            let response = client
                .request(builder.body(Body::from("a=b")).unwrap())
                .await;
            let what = format!("{method} {path} Host: {host}");
            assert_eq!(response.status, StatusCode::MISDIRECTED_REQUEST, "{what}");
            assert_eq!(
                response.header("x-content-type-options"),
                Some("nosniff"),
                "{what}"
            );
            assert!(response.header("set-cookie").is_none(), "{what}: a cookie");
            assert!(response.header("location").is_none(), "{what}: a redirect");
            let body = response.text();
            assert!(!body.contains("evil"), "{what}: reflected {body}");
            checked += 1;
        }
    }
    assert!(checked > 1_500, "{checked}");
}

/// Rule 1, for what leaves by email (GHSA-mchc-246r-6m76 and its
/// incomplete fix GHSA-qvxq-53gh-64f6): WeldID's emails carry codes, not
/// links, and the only URL in them (the logo) comes from the configuration.
/// Every email a browser can make WeldID send, sent while every request
/// carries forged forwarded headers, names no host but `public_url`'s.
#[tokio::test]
async fn email_links_ignore_forwarded_headers() {
    let app = TestApp::new().await;
    app.create_user(
        crate::signin_support::P,
        "ada@example.com",
        TestApp::PASSWORD,
    )
    .await;
    // Every request this browser sends carries the forged headers (with
    // the right `Host`, which is what gets a request past rule 1).
    let forged = app.router.clone().layer(axum::middleware::map_request(
        |mut request: Request| async move {
            let headers = request.headers_mut();
            for (name, value) in [
                ("x-forwarded-host", "evil.example"),
                ("x-forwarded-proto", "https"),
                ("x-forwarded-port", "8443"),
                ("forwarded", "host=evil.example;proto=https"),
                ("x-original-host", "evil.example"),
                ("x-host", "evil.example"),
                ("x-forwarded-server", "evil.example"),
                ("x-original-url", "https://evil.example/reset"),
                ("x-rewrite-url", "https://evil.example/reset"),
                ("referer", "https://evil.example/"),
            ] {
                headers.insert(name, HeaderValue::from_static(value));
            }
            request
        },
    ));
    let client = || TestApp::client_for(forged.clone());

    // Sign-up of a new address (verification code) and of an existing one
    // (the owner's notice).
    for email in ["new@example.com", "ada@example.com"] {
        let mut browser = client();
        browser.get("/signup").await;
        let page = browser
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
        assert_eq!(page.status, StatusCode::OK, "{email}");
    }
    // A sign-in code.
    let mut browser = client();
    let methods = crate::signin_support::start_login(&mut browser, "", "ada@example.com").await;
    let sent = browser
        .post_form("/login/code/send", &[("flow", &flow_of(&methods))])
        .await;
    assert_eq!(sent.status, StatusCode::OK);
    // A password reset (code), then the new password (notice), then a
    // sign-in from this new browser (notice).
    let mut browser = client();
    browser.get("/forgot").await;
    let page = browser
        .post_form("/forgot", &[("email", "ada@example.com")])
        .await;
    let flow = flow_of(&page);
    // The notice of the sign-up attempt, the sign-in code, then the reset
    // code (sent in the background, in that order).
    mails_to(&app, "ada@example.com", 3).await;
    let code = code_for(&app, "ada@example.com").await;
    let reset = browser
        .post_form(
            "/reset",
            &[("flow", &flow), ("code", &code), ("password", NEW_PASSWORD)],
        )
        .await;
    assert!(
        reset.status.is_redirection() || reset.status.is_success(),
        "{}",
        reset.status
    );
    let mut other = client();
    other.set_client_ip("198.51.100.7");
    let signed_in = password_login(&mut other, "", "ada@example.com", NEW_PASSWORD).await;
    assert_eq!(signed_in.status, StatusCode::SEE_OTHER);

    // Ada: the sign-up attempt notice, the sign-in code, the reset code,
    // the password-changed notice and the new-sign-in notice (sent in the
    // background, so wait for all five).
    let mut emails = mails_to(&app, "ada@example.com", 5).await;
    assert!(emails.len() >= 5, "{} emails to ada", emails.len());
    let new = mails_to(&app, "new@example.com", 1).await;
    assert_eq!(new.len(), 1, "the verification code");
    emails.extend(new);
    for email in emails {
        for (part, text) in [
            ("subject", &email.subject),
            ("html", &email.html),
            ("text", &email.text),
        ] {
            assert!(!text.contains("evil"), "{part} to {}: {text}", email.to);
            assert!(!text.contains("8443"), "{part} to {}", email.to);
            for scheme in ["http://", "https://"] {
                for (at, _) in text.match_indices(scheme) {
                    let url = &text[at..];
                    assert!(
                        url.starts_with(TestApp::PUBLIC_URL)
                            || url.starts_with("http://www.w3.org/"),
                        "{part} to {}: a URL not from public_url: {}",
                        email.to,
                        &url[..url.len().min(80)]
                    );
                }
            }
        }
    }
}
