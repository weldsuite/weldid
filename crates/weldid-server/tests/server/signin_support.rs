//! Shared helpers of the sign-in, account, admin and CLI tests: reading
//! emails (sent in the background), driving the sign-in pages, masking the
//! per-request values of a page to compare page structures, and admin API
//! requests.

use std::time::Duration as StdDuration;

use axum::body::Body;
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{Method, Request, StatusCode};
use serde_json::Value;
use weldid_core::Issuer;
use weldid_mail::OutgoingEmail;
use weldid_server::testing::{TestApp, TestClient, TestResponse};

pub const P: Issuer = Issuer::Platform;
pub const S: Issuer = Issuer::Staff;
pub const COOKIE: &str = "__Host-weldid_session";
pub const STAFF_COOKIE: &str = "__Host-weldid_staff_session";
/// A new password the policy accepts.
pub const NEW_PASSWORD: &str = "violet staircase marmalade 42";

/// Lets the background email tasks run, then returns what `address` got.
pub async fn mails_to(app: &TestApp, address: &str, at_least: usize) -> Vec<OutgoingEmail> {
    for _ in 0..200 {
        let sent = app.mailer().sent_to(address);
        if sent.len() >= at_least {
            return sent;
        }
        tokio::time::sleep(StdDuration::from_millis(5)).await;
    }
    app.mailer().sent_to(address)
}

/// The code in the last email to `address`, waiting for it to be sent.
pub async fn code_for(app: &TestApp, address: &str) -> String {
    for _ in 0..200 {
        if let Some(code) = app.mailer().last_code_for(address) {
            return code;
        }
        tokio::time::sleep(StdDuration::from_millis(5)).await;
    }
    panic!("no code was emailed to {address}");
}

/// Waits for the background email tasks of the last request and returns
/// everything sent so far.
pub async fn settle(app: &TestApp) -> Vec<OutgoingEmail> {
    for _ in 0..10 {
        tokio::time::sleep(StdDuration::from_millis(5)).await;
    }
    app.mailer().sent()
}

/// A browser on the plain app (no test routes).
pub fn browser(app: &TestApp) -> TestClient {
    app.client()
}

/// `GET P/login`, then the email step; returns the methods page.
pub async fn start_login(client: &mut TestClient, prefix: &str, email: &str) -> TestResponse {
    let login = client.get(&format!("{prefix}/login")).await;
    assert_eq!(login.status, StatusCode::OK, "{}", login.text());
    client
        .post_form(&format!("{prefix}/login"), &[("email", email)])
        .await
}

/// The flow id of a page.
pub fn flow_of(page: &TestResponse) -> String {
    page.form_field("flow")
        .unwrap_or_else(|| panic!("no flow on the page: {}", page.text()))
}

/// Signs in with email and password through the pages; returns the last
/// response (a 303).
pub async fn password_login(
    client: &mut TestClient,
    prefix: &str,
    email: &str,
    password: &str,
) -> TestResponse {
    let methods = start_login(client, prefix, email).await;
    assert_eq!(methods.status, StatusCode::OK, "{}", methods.text());
    let flow = flow_of(&methods);
    client
        .post_form(
            &format!("{prefix}/login/password"),
            &[("flow", &flow), ("password", password)],
        )
        .await
}

/// Replaces the value after every `marker` up to the next `"` with `X`.
fn mask_after(text: &str, marker: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find(marker) {
        let value_start = start + marker.len();
        out.push_str(&rest[..value_start]);
        rest = &rest[value_start..];
        let end = rest.find('"').unwrap_or(rest.len());
        out.push('X');
        rest = &rest[end..];
    }
    out.push_str(rest);
    out
}

/// A page with its per-request values (CSRF token, nonce, flow ids) and
/// `emails` masked: two pages with the same shape compare equal.
pub fn shape(page: &TestResponse, emails: &[&str]) -> String {
    let mut text = page.text();
    for marker in [
        "name=\"csrf\" value=\"",
        "name=\"flow\" value=\"",
        "nonce=\"",
        "flow=",
    ] {
        text = mask_after(&text, marker);
    }
    for email in emails {
        text = text.replace(email, "EMAIL");
    }
    text
}

/// An admin API request with `token` (none when `None`).
pub async fn admin(
    client: &mut TestClient,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> TestResponse {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(token) = token {
        builder = builder.header(AUTHORIZATION, format!("Bearer {token}"));
    }
    let body = match body {
        Some(body) => {
            builder = builder.header(CONTENT_TYPE, "application/json");
            Body::from(body.to_string())
        }
        None => Body::empty(),
    };
    client.request(builder.body(body).unwrap()).await
}

/// An admin token of the `private_key_jwt` test client with `scope`.
pub async fn admin_token(app: &TestApp, scope: &str) -> String {
    app.mint_access_token(P, TestApp::JWT_CLIENT, TestApp::JWT_CLIENT, scope)
        .await
}

/// Every admin scope.
pub const ALL_SCOPES: &str = "weldid:users.read weldid:users.write weldid:sessions weldid:events.read weldid:sso weldid:tenants";
