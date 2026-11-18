//! Class 10: XSS in sign-in pages, served content and emails
//! (GHSA-hfrg-4jwr-jfpj, GHSA-v959-qxv6-6f8p, GHSA-pr34-2v5x-6qjq,
//! GHSA-954h-jrpm-72pm, GHSA-hr5w-cwwq-2v4m).

use weldid_server::testing::{TestApp, TestClient, TestResponse};

use crate::signin_routes::{Needs, concrete, listed};
use crate::signin_support::{NEW_PASSWORD, P, S, browser, password_login, start_login};

/// Checks one HTML response: the CSP of ARCHITECTURE.md with a fresh
/// nonce, `nosniff`, every script carrying that nonce, no inline event
/// handlers and no `javascript:` URL in an attribute.
fn check_html(response: &TestResponse, what: &str) {
    let html_type = response
        .header("content-type")
        .is_some_and(|value| value.starts_with("text/html"));
    if !html_type {
        return;
    }
    let csp = response
        .header("content-security-policy")
        .unwrap_or_else(|| panic!("{what}: no CSP"));
    assert!(
        csp.starts_with("default-src 'none'; script-src 'nonce-"),
        "{what}: {csp}"
    );
    for directive in [
        "style-src 'self'",
        "frame-ancestors 'none'",
        "base-uri 'none'",
        "form-action ",
    ] {
        assert!(
            csp.contains(directive),
            "{what}: {directive} missing from {csp}"
        );
    }
    for loosening in ["'unsafe-inline'", "'unsafe-eval'", "'strict-dynamic'", "*"] {
        assert!(!csp.contains(loosening), "{what}: {csp}");
    }
    assert_eq!(
        response.header("x-content-type-options"),
        Some("nosniff"),
        "{what}"
    );
    let nonce = csp
        .split("'nonce-")
        .nth(1)
        .and_then(|rest| rest.split('\'').next())
        .unwrap_or_else(|| panic!("{what}: no nonce"));
    let body = response.text();
    for (at, _) in body.match_indices("<script") {
        let tag_end = body[at..].find('>').map_or(body.len(), |end| at + end);
        let tag = &body[at..tag_end];
        assert!(
            tag.contains(&format!("nonce=\"{nonce}\"")),
            "{what}: a script without the response's nonce: {tag}"
        );
    }
    assert!(!has_event_handler(&body), "{what}: an inline event handler");
    let lower = body.to_ascii_lowercase();
    for attribute in [
        "href=\"javascript:",
        "src=\"javascript:",
        "action=\"javascript:",
        "href='javascript:",
    ] {
        assert!(!lower.contains(attribute), "{what}: {attribute}");
    }
}

/// The attribute names of every tag, read the way a browser tokenises
/// them: a quoted value is skipped whole, so markup that is only text
/// inside a value doesn't count.
fn attribute_names(html: &str) -> Vec<String> {
    let bytes = html.as_bytes();
    let mut names = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'<' || !bytes.get(i + 1).is_some_and(u8::is_ascii_alphabetic) {
            i += 1;
            continue;
        }
        // The tag name.
        i += 1;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && !matches!(bytes[i], b'>' | b'/')
        {
            i += 1;
        }
        // Attributes up to the end of the tag.
        while i < bytes.len() && bytes[i] != b'>' {
            if bytes[i].is_ascii_whitespace() || bytes[i] == b'/' {
                i += 1;
                continue;
            }
            let start = i;
            while i < bytes.len()
                && !bytes[i].is_ascii_whitespace()
                && !matches!(bytes[i], b'=' | b'>' | b'/')
            {
                i += 1;
            }
            names.push(html[start..i].to_ascii_lowercase());
            if bytes.get(i) == Some(&b'=') {
                i += 1;
                match bytes.get(i) {
                    Some(&quote @ (b'"' | b'\'')) => {
                        i += 1;
                        while i < bytes.len() && bytes[i] != quote {
                            i += 1;
                        }
                        i += 1;
                    }
                    _ => {
                        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>'
                        {
                            i += 1;
                        }
                    }
                }
            }
        }
    }
    names
}

/// An attribute `on…` in any tag.
fn has_event_handler(html: &str) -> bool {
    attribute_names(html)
        .iter()
        .any(|name| name.len() > 2 && name.starts_with("on"))
}

#[test]
fn the_attribute_reader_tells_text_from_attributes() {
    assert!(has_event_handler("<p><img src=x onerror=alert(1)></p>"));
    assert!(has_event_handler("<svg/onload=alert(1)>"));
    assert!(has_event_handler("<a href='/' ONCLICK=\"x\">"));
    assert!(!has_event_handler(
        "<input value=\"&lt;svg onload=alert(2)&gt;\" name=\"email\">"
    ));
    assert!(!has_event_handler("<p>once=upon a time</p>"));
    assert!(!has_event_handler(
        "<a class=\"identity\" href=\"/\">Not you?</a>"
    ));
}

/// Rule 10: every HTML response (every GET route, both issuers, signed in
/// and not, error pages, and the pages the sign-in forms answer with)
/// carries the CSP with its own nonce and `nosniff`, and no script runs
/// without the nonce.
#[tokio::test]
async fn every_html_response_has_the_csp() {
    let app = TestApp::new().await;
    app.create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    app.create_user(S, "staff@example.com", TestApp::PASSWORD)
        .await;
    let mut anonymous = browser(&app);
    let mut platform = browser(&app);
    password_login(&mut platform, "", "ada@example.com", TestApp::PASSWORD).await;
    let mut staff = browser(&app);
    password_login(&mut staff, "/staff", "staff@example.com", TestApp::PASSWORD).await;

    let mut pages = 0;
    for (method, path, needs) in listed() {
        if method != "GET" || matches!(needs, Needs::BearerAdmin) {
            continue;
        }
        let path = concrete(&path);
        let signed_in: &mut TestClient = if path.starts_with("/staff") {
            &mut staff
        } else {
            &mut platform
        };
        for (who, client) in [("anonymous", &mut anonymous), ("signed in", signed_in)] {
            let response = client.get(&path).await;
            let what = format!("GET {path} ({who}, {})", response.status);
            check_html(&response, &what);
            pages += usize::from(
                response
                    .header("content-type")
                    .is_some_and(|value| value.starts_with("text/html")),
            );
        }
    }
    // Error pages: unknown paths, a bad authorize request, a wrong method.
    for path in [
        "/no-such-page",
        "/staff/no-such-page",
        "/oauth/authorize?client_id=nobody",
        "/assets/../../etc/passwd",
        "/%2e%2e/admin",
    ] {
        let response = anonymous.get(path).await;
        check_html(&response, &format!("GET {path} ({})", response.status));
        pages += 1;
    }
    // The pages the forms answer with.
    let mut client = browser(&app);
    let methods = start_login(&mut client, "", "ada@example.com").await;
    check_html(&methods, "login methods");
    let flow = crate::signin_support::flow_of(&methods);
    let wrong = client
        .post_form("/login/password", &[("flow", &flow), ("password", "wrong")])
        .await;
    check_html(&wrong, "wrong password");
    let mut client = browser(&app);
    client.get("/signup").await;
    let verify = client
        .post_form(
            "/signup",
            &[
                ("given_name", "Sam"),
                ("family_name", "Doe"),
                ("email", "sam@example.com"),
                ("password", NEW_PASSWORD),
            ],
        )
        .await;
    check_html(&verify, "verify email");
    let mut client = browser(&app);
    client.get("/forgot").await;
    let check = client
        .post_form("/forgot", &[("email", "ada@example.com")])
        .await;
    check_html(&check, "check email");
    let no_csrf = client
        .post_form_raw("/forgot", &[("email", "x")], &[])
        .await;
    check_html(&no_csrf, "missing CSRF");
    assert!(pages > 45, "{pages} HTML pages");
}

/// What an attacker puts in every parameter a page might show.
const PAYLOAD: &str = "\"'><script>alert(1)</script><svg onload=alert(2)>javascript:alert(3)";

/// Rule 10: no page reflects a request value as markup. Every parameter
/// and form field a page could show (hints, state, client and redirect
/// values, the address, names, the language and the path itself) is sent
/// the payload, and nothing of it comes back unescaped.
#[tokio::test]
async fn reflected_parameters_are_escaped() {
    let app = TestApp::new().await;
    app.create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let encoded: String = url::form_urlencoded::byte_serialize(PAYLOAD.as_bytes()).collect();
    let (_, challenge) = weldid_server::testing::pkce_pair();
    let redirect: String =
        url::form_urlencoded::byte_serialize(TestApp::PUBLIC_REDIRECT.as_bytes()).collect();
    let authorize = format!(
        "/oauth/authorize?client_id={client}&redirect_uri={redirect}&response_type=code\
         &scope=openid&code_challenge={challenge}&code_challenge_method=S256",
        client = TestApp::PUBLIC_CLIENT,
    );
    let mut responses: Vec<(String, TestResponse)> = Vec::new();
    let mut client = browser(&app);
    for path in [
        format!(
            "{authorize}&state={encoded}&nonce={encoded}&login_hint={encoded}&ui_locales={encoded}"
        ),
        format!("{authorize}&prompt={encoded}"),
        format!("{authorize}&max_age={encoded}"),
        format!("{authorize}&acr_values={encoded}"),
        format!("/oauth/authorize?client_id={encoded}&redirect_uri={redirect}"),
        format!(
            "/oauth/authorize?client_id={}&redirect_uri={encoded}&response_type=code",
            TestApp::PUBLIC_CLIENT
        ),
        format!(
            "/oauth/logout?client_id={}&post_logout_redirect_uri={encoded}&state={encoded}",
            TestApp::PUBLIC_CLIENT
        ),
        format!("/oauth/logout?id_token_hint={encoded}"),
        format!("/login?ar={encoded}&lang={encoded}&x={encoded}"),
        format!("/signup?ar={encoded}&email={encoded}"),
        format!("/forgot?email={encoded}"),
        format!("/reset?flow={encoded}"),
        format!("/verify?flow={encoded}"),
        format!("/mfa?flow={encoded}"),
        format!("/consent?ar={encoded}"),
        format!("/federation/{encoded}/callback?state={encoded}&code={encoded}&error={encoded}"),
        format!(
            "/sso/ssc_00000000000000000000000000/callback?state={encoded}&error_description={encoded}"
        ),
        format!("/no-such-page?x={encoded}"),
        format!("/{encoded}"),
        format!("/staff/login?lang={encoded}&y={encoded}"),
    ] {
        let response = client.get(&path).await;
        // Follow one redirect within WeldID (authorize to the sign-in page).
        if let Some(location) = response.location().map(str::to_owned) {
            responses.push((format!("GET {path} -> {location}"), response));
            if location.starts_with('/') {
                let followed = client.get(&location).await;
                responses.push((format!("GET {location}"), followed));
            }
        } else {
            responses.push((format!("GET {path}"), response));
        }
    }
    // Forms that show what was typed.
    let mut client = browser(&app);
    client.get("/login").await;
    responses.push((
        "POST /login".to_owned(),
        client.post_form("/login", &[("email", PAYLOAD)]).await,
    ));
    let methods = start_login(&mut client, "", "ada@example.com").await;
    let flow = crate::signin_support::flow_of(&methods);
    responses.push((
        "POST /login/password".to_owned(),
        client
            .post_form("/login/password", &[("flow", &flow), ("password", PAYLOAD)])
            .await,
    ));
    responses.push((
        "POST /login/code".to_owned(),
        client
            .post_form("/login/code", &[("flow", &flow), ("code", PAYLOAD)])
            .await,
    ));
    let mut client = browser(&app);
    client.get("/signup").await;
    responses.push((
        "POST /signup".to_owned(),
        client
            .post_form(
                "/signup",
                &[
                    ("given_name", PAYLOAD),
                    ("family_name", PAYLOAD),
                    ("email", PAYLOAD),
                    ("password", PAYLOAD),
                ],
            )
            .await,
    ));
    let mut client = browser(&app);
    client.get("/forgot").await;
    responses.push((
        "POST /forgot".to_owned(),
        client.post_form("/forgot", &[("email", PAYLOAD)]).await,
    ));
    let mut signed_in = browser(&app);
    password_login(&mut signed_in, "", "ada@example.com", TestApp::PASSWORD).await;
    signed_in.get("/account").await;
    responses.push((
        "POST /account/profile".to_owned(),
        signed_in
            .post_form(
                "/account/profile",
                &[
                    ("given_name", PAYLOAD),
                    ("family_name", PAYLOAD),
                    ("locale", PAYLOAD),
                ],
            )
            .await,
    ));
    responses.push(("GET /account".to_owned(), signed_in.get("/account").await));
    responses.push((
        "POST /account/email".to_owned(),
        signed_in
            .post_form("/account/email", &[("email", PAYLOAD)])
            .await,
    ));

    assert!(responses.len() > 25);
    for (what, response) in &responses {
        let body = response.text();
        for raw in ["<script>alert", "<svg onload", "\"'>"] {
            assert!(
                !body.contains(raw),
                "{what} ({}): {raw} reflected",
                response.status
            );
        }
        if let Some(location) = response.location() {
            let lower = location.to_ascii_lowercase();
            assert!(
                !lower.starts_with("javascript:") && !lower.contains("<script"),
                "{what}: {location}"
            );
            assert!(
                location.starts_with('/')
                    || location.starts_with(TestApp::PUBLIC_REDIRECT)
                    || location.starts_with(TestApp::PUBLIC_POST_LOGOUT)
                    || location.starts_with(TestApp::PUBLIC_URL),
                "{what}: redirected to {location}"
            );
        }
        check_html(response, what);
    }
}
