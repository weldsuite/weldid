//! Enterprise SSO test setup: connections created through the admin API
//! against the mock identity provider (a generic OpenID Connect provider at
//! `{mock}/sso-{name}`), domains proven in the test app's fake DNS, and
//! helpers that drive a sign-in through the email step, `P/sso/start`, the
//! IdP and the callback.

use std::collections::HashMap;

use http::{Method, StatusCode};
use serde_json::{Value, json};
use url::Url;
use weldid_server::testing::{TestApp, TestClient, TestResponse};

use crate::federation_support::{FED_COOKIE, MockIdp, app_with};
use crate::signin_support::{admin, admin_token, flow_of};

/// The workspaces of the tests.
pub const ACME: &str = "ws_acme";
pub const GLOBEX: &str = "ws_globex";
/// WeldID's client id at every test IdP.
pub const SSO_CLIENT: &str = "weldid-sso";
/// Its secret there.
pub const SSO_SECRET: &str = "sso-client-secret-0123456789";

/// The mock and the server (no social providers).
pub async fn sso_app() -> (MockIdp, TestApp) {
    let idp = MockIdp::start().await;
    let app = app_with(&idp, &TestApp::default_toml()).await;
    (idp, app)
}

/// An admin API call with every scope.
pub async fn admin_call(
    app: &TestApp,
    method: Method,
    path: &str,
    body: Option<&Value>,
) -> TestResponse {
    let token = admin_token(app, "weldid:sso").await;
    let mut client = app.client();
    admin(&mut client, method, path, Some(&token), body).await
}

/// `…/tenants/{tenant}/sso/connections`.
pub fn connections_path(tenant: &str) -> String {
    format!("/admin/v1/tenants/{tenant}/sso/connections")
}

/// A connection of `tenant` to the mock's provider `sso-{name}`, as the
/// admin API returns it (201 asserted).
pub async fn create_connection(
    app: &TestApp,
    idp: &MockIdp,
    tenant: &str,
    name: &str,
    extra: Value,
) -> Value {
    let mut body = json!({
        "displayName": format!("{name} SSO"),
        "issuer": idp.issuer(&format!("sso-{name}")),
        "clientId": SSO_CLIENT,
        "clientSecret": SSO_SECRET,
        "enabled": true,
    });
    if let (Some(body), Value::Object(extra)) = (body.as_object_mut(), extra) {
        body.extend(extra);
    }
    let response = admin_call(app, Method::POST, &connections_path(tenant), Some(&body)).await;
    assert_eq!(response.status, StatusCode::CREATED, "{}", response.text());
    response.json()["data"].clone()
}

/// Adds `domain` to the connection (201 asserted); returns the domain.
pub async fn add_domain(app: &TestApp, tenant: &str, connection: &str, domain: &str) -> Value {
    let response = admin_call(
        app,
        Method::POST,
        &format!("{}/{connection}/domains", connections_path(tenant)),
        Some(&json!({ "domain": domain })),
    )
    .await;
    assert_eq!(response.status, StatusCode::CREATED, "{}", response.text());
    response.json()["data"].clone()
}

/// `POST …/domains/{id}/verify`.
pub async fn verify_domain(
    app: &TestApp,
    tenant: &str,
    connection: &str,
    domain_id: &str,
) -> TestResponse {
    admin_call(
        app,
        Method::POST,
        &format!(
            "{}/{connection}/domains/{domain_id}/verify",
            connections_path(tenant)
        ),
        None,
    )
    .await
}

/// Publishes the domain's record in the fake DNS (the name with its
/// trailing dot, as WeldID looks it up).
pub fn publish(app: &TestApp, domain: &Value) {
    let name = format!("{}.", domain["recordName"].as_str().unwrap());
    app.dns().set_txt(
        &name,
        &["v=spf1 -all", domain["recordValue"].as_str().unwrap()],
    );
}

/// A connection of `tenant` to `sso-{name}`, enabled, with `domain`
/// verified. `extra` goes into the creation body.
pub async fn connect(
    app: &TestApp,
    idp: &MockIdp,
    tenant: &str,
    name: &str,
    domain: &str,
    extra: Value,
) -> Value {
    let connection = create_connection(app, idp, tenant, name, extra).await;
    let id = connection["id"].as_str().unwrap();
    let added = add_domain(app, tenant, id, domain).await;
    publish(app, &added);
    let verified = verify_domain(app, tenant, id, added["id"].as_str().unwrap()).await;
    assert_eq!(verified.status, StatusCode::OK, "{}", verified.text());
    assert_eq!(verified.json()["data"]["status"], "verified");
    connection
}

/// `PATCH` a connection.
pub async fn patch_connection(app: &TestApp, tenant: &str, id: &str, body: &Value) -> TestResponse {
    admin_call(
        app,
        Method::PATCH,
        &format!("{}/{id}", connections_path(tenant)),
        Some(body),
    )
    .await
}

/// A sign-in sent to an SSO connection's IdP.
#[derive(Debug, Clone)]
pub struct SsoStarted {
    pub connection: String,
    pub provider: String,
    pub state: String,
    pub nonce: String,
    pub redirect_uri: String,
    pub login_hint: Option<String>,
}

/// The email step for `email` from the sign-in page: the response (the SSO
/// page for an SSO domain).
pub async fn email_step(client: &mut TestClient, email: &str) -> TestResponse {
    let login = client.get("/login").await;
    assert_eq!(login.status, StatusCode::OK);
    client.post_form("/login", &[("email", email)]).await
}

/// True when `page` is the SSO step of sign-in.
pub fn is_sso_page(page: &TestResponse) -> bool {
    page.text()
        .replace("&#x2f;", "/")
        .contains("action=\"/sso/start\"")
}

/// `POST P/sso/start` with the flow of `page` (an SSO page): returns the
/// response and what it sent to the IdP.
pub async fn start_sso(
    client: &mut TestClient,
    page: &TestResponse,
) -> (TestResponse, Option<SsoStarted>) {
    let flow = flow_of(page);
    let response = client.post_form("/sso/start", &[("flow", &flow)]).await;
    let started = response
        .location()
        .filter(|location| location.starts_with("http://127.0.0.1"))
        .map(|location| {
            let url = Url::parse(location).unwrap();
            let query: HashMap<String, String> = url.query_pairs().into_owned().collect();
            assert!(
                response
                    .headers
                    .get_all("set-cookie")
                    .iter()
                    .any(|value| value
                        .to_str()
                        .unwrap()
                        .starts_with(&format!("{FED_COOKIE}="))),
                "the binding cookie"
            );
            let redirect_uri = query["redirect_uri"].clone();
            let connection = redirect_uri
                .trim_end_matches("/callback")
                .rsplit('/')
                .next()
                .unwrap()
                .to_owned();
            let provider = url
                .path()
                .trim_start_matches('/')
                .split('/')
                .next()
                .unwrap()
                .to_owned();
            SsoStarted {
                connection,
                provider,
                state: query["state"].clone(),
                nonce: query["nonce"].clone(),
                redirect_uri,
                login_hint: query.get("login_hint").cloned(),
            }
        });
    (response, started)
}

/// The email step and the start, asserting it went to the IdP.
pub async fn begin_sso(client: &mut TestClient, email: &str) -> SsoStarted {
    let page = email_step(client, email).await;
    assert!(is_sso_page(&page), "not the SSO page: {}", page.text());
    let (response, started) = start_sso(client, &page).await;
    assert_eq!(
        response.status,
        StatusCode::SEE_OTHER,
        "{}",
        response.text()
    );
    started.unwrap_or_else(|| panic!("not sent to the IdP: {:?}", response.location()))
}

/// The claims a test IdP signs for `started`: its issuer, our client id,
/// the nonce, `sub`, `email` and `email_verified`, valid from `now`.
pub fn sso_claims(
    idp: &MockIdp,
    started: &SsoStarted,
    sub: &str,
    email: &str,
    verified: bool,
    now: i64,
) -> Value {
    json!({
        "iss": idp.issuer(&started.provider),
        "sub": sub,
        "aud": SSO_CLIENT,
        "exp": now + 600,
        "iat": now,
        "nonce": started.nonce,
        "email": email,
        "email_verified": verified,
        "given_name": "Ada",
        "family_name": "Lovelace",
        "name": "Ada Lovelace",
    })
}

/// The IdP's return: `GET P/sso/{connection}/callback?code&state`.
pub async fn sso_callback(
    client: &mut TestClient,
    connection: &str,
    state: &str,
    code: &str,
) -> TestResponse {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("code", code)
        .append_pair("state", state)
        .finish();
    client
        .get(&format!("/sso/{connection}/callback?{query}"))
        .await
}

/// A whole SSO sign-in as `sub` with `email` (verified at the IdP): the
/// callback's response.
pub async fn sso_sign_in(
    app: &TestApp,
    idp: &MockIdp,
    client: &mut TestClient,
    email: &str,
    sub: &str,
) -> TestResponse {
    let started = begin_sso(client, email).await;
    let claims = sso_claims(idp, &started, sub, email, true, app.now().unix_timestamp());
    let code = idp.issue(&claims);
    sso_callback(client, &started.connection, &started.state, &code).await
}

/// True for the refused-callback page: 400, the SSO error, never a
/// redirect, and no word of why.
pub fn is_sso_refused(response: &TestResponse) -> bool {
    let text = response.text();
    response.status == StatusCode::BAD_REQUEST
        && response.location().is_none()
        && text.contains("Single sign-on didn")
        && !text.contains("domain")
        && !text.contains("verified")
}

/// The outbox events of `kind`, oldest first, through the admin API.
pub async fn events_of(app: &TestApp, kind: &str) -> Vec<Value> {
    let token = admin_token(app, "weldid:events.read").await;
    let mut client = app.client();
    let feed = admin(
        &mut client,
        Method::GET,
        "/admin/v1/events?limit=500",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(feed.status, StatusCode::OK);
    feed.json()["data"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["kind"] == kind)
        .cloned()
        .collect()
}
