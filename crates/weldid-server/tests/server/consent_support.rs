//! Setup of the phase 4 tests (consent, registration, metadata documents,
//! the desktop client): a config with registration on, a client that isn't
//! first-party, the desktop client, and helpers that drive the consent page.

use http::StatusCode;
use serde_json::Value;
use weldid_core::Issuer;
use weldid_server::testing::{TestApp, TestClient, TestResponse, pkce_pair};

use crate::oidc_support::{AuthorizeRequest, authorize, redeem_public};

pub const P: Issuer = Issuer::Platform;
pub const S: Issuer = Issuer::Staff;

/// A config client that isn't first-party (the operator's partner app):
/// code flow and refresh, asks for consent.
pub const PARTNER: &str = "acme-reports";
pub const PARTNER_NAME: &str = "Acme Reports";
pub const PARTNER_REDIRECT: &str = "https://reports.acme.example/callback";
/// The desktop app: public, a loopback redirect without a port.
pub const DESKTOP: &str = "weldsuite-desktop";
pub const DESKTOP_REDIRECT: &str = "http://127.0.0.1/callback";
/// A first-party mobile app, signing in through its own URI scheme.
pub const MOBILE: &str = "weldsuite-mobile";
pub const MOBILE_REDIRECT: &str = "weldhr://sso-callback";
/// The MCP server's URL, the one allowed resource indicator.
pub const MCP_RESOURCE: &str = "https://mcp.example.com/";

/// [`TestApp::default_toml`] with `[registration.platform]` (`table`'s
/// lines; registration on unless it says otherwise), the partner and the
/// desktop client.
pub fn toml_with(table: &str) -> String {
    format!(
        r#"{base}
[[clients]]
issuer = "platform"
id = "{PARTNER}"
name = "{PARTNER_NAME}"
kind = "public"
redirect_uris = ["{PARTNER_REDIRECT}"]
grant_types = ["authorization_code", "refresh_token"]
scopes = ["openid", "profile", "email", "offline_access"]
audience = ["weldsuite-api"]

[[clients]]
issuer = "platform"
id = "{DESKTOP}"
name = "WeldSuite"
kind = "public"
redirect_uris = ["{DESKTOP_REDIRECT}"]
grant_types = ["authorization_code", "refresh_token"]
scopes = ["openid", "profile", "email", "offline_access"]
audience = ["weldsuite-api"]
first_party = true

[[clients]]
issuer = "platform"
id = "{MOBILE}"
name = "WeldSuite"
kind = "public"
redirect_uris = ["{MOBILE_REDIRECT}"]
grant_types = ["authorization_code", "refresh_token"]
scopes = ["openid", "profile", "email", "offline_access"]
audience = ["weldsuite-api"]
first_party = true

[registration.platform]
{table}
"#,
        base = TestApp::default_toml(),
    )
}

/// Registration and metadata documents on, the MCP server as resource.
pub fn toml() -> String {
    toml_with(&format!(
        "dynamic = true\nmetadata_documents = true\nresources = [\"{MCP_RESOURCE}\"]"
    ))
}

pub async fn app() -> TestApp {
    TestApp::with_toml(&toml()).await
}

/// `POST P/register` with a JSON body.
pub async fn register(browser: &mut TestClient, issuer: Issuer, body: &Value) -> TestResponse {
    browser
        .post(
            &format!("{}/register", issuer.path_prefix()),
            "application/json",
            body.to_string(),
            &[],
        )
        .await
}

/// The consent page an authorization request led to (asserting it did).
pub async fn consent_page(
    browser: &mut TestClient,
    authorize_response: &TestResponse,
) -> TestResponse {
    assert_eq!(
        authorize_response.status,
        StatusCode::SEE_OTHER,
        "{}",
        authorize_response.text()
    );
    let location = authorize_response.location().unwrap().to_owned();
    assert!(location.contains("/consent?ar=ar_"), "{location}");
    let page = browser.get(&location).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text());
    page
}

/// Posts the consent page's form with `decision` (`allow` or `deny`).
pub async fn decide(browser: &mut TestClient, page: &TestResponse, decision: &str) -> TestResponse {
    let ar = page
        .form_field("ar")
        .expect("the page carries the auth request");
    let consent = page
        .form_field("consent")
        .expect("the page carries a consent token");
    let path = format!(
        "{}/consent",
        if page.text().contains("action=\"/staff/consent\"") {
            "/staff"
        } else {
            ""
        }
    );
    browser
        .post_form(
            &path,
            &[("ar", &ar), ("consent", &consent), ("decision", decision)],
        )
        .await
}

/// A signed-in browser gets a code from a client that needs consent: the
/// authorization request, the consent page, "Allow". Returns `(code,
/// verifier)`.
pub async fn code_with_consent(
    browser: &mut TestClient,
    client_id: &str,
    redirect_uri: &str,
    scope: &str,
) -> (String, String) {
    let (verifier, challenge) = pkce_pair();
    let request = AuthorizeRequest::new(P, client_id, redirect_uri)
        .scope(scope)
        .challenge(&challenge);
    let response = authorize(browser, &request).await;
    let page = consent_page(browser, &response).await;
    let response = decide(browser, &page, "allow").await;
    assert_eq!(
        response.status,
        StatusCode::SEE_OTHER,
        "{}",
        response.text()
    );
    let location = response.location().unwrap();
    assert!(location.starts_with(redirect_uri), "{location}");
    (response.location_param("code").unwrap(), verifier)
}

/// Redeems a code of a public client and returns the token response JSON.
pub async fn tokens(
    browser: &mut TestClient,
    client_id: &str,
    redirect_uri: &str,
    code: &str,
    verifier: &str,
) -> Value {
    let response = redeem_public(browser, P, client_id, redirect_uri, code, verifier).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    response.json()
}
