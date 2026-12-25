//! Shared setup of the OIDC endpoint tests: the test configuration plus a
//! few clients, an authorization request helper, token requests and JWT
//! verification against the published JWKS.

use std::collections::HashMap;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde_json::{Value, json};
use weldid_core::Issuer;
use weldid_core::clock::FixedClock;
use weldid_core::config::Config;
use weldid_core::crypto::new_token;
use weldid_mail::MemoryMailer;
use weldid_server::ratelimit::MemoryLimiter;
use weldid_server::testing::{TestApp, TestClient, TestResponse, pkce_pair};
use weldid_server::{AppOptions, AppState};
use weldid_store::users::User;

pub const P: Issuer = Issuer::Platform;
pub const S: Issuer = Issuer::Staff;

/// Public, ID tokens signed with ES256, no sign-up link on its sign-in page.
pub const ES_CLIENT: &str = "test-es-app";
pub const ES_REDIRECT: &str = "https://es.example.com/cb";
/// Public, not first-party (asks for consent).
pub const PARTNER_CLIENT: &str = "partner-app";
pub const PARTNER_REDIRECT: &str = "https://partner.example.com/cb";
/// Public SPA on https, with a mobile custom scheme too (CORS).
pub const SPA_CLIENT: &str = "web-spa";
pub const SPA_ORIGIN: &str = "https://app.example.com";
pub const SPA_REDIRECT: &str = "https://app.example.com/auth/callback";
/// Confidential, `private_key_jwt` (the harness key), code flow without
/// PKCE (`require_pkce = false`, as the conformance clients).
pub const NO_PKCE_CLIENT: &str = "test-no-pkce";
pub const NO_PKCE_REDIRECT: &str = "https://nopkce.example.com/cb";
/// Staff, public, with the `roles` scope.
pub const GRAFANA_CLIENT: &str = "grafana";
pub const GRAFANA_REDIRECT: &str = "https://grafana.example.com/login/generic_oauth";

/// The `jwks = '…'` line of the harness's `private_key_jwt` client.
fn harness_jwks_line() -> String {
    TestApp::default_toml()
        .lines()
        .find(|line| line.starts_with("jwks = '"))
        .expect("the harness has a private_key_jwt client")
        .to_owned()
}

/// [`TestApp::default_toml`] plus the clients above.
pub fn toml() -> String {
    format!(
        r#"{base}
[[clients]]
issuer = "platform"
id = "{ES_CLIENT}"
name = "ES App"
kind = "public"
redirect_uris = ["{ES_REDIRECT}"]
grant_types = ["authorization_code", "refresh_token"]
scopes = ["openid", "profile", "email", "offline_access"]
first_party = true
id_token_alg = "ES256"
sign_up_link = false

[[clients]]
issuer = "platform"
id = "{PARTNER_CLIENT}"
kind = "public"
redirect_uris = ["{PARTNER_REDIRECT}"]
grant_types = ["authorization_code"]
scopes = ["openid", "email"]

[[clients]]
issuer = "platform"
id = "{SPA_CLIENT}"
name = "WeldSuite"
kind = "public"
redirect_uris = ["{SPA_REDIRECT}", "weldmail://sso-callback"]
post_logout_redirect_uris = ["{SPA_ORIGIN}/"]
grant_types = ["authorization_code", "refresh_token"]
scopes = ["openid", "profile", "email", "offline_access"]
first_party = true

[[clients]]
issuer = "platform"
id = "{NO_PKCE_CLIENT}"
kind = "confidential"
auth_method = "private_key_jwt"
{jwks}
redirect_uris = ["{NO_PKCE_REDIRECT}"]
grant_types = ["authorization_code", "refresh_token"]
scopes = ["openid", "profile", "email", "offline_access"]
first_party = true
require_pkce = false

[[clients]]
issuer = "staff"
id = "{GRAFANA_CLIENT}"
name = "Grafana"
kind = "public"
redirect_uris = ["{GRAFANA_REDIRECT}"]
grant_types = ["authorization_code", "refresh_token"]
scopes = ["openid", "profile", "email", "offline_access", "roles"]
first_party = true
"#,
        base = TestApp::default_toml(),
        jwks = harness_jwks_line(),
    )
}

pub async fn app() -> TestApp {
    TestApp::with_toml(&toml()).await
}

/// A second server on `app`'s database and keys, whose configuration lacks
/// the client `removed` (an operator removed it from `weldid.toml`).
pub fn app_without_client(app: &TestApp, removed: &str) -> axum::Router {
    let marker = format!("id = \"{removed}\"");
    let full = toml();
    let text: Vec<&str> = full
        .split("[[clients]]")
        .filter(|block| !block.contains(&marker))
        .collect();
    let text = text.join("[[clients]]");
    let mut env: HashMap<String, String> = TestApp::test_env();
    env.insert(
        "WELDID_MASTER_KEY".to_owned(),
        app.state.config.secrets.master_key.to_base64().to_string(),
    );
    let config = Config::from_toml_str(&text, &|name| env.get(name).cloned()).unwrap();
    let clock = Arc::new(FixedClock::new(app.now()));
    let state = AppState::with_options(
        config,
        app.store().clone(),
        Arc::new(MemoryMailer::new()),
        clock.clone(),
        Arc::new(MemoryLimiter::new(clock)),
        AppOptions {
            password_params: weldid_core::password::PasswordParams {
                memory_kib: 64,
                iterations: 1,
                parallelism: 1,
            },
            ..AppOptions::default()
        },
    )
    .unwrap();
    weldid_server::build_app(state)
}

/// A user with a verified email and the test password.
pub async fn user(app: &TestApp, issuer: Issuer, email: &str) -> User {
    app.create_user(issuer, email, TestApp::PASSWORD).await
}

/// One authorization request as built by [`authorize`].
pub struct AuthorizeRequest<'a> {
    pub issuer: Issuer,
    pub client_id: &'a str,
    pub redirect_uri: &'a str,
    pub scope: &'a str,
    /// `None`: no PKCE parameters at all.
    pub challenge: Option<String>,
    pub extra: Vec<(&'a str, String)>,
}

impl<'a> AuthorizeRequest<'a> {
    pub fn new(issuer: Issuer, client_id: &'a str, redirect_uri: &'a str) -> AuthorizeRequest<'a> {
        AuthorizeRequest {
            issuer,
            client_id,
            redirect_uri,
            scope: "openid profile email offline_access",
            challenge: None,
            extra: Vec::new(),
        }
    }

    pub fn scope(mut self, scope: &'a str) -> AuthorizeRequest<'a> {
        self.scope = scope;
        self
    }

    pub fn challenge(mut self, challenge: &str) -> AuthorizeRequest<'a> {
        self.challenge = Some(challenge.to_owned());
        self
    }

    pub fn with(mut self, name: &'a str, value: &str) -> AuthorizeRequest<'a> {
        self.extra.push((name, value.to_owned()));
        self
    }

    /// The path and query of `GET P/oauth/authorize`.
    pub fn path(&self) -> String {
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        query.append_pair("response_type", "code");
        query.append_pair("client_id", self.client_id);
        query.append_pair("redirect_uri", self.redirect_uri);
        query.append_pair("scope", self.scope);
        query.append_pair("state", "st-123");
        query.append_pair("nonce", "n-456");
        if let Some(challenge) = &self.challenge {
            query.append_pair("code_challenge", challenge);
            query.append_pair("code_challenge_method", "S256");
        }
        for (name, value) in &self.extra {
            query.append_pair(name, value);
        }
        format!(
            "{}/oauth/authorize?{}",
            self.issuer.path_prefix(),
            query.finish()
        )
    }
}

/// Sends the authorization request.
pub async fn authorize(browser: &mut TestClient, request: &AuthorizeRequest<'_>) -> TestResponse {
    browser.get(&request.path()).await
}

/// Runs the authorization request of a signed-in browser and returns the
/// code (asserting the redirect carries `state` and `iss`).
pub async fn code_for(
    browser: &mut TestClient,
    request: &AuthorizeRequest<'_>,
    issuer_url: &str,
) -> String {
    let response = authorize(browser, request).await;
    assert_eq!(
        response.status,
        http::StatusCode::SEE_OTHER,
        "{}",
        response.text()
    );
    let location = response.location().unwrap();
    assert!(
        location.starts_with(&format!("{}?code=", request.redirect_uri)),
        "{location}"
    );
    assert_eq!(response.location_param("state").as_deref(), Some("st-123"));
    assert_eq!(response.location_param("iss").as_deref(), Some(issuer_url));
    response.location_param("code").unwrap()
}

/// A signed-in browser's code for a public client, with a fresh PKCE pair.
/// Returns `(code, verifier)`.
pub async fn public_code(
    browser: &mut TestClient,
    issuer: Issuer,
    client_id: &str,
    redirect_uri: &str,
    scope: &str,
) -> (String, String) {
    let (verifier, challenge) = pkce_pair();
    let issuer_url = issuer.url(TestApp::PUBLIC_URL);
    let request = AuthorizeRequest::new(issuer, client_id, redirect_uri)
        .scope(scope)
        .challenge(&challenge);
    let code = code_for(browser, &request, &issuer_url).await;
    (code, verifier)
}

/// `POST P/oauth/token` with `fields` and extra headers.
pub async fn token_request(
    browser: &mut TestClient,
    issuer: Issuer,
    fields: &[(&str, &str)],
    headers: &[(&str, &str)],
) -> TestResponse {
    browser
        .post_form_raw(
            &format!("{}/oauth/token", issuer.path_prefix()),
            fields,
            headers,
        )
        .await
}

/// Redeems a public client's code.
pub async fn redeem_public(
    browser: &mut TestClient,
    issuer: Issuer,
    client_id: &str,
    redirect_uri: &str,
    code: &str,
    verifier: &str,
) -> TestResponse {
    token_request(
        browser,
        issuer,
        &[
            ("grant_type", "authorization_code"),
            ("client_id", client_id),
            ("redirect_uri", redirect_uri),
            ("code", code),
            ("code_verifier", verifier),
        ],
        &[],
    )
    .await
}

/// Refreshes as a public client, optionally with a scope.
pub async fn refresh_public(
    browser: &mut TestClient,
    issuer: Issuer,
    client_id: &str,
    refresh_token: &str,
    scope: Option<&str>,
) -> TestResponse {
    let mut fields = vec![
        ("grant_type", "refresh_token"),
        ("client_id", client_id),
        ("refresh_token", refresh_token),
    ];
    if let Some(scope) = scope {
        fields.push(("scope", scope));
    }
    token_request(browser, issuer, &fields, &[]).await
}

/// Asserts an OAuth JSON error.
pub fn assert_oauth_error(response: &TestResponse, status: u16, error: &str) {
    assert_eq!(response.status.as_u16(), status, "{}", response.text());
    assert_eq!(response.json()["error"], error, "{}", response.text());
    assert_eq!(response.header("cache-control"), Some("no-store"));
}

/// The claims of a JWT this issuer signed, verified with the key of the
/// published JWKS its `kid` names: the algorithm the key says, `iss`, and
/// `aud` containing `audience`.
pub async fn verify_with_jwks(
    browser: &mut TestClient,
    issuer: Issuer,
    token: &str,
    audience: &str,
) -> (jsonwebtoken::Header, Value) {
    let jwks = browser
        .get(&format!("{}/oauth/jwks", issuer.path_prefix()))
        .await
        .json();
    let header = jsonwebtoken::decode_header(token).unwrap();
    let kid = header.kid.clone().unwrap();
    let jwk = jwks["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|key| key["kid"] == kid.as_str())
        .unwrap_or_else(|| panic!("kid {kid} is not published"))
        .clone();
    let text = |name: &str| jwk[name].as_str().unwrap().to_owned();
    let (alg, key) = match text("kty").as_str() {
        "EC" => (
            Algorithm::ES256,
            DecodingKey::from_ec_components(&text("x"), &text("y")).unwrap(),
        ),
        "RSA" => (
            Algorithm::RS256,
            DecodingKey::from_rsa_components(&text("n"), &text("e")).unwrap(),
        ),
        other => panic!("unexpected key type {other}"),
    };
    assert_eq!(header.alg, alg);
    assert_eq!(jwk["alg"], format!("{alg:?}"));
    let mut validation = Validation::new(alg);
    validation.set_issuer(&[issuer.url(TestApp::PUBLIC_URL)]);
    validation.set_audience(&[audience]);
    validation.validate_exp = false;
    let data = jsonwebtoken::decode::<Value>(token, &key, &validation)
        .unwrap_or_else(|error| panic!("{error}"));
    (header, data.claims)
}

/// The payload of a JWT, unverified (to look at, never to trust).
pub fn payload(token: &str) -> Value {
    let part = token.split('.').nth(1).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
}

/// A client assertion of the harness's key for `client_id` and `aud`.
pub fn assertion_for(app: &TestApp, client_id: &str, aud: &str) -> String {
    let now = app.now().unix_timestamp();
    app.sign_client_assertion(&json!({
        "iss": client_id,
        "sub": client_id,
        "aud": aud,
        "iat": now,
        "exp": now + 60,
        "jti": new_token(),
    }))
}

/// The absolute URL of a path on the test server.
pub fn url(path: &str) -> String {
    format!("{}{path}", TestApp::PUBLIC_URL)
}

/// The answer to a refresh, for short assertions.
pub struct RefreshOutcome(pub TestResponse);

impl From<TestResponse> for RefreshOutcome {
    fn from(response: TestResponse) -> RefreshOutcome {
        RefreshOutcome(response)
    }
}

impl RefreshOutcome {
    pub fn is_ok(&self) -> bool {
        self.0.status == http::StatusCode::OK
    }

    /// True for an OAuth error with this code.
    pub fn is_error(&self, code: &str) -> bool {
        !self.is_ok() && self.0.json()["error"] == code
    }

    /// The new refresh token (the refresh must have worked).
    pub fn token(&self) -> String {
        assert!(self.is_ok(), "refresh failed: {}", self.0.text());
        self.0.json()["refresh_token"].as_str().unwrap().to_owned()
    }
}
