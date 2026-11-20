//! Social sign-in test setup: a mock identity provider on 127.0.0.1 that
//! plays Google, Microsoft and Apple (discovery, JWKS, the token endpoint),
//! the `[[social]]` configuration pointing at it, and helpers that drive a
//! sign-in through the start route, the provider and the callback.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::{Arc, Mutex};

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use http::header::{CONTENT_TYPE, COOKIE, ORIGIN};
use http::{HeaderMap, Method, Request, StatusCode, Uri};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{Value, json};
use url::Url;
use weldid_core::Issuer;
use weldid_core::clock::FixedClock;
use weldid_core::config::Config;
use weldid_federation::WellKnownOrigins;
use weldid_mail::MemoryMailer;
use weldid_server::ratelimit::MemoryLimiter;
use weldid_server::testing::{TestApp, TestClient, TestResponse};
use weldid_server::{AppOptions, AppState};

pub const GOOGLE_CLIENT: &str = "weldid-test.apps.googleusercontent.com";
pub const MICROSOFT_CLIENT: &str = "6731de76-14a6-49ae-97bc-6eba6914391e";
pub const APPLE_CLIENT: &str = "com.example.weldid";
/// The Microsoft tenant of the test people (a work or school account).
pub const MS_TENANT: &str = "72f988bf-86f1-41af-91ab-2d7cd011db47";
/// The binding cookie.
pub const FED_COOKIE: &str = "__Host-weldid_fed";
/// The platform issuer's session cookie.
pub const SESSION_COOKIE: &str = "__Host-weldid_session";

// ---- The mock identity provider -----------------------------------------------

#[derive(Default)]
struct MockState {
    /// code → ID token, each redeemable once.
    codes: HashMap<String, String>,
    jwks: Value,
    /// Replaces `{base}/token` in the discovery documents.
    token_endpoint: Option<String>,
    token_requests: Vec<HashMap<String, String>>,
    hits: HashMap<String, usize>,
}

/// The mock: Google at `{base}/google`, Microsoft at `{base}` (tenant in
/// the path), Apple at `{base}/apple`, and any number of generic OpenID
/// Connect providers (enterprise SSO) at `{base}/sso-{name}`.
pub struct MockIdp {
    pub base: String,
    state: Arc<Mutex<MockState>>,
    key: SigningKey,
}

impl MockIdp {
    pub async fn start() -> MockIdp {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let key = SigningKey::new("mock-key-1");
        let state = Arc::new(Mutex::new(MockState {
            jwks: json!({ "keys": [key.jwk.clone()] }),
            ..MockState::default()
        }));
        let app = Router::new()
            .fallback(handle)
            .with_state((base.clone(), Arc::clone(&state)));
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        MockIdp { base, state, key }
    }

    pub fn origins(&self) -> WellKnownOrigins {
        WellKnownOrigins {
            google: format!("{}/google", self.base),
            microsoft: self.base.clone(),
            apple: format!("{}/apple", self.base),
        }
    }

    /// Discovery documents name `url` as the token endpoint from now on.
    pub fn set_token_endpoint(&self, url: &str) {
        self.state.lock().unwrap().token_endpoint = Some(url.to_owned());
    }

    /// Requests to `path` so far.
    pub fn hits(&self, path: &str) -> usize {
        self.state
            .lock()
            .unwrap()
            .hits
            .get(path)
            .copied()
            .unwrap_or(0)
    }

    /// Requests to the token endpoint so far, as forms.
    pub fn token_requests(&self) -> Vec<HashMap<String, String>> {
        self.state.lock().unwrap().token_requests.clone()
    }

    /// The issuer of `provider`'s ID tokens.
    pub fn issuer(&self, provider: &str) -> String {
        match provider {
            "google" => format!("{}/google", self.base),
            "microsoft" => format!("{}/{MS_TENANT}/v2.0", self.base),
            "apple" => format!("{}/apple", self.base),
            generic if generic.starts_with("sso-") => format!("{}/{generic}", self.base),
            other => panic!("no provider {other}"),
        }
    }

    /// The person signs in at the provider: returns the code the provider
    /// sends back, which the token endpoint redeems once for an ID token
    /// with `claims` added to what `started` asked for (issuer, audience,
    /// nonce, times from `now`).
    pub fn approve(&self, started: &Started, person: &Person, now: i64) -> String {
        let claims = self.claims(started, person, now);
        self.issue(&claims)
    }

    /// The claims [`MockIdp::approve`] signs.
    pub fn claims(&self, started: &Started, person: &Person, now: i64) -> Value {
        let mut claims = json!({
            "iss": self.issuer(&started.provider),
            "sub": person.sub,
            "aud": started.client_id,
            "exp": now + 600,
            "iat": now,
            "nonce": started.nonce,
        });
        if let Some(email) = &person.email {
            claims["email"] = json!(email);
        }
        match started.provider.as_str() {
            "google" => {
                claims["email_verified"] = json!(person.email_verified);
                if let Some(hd) = &person.hosted_domain {
                    claims["hd"] = json!(hd);
                }
                claims["given_name"] = json!("Ada");
                claims["family_name"] = json!("Lovelace");
                claims["name"] = json!("Ada Lovelace");
                claims["locale"] = json!("nl");
            }
            "microsoft" => {
                claims["tid"] = json!(MS_TENANT);
                claims["name"] = json!("Ada Lovelace");
            }
            // Apple writes the boolean as a string.
            "apple" => claims["email_verified"] = json!(person.email_verified.to_string()),
            _ => {}
        }
        claims
    }

    /// A code for an ID token with exactly `claims`, signed by the mock.
    pub fn issue(&self, claims: &Value) -> String {
        let token = self.key.sign(claims);
        let code = format!("code-{}", weldid_core::crypto::new_token());
        self.state.lock().unwrap().codes.insert(code.clone(), token);
        code
    }
}

async fn handle(
    State((base, state)): State<(String, Arc<Mutex<MockState>>)>,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> Response {
    let path = uri.path().to_owned();
    let mut state = state.lock().unwrap();
    *state.hits.entry(path.clone()).or_default() += 1;
    if let Some(prefix) = path.strip_suffix("/.well-known/openid-configuration") {
        let issuer = match prefix {
            "/google" | "/apple" => format!("{base}{prefix}"),
            generic if generic.starts_with("/sso-") => format!("{base}{generic}"),
            // Microsoft's multi-tenant documents publish a template.
            "/common/v2.0" | "/organizations/v2.0" => format!("{base}/{{tenantid}}/v2.0"),
            _ => return StatusCode::NOT_FOUND.into_response(),
        };
        let token_endpoint = state
            .token_endpoint
            .clone()
            .unwrap_or_else(|| format!("{base}/token"));
        return json_response(
            StatusCode::OK,
            &json!({
                "issuer": issuer,
                "authorization_endpoint": format!("{base}{prefix}/authorize"),
                "token_endpoint": token_endpoint,
                "jwks_uri": format!("{base}/jwks"),
                "response_types_supported": ["code"],
                "code_challenge_methods_supported": ["S256"],
            }),
        );
    }
    match (method, path.as_str()) {
        (Method::GET, "/jwks") => json_response(StatusCode::OK, &state.jwks),
        (Method::POST, "/token") => {
            let form: HashMap<String, String> =
                url::form_urlencoded::parse(&body).into_owned().collect();
            state.token_requests.push(form.clone());
            let token = form.get("code").and_then(|code| state.codes.remove(code));
            match token {
                Some(token) => json_response(
                    StatusCode::OK,
                    &json!({
                        "access_token": "mock-access-token",
                        "token_type": "Bearer",
                        "expires_in": 3600,
                        "id_token": token,
                    }),
                ),
                None => json_response(
                    StatusCode::BAD_REQUEST,
                    &json!({ "error": "invalid_grant" }),
                ),
            }
        }
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

fn json_response(status: StatusCode, body: &Value) -> Response {
    (
        status,
        [(CONTENT_TYPE, "application/json")],
        body.to_string(),
    )
        .into_response()
}

/// An EC P-256 key (ES256): the mock's ID token key, or an Apple `.p8` key.
pub struct SigningKey {
    kid: String,
    encoding: EncodingKey,
    pub jwk: Value,
    /// PKCS#8 PEM.
    pub pem: String,
}

impl SigningKey {
    pub fn new(kid: &str) -> SigningKey {
        let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        let pkcs8 = pair.to_pkcs8v1().unwrap();
        let point = pair.public_key().as_ref();
        let x = URL_SAFE_NO_PAD.encode(&point[1..33]);
        let y = URL_SAFE_NO_PAD.encode(&point[33..65]);
        let mut pem = String::from("-----BEGIN PRIVATE KEY-----\n"); // gitleaks:allow (PEM header, key generated at runtime)
        for line in STANDARD.encode(pkcs8.as_ref()).as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(line).unwrap());
            pem.push('\n');
        }
        pem.push_str("-----END PRIVATE KEY-----\n");
        SigningKey {
            kid: kid.to_owned(),
            encoding: EncodingKey::from_ec_der(pkcs8.as_ref()),
            jwk: json!({"kty": "EC", "kid": kid, "crv": "P-256", "alg": "ES256", "x": x, "y": y}),
            pem,
        }
    }

    pub fn sign(&self, claims: &Value) -> String {
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(self.kid.clone());
        jsonwebtoken::encode(&header, claims, &self.encoding).unwrap()
    }
}

/// Who signs in at the provider.
#[derive(Debug, Clone)]
pub struct Person {
    pub sub: String,
    pub email: Option<String>,
    pub email_verified: bool,
    /// Google's `hd`: the Workspace domain of the account. [`Person::new`]
    /// makes an address outside Google's own domains a Workspace account of
    /// its domain (Google is the authority for it); [`Person::consumer`]
    /// makes it a consumer account instead.
    pub hosted_domain: Option<String>,
}

impl Person {
    pub fn new(sub: &str, email: &str, email_verified: bool) -> Person {
        let domain = email
            .rsplit_once('@')
            .map(|(_, domain)| domain.to_ascii_lowercase())
            .filter(|domain| domain != "gmail.com" && domain != "googlemail.com");
        Person {
            sub: sub.to_owned(),
            email: Some(email.to_owned()),
            email_verified,
            hosted_domain: domain,
        }
    }

    /// A consumer Google account (no `hd`), whatever its address.
    #[must_use]
    pub fn consumer(mut self) -> Person {
        self.hosted_domain = None;
        self
    }
}

// ---- Configuration ---------------------------------------------------------------

/// The `[[social]]` tables of `providers` on `issuer`.
pub fn social_tables(issuer: Issuer, providers: &[&str]) -> String {
    let mut out = String::new();
    for provider in providers {
        let rest = match *provider {
            "google" => format!("client_id = \"{GOOGLE_CLIENT}\""),
            "microsoft" => {
                format!("client_id = \"{MICROSOFT_CLIENT}\"\ntenant = \"organizations\"")
            }
            "apple" => format!(
                "client_id = \"{APPLE_CLIENT}\"\nteam_id = \"TEAMID1234\"\nkey_id = \"KEYID12345\""
            ),
            other => panic!("no provider {other}"),
        };
        writeln!(
            out,
            "\n[[social]]\nissuer = \"{issuer}\"\nprovider = \"{provider}\"\n{rest}"
        )
        .unwrap();
    }
    out
}

/// The test configuration with Google, Microsoft and Apple on the platform
/// issuer (`providers` of them).
pub fn social_toml(providers: &[&str]) -> String {
    format!(
        "{}{}",
        TestApp::default_toml(),
        social_tables(Issuer::Platform, providers)
    )
}

/// The secrets of every provider of both issuers.
pub fn social_env() -> Vec<(String, String)> {
    let apple = SigningKey::new("apple-p8").pem;
    let mut env = Vec::new();
    for issuer in ["PLATFORM", "STAFF"] {
        env.push((
            format!("WELDID_SOCIAL_{issuer}_GOOGLE_SECRET"),
            "google-client-secret".to_owned(),
        ));
        env.push((
            format!("WELDID_SOCIAL_{issuer}_MICROSOFT_SECRET"),
            "microsoft-client-secret".to_owned(),
        ));
        env.push((format!("WELDID_SOCIAL_{issuer}_APPLE_KEY"), apple.clone()));
    }
    env
}

/// The server with `toml` and the mock behind every provider.
pub async fn app_with(idp: &MockIdp, toml: &str) -> TestApp {
    let env = social_env();
    let env: Vec<(&str, &str)> = env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    TestApp::with_social(toml, &env, idp.origins()).await
}

/// The mock, and the server with Google, Microsoft and Apple on the
/// platform issuer.
pub async fn social_app() -> (MockIdp, TestApp) {
    let idp = MockIdp::start().await;
    let app = app_with(&idp, &social_toml(&["google", "microsoft", "apple"])).await;
    (idp, app)
}

/// A second server on `app`'s database, keys and clock, with `toml` (an
/// operator changed `weldid.toml`), reaching the same mock.
pub fn app_reconfigured(app: &TestApp, idp: &MockIdp, toml: &str) -> axum::Router {
    let mut env: HashMap<String, String> = TestApp::test_env();
    env.extend(social_env());
    env.insert(
        "WELDID_MASTER_KEY".to_owned(),
        app.state.config.secrets.master_key.to_base64().to_string(),
    );
    let config = Config::from_toml_str(toml, &|name| env.get(name).cloned()).unwrap();
    let clock = Arc::new(FixedClock::new(app.now()));
    let federation_clock: Arc<dyn weldid_core::clock::Clock> = clock.clone();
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
            federation: Some(weldid_server::signin::federation::FederationOverride {
                federation: Arc::new(
                    weldid_federation::Federation::new(
                        weldid_federation::SafeHttpClient::insecure_for_tests().unwrap(),
                        federation_clock,
                    )
                    .with_origins(idp.origins()),
                ),
                origins: idp.origins(),
            }),
            ..AppOptions::default()
        },
    )
    .unwrap();
    weldid_server::build_app(state)
}

// ---- Driving a sign-in -------------------------------------------------------------

/// A sign-in sent to the provider: what the authorization URL carried.
#[derive(Debug, Clone)]
pub struct Started {
    pub provider: String,
    pub client_id: String,
    pub state: String,
    pub nonce: String,
    pub redirect_uri: String,
    pub form_post: bool,
    /// The `Set-Cookie` of the binding cookie.
    pub binding_cookie: String,
}

/// `POST P/federation/{provider}/start` with `fields` (CSRF token from the
/// last page). Returns the response, and what it sent to the provider when
/// it redirected there.
pub async fn start(
    client: &mut TestClient,
    prefix: &str,
    provider: &str,
    fields: &[(&str, &str)],
) -> (TestResponse, Option<Started>) {
    let response = client
        .post_form(&format!("{prefix}/federation/{provider}/start"), fields)
        .await;
    let started = response
        .location()
        .filter(|location| location.starts_with("http://127.0.0.1"))
        .map(|location| {
            let url = Url::parse(location).unwrap();
            let query: HashMap<String, String> = url.query_pairs().into_owned().collect();
            let binding_cookie = response
                .headers
                .get_all("set-cookie")
                .iter()
                .filter_map(|value| value.to_str().ok())
                .find(|value| value.starts_with(&format!("{FED_COOKIE}=")))
                .expect("the binding cookie")
                .to_owned();
            Started {
                provider: provider.to_owned(),
                client_id: query["client_id"].clone(),
                state: query["state"].clone(),
                nonce: query["nonce"].clone(),
                redirect_uri: query["redirect_uri"].clone(),
                form_post: query.get("response_mode").map(String::as_str) == Some("form_post"),
                binding_cookie,
            }
        });
    (response, started)
}

/// Starts a sign-in (no auth request) from the sign-in page, asserting
/// that it went to the provider.
pub async fn start_sign_in(client: &mut TestClient, provider: &str) -> Started {
    let login = client.get("/login").await;
    assert_eq!(login.status, StatusCode::OK);
    let (response, started) = start(client, "", provider, &[]).await;
    assert_eq!(
        response.status,
        StatusCode::SEE_OTHER,
        "{}",
        response.text()
    );
    started.unwrap_or_else(|| panic!("not sent to the provider: {:?}", response.location()))
}

/// The provider's query-mode return: `GET P/federation/{provider}/callback`.
pub async fn callback(
    client: &mut TestClient,
    provider: &str,
    state: &str,
    code: &str,
) -> TestResponse {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("code", code)
        .append_pair("state", state)
        .finish();
    client
        .get(&format!("/federation/{provider}/callback?{query}"))
        .await
}

/// Apple's `form_post` return: a cross-site POST from Apple's origin that
/// carries the `SameSite=None` binding cookie only (no session cookie, no
/// CSRF token). `binding` is the browser's binding cookie, if it has one.
pub async fn apple_post(
    client: &mut TestClient,
    binding: Option<&str>,
    fields: &[(&str, &str)],
) -> TestResponse {
    let mut form = url::form_urlencoded::Serializer::new(String::new());
    for (name, value) in fields {
        form.append_pair(name, value);
    }
    let mut request = Request::builder()
        .method(Method::POST)
        .uri("/federation/apple/callback")
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(ORIGIN, "https://appleid.apple.com");
    // Something in the Cookie header keeps the client's jar (and with it
    // the Lax session cookie) out of this request.
    request = request.header(
        COOKIE,
        match binding {
            Some(token) => format!("{FED_COOKIE}={token}"),
            None => "other=1".to_owned(),
        },
    );
    client
        .request(request.body(Body::from(form.finish())).unwrap())
        .await
}

/// The cookies of a `Set-Cookie` header list, by name.
pub fn set_cookies(response: &TestResponse) -> HashMap<String, String> {
    response
        .headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .filter_map(|value| {
            let (name, _) = value.split_once('=')?;
            Some((name.to_owned(), value.to_owned()))
        })
        .collect()
}

/// A complete sign-in with `provider` (query mode) as `person`, from the
/// sign-in page: returns the callback's response.
pub async fn sign_in_with(
    app: &TestApp,
    idp: &MockIdp,
    client: &mut TestClient,
    provider: &str,
    person: &Person,
) -> TestResponse {
    let started = start_sign_in(client, provider).await;
    let code = idp.approve(&started, person, app.now().unix_timestamp());
    callback(client, provider, &started.state, &code).await
}

/// True when the error page of a refused callback is shown: a 400 with the
/// federation error, never a redirect.
pub fn is_refused(response: &TestResponse) -> bool {
    response.status == StatusCode::BAD_REQUEST
        && response.location().is_none()
        && response.text().contains("status-icon-danger")
}

/// The headers of a request, for debugging failed assertions.
#[allow(dead_code)]
pub fn describe(headers: &HeaderMap) -> String {
    format!("{headers:?}")
}
