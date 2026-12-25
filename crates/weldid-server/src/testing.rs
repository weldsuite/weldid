//! Test harness (cargo feature `testing`): [`TestApp`], the whole server on a
//! fresh database with an in-memory mailer, a fixed clock and in-memory rate
//! limits; [`TestClient`], a browser with a cookie jar that sends the right
//! `Host`; and helpers to set up users, sessions, auth requests and client
//! assertions without going through the UI. SSO domain proofs are looked up
//! in a fake DNS ([`TestApp::dns`]), never the real one.
//!
//! ```ignore
//! let app = TestApp::new().await;
//! let ada = app.create_user(Issuer::Platform, "ada@example.com", TestApp::PASSWORD).await;
//! let mut browser = app.client();
//! app.sign_in_as(&mut browser, Issuer::Platform, &ada).await;
//! let page = browser.get("/account").await;
//! ```
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::missing_panics_doc,
    reason = "test harness: a failed setup step is a failed test"
)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use axum::Router;
use axum::body::{Body, to_bytes};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use http::header::{CONTENT_TYPE, COOKIE, HOST, LOCATION, ORIGIN, SET_COOKIE};
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use tower::ServiceExt as _;
use url::Url;
use weldid_core::Issuer;
use weldid_core::clock::{Clock, FixedClock};
use weldid_core::config::Config;
use weldid_core::crypto::{MasterKey, hash_token, new_token, pkce_s256};
use weldid_core::email::NormalizedEmail;
use weldid_core::factor::{FactorKind, ProvenFactor};
use weldid_core::ids::{AuthRequestId, SessionId, UserId};
use weldid_core::password::PasswordParams;
use weldid_mail::MemoryMailer;
use weldid_store::Store;
use weldid_store::auth_requests::{AuthRequest, NewAuthRequest};
use weldid_store::sessions::{NewSession, Session, SessionBinding};
use weldid_store::testing::TestDb;
use weldid_store::users::{NewUser, User};

use crate::keys::{KeyError, RsaKeyGenerator, generate_rsa_pkcs8};
use crate::ratelimit::MemoryLimiter;
use crate::state::{AppOptions, AppState};
use crate::tokens::{AccessTokenRequest, mint_access_token};

/// RSA keys for every `TestApp` of this process: generating RSA 3072 takes
/// up to a second, so each app takes keys from this list in order and only
/// a key no app had yet is generated. Apps use separate databases, so
/// sharing key material between them is harmless; within an app, every key
/// differs.
static RSA_POOL: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());

fn pooled_rsa_generator() -> RsaKeyGenerator {
    let next = Arc::new(AtomicUsize::new(0));
    Arc::new(move || -> Result<Vec<u8>, KeyError> {
        let index = next.fetch_add(1, Ordering::SeqCst);
        let mut pool = RSA_POOL.lock().unwrap_or_else(PoisonError::into_inner);
        while pool.len() <= index {
            pool.push(generate_rsa_pkcs8()?);
        }
        Ok(pool[index].clone())
    })
}

/// The `private_key_jwt` test client's key (PKCS#8 and public JWK), one per
/// process.
struct JwtClientKey {
    pkcs8: Vec<u8>,
    jwk: Value,
}

fn jwt_client_key() -> &'static JwtClientKey {
    static KEY: OnceLock<JwtClientKey> = OnceLock::new();
    KEY.get_or_init(|| {
        let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).expect("EC key");
        let pkcs8 = pair.to_pkcs8v1().expect("PKCS#8").as_ref().to_vec();
        let point = pair.public_key().as_ref();
        let jwk = json!({
            "kty": "EC",
            "crv": "P-256",
            "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
            "y": URL_SAFE_NO_PAD.encode(&point[33..65]),
            "kid": TestApp::JWT_CLIENT_KID,
            "use": "sig",
            "alg": "ES256",
        });
        JwtClientKey { pkcs8, jwk }
    })
}

/// A PKCE verifier and its S256 challenge.
pub fn pkce_pair() -> (String, String) {
    let verifier = format!("{}{}", new_token(), new_token());
    let challenge = pkce_s256(&verifier);
    (verifier, challenge)
}

/// The server on a fresh database. See the module docs.
pub struct TestApp {
    pub state: AppState,
    pub router: Router,
    mailer: Arc<MemoryMailer>,
    clock: Arc<FixedClock>,
    dns: Arc<crate::sso::dns::FakeDns>,
    _db: TestDb,
}

impl TestApp {
    /// `public_url`; the Host check expects [`TestApp::HOST`].
    pub const PUBLIC_URL: &'static str = "http://localhost:8080";
    pub const HOST: &'static str = "localhost:8080";
    /// A good password for test users.
    pub const PASSWORD: &'static str = "correct horse battery staple";

    /// Platform, public (PKCE, no secret), code flow and refresh.
    pub const PUBLIC_CLIENT: &'static str = "test-spa";
    pub const PUBLIC_REDIRECT: &'static str = "http://127.0.0.1:9000/callback";
    pub const PUBLIC_POST_LOGOUT: &'static str = "http://127.0.0.1:9000/";
    /// Platform, confidential, `client_secret_basic`, code flow and refresh.
    pub const SECRET_CLIENT: &'static str = "test-web";
    pub const SECRET_CLIENT_SECRET: &'static str = "test-web-secret-0123456789abcdefghijklmnop";
    pub const SECRET_REDIRECT: &'static str = "https://rp.example.com/callback";
    pub const SECRET_POST_LOGOUT: &'static str = "https://rp.example.com/";
    /// Platform, confidential, `client_secret_post`, code flow.
    pub const POST_CLIENT: &'static str = "test-post";
    pub const POST_CLIENT_SECRET: &'static str = "test-post-secret-0123456789abcdefghijklmnop";
    pub const POST_REDIRECT: &'static str = "https://post.example.com/callback";
    /// Platform, confidential, `private_key_jwt` (key kept by the harness),
    /// `client_credentials` with the admin scopes, audience `weldid-admin`.
    pub const JWT_CLIENT: &'static str = "test-admin";
    pub const JWT_CLIENT_KID: &'static str = "test-admin-key-1";
    /// Staff, public, code flow and refresh.
    pub const STAFF_CLIENT: &'static str = "staff-console";
    pub const STAFF_REDIRECT: &'static str = "http://127.0.0.1:9001/callback";

    /// The test configuration (staff: MFA required, as in production).
    pub fn default_toml() -> String {
        let jwks = json!({ "keys": [jwt_client_key().jwk.clone()] }).to_string();
        format!(
            r#"
public_url = "{public_url}"
listen = "127.0.0.1:8080"
ops_listen = "127.0.0.1:9090"
trusted_proxy_hops = 1

[mail]
from = "WeldID <no-reply@example.com>"

[passkeys]
rp_id = "localhost"

[[clients]]
issuer = "platform"
id = "{public}"
kind = "public"
redirect_uris = ["{public_redirect}"]
post_logout_redirect_uris = ["{public_logout}"]
grant_types = ["authorization_code", "refresh_token"]
scopes = ["openid", "profile", "email", "offline_access"]
audience = ["weldsuite-api"]
first_party = true

[[clients]]
issuer = "platform"
id = "{secret}"
kind = "confidential"
auth_method = "client_secret_basic"
redirect_uris = ["{secret_redirect}"]
post_logout_redirect_uris = ["{secret_logout}"]
grant_types = ["authorization_code", "refresh_token"]
scopes = ["openid", "profile", "email", "offline_access"]
audience = ["weldsuite-api"]
first_party = true

[[clients]]
issuer = "platform"
id = "{post}"
kind = "confidential"
auth_method = "client_secret_post"
redirect_uris = ["{post_redirect}"]
grant_types = ["authorization_code"]
scopes = ["openid", "email"]
audience = ["weldsuite-api"]
first_party = true

[[clients]]
issuer = "platform"
id = "{jwt}"
kind = "confidential"
auth_method = "private_key_jwt"
jwks = '{jwks}'
grant_types = ["client_credentials"]
scopes = ["weldid:users.read", "weldid:users.write", "weldid:sessions", "weldid:events.read", "weldid:sso", "weldid:tenants"]
audience = ["weldid-admin"]

[[clients]]
issuer = "staff"
id = "{staff}"
kind = "public"
redirect_uris = ["{staff_redirect}"]
grant_types = ["authorization_code", "refresh_token"]
scopes = ["openid", "profile", "email", "offline_access"]
audience = ["weldsuite-staff"]
first_party = true
"#,
            public_url = Self::PUBLIC_URL,
            public = Self::PUBLIC_CLIENT,
            public_redirect = Self::PUBLIC_REDIRECT,
            public_logout = Self::PUBLIC_POST_LOGOUT,
            secret = Self::SECRET_CLIENT,
            secret_redirect = Self::SECRET_REDIRECT,
            secret_logout = Self::SECRET_POST_LOGOUT,
            post = Self::POST_CLIENT,
            post_redirect = Self::POST_REDIRECT,
            jwt = Self::JWT_CLIENT,
            staff = Self::STAFF_CLIENT,
            staff_redirect = Self::STAFF_REDIRECT,
        )
    }

    /// The secrets of the test configuration.
    pub fn test_env() -> HashMap<String, String> {
        [
            ("WELDID_DATABASE_URL", "postgres://unused@localhost/unused"),
            ("WELDID_SMTP_URL", "smtp://localhost:1025"),
            (
                "WELDID_CLIENT_SECRET_TEST_WEB",
                TestApp::SECRET_CLIENT_SECRET,
            ),
            (
                "WELDID_CLIENT_SECRET_TEST_POST",
                TestApp::POST_CLIENT_SECRET,
            ),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .chain([(
            "WELDID_MASTER_KEY".to_owned(),
            MasterKey::generate().to_base64().to_string(),
        )])
        .collect()
    }

    /// The server with [`TestApp::default_toml`].
    pub async fn new() -> TestApp {
        TestApp::with_toml(&TestApp::default_toml()).await
    }

    /// The server with another configuration (start from
    /// [`TestApp::default_toml`] and edit it).
    pub async fn with_toml(toml: &str) -> TestApp {
        TestApp::with_toml_and_options(toml, false).await
    }

    /// As [`TestApp::with_toml`], with `/dev/preview` on or off.
    pub async fn with_toml_and_options(toml: &str, dev_preview: bool) -> TestApp {
        TestApp::build(toml, &[], dev_preview, None, None).await
    }

    /// As [`TestApp::with_toml`], with extra environment variables (the
    /// `WELDID_SOCIAL_*` secrets of the config's `[[social]]` providers) and
    /// Google, Microsoft and Apple at `origins`: a mock identity provider,
    /// reached through the federation client's test HTTP client (http and
    /// loopback allowed; every other internal address still refused).
    pub async fn with_social(
        toml: &str,
        env: &[(&str, &str)],
        origins: weldid_federation::WellKnownOrigins,
    ) -> TestApp {
        TestApp::build(toml, env, false, Some((origins, true)), None).await
    }

    /// As [`TestApp::with_social`], but with the production outbound client
    /// (https and public addresses only), which refuses the mock: rule 11.
    pub async fn with_social_production_client(
        toml: &str,
        env: &[(&str, &str)],
        origins: weldid_federation::WellKnownOrigins,
    ) -> TestApp {
        TestApp::build(toml, env, false, Some((origins, false)), None).await
    }

    /// As [`TestApp::with_toml`], with client ID metadata documents fetched
    /// through the test HTTP client (http and loopback allowed; every other
    /// internal address still refused) and each `(https origin, base URL)` of
    /// `origins` fetched from its base URL (a mock on 127.0.0.1) instead.
    pub async fn with_metadata_documents(toml: &str, origins: Vec<(String, String)>) -> TestApp {
        TestApp::build(toml, &[], false, None, Some(origins)).await
    }

    async fn build(
        toml: &str,
        extra_env: &[(&str, &str)],
        dev_preview: bool,
        // The mock's origins, and whether the test HTTP client (http and
        // loopback allowed) reaches them instead of the production one.
        origins: Option<(weldid_federation::WellKnownOrigins, bool)>,
        // Client ID metadata documents: the origins a mock stands in for.
        metadata_origins: Option<Vec<(String, String)>>,
    ) -> TestApp {
        let mut env = TestApp::test_env();
        env.extend(
            extra_env
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())),
        );
        let config = Config::from_toml_str(toml, &|name| env.get(name).cloned())
            .unwrap_or_else(|error| panic!("test config: {error}"));
        let db = TestDb::new().await;
        let mailer = Arc::new(MemoryMailer::new());
        let clock = Arc::new(FixedClock::default());
        let limiter = Arc::new(MemoryLimiter::new(clock.clone()));
        let dns = Arc::new(crate::sso::dns::FakeDns::new());
        let federation = origins.map(|(origins, insecure)| {
            let client = if insecure {
                weldid_federation::SafeHttpClient::insecure_for_tests()
            } else {
                weldid_federation::SafeHttpClient::new()
            }
            .expect("test HTTP client");
            let federation_clock: Arc<dyn Clock> = clock.clone();
            crate::signin::federation::FederationOverride {
                federation: Arc::new(
                    weldid_federation::Federation::new(client, federation_clock)
                        .with_origins(origins.clone()),
                ),
                origins,
            }
        });
        let options = AppOptions {
            // Cheap Argon2id: tests hash many passwords.
            password_params: PasswordParams {
                memory_kib: 64,
                iterations: 1,
                parallelism: 1,
            },
            dev_preview,
            federation,
            metadata_documents: metadata_origins.map(|origins| {
                crate::registration::metadata::MetadataOverride {
                    http: weldid_federation::SafeHttpClient::insecure_for_tests()
                        .expect("test HTTP client"),
                    origins,
                }
            }),
            sso_dns: Some(dns.clone()),
            address_api: Some(
                weldid_federation::SafeHttpClient::insecure_for_tests().expect("test HTTP client"),
            ),
            rsa_key_generator: Some(pooled_rsa_generator()),
        };
        let state = AppState::with_options(
            config,
            db.store.clone(),
            mailer.clone(),
            clock.clone(),
            limiter,
            options,
        )
        .expect("app state");
        state
            .keys
            .ensure_keys(clock.now())
            .await
            .expect("signing keys");
        let router = crate::build_app(state.clone());
        TestApp {
            state,
            router,
            mailer,
            clock,
            dns,
            _db: db,
        }
    }

    /// A browser with an empty cookie jar.
    pub fn client(&self) -> TestClient {
        TestApp::client_for(self.router.clone())
    }

    /// A browser for another router (see [`TestApp::router_with`]).
    pub fn client_for(router: Router) -> TestClient {
        TestClient {
            router,
            cookies: HashMap::new(),
            last_csrf: None,
            forwarded_for: None,
            origin: Some(TestApp::PUBLIC_URL.to_owned()),
        }
    }

    /// The app with `extra` routes added to both issuers (under each
    /// prefix, carrying the issuer), behind the same middleware: for testing
    /// extractors and helpers before the real handlers exist.
    pub fn router_with(&self, extra: Router<AppState>) -> Router {
        let routes = crate::routes_with(&self.state, extra.clone(), extra);
        crate::with_middleware(routes, self.state.clone())
    }

    pub fn store(&self) -> &Store {
        &self.state.store
    }

    pub fn mailer(&self) -> &MemoryMailer {
        &self.mailer
    }

    pub fn clock(&self) -> &FixedClock {
        &self.clock
    }

    /// The DNS that SSO domain proofs are looked up in.
    pub fn dns(&self) -> &crate::sso::dns::FakeDns {
        &self.dns
    }

    pub fn now(&self) -> OffsetDateTime {
        self.clock.now()
    }

    /// Moves the clock forward.
    pub fn advance(&self, by: Duration) {
        self.clock.advance(by);
    }

    /// An active user with a verified email and `password`.
    pub async fn create_user(&self, issuer: Issuer, email: &str, password: &str) -> User {
        self.create_user_with(issuer, email, password, true).await
    }

    /// An active user whose email is not verified yet.
    pub async fn create_unverified_user(
        &self,
        issuer: Issuer,
        email: &str,
        password: &str,
    ) -> User {
        self.create_user_with(issuer, email, password, false).await
    }

    async fn create_user_with(
        &self,
        issuer: Issuer,
        email: &str,
        password: &str,
        verified: bool,
    ) -> User {
        let email = NormalizedEmail::parse(email).expect("valid email");
        let hash = self.state.passwords.hash(password).expect("hash");
        self.store()
            .create_user(
                self.store().pool(),
                issuer,
                &NewUser {
                    id: UserId::generate(),
                    email: email.display.clone(),
                    email_normalized: email.normalized.clone(),
                    email_verified_at: verified.then(|| self.now()),
                    name: "Test User".to_owned(),
                    given_name: Some("Test".to_owned()),
                    family_name: Some("User".to_owned()),
                    picture_url: None,
                    locale: None,
                    password_hash: Some(hash),
                    metadata: json!({}),
                },
                self.now(),
            )
            .await
            .expect("create user")
    }

    /// Signs `client` in as `user` without the UI: a session bound to the
    /// user with a password proven now, its cookie in the client's jar.
    pub async fn sign_in_as(
        &self,
        client: &mut TestClient,
        issuer: Issuer,
        user: &User,
    ) -> Session {
        self.sign_in_with(client, issuer, user, FactorKind::Password)
            .await
    }

    /// As [`TestApp::sign_in_as`], with another first factor.
    pub async fn sign_in_with(
        &self,
        client: &mut TestClient,
        issuer: Issuer,
        user: &User,
        factor: FactorKind,
    ) -> Session {
        let now = self.now();
        let anonymous = self.anonymous_session(client, issuer).await;
        let token = new_token();
        let session = self
            .store()
            .bind_session_user_and_rotate(
                self.store().pool(),
                issuer,
                &anonymous.id,
                &SessionBinding {
                    user_id: user.id.clone(),
                    new_token_hash: hash_token(&token),
                    new_csrf_token: new_token(),
                    factor: ProvenFactor {
                        kind: factor,
                        at: now,
                    },
                    idle_expires_at: now + self.state.config.sessions.idle(),
                    absolute_expires_at: now + self.state.config.sessions.absolute(),
                },
                now,
            )
            .await
            .expect("bind session")
            .expect("session bound");
        client.set_cookie(issuer.session_cookie(), &token);
        session
    }

    /// An anonymous session, its cookie in the client's jar.
    pub async fn anonymous_session(&self, client: &mut TestClient, issuer: Issuer) -> Session {
        let now = self.now();
        let token = new_token();
        let session = self
            .store()
            .create_session(
                self.store().pool(),
                issuer,
                &NewSession {
                    id: SessionId::generate(),
                    token_hash: hash_token(&token),
                    csrf_token: new_token(),
                    idle_expires_at: now + Duration::hours(1),
                    absolute_expires_at: now + Duration::hours(1),
                    ip: None,
                    user_agent: Some("weldid-test".to_owned()),
                },
                now,
            )
            .await
            .expect("create session");
        client.set_cookie(issuer.session_cookie(), &token);
        session
    }

    /// Appends a factor proven now to a signed-in session.
    pub async fn add_session_factor(&self, issuer: Issuer, session: &Session, kind: FactorKind) {
        let user_id = session.user_id.as_ref().expect("signed-in session");
        let added = self
            .store()
            .add_session_factor(
                self.store().pool(),
                issuer,
                &session.id,
                user_id,
                &ProvenFactor {
                    kind,
                    at: self.now(),
                },
                self.now(),
            )
            .await
            .expect("add factor");
        assert!(added, "session not active");
    }

    /// A pending auth request of `client_id` bound to `session`, as the
    /// authorize endpoint stores it: scope `openid profile email`, the
    /// client's first redirect URI, a state and nonce, `challenge` as PKCE
    /// challenge. Edit the fields before passing it to
    /// [`TestApp::store_auth_request`] for anything else.
    pub fn new_auth_request(
        &self,
        issuer: Issuer,
        client_id: &str,
        session: &Session,
        challenge: &str,
    ) -> NewAuthRequest {
        let client = self
            .state
            .clients
            .get(issuer, client_id)
            .expect("known client");
        NewAuthRequest {
            id: AuthRequestId::generate(),
            session_id: session.id.clone(),
            client_id: client_id.to_owned(),
            redirect_uri: client.config.redirect_uris[0].clone(),
            scope: "openid profile email".to_owned(),
            state: Some("test-state".to_owned()),
            nonce: Some("test-nonce".to_owned()),
            code_challenge: challenge.to_owned(),
            prompt: None,
            max_age: None,
            login_hint: None,
            ui_locales: None,
            acr_values: None,
            resource: None,
            expires_at: self.now() + Duration::minutes(30),
        }
    }

    pub async fn store_auth_request(
        &self,
        issuer: Issuer,
        request: &NewAuthRequest,
    ) -> AuthRequest {
        self.store()
            .create_auth_request(self.store().pool(), issuer, request, self.now())
            .await
            .expect("create auth request")
    }

    /// Signs `claims` as a client assertion of [`TestApp::JWT_CLIENT`]
    /// (ES256, its `kid`).
    pub fn sign_client_assertion(&self, claims: &Value) -> String {
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(TestApp::JWT_CLIENT_KID.to_owned());
        jsonwebtoken::encode(
            &header,
            claims,
            &EncodingKey::from_ec_der(&jwt_client_key().pkcs8),
        )
        .expect("sign assertion")
    }

    /// A valid client assertion of [`TestApp::JWT_CLIENT`] for `aud`: a fresh
    /// `jti`, expiring in a minute.
    pub fn client_assertion(&self, aud: &str) -> String {
        let now = self.now().unix_timestamp();
        self.sign_client_assertion(&json!({
            "iss": TestApp::JWT_CLIENT,
            "sub": TestApp::JWT_CLIENT,
            "aud": aud,
            "iat": now,
            "exp": now + 60,
            "jti": new_token(),
        }))
    }

    /// An access token minted directly (as the token endpoint would), for
    /// tests of userinfo and the admin API. `subject` is a user id, or the
    /// client id for a `client_credentials` token.
    pub async fn mint_access_token(
        &self,
        issuer: Issuer,
        client_id: &str,
        subject: &str,
        scope: &str,
    ) -> String {
        let client = self
            .state
            .clients
            .get(issuer, client_id)
            .expect("known client");
        mint_access_token(
            &self.state,
            &AccessTokenRequest {
                issuer,
                client: &client.config,
                subject,
                scope,
                session_id: None,
                auth_time: None,
                amr: None,
                acr: None,
                tenant: None,
            },
        )
        .await
        .expect("mint access token")
        .token
    }

    /// `Authorization: Basic` of [`TestApp::SECRET_CLIENT`].
    pub fn basic_auth(client_id: &str, secret: &str) -> String {
        format!("Basic {}", STANDARD.encode(format!("{client_id}:{secret}")))
    }
}

/// A browser: a cookie jar, the `Host` of the test server, `Origin` on
/// POSTs, and the CSRF token of the last page it saw.
pub struct TestClient {
    router: Router,
    cookies: HashMap<String, String>,
    last_csrf: Option<String>,
    forwarded_for: Option<String>,
    origin: Option<String>,
}

impl TestClient {
    pub fn cookie(&self, name: &str) -> Option<&str> {
        self.cookies.get(name).map(String::as_str)
    }

    pub fn set_cookie(&mut self, name: &str, value: &str) {
        self.cookies.insert(name.to_owned(), value.to_owned());
    }

    pub fn remove_cookie(&mut self, name: &str) {
        self.cookies.remove(name);
    }

    /// The `csrf` field of the last HTML page with a form.
    pub fn csrf(&self) -> Option<&str> {
        self.last_csrf.as_deref()
    }

    /// Sends `X-Forwarded-For: ip` from now on (the test config trusts one
    /// proxy hop), so the server sees `ip` as the client.
    pub fn set_client_ip(&mut self, ip: &str) {
        self.forwarded_for = Some(ip.to_owned());
    }

    /// The `Origin` POSTs send; `None` sends none.
    pub fn set_origin(&mut self, origin: Option<&str>) {
        self.origin = origin.map(str::to_owned);
    }

    /// Sends `request` as this browser: adds `Host` and the cookies (unless
    /// the request has its own), stores cookies the response sets.
    pub async fn request(&mut self, mut request: Request<Body>) -> TestResponse {
        let headers = request.headers_mut();
        if !headers.contains_key(HOST) {
            headers.insert(HOST, HeaderValue::from_static(TestApp::HOST));
        }
        if !headers.contains_key(COOKIE) && !self.cookies.is_empty() {
            let jar = self
                .cookies
                .iter()
                .map(|(name, value)| format!("{name}={value}"))
                .collect::<Vec<_>>()
                .join("; ");
            headers.insert(COOKIE, HeaderValue::from_str(&jar).expect("cookie header"));
        }
        if let Some(ip) = &self.forwarded_for
            && !headers.contains_key("x-forwarded-for")
        {
            headers.insert("x-forwarded-for", HeaderValue::from_str(ip).expect("ip"));
        }
        let response = self
            .router
            .clone()
            .oneshot(request)
            .await
            .expect("infallible");
        let status = response.status();
        let headers = response.headers().clone();
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body")
            .to_vec();
        for set in headers.get_all(SET_COOKIE) {
            self.store_cookie(set.to_str().unwrap_or_default());
        }
        let response = TestResponse {
            status,
            headers,
            body,
        };
        if let Some(csrf) = response.form_field("csrf") {
            self.last_csrf = Some(csrf);
        }
        response
    }

    fn store_cookie(&mut self, set_cookie: &str) {
        let mut parts = set_cookie.split(';');
        let Some((name, value)) = parts.next().and_then(|pair| pair.trim().split_once('=')) else {
            return;
        };
        let expired = parts.any(|attribute| {
            attribute
                .trim()
                .to_ascii_lowercase()
                .strip_prefix("max-age=")
                .is_some_and(|age| age.trim() == "0" || age.trim().starts_with('-'))
        });
        if expired || value.is_empty() {
            self.cookies.remove(name);
        } else {
            self.cookies.insert(name.to_owned(), value.to_owned());
        }
    }

    pub async fn get(&mut self, path: &str) -> TestResponse {
        let request = Request::builder()
            .method(Method::GET)
            .uri(path)
            .body(Body::empty())
            .expect("request");
        self.request(request).await
    }

    /// POSTs a form. Adds `csrf` from the last page when `fields` has none,
    /// and `Origin` (see [`TestClient::set_origin`]).
    pub async fn post_form(&mut self, path: &str, fields: &[(&str, &str)]) -> TestResponse {
        let mut form = url::form_urlencoded::Serializer::new(String::new());
        for (name, value) in fields {
            form.append_pair(name, value);
        }
        if !fields.iter().any(|(name, _)| *name == "csrf")
            && let Some(csrf) = &self.last_csrf
        {
            form.append_pair("csrf", csrf);
        }
        self.post(
            path,
            "application/x-www-form-urlencoded",
            form.finish(),
            &[],
        )
        .await
    }

    /// POSTs a form with these exact fields and extra headers (token
    /// endpoint requests, a wrong CSRF token).
    pub async fn post_form_raw(
        &mut self,
        path: &str,
        fields: &[(&str, &str)],
        headers: &[(&str, &str)],
    ) -> TestResponse {
        let mut form = url::form_urlencoded::Serializer::new(String::new());
        for (name, value) in fields {
            form.append_pair(name, value);
        }
        self.post(
            path,
            "application/x-www-form-urlencoded",
            form.finish(),
            headers,
        )
        .await
    }

    /// POSTs `body` as `content_type`, with extra headers (and `Origin`,
    /// see [`TestClient::set_origin`]): JSON requests, raw bodies.
    pub async fn post(
        &mut self,
        path: &str,
        content_type: &str,
        body: String,
        headers: &[(&str, &str)],
    ) -> TestResponse {
        let mut builder = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header(CONTENT_TYPE, content_type);
        if let Some(origin) = &self.origin {
            builder = builder.header(ORIGIN, origin);
        }
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let request = builder.body(Body::from(body)).expect("request");
        self.request(request).await
    }
}

/// A response, read whole.
#[derive(Debug, Clone)]
pub struct TestResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl TestResponse {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|_| panic!("not JSON: {}", self.text()))
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|value| value.to_str().ok())
    }

    /// The `Location` header.
    pub fn location(&self) -> Option<&str> {
        self.header(LOCATION.as_str())
    }

    /// `Location` as a URL (a relative one resolved against
    /// [`TestApp::PUBLIC_URL`]).
    pub fn location_url(&self) -> Option<Url> {
        let base = Url::parse(TestApp::PUBLIC_URL).ok()?;
        base.join(self.location()?).ok()
    }

    /// A query parameter of `Location`.
    pub fn location_param(&self, name: &str) -> Option<String> {
        self.location_url()?
            .query_pairs()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.into_owned())
    }

    /// The value of the first `<input … name="{name}" value="…">` of an HTML
    /// page.
    pub fn form_field(&self, name: &str) -> Option<String> {
        let text = self.text();
        let marker = format!("name=\"{name}\" value=\"");
        let start = text.find(&marker)? + marker.len();
        let end = text[start..].find('"')? + start;
        Some(text[start..end].to_owned())
    }
}
