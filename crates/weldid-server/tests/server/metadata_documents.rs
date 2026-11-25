//! Client ID metadata documents (the MCP authorization spec's preferred
//! registration): an `https://` client id names a JSON document WeldID
//! fetches through the SSRF-safe client, checks like a registration, and
//! caches briefly. Platform only. Rules 9 and 11.
//!
//! The documents live on a mock on 127.0.0.1 that stands in for
//! `https://client.example.com` (the test HTTP client allows http and
//! loopback; every other internal address stays refused).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use http::header::{CACHE_CONTROL, CONTENT_TYPE};
use http::{StatusCode, Uri};
use serde_json::{Value, json};
use time::Duration;
use weldid_server::testing::{TestApp, TestClient, pkce_pair};

use crate::consent_support::{P, S, consent_page, decide, tokens, toml};
use crate::oidc_support::{AuthorizeRequest, authorize};

pub const ORIGIN: &str = "https://client.example.com";
const LOOPBACK: &str = "http://127.0.0.1/callback";

#[derive(Clone)]
pub struct Doc {
    pub status: u16,
    pub content_type: &'static str,
    pub cache_control: Option<&'static str>,
    pub body: String,
}

#[derive(Default)]
struct MockState {
    docs: HashMap<String, Doc>,
    hits: HashMap<String, usize>,
}

/// The mock client host.
pub struct MockHost {
    pub base: String,
    state: Arc<Mutex<MockState>>,
}

async fn serve(State(state): State<Arc<Mutex<MockState>>>, uri: Uri) -> Response {
    let mut state = state.lock().unwrap();
    *state.hits.entry(uri.path().to_owned()).or_default() += 1;
    match state.docs.get(uri.path()).cloned() {
        Some(doc) => {
            let mut response = (
                StatusCode::from_u16(doc.status).unwrap(),
                [(CONTENT_TYPE, doc.content_type)],
                doc.body,
            )
                .into_response();
            if let Some(cache) = doc.cache_control {
                response
                    .headers_mut()
                    .insert(CACHE_CONTROL, cache.parse().unwrap());
            }
            response
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

impl MockHost {
    pub async fn start() -> MockHost {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let state = Arc::new(Mutex::new(MockState::default()));
        let app = Router::new().fallback(serve).with_state(Arc::clone(&state));
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        MockHost { base, state }
    }

    pub fn put(&self, path: &str, doc: Doc) {
        self.state.lock().unwrap().docs.insert(path.to_owned(), doc);
    }

    pub fn put_json(&self, path: &str, body: &Value) {
        self.put(
            path,
            Doc {
                status: 200,
                content_type: "application/json",
                cache_control: None,
                body: body.to_string(),
            },
        );
    }

    pub fn hits(&self, path: &str) -> usize {
        self.state
            .lock()
            .unwrap()
            .hits
            .get(path)
            .copied()
            .unwrap_or(0)
    }
}

/// A client id on the mock and its document: Claude's, as claude.ai serves
/// it (2026-11-21), with a loopback redirect added. Its extension grant
/// (`jwt-bearer`) is not granted and must not get the document refused.
fn document(path: &str) -> (String, Value) {
    let client_id = format!("{ORIGIN}{path}");
    let body = json!({
        "client_id": client_id,
        "client_name": "Claude",
        "client_uri": "https://claude.ai",
        "redirect_uris": [LOOPBACK, "https://claude.ai/api/mcp/auth_callback"],
        "grant_types": [
            "authorization_code",
            "refresh_token",
            "urn:ietf:params:oauth:grant-type:jwt-bearer",
        ],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
    });
    (client_id, body)
}

async fn setup() -> (TestApp, MockHost, TestClient) {
    let mock = MockHost::start().await;
    let app =
        TestApp::with_metadata_documents(&toml(), vec![(ORIGIN.to_owned(), mock.base.clone())])
            .await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut browser = app.client();
    app.sign_in_as(&mut browser, P, &ada).await;
    (app, mock, browser)
}

/// An authorization request of `client_id`, as a signed-in browser.
async fn ask(
    browser: &mut TestClient,
    client_id: &str,
    redirect: &str,
) -> weldid_server::testing::TestResponse {
    let (_, challenge) = pkce_pair();
    let request = AuthorizeRequest::new(P, client_id, redirect)
        .scope("openid email offline_access")
        .challenge(&challenge);
    authorize(browser, &request).await
}

/// The error page of an unusable client: never a redirect (rule 9).
fn assert_refused(response: &weldid_server::testing::TestResponse) {
    assert_eq!(
        response.status,
        StatusCode::BAD_REQUEST,
        "{}",
        response.text()
    );
    assert!(response.location().is_none(), "never a redirect");
}

#[tokio::test]
async fn a_metadata_document_client_signs_in_with_consent() {
    let (app, mock, mut browser) = setup().await;
    let (client_id, doc) = document("/oauth/claude.json");
    mock.put_json("/oauth/claude.json", &doc);

    let (verifier, challenge) = pkce_pair();
    let redirect = "http://127.0.0.1:40123/callback";
    let request = AuthorizeRequest::new(P, &client_id, redirect)
        .scope("openid email offline_access")
        .challenge(&challenge);
    let page = {
        let response = authorize(&mut browser, &request).await;
        consent_page(&mut browser, &response).await
    };
    assert!(page.text().contains("Claude"));
    assert!(page.text().contains("made by WeldSuite"));
    let response = decide(&mut browser, &page, "allow").await;
    let code = response.location_param("code").unwrap();
    let body = tokens(&mut browser, &client_id, redirect, &code, &verifier).await;
    assert!(body["refresh_token"].is_string());
    // One fetch: the token endpoint and the consent page used the cache.
    assert_eq!(mock.hits("/oauth/claude.json"), 1);
    let grants: Vec<String> = sqlx::query_scalar("select client_id from client_grants")
        .fetch_all(app.store().pool())
        .await
        .unwrap();
    assert_eq!(grants, std::slice::from_ref(&client_id));

    // After the cache's lifetime it is fetched again, and a changed
    // document counts at once.
    app.advance(Duration::minutes(6));
    let mut changed = doc.clone();
    changed["redirect_uris"] = json!(["https://claude.ai/api/mcp/auth_callback"]);
    mock.put_json("/oauth/claude.json", &changed);
    assert_refused(&ask(&mut browser, &client_id, redirect).await);
    assert_eq!(mock.hits("/oauth/claude.json"), 2);
}

#[tokio::test]
async fn documents_that_do_not_name_themselves_are_refused() {
    let (_app, mock, mut browser) = setup().await;
    let (client_id, mut doc) = document("/oauth/liar.json");
    doc["client_id"] = json!(format!("{ORIGIN}/oauth/other.json"));
    mock.put_json("/oauth/liar.json", &doc);
    assert_refused(&ask(&mut browser, &client_id, LOOPBACK).await);

    // A secret in the document, too.
    let (client_id, mut doc) = document("/oauth/secret.json");
    doc["client_secret"] = json!("s3cret");
    mock.put_json("/oauth/secret.json", &doc);
    assert_refused(&ask(&mut browser, &client_id, LOOPBACK).await);
}

#[tokio::test]
async fn only_canonical_https_client_ids_are_fetched() {
    let (_app, mock, mut browser) = setup().await;
    let (_, doc) = document("/oauth/claude.json");
    mock.put_json("/oauth/claude.json", &doc);
    for client_id in [
        "http://client.example.com/oauth/claude.json",
        "https://client.example.com",
        "https://CLIENT.example.com/oauth/claude.json",
        "https://client.example.com:443/oauth/claude.json",
        "https://client.example.com/oauth/claude.json?x=1",
        "https://client.example.com/oauth/../oauth/claude.json",
    ] {
        assert_refused(&ask(&mut browser, client_id, LOOPBACK).await);
    }
    assert_eq!(mock.hits("/oauth/claude.json"), 0, "nothing was fetched");
}

#[tokio::test]
async fn internal_addresses_are_refused_by_the_ssrf_guard() {
    let (_app, _mock, mut browser) = setup().await;
    for client_id in [
        "https://10.0.0.1/client.json",
        "https://169.254.169.254/latest/meta-data",
        "https://192.168.1.10/client.json",
        "https://[fd00::1]/client.json",
        "https://100.64.0.1/client.json",
    ] {
        assert_refused(&ask(&mut browser, client_id, LOOPBACK).await);
    }
}

#[tokio::test]
async fn oversized_and_non_json_documents_are_refused() {
    let (_app, mock, mut browser) = setup().await;
    let (big_id, mut big) = document("/oauth/big.json");
    big["client_uri"] = json!(format!("https://claude.ai/{}", "x".repeat(9000)));
    mock.put_json("/oauth/big.json", &big);
    assert_refused(&ask(&mut browser, &big_id, LOOPBACK).await);

    let (html_id, doc) = document("/oauth/page.json");
    mock.put(
        "/oauth/page.json",
        Doc {
            status: 200,
            content_type: "text/html",
            cache_control: None,
            body: doc.to_string(),
        },
    );
    assert_refused(&ask(&mut browser, &html_id, LOOPBACK).await);

    let (broken_id, _) = document("/oauth/broken.json");
    mock.put(
        "/oauth/broken.json",
        Doc {
            status: 200,
            content_type: "application/json",
            cache_control: None,
            body: "{\"client_id\":".to_owned(),
        },
    );
    assert_refused(&ask(&mut browser, &broken_id, LOOPBACK).await);

    let (missing_id, _) = document("/oauth/missing.json");
    assert_refused(&ask(&mut browser, &missing_id, LOOPBACK).await);
    // A refusal is remembered for a minute: no second fetch at once.
    assert_refused(&ask(&mut browser, &missing_id, LOOPBACK).await);
    assert_eq!(mock.hits("/oauth/missing.json"), 1);
}

#[tokio::test]
async fn redirect_uris_must_be_listed_and_allowed() {
    let (_app, mock, mut browser) = setup().await;
    let (client_id, doc) = document("/oauth/claude.json");
    mock.put_json("/oauth/claude.json", &doc);
    for redirect in [
        "https://evil.example/callback",
        "http://127.0.0.1/other",
        "http://localhost/callback",
        "https://127.0.0.1/callback",
    ] {
        assert_refused(&ask(&mut browser, &client_id, redirect).await);
    }
    // A document listing a custom scheme or a plain-http host is refused
    // as a whole.
    for (path, uri) in [
        (
            "/oauth/scheme.json",
            "cursor://anysphere.cursor-mcp/oauth/callback",
        ),
        ("/oauth/http.json", "http://claude.ai/callback"),
    ] {
        let (client_id, mut doc) = document(path);
        doc["redirect_uris"] = json!([uri]);
        mock.put_json(path, &doc);
        assert_refused(&ask(&mut browser, &client_id, uri).await);
    }
}

#[tokio::test]
async fn the_staff_issuer_fetches_no_document() {
    let (app, mock, _) = setup().await;
    let (client_id, doc) = document("/oauth/claude.json");
    mock.put_json("/oauth/claude.json", &doc);
    let grace = app
        .create_user(S, "grace@example.com", TestApp::PASSWORD)
        .await;
    let mut browser = app.client();
    app.sign_in_as(&mut browser, S, &grace).await;
    let (_, challenge) = pkce_pair();
    let request = AuthorizeRequest::new(S, &client_id, LOOPBACK)
        .scope("openid")
        .challenge(&challenge);
    assert_refused(&authorize(&mut browser, &request).await);
    assert_eq!(mock.hits("/oauth/claude.json"), 0);
}

#[tokio::test]
async fn metadata_fetches_are_rate_limited_per_ip() {
    let (_app, mock, mut browser) = setup().await;
    browser.set_client_ip("203.0.113.50");
    // 30 distinct documents (each a cache miss) per 5 minutes per IP.
    for i in 0..30 {
        let (client_id, _) = document(&format!("/oauth/{i}.json"));
        assert_refused(&ask(&mut browser, &client_id, LOOPBACK).await);
    }
    let (client_id, _) = document("/oauth/one-more.json");
    let response = ask(&mut browser, &client_id, LOOPBACK).await;
    assert_eq!(response.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(mock.hits("/oauth/one-more.json"), 0);
}

/// The token, revocation and logout endpoints also take a metadata
/// document's URL as `client_id` and fetch it on a cache miss: those
/// fetches count against the caller's IP like those of authorize, so
/// made-up URLs there can't make WeldID fetch without limit (each URL would
/// otherwise be a fresh bucket of the per-client rule).
#[tokio::test]
async fn metadata_fetches_from_token_revoke_and_logout_are_rate_limited_per_ip() {
    let (_app, mock, mut browser) = setup().await;
    browser.set_client_ip("203.0.113.51");
    for i in 0..10 {
        let (client_id, _) = document(&format!("/t/{i}.json"));
        let token = browser
            .post_form_raw(
                "/oauth/token",
                &[
                    ("grant_type", "refresh_token"),
                    ("refresh_token", "wrt_x"),
                    ("client_id", &client_id),
                ],
                &[],
            )
            .await;
        assert_eq!(token.status, StatusCode::UNAUTHORIZED, "{}", token.text());
        let (client_id, _) = document(&format!("/r/{i}.json"));
        let revoke = browser
            .post_form_raw(
                "/oauth/revoke",
                &[("token", "wrt_x"), ("client_id", &client_id)],
                &[],
            )
            .await;
        assert_eq!(revoke.status, StatusCode::UNAUTHORIZED, "{}", revoke.text());
        let (client_id, _) = document(&format!("/l/{i}.json"));
        let logout = browser
            .get(&format!(
                "/oauth/logout?client_id={}",
                url::form_urlencoded::byte_serialize(client_id.as_bytes()).collect::<String>()
            ))
            .await;
        assert_eq!(logout.status, StatusCode::BAD_REQUEST, "{}", logout.text());
    }
    // 30 fetches: the IP's budget is spent, whichever endpoint asks.
    let (client_id, _) = document("/t/one-more.json");
    let token = browser
        .post_form_raw(
            "/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", "wrt_x"),
                ("client_id", &client_id),
            ],
            &[],
        )
        .await;
    assert_eq!(
        token.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        token.text()
    );
    assert_eq!(mock.hits("/t/one-more.json"), 0);
    let (client_id, _) = document("/l/one-more.json");
    let logout = browser
        .get(&format!(
            "/oauth/logout?client_id={}",
            url::form_urlencoded::byte_serialize(client_id.as_bytes()).collect::<String>()
        ))
        .await;
    assert_eq!(
        logout.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        logout.text()
    );
    assert_eq!(mock.hits("/l/one-more.json"), 0);
}
