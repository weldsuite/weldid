//! Metadata-document clients that authenticate with `private_key_jwt`
//! (`ChatGPT`'s document): the keys at the document's `jwks_uri`, on its own
//! origin, verify client assertions at the token and revocation endpoints
//! exactly as a config client's keys do; a request without an assertion is
//! a PKCE-only exchange only when the document lists `none`. Rules 8 and 11.
//!
//! The documents and key sets live on the mock of `metadata_documents`,
//! standing in for `https://client.example.com`.

use std::sync::OnceLock;

use aws_lc_rs::encoding::AsDer as _;
use aws_lc_rs::rsa::{KeyPair as RsaKeyPair, KeySize};
use aws_lc_rs::signature::KeyPair as _;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use http::StatusCode;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{Value, json};
use time::Duration;
use weldid_core::crypto::new_token;
use weldid_server::clients::JWT_BEARER_ASSERTION;
use weldid_server::testing::{TestApp, TestClient, TestResponse, pkce_pair};

use crate::consent_support::{P, consent_page, decide, register, toml};
use crate::metadata_documents::{Doc, MockHost, ORIGIN};
use crate::oidc_support::{
    AuthorizeRequest, assert_oauth_error, authorize, payload, token_request, url,
};

const DOC_PATH: &str = "/oauth/client.json";
const JWKS_PATH: &str = "/oauth/jwks.json";
const REDIRECT: &str = "https://chatgpt.com/connector_platform_oauth_redirect";
const SCOPE: &str = "openid email offline_access";

fn client_id() -> String {
    format!("{ORIGIN}{DOC_PATH}")
}

/// An RSA key of the client: its signing key and its public JWK.
struct RsaKey {
    kid: &'static str,
    encoding: EncodingKey,
    jwk: Value,
}

fn rsa_key(kid: &'static str) -> RsaKey {
    let pair = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
    let pkcs8 = pair.as_der().unwrap();
    let mut pem = String::from("-----BEGIN PRIVATE KEY-----\n"); // gitleaks:allow (PEM header, key generated at runtime)
    for line in STANDARD.encode(pkcs8.as_ref()).as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).unwrap());
        pem.push('\n');
    }
    pem.push_str("-----END PRIVATE KEY-----\n");
    let public = pair.public_key();
    RsaKey {
        kid,
        encoding: EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap(),
        jwk: json!({
            "kty": "RSA",
            "kid": kid,
            "use": "sig",
            "alg": "RS256",
            "n": URL_SAFE_NO_PAD.encode(public.modulus().big_endian_without_leading_zero()),
            "e": URL_SAFE_NO_PAD.encode(public.exponent().big_endian_without_leading_zero()),
        }),
    }
}

/// Two keys for every test of this process (RSA generation is slow).
fn keys() -> &'static (RsaKey, RsaKey) {
    static KEYS: OnceLock<(RsaKey, RsaKey)> = OnceLock::new();
    KEYS.get_or_init(|| (rsa_key("key-1"), rsa_key("key-2")))
}

fn key_set(keys: &[&RsaKey]) -> Value {
    json!({ "keys": keys.iter().map(|key| key.jwk.clone()).collect::<Vec<_>>() })
}

/// `ChatGPT`'s client ID metadata document (2026-11-25), on the mock's
/// origin.
fn chatgpt_document(path: &str, jwks_path: &str) -> Value {
    json!({
        "client_id": format!("{ORIGIN}{path}"),
        "client_uri": "https://chatgpt.com/",
        "client_name": "ChatGPT",
        "logo_uri": "https://persistent.oaistatic.com/sonic/misc/openai-logo.png",
        "redirect_uris": [REDIRECT],
        "token_endpoint_auth_method": "private_key_jwt",
        "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
        "token_endpoint_auth_signing_alg": "RS256",
        "jwks_uri": format!("{ORIGIN}{jwks_path}"),
        "grant_types": [
            "authorization_code",
            "refresh_token",
            "urn:ietf:params:oauth:grant-type:jwt-bearer",
        ],
        "response_types": ["code"],
    })
}

async fn setup_with(document: &Value) -> (TestApp, MockHost, TestClient) {
    let mock = MockHost::start().await;
    mock.put_json(DOC_PATH, document);
    mock.put_json(JWKS_PATH, &key_set(&[&keys().0]));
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

async fn setup() -> (TestApp, MockHost, TestClient) {
    setup_with(&chatgpt_document(DOC_PATH, JWKS_PATH)).await
}

/// Valid assertion claims of `client_id` for the token endpoint.
fn claims_of(app: &TestApp, client_id: &str) -> Value {
    let now = app.now().unix_timestamp();
    json!({
        "iss": client_id,
        "sub": client_id,
        "aud": url("/oauth/token"),
        "iat": now,
        "exp": now + 60,
        "jti": new_token(),
    })
}

fn claims(app: &TestApp) -> Value {
    claims_of(app, &client_id())
}

/// `claims` signed RS256 with `key`, naming `kid`.
fn sign_as(key: &RsaKey, kid: &str, claims: &Value) -> String {
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(kid.to_owned());
    jsonwebtoken::encode(&header, claims, &key.encoding).unwrap()
}

fn sign(key: &RsaKey, claims: &Value) -> String {
    sign_as(key, key.kid, claims)
}

/// `fields` with the client id and, when given, an assertion.
fn with_client<'a>(
    client_id: &'a str,
    fields: &[(&'a str, &'a str)],
    assertion: Option<&'a str>,
) -> Vec<(&'a str, &'a str)> {
    let mut all = fields.to_vec();
    all.push(("client_id", client_id));
    if let Some(assertion) = assertion {
        all.push(("client_assertion_type", JWT_BEARER_ASSERTION));
        all.push(("client_assertion", assertion));
    }
    all
}

async fn redeem(
    browser: &mut TestClient,
    code: &str,
    verifier: &str,
    assertion: Option<&str>,
) -> TestResponse {
    let id = client_id();
    let fields = [
        ("grant_type", "authorization_code"),
        ("redirect_uri", REDIRECT),
        ("code", code),
        ("code_verifier", verifier),
    ];
    token_request(browser, P, &with_client(&id, &fields, assertion), &[]).await
}

async fn refresh(
    browser: &mut TestClient,
    refresh_token: &str,
    assertion: Option<&str>,
) -> TestResponse {
    let id = client_id();
    let fields = [
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
    ];
    token_request(browser, P, &with_client(&id, &fields, assertion), &[]).await
}

/// `POST /oauth/revoke` as the client `client_id`: `200` exactly when the
/// client authenticated (any token is "revoked" then, RFC 7009).
async fn revoke_as(
    browser: &mut TestClient,
    client_id: &str,
    token: &str,
    assertion: Option<&str>,
) -> TestResponse {
    let fields = [("token", token)];
    browser
        .post_form_raw(
            "/oauth/revoke",
            &with_client(client_id, &fields, assertion),
            &[],
        )
        .await
}

async fn revoke(browser: &mut TestClient, token: &str, assertion: Option<&str>) -> TestResponse {
    revoke_as(browser, &client_id(), token, assertion).await
}

/// A code for the client and its PKCE verifier: the authorization request,
/// and the consent page the first time.
async fn new_code(browser: &mut TestClient) -> (String, String) {
    let (verifier, challenge) = pkce_pair();
    let id = client_id();
    let request = AuthorizeRequest::new(P, &id, REDIRECT)
        .scope(SCOPE)
        .challenge(&challenge);
    let mut response = authorize(browser, &request).await;
    if response
        .location()
        .is_some_and(|location| location.contains("/consent?ar="))
    {
        let page = consent_page(browser, &response).await;
        response = decide(browser, &page, "allow").await;
    }
    assert_eq!(
        response.status,
        StatusCode::SEE_OTHER,
        "{}",
        response.text()
    );
    let location = response.location().unwrap();
    assert!(location.starts_with(REDIRECT), "{location}");
    (response.location_param("code").unwrap(), verifier)
}

#[tokio::test]
async fn chatgpts_document_gets_tokens_with_a_signed_assertion() {
    let (app, mock, mut browser) = setup().await;
    let (key, _) = keys();
    let (code, verifier) = new_code(&mut browser).await;
    let response = redeem(
        &mut browser,
        &code,
        &verifier,
        Some(&sign(key, &claims(&app))),
    )
    .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    let body = response.json();
    assert_eq!(
        payload(body["access_token"].as_str().unwrap())["client_id"],
        client_id()
    );
    assert!(body["id_token"].is_string());
    let refresh_token = body["refresh_token"].as_str().unwrap().to_owned();
    // One fetch of each: the token endpoint used the cached document.
    assert_eq!(mock.hits(DOC_PATH), 1);
    assert_eq!(mock.hits(JWKS_PATH), 1);

    // Refresh with an assertion: a new pair, the key set from the cache.
    let refreshed = refresh(
        &mut browser,
        &refresh_token,
        Some(&sign(key, &claims(&app))),
    )
    .await;
    assert_eq!(refreshed.status, StatusCode::OK, "{}", refreshed.text());
    let rotated = refreshed.json()["refresh_token"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(mock.hits(JWKS_PATH), 1);

    // Revoke with an assertion (its audience the revocation endpoint): the
    // family is gone.
    let mut at_revoke = claims(&app);
    at_revoke["aud"] = json!(url("/oauth/revoke"));
    let revoked = revoke(&mut browser, &rotated, Some(&sign(key, &at_revoke))).await;
    assert_eq!(revoked.status, StatusCode::OK, "{}", revoked.text());
    let after = refresh(&mut browser, &rotated, Some(&sign(key, &claims(&app)))).await;
    assert_oauth_error(&after, 400, "invalid_grant");
}

#[tokio::test]
async fn without_an_assertion_it_is_a_pkce_only_public_client_when_the_document_lists_none() {
    let (_app, mock, mut browser) = setup().await;
    // PKCE stays required: a wrong verifier is refused (and spends the
    // code)…
    let (code, _) = new_code(&mut browser).await;
    let wrong = redeem(
        &mut browser,
        &code,
        "not-the-verifier-0123456789-abcdefghijklmn",
        None,
    )
    .await;
    assert_oauth_error(&wrong, 400, "invalid_grant");
    // …and the right one alone is enough.
    let (code, verifier) = new_code(&mut browser).await;
    let response = redeem(&mut browser, &code, &verifier, None).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    let refresh_token = response.json()["refresh_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let refreshed = refresh(&mut browser, &refresh_token, None).await;
    assert_eq!(refreshed.status, StatusCode::OK, "{}", refreshed.text());
    let revoked = revoke(&mut browser, "wrt_unknown", None).await;
    assert_eq!(revoked.status, StatusCode::OK, "{}", revoked.text());
    // No key set was needed.
    assert_eq!(mock.hits(JWKS_PATH), 0);
}

#[tokio::test]
async fn without_none_in_the_document_every_request_needs_an_assertion() {
    let mut document = chatgpt_document(DOC_PATH, JWKS_PATH);
    document["token_endpoint_auth_methods_supported"] = json!(["private_key_jwt"]);
    let (app, _mock, mut browser) = setup_with(&document).await;
    let (key, _) = keys();
    let (code, verifier) = new_code(&mut browser).await;
    let without = redeem(&mut browser, &code, &verifier, None).await;
    assert_oauth_error(&without, 401, "invalid_client");
    let without = revoke(&mut browser, "wrt_unknown", None).await;
    assert_oauth_error(&without, 401, "invalid_client");
    // The refused request used nothing: the code still works with one.
    let with = redeem(
        &mut browser,
        &code,
        &verifier,
        Some(&sign(key, &claims(&app))),
    )
    .await;
    assert_eq!(with.status, StatusCode::OK, "{}", with.text());
    let refresh_token = with.json()["refresh_token"].as_str().unwrap().to_owned();
    let without = refresh(&mut browser, &refresh_token, None).await;
    assert_oauth_error(&without, 401, "invalid_client");
    let with = refresh(
        &mut browser,
        &refresh_token,
        Some(&sign(key, &claims(&app))),
    )
    .await;
    assert_eq!(with.status, StatusCode::OK, "{}", with.text());
}

#[tokio::test]
async fn bad_assertions_are_invalid_client_and_never_fall_back_to_none() {
    let (app, _mock, mut browser) = setup().await;
    let (key, other) = keys();
    let (code, verifier) = new_code(&mut browser).await;
    let now = app.now().unix_timestamp();
    let with = |name: &str, value: Value| {
        let mut claims = claims(&app);
        claims[name] = value;
        claims
    };
    let hmac = jsonwebtoken::encode(
        &Header::new(Algorithm::HS256),
        &claims(&app),
        &EncodingKey::from_secret(b"the public key, perhaps"),
    )
    .unwrap();
    let unsigned = format!(
        "{}.{}.",
        URL_SAFE_NO_PAD.encode(json!({ "alg": "none", "typ": "JWT" }).to_string()),
        URL_SAFE_NO_PAD.encode(claims(&app).to_string())
    );
    // ES256 with the harness's config client key: an algorithm the document
    // doesn't name.
    let es256 = app.sign_client_assertion(&claims(&app));
    for (case, assertion) in [
        // Signed by another key under key-1's kid.
        ("bad signature", sign_as(other, key.kid, &claims(&app))),
        (
            "another server",
            sign(key, &with("aud", json!("https://evil.example/oauth/token"))),
        ),
        (
            "userinfo",
            sign(key, &with("aud", json!(url("/oauth/userinfo")))),
        ),
        ("expired", sign(key, &with("exp", json!(now - 1)))),
        ("too long", sign(key, &with("exp", json!(now + 301)))),
        ("future", sign(key, &with("iat", json!(now + 120)))),
        ("no jti", sign(key, &with("jti", Value::Null))),
        ("sub", sign(key, &with("sub", json!("someone-else")))),
        ("hmac", hmac),
        ("none", unsigned),
        ("es256", es256),
    ] {
        let response = redeem(&mut browser, &code, &verifier, Some(&assertion)).await;
        assert_eq!(response.status.as_u16(), 401, "{case}: {}", response.text());
        assert_eq!(response.json()["error"], "invalid_client", "{case}");
    }
    // An assertion of another client, or that names another issuer than
    // the client id sent.
    let mut foreign = claims_of(&app, &format!("{ORIGIN}/oauth/other.json"));
    foreign["aud"] = json!(url("/oauth/token"));
    let response = redeem(&mut browser, &code, &verifier, Some(&sign(key, &foreign))).await;
    assert_oauth_error(&response, 401, "invalid_client");

    // None of them used the code: a good assertion still redeems it.
    let assertion = sign(key, &claims(&app));
    let good = redeem(&mut browser, &code, &verifier, Some(&assertion)).await;
    assert_eq!(good.status, StatusCode::OK, "{}", good.text());

    // The same assertion again: its jti is spent, even for another code.
    let (code, verifier) = new_code(&mut browser).await;
    let replay = redeem(&mut browser, &code, &verifier, Some(&assertion)).await;
    assert_oauth_error(&replay, 401, "invalid_client");

    // Two methods in one request.
    let basic = TestApp::basic_auth(&client_id(), "secret");
    let id = client_id();
    let fresh = sign(key, &claims(&app));
    let fields = with_client(
        &id,
        &[
            ("grant_type", "authorization_code"),
            ("redirect_uri", REDIRECT),
            ("code", code.as_str()),
            ("code_verifier", verifier.as_str()),
        ],
        Some(&fresh),
    );
    let both = token_request(
        &mut browser,
        P,
        &fields,
        &[("authorization", basic.as_str())],
    )
    .await;
    assert_oauth_error(&both, 400, "invalid_request");
    let good = redeem(
        &mut browser,
        &code,
        &verifier,
        Some(&sign(key, &claims(&app))),
    )
    .await;
    assert_eq!(good.status, StatusCode::OK, "{}", good.text());
}

#[tokio::test]
async fn an_unknown_kid_fetches_the_key_set_again_at_most_once_a_minute() {
    let (app, mock, mut browser) = setup().await;
    let (first, second) = keys();
    let ok = revoke(&mut browser, "wrt_x", Some(&sign(first, &claims(&app)))).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text());
    assert_eq!(mock.hits(JWKS_PATH), 1);

    // The client rotates to its second key.
    mock.put_json(JWKS_PATH, &key_set(&[second]));
    // Fetched less than a minute ago: no new fetch, refused.
    let refused = revoke(&mut browser, "wrt_x", Some(&sign(second, &claims(&app)))).await;
    assert_oauth_error(&refused, 401, "invalid_client");
    assert_eq!(mock.hits(JWKS_PATH), 1);
    // A minute later, the unknown kid fetches the set again (still fresh in
    // the cache otherwise), once.
    app.advance(Duration::seconds(61));
    let ok = revoke(&mut browser, "wrt_x", Some(&sign(second, &claims(&app)))).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text());
    assert_eq!(mock.hits(JWKS_PATH), 2);
    let ok = revoke(&mut browser, "wrt_x", Some(&sign(second, &claims(&app)))).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text());
    assert_eq!(mock.hits(JWKS_PATH), 2);

    // Made-up kids can't make WeldID fetch on every request.
    for _ in 0..5 {
        let refused = revoke(
            &mut browser,
            "wrt_x",
            Some(&sign_as(second, "key-3", &claims(&app))),
        )
        .await;
        assert_oauth_error(&refused, 401, "invalid_client");
    }
    assert_eq!(mock.hits(JWKS_PATH), 2);
    app.advance(Duration::seconds(61));
    for _ in 0..5 {
        let refused = revoke(
            &mut browser,
            "wrt_x",
            Some(&sign_as(second, "key-3", &claims(&app))),
        )
        .await;
        assert_oauth_error(&refused, 401, "invalid_client");
    }
    assert_eq!(mock.hits(JWKS_PATH), 3, "one refetch per minute");
    // The removed key is refused.
    let refused = revoke(&mut browser, "wrt_x", Some(&sign(first, &claims(&app)))).await;
    assert_oauth_error(&refused, 401, "invalid_client");

    // An assertion without a kid is tried against every key of its
    // algorithm and never fetches again.
    let no_kid = jsonwebtoken::encode(
        &Header::new(Algorithm::RS256),
        &claims(&app),
        &second.encoding,
    )
    .unwrap();
    let ok = revoke(&mut browser, "wrt_x", Some(&no_kid)).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text());
    assert_eq!(mock.hits(JWKS_PATH), 3);
}

#[tokio::test]
async fn key_set_failures_are_cached_for_a_minute() {
    let (app, mock, mut browser) = setup().await;
    let (key, _) = keys();
    let mut encryption_key = key.jwk.clone();
    encryption_key["use"] = json!("enc");
    let (symmetric_only, encryption_only, oversized) = (
        json!({ "keys": [{ "kty": "oct", "k": "c2VjcmV0", "kid": "key-1" }] }),
        json!({ "keys": [encryption_key] }),
        json!({ "keys": [key.jwk.clone()], "padding": "x".repeat(70 * 1024) }),
    );
    for (status, content_type, body) in [
        (500, "application/json", key_set(&[key]).to_string()),
        (200, "text/html", key_set(&[key]).to_string()),
        (200, "application/json", oversized.to_string()),
        (200, "application/json", symmetric_only.to_string()),
        (200, "application/json", encryption_only.to_string()),
        (200, "application/json", "{\"keys\":".to_owned()),
    ] {
        app.advance(Duration::minutes(11));
        let before = mock.hits(JWKS_PATH);
        mock.put(
            JWKS_PATH,
            Doc {
                status,
                content_type,
                cache_control: None,
                body,
            },
        );
        let refused = revoke(&mut browser, "wrt_x", Some(&sign(key, &claims(&app)))).await;
        assert_oauth_error(&refused, 401, "invalid_client");
        assert_eq!(mock.hits(JWKS_PATH), before + 1, "{status} {content_type}");
        // Remembered: no second fetch at once, not even for the unknown kid.
        let refused = revoke(&mut browser, "wrt_x", Some(&sign(key, &claims(&app)))).await;
        assert_oauth_error(&refused, 401, "invalid_client");
        assert_eq!(mock.hits(JWKS_PATH), before + 1, "{status} {content_type}");
    }
    // After a minute the set is fetched again, and now it works.
    mock.put_json(JWKS_PATH, &key_set(&[key]));
    app.advance(Duration::seconds(61));
    let ok = revoke(&mut browser, "wrt_x", Some(&sign(key, &claims(&app)))).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text());
}

/// A key set fetched for a token request counts against the caller's IP
/// like a document does: 15 new clients are 30 fetches (document and keys),
/// the IP's budget for 5 minutes.
#[tokio::test]
async fn key_set_fetches_count_against_the_callers_ip() {
    let (app, mock, mut browser) = setup().await;
    browser.set_client_ip("203.0.113.60");
    let (key, _) = keys();
    for i in 0..15 {
        let (path, jwks) = (format!("/c/{i}.json"), format!("/c/{i}/jwks.json"));
        mock.put_json(&path, &chatgpt_document(&path, &jwks));
        mock.put_json(&jwks, &key_set(&[key]));
        let id = format!("{ORIGIN}{path}");
        let ok = revoke_as(
            &mut browser,
            &id,
            "wrt_x",
            Some(&sign(key, &claims_of(&app, &id))),
        )
        .await;
        assert_eq!(ok.status, StatusCode::OK, "{i}: {}", ok.text());
    }
    let (path, jwks) = ("/c/one-more.json", "/c/one-more/jwks.json");
    mock.put_json(path, &chatgpt_document(path, jwks));
    mock.put_json(jwks, &key_set(&[key]));
    let id = format!("{ORIGIN}{path}");
    let limited = revoke_as(
        &mut browser,
        &id,
        "wrt_x",
        Some(&sign(key, &claims_of(&app, &id))),
    )
    .await;
    assert_eq!(
        limited.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        limited.text()
    );
    assert_eq!(mock.hits(path), 0);
}

#[tokio::test]
async fn keys_elsewhere_than_the_documents_origin_make_the_client_unknown() {
    let (app, mock, mut browser) = setup().await;
    let (key, _) = keys();
    for (path, jwks_uri) in [
        (
            "/oauth/elsewhere.json",
            json!("https://keys.example.net/oauth/jwks.json"),
        ),
        (
            "/oauth/sub.json",
            json!("https://keys.client.example.com/jwks.json"),
        ),
        (
            "/oauth/http.json",
            json!(format!("http://client.example.com{JWKS_PATH}")),
        ),
        ("/oauth/inline.json", Value::Null),
    ] {
        let mut document = chatgpt_document(path, JWKS_PATH);
        if jwks_uri.is_null() {
            document["jwks"] = key_set(&[key]);
        } else {
            document["jwks_uri"] = jwks_uri;
        }
        mock.put_json(path, &document);
        let id = format!("{ORIGIN}{path}");
        // The authorization request gets the error page, never a redirect.
        let request = AuthorizeRequest::new(P, &id, REDIRECT)
            .scope(SCOPE)
            .challenge("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
        let page = authorize(&mut browser, &request).await;
        assert_eq!(page.status, StatusCode::BAD_REQUEST, "{path}");
        assert!(page.location().is_none(), "{path}");
        // The token endpoint doesn't know it either.
        let refused = revoke_as(
            &mut browser,
            &id,
            "wrt_x",
            Some(&sign(key, &claims_of(&app, &id))),
        )
        .await;
        assert_oauth_error(&refused, 401, "invalid_client");
    }
    // A document without keys at all, for private_key_jwt, too.
    let mut keyless = chatgpt_document("/oauth/keyless.json", JWKS_PATH);
    keyless.as_object_mut().unwrap().remove("jwks_uri");
    mock.put_json("/oauth/keyless.json", &keyless);
    let id = format!("{ORIGIN}/oauth/keyless.json");
    let refused = revoke_as(&mut browser, &id, "wrt_x", None).await;
    assert_oauth_error(&refused, 401, "invalid_client");
    // Nothing but the documents was fetched.
    assert_eq!(mock.hits(JWKS_PATH), 0);
}

/// RFC 7591 registration has no origin to tie keys to: `ChatGPT`'s
/// metadata as a registration is refused, as before.
#[tokio::test]
async fn registration_refuses_private_key_jwt() {
    let (_app, _mock, mut browser) = setup().await;
    let mut metadata = chatgpt_document(DOC_PATH, JWKS_PATH);
    metadata.as_object_mut().unwrap().remove("client_id");
    let response = register(&mut browser, P, &metadata).await;
    assert_eq!(
        response.status,
        StatusCode::BAD_REQUEST,
        "{}",
        response.text()
    );
    assert_eq!(response.json()["error"], "invalid_client_metadata");
    metadata.as_object_mut().unwrap().remove("jwks_uri");
    let response = register(&mut browser, P, &metadata).await;
    assert_eq!(
        response.status,
        StatusCode::BAD_REQUEST,
        "{}",
        response.text()
    );
    assert_eq!(response.json()["error"], "invalid_client_metadata");
}
