//! Client authentication at the token endpoint (rule 8): Basic, private
//! key JWT, public clients.

use http::{HeaderMap, HeaderValue, StatusCode};
use serde_json::{Value, json};
use time::Duration;
use weldid_core::Issuer;
use weldid_core::crypto::new_token;
use weldid_server::clients::{
    AuthMethodUsed, AuthenticatedClient, ClientCredentials, JWT_BEARER_ASSERTION,
    authenticate_client,
};
use weldid_server::error::{AppError, OAuthCode};
use weldid_server::testing::TestApp;

const P: Issuer = Issuer::Platform;
const TOKEN_URL: &str = "http://localhost:8080/oauth/token";

/// A change to an assertion's claims.
type Edit = Box<dyn Fn(&mut Value)>;

fn basic(id: &str, secret: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        "authorization",
        HeaderValue::from_str(&TestApp::basic_auth(id, secret)).unwrap(),
    );
    headers
}

fn assertion_credentials(assertion: &str) -> ClientCredentials {
    ClientCredentials::new(
        &HeaderMap::new(),
        None,
        None,
        Some(JWT_BEARER_ASSERTION),
        Some(assertion),
    )
}

async fn authenticate(
    app: &TestApp,
    credentials: &ClientCredentials,
) -> Result<AuthenticatedClient, AppError> {
    authenticate_client(&app.state, P, credentials, TOKEN_URL, "192.0.2.1").await
}

fn assert_invalid_client(result: Result<AuthenticatedClient, AppError>) {
    match result {
        Ok(client) => panic!("accepted {}", client.client.id()),
        Err(error) => {
            assert_eq!(error.oauth_code(), OAuthCode::InvalidClient, "{error:?}");
            assert_eq!(error.status(), StatusCode::UNAUTHORIZED);
        }
    }
}

fn claims(app: &TestApp, aud: &str) -> Value {
    let now = app.now().unix_timestamp();
    json!({
        "iss": TestApp::JWT_CLIENT,
        "sub": TestApp::JWT_CLIENT,
        "aud": aud,
        "iat": now,
        "exp": now + 60,
        "jti": new_token(),
    })
}

#[tokio::test]
async fn client_secret_basic() {
    let app = TestApp::new().await;
    let ok = authenticate(
        &app,
        &ClientCredentials::new(
            &basic(TestApp::SECRET_CLIENT, TestApp::SECRET_CLIENT_SECRET),
            None,
            None,
            None,
            None,
        ),
    )
    .await
    .unwrap();
    assert_eq!(ok.client.id(), TestApp::SECRET_CLIENT);
    assert_eq!(ok.method, AuthMethodUsed::ClientSecretBasic);

    for (id, secret) in [
        (TestApp::SECRET_CLIENT, "wrong-secret"),
        (TestApp::SECRET_CLIENT, ""),
        ("unknown-client", TestApp::SECRET_CLIENT_SECRET),
        // A public client has no secret to check.
        (TestApp::PUBLIC_CLIENT, TestApp::SECRET_CLIENT_SECRET),
    ] {
        let result = authenticate(
            &app,
            &ClientCredentials::new(&basic(id, secret), None, None, None, None),
        )
        .await;
        let error = result.as_ref().err().cloned();
        assert_invalid_client(result);
        let response = error.unwrap().into_oauth_response();
        assert_eq!(
            response.headers().get("www-authenticate").unwrap(),
            "Basic realm=\"weldid\", charset=\"UTF-8\""
        );
    }
    // The form's client_id must agree with Basic.
    assert_invalid_client(
        authenticate(
            &app,
            &ClientCredentials::new(
                &basic(TestApp::SECRET_CLIENT, TestApp::SECRET_CLIENT_SECRET),
                Some(TestApp::PUBLIC_CLIENT),
                None,
                None,
                None,
            ),
        )
        .await,
    );
    // A client_secret_basic client's secret is refused in the body.
    assert_invalid_client(
        authenticate(
            &app,
            &ClientCredentials::new(
                &HeaderMap::new(),
                Some(TestApp::SECRET_CLIENT),
                Some(TestApp::SECRET_CLIENT_SECRET),
                None,
                None,
            ),
        )
        .await,
    );
    // A confidential client can't skip authentication.
    assert_invalid_client(
        authenticate(
            &app,
            &ClientCredentials::new(
                &HeaderMap::new(),
                Some(TestApp::SECRET_CLIENT),
                None,
                None,
                None,
            ),
        )
        .await,
    );
    // Two methods at once.
    let both = ClientCredentials::new(
        &basic(TestApp::SECRET_CLIENT, TestApp::SECRET_CLIENT_SECRET),
        None,
        None,
        Some(JWT_BEARER_ASSERTION),
        Some(&app.client_assertion(TOKEN_URL)),
    );
    let error = authenticate(&app, &both).await.unwrap_err();
    assert_eq!(error.oauth_code(), OAuthCode::InvalidRequest);
}

#[tokio::test]
async fn client_secret_post() {
    let app = TestApp::new().await;
    let post = |id: Option<&str>, secret: &str| {
        ClientCredentials::new(&HeaderMap::new(), id, Some(secret), None, None)
    };
    let ok = authenticate(
        &app,
        &post(Some(TestApp::POST_CLIENT), TestApp::POST_CLIENT_SECRET),
    )
    .await
    .unwrap();
    assert_eq!(ok.client.id(), TestApp::POST_CLIENT);
    assert_eq!(ok.method, AuthMethodUsed::ClientSecretPost);

    for (id, secret) in [
        (Some(TestApp::POST_CLIENT), "wrong-secret"),
        // No client_id: nothing to check the secret against.
        (None, TestApp::POST_CLIENT_SECRET),
        (Some("unknown-client"), TestApp::POST_CLIENT_SECRET),
        // A public client has no secret to check.
        (Some(TestApp::PUBLIC_CLIENT), TestApp::POST_CLIENT_SECRET),
    ] {
        let result = authenticate(&app, &post(id, secret)).await;
        let error = result.as_ref().err().cloned();
        assert_invalid_client(result);
        // Basic wasn't tried: no Basic challenge.
        let response = error.unwrap().into_oauth_response();
        assert!(response.headers().get("www-authenticate").is_none());
    }
    // A client_secret_post client can't use Basic instead.
    assert_invalid_client(
        authenticate(
            &app,
            &ClientCredentials::new(
                &basic(TestApp::POST_CLIENT, TestApp::POST_CLIENT_SECRET),
                None,
                None,
                None,
                None,
            ),
        )
        .await,
    );
    // Basic and a body secret at once: one method per request.
    let both = ClientCredentials::new(
        &basic(TestApp::POST_CLIENT, TestApp::POST_CLIENT_SECRET),
        Some(TestApp::POST_CLIENT),
        Some(TestApp::POST_CLIENT_SECRET),
        None,
        None,
    );
    let error = authenticate(&app, &both).await.unwrap_err();
    assert_eq!(error.oauth_code(), OAuthCode::InvalidRequest);
    // A body secret and an assertion at once.
    let both = ClientCredentials::new(
        &HeaderMap::new(),
        Some(TestApp::POST_CLIENT),
        Some(TestApp::POST_CLIENT_SECRET),
        Some(JWT_BEARER_ASSERTION),
        Some(&app.client_assertion(TOKEN_URL)),
    );
    let error = authenticate(&app, &both).await.unwrap_err();
    assert_eq!(error.oauth_code(), OAuthCode::InvalidRequest);
    // The secret never shows in Debug.
    let debug = format!(
        "{:?}",
        post(Some(TestApp::POST_CLIENT), TestApp::POST_CLIENT_SECRET)
    );
    assert!(!debug.contains(TestApp::POST_CLIENT_SECRET), "{debug}");
}

#[tokio::test]
async fn public_clients_name_themselves() {
    let app = TestApp::new().await;
    let ok = authenticate(
        &app,
        &ClientCredentials::new(
            &HeaderMap::new(),
            Some(TestApp::PUBLIC_CLIENT),
            None,
            None,
            None,
        ),
    )
    .await
    .unwrap();
    assert_eq!(ok.method, AuthMethodUsed::None);
    assert!(ok.client.config.is_public());
    assert_invalid_client(
        authenticate(
            &app,
            &ClientCredentials::new(&HeaderMap::new(), Some("nope"), None, None, None),
        )
        .await,
    );
    assert_invalid_client(
        authenticate(
            &app,
            &ClientCredentials::new(&HeaderMap::new(), None, None, None, None),
        )
        .await,
    );
    // A platform client is unknown to the staff issuer.
    let staff = authenticate_client(
        &app.state,
        Issuer::Staff,
        &ClientCredentials::new(
            &HeaderMap::new(),
            Some(TestApp::PUBLIC_CLIENT),
            None,
            None,
            None,
        ),
        "http://localhost:8080/staff/oauth/token",
        "192.0.2.1",
    )
    .await;
    assert_invalid_client(staff);
}

#[tokio::test]
async fn private_key_jwt() {
    let app = TestApp::new().await;
    for aud in [TOKEN_URL, TestApp::PUBLIC_URL] {
        let ok = authenticate(&app, &assertion_credentials(&app.client_assertion(aud)))
            .await
            .unwrap();
        assert_eq!(ok.client.id(), TestApp::JWT_CLIENT);
        assert_eq!(ok.method, AuthMethodUsed::PrivateKeyJwt);
    }
    // The endpoint being called is an accepted audience too.
    let revoke_url = "http://localhost:8080/oauth/revoke";
    assert!(
        authenticate_client(
            &app.state,
            P,
            &assertion_credentials(&app.client_assertion(revoke_url)),
            revoke_url,
            "192.0.2.1",
        )
        .await
        .is_ok()
    );
    // aud as an array.
    let mut array = claims(&app, "x");
    array["aud"] = json!(["https://elsewhere.example", TOKEN_URL]);
    assert!(
        authenticate(
            &app,
            &assertion_credentials(&app.sign_client_assertion(&array))
        )
        .await
        .is_ok()
    );
}

#[tokio::test]
async fn replayed_assertions_are_refused() {
    let app = TestApp::new().await;
    let assertion = app.client_assertion(TOKEN_URL);
    authenticate(&app, &assertion_credentials(&assertion))
        .await
        .unwrap();
    assert_invalid_client(authenticate(&app, &assertion_credentials(&assertion)).await);
    // The same jti in a new assertion is a replay too.
    let mut reused = claims(&app, TOKEN_URL);
    let jti = reused["jti"].clone();
    authenticate(
        &app,
        &assertion_credentials(&app.sign_client_assertion(&reused)),
    )
    .await
    .unwrap();
    reused["exp"] = json!(app.now().unix_timestamp() + 120);
    reused["jti"] = jti;
    assert_invalid_client(
        authenticate(
            &app,
            &assertion_credentials(&app.sign_client_assertion(&reused)),
        )
        .await,
    );
}

#[tokio::test]
async fn bad_assertions_are_refused() {
    let app = TestApp::new().await;
    let now = app.now().unix_timestamp();
    let edits: Vec<(&str, Edit)> = vec![
        (
            "wrong audience",
            Box::new(|c| c["aud"] = json!("https://other.example/oauth/token")),
        ),
        (
            "staff token endpoint",
            Box::new(|c| c["aud"] = json!("http://localhost:8080/staff/oauth/token")),
        ),
        (
            "no audience",
            Box::new(|c| {
                c.as_object_mut().unwrap().remove("aud");
            }),
        ),
        ("expired", Box::new(move |c| c["exp"] = json!(now - 1))),
        (
            "exp too far ahead",
            Box::new(move |c| c["exp"] = json!(now + 301)),
        ),
        (
            "no exp",
            Box::new(|c| {
                c.as_object_mut().unwrap().remove("exp");
            }),
        ),
        (
            "no jti",
            Box::new(|c| {
                c.as_object_mut().unwrap().remove("jti");
            }),
        ),
        ("empty jti", Box::new(|c| c["jti"] = json!(""))),
        ("long jti", Box::new(|c| c["jti"] = json!("j".repeat(257)))),
        (
            "iat in the future",
            Box::new(move |c| c["iat"] = json!(now + 120)),
        ),
        (
            "nbf in the future",
            Box::new(move |c| c["nbf"] = json!(now + 120)),
        ),
        (
            "sub is not the client",
            Box::new(|c| c["sub"] = json!("someone")),
        ),
        (
            "iss is another client",
            Box::new(|c| {
                c["iss"] = json!(TestApp::SECRET_CLIENT);
                c["sub"] = json!(TestApp::SECRET_CLIENT);
            }),
        ),
    ];
    for (what, edit) in edits {
        let mut c = claims(&app, TOKEN_URL);
        edit(&mut c);
        let result =
            authenticate(&app, &assertion_credentials(&app.sign_client_assertion(&c))).await;
        assert!(result.is_err(), "{what} accepted");
        assert_eq!(
            result.unwrap_err().oauth_code(),
            OAuthCode::InvalidClient,
            "{what}"
        );
    }
    // exp exactly five minutes ahead is fine.
    let mut c = claims(&app, TOKEN_URL);
    c["exp"] = json!(now + 300);
    assert!(
        authenticate(&app, &assertion_credentials(&app.sign_client_assertion(&c)))
            .await
            .is_ok()
    );

    // Wrong client_assertion_type, or a client_id that disagrees.
    let assertion = app.client_assertion(TOKEN_URL);
    let wrong_type = ClientCredentials::new(
        &HeaderMap::new(),
        None,
        None,
        Some("urn:other"),
        Some(&assertion),
    );
    assert_invalid_client(authenticate(&app, &wrong_type).await);
    let other_id = ClientCredentials::new(
        &HeaderMap::new(),
        Some(TestApp::SECRET_CLIENT),
        None,
        Some(JWT_BEARER_ASSERTION),
        Some(&app.client_assertion(TOKEN_URL)),
    );
    assert_invalid_client(authenticate(&app, &other_id).await);
}

fn b64(text: &str) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(text)
}

#[tokio::test]
async fn unsigned_hmac_and_foreign_assertions_are_refused() {
    let app = TestApp::new().await;
    let body = b64(&claims(&app, TOKEN_URL).to_string());
    // alg none, with and without a signature part.
    for header in [r#"{"alg":"none"}"#, r#"{"alg":"none","typ":"JWT"}"#] {
        for token in [
            format!("{}.{body}.", b64(header)),
            format!("{}.{body}", b64(header)),
        ] {
            assert_invalid_client(authenticate(&app, &assertion_credentials(&token)).await);
        }
    }
    // HMAC, keyed with the client's public key material or anything else.
    let jwk = TestApp::default_toml();
    let hs = jsonwebtoken::encode(
        &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
        &claims(&app, TOKEN_URL),
        &jsonwebtoken::EncodingKey::from_secret(jwk.as_bytes()),
    )
    .unwrap();
    assert_invalid_client(authenticate(&app, &assertion_credentials(&hs)).await);
    // Signed by a key the client didn't register.
    let pair = aws_lc_rs::signature::EcdsaKeyPair::generate(
        &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
    )
    .unwrap();
    let pkcs8 = pair.to_pkcs8v1().unwrap();
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
    header.kid = Some(TestApp::JWT_CLIENT_KID.to_owned());
    let foreign = jsonwebtoken::encode(
        &header,
        &claims(&app, TOKEN_URL),
        &jsonwebtoken::EncodingKey::from_ec_der(pkcs8.as_ref()),
    )
    .unwrap();
    assert_invalid_client(authenticate(&app, &assertion_credentials(&foreign)).await);
    // Garbage.
    for garbage in ["", "a.b.c", "not a jwt", &"x".repeat(9000)] {
        assert_invalid_client(authenticate(&app, &assertion_credentials(garbage)).await);
    }
}

/// The per-IP limit comes before any secret check (each one costs an
/// Argon2id verify), and it is the caller's: whoever sends 600 requests
/// naming a client, the right secret or not, spends their own budget, not
/// the client's.
#[tokio::test]
async fn the_token_endpoint_limit_comes_before_the_secret_check() {
    let app = TestApp::new().await;
    let wrong = ClientCredentials::new(
        &basic(TestApp::SECRET_CLIENT, "wrong"),
        None,
        None,
        None,
        None,
    );
    for _ in 0..600 {
        let error = authenticate(&app, &wrong).await.unwrap_err();
        assert_eq!(error.status(), StatusCode::UNAUTHORIZED);
    }
    let right = ClientCredentials::new(
        &basic(TestApp::SECRET_CLIENT, TestApp::SECRET_CLIENT_SECRET),
        None,
        None,
        None,
        None,
    );
    let error = authenticate(&app, &right).await.unwrap_err();
    assert_eq!(error.status(), StatusCode::TOO_MANY_REQUESTS);
    // From another address the client still authenticates.
    assert!(
        authenticate_client(&app.state, P, &right, TOKEN_URL, "198.51.100.7")
            .await
            .is_ok()
    );
    // The next minute it works again.
    app.advance(Duration::minutes(1));
    assert!(authenticate(&app, &right).await.is_ok());
}

/// A confidential client counts against its own limit once it has
/// authenticated (a runaway job); a public client has none, so nobody can
/// spend the web app's budget for every user by naming it.
#[tokio::test]
async fn only_an_authenticated_confidential_client_has_a_limit_of_its_own() {
    let app = TestApp::new().await;
    let ip = |i: usize| format!("10.0.{}.{}", i / 250, i % 250 + 1);
    let right = ClientCredentials::new(
        &basic(TestApp::SECRET_CLIENT, TestApp::SECRET_CLIENT_SECRET),
        None,
        None,
        None,
        None,
    );
    for i in 0..600 {
        assert!(
            authenticate_client(&app.state, P, &right, TOKEN_URL, &ip(i))
                .await
                .is_ok()
        );
    }
    let error = authenticate_client(&app.state, P, &right, TOKEN_URL, &ip(600))
        .await
        .unwrap_err();
    assert_eq!(error.status(), StatusCode::TOO_MANY_REQUESTS);

    let public = ClientCredentials::new(
        &HeaderMap::new(),
        Some(TestApp::PUBLIC_CLIENT),
        None,
        None,
        None,
    );
    for i in 0..700 {
        assert!(
            authenticate_client(&app.state, P, &public, TOKEN_URL, &ip(i))
                .await
                .is_ok(),
            "public request {i}"
        );
    }
}
