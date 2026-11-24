//! Minting and verifying tokens (rule 8, rule 13).

use serde_json::Value;
use time::Duration;
use weldid_core::Issuer;
use weldid_core::avatar::Avatar;
use weldid_server::keys::SigningAlg;
use weldid_server::testing::TestApp;
use weldid_server::tokens::{
    AccessTokenRequest, IdTokenClaims, IdTokenRequest, TokenError, at_hash, mint_access_token,
    mint_id_token, verify_access_token,
};

const P: Issuer = Issuer::Platform;

fn header_of(token: &str) -> jsonwebtoken::Header {
    jsonwebtoken::decode_header(token).unwrap()
}

#[tokio::test]
async fn access_tokens_verify_and_carry_the_claims() {
    let app = TestApp::new().await;
    let ada = app
        .create_user(P, "ada@example.com", TestApp::PASSWORD)
        .await;
    let mut browser = app.client();
    let session = app.sign_in_as(&mut browser, P, &ada).await;
    let client = app.state.clients.get(P, TestApp::PUBLIC_CLIENT).unwrap();
    let amr = vec!["pwd".to_owned()];
    let minted = mint_access_token(
        &app.state,
        &AccessTokenRequest {
            issuer: P,
            client: &client.config,
            subject: ada.id.as_str(),
            scope: "openid email offline_access",
            session_id: Some(&session.id),
            auth_time: Some(app.now()),
            amr: Some(&amr),
            acr: Some("1"),
            tenant: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(minted.expires_in, 600);
    let header = header_of(&minted.token);
    assert_eq!(header.alg, jsonwebtoken::Algorithm::ES256);
    assert_eq!(header.typ.as_deref(), Some("at+jwt"));

    let claims = verify_access_token(&app.state, P, &minted.token)
        .await
        .unwrap();
    assert_eq!(claims, minted.claims);
    assert_eq!(claims.iss, TestApp::PUBLIC_URL);
    assert_eq!(claims.sub, ada.id.as_str());
    assert!(claims.aud.contains("weldsuite-api"));
    assert_eq!(claims.client_id, TestApp::PUBLIC_CLIENT);
    assert_eq!(claims.sid.as_deref(), Some(session.id.as_str()));
    assert_eq!(claims.amr.as_deref(), Some(&amr[..]));
    assert!(claims.has_scope("email") && !claims.has_scope("profile"));
    assert!(!claims.is_client_token());
    assert_eq!(claims.exp - claims.iat, 600);
    // One audience is a string, as relying parties expect.
    let payload = jsonwebtoken::dangerous::insecure_decode::<Value>(&minted.token).unwrap();
    assert_eq!(payload.claims["aud"], "weldsuite-api");
    assert!(payload.claims.get("email").is_none(), "no identity claims");
    assert!(
        payload.claims.get("tenant").is_none(),
        "no tenant without the tenant selection step"
    );

    // Ten minutes later it is expired.
    app.advance(Duration::minutes(10));
    assert!(matches!(
        verify_access_token(&app.state, P, &minted.token).await,
        Err(TokenError::Invalid("expired"))
    ));
}

#[tokio::test]
async fn a_platform_token_fails_every_staff_check() {
    let app = TestApp::new().await;
    let token = app
        .mint_access_token(
            P,
            TestApp::JWT_CLIENT,
            TestApp::JWT_CLIENT,
            "weldid:users.read",
        )
        .await;
    let claims = verify_access_token(&app.state, P, &token).await.unwrap();
    assert!(claims.is_client_token());
    assert!(claims.aud.contains("weldid-admin"));
    assert!(matches!(
        verify_access_token(&app.state, Issuer::Staff, &token).await,
        Err(TokenError::Invalid(_))
    ));
}

#[tokio::test]
async fn id_tokens_follow_the_scope_and_the_clients_algorithm() {
    let toml = TestApp::default_toml().replacen(
        "id = \"test-web\"",
        "id = \"test-web\"\nid_token_alg = \"ES256\"",
        1,
    );
    let app = TestApp::with_toml(&toml).await;
    let ada = app
        .create_user(P, "Ada@Example.com", TestApp::PASSWORD)
        .await;
    let amr = vec!["pwd".to_owned(), "otp".to_owned(), "mfa".to_owned()];
    let auth_time = app.now() - Duration::minutes(3);
    for (client_id, alg) in [
        (TestApp::PUBLIC_CLIENT, SigningAlg::RS256),
        (TestApp::SECRET_CLIENT, SigningAlg::ES256),
    ] {
        let client = app.state.clients.get(P, client_id).unwrap();
        let token = mint_id_token(
            &app.state,
            &IdTokenRequest {
                issuer: P,
                client: &client.config,
                user: &ada,
                scope: "openid email",
                nonce: Some("n-0S6_WzA2Mj"),
                session_id: None,
                auth_time,
                amr: &amr,
                acr: "mfa",
                access_token: Some("an-access-token"),
            },
        )
        .await
        .unwrap();
        let header = header_of(&token);
        assert_eq!(header.typ.as_deref(), Some("JWT"));
        let claims = app
            .state
            .keys
            .verify_jwt(P, &token, alg, "JWT", app.now())
            .await
            .unwrap();
        let claims: IdTokenClaims = serde_json::from_value(Value::Object(claims)).unwrap();
        assert_eq!(claims.iss, TestApp::PUBLIC_URL);
        assert_eq!(claims.sub, ada.id.as_str());
        assert!(claims.aud.contains(client_id));
        assert_eq!(claims.azp, client_id);
        assert_eq!(claims.nonce.as_deref(), Some("n-0S6_WzA2Mj"));
        assert_eq!(claims.auth_time, auth_time.unix_timestamp());
        assert_eq!(claims.acr, "mfa");
        assert_eq!(claims.amr, amr);
        assert_eq!(
            claims.at_hash.as_deref(),
            Some(at_hash("an-access-token").as_str())
        );
        assert_eq!(claims.email.as_deref(), Some("Ada@Example.com"));
        assert_eq!(claims.email_verified, Some(true));
        assert_eq!(claims.name, None, "no profile scope, no profile claims");
        // An ID token is never an access token.
        assert!(verify_access_token(&app.state, P, &token).await.is_err());
    }

    // With `profile`, the profile claims.
    let client = app.state.clients.get(P, TestApp::PUBLIC_CLIENT).unwrap();
    let token = mint_id_token(
        &app.state,
        &IdTokenRequest {
            issuer: P,
            client: &client.config,
            user: &ada,
            scope: "openid profile",
            nonce: None,
            session_id: None,
            auth_time,
            amr: &amr,
            acr: "mfa",
            access_token: None,
        },
    )
    .await
    .unwrap();
    let claims = jsonwebtoken::dangerous::insecure_decode::<IdTokenClaims>(&token)
        .unwrap()
        .claims;
    assert_eq!(claims.name.as_deref(), Some("Test User"));
    assert_eq!(claims.given_name.as_deref(), Some("Test"));
    // No picture of her own: her letter avatar.
    let avatar = Avatar::of(ada.id.as_str(), Some("Test"), "Test User", &ada.email).unwrap();
    assert_eq!(claims.picture, Some(avatar.url(TestApp::PUBLIC_URL)));
    assert_eq!(claims.email, None);
    assert_eq!(claims.nonce, None);
    assert_eq!(claims.at_hash, None);
}

#[tokio::test]
async fn a_client_without_audience_gets_tokens_for_the_issuer() {
    let toml =
        TestApp::default_toml().replacen("audience = [\"weldsuite-api\"]", "audience = []", 1);
    let app = TestApp::with_toml(&toml).await;
    let token = app
        .mint_access_token(
            P,
            TestApp::PUBLIC_CLIENT,
            "usr_00000000000000000000000000",
            "openid",
        )
        .await;
    let claims = verify_access_token(&app.state, P, &token).await.unwrap();
    assert!(claims.aud.contains(TestApp::PUBLIC_URL));
}
