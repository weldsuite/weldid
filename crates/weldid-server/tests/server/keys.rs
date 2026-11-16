//! Signing keys: JWKS, sealing at rest, the rotation schedule, forced
//! rotation (rule 8).

use std::collections::HashSet;

use http::StatusCode;
use serde_json::{Value, json};
use time::Duration;
use weldid_core::Issuer;
use weldid_server::keys::{KeyError, SigningAlg};
use weldid_server::testing::TestApp;

const P: Issuer = Issuer::Platform;

fn kid_of(token: &str) -> String {
    jsonwebtoken::decode_header(token).unwrap().kid.unwrap()
}

async fn sign(app: &TestApp, issuer: Issuer, alg: SigningAlg) -> String {
    let now = app.now().unix_timestamp();
    app.state
        .keys
        .sign(
            issuer,
            alg,
            "at+jwt",
            &json!({ "iat": now, "exp": now + 600 }),
            app.now(),
        )
        .await
        .unwrap()
}

async fn jwks_kids(app: &TestApp, issuer: Issuer) -> Vec<String> {
    app.state.keys.jwks(issuer, app.now()).await.unwrap()["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|key| key["kid"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn jwks_publishes_public_keys_only() {
    let app = TestApp::new().await;
    let mut client = app.client();
    let response = client.get("/oauth/jwks").await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.header("access-control-allow-origin"), Some("*"));
    let jwks = response.json();
    let keys = jwks["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 2, "one ES256 and one RS256 key");
    let allowed: HashSet<&str> = ["kty", "kid", "use", "alg", "crv", "x", "y", "n", "e"].into();
    for key in keys {
        for member in key.as_object().unwrap().keys() {
            assert!(allowed.contains(member.as_str()), "{member} published");
        }
        assert_eq!(key["use"], "sig");
    }
    let es = keys.iter().find(|k| k["alg"] == "ES256").unwrap();
    assert_eq!(
        (es["kty"].as_str(), es["crv"].as_str()),
        (Some("EC"), Some("P-256"))
    );
    let rs = keys.iter().find(|k| k["alg"] == "RS256").unwrap();
    assert_eq!(rs["kty"], "RSA");
    assert_eq!(rs["e"], "AQAB");
    // RSA 3072: a 384-byte modulus, 512 base64url characters.
    assert_eq!(rs["n"].as_str().unwrap().len(), 512);

    // The kids are the ones tokens carry, and the staff issuer has its own.
    let es_token = sign(&app, P, SigningAlg::ES256).await;
    let rs_token = sign(&app, P, SigningAlg::RS256).await;
    assert_eq!(kid_of(&es_token), es["kid"].as_str().unwrap());
    assert_eq!(kid_of(&rs_token), rs["kid"].as_str().unwrap());
    let staff = client.get("/staff/oauth/jwks").await.json();
    let staff_kids: HashSet<&str> = staff["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["kid"].as_str().unwrap())
        .collect();
    assert_eq!(staff_kids.len(), 2);
    assert!(!staff_kids.contains(es["kid"].as_str().unwrap()));
    assert!(app.state.keys.ready(app.now()).await);
}

#[tokio::test]
async fn private_keys_are_sealed_at_rest() {
    let app = TestApp::new().await;
    let rows = app
        .store()
        .list_published_signing_keys(P, app.now())
        .await
        .unwrap();
    assert_eq!(rows.len(), 2);
    for row in &rows {
        assert_eq!(row.private_sealed[0], 0x01, "sealer version byte");
        // A PKCS#8 document starts with a DER SEQUENCE; the sealed bytes
        // after the version and nonce are ciphertext.
        let aad = format!("weldid:signing-key:{}", row.kid);
        let opened = app.state.sealer.open(&row.private_sealed, &aad).unwrap();
        assert_eq!(opened[0], 0x30);
        assert!(
            !row.private_sealed
                .windows(opened.len().min(32))
                .any(|w| w == &opened[..opened.len().min(32)])
        );
        // Bound to its kid: under another row's id it doesn't open.
        let other = rows.iter().find(|r| r.kid != row.kid).unwrap();
        let wrong = format!("weldid:signing-key:{}", other.kid);
        assert!(app.state.sealer.open(&row.private_sealed, &wrong).is_err());
        // The stored public JWK has no private member.
        let jwk = row.public_jwk.as_object().unwrap();
        for private in ["d", "p", "q", "dp", "dq", "qi"] {
            assert!(!jwk.contains_key(private));
        }
    }
}

#[tokio::test]
async fn keys_rotate_on_schedule() {
    let app = TestApp::new().await;
    let first_es = kid_of(&sign(&app, P, SigningAlg::ES256).await);
    let first_rsa = kid_of(&sign(&app, P, SigningAlg::RS256).await);
    assert_eq!(app.state.keys.ensure_keys(app.now()).await.unwrap(), 0);

    // 82 days in: nothing to do yet.
    app.advance(Duration::days(82));
    assert_eq!(app.state.keys.ensure_keys(app.now()).await.unwrap(), 0);
    assert_eq!(jwks_kids(&app, P).await.len(), 2);

    // 7 days before retirement: successors are created and published, but
    // the current keys still sign.
    app.advance(Duration::days(1));
    assert_eq!(
        app.state.keys.ensure_keys(app.now()).await.unwrap(),
        4,
        "two per issuer"
    );
    assert_eq!(jwks_kids(&app, P).await.len(), 4);
    let old_token = sign(&app, P, SigningAlg::ES256).await;
    assert_eq!(kid_of(&old_token), first_es);
    assert_eq!(kid_of(&sign(&app, P, SigningAlg::RS256).await), first_rsa);
    // Running again (another replica) adds nothing.
    assert_eq!(app.state.keys.ensure_keys(app.now()).await.unwrap(), 0);

    // At 90 days the successors sign; the old keys stay published a day and
    // still verify what they signed.
    app.advance(Duration::days(7));
    let new_es = kid_of(&sign(&app, P, SigningAlg::ES256).await);
    assert_ne!(new_es, first_es);
    assert_ne!(kid_of(&sign(&app, P, SigningAlg::RS256).await), first_rsa);
    assert!(jwks_kids(&app, P).await.contains(&first_es));
    assert!(
        app.state
            .keys
            .verify_jwt(P, &old_token, SigningAlg::ES256, "at+jwt", app.now())
            .await
            .is_ok()
    );

    // A day later the old keys are gone, and verify nothing.
    app.advance(Duration::days(1));
    let kids = jwks_kids(&app, P).await;
    assert_eq!(kids.len(), 2);
    assert!(!kids.contains(&first_es));
    assert!(matches!(
        app.state
            .keys
            .verify_jwt(P, &old_token, SigningAlg::ES256, "at+jwt", app.now())
            .await,
        Err(KeyError::InvalidToken(_))
    ));
}

#[tokio::test]
async fn signing_heals_a_missed_schedule() {
    let app = TestApp::new().await;
    let first = kid_of(&sign(&app, P, SigningAlg::ES256).await);
    // Nobody ran the hourly job for 100 days: every key has expired.
    app.advance(Duration::days(100));
    let token = sign(&app, P, SigningAlg::ES256).await;
    assert_ne!(kid_of(&token), first);
    // Each issuer heals on its own first signature; readiness says so.
    assert!(!app.state.keys.ready(app.now()).await);
    sign(&app, Issuer::Staff, SigningAlg::RS256).await;
    assert!(app.state.keys.ready(app.now()).await);
}

#[tokio::test]
async fn forced_rotation_replaces_keys_at_once() {
    let app = TestApp::new().await;
    let staff_before = jwks_kids(&app, Issuer::Staff).await;
    app.advance(Duration::hours(1));
    let old_token = sign(&app, P, SigningAlg::ES256).await;
    let old_kid = kid_of(&old_token);
    app.advance(Duration::minutes(1));
    app.state.keys.rotate(P, app.now()).await.unwrap();

    let new_kid = kid_of(&sign(&app, P, SigningAlg::ES256).await);
    assert_ne!(new_kid, old_kid);
    let kids = jwks_kids(&app, P).await;
    assert_eq!(kids.len(), 4, "the retired keys stay published a day");
    assert!(kids.contains(&old_kid) && kids.contains(&new_kid));
    assert!(
        app.state
            .keys
            .verify_jwt(P, &old_token, SigningAlg::ES256, "at+jwt", app.now())
            .await
            .is_ok()
    );
    app.advance(Duration::days(1));
    assert!(!jwks_kids(&app, P).await.contains(&old_kid));
    // The other issuer is untouched.
    assert_eq!(jwks_kids(&app, Issuer::Staff).await, staff_before);
}

#[tokio::test]
async fn verification_refuses_what_we_did_not_sign() {
    let app = TestApp::new().await;
    let keys = &app.state.keys;
    let now = app.now();
    let token = sign(&app, P, SigningAlg::ES256).await;
    assert!(
        keys.verify_jwt(P, &token, SigningAlg::ES256, "at+jwt", now)
            .await
            .is_ok()
    );
    // RFC 9068 allows the media type spelled out.
    let spelled_out = keys
        .sign(
            P,
            SigningAlg::ES256,
            "application/at+jwt",
            &json!({ "iat": now.unix_timestamp() }),
            now,
        )
        .await
        .unwrap();
    assert!(
        keys.verify_jwt(P, &spelled_out, SigningAlg::ES256, "at+jwt", now)
            .await
            .is_ok()
    );

    let refused = |result: Result<serde_json::Map<String, Value>, KeyError>| {
        matches!(result, Err(KeyError::InvalidToken(_)))
    };
    // Another issuer's keys.
    assert!(refused(
        keys.verify_jwt(Issuer::Staff, &token, SigningAlg::ES256, "at+jwt", now)
            .await
    ));
    // Another type or algorithm.
    assert!(refused(
        keys.verify_jwt(P, &token, SigningAlg::ES256, "JWT", now)
            .await
    ));
    assert!(refused(
        keys.verify_jwt(P, &token, SigningAlg::RS256, "at+jwt", now)
            .await
    ));
    // Altered or truncated.
    let mut parts: Vec<String> = token.split('.').map(str::to_owned).collect();
    parts[1] = base64_url(r#"{"iat":1767225600,"exp":1767226200,"sub":"usr_x"}"#);
    assert!(refused(
        keys.verify_jwt(P, &parts.join("."), SigningAlg::ES256, "at+jwt", now)
            .await
    ));
    assert!(refused(
        keys.verify_jwt(
            P,
            &token[..token.len() - 2],
            SigningAlg::ES256,
            "at+jwt",
            now
        )
        .await
    ));
    // alg none, and HMAC with the public key as secret.
    let header = base64_url(r#"{"alg":"none","typ":"at+jwt"}"#);
    let unsigned = format!("{header}.{}.", token.split('.').nth(1).unwrap());
    assert!(refused(
        keys.verify_jwt(P, &unsigned, SigningAlg::ES256, "at+jwt", now)
            .await
    ));
    let mut hs = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256);
    hs.kid = Some(kid_of(&token));
    hs.typ = Some("at+jwt".to_owned());
    let forged = jsonwebtoken::encode(
        &hs,
        &json!({ "iat": now.unix_timestamp() }),
        &jsonwebtoken::EncodingKey::from_secret(b"public key bytes"),
    )
    .unwrap();
    assert!(refused(
        keys.verify_jwt(P, &forged, SigningAlg::ES256, "at+jwt", now)
            .await
    ));
}

fn base64_url(text: &str) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(text)
}
