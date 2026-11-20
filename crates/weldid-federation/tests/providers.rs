//! Whole sign-ins against a mock identity provider: one happy path per kind
//! of provider, and the rule 6 properties this crate is responsible for
//! (fresh, unguessable state; the pending authorization bound to its
//! provider; how far each provider's `email_verified` is trusted).

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::*;
use jsonwebtoken::{Algorithm, Validation};
use serde_json::{Value, json};
use weldid_federation::{
    FederationError, MICROSOFT_CONSUMERS_TENANT, MicrosoftTenant, ProviderConfig, ProviderKind,
    ResponseMode, Secret, state_hash,
};

const TENANT_A: &str = "72f988bf-86f1-41af-91ab-2d7cd011db47";

fn microsoft(tenant: MicrosoftTenant) -> ProviderConfig {
    ProviderConfig {
        id: "microsoft".to_owned(),
        kind: ProviderKind::Microsoft { tenant },
        client_id: "6731de76-14a6-49ae-97bc-6eba6914391e".to_owned(),
        client_secret: Some(Secret::new(CLIENT_SECRET.to_owned())),
        scopes: Vec::new(),
    }
}

#[tokio::test]
async fn google_sign_in() {
    let idp = MockIdp::start().await;
    let issuer = format!("{}/google", idp.base);
    idp.set_discovery(&issuer);
    let key = TestKey::rsa(0, "g1");
    idp.set_keys(&[&key]);
    let clock = clock();
    let federation = federation(&idp, &clock);
    let provider = google();

    let start = federation
        .begin(&provider, REDIRECT_URI, Some("ada@example.com"))
        .await
        .unwrap();
    let q = query(&start);
    assert!(
        start
            .url
            .as_str()
            .starts_with(&format!("{}/authorize?", idp.base))
    );
    assert_eq!(q["response_type"], "code");
    assert_eq!(q["client_id"], provider.client_id);
    assert_eq!(q["redirect_uri"], REDIRECT_URI);
    assert_eq!(q["scope"], "openid email profile");
    assert_eq!(q["state"], start.state);
    assert_eq!(q["nonce"], start.pending.nonce);
    assert_eq!(q["code_challenge_method"], "S256");
    assert_eq!(
        q["code_challenge"],
        weldid_core::crypto::pkce_s256(&start.pending.pkce_verifier)
    );
    assert_eq!(q["login_hint"], "ada@example.com");
    assert!(!q.contains_key("response_mode"));
    assert_eq!(start.pending.response_mode, ResponseMode::Query);
    assert_eq!(start.pending.provider_id, "google");

    idp.expect_pkce_challenge(q["code_challenge"].clone());
    let now = now(&clock);
    // A Workspace account of example.com: Google is the authority for it.
    let mut token_claims = claims(&issuer, &provider.client_id, &start.pending.nonce, now);
    token_claims["hd"] = json!("example.com");
    idp.set_id_token(key.sign(&token_claims));
    let identity = federation
        .complete(&provider, &start.pending, GOOD_CODE)
        .await
        .unwrap();
    assert_eq!(identity.provider_id, "google");
    assert_eq!(identity.issuer, issuer);
    assert_eq!(identity.subject, "user-123");
    assert_eq!(identity.email.as_deref(), Some("ada@example.com"));
    assert!(identity.email_verified);
    assert_eq!(identity.name.as_deref(), Some("Ada Lovelace"));
    assert_eq!(identity.given_name.as_deref(), Some("Ada"));
    assert_eq!(identity.family_name.as_deref(), Some("Lovelace"));
    assert_eq!(
        identity.picture.as_deref(),
        Some("https://example.com/ada.png")
    );
    assert_eq!(identity.locale.as_deref(), Some("en-GB"));

    // client_secret_post, with the redirect URI and the PKCE verifier.
    let request = &idp.token_requests()[0];
    assert_eq!(request.authorization, None);
    assert_eq!(request.form["grant_type"], "authorization_code");
    assert_eq!(request.form["code"], GOOD_CODE);
    assert_eq!(request.form["redirect_uri"], REDIRECT_URI);
    assert_eq!(request.form["code_verifier"], start.pending.pkce_verifier);
    assert_eq!(request.form["client_id"], provider.client_id);
    assert_eq!(request.form["client_secret"], CLIENT_SECRET);
}

#[tokio::test]
async fn google_bare_issuer_spelling_gives_the_canonical_issuer() {
    let idp = MockIdp::start().await;
    let issuer = format!("{}/google", idp.base);
    idp.set_discovery(&issuer);
    let key = TestKey::rsa(0, "g1");
    idp.set_keys(&[&key]);
    let clock = clock();
    let federation = federation(&idp, &clock);
    let provider = google();
    // Google documents `accounts.google.com` without the scheme as a valid
    // `iss`; at the mock that spelling is its host.
    let now = now(&clock);
    let identity = sign_in(&federation, &provider, &idp, |nonce| {
        key.sign(&claims("127.0.0.1", &provider.client_id, nonce, now))
    })
    .await
    .unwrap();
    assert_eq!(identity.issuer, issuer);
}

#[tokio::test]
async fn microsoft_multi_tenant_sign_in() {
    let idp = MockIdp::start().await;
    idp.set_discovery(&format!("{}/{{tenantid}}/v2.0", idp.base));
    let key = TestKey::rsa(1, "m1");
    idp.set_keys(&[&key]);
    let clock = clock();
    let federation = federation(&idp, &clock);
    let provider = microsoft(MicrosoftTenant::Common);

    for tid in [TENANT_A, MICROSOFT_CONSUMERS_TENANT] {
        let issuer = format!("{}/{tid}/v2.0", idp.base);
        let now = now(&clock);
        let identity = sign_in(&federation, &provider, &idp, |nonce| {
            let mut claims = claims(&issuer, &provider.client_id, nonce, now);
            claims["tid"] = json!(tid);
            key.sign(&claims)
        })
        .await
        .unwrap();
        assert_eq!(identity.issuer, issuer, "the issuer names the tenant");
        assert_eq!(identity.subject, "user-123");
        assert_eq!(identity.email.as_deref(), Some("ada@example.com"));
    }
    assert_eq!(idp.hits("/common/v2.0/.well-known/openid-configuration"), 1);
}

#[tokio::test]
async fn microsoft_fixed_tenant_sign_in() {
    let idp = MockIdp::start().await;
    let issuer = format!("{}/{TENANT_A}/v2.0", idp.base);
    idp.set_discovery(&issuer);
    let key = TestKey::rsa(1, "m1");
    idp.set_keys(&[&key]);
    let clock = clock();
    let federation = federation(&idp, &clock);
    let provider = microsoft(MicrosoftTenant::Tenant(TENANT_A.to_owned()));
    let now = now(&clock);
    let identity = sign_in(&federation, &provider, &idp, |nonce| {
        let mut claims = claims(&issuer, &provider.client_id, nonce, now);
        claims["tid"] = json!(TENANT_A);
        key.sign(&claims)
    })
    .await
    .unwrap();
    assert_eq!(identity.issuer, issuer);
    assert_eq!(
        idp.hits(&format!(
            "/{TENANT_A}/v2.0/.well-known/openid-configuration"
        )),
        1
    );
}

#[tokio::test]
async fn rule_06_microsoft_email_is_never_verified() {
    let idp = MockIdp::start().await;
    idp.set_discovery(&format!("{}/{{tenantid}}/v2.0", idp.base));
    let key = TestKey::rsa(1, "m1");
    idp.set_keys(&[&key]);
    let clock = clock();
    let federation = federation(&idp, &clock);
    let provider = microsoft(MicrosoftTenant::Organizations);
    let now = now(&clock);
    let identity = sign_in(&federation, &provider, &idp, |nonce| {
        let mut claims = claims(
            &format!("{}/{TENANT_A}/v2.0", idp.base),
            &provider.client_id,
            nonce,
            now,
        );
        claims["tid"] = json!(TENANT_A);
        claims["email"] = json!("ceo@victim.example");
        claims["email_verified"] = json!(true);
        claims["xms_edov"] = json!(true);
        key.sign(&claims)
    })
    .await
    .unwrap();
    assert_eq!(identity.email.as_deref(), Some("ceo@victim.example"));
    assert!(
        !identity.email_verified,
        "a tenant admin can type any email"
    );
}

fn apple(p8: &str) -> ProviderConfig {
    ProviderConfig {
        id: "apple".to_owned(),
        kind: ProviderKind::Apple {
            team_id: "TEAM123456".to_owned(),
            key_id: "KEY1234567".to_owned(),
            private_key_pem: Secret::new(p8.to_owned()),
        },
        client_id: "com.example.weldid".to_owned(),
        client_secret: None,
        scopes: Vec::new(),
    }
}

#[tokio::test]
async fn apple_sign_in_with_a_signed_client_secret() {
    let idp = MockIdp::start().await;
    let issuer = format!("{}/apple", idp.base);
    idp.set_discovery_doc(json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{}/authorize", idp.base),
        "token_endpoint": format!("{}/token", idp.base),
        "jwks_uri": format!("{}/jwks", idp.base),
        "response_modes_supported": ["query", "fragment", "form_post"],
        "token_endpoint_auth_methods_supported": ["client_secret_post"],
    }));
    let key = TestKey::rsa(2, "a1");
    idp.set_keys(&[&key]);
    let p8 = TestKey::ec("KEY1234567");
    let clock = clock();
    let federation = federation(&idp, &clock);
    let provider = apple(p8.pem.as_deref().unwrap());

    let start = federation
        .begin(&provider, REDIRECT_URI, Some("ada@example.com"))
        .await
        .unwrap();
    let q = query(&start);
    assert_eq!(start.pending.response_mode, ResponseMode::FormPost);
    assert_eq!(q["response_mode"], "form_post");
    assert_eq!(q["scope"], "name email");
    assert!(!q.contains_key("login_hint"), "Apple reads no login_hint");
    assert_eq!(q["code_challenge_method"], "S256");

    idp.expect_pkce_challenge(q["code_challenge"].clone());
    let now = now(&clock);
    let mut token_claims = claims(&issuer, &provider.client_id, &start.pending.nonce, now);
    token_claims["email"] = json!("abc123@privaterelay.appleid.com");
    token_claims["email_verified"] = json!("true");
    token_claims["is_private_email"] = json!("true");
    token_claims.as_object_mut().unwrap().remove("name");
    idp.set_id_token(key.sign(&token_claims));
    let identity = federation
        .complete(&provider, &start.pending, GOOD_CODE)
        .await
        .unwrap();
    assert_eq!(identity.issuer, issuer);
    assert_eq!(
        identity.email.as_deref(),
        Some("abc123@privaterelay.appleid.com")
    );
    assert!(identity.email_verified, "Apple's \"true\" string counts");
    assert_eq!(identity.name, None);

    // The client secret the mock received: ES256, signed by the .p8 key.
    let request = &idp.token_requests()[0];
    assert_eq!(request.authorization, None);
    assert_eq!(request.form["client_id"], "com.example.weldid");
    let secret = &request.form["client_secret"];
    let header = jsonwebtoken::decode_header(secret).unwrap();
    assert_eq!(header.alg, Algorithm::ES256);
    assert_eq!(header.kid.as_deref(), Some("KEY1234567"));
    let mut validation = Validation::new(Algorithm::ES256);
    validation.validate_exp = false;
    validation.set_audience(&[issuer.as_str()]);
    validation.set_issuer(&["TEAM123456"]);
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    let data = jsonwebtoken::decode::<Value>(secret, &p8.decoding, &validation).unwrap();
    assert_eq!(data.claims["sub"], "com.example.weldid");
    assert_eq!(data.claims["iat"], now);
    let lifetime = data.claims["exp"].as_i64().unwrap() - data.claims["iat"].as_i64().unwrap();
    assert!((1..=300).contains(&lifetime), "lifetime {lifetime}s");
}

#[tokio::test]
async fn rule_06_apple_email_verified_false_string_is_unverified() {
    let idp = MockIdp::start().await;
    let issuer = format!("{}/apple", idp.base);
    idp.set_discovery(&issuer);
    let key = TestKey::rsa(2, "a1");
    idp.set_keys(&[&key]);
    let p8 = TestKey::ec("KEY1234567");
    let clock = clock();
    let federation = federation(&idp, &clock);
    let provider = apple(p8.pem.as_deref().unwrap());
    let now = now(&clock);
    let identity = sign_in(&federation, &provider, &idp, |nonce| {
        let mut claims = claims(&issuer, &provider.client_id, nonce, now);
        claims["email_verified"] = json!("false");
        key.sign(&claims)
    })
    .await
    .unwrap();
    assert_eq!(identity.email.as_deref(), Some("ada@example.com"));
    assert!(!identity.email_verified);
}

#[tokio::test]
async fn generic_oidc_sign_in_with_client_secret_basic() {
    let idp = MockIdp::start().await;
    let issuer = format!("{}/realms/acme", idp.base);
    idp.set_discovery(&issuer);
    let key = TestKey::ec("e1");
    idp.set_keys(&[&key]);
    let clock = clock();
    let federation = federation(&idp, &clock);
    let provider = generic(&issuer);
    let now = now(&clock);
    let identity = sign_in(&federation, &provider, &idp, |nonce| {
        key.sign(&claims(&issuer, "weldid", nonce, now))
    })
    .await
    .unwrap();
    assert_eq!(identity.provider_id, "acme-sso");
    assert_eq!(identity.issuer, issuer);
    assert!(identity.email_verified);
    assert_eq!(idp.hits("/realms/acme/.well-known/openid-configuration"), 1);

    // No token_endpoint_auth_methods_supported: client_secret_basic, with
    // id and secret form-encoded before base64 (RFC 6749 2.3.1).
    let request = &idp.token_requests()[0];
    let basic = request.authorization.as_deref().unwrap();
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(basic.strip_prefix("Basic ").unwrap())
        .unwrap();
    assert_eq!(String::from_utf8(decoded).unwrap(), "weldid:s3cr%3At%26%3D");
    assert!(!request.form.contains_key("client_secret"));
}

#[tokio::test]
async fn generic_public_client_sends_only_its_id() {
    let idp = MockIdp::start().await;
    let issuer = format!("{}/realms/acme", idp.base);
    idp.set_discovery(&issuer);
    let key = TestKey::rsa(0, "r1");
    idp.set_keys(&[&key]);
    let clock = clock();
    let federation = federation(&idp, &clock);
    let mut provider = generic(&issuer);
    provider.client_secret = None;
    let now = now(&clock);
    sign_in(&federation, &provider, &idp, |nonce| {
        key.sign(&claims(&issuer, "weldid", nonce, now))
    })
    .await
    .unwrap();
    let request = &idp.token_requests()[0];
    assert_eq!(request.authorization, None);
    assert_eq!(request.form["client_id"], "weldid");
    assert!(!request.form.contains_key("client_secret"));
}

#[tokio::test]
async fn rule_06_generic_email_verified_must_be_literally_true() {
    let idp = MockIdp::start().await;
    let issuer = format!("{}/realms/acme", idp.base);
    idp.set_discovery(&issuer);
    let key = TestKey::rsa(0, "r1");
    idp.set_keys(&[&key]);
    let clock = clock();
    let federation = federation(&idp, &clock);
    let provider = generic(&issuer);
    for claim in [json!("true"), json!(1), Value::Null, json!(false)] {
        let now = now(&clock);
        let identity = sign_in(&federation, &provider, &idp, |nonce| {
            let mut claims = claims(&issuer, "weldid", nonce, now);
            claims["email_verified"] = claim.clone();
            key.sign(&claims)
        })
        .await
        .unwrap();
        assert!(!identity.email_verified, "{claim}");
    }
}

#[tokio::test]
async fn rule_06_every_start_has_fresh_256_bit_state_nonce_and_verifier() {
    let idp = MockIdp::start().await;
    idp.set_discovery(&format!("{}/google", idp.base));
    let clock = clock();
    let federation = federation(&idp, &clock);
    let a = federation
        .begin(&google(), REDIRECT_URI, None)
        .await
        .unwrap();
    let b = federation
        .begin(&google(), REDIRECT_URI, None)
        .await
        .unwrap();
    let values = [
        &a.state,
        &a.pending.nonce,
        &a.pending.pkce_verifier,
        &b.state,
        &b.pending.nonce,
        &b.pending.pkce_verifier,
    ];
    for (i, value) in values.iter().enumerate() {
        assert_eq!(URL_SAFE_NO_PAD.decode(value).unwrap().len(), 32);
        for other in &values[i + 1..] {
            assert_ne!(value, other);
        }
    }
    assert_ne!(state_hash(&a.state), state_hash(&b.state));
}

#[tokio::test]
async fn rule_06_pending_authorization_is_bound_to_its_provider() {
    let idp = MockIdp::start().await;
    idp.set_discovery(&format!("{}/google", idp.base));
    let clock = clock();
    let federation = federation(&idp, &clock);
    let start = federation
        .begin(&google(), REDIRECT_URI, None)
        .await
        .unwrap();
    let other = generic(&format!("{}/google", idp.base));
    assert_eq!(
        federation
            .complete(&other, &start.pending, GOOD_CODE)
            .await
            .unwrap_err(),
        FederationError::ProviderMismatch
    );
    assert!(idp.token_requests().is_empty(), "no code was redeemed");
}

#[tokio::test]
async fn rule_06_debug_output_hides_state_nonce_and_verifier() {
    let idp = MockIdp::start().await;
    idp.set_discovery(&format!("{}/google", idp.base));
    let clock = clock();
    let federation = federation(&idp, &clock);
    let start = federation
        .begin(&google(), REDIRECT_URI, None)
        .await
        .unwrap();
    let debug = format!("{start:?} {federation:?} {:?}", google());
    for secret in [
        start.state.as_str(),
        start.pending.nonce.as_str(),
        start.pending.pkce_verifier.as_str(),
        CLIENT_SECRET,
    ] {
        assert!(!debug.contains(secret), "{debug}");
    }
}

#[tokio::test]
async fn refused_code_gives_only_the_oauth_error_code() {
    let idp = MockIdp::start().await;
    idp.set_discovery(&format!("{}/google", idp.base));
    let clock = clock();
    let federation = federation(&idp, &clock);
    let start = federation
        .begin(&google(), REDIRECT_URI, None)
        .await
        .unwrap();
    let err = federation
        .complete(&google(), &start.pending, "stolen-code")
        .await
        .unwrap_err();
    let FederationError::TokenRefused(code) = &err else {
        panic!("{err:?}");
    };
    assert_eq!(code.as_str(), "invalid_grant");
    assert!(!format!("{err} {err:?}").contains("secret detail"));
}

#[tokio::test]
async fn provider_without_pkce_s256_is_refused() {
    let idp = MockIdp::start().await;
    let issuer = format!("{}/realms/acme", idp.base);
    idp.set_discovery_doc(json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{}/authorize", idp.base),
        "token_endpoint": format!("{}/token", idp.base),
        "jwks_uri": format!("{}/jwks", idp.base),
        "code_challenge_methods_supported": ["plain"],
    }));
    let clock = clock();
    let federation = federation(&idp, &clock);
    assert_eq!(
        federation
            .begin(&generic(&issuer), REDIRECT_URI, None)
            .await
            .unwrap_err(),
        FederationError::PkceUnsupported
    );
}

#[tokio::test]
async fn discovery_is_cached_for_an_hour() {
    let idp = MockIdp::start().await;
    idp.set_discovery(&format!("{}/google", idp.base));
    let clock = clock();
    let federation = federation(&idp, &clock);
    let path = "/google/.well-known/openid-configuration";
    federation
        .begin(&google(), REDIRECT_URI, None)
        .await
        .unwrap();
    clock.advance(time::Duration::minutes(59));
    federation
        .begin(&google(), REDIRECT_URI, None)
        .await
        .unwrap();
    assert_eq!(idp.hits(path), 1);
    clock.advance(time::Duration::minutes(2));
    federation
        .begin(&google(), REDIRECT_URI, None)
        .await
        .unwrap();
    assert_eq!(idp.hits(path), 2);
}

#[test]
fn begin_and_complete_futures_are_send() {
    fn assert_send<T: Send>(_: &T) {}
    let federation = weldid_federation::Federation::new(
        weldid_federation::SafeHttpClient::new().unwrap(),
        std::sync::Arc::new(weldid_core::clock::SystemClock),
    );
    let provider = google();
    let begin = federation.begin(&provider, REDIRECT_URI, None);
    assert_send(&begin);
    let start = weldid_federation::PendingAuthorization {
        provider_id: "google".to_owned(),
        redirect_uri: REDIRECT_URI.to_owned(),
        nonce: "n".to_owned(),
        pkce_verifier: "v".repeat(43),
        response_mode: ResponseMode::Query,
    };
    let complete = federation.complete(&provider, &start, GOOD_CODE);
    assert_send(&complete);
}
