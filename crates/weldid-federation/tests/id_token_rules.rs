//! Rule 7: every check on an outside ID token, each with a token that fails
//! exactly that check (Zitadel GHSA-wxg7-w2v3-w38g: no `iat`;
//! GHSA-v77h-2w3m-94hx: no `exp`; GHSA-g5h5-m4hm-xjrr: no audience check).

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;

use common::*;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{Value, json};
use time::Duration;
use weldid_core::clock::FixedClock;
use weldid_federation::{
    Federation, FederationError, MICROSOFT_CONSUMERS_TENANT, MicrosoftTenant, ProviderConfig,
    ProviderKind, Secret,
};

const TENANT_A: &str = "72f988bf-86f1-41af-91ab-2d7cd011db47";
const TENANT_B: &str = "f8cdef31-a31e-4b4a-93e4-5f571e91255a";

/// A Google-like mock with one RSA key, ready for sign-ins.
struct Setup {
    idp: MockIdp,
    key: TestKey,
    clock: Arc<FixedClock>,
    federation: Federation,
    provider: ProviderConfig,
    issuer: String,
}

impl Setup {
    async fn google() -> Setup {
        let idp = MockIdp::start().await;
        let issuer = format!("{}/google", idp.base);
        idp.set_discovery(&issuer);
        let key = TestKey::rsa(0, "k1");
        idp.set_keys(&[&key]);
        let clock = clock();
        let federation = federation(&idp, &clock);
        Setup {
            idp,
            key,
            clock,
            federation,
            provider: google(),
            issuer,
        }
    }

    async fn microsoft(tenant: MicrosoftTenant) -> Setup {
        let idp = MockIdp::start().await;
        let discovery_issuer = match &tenant {
            MicrosoftTenant::Tenant(id) => format!("{}/{id}/v2.0", idp.base),
            _ => format!("{}/{{tenantid}}/v2.0", idp.base),
        };
        idp.set_discovery(&discovery_issuer);
        let key = TestKey::rsa(1, "m1");
        idp.set_keys(&[&key]);
        let clock = clock();
        let federation = federation(&idp, &clock);
        let provider = ProviderConfig {
            id: "microsoft".to_owned(),
            kind: ProviderKind::Microsoft { tenant },
            client_id: "6731de76-14a6-49ae-97bc-6eba6914391e".to_owned(),
            client_secret: Some(Secret::new(CLIENT_SECRET.to_owned())),
            scopes: Vec::new(),
        };
        Setup {
            issuer: idp.base.clone(),
            idp,
            key,
            clock,
            federation,
            provider,
        }
    }

    fn claims(&self, nonce: &str) -> Value {
        claims(
            &self.issuer,
            &self.provider.client_id,
            nonce,
            now(&self.clock),
        )
    }

    /// A sign-in whose token is `edit`ed claims, signed with the mock's key.
    async fn with_claims(
        &self,
        edit: impl FnOnce(&mut Value),
    ) -> Result<weldid_federation::FederatedIdentity, FederationError> {
        sign_in(&self.federation, &self.provider, &self.idp, |nonce| {
            let mut claims = self.claims(nonce);
            edit(&mut claims);
            self.key.sign(&claims)
        })
        .await
    }

    /// A sign-in whose token is built entirely by `token(claims)`.
    async fn with_token(
        &self,
        token: impl FnOnce(Value) -> String,
    ) -> Result<weldid_federation::FederatedIdentity, FederationError> {
        sign_in(&self.federation, &self.provider, &self.idp, |nonce| {
            token(self.claims(nonce))
        })
        .await
    }
}

fn microsoft_claims(base: &str, tid: &str, iss_tenant: &str) -> impl FnOnce(&mut Value) {
    let iss = format!("{base}/{iss_tenant}/v2.0");
    let tid = tid.to_owned();
    move |claims: &mut Value| {
        claims["iss"] = json!(iss);
        claims["tid"] = json!(tid);
    }
}

#[tokio::test]
async fn rule_07_valid_token_is_accepted() {
    let setup = Setup::google().await;
    assert!(setup.with_claims(|_| {}).await.is_ok());
}

#[tokio::test]
async fn rule_07_rejects_wrong_issuer() {
    let setup = Setup::google().await;
    for iss in [
        json!("https://evil.example"),
        json!(format!("{}/", setup.issuer)),
        json!(format!("{}/google/", setup.idp.base)),
        json!(setup.issuer.to_uppercase()),
        json!(""),
    ] {
        assert_eq!(
            setup
                .with_claims(|c| c["iss"] = iss.clone())
                .await
                .unwrap_err(),
            FederationError::IssuerMismatch,
            "{iss}"
        );
    }
}

#[tokio::test]
async fn rule_07_discovery_issuer_must_match_exactly() {
    let setup = Setup::google().await;
    setup.idp.set_discovery(&format!("{}/", setup.issuer));
    assert_eq!(
        setup
            .federation
            .begin(&setup.provider, REDIRECT_URI, None)
            .await
            .unwrap_err(),
        FederationError::DiscoveryIssuerMismatch
    );
}

#[tokio::test]
async fn rule_07_microsoft_issuer_must_name_the_tokens_tenant() {
    let setup = Setup::microsoft(MicrosoftTenant::Common).await;
    let base = setup.idp.base.clone();
    // The token says tenant A in `tid` but B in `iss`.
    assert_eq!(
        setup
            .with_claims(microsoft_claims(&base, TENANT_A, TENANT_B))
            .await
            .unwrap_err(),
        FederationError::IssuerMismatch
    );
    // The template itself is never a valid `iss`.
    assert_eq!(
        setup
            .with_claims(microsoft_claims(&base, TENANT_A, "{tenantid}"))
            .await
            .unwrap_err(),
        FederationError::IssuerMismatch
    );
    assert!(
        setup
            .with_claims(microsoft_claims(&base, TENANT_A, TENANT_A))
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn rule_07_microsoft_tid_must_be_present_and_a_guid() {
    let setup = Setup::microsoft(MicrosoftTenant::Common).await;
    let base = setup.idp.base.clone();
    let iss = format!("{base}/{TENANT_A}/v2.0");
    assert_eq!(
        setup
            .with_claims(|c| c["iss"] = json!(iss))
            .await
            .unwrap_err(),
        FederationError::MissingClaim("tid")
    );
    assert_eq!(
        setup
            .with_claims(microsoft_claims(&base, "../evil", "../evil"))
            .await
            .unwrap_err(),
        FederationError::InvalidClaim("tid")
    );
}

#[tokio::test]
async fn rule_07_microsoft_fixed_tenant_refuses_tid_mismatch() {
    let setup = Setup::microsoft(MicrosoftTenant::Tenant(TENANT_A.to_owned())).await;
    let base = setup.idp.base.clone();
    // A consistent token of another tenant: right shape, wrong tenant.
    assert_eq!(
        setup
            .with_claims(microsoft_claims(&base, TENANT_B, TENANT_B))
            .await
            .unwrap_err(),
        FederationError::TenantMismatch
    );
    assert!(
        setup
            .with_claims(microsoft_claims(&base, TENANT_A, TENANT_A))
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn rule_07_microsoft_organizations_refuses_personal_accounts() {
    let setup = Setup::microsoft(MicrosoftTenant::Organizations).await;
    let base = setup.idp.base.clone();
    assert_eq!(
        setup
            .with_claims(microsoft_claims(
                &base,
                MICROSOFT_CONSUMERS_TENANT,
                MICROSOFT_CONSUMERS_TENANT
            ))
            .await
            .unwrap_err(),
        FederationError::TenantMismatch
    );
}

#[tokio::test]
async fn rule_07_rejects_wrong_audience() {
    let setup = Setup::google().await;
    for aud in [
        json!("another-client"),
        json!(["another-client"]),
        json!(format!("{}x", setup.provider.client_id)),
    ] {
        assert_eq!(
            setup
                .with_claims(|c| c["aud"] = aud.clone())
                .await
                .unwrap_err(),
            FederationError::AudienceMismatch,
            "{aud}"
        );
    }
}

#[tokio::test]
async fn rule_07_rejects_azp_mismatch() {
    let setup = Setup::google().await;
    let client_id = setup.provider.client_id.clone();
    // Several audiences need azp = WeldID's client id.
    assert_eq!(
        setup
            .with_claims(|c| c["aud"] = json!([client_id.clone(), "other"]))
            .await
            .unwrap_err(),
        FederationError::AuthorizedPartyMismatch
    );
    assert_eq!(
        setup
            .with_claims(|c| {
                c["aud"] = json!([client_id.clone(), "other"]);
                c["azp"] = json!("other");
            })
            .await
            .unwrap_err(),
        FederationError::AuthorizedPartyMismatch
    );
    // A present azp is checked even with one audience.
    assert_eq!(
        setup
            .with_claims(|c| c["azp"] = json!("other"))
            .await
            .unwrap_err(),
        FederationError::AuthorizedPartyMismatch
    );
    assert!(
        setup
            .with_claims(|c| {
                c["aud"] = json!([client_id.clone(), "other"]);
                c["azp"] = json!(client_id.clone());
            })
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn rule_07_rejects_expired() {
    let setup = Setup::google().await;
    let now = now(&setup.clock);
    assert_eq!(
        setup
            .with_claims(|c| {
                c["iat"] = json!(now - 300);
                c["exp"] = json!(now - 61);
            })
            .await
            .unwrap_err(),
        FederationError::Expired
    );
}

#[tokio::test]
async fn rule_07_rejects_stale_iat() {
    let setup = Setup::google().await;
    let now = now(&setup.clock);
    // Still unexpired, but issued more than ten minutes ago: a replay.
    assert_eq!(
        setup
            .with_claims(|c| {
                c["iat"] = json!(now - 601);
                c["exp"] = json!(now + 3600);
            })
            .await
            .unwrap_err(),
        FederationError::IssuedTooLongAgo
    );
    assert!(
        setup
            .with_claims(|c| c["iat"] = json!(now - 599))
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn rule_07_rejects_iat_in_the_future() {
    let setup = Setup::google().await;
    let now = now(&setup.clock);
    assert_eq!(
        setup
            .with_claims(|c| {
                c["iat"] = json!(now + 300);
                c["exp"] = json!(now + 900);
            })
            .await
            .unwrap_err(),
        FederationError::IssuedInFuture
    );
}

#[tokio::test]
async fn rule_07_rejects_nbf_in_the_future() {
    let setup = Setup::google().await;
    let now = now(&setup.clock);
    assert_eq!(
        setup
            .with_claims(|c| c["nbf"] = json!(now + 300))
            .await
            .unwrap_err(),
        FederationError::NotYetValid
    );
}

#[tokio::test]
async fn rule_07_rejects_wrong_nonce() {
    let setup = Setup::google().await;
    for nonce in [json!("another-nonce"), json!("")] {
        assert_eq!(
            setup
                .with_claims(|c| c["nonce"] = nonce.clone())
                .await
                .unwrap_err(),
            FederationError::NonceMismatch,
            "{nonce}"
        );
    }
}

#[tokio::test]
async fn rule_07_missing_exp_iat_aud_or_nonce_is_refused() {
    let setup = Setup::google().await;
    for claim in ["iss", "sub", "aud", "exp", "iat", "nonce"] {
        assert_eq!(
            setup
                .with_claims(|c| {
                    c.as_object_mut().unwrap().remove(claim);
                })
                .await
                .unwrap_err(),
            FederationError::MissingClaim(claim),
            "{claim}"
        );
        assert_eq!(
            setup
                .with_claims(|c| c[claim] = Value::Null)
                .await
                .unwrap_err(),
            FederationError::MissingClaim(claim),
            "{claim}: null"
        );
    }
    for (claim, value) in [
        ("exp", json!("tomorrow")),
        ("iat", json!(true)),
        ("sub", json!(42)),
        ("sub", json!("")),
    ] {
        assert_eq!(
            setup
                .with_claims(|c| c[claim] = value.clone())
                .await
                .unwrap_err(),
            FederationError::InvalidClaim(claim),
            "{claim}: {value}"
        );
    }
}

#[tokio::test]
async fn rule_07_rejects_alg_none() {
    let setup = Setup::google().await;
    for alg in ["none", "None", "NONE"] {
        let result = setup
            .with_token(|claims| raw_token(&json!({"alg": alg, "kid": "k1"}), &claims, ""))
            .await;
        assert_eq!(
            result.unwrap_err(),
            FederationError::AlgorithmNotAllowed,
            "{alg}"
        );
    }
}

#[tokio::test]
async fn rule_07_rejects_hs256_signed_with_the_client_secret() {
    let setup = Setup::google().await;
    let result = setup
        .with_token(|claims| {
            let mut header = Header::new(Algorithm::HS256);
            header.kid = Some("k1".to_owned());
            jsonwebtoken::encode(
                &header,
                &claims,
                &EncodingKey::from_secret(CLIENT_SECRET.as_bytes()),
            )
            .unwrap()
        })
        .await;
    assert_eq!(result.unwrap_err(), FederationError::AlgorithmNotAllowed);
}

#[tokio::test]
async fn rule_07_rejects_other_asymmetric_algorithms() {
    let setup = Setup::google().await;
    for alg in [Algorithm::RS384, Algorithm::RS512, Algorithm::PS256] {
        let result = setup
            .with_token(|claims| {
                let mut header = Header::new(alg);
                header.kid = Some("k1".to_owned());
                let key = TestKey::rsa(0, "k1");
                // Same RSA key, another algorithm.
                key.sign_with(&header, &claims)
            })
            .await;
        assert_eq!(
            result.unwrap_err(),
            FederationError::AlgorithmNotAllowed,
            "{alg:?}"
        );
    }
}

#[tokio::test]
async fn rule_07_rejects_signature_from_another_key() {
    let setup = Setup::google().await;
    let attacker = TestKey::rsa(1, "attacker");
    // Claims the mock's kid, signed with the attacker's key.
    let result = setup
        .with_token(|claims| attacker.sign_as("k1", &claims))
        .await;
    assert_eq!(result.unwrap_err(), FederationError::BadSignature);
    // An ES256 token can't borrow an RSA key's kid either.
    let ec = TestKey::ec("k1");
    let result = setup.with_token(|claims| ec.sign(&claims)).await;
    assert_eq!(result.unwrap_err(), FederationError::UnknownSigningKey);
}

#[tokio::test]
async fn rule_07_rejects_tampered_claims() {
    let setup = Setup::google().await;
    let result = setup
        .with_token(|claims| {
            let token = setup.key.sign(&claims);
            let mut parts: Vec<String> = token.split('.').map(str::to_owned).collect();
            let mut forged = claims.clone();
            forged["sub"] = json!("victim");
            parts[1] = base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                forged.to_string(),
            );
            parts.join(".")
        })
        .await;
    assert_eq!(result.unwrap_err(), FederationError::BadSignature);
}

#[tokio::test]
async fn rule_07_unknown_kid_refetches_jwks_at_most_once_a_minute() {
    let setup = Setup::google().await;
    assert!(setup.with_claims(|_| {}).await.is_ok());
    assert_eq!(setup.idp.hits("/jwks"), 1);

    // The provider rotates to a new key. Within a minute of the last
    // fetch, a token with the unknown kid is refused without a fetch.
    let rotated = TestKey::rsa(2, "k2");
    setup.idp.set_keys(&[&rotated]);
    let result = setup.with_token(|claims| rotated.sign(&claims)).await;
    assert_eq!(result.unwrap_err(), FederationError::UnknownSigningKey);
    assert_eq!(setup.idp.hits("/jwks"), 1);

    // A minute later the key set is fetched again and the token accepted.
    setup.clock.advance(Duration::seconds(61));
    let result = setup.with_token(|claims| rotated.sign(&claims)).await;
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(setup.idp.hits("/jwks"), 2);

    // A made-up kid right after: refused, no fetch.
    let made_up = TestKey::rsa(0, "k3");
    let result = setup.with_token(|claims| made_up.sign(&claims)).await;
    assert_eq!(result.unwrap_err(), FederationError::UnknownSigningKey);
    assert_eq!(setup.idp.hits("/jwks"), 2);

    // The cached key keeps working without fetches.
    let result = setup.with_token(|claims| rotated.sign(&claims)).await;
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(setup.idp.hits("/jwks"), 2);
}

#[tokio::test]
async fn rule_07_key_set_is_fetched_again_after_an_hour() {
    let setup = Setup::google().await;
    assert!(setup.with_claims(|_| {}).await.is_ok());
    setup.clock.advance(Duration::minutes(61));
    // The key was removed: the old cached set is not used any more.
    setup.idp.set_keys(&[]);
    assert_eq!(
        setup.with_claims(|_| {}).await.unwrap_err(),
        FederationError::UnknownSigningKey
    );
    assert_eq!(setup.idp.hits("/jwks"), 2);
}

#[tokio::test]
async fn rule_07_symmetric_keys_in_the_jwks_are_never_used() {
    let setup = Setup::google().await;
    setup.idp.set_discovery(&setup.issuer);
    // The provider publishes an `oct` key: it must not verify anything.
    let mut state_keys = vec![setup.key.jwk.clone()];
    state_keys.push(json!({"kty": "oct", "kid": "h1", "alg": "HS256", "k": "c2VjcmV0"}));
    setup.idp.set_jwks(json!({ "keys": state_keys }));
    let result = setup
        .with_token(|claims| {
            let mut header = Header::new(Algorithm::HS256);
            header.kid = Some("h1".to_owned());
            jsonwebtoken::encode(&header, &claims, &EncodingKey::from_secret(b"secret")).unwrap()
        })
        .await;
    assert_eq!(result.unwrap_err(), FederationError::AlgorithmNotAllowed);
}
