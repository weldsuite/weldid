//! Rule 11 through the public API: what the production client refuses before
//! a connection, and what even the test client (which allows loopback, for
//! the mock) refuses: redirects, oversized bodies, internal endpoints in a
//! discovery document.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;

use common::*;
use serde_json::json;
use url::Url;
use weldid_federation::{Federation, FederationError, SafeHttpClient, WellKnownOrigins};

#[tokio::test]
async fn rule_11_production_client_refuses_the_mock() {
    let idp = MockIdp::start().await;
    let client = SafeHttpClient::new().unwrap();
    // Plain http is refused before anything else.
    let url = Url::parse(&format!("{}/jwks", idp.base)).unwrap();
    assert!(matches!(
        client.get(&url).await,
        Err(FederationError::UrlRefused(_))
    ));
    // https to the same loopback address is refused before connecting.
    let url = Url::parse(&format!("{}/jwks", idp.base.replace("http:", "https:"))).unwrap();
    assert_eq!(
        client.get(&url).await.unwrap_err(),
        FederationError::AddressRefused
    );
    assert_eq!(idp.hits("/jwks"), 0);
}

#[tokio::test]
async fn rule_11_production_federation_never_reaches_an_internal_issuer() {
    let idp = MockIdp::start().await;
    idp.set_discovery(&format!("{}/google", idp.base));
    let federation = Federation::new(
        SafeHttpClient::new().unwrap(),
        Arc::new(weldid_core::clock::SystemClock),
    )
    .with_origins(WellKnownOrigins {
        google: format!("{}/google", idp.base.replace("http:", "https:")),
        microsoft: idp.base.clone(),
        apple: idp.base.clone(),
    });
    assert_eq!(
        federation
            .begin(&google(), REDIRECT_URI, None)
            .await
            .unwrap_err(),
        FederationError::AddressRefused
    );
    let generic = generic("https://localhost/realms/acme");
    assert_eq!(
        federation
            .begin(&generic, REDIRECT_URI, None)
            .await
            .unwrap_err(),
        FederationError::AddressRefused,
        "a name that resolves to loopback"
    );
    assert_eq!(idp.hits("/google/.well-known/openid-configuration"), 0);
}

#[tokio::test]
async fn rule_11_redirect_to_internal_address_is_not_followed() {
    let idp = MockIdp::start().await;
    let client = SafeHttpClient::insecure_for_tests().unwrap();
    let url = Url::parse(&format!("{}/redirect", idp.base)).unwrap();
    let response = client.get(&url).await.unwrap();
    assert_eq!(response.status, 302);
    assert_eq!(idp.hits("/internal-secret"), 0);
}

#[tokio::test]
async fn rule_11_token_endpoint_that_redirects_gets_no_code() {
    let idp = MockIdp::start().await;
    // The token endpoint answers 302: the code is not sent anywhere else.
    idp.set_discovery_doc(json!({
        "issuer": format!("{}/google", idp.base),
        "authorization_endpoint": format!("{}/authorize", idp.base),
        "token_endpoint": format!("{}/redirect", idp.base),
        "jwks_uri": format!("{}/jwks", idp.base),
    }));
    let clock = clock();
    let federation = federation(&idp, &clock);
    let start = federation
        .begin(&google(), REDIRECT_URI, None)
        .await
        .unwrap();
    assert_eq!(
        federation
            .complete(&google(), &start.pending, GOOD_CODE)
            .await
            .unwrap_err(),
        FederationError::HttpStatus(302)
    );
    assert_eq!(idp.hits("/internal-secret"), 0);
}

#[tokio::test]
async fn rule_11_response_body_is_capped_at_one_mebibyte() {
    let idp = MockIdp::start().await;
    let client = SafeHttpClient::insecure_for_tests().unwrap();
    let url = Url::parse(&format!("{}/big", idp.base)).unwrap();
    assert_eq!(
        client.get(&url).await.unwrap_err(),
        FederationError::ResponseTooLarge
    );
}

#[tokio::test]
async fn rule_11_discovery_endpoints_pointing_inside_are_refused() {
    let idp = MockIdp::start().await;
    let issuer = format!("{}/google", idp.base);
    let clock = clock();
    for (field, value) in [
        ("jwks_uri", "https://169.254.169.254/latest/meta-data/"),
        ("token_endpoint", "https://10.0.0.5/token"),
        ("token_endpoint", "https://[::ffff:192.168.1.1]/token"),
        ("authorization_endpoint", "https://[fd00::1]/authorize"),
    ] {
        let mut doc = json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{}/authorize", idp.base),
            "token_endpoint": format!("{}/token", idp.base),
            "jwks_uri": format!("{}/jwks", idp.base),
        });
        doc[field] = json!(value);
        idp.set_discovery_doc(doc);
        let federation = federation(&idp, &clock);
        assert_eq!(
            federation
                .begin(&google(), REDIRECT_URI, None)
                .await
                .unwrap_err(),
            FederationError::AddressRefused,
            "{field} = {value}"
        );
    }
    for (field, value) in [
        ("authorization_endpoint", "javascript:alert(1)"),
        ("token_endpoint", "file:///etc/passwd"),
        ("jwks_uri", "not a url"),
    ] {
        let mut doc = json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{}/authorize", idp.base),
            "token_endpoint": format!("{}/token", idp.base),
            "jwks_uri": format!("{}/jwks", idp.base),
        });
        doc[field] = json!(value);
        idp.set_discovery_doc(doc);
        let federation = federation(&idp, &clock);
        let err = federation
            .begin(&google(), REDIRECT_URI, None)
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                FederationError::UrlRefused(_) | FederationError::InvalidDiscovery(_)
            ),
            "{field} = {value}: {err:?}"
        );
    }
}
