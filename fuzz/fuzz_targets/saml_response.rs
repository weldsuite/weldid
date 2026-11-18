//! `saml::verify_response` on arbitrary documents (rule 7): it never
//! panics, and it never accepts one. The IdP's key is made here and never
//! leaves the process, so a document the fuzzer writes can't carry a valid
//! signature: an accepted response would be a forgery.
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use weldid_federation::saml::testing::{TestIdp, encode};
use weldid_federation::saml::{Expected, IdpConfig, SpConfig, verify_response};

const ENTITY: &str = "https://idp.example.com/saml";

fn idp() -> &'static TestIdp {
    static IDP: OnceLock<TestIdp> = OnceLock::new();
    IDP.get_or_init(|| TestIdp::new(ENTITY, "https://idp.example.com/sso"))
}

fuzz_target!(|data: &[u8]| {
    let Ok(document) = std::str::from_utf8(data) else {
        return;
    };
    let certificates = vec![idp().certificate.clone()];
    let result = verify_response(
        &encode(document),
        &Expected {
            sp: SpConfig {
                entity_id: "https://auth.example.com/sso/ssc_fuzz/saml/metadata",
                acs_url: "https://auth.example.com/sso/ssc_fuzz/saml/acs",
            },
            idp: IdpConfig {
                entity_id: ENTITY,
                certificates: &certificates,
            },
            request_id: "_fuzz",
            now: time::macros::datetime!(2026-01-01 00:00:00 UTC),
        },
    );
    assert!(
        result.is_err(),
        "accepted a response nobody signed: {result:?}"
    );
});
