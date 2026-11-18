//! `saml::parse_idp_metadata` on arbitrary documents: never a panic, and
//! what it accepts holds the profile's limits.
#![no_main]

use libfuzzer_sys::fuzz_target;
use weldid_federation::saml::{MAX_CERTIFICATES, MAX_URI_BYTES, parse_idp_metadata};

fuzz_target!(|data: &[u8]| {
    let Ok(document) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(metadata) = parse_idp_metadata(document) {
        assert!(!metadata.entity_id.is_empty() && metadata.entity_id.len() <= MAX_URI_BYTES);
        assert!(!metadata.certificates.is_empty());
        assert!(metadata.certificates.len() <= MAX_CERTIFICATES);
        assert!(
            metadata.sso_url.starts_with("https://") || metadata.sso_url.starts_with("http://")
        );
    }
});
