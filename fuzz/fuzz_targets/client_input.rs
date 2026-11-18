//! What clients and people type, parsed by `weldid-core` (rules 9, 10, 13
//! and 15). The first byte picks one. Never a panic, and:
//!
//! - **client metadata** (an RFC 7591 registration request or a client ID
//!   metadata document): what is accepted names only https or loopback
//!   redirect URIs, never WeldID's own origin, at most ten, a one-line
//!   visible name, and only allowed scopes;
//! - **email addresses**: a parsed address parses again, in its normalised
//!   and in its display form, to the same key (one account per address);
//! - **SSO domains** and workspace references: a normalised domain is
//!   lowercase ASCII and normalises to itself.
#![no_main]

use libfuzzer_sys::fuzz_target;
use weldid_core::client_metadata::{self, MAX_REDIRECT_URIS, Source};
use weldid_core::email::NormalizedEmail;
use weldid_core::sso;

const OWN_ORIGIN: &str = "https://auth.example.com";
const DOCUMENT_URL: &str = "https://app.example.net/oauth/client.json";

fn check_metadata(metadata: &client_metadata::ClientMetadata, allowed: &[String]) {
    assert!(!metadata.redirect_uris.is_empty());
    assert!(metadata.redirect_uris.len() <= MAX_REDIRECT_URIS);
    for uri in &metadata.redirect_uris {
        let url = url::Url::parse(uri).expect("a URL");
        let loopback = url.scheme() == "http"
            && matches!(url.host_str(), Some("127.0.0.1" | "[::1]" | "localhost"));
        assert!(url.scheme() == "https" || loopback, "{uri}");
        let own = url::Url::parse(OWN_ORIGIN).expect("own origin").origin();
        assert_ne!(url.origin(), own, "{uri}");
        assert!(url.fragment().is_none(), "{uri}");
    }
    let name = &metadata.client_name;
    assert!(!name.is_empty() && name.chars().count() <= client_metadata::MAX_CLIENT_NAME_CHARS);
    assert!(
        !name
            .chars()
            .any(|c| c.is_control() || c == '\u{202e}' || c == '\u{200b}'),
        "{name:?}"
    );
    for scope in &metadata.scopes {
        assert!(allowed.contains(scope), "{scope}");
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 4 {
        0 | 1 => {
            let allowed: Vec<String> = ["openid", "profile", "email", "offline_access", "mcp"]
                .map(str::to_owned)
                .to_vec();
            let source = if mode % 4 == 0 {
                Source::Registration
            } else {
                Source::Document { url: DOCUMENT_URL }
            };
            if let Ok(metadata) = client_metadata::parse(rest, source, &allowed, Some(OWN_ORIGIN)) {
                check_metadata(&metadata, &allowed);
            }
        }
        2 => {
            let Ok(input) = std::str::from_utf8(rest) else {
                return;
            };
            if let Ok(email) = NormalizedEmail::parse(input) {
                assert!(email.normalized.len() <= NormalizedEmail::MAX_LENGTH);
                let again =
                    NormalizedEmail::parse(&email.normalized).expect("normalised re-parses");
                assert_eq!(again.normalized, email.normalized, "{input:?}");
                let display = NormalizedEmail::parse(&email.display).expect("display re-parses");
                assert_eq!(display.normalized, email.normalized, "{input:?}");
                assert!(email.domain().is_ascii());
            }
        }
        _ => {
            let Ok(input) = std::str::from_utf8(rest) else {
                return;
            };
            if let Ok(domain) = sso::normalize_domain(input) {
                assert!(
                    domain.is_ascii() && domain == domain.to_ascii_lowercase(),
                    "{domain}"
                );
                assert_eq!(
                    sso::normalize_domain(&domain).as_deref(),
                    Ok(domain.as_str())
                );
            }
            let _ = sso::clean_display_name(input);
            let _ = sso::is_valid_tenant_ref(input);
        }
    }
});
