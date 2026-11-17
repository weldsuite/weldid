//! The `AuthnRequest` of an SP-initiated sign-in, over the HTTP-Redirect
//! binding: DEFLATE, base64, then the IdP's single sign-on URL with
//! `SAMLRequest` and `RelayState` (the sign-in's state). Unsigned: the
//! request asks, it proves nothing; the response is what is checked.

use std::io::Write;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use flate2::Compression;
use flate2::write::DeflateEncoder;
use time::OffsetDateTime;
use url::Url;

use super::{
    ASSERTION_NS, HTTP_POST_BINDING, PROTOCOL_NS, SamlError, SpConfig, escape, format_instant,
};

/// The longest `RelayState` the binding allows (SAML bindings 3.4.3).
pub const MAX_RELAY_STATE_BYTES: usize = 80;

/// A request to send the browser to.
#[derive(Debug, Clone)]
pub struct SamlRequest {
    /// The IdP's single sign-on URL with `SAMLRequest` and `RelayState`.
    pub url: Url,
    /// The request's `ID`: the response's `InResponseTo` must be exactly
    /// this. Kept on the server (in the sealed state row).
    pub request_id: String,
}

/// A request from `sp` to the IdP at `sso_url`. `request_id` comes from
/// the caller (128 random bits, an `NCName`); `relay_state` is the sign-in's
/// state, returned with the response.
pub fn authn_request(
    sp: &SpConfig<'_>,
    sso_url: &str,
    request_id: &str,
    relay_state: &str,
    now: OffsetDateTime,
) -> Result<SamlRequest, SamlError> {
    if !super::is_saml_id(request_id)
        || relay_state.is_empty()
        || relay_state.len() > MAX_RELAY_STATE_BYTES
    {
        return Err(SamlError::Profile("request id or relay state"));
    }
    let mut url = Url::parse(sso_url).map_err(|_| SamlError::Profile("single sign-on URL"))?;
    // No NameIDPolicy format and no Subject: the IdP uses its configured
    // NameID (Entra ID refuses a request that names a subject).
    let xml = format!(
        concat!(
            r#"<samlp:AuthnRequest xmlns:samlp="{protocol}" xmlns:saml="{assertion}" "#,
            r#"ID="{id}" Version="2.0" IssueInstant="{instant}" Destination="{destination}" "#,
            r#"AssertionConsumerServiceURL="{acs}" ProtocolBinding="{binding}">"#,
            "<saml:Issuer>{issuer}</saml:Issuer>",
            r#"<samlp:NameIDPolicy AllowCreate="true"/>"#,
            "</samlp:AuthnRequest>"
        ),
        protocol = PROTOCOL_NS,
        assertion = ASSERTION_NS,
        id = escape(request_id),
        instant = format_instant(now),
        destination = escape(sso_url),
        acs = escape(sp.acs_url),
        binding = HTTP_POST_BINDING,
        issuer = escape(sp.entity_id),
    );
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(xml.as_bytes())
        .map_err(|_| SamlError::Profile("deflate"))?;
    let deflated = encoder
        .finish()
        .map_err(|_| SamlError::Profile("deflate"))?;
    url.query_pairs_mut()
        .append_pair("SAMLRequest", &STANDARD.encode(deflated))
        .append_pair("RelayState", relay_state);
    Ok(SamlRequest {
        url,
        request_id: request_id.to_owned(),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::io::Read;

    use flate2::read::DeflateDecoder;

    use super::super::xml;
    use super::*;

    #[test]
    fn the_request_is_deflated_onto_the_sso_url_with_the_relay_state() {
        let now = time::macros::datetime!(2026-01-01 00:00:00 UTC);
        let request = authn_request(
            &SpConfig {
                entity_id: "https://auth.example.com/sso/ssc_1/saml/metadata",
                acs_url: "https://auth.example.com/sso/ssc_1/saml/acs",
            },
            "https://accounts.google.com/o/saml2/idp?idpid=C01",
            "_0123456789abcdef",
            "state-123",
            now,
        )
        .unwrap();
        let pairs: Vec<(String, String)> = request.url.query_pairs().into_owned().collect();
        assert_eq!(pairs[0], ("idpid".to_owned(), "C01".to_owned()));
        assert_eq!(pairs[2], ("RelayState".to_owned(), "state-123".to_owned()));
        let deflated = STANDARD.decode(&pairs[1].1).unwrap();
        let mut xml_text = String::new();
        DeflateDecoder::new(deflated.as_slice())
            .read_to_string(&mut xml_text)
            .unwrap();
        let root = xml::parse(&xml_text).unwrap();
        assert!(root.is(PROTOCOL_NS, "AuthnRequest"));
        assert_eq!(root.attr("ID"), Some("_0123456789abcdef"));
        assert_eq!(root.attr("IssueInstant"), Some("2026-01-01T00:00:00Z"));
        assert_eq!(
            root.attr("AssertionConsumerServiceURL"),
            Some("https://auth.example.com/sso/ssc_1/saml/acs")
        );
        assert_eq!(
            root.attr("Destination"),
            Some("https://accounts.google.com/o/saml2/idp?idpid=C01")
        );
        assert_eq!(
            root.children[0].trimmed_text(),
            "https://auth.example.com/sso/ssc_1/saml/metadata"
        );
    }

    #[test]
    fn a_bad_id_or_relay_state_is_refused() {
        let sp = SpConfig {
            entity_id: "e",
            acs_url: "https://a/acs",
        };
        let now = OffsetDateTime::UNIX_EPOCH;
        assert!(authn_request(&sp, "https://idp/sso", "1bad", "s", now).is_err());
        assert!(authn_request(&sp, "https://idp/sso", "_ok", "", now).is_err());
        assert!(authn_request(&sp, "https://idp/sso", "_ok", &"s".repeat(81), now).is_err());
    }
}
