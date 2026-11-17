//! SAML metadata: reading an identity provider's (what a workspace admin
//! uploads, or the URL they give), and writing WeldID's own for each
//! connection (what they register at the IdP).
//!
//! An IdP's metadata is trusted as the admin's statement, over https when
//! fetched: its own signature, if any, is not checked. What WeldID takes
//! from it: the entity id, the signing certificates, and the single sign-on
//! URL of the HTTP-Redirect binding.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use url::Url;

use super::xml::{self, Element};
use super::{
    DSIG_NS, HTTP_POST_BINDING, HTTP_REDIRECT_BINDING, METADATA_NS, PROTOCOL_NS, SpConfig, escape,
};

/// The most signing certificates kept from one IdP (rollover needs two).
pub const MAX_CERTIFICATES: usize = 5;
/// The longest entity id or URL taken.
pub const MAX_URI_BYTES: usize = 1024;
/// The largest certificate taken (DER).
const MAX_CERTIFICATE_BYTES: usize = 16 * 1024;

/// What WeldID keeps of an IdP's metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdpMetadata {
    pub entity_id: String,
    /// The `SingleSignOnService` of the HTTP-Redirect binding (https).
    pub sso_url: String,
    /// Signing certificates, DER, in the metadata's order, without repeats.
    pub certificates: Vec<Vec<u8>>,
}

/// Why metadata was refused, for the admin who gave it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MetadataError {
    #[error("The metadata is not acceptable XML ({0}).")]
    Xml(&'static str),
    #[error("The metadata describes no SAML 2.0 identity provider.")]
    NotIdp,
    #[error("The metadata describes more than one identity provider.")]
    SeveralIdps,
    #[error("The identity provider's entityID is missing or not a URI of at most 1024 characters.")]
    EntityId,
    #[error("The metadata has no signing certificate.")]
    NoCertificate,
    #[error("A signing certificate is not base64 DER.")]
    BadCertificate,
    #[error("The metadata has more than 5 signing certificates.")]
    TooManyCertificates,
    #[error("The identity provider has no single sign-on service for the HTTP-Redirect binding.")]
    NoRedirectBinding,
    #[error("The single sign-on URL must be an https URL without credentials or fragment.")]
    SsoUrl,
    #[error("The identity provider requires signed requests, which WeldID doesn't send.")]
    SignedRequestsRequired,
}

impl MetadataError {
    /// The message for the admin, without the XML detail.
    pub fn message(&self) -> &'static str {
        match self {
            MetadataError::Xml(_) => {
                "The metadata is not acceptable XML (no DTD, comments or processing instructions; at most 256 KiB)."
            }
            MetadataError::NotIdp => "The metadata describes no SAML 2.0 identity provider.",
            MetadataError::SeveralIdps => "The metadata describes more than one identity provider.",
            MetadataError::EntityId => {
                "The identity provider's entityID is missing or not a URI of at most 1024 characters."
            }
            MetadataError::NoCertificate => "The metadata has no signing certificate.",
            MetadataError::BadCertificate => "A signing certificate is not base64 DER.",
            MetadataError::TooManyCertificates => {
                "The metadata has more than 5 signing certificates."
            }
            MetadataError::NoRedirectBinding => {
                "The identity provider has no single sign-on service for the HTTP-Redirect binding."
            }
            MetadataError::SsoUrl => {
                "The single sign-on URL must be an https URL without credentials or fragment."
            }
            MetadataError::SignedRequestsRequired => {
                "The identity provider requires signed requests, which WeldID doesn't send."
            }
        }
    }
}

fn is_uri(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_URI_BYTES
        && !value.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// An https URL without credentials or fragment (http on a loopback host
/// for local test IdPs; the outbound client and browsers decide the rest).
fn sso_url(value: &str) -> Result<String, MetadataError> {
    let url = Url::parse(value.trim()).map_err(|_| MetadataError::SsoUrl)?;
    let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    let scheme_ok = url.scheme() == "https" || (url.scheme() == "http" && loopback);
    if !scheme_ok
        || value.len() > MAX_URI_BYTES
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.host_str().is_none()
    {
        return Err(MetadataError::SsoUrl);
    }
    Ok(url.to_string())
}

/// The `EntityDescriptor` with an IdP role: the root, or the only one of an
/// `EntitiesDescriptor`.
fn idp_entity(root: &Element) -> Result<&Element, MetadataError> {
    let has_idp = |entity: &Element| {
        entity
            .children_named(METADATA_NS, "IDPSSODescriptor")
            .next()
            .is_some()
    };
    if root.is(METADATA_NS, "EntityDescriptor") {
        return if has_idp(root) {
            Ok(root)
        } else {
            Err(MetadataError::NotIdp)
        };
    }
    if root.is(METADATA_NS, "EntitiesDescriptor") {
        let mut idps = root
            .children_named(METADATA_NS, "EntityDescriptor")
            .filter(|entity| has_idp(entity));
        return match (idps.next(), idps.next()) {
            (Some(entity), None) => Ok(entity),
            (Some(_), Some(_)) => Err(MetadataError::SeveralIdps),
            (None, _) => Err(MetadataError::NotIdp),
        };
    }
    Err(MetadataError::NotIdp)
}

/// The certificates of `KeyDescriptor`s for signing (or without a use).
fn signing_certificates(descriptor: &Element) -> Result<Vec<Vec<u8>>, MetadataError> {
    let mut certificates: Vec<Vec<u8>> = Vec::new();
    for key in descriptor.children_named(METADATA_NS, "KeyDescriptor") {
        if key.attr("use").is_some_and(|key_use| key_use != "signing") {
            continue;
        }
        let texts = key
            .children_named(DSIG_NS, "KeyInfo")
            .flat_map(|info| info.children_named(DSIG_NS, "X509Data"))
            .flat_map(|data| data.children_named(DSIG_NS, "X509Certificate"));
        for text in texts {
            let compact: String = text
                .text
                .chars()
                .filter(|c| !c.is_ascii_whitespace())
                .collect();
            let der = STANDARD
                .decode(compact)
                .map_err(|_| MetadataError::BadCertificate)?;
            // DER of a certificate: a SEQUENCE.
            if der.len() < 64 || der.len() > MAX_CERTIFICATE_BYTES || der[0] != 0x30 {
                return Err(MetadataError::BadCertificate);
            }
            if !certificates.contains(&der) {
                certificates.push(der);
            }
        }
    }
    if certificates.is_empty() {
        return Err(MetadataError::NoCertificate);
    }
    if certificates.len() > MAX_CERTIFICATES {
        return Err(MetadataError::TooManyCertificates);
    }
    Ok(certificates)
}

/// Reads an IdP's metadata.
pub fn parse_idp_metadata(xml: &str) -> Result<IdpMetadata, MetadataError> {
    let root = xml::parse(xml.trim_start_matches('\u{feff}'))
        .map_err(|problem| MetadataError::Xml(problem.as_str()))?;
    let entity = idp_entity(&root)?;
    let entity_id = entity
        .attr("entityID")
        .map(str::trim)
        .filter(|id| is_uri(id))
        .ok_or(MetadataError::EntityId)?
        .to_owned();
    let mut descriptors = entity
        .children_named(METADATA_NS, "IDPSSODescriptor")
        .filter(|descriptor| {
            descriptor
                .attr("protocolSupportEnumeration")
                .is_some_and(|protocols| protocols.split_whitespace().any(|p| p == PROTOCOL_NS))
        });
    let descriptor = match (descriptors.next(), descriptors.next()) {
        (Some(descriptor), None) => descriptor,
        (Some(_), Some(_)) => return Err(MetadataError::SeveralIdps),
        (None, _) => return Err(MetadataError::NotIdp),
    };
    if descriptor.attr("WantAuthnRequestsSigned") == Some("true")
        || descriptor.attr("WantAuthnRequestsSigned") == Some("1")
    {
        return Err(MetadataError::SignedRequestsRequired);
    }
    let certificates = signing_certificates(descriptor)?;
    let location = descriptor
        .children_named(METADATA_NS, "SingleSignOnService")
        .find(|service| service.attr("Binding") == Some(HTTP_REDIRECT_BINDING))
        .and_then(|service| service.attr("Location"))
        .ok_or(MetadataError::NoRedirectBinding)?;
    Ok(IdpMetadata {
        entity_id,
        sso_url: sso_url(location)?,
        certificates,
    })
}

/// WeldID's metadata for one connection: its entity id, its ACS (HTTP-POST),
/// that it wants assertions signed and doesn't sign its requests, and the
/// name id formats it prefers (an email address, else a persistent id).
pub fn sp_metadata(sp: &SpConfig<'_>) -> String {
    format!(
        concat!(
            r#"<?xml version="1.0" encoding="UTF-8"?>"#,
            "\n",
            r#"<md:EntityDescriptor xmlns:md="{md}" entityID="{entity_id}">"#,
            "\n  ",
            r#"<md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" protocolSupportEnumeration="{protocol}">"#,
            "\n    ",
            "<md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>",
            "\n    ",
            "<md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:persistent</md:NameIDFormat>",
            "\n    ",
            r#"<md:AssertionConsumerService Binding="{post}" Location="{acs}" index="0" isDefault="true"/>"#,
            "\n  ",
            "</md:SPSSODescriptor>",
            "\n",
            "</md:EntityDescriptor>",
            "\n"
        ),
        md = METADATA_NS,
        entity_id = escape(sp.entity_id),
        protocol = PROTOCOL_NS,
        post = HTTP_POST_BINDING,
        acs = escape(sp.acs_url),
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const CERT: &str = "MIIBszCCAVmgAwIBAgIUTmV2ZXIgYSByZWFsIGNlcnRpZmljYXRlMAoGCCqGSM49BAMCMBIxEDAOBgNVBAMMB3Rlc3QtaWRwMB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEwMTAwMDAwMFowEjEQMA4GA1UEAwwHdGVzdC1pZHA=";

    fn metadata(descriptor_attrs: &str, keys: &str, services: &str) -> String {
        format!(
            r#"<?xml version="1.0"?>
<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sts.windows.net/tenant/">
  <RoleDescriptor xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="fed:Other" protocolSupportEnumeration="http://docs.oasis-open.org/wsfed/federation/200706"/>
  <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" {descriptor_attrs}>
    {keys}
    {services}
  </IDPSSODescriptor>
</EntityDescriptor>"#
        )
    }

    fn key(key_use: &str, cert: &str) -> String {
        format!(
            r#"<KeyDescriptor {key_use}><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>{cert}</X509Certificate></X509Data></KeyInfo></KeyDescriptor>"#
        )
    }

    const REDIRECT: &str = r#"<SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://login.example.com/saml2?idpid=1"/>"#;
    const POST: &str = r#"<SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://login.example.com/saml2/post"/>"#;

    #[test]
    fn reads_entra_shaped_metadata() {
        let xml = metadata(
            "",
            &format!(
                "{}{}",
                key(r#"use="signing""#, CERT),
                key(r#"use="encryption""#, "AAAA")
            ),
            &format!("{POST}{REDIRECT}"),
        );
        let parsed = parse_idp_metadata(&xml).unwrap();
        assert_eq!(parsed.entity_id, "https://sts.windows.net/tenant/");
        assert_eq!(parsed.sso_url, "https://login.example.com/saml2?idpid=1");
        assert_eq!(parsed.certificates.len(), 1);
    }

    #[test]
    fn reads_prefixed_metadata_inside_entities_descriptor() {
        let xml = format!(
            r#"<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><md:EntityDescriptor entityID="https://accounts.google.com/o/saml2?idpid=C01"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" WantAuthnRequestsSigned="false"><md:KeyDescriptor><ds:KeyInfo><ds:X509Data><ds:X509Certificate>
{CERT}
</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://accounts.google.com/o/saml2/idp?idpid=C01"/></md:IDPSSODescriptor></md:EntityDescriptor></md:EntitiesDescriptor>"#
        );
        let parsed = parse_idp_metadata(&xml).unwrap();
        assert_eq!(
            parsed.entity_id,
            "https://accounts.google.com/o/saml2?idpid=C01"
        );
        assert_eq!(parsed.certificates.len(), 1);
    }

    #[test]
    fn refuses_metadata_it_cant_use() {
        let signing = key(r#"use="signing""#, CERT);
        assert_eq!(
            parse_idp_metadata(&metadata("", &signing, POST)),
            Err(MetadataError::NoRedirectBinding)
        );
        assert_eq!(
            parse_idp_metadata(&metadata("", &key(r#"use="encryption""#, CERT), REDIRECT)),
            Err(MetadataError::NoCertificate)
        );
        assert_eq!(
            parse_idp_metadata(&metadata("", &key("", "not base64!"), REDIRECT)),
            Err(MetadataError::BadCertificate)
        );
        assert_eq!(
            parse_idp_metadata(&metadata(
                r#"WantAuthnRequestsSigned="true""#,
                &signing,
                REDIRECT
            )),
            Err(MetadataError::SignedRequestsRequired)
        );
        assert_eq!(
            parse_idp_metadata(&metadata(
                "",
                &signing,
                r#"<SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="http://login.example.com/saml2"/>"#
            )),
            Err(MetadataError::SsoUrl)
        );
        assert_eq!(
            parse_idp_metadata(
                r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="x"><SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/></EntityDescriptor>"#
            ),
            Err(MetadataError::NotIdp)
        );
        assert!(matches!(
            parse_idp_metadata("<!DOCTYPE x><x/>"),
            Err(MetadataError::Xml(_))
        ));
    }

    #[test]
    fn sp_metadata_names_the_entity_and_acs_escaped() {
        let xml = sp_metadata(&SpConfig {
            entity_id: "https://auth.example.com/sso/ssc_1/saml/metadata",
            acs_url: "https://auth.example.com/sso/ssc_1/saml/acs?a=1&b=2",
        });
        let root = xml::parse(&xml).unwrap();
        assert!(root.is(METADATA_NS, "EntityDescriptor"));
        assert_eq!(
            root.attr("entityID"),
            Some("https://auth.example.com/sso/ssc_1/saml/metadata")
        );
        let descriptor = &root.children[0];
        assert_eq!(descriptor.attr("WantAssertionsSigned"), Some("true"));
        let acs = descriptor
            .children_named(METADATA_NS, "AssertionConsumerService")
            .next()
            .unwrap();
        assert_eq!(
            acs.attr("Location"),
            Some("https://auth.example.com/sso/ssc_1/saml/acs?a=1&b=2")
        );
        assert_eq!(acs.attr("Binding"), Some(HTTP_POST_BINDING));
    }
}
