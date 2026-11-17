//! A SAML identity provider for tests (`testing` feature only): its own RSA
//! key and self-signed certificate, its metadata, and responses that are
//! valid for a given connection and request unless a test changes a part.
//! Signing goes through xmlsec (`samael`), like verification, so it isn't
//! available on Windows.
#![allow(
    clippy::missing_panics_doc,
    clippy::expect_used,
    clippy::format_collect,
    reason = "test helpers: a broken fixture should fail the test loudly"
)]

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use time::{Duration, OffsetDateTime};

use super::{
    ASSERTION_NS, DSIG_NS, HTTP_REDIRECT_BINDING, METADATA_NS, PROTOCOL_NS, SpConfig, escape,
    format_instant,
};

/// The success status.
pub const STATUS_SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
/// The email address `NameID` format.
pub const NAMEID_EMAIL: &str = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";
/// The persistent `NameID` format.
pub const NAMEID_PERSISTENT: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";
/// The transient `NameID` format.
pub const NAMEID_TRANSIENT: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient";
/// RSA with SHA-256 (the default of the fixtures).
pub const RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
/// RSA with SHA-1, which the profile refuses.
pub const RSA_SHA1: &str = "http://www.w3.org/2000/09/xmldsig#rsa-sha1";
/// SHA-256 digests.
pub const SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
/// SHA-1 digests, which the profile refuses.
pub const SHA1: &str = "http://www.w3.org/2000/09/xmldsig#sha1";
/// The enveloped-signature transform.
pub const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
/// Exclusive canonicalization.
pub const EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";

/// A test IdP.
pub struct TestIdp {
    pub entity_id: String,
    pub sso_url: String,
    /// PKCS#8 DER (signing goes through xmlsec, so not on Windows).
    #[cfg_attr(windows, allow(dead_code))]
    key: Vec<u8>,
    /// DER.
    pub certificate: Vec<u8>,
}

impl std::fmt::Debug for TestIdp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TestIdp")
            .field("entity_id", &self.entity_id)
            .finish_non_exhaustive()
    }
}

/// The signature algorithms of a fixture's signatures.
#[derive(Debug, Clone)]
pub struct Signing {
    pub signature_method: String,
    pub digest_method: String,
    /// The transforms of the reference, in order.
    pub transforms: Vec<String>,
}

impl Default for Signing {
    fn default() -> Signing {
        Signing {
            signature_method: RSA_SHA256.to_owned(),
            digest_method: SHA256.to_owned(),
            transforms: vec![ENVELOPED.to_owned(), EXC_C14N.to_owned()],
        }
    }
}

/// An assertion, part by part. `None` leaves an attribute out.
#[derive(Debug, Clone)]
pub struct TestAssertion {
    pub id: String,
    pub issuer: String,
    pub issue_instant: OffsetDateTime,
    pub name_id: String,
    pub name_id_format: Option<String>,
    pub recipient: Option<String>,
    pub in_response_to: Option<String>,
    pub confirmation_not_on_or_after: Option<OffsetDateTime>,
    pub not_before: Option<OffsetDateTime>,
    pub not_on_or_after: Option<OffsetDateTime>,
    /// One `AudienceRestriction` per entry, with these audiences.
    pub audience_restrictions: Vec<Vec<String>>,
    /// `(Name, values)`.
    pub attributes: Vec<(String, Vec<String>)>,
    /// Extra XML right after the subject (a test's injected element).
    pub extra: String,
    pub signed: bool,
}

/// A response with its assertion(s).
#[derive(Debug, Clone)]
pub struct TestResponse {
    pub id: String,
    pub issue_instant: OffsetDateTime,
    pub destination: Option<String>,
    pub in_response_to: Option<String>,
    pub issuer: Option<String>,
    pub status: String,
    pub assertions: Vec<TestAssertion>,
    pub signed: bool,
    pub signing: Signing,
}

fn unique_id() -> String {
    format!("_{}", weldid_core::crypto::new_token().replace('-', "x"))
}

impl TestResponse {
    /// A response that passes every rule for `sp` and `request_id` at
    /// `now`: the assertion signed, the response not (Entra ID's and Google
    /// Workspace's default), a persistent `NameID` and an email attribute.
    pub fn valid(
        idp_entity_id: &str,
        sp: &SpConfig<'_>,
        request_id: &str,
        email: &str,
        now: OffsetDateTime,
    ) -> TestResponse {
        TestResponse {
            id: unique_id(),
            issue_instant: now,
            destination: Some(sp.acs_url.to_owned()),
            in_response_to: Some(request_id.to_owned()),
            issuer: Some(idp_entity_id.to_owned()),
            status: STATUS_SUCCESS.to_owned(),
            assertions: vec![TestAssertion {
                id: unique_id(),
                issuer: idp_entity_id.to_owned(),
                issue_instant: now,
                name_id: format!("persistent-{}", email.replace('@', ".")),
                name_id_format: Some(NAMEID_PERSISTENT.to_owned()),
                recipient: Some(sp.acs_url.to_owned()),
                in_response_to: Some(request_id.to_owned()),
                confirmation_not_on_or_after: Some(now + Duration::minutes(5)),
                not_before: Some(now - Duration::minutes(1)),
                not_on_or_after: Some(now + Duration::minutes(10)),
                audience_restrictions: vec![vec![sp.entity_id.to_owned()]],
                attributes: vec![
                    ("email".to_owned(), vec![email.to_owned()]),
                    ("givenName".to_owned(), vec!["Ada".to_owned()]),
                    ("sn".to_owned(), vec!["Lovelace".to_owned()]),
                ],
                extra: String::new(),
                signed: true,
            }],
            signed: false,
            signing: Signing::default(),
        }
    }

    /// The (first) assertion, to change.
    pub fn assertion(&mut self) -> &mut TestAssertion {
        &mut self.assertions[0]
    }
}

/// The base64 a browser posts as `SAMLResponse`.
pub fn encode(xml: &str) -> String {
    STANDARD.encode(xml)
}

fn signature_template(id: &str, signing: &Signing, certificate: &[u8]) -> String {
    let transforms: String = signing
        .transforms
        .iter()
        .map(|algorithm| format!(r#"<ds:Transform Algorithm="{}"/>"#, escape(algorithm)))
        .collect();
    format!(
        concat!(
            r#"<ds:Signature xmlns:ds="{ds}"><ds:SignedInfo>"#,
            r#"<ds:CanonicalizationMethod Algorithm="{c14n}"/>"#,
            r#"<ds:SignatureMethod Algorithm="{method}"/>"#,
            r##"<ds:Reference URI="#{id}"><ds:Transforms>{transforms}</ds:Transforms>"##,
            r#"<ds:DigestMethod Algorithm="{digest}"/><ds:DigestValue></ds:DigestValue></ds:Reference>"#,
            "</ds:SignedInfo><ds:SignatureValue></ds:SignatureValue>",
            "<ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>",
            "</ds:Signature>"
        ),
        ds = DSIG_NS,
        c14n = EXC_C14N,
        method = escape(&signing.signature_method),
        id = escape(id),
        transforms = transforms,
        digest = escape(&signing.digest_method),
        cert = STANDARD.encode(certificate),
    )
}

fn attribute_xml(name: &str, values: &[String]) -> String {
    let values: String = values
        .iter()
        .map(|value| {
            format!(
                r#"<saml:AttributeValue xsi:type="xs:string">{}</saml:AttributeValue>"#,
                escape(value)
            )
        })
        .collect();
    format!(
        r#"<saml:Attribute Name="{}" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic">{values}</saml:Attribute>"#,
        escape(name)
    )
}

fn optional(name: &str, value: Option<&str>) -> String {
    value.map_or_else(String::new, |value| {
        format!(r#" {name}="{}""#, escape(value))
    })
}

fn optional_instant(name: &str, value: Option<OffsetDateTime>) -> String {
    optional(name, value.map(format_instant).as_deref())
}

impl TestAssertion {
    /// The assertion's XML, with a signature template when it is signed.
    pub fn xml(&self, signing: &Signing, certificate: &[u8]) -> String {
        let signature = if self.signed {
            signature_template(&self.id, signing, certificate)
        } else {
            String::new()
        };
        let restrictions: String = self
            .audience_restrictions
            .iter()
            .map(|audiences| {
                let audiences: String = audiences
                    .iter()
                    .map(|audience| format!("<saml:Audience>{}</saml:Audience>", escape(audience)))
                    .collect();
                format!("<saml:AudienceRestriction>{audiences}</saml:AudienceRestriction>")
            })
            .collect();
        let attributes: String = self
            .attributes
            .iter()
            .map(|(name, values)| attribute_xml(name, values))
            .collect();
        let attribute_statement = if attributes.is_empty() {
            String::new()
        } else {
            format!("<saml:AttributeStatement>{attributes}</saml:AttributeStatement>")
        };
        format!(
            concat!(
                r#"<saml:Assertion xmlns:saml="{saml}" xmlns:xs="http://www.w3.org/2001/XMLSchema" "#,
                r#"xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" ID="{id}" Version="2.0" IssueInstant="{issued}">"#,
                "<saml:Issuer>{issuer}</saml:Issuer>{signature}",
                "<saml:Subject><saml:NameID{format}>{name_id}</saml:NameID>",
                r#"<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">"#,
                "<saml:SubjectConfirmationData{in_response_to}{confirmation_until}{recipient}/>",
                "</saml:SubjectConfirmation></saml:Subject>{extra}",
                "<saml:Conditions{not_before}{not_on_or_after}>{restrictions}</saml:Conditions>",
                r#"<saml:AuthnStatement AuthnInstant="{issued}" SessionIndex="{id}"><saml:AuthnContext>"#,
                "<saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef>",
                "</saml:AuthnContext></saml:AuthnStatement>{attributes}</saml:Assertion>"
            ),
            saml = ASSERTION_NS,
            id = escape(&self.id),
            issued = format_instant(self.issue_instant),
            issuer = escape(&self.issuer),
            signature = signature,
            format = optional("Format", self.name_id_format.as_deref()),
            name_id = escape(&self.name_id),
            in_response_to = optional("InResponseTo", self.in_response_to.as_deref()),
            confirmation_until =
                optional_instant("NotOnOrAfter", self.confirmation_not_on_or_after),
            recipient = optional("Recipient", self.recipient.as_deref()),
            extra = self.extra,
            not_before = optional_instant("NotBefore", self.not_before),
            not_on_or_after = optional_instant("NotOnOrAfter", self.not_on_or_after),
            restrictions = restrictions,
            attributes = attribute_statement,
        )
    }
}

impl TestIdp {
    /// A new IdP: an RSA-2048 key and a self-signed certificate.
    pub fn new(entity_id: &str, sso_url: &str) -> TestIdp {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256).expect("RSA key");
        let params =
            rcgen::CertificateParams::new(vec!["idp.weldid.test".to_owned()]).expect("params");
        let certificate = params.self_signed(&key).expect("certificate");
        TestIdp {
            entity_id: entity_id.to_owned(),
            sso_url: sso_url.to_owned(),
            key: key.serialize_der(),
            certificate: certificate.der().to_vec(),
        }
    }

    /// Its metadata: the entity id, the certificate for signing, the
    /// HTTP-Redirect single sign-on service.
    pub fn metadata(&self) -> String {
        format!(
            concat!(
                r#"<?xml version="1.0" encoding="UTF-8"?>"#,
                r#"<md:EntityDescriptor xmlns:md="{md}" xmlns:ds="{ds}" entityID="{entity_id}">"#,
                r#"<md:IDPSSODescriptor WantAuthnRequestsSigned="false" protocolSupportEnumeration="{protocol}">"#,
                r#"<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>"#,
                "<md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:persistent</md:NameIDFormat>",
                r#"<md:SingleSignOnService Binding="{redirect}" Location="{sso}"/>"#,
                "</md:IDPSSODescriptor></md:EntityDescriptor>"
            ),
            md = METADATA_NS,
            ds = DSIG_NS,
            entity_id = escape(&self.entity_id),
            protocol = PROTOCOL_NS,
            cert = STANDARD.encode(&self.certificate),
            redirect = HTTP_REDIRECT_BINDING,
            sso = escape(&self.sso_url),
        )
    }

    /// Signs the first signature template of `xml` (document order) and
    /// returns the document without its XML declaration.
    #[cfg(not(windows))]
    pub fn sign(&self, xml: &str) -> String {
        use samael::crypto::{Crypto, CryptoProvider};
        let signed = Crypto::sign_xml(xml, &self.key).expect("xmlsec signs the fixture");
        strip_declaration(&signed)
    }

    /// The response's XML, each signature made (the assertions' first,
    /// then the response's, which covers them).
    #[cfg(not(windows))]
    pub fn response_xml(&self, response: &TestResponse) -> String {
        self.build(response, &|xml| self.sign(xml))
    }

    /// The response's XML with its signature templates left empty: for
    /// the rules the shape refuses before any signature is checked.
    pub fn response_xml_unsigned(&self, response: &TestResponse) -> String {
        self.build(response, &|xml| xml.to_owned())
    }

    fn build(&self, response: &TestResponse, sign: &dyn Fn(&str) -> String) -> String {
        let assertions: String = response
            .assertions
            .iter()
            .map(|assertion| {
                let xml = assertion.xml(&response.signing, &self.certificate);
                if assertion.signed { sign(&xml) } else { xml }
            })
            .collect();
        let issuer = response
            .issuer
            .as_deref()
            .map_or_else(String::new, |issuer| {
                format!("<saml:Issuer>{}</saml:Issuer>", escape(issuer))
            });
        let signature = if response.signed {
            signature_template(&response.id, &response.signing, &self.certificate)
        } else {
            String::new()
        };
        let xml = format!(
            concat!(
                r#"<samlp:Response xmlns:samlp="{samlp}" xmlns:saml="{saml}" ID="{id}" Version="2.0" "#,
                r#"IssueInstant="{issued}"{destination}{in_response_to}>{issuer}{signature}"#,
                r#"<samlp:Status><samlp:StatusCode Value="{status}"/></samlp:Status>{assertions}</samlp:Response>"#
            ),
            samlp = PROTOCOL_NS,
            saml = ASSERTION_NS,
            id = escape(&response.id),
            issued = format_instant(response.issue_instant),
            destination = optional("Destination", response.destination.as_deref()),
            in_response_to = optional("InResponseTo", response.in_response_to.as_deref()),
            issuer = issuer,
            signature = signature,
            status = escape(&response.status),
            assertions = assertions,
        );
        if response.signed { sign(&xml) } else { xml }
    }

    /// The response as a browser posts it (base64).
    #[cfg(not(windows))]
    pub fn response(&self, response: &TestResponse) -> String {
        encode(&self.response_xml(response))
    }
}

/// `xml` without a leading `<?xml …?>` declaration.
pub fn strip_declaration(xml: &str) -> String {
    let trimmed = xml.trim_start();
    match trimmed.strip_prefix("<?xml") {
        Some(rest) => rest
            .split_once("?>")
            .map_or(trimmed, |(_, after)| after)
            .trim()
            .to_owned(),
        None => trimmed.trim_end().to_owned(),
    }
}
