//! SAML 2.0: WeldID as a service provider (SP) of a workspace's identity
//! provider (enterprise SSO, phase 5b). Web browser SSO only: an
//! SP-initiated `AuthnRequest` over the HTTP-Redirect binding, and a
//! `Response` over HTTP-POST at the connection's assertion consumer service
//! (ACS). Rule 7 of `docs/rules.md`.
//!
//! # The strict profile
//!
//! [`verify_response`] accepts a response only when all of this holds, and
//! says which rule failed otherwise ([`SamlError`]):
//!
//! - **Shape** (on the document as received, before any signature check):
//!   a `samlp:Response` with exactly one `saml:Assertion` in the whole
//!   document, as its direct child; no `EncryptedAssertion`, `Advice`,
//!   `Extensions`, `EncryptedID` or any element the profile doesn't name; no
//!   DTD, comment, processing instruction or CDATA (see [`xml`]); no
//!   `xml:id`, and `ID` only on the response and the assertion.
//! - **Signatures**: the assertion carries its own enveloped signature (a
//!   signature on the response alone is not enough); the response may carry
//!   one too. Each signs exactly one reference, `#` + its parent's `ID`,
//!   with the enveloped-signature and exclusive canonicalization transforms
//!   only (no `XPath`, no XSLT), RSA or ECDSA with SHA-256, -384 or -512.
//!   Every signature in the document must verify against the connection's
//!   certificates (xmlsec through `samael`; the key is never taken from the
//!   document's `KeyInfo`), and everything after this point is read from
//!   what the signatures cover, nothing else (`samael`'s reduction to signed
//!   content, which defeats signature wrapping).
//! - **Binding to the sign-in**: `Destination` (response) and `Recipient`
//!   (bearer confirmation) are exactly the connection's ACS URL; the
//!   audience is exactly the connection's SP entity id, in every
//!   `AudienceRestriction`; `InResponseTo` (response and confirmation) is
//!   exactly the `ID` of the request this sign-in sent, so an unsolicited
//!   (IdP-initiated) response is refused; the issuer is exactly the
//!   connection's IdP entity id.
//! - **Time**, on the server's clock with [`CLOCK_SKEW_SECONDS`]: issued at
//!   most [`MAX_RESPONSE_AGE_SECONDS`] ago and not in the future; within the
//!   assertion's `NotBefore`/`NotOnOrAfter`, which must be there, and the
//!   confirmation's `NotOnOrAfter`, which must be there too.
//! - **Subject**: a `NameID` that isn't transient (it links the person).
//!
//! The replay cache is the server's: [`SamlIdentity::assertion_id`] is used
//! once per connection, until [`SamlIdentity::replay_until`] (after which
//! the assertion fails the time rules anyway).

mod metadata;
mod request;
mod response;
mod signature;
mod xml;

#[cfg(feature = "testing")]
pub mod testing;

use time::OffsetDateTime;

pub use metadata::{
    IdpMetadata, MAX_CERTIFICATES, MAX_URI_BYTES, MetadataError, parse_idp_metadata, sp_metadata,
};
pub use request::{MAX_RELAY_STATE_BYTES, SamlRequest, authn_request};
pub use response::verify_response;

pub use crate::id_token::CLOCK_SKEW_SECONDS;

/// Whether this build verifies SAML signatures (xmlsec1 doesn't build on
/// Windows). Without it, [`verify_response`] answers
/// [`SamlError::Unavailable`] and no SAML sign-in succeeds.
pub const AVAILABLE: bool = cfg!(not(windows));

/// The most seconds between a response's `IssueInstant` and its arrival.
pub const MAX_RESPONSE_AGE_SECONDS: i64 = 300;

/// The most bytes of the `SAMLResponse` form value (base64).
pub const MAX_ENCODED_RESPONSE_BYTES: usize = 360 * 1024;

/// The most bytes of an IdP's metadata (the XML reader's limit).
pub const MAX_METADATA_BYTES: usize = xml::MAX_DOCUMENT_BYTES;

/// SAML 2.0 protocol (`samlp`).
pub const PROTOCOL_NS: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
/// SAML 2.0 assertions (`saml`).
pub const ASSERTION_NS: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
/// SAML 2.0 metadata (`md`).
pub const METADATA_NS: &str = "urn:oasis:names:tc:SAML:2.0:metadata";
/// XML signatures (`ds`).
pub const DSIG_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
/// The HTTP-Redirect binding (WeldID's requests).
pub const HTTP_REDIRECT_BINDING: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
/// The HTTP-POST binding (the IdP's responses).
pub const HTTP_POST_BINDING: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";

/// WeldID's side of one connection: its entity id (also where its metadata
/// is) and its ACS URL, both from `public_url` and the connection id.
#[derive(Debug, Clone, Copy)]
pub struct SpConfig<'a> {
    pub entity_id: &'a str,
    pub acs_url: &'a str,
}

/// The connection's identity provider: its entity id and the certificates
/// (DER) whose keys may sign its assertions.
#[derive(Debug, Clone, Copy)]
pub struct IdpConfig<'a> {
    pub entity_id: &'a str,
    pub certificates: &'a [Vec<u8>],
}

/// What a response must match: the connection, the request this sign-in
/// sent, and now.
#[derive(Debug, Clone, Copy)]
pub struct Expected<'a> {
    pub sp: SpConfig<'a>,
    pub idp: IdpConfig<'a>,
    pub request_id: &'a str,
    pub now: OffsetDateTime,
}

/// A verified assertion: who signed in, read only from signed content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SamlIdentity {
    /// The IdP's entity id (the assertion's issuer).
    pub issuer: String,
    /// The `NameID`: the IdP's id of the person, which links them.
    pub subject: String,
    pub name_id_format: Option<String>,
    /// From an email attribute, or the `NameID` when its format is the
    /// email address. Never verified by SAML itself: the connection decides
    /// whether its IdP's emails are trusted.
    pub email: Option<String>,
    pub name: Option<String>,
    pub given_name: Option<String>,
    pub family_name: Option<String>,
    /// The assertion's `ID`, for the replay cache.
    pub assertion_id: String,
    /// Until when the assertion could still pass the time rules: how long
    /// the replay cache keeps its id.
    pub replay_until: OffsetDateTime,
}

/// Why a SAML response was refused. The message is for operators' logs;
/// people see a generic error page.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SamlError {
    #[error("this build can't verify SAML signatures")]
    Unavailable,
    #[error("SAMLResponse is not base64 of UTF-8 within the size limit")]
    Encoding,
    #[error("SAML response is not acceptable XML: {0}")]
    Xml(&'static str),
    #[error("SAML response breaks the profile: {0}")]
    Profile(&'static str),
    #[error("SAML response must hold exactly one assertion")]
    AssertionCount,
    #[error("SAML response is encrypted or holds encrypted parts, which the profile refuses")]
    Encrypted,
    #[error("SAML assertion is not signed itself")]
    UnsignedAssertion,
    #[error("SAML signature uses an algorithm or transform the profile refuses")]
    Algorithm,
    #[error("SAML signature does not verify with the connection's certificates")]
    Signature,
    #[error("the identity provider answered {0}")]
    Status(String),
    #[error("SAML issuer is not the connection's identity provider")]
    Issuer,
    #[error("SAML audience is not this connection")]
    Audience,
    #[error("SAML Destination is not this connection's ACS URL")]
    Destination,
    #[error("SAML Recipient is not this connection's ACS URL")]
    Recipient,
    #[error("SAML InResponseTo is not this sign-in's request")]
    InResponseTo,
    #[error("SAML assertion has expired")]
    Expired,
    #[error("SAML assertion is not valid yet")]
    NotYetValid,
    #[error("SAML response was issued too long ago or in the future")]
    IssueInstant,
    #[error("SAML subject has no usable NameID")]
    Subject,
}

impl SamlError {
    /// A short reason for the audit log.
    pub fn reason(&self) -> &'static str {
        match self {
            SamlError::Unavailable => "saml_unavailable",
            SamlError::Encoding | SamlError::Xml(_) => "saml_malformed",
            SamlError::Profile(_) | SamlError::AssertionCount | SamlError::Encrypted => {
                "saml_profile"
            }
            SamlError::UnsignedAssertion | SamlError::Algorithm | SamlError::Signature => {
                "saml_signature"
            }
            SamlError::Status(_) => "saml_status",
            SamlError::Issuer
            | SamlError::Audience
            | SamlError::Destination
            | SamlError::Recipient
            | SamlError::InResponseTo => "saml_not_for_us",
            SamlError::Expired | SamlError::NotYetValid | SamlError::IssueInstant => "saml_time",
            SamlError::Subject => "saml_subject",
        }
    }
}

/// A SAML request id or an `ID` value: an `NCName` of letters, digits, `-`,
/// `_` and `.`, starting with a letter or `_`, at most 256 bytes.
pub(crate) fn is_saml_id(value: &str) -> bool {
    let mut chars = value.chars();
    value.len() <= 256
        && chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// SAML's `xs:dateTime` in UTC (`…Z`), fractions of a second allowed.
pub(crate) fn parse_instant(value: &str) -> Option<OffsetDateTime> {
    if !value.ends_with('Z') {
        return None;
    }
    OffsetDateTime::parse(value, &time::format_description::well_known::Rfc3339).ok()
}

/// `now` as SAML writes it: UTC, whole seconds.
pub(crate) fn format_instant(now: OffsetDateTime) -> String {
    let now = now.to_offset(time::UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    )
}

/// Escapes text for an XML attribute value or element content.
pub(crate) fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn saml_ids_are_ncnames() {
        assert!(is_saml_id("_abc-1.2"));
        assert!(is_saml_id("id-123"));
        assert!(!is_saml_id("1abc"));
        assert!(!is_saml_id("-abc"));
        assert!(!is_saml_id(""));
        assert!(!is_saml_id("a b"));
        assert!(!is_saml_id(&format!("_{}", "a".repeat(256))));
    }

    #[test]
    fn instants_are_utc_with_z() {
        let at = time::macros::datetime!(2026-01-01 00:00:05.250 UTC);
        assert_eq!(format_instant(at), "2026-01-01T00:00:05Z");
        assert_eq!(parse_instant("2026-01-01T00:00:05.250Z"), Some(at));
        assert_eq!(parse_instant("2026-01-01T00:00:05+00:00"), None);
        assert_eq!(parse_instant("2026-01-01T00:00:05"), None);
    }
}
