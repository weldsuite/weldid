//! XML signatures, through `samael` on xmlsec1: every signature of the
//! document must verify with one of the connection's certificates, in the
//! profile's algorithms, and the result is the document reduced to what the
//! signatures cover (`ReduceMode::ValidateAndMarkNoAncestors`).
//!
//! The key comes from the connection's certificates only: xmlsec is given
//! that key, so a certificate in the document's `KeyInfo` is never used.
//! Certificate validity dates are not checked (as in every SAML deployment:
//! the IdP's metadata names the key, the certificate only carries it).
//!
//! Not on Windows, where xmlsec1 doesn't build: there every response is
//! refused with [`SamlError::Unavailable`].

use super::SamlError;

/// Refuses a response that libxml2 doesn't read as the document the
/// profile checked, before xmlsec sees it.
///
/// samael parses with libxml2's recovery on (and its network access), so
/// libxml2 reads on past errors that the profile's reader (quick-xml)
/// refuses or reads differently: what xmlsec then verifies, and the
/// references it fetches, would be a document the profile never checked.
/// So libxml2 must read the document strictly, without recovery or network
/// access, and find the same root: a `samlp:Response`.
#[cfg(not(windows))]
pub(crate) fn libxml2_reads_the_response(document: &str) -> Result<(), SamlError> {
    use libxml::parser::{Parser, ParserOptions};

    let options = ParserOptions {
        recover: false,
        no_net: true,
        no_error: true,
        no_warning: true,
        ..ParserOptions::default()
    };
    // A panic inside the library on hostile input is a refusal, not a
    // crashed worker.
    let root = std::panic::catch_unwind(|| {
        let parsed = Parser::default()
            .parse_string_with_options(document, options)
            .ok()?;
        let root = parsed.get_root_element()?;
        let namespace = root.get_namespace()?.get_href();
        Some((namespace, root.get_name()))
    });
    match root {
        Ok(Some((namespace, name))) if namespace == super::PROTOCOL_NS && name == "Response" => {
            Ok(())
        }
        _ => Err(SamlError::Xml(
            "libxml2 doesn't read it as the same response",
        )),
    }
}

/// Windows has no libxml2 here; [`reduce_to_signed`] refuses every response.
#[cfg(windows)]
pub(crate) fn libxml2_reads_the_response(_document: &str) -> Result<(), SamlError> {
    Ok(())
}

/// The document reduced to its signed content.
#[cfg(not(windows))]
pub(crate) fn reduce_to_signed(
    document: &str,
    certificates: &[Vec<u8>],
) -> Result<String, SamlError> {
    use samael::crypto::{
        AllowedSignatureAlgorithm, CertificateDer, Crypto, CryptoProvider, ReduceMode,
    };

    const ALLOWED: [AllowedSignatureAlgorithm; 6] = [
        AllowedSignatureAlgorithm::RsaSha256,
        AllowedSignatureAlgorithm::RsaSha384,
        AllowedSignatureAlgorithm::RsaSha512,
        AllowedSignatureAlgorithm::EcdsaSha256,
        AllowedSignatureAlgorithm::EcdsaSha384,
        AllowedSignatureAlgorithm::EcdsaSha512,
    ];
    if certificates.is_empty() {
        return Err(SamlError::Signature);
    }
    let certificates: Vec<CertificateDer> = certificates
        .iter()
        .map(|der| CertificateDer::from(der.clone()))
        .collect();
    // A panic inside the library on hostile input is a refusal, not a
    // crashed worker.
    let reduced = std::panic::catch_unwind(|| {
        Crypto::reduce_xml_to_signed_with_allowed_algorithms(
            document,
            &certificates,
            ReduceMode::ValidateAndMarkNoAncestors,
            Some(&ALLOWED),
        )
    });
    match reduced {
        Ok(Ok(reduced)) => Ok(reduced),
        Ok(Err(_)) | Err(_) => Err(SamlError::Signature),
    }
}

#[cfg(windows)]
pub(crate) fn reduce_to_signed(
    _document: &str,
    _certificates: &[Vec<u8>],
) -> Result<String, SamlError> {
    Err(SamlError::Unavailable)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::super::response::SIGNATURE_METHODS;

    /// The profile's list and the one xmlsec enforces name the same
    /// algorithms.
    #[cfg(not(windows))]
    #[test]
    fn xmlsec_allows_exactly_the_profiles_algorithms() {
        use samael::crypto::AllowedSignatureAlgorithm as A;
        let xmlsec: Vec<&str> = [
            A::RsaSha256,
            A::RsaSha384,
            A::RsaSha512,
            A::EcdsaSha256,
            A::EcdsaSha384,
            A::EcdsaSha512,
        ]
        .iter()
        .map(A::signature_uri)
        .collect();
        assert_eq!(xmlsec, SIGNATURE_METHODS);
    }

    /// libxml2 must read the response strictly as the profile did: these
    /// are documents its recovery would read as something else.
    #[cfg(not(windows))]
    #[test]
    fn libxml2_reads_only_a_well_formed_response() {
        use super::libxml2_reads_the_response as reads;
        const NS: &str = r#"xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol""#;
        assert_eq!(
            reads(&format!(
                r#"<?xml version="1.0"?><samlp:Response {NS} ID="_r"/>"#
            )),
            Ok(())
        );
        for bad in [
            // The declaration ended by a bare `>`: recovery reads `<r>`.
            format!(r#"<?xml version="1.0"><r/>?><samlp:Response {NS}/>"#),
            // Content after the root: recovery drops it.
            format!(r#"<samlp:Response {NS}/><r/>"#),
            // A `<` in an attribute value: recovery parses it as markup.
            format!(r#"<samlp:Response {NS} ID="a<r/>"/>"#),
            // Another root, or no namespace.
            r#"<Response xmlns="urn:x"/>"#.to_owned(),
            "<Response/>".to_owned(),
            "<samlp:Response/>".to_owned(),
            String::new(),
        ] {
            assert!(reads(&bad).is_err(), "{bad}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_builds_refuse_every_response() {
        assert_eq!(
            super::reduce_to_signed("<a/>", &[vec![1]]),
            Err(super::SamlError::Unavailable)
        );
        assert_eq!(SIGNATURE_METHODS.len(), 6);
    }
}
