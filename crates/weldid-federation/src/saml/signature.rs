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
