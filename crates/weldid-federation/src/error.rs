//! The one error type of the crate.
//!
//! No variant carries a secret, a token, a code or text from an outside
//! response: messages are fixed strings, so an error can be logged as it is
//! and mapped to a public error page without leaking anything (rule 19).
//! The one value taken from outside, the OAuth `error` code of a refused
//! token request, is reduced to `[a-z_]` first ([`OAuthErrorCode`]).

/// Why a federated sign-in, or an outbound request for it, failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum FederationError {
    // Configuration and input.
    #[error("invalid provider configuration: {0}")]
    InvalidConfig(&'static str),
    #[error("invalid redirect URI")]
    InvalidRedirectUri,
    #[error("invalid authorization code")]
    InvalidCode,
    #[error("invalid pending authorization")]
    InvalidPending,
    /// The pending authorization was started for another provider (rule 6).
    #[error("the pending authorization belongs to another provider")]
    ProviderMismatch,

    // Outbound HTTP (rule 11).
    #[error("outbound HTTP client could not be built")]
    HttpClient,
    #[error("outbound URL refused: {0}")]
    UrlRefused(&'static str),
    /// The host is, or resolves to, an address WeldID never connects to
    /// (loopback, private, link-local, metadata, multicast, ...).
    #[error("outbound address refused")]
    AddressRefused,
    #[error("outbound request timed out")]
    Timeout,
    #[error("outbound connection failed")]
    Connect,
    #[error("outbound request failed")]
    Request,
    #[error("outbound response too large")]
    ResponseTooLarge,
    #[error("unexpected HTTP status {0}")]
    HttpStatus(u16),

    // Discovery, keys and the token endpoint.
    #[error("invalid discovery document: {0}")]
    InvalidDiscovery(&'static str),
    #[error("discovery issuer does not match the configured issuer")]
    DiscoveryIssuerMismatch,
    #[error("the provider does not support PKCE with S256")]
    PkceUnsupported,
    #[error("the provider supports no client authentication WeldID can use")]
    UnsupportedClientAuth,
    #[error("invalid JWKS document")]
    InvalidJwks,
    #[error("the Apple client secret could not be signed")]
    ClientSecret,
    #[error("token endpoint refused the request: {0}")]
    TokenRefused(OAuthErrorCode),
    #[error("invalid token response")]
    InvalidTokenResponse,

    // ID token validation (rule 7).
    #[error("malformed ID token")]
    MalformedIdToken,
    /// Anything but RS256 and ES256: `none`, HMAC, PS*, ...
    #[error("ID token algorithm not allowed")]
    AlgorithmNotAllowed,
    /// No key with the token's `kid` in the provider's JWKS, even after the
    /// refetch that is allowed once a minute.
    #[error("ID token signed with an unknown key")]
    UnknownSigningKey,
    #[error("ID token signature invalid")]
    BadSignature,
    #[error("ID token claim missing: {0}")]
    MissingClaim(&'static str),
    #[error("ID token claim invalid: {0}")]
    InvalidClaim(&'static str),
    #[error("ID token issuer mismatch")]
    IssuerMismatch,
    /// Microsoft: the token's `tid` is not a tenant this provider accepts.
    #[error("ID token tenant not accepted")]
    TenantMismatch,
    #[error("ID token audience mismatch")]
    AudienceMismatch,
    #[error("ID token authorized party mismatch")]
    AuthorizedPartyMismatch,
    #[error("ID token expired")]
    Expired,
    #[error("ID token not yet valid")]
    NotYetValid,
    #[error("ID token issued in the future")]
    IssuedInFuture,
    #[error("ID token issued too long ago")]
    IssuedTooLongAgo,
    #[error("ID token nonce mismatch")]
    NonceMismatch,
}

pub type Result<T, E = FederationError> = std::result::Result<T, E>;

/// The `error` member of a refused token request (RFC 6749 section 5.2),
/// kept only when it is 1 to 64 characters of `[a-z_]`, which every
/// registered code is; anything else becomes `unrecognized`. So the value
/// can be logged and matched (`invalid_grant`), and an outside server can't
/// put arbitrary text into WeldID's logs through it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthErrorCode(String);

impl OAuthErrorCode {
    pub(crate) fn sanitize(raw: Option<&str>) -> OAuthErrorCode {
        match raw {
            Some(code)
                if (1..=64).contains(&code.len())
                    && code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') =>
            {
                OAuthErrorCode(code.to_owned())
            }
            _ => OAuthErrorCode("unrecognized".to_owned()),
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for OAuthErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oauth_error_codes_are_reduced_to_a_safe_alphabet() {
        assert_eq!(
            OAuthErrorCode::sanitize(Some("invalid_grant")).as_str(),
            "invalid_grant"
        );
        for raw in [
            None,
            Some(""),
            Some("Invalid grant"),
            Some("x\nforged log line"),
            Some(&"a".repeat(65)),
        ] {
            assert_eq!(OAuthErrorCode::sanitize(raw).as_str(), "unrecognized");
        }
    }
}
