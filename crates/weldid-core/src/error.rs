//! Errors. See ARCHITECTURE.md.
//!
//! No variant carries a secret: messages name what was wrong (a variable,
//! a field), never the value, so an error can be logged or shown by
//! `weldid check-config` without leaking anything.

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid configuration: {0}")]
    Config(String),
    /// Sealing or opening failed: wrong key, wrong AAD, or tampered or
    /// truncated data. Deliberately one opaque variant, so callers can't
    /// tell those apart (and neither can anyone reading their responses).
    #[error("crypto failure")]
    Crypto,
    #[error("invalid master key: expected 32 random bytes, base64-encoded")]
    InvalidMasterKey,
    #[error("password hashing failed")]
    PasswordHash,
}

pub type Result<T, E = Error> = std::result::Result<T, E>;
