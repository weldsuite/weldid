//! Errors. See ARCHITECTURE.md.

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid configuration: {0}")]
    Config(String),
    #[error("crypto failure")]
    Crypto,
}

pub type Result<T, E = Error> = std::result::Result<T, E>;
