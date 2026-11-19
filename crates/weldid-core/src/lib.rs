//! The domain core of the OIDC provider: ids, issuers, configuration,
//! crypto helpers, passwords, one-time codes, factors and the sign-in
//! assessment, letter avatars.
//! See ARCHITECTURE.md.

pub mod assessment;
pub mod avatar;
pub mod client_metadata;
pub mod clock;
pub mod codes;
pub mod config;
pub mod crypto;
pub mod email;
pub mod error;
pub mod factor;
pub mod ids;
pub mod issuer;
pub mod locale;
pub mod password;
pub mod recovery;
pub mod social;
pub mod sso;
pub mod totp;

pub use error::{Error, Result};
pub use issuer::Issuer;
