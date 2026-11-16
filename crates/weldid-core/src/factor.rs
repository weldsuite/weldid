//! Factors a session can prove. See ARCHITECTURE.md ("Sessions and the
//! assessment").

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FactorKind {
    Password,
    EmailCode,
    Totp,
    /// A WebAuthn credential used with user verification.
    Passkey,
    RecoveryCode,
    /// Signed in through a social or enterprise identity provider.
    Federated,
}

impl FactorKind {
    /// RFC 8176 `amr` values (WeldID-specific where the registry has none).
    pub fn amr(self) -> &'static [&'static str] {
        match self {
            FactorKind::Password => &["pwd"],
            FactorKind::EmailCode => &["email"],
            FactorKind::Totp => &["otp"],
            FactorKind::Passkey => &["hwk", "user"],
            FactorKind::RecoveryCode => &["rcv"],
            FactorKind::Federated => &["fed"],
        }
    }

    /// A factor that counts as the second one when another kind was proven
    /// too.
    pub fn is_second_factor(self) -> bool {
        matches!(self, FactorKind::Totp | FactorKind::Passkey | FactorKind::RecoveryCode)
    }
}

/// One proven factor, as stored in `sessions.factors`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenFactor {
    pub kind: FactorKind,
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
}
