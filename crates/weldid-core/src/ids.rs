//! Random, never-reused ids: `prefix_` + 26 Crockford base32 characters
//! (128 bits). Ids are not secrets; see ARCHITECTURE.md ("Ids").

use serde::{Deserialize, Serialize};

const CROCKFORD: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";

/// Generates `prefix_` + 26 base32 characters from 16 random bytes.
pub fn generate(prefix: &str) -> String {
    let bytes = crate::crypto::random_bytes::<16>();
    let mut value = u128::from_be_bytes(bytes);
    let mut out = String::with_capacity(prefix.len() + 27);
    let mut body = [b'0'; 26];
    for slot in body.iter_mut().rev() {
        // `value & 31` is always below 32.
        let index = usize::try_from(value & 31).unwrap_or(0);
        *slot = CROCKFORD[index];
        value >>= 5;
    }
    out.push_str(prefix);
    out.push('_');
    out.extend(body.iter().map(|&b| char::from(b)));
    out
}

/// True when `value` looks like an id with this prefix. Used to refuse
/// garbage before it reaches a query.
pub fn is_valid(prefix: &str, value: &str) -> bool {
    value
        .strip_prefix(prefix)
        .and_then(|rest| rest.strip_prefix('_'))
        .is_some_and(|body| body.len() == 26 && body.bytes().all(|b| CROCKFORD.contains(&b)))
}

macro_rules! id_type {
    ($name:ident, $prefix:literal) => {
        #[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            pub const PREFIX: &'static str = $prefix;

            pub fn generate() -> Self {
                Self(generate($prefix))
            }

            /// Accepts only a well-formed id with this type's prefix.
            pub fn parse(value: &str) -> Option<Self> {
                is_valid($prefix, value).then(|| Self(value.to_owned()))
            }

            /// Wraps a value read from the database without checking it.
            pub fn from_db(value: String) -> Self {
                Self(value)
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }

            pub fn into_string(self) -> String {
                self.0
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

id_type!(UserId, "usr");
id_type!(SessionId, "ses");
id_type!(AuthRequestId, "ar");
id_type!(FlowId, "flw");
id_type!(CodeId, "cod");
id_type!(RefreshTokenId, "rt");
id_type!(RefreshFamilyId, "rtf");
id_type!(KeyId, "key");
// Second factors (phase 2): an authenticator app, a passkey, one recovery
// code, and a passkey ceremony or authenticator-app setup in progress.
id_type!(TotpCredentialId, "otp");
id_type!(PasskeyId, "pk");
id_type!(RecoveryCodeId, "rc");
id_type!(CeremonyId, "cer");
// Phase 4: a client registered at runtime (RFC 7591; the id is its
// `client_id`) and what a person allowed a client (consent).
id_type!(RegisteredClientId, "dcr");
id_type!(GrantId, "grt");
// Phase 5: an enterprise SSO connection of a workspace, and one email domain
// it serves.
id_type!(SsoConnectionId, "ssc");
id_type!(SsoDomainId, "ssd");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_ids_parse_and_differ() {
        let a = UserId::generate();
        let b = UserId::generate();
        assert_ne!(a, b);
        assert_eq!(a.as_str().len(), 4 + 26);
        assert!(UserId::parse(a.as_str()).is_some());
        assert!(SessionId::parse(a.as_str()).is_none());
        assert!(UserId::parse("usr_short").is_none());
        assert!(UserId::parse("usr_IIIIIIIIIIIIIIIIIIIIIIIIII").is_none());
    }
}
