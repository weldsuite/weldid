//! One-time codes (sign-in, email verification, password reset): numeric,
//! short-lived, attempt-limited, stored as HMAC-SHA-256 under a key derived
//! from the master key ([`CodeHasher`]), and compared in constant time. See
//! ARCHITECTURE.md ("Flows").

use std::sync::Arc;

use unicode_normalization::UnicodeNormalization as _;
use zeroize::Zeroizing;

use crate::crypto::{MasterKey, constant_time_eq, hmac_sha256, random_bytes};
use crate::ids::FlowId;

/// Digits in a code sent by email.
pub const CODE_LENGTH: usize = 6;

/// `len` uniformly random decimal digits from the system CSPRNG.
///
/// Uses rejection sampling: a random byte is used only when it is below 250
/// (the largest multiple of 10 that fits), so every digit is exactly equally
/// likely. Taking `byte % 10` of every byte would make 0-5 slightly more
/// likely than 6-9 and shrink the space an attacker has to search.
pub fn generate_numeric(len: usize) -> String {
    let mut out = String::with_capacity(len);
    while out.len() < len {
        for byte in random_bytes::<32>() {
            if out.len() == len {
                break;
            }
            if let Some(digit) = digit_from_byte(byte) {
                out.push(digit);
            }
        }
    }
    out
}

/// The digit for a random byte, or `None` when the byte must be rejected.
fn digit_from_byte(byte: u8) -> Option<char> {
    (byte < 250).then(|| char::from(b'0' + byte % 10))
}

/// What the user typed, reduced to the code: NFKC (so full-width digits from
/// some keyboards become ASCII), then without whitespace or dashes (people
/// copy `123 456` or `123-456`).
pub fn normalize_input(input: &str) -> String {
    input
        .nfkc()
        .filter(|c| !c.is_whitespace() && !is_dash(*c))
        .collect()
}

fn is_dash(c: char) -> bool {
    matches!(
        c,
        '-' | '\u{2010}'..='\u{2015}' | '\u{2212}' | '\u{fe58}' | '\u{fe63}' | '\u{ff0d}'
    )
}

/// Hashes one-time codes for storage: HMAC-SHA-256 under a key derived from
/// the master key ([`CodeHasher::LABEL`]), over `flow id + ":" + normalised
/// code`.
///
/// A plain SHA-256 of a 6-digit code is no protection: a database dump
/// gives every live code after a million hashes. Under a key that lives
/// outside the database, the stored value is useless without it, and binding
/// the flow id means a value copied into another flow's row never matches.
/// What stops guessing online is the 10-minute lifetime, the 5-attempt limit
/// and the binding to one flow and session.
///
/// Cloning is cheap and shares the key, which is wiped on drop and never
/// printed.
#[derive(Clone)]
pub struct CodeHasher {
    key: Arc<Zeroizing<[u8; 32]>>,
}

impl CodeHasher {
    /// The label of the key derived for codes ([`MasterKey::derive`]).
    pub const LABEL: &'static str = "weldid:codes:v1";

    pub fn new(master_key: &MasterKey) -> CodeHasher {
        CodeHasher {
            key: Arc::new(master_key.derive(Self::LABEL)),
        }
    }

    /// What the database stores for `code` of `flow_id`, and the candidate
    /// hash a check compares: the input is normalised first
    /// ([`normalize_input`]), so pass what the person typed.
    pub fn hash(&self, flow_id: &FlowId, code: &str) -> Vec<u8> {
        let normalized = Zeroizing::new(normalize_input(code));
        let mut message = Zeroizing::new(Vec::with_capacity(
            flow_id.as_str().len() + 1 + normalized.len(),
        ));
        message.extend_from_slice(flow_id.as_str().as_bytes());
        message.push(b':');
        message.extend_from_slice(normalized.as_bytes());
        hmac_sha256(self.key.as_slice(), &message).to_vec()
    }

    /// True when `input` (as typed) is the code of `flow_id` whose hash is
    /// `stored_hash`. Empty input never matches. Compared in constant time.
    pub fn verify(&self, flow_id: &FlowId, input: &str, stored_hash: &[u8]) -> bool {
        if normalize_input(input).is_empty() {
            return false;
        }
        constant_time_eq(&self.hash(flow_id, input), stored_hash)
    }
}

impl std::fmt::Debug for CodeHasher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CodeHasher(HMAC-SHA-256, <key redacted>)")
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn generates_the_requested_number_of_digits() {
        for len in [0, 1, 6, 8, 64, 100] {
            let code = generate_numeric(len);
            assert_eq!(code.len(), len);
            assert!(code.bytes().all(|b| b.is_ascii_digit()));
        }
    }

    #[test]
    fn every_digit_comes_from_the_same_number_of_bytes() {
        let mut counts = [0u32; 10];
        for byte in 0..=u8::MAX {
            if let Some(digit) = digit_from_byte(byte) {
                counts[usize::from(u8::try_from(digit).unwrap() - b'0')] += 1;
            }
        }
        assert_eq!(counts, [25; 10]);
    }

    #[test]
    fn digits_are_uniform() {
        let mut counts = [0u32; 10];
        for byte in generate_numeric(1_000_000).bytes() {
            counts[usize::from(byte - b'0')] += 1;
        }
        // Expected 100 000 each (standard deviation about 300). A generator
        // with modulo bias (every byte % 10) would put 0-5 near 101 600 and
        // 6-9 near 97 700, outside this band.
        for (digit, count) in counts.iter().enumerate() {
            assert!((98_600..=101_400).contains(count), "digit {digit}: {count}");
        }
    }

    #[test]
    fn codes_differ() {
        let codes: std::collections::HashSet<_> =
            (0..50).map(|_| generate_numeric(CODE_LENGTH)).collect();
        assert!(codes.len() > 45);
    }

    #[test]
    fn normalizes_what_people_type() {
        assert_eq!(normalize_input("123 456"), "123456");
        assert_eq!(normalize_input(" 123-456\n"), "123456");
        assert_eq!(normalize_input("123\u{2013}456"), "123456");
        assert_eq!(normalize_input("\u{ff11}\u{ff12}\u{ff13}456"), "123456");
        assert_eq!(normalize_input("12a456"), "12a456");
    }

    fn hasher() -> CodeHasher {
        CodeHasher::new(&MasterKey::from_bytes([9; 32]))
    }

    #[test]
    fn verifies_codes() {
        let hasher = hasher();
        let flow = FlowId::generate();
        let code = generate_numeric(CODE_LENGTH);
        let stored = hasher.hash(&flow, &code);
        assert_eq!(stored.len(), 32);
        assert!(hasher.verify(&flow, &code, &stored));
        assert!(hasher.verify(&flow, &format!("{} {}", &code[..3], &code[3..]), &stored));
        assert!(!hasher.verify(&flow, "", &stored));
        assert!(!hasher.verify(&flow, " - ", &stored));
        assert!(!hasher.verify(&flow, &code[..5], &stored));
        let other = if code == "000000" { "000001" } else { "000000" };
        assert!(!hasher.verify(&flow, other, &stored));
        assert!(!hasher.verify(&flow, &code, &[]));
        assert!(!hasher.verify(&flow, &code, &stored[..31]));
    }

    #[test]
    fn hashes_are_keyed_and_bound_to_the_flow() {
        let hasher = hasher();
        let flow = FlowId::generate();
        let stored = hasher.hash(&flow, "123456");
        // Not a plain SHA-256 of the code: a dump can't be reversed without
        // the master key.
        assert_ne!(stored, crate::crypto::sha256(b"123456").to_vec());
        // Another flow's row, or another master key, never matches.
        assert!(!hasher.verify(&FlowId::generate(), "123456", &stored));
        let other_key = CodeHasher::new(&MasterKey::from_bytes([10; 32]));
        assert!(!other_key.verify(&flow, "123456", &stored));
        // Clones share the key.
        assert!(hasher.clone().verify(&flow, "123 456", &stored));
        assert!(format!("{hasher:?}").contains("redacted"));
    }
}
