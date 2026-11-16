//! Recovery codes: the way back in when the authenticator app or passkeys
//! are lost. A set is [`SET_SIZE`] codes of the form `xxxxx-xxxxx` from an
//! alphabet without look-alike characters (no `0`/`o`, `1`/`l`/`i`, `u`).
//! Each works once. They are shown to the person once and stored only as
//! [`RecoveryCodeHasher`] hashes. See ARCHITECTURE.md ("Second factors").
//!
//! Ten characters from 30 symbols carry 49 bits: far beyond what the
//! sign-in rate limits (10 attempts per account per 15 minutes) let anyone
//! guess, while short enough to type from paper.

use std::sync::Arc;

use unicode_normalization::UnicodeNormalization as _;
use zeroize::Zeroizing;

use crate::crypto::{MasterKey, constant_time_eq, hmac_sha256, random_bytes};
use crate::ids::UserId;

/// Codes in one set.
pub const SET_SIZE: usize = 10;
/// Characters of a code, without the dash.
pub const CODE_CHARS: usize = 10;
/// The alphabet: digits and lowercase letters without `0 1 i l o u`.
pub const ALPHABET: &[u8; 30] = b"23456789abcdefghjkmnpqrstvwxyz";

/// A fresh set of [`SET_SIZE`] distinct codes, formatted `xxxxx-xxxxx`.
pub fn generate_set() -> Vec<Zeroizing<String>> {
    let mut codes: Vec<Zeroizing<String>> = Vec::with_capacity(SET_SIZE);
    while codes.len() < SET_SIZE {
        let code = generate_code();
        if !codes.iter().any(|existing| **existing == *code) {
            codes.push(code);
        }
    }
    codes
}

/// One code, `xxxxx-xxxxx`, every character uniformly random.
fn generate_code() -> Zeroizing<String> {
    let mut chars = Zeroizing::new(String::with_capacity(CODE_CHARS + 1));
    while chars.len() < CODE_CHARS + 1 {
        for byte in random_bytes::<32>() {
            if chars.len() == CODE_CHARS + 1 {
                break;
            }
            if let Some(c) = char_from_byte(byte) {
                if chars.len() == CODE_CHARS / 2 {
                    chars.push('-');
                }
                chars.push(c);
            }
        }
    }
    chars
}

/// The character for a random byte, or `None` when the byte must be
/// rejected: only bytes below 240 (the largest multiple of 30 that fits)
/// are used, so every character is equally likely.
fn char_from_byte(byte: u8) -> Option<char> {
    (byte < 240).then(|| char::from(ALPHABET[usize::from(byte % 30)]))
}

/// What the person typed, reduced to the code: NFKC, lowercase, without
/// whitespace or dashes. Case, spaces and dashes are forgiven; nothing
/// else is guessed.
pub fn normalize_input(input: &str) -> Zeroizing<String> {
    Zeroizing::new(
        input
            .nfkc()
            .filter(|c| !c.is_whitespace() && !matches!(c, '-' | '\u{2010}'..='\u{2015}'))
            .flat_map(char::to_lowercase)
            .collect(),
    )
}

/// True when `input` could be a recovery code at all (the right length and
/// alphabet). Anything else is refused before a hash or a database lookup.
pub fn looks_like_a_code(input: &str) -> bool {
    let code = normalize_input(input);
    code.len() == CODE_CHARS && code.bytes().all(|b| ALPHABET.contains(&b))
}

/// Hashes recovery codes for storage: HMAC-SHA-256 under a key derived from
/// the master key ([`RecoveryCodeHasher::LABEL`]), over
/// `user id + ":" + normalised code`. Like one-time codes
/// ([`crate::codes::CodeHasher`]), a dump without the master key reveals
/// nothing, and a hash copied to another user never matches.
#[derive(Clone)]
pub struct RecoveryCodeHasher {
    key: Arc<Zeroizing<[u8; 32]>>,
}

impl RecoveryCodeHasher {
    /// The label of the key derived for recovery codes.
    pub const LABEL: &'static str = "weldid:recovery-codes:v1";

    pub fn new(master_key: &MasterKey) -> RecoveryCodeHasher {
        RecoveryCodeHasher {
            key: Arc::new(master_key.derive(Self::LABEL)),
        }
    }

    /// The stored hash of `code` (as shown or as typed) for `user_id`.
    pub fn hash(&self, user_id: &UserId, code: &str) -> Vec<u8> {
        let normalized = normalize_input(code);
        let mut message = Zeroizing::new(Vec::with_capacity(
            user_id.as_str().len() + 1 + normalized.len(),
        ));
        message.extend_from_slice(user_id.as_str().as_bytes());
        message.push(b':');
        message.extend_from_slice(normalized.as_bytes());
        hmac_sha256(self.key.as_slice(), &message).to_vec()
    }

    /// True when `input` is the code behind `stored_hash` for `user_id`,
    /// compared in constant time.
    pub fn verify(&self, user_id: &UserId, input: &str, stored_hash: &[u8]) -> bool {
        looks_like_a_code(input) && constant_time_eq(&self.hash(user_id, input), stored_hash)
    }
}

impl std::fmt::Debug for RecoveryCodeHasher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecoveryCodeHasher(HMAC-SHA-256, <key redacted>)")
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn a_set_is_ten_distinct_well_formed_codes() {
        let set = generate_set();
        assert_eq!(set.len(), SET_SIZE);
        for code in &set {
            assert_eq!(code.len(), 11);
            assert_eq!(&code[5..6], "-");
            assert!(looks_like_a_code(code), "{}", code.as_str());
        }
        let distinct: std::collections::HashSet<&str> = set.iter().map(|c| c.as_str()).collect();
        assert_eq!(distinct.len(), SET_SIZE);
    }

    #[test]
    fn the_alphabet_has_no_look_alikes_and_every_char_is_equally_likely() {
        for c in *b"01ilou" {
            assert!(!ALPHABET.contains(&c));
        }
        let mut counts = [0u32; 30];
        for byte in 0..=u8::MAX {
            if let Some(c) = char_from_byte(byte) {
                let index = ALPHABET.iter().position(|&a| a == c as u8).unwrap();
                counts[index] += 1;
            }
        }
        assert_eq!(counts, [8; 30]);
    }

    #[test]
    fn input_is_forgiving_about_case_spaces_and_dashes() {
        assert_eq!(normalize_input(" AB2C3-D4E5F ").as_str(), "ab2c3d4e5f");
        assert_eq!(normalize_input("ab2c3 d4e5f").as_str(), "ab2c3d4e5f");
        assert!(looks_like_a_code("AB2C3-D4E5F"));
        assert!(!looks_like_a_code("ab2c3-d4e5"));
        assert!(!looks_like_a_code("ab2c3-d4e5o"));
        assert!(!looks_like_a_code(""));
    }

    #[test]
    fn hashes_are_keyed_and_bound_to_the_user() {
        let hasher = RecoveryCodeHasher::new(&MasterKey::from_bytes([3; 32]));
        let user = UserId::generate();
        let stored = hasher.hash(&user, "ab2c3-d4e5f");
        assert_eq!(stored.len(), 32);
        assert!(hasher.verify(&user, "AB2C3 D4E5F", &stored));
        assert!(!hasher.verify(&UserId::generate(), "ab2c3-d4e5f", &stored));
        assert!(!hasher.verify(&user, "ab2c3-d4e5g", &stored));
        let other_key = RecoveryCodeHasher::new(&MasterKey::from_bytes([4; 32]));
        assert!(!other_key.verify(&user, "ab2c3-d4e5f", &stored));
        assert!(format!("{hasher:?}").contains("redacted"));
    }
}
