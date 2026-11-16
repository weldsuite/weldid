//! One-time codes (sign-in, email verification, password reset): numeric,
//! short-lived, attempt-limited, stored as SHA-256 and compared in constant
//! time. See ARCHITECTURE.md ("Flows").

use unicode_normalization::UnicodeNormalization as _;

use crate::crypto::{constant_time_eq, random_bytes, sha256};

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

/// What the database stores for a code: SHA-256 of the normalised code.
///
/// The hash keeps codes out of backups and query logs; it is not meant to
/// resist brute force on its own (a 6-digit space is small). What makes
/// codes safe is the 10-minute lifetime, the 5-attempt limit and the binding
/// to one flow and session.
pub fn hash_code(code: &str) -> Vec<u8> {
    sha256(normalize_input(code).as_bytes()).to_vec()
}

/// True when `input` (as typed) is the code whose hash is `stored_hash`.
/// The hashes are compared in constant time.
pub fn verify_code(input: &str, stored_hash: &[u8]) -> bool {
    let normalized = normalize_input(input);
    if normalized.is_empty() {
        return false;
    }
    constant_time_eq(&sha256(normalized.as_bytes()), stored_hash)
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

    #[test]
    fn verifies_codes() {
        let code = generate_numeric(CODE_LENGTH);
        let stored = hash_code(&code);
        assert_eq!(stored.len(), 32);
        assert!(verify_code(&code, &stored));
        assert!(verify_code(
            &format!("{} {}", &code[..3], &code[3..]),
            &stored
        ));
        assert!(!verify_code("", &stored));
        assert!(!verify_code(" - ", &stored));
        assert!(!verify_code(&code[..5], &stored));
        let other = if code == "000000" { "000001" } else { "000000" };
        assert!(!verify_code(other, &stored));
        assert!(!verify_code(&code, &[]));
        assert!(!verify_code(&code, &stored[..31]));
    }
}
