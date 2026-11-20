//! TOTP (RFC 6238) for authenticator apps: HMAC-SHA-1, 6 digits, 30-second
//! steps, one step of clock skew either way. See ARCHITECTURE.md
//! ("Second factors").
//!
//! The secret is 160 random bits (RFC 4226 section 4 recommends at least
//! that). It is shown once, as a QR code of the [`otpauth_uri`] and as the
//! base32 key, and stored sealed with the master key. [`verify`] returns the
//! time step the code belongs to; the store accepts each step at most once
//! and never one at or before the last accepted step (RFC 6238 section 5.2),
//! so a code seen over someone's shoulder can't be replayed.

use totp_rs::{Algorithm, Builder, Totp};
use zeroize::Zeroizing;

use crate::codes::normalize_input;
use crate::crypto::random_bytes;

/// Bytes of a TOTP secret WeldID makes: 160 bits.
pub const SECRET_BYTES: usize = 20;
/// Bytes of a secret imported from an earlier provider, which may have made
/// them longer or shorter: RFC 4226's minimum of 128 bits, up to 512.
pub const IMPORTED_SECRET_BYTES: std::ops::RangeInclusive<usize> = 16..=64;
/// Digits of a code.
pub const DIGITS: usize = 6;
/// Seconds per time step.
pub const STEP_SECONDS: u64 = 30;
/// Steps accepted before and after the current one (clock drift between the
/// phone and the server).
pub const SKEW_STEPS: u16 = 1;

/// A TOTP secret. Wiped from memory on drop; `Debug` never prints it.
pub struct TotpSecret(Zeroizing<Vec<u8>>);

impl TotpSecret {
    /// A fresh random secret.
    pub fn generate() -> TotpSecret {
        TotpSecret(Zeroizing::new(random_bytes::<SECRET_BYTES>().to_vec()))
    }

    /// A secret from stored bytes (after unsealing). `None` unless it is
    /// [`SECRET_BYTES`] long, or of a length an import may have
    /// ([`IMPORTED_SECRET_BYTES`]).
    pub fn from_bytes(bytes: &[u8]) -> Option<TotpSecret> {
        (bytes.len() == SECRET_BYTES || IMPORTED_SECRET_BYTES.contains(&bytes.len()))
            .then(|| TotpSecret(Zeroizing::new(bytes.to_vec())))
    }

    /// A secret imported from an earlier provider, as its base32 key (RFC
    /// 4648, the form authenticator apps are given): any case, spaces,
    /// dashes and `=` padding ignored. `None` unless it decodes, with no
    /// stray bits, to a length in [`IMPORTED_SECRET_BYTES`].
    pub fn from_imported_base32(key: &str) -> Option<TotpSecret> {
        let bytes = base32_decode(key)?;
        IMPORTED_SECRET_BYTES
            .contains(&bytes.len())
            .then(|| TotpSecret(bytes))
    }

    /// The raw bytes, to be sealed for storage.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// RFC 4648 base32 without padding: what authenticator apps take when
    /// the key is typed in (32 characters).
    pub fn to_base32(&self) -> Zeroizing<String> {
        Zeroizing::new(base32(&self.0))
    }

    /// The base32 key in groups of four (`ABCD EFGH …`), easier to type.
    pub fn to_display(&self) -> Zeroizing<String> {
        let plain = self.to_base32();
        let mut out = String::with_capacity(plain.len() + plain.len() / 4);
        for (i, c) in plain.chars().enumerate() {
            if i > 0 && i % 4 == 0 {
                out.push(' ');
            }
            out.push(c);
        }
        Zeroizing::new(out)
    }

    fn totp(&self) -> Option<Totp> {
        Builder::new()
            .with_algorithm(Algorithm::SHA1)
            .with_digits(u8::try_from(DIGITS).ok()?)
            .with_skew(SKEW_STEPS)
            .with_step_duration(STEP_SECONDS)
            .with_secret(self.0.to_vec())
            .build()
            .ok()
    }

    /// The code of the time step that contains `unix_seconds` (tests and
    /// previews; the server never shows or sends a code).
    pub fn code_at(&self, unix_seconds: u64) -> String {
        self.totp()
            .map(|totp| totp.generate(unix_seconds).to_string())
            .unwrap_or_default()
    }
}

impl std::fmt::Debug for TotpSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TotpSecret(<redacted>)")
    }
}

/// The time step of `unix_seconds`.
pub fn step_of(unix_seconds: u64) -> u64 {
    unix_seconds / STEP_SECONDS
}

/// Checks what the person typed (spaces and dashes are ignored, see
/// [`normalize_input`]) against `secret` at `unix_seconds`. Returns the time
/// step the code belongs to, within [`SKEW_STEPS`] of now, or `None`.
///
/// The caller must still make sure the step wasn't used before (the store
/// does it atomically). Anything that isn't exactly six ASCII digits is
/// refused before any HMAC is computed.
pub fn verify(secret: &TotpSecret, input: &str, unix_seconds: u64) -> Option<u64> {
    let code = Zeroizing::new(normalize_input(input));
    if code.len() != DIGITS || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    secret.totp()?.check(&code, unix_seconds)
}

/// The `otpauth://` URI an authenticator app scans: the issuer (the install's
/// product name) and the account (the email address) label the entry in
/// the app.
pub fn otpauth_uri(secret: &TotpSecret, issuer: &str, account: &str) -> Zeroizing<String> {
    let issuer = percent_encode(issuer);
    let account = percent_encode(account);
    Zeroizing::new(format!(
        "otpauth://totp/{issuer}:{account}?secret={secret}&issuer={issuer}&algorithm=SHA1&digits={DIGITS}&period={STEP_SECONDS}",
        secret = secret.to_base32().as_str(),
    ))
}

/// Percent-encodes everything but RFC 3986 unreserved characters (`%20`
/// for a space: authenticator apps don't read `+` as one).
fn percent_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    out
}

const HEX: &[u8; 16] = b"0123456789ABCDEF";
const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// RFC 4648 base32, no padding.
fn base32(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(BASE32[((buffer >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(BASE32[((buffer << (5 - bits)) & 31) as usize]));
    }
    out
}

/// RFC 4648 base32 back to bytes: case-insensitive, spaces and dashes
/// ignored, `=` padding only at the end. `None` for any other character,
/// or when the leftover bits aren't zero padding (so one key has one
/// spelling).
fn base32_decode(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    let body = text.trim_end_matches(['=', ' ']);
    let mut out = Zeroizing::new(Vec::with_capacity(body.len() * 5 / 8));
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for c in body.chars() {
        if matches!(c, ' ' | '-') {
            continue;
        }
        let upper = c.to_ascii_uppercase();
        let value = BASE32.iter().position(|&b| char::from(b) == upper)?;
        buffer = (buffer << 5) | u32::try_from(value).ok()?;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buffer >> bits) & 0xff).ok()?);
        }
        buffer &= (1 << bits) - 1;
    }
    (bits < 5 && buffer == 0).then_some(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// RFC 6238 appendix B, SHA-1 secret ("12345678901234567890").
    fn rfc_secret() -> TotpSecret {
        TotpSecret::from_bytes(b"12345678901234567890").unwrap()
    }

    #[test]
    fn rfc_6238_test_vectors() {
        // The RFC's 8-digit values, last six digits.
        for (time, code) in [
            (59u64, "287082"),
            (1_111_111_109, "081804"),
            (1_111_111_111, "050471"),
            (1_234_567_890, "005924"),
            (2_000_000_000, "279037"),
        ] {
            assert_eq!(rfc_secret().code_at(time), code, "t={time}");
            assert_eq!(verify(&rfc_secret(), code, time), Some(step_of(time)));
        }
    }

    #[test]
    fn one_step_of_skew_either_way() {
        let secret = TotpSecret::generate();
        let now = 1_800_000_000;
        let step = step_of(now);
        let earlier = secret.code_at(now - STEP_SECONDS);
        let later = secret.code_at(now + STEP_SECONDS);
        assert_eq!(verify(&secret, &earlier, now), Some(step - 1));
        assert_eq!(verify(&secret, &later, now), Some(step + 1));
        let too_old = secret.code_at(now - 2 * STEP_SECONDS);
        let too_new = secret.code_at(now + 2 * STEP_SECONDS);
        // A code can repeat across steps by chance (one in a million).
        if ![
            earlier.as_str(),
            secret.code_at(now).as_str(),
            later.as_str(),
        ]
        .contains(&too_old.as_str())
        {
            assert_eq!(verify(&secret, &too_old, now), None);
        }
        if ![
            earlier.as_str(),
            secret.code_at(now).as_str(),
            later.as_str(),
        ]
        .contains(&too_new.as_str())
        {
            assert_eq!(verify(&secret, &too_new, now), None);
        }
    }

    #[test]
    fn input_is_normalised_and_checked() {
        let secret = rfc_secret();
        assert_eq!(verify(&secret, "287 082", 59), Some(1));
        assert_eq!(verify(&secret, " 287-082\n", 59), Some(1));
        assert_eq!(verify(&secret, "\u{ff12}87082", 59), Some(1));
        for bad in ["", "28708", "2870822", "28708a", "+87082", "287082 1"] {
            assert_eq!(verify(&secret, bad, 59), None, "{bad:?}");
        }
        let wrong = if secret.code_at(59) == "000000" {
            "000001"
        } else {
            "000000"
        };
        assert_eq!(verify(&secret, wrong, 59), None);
    }

    #[test]
    fn secrets_are_160_random_bits() {
        let a = TotpSecret::generate();
        let b = TotpSecret::generate();
        assert_eq!(a.as_bytes().len(), 20);
        assert_ne!(a.as_bytes(), b.as_bytes());
        assert_eq!(a.to_base32().len(), 32);
        assert!(TotpSecret::from_bytes(&[0; 15]).is_none());
        assert!(TotpSecret::from_bytes(&[0; 65]).is_none());
        assert!(format!("{a:?}").contains("redacted"));
    }

    #[test]
    fn imported_keys_decode_from_base32() {
        // The RFC 6238 secret, as an authenticator app would be given it.
        let rfc = rfc_secret();
        let key = rfc.to_base32();
        assert_eq!(key.as_str(), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        for spelling in [
            key.to_string(),
            key.to_lowercase(),
            rfc.to_display().to_string(),
            "gezd-gnbv-gy3t-qojq-gezd-gnbv-gy3t-qojq".to_owned(),
        ] {
            let imported = TotpSecret::from_imported_base32(&spelling).unwrap();
            assert_eq!(imported.as_bytes(), rfc.as_bytes(), "{spelling}");
        }
        // Codes from an imported key are the app's codes.
        let imported = TotpSecret::from_imported_base32(&key).unwrap();
        assert_eq!(imported.code_at(59), rfc.code_at(59));

        // 128 and 256 bits are fine; padding at the end is ignored.
        let k128 = TotpSecret::from_imported_base32("JBSWY3DPEHPK3PXPJBSWY3DPEE======").unwrap();
        assert_eq!(k128.as_bytes().len(), 16);
        let k16 = base32(&[9u8; 16]);
        assert_eq!(
            TotpSecret::from_imported_base32(&k16).unwrap().as_bytes(),
            &[9u8; 16]
        );
        assert!(TotpSecret::from_imported_base32(&base32(&[1u8; 32])).is_some());
        assert_eq!(
            TotpSecret::from_bytes(&[1u8; 32]).map(|s| s.as_bytes().len()),
            Some(32)
        );
        // Too short (80 bits, the old Google Authenticator default) or too
        // long, foreign characters, padding in the middle, stray bits.
        for refused in [
            base32(&[1u8; 10]),
            base32(&[1u8; 15]),
            base32(&[1u8; 65]),
            String::new(),
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJ1".to_owned(),
            "GEZDGNBV=GY3TQOJQGEZDGNBVGY3TQOJQ".to_owned(),
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ!".to_owned(),
            format!("{}B", base32(&[1u8; 20])),
        ] {
            assert!(
                TotpSecret::from_imported_base32(&refused).is_none(),
                "{refused}"
            );
        }
    }

    #[test]
    fn base32_and_display() {
        assert_eq!(base32(b""), "");
        assert_eq!(base32(b"f"), "MY");
        assert_eq!(base32(b"foobar"), "MZXW6YTBOI");
        let secret = rfc_secret();
        assert_eq!(
            secret.to_base32().as_str(),
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        );
        assert_eq!(
            secret.to_display().as_str(),
            "GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ"
        );
    }

    #[test]
    fn otpauth_uri_is_encoded() {
        let uri = otpauth_uri(&rfc_secret(), "Acme Co", "sanne+x@acme.nl");
        assert_eq!(
            uri.as_str(),
            "otpauth://totp/Acme%20Co:sanne%2Bx%40acme.nl?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Acme%20Co&algorithm=SHA1&digits=6&period=30"
        );
    }
}
