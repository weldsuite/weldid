//! Crypto helpers: randomness, hashing, constant-time comparison, sealing
//! with the master key, PKCE and HMAC. See ARCHITECTURE.md.
//!
//! Everything here goes through `aws-lc-rs`, the same library that backs
//! TLS and JWT signing, so the process has one audited crypto
//! implementation.

use std::sync::Arc;

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::{constant_time, digest, hmac};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

/// N bytes from the operating system CSPRNG.
///
/// # Panics
/// Never in practice: the system RNG failing is unrecoverable, and the
/// process aborts rather than continue without randomness.
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    if SystemRandom::new().fill(&mut out).is_err() {
        std::process::abort();
    }
    out
}

/// Bytes of entropy in a token from [`new_token`]: 256 bits, so guessing one
/// is hopeless even with the database's list of hashes in hand.
pub const TOKEN_BYTES: usize = 32;

/// A new secret token (session cookie, authorization code, refresh token,
/// flow secret): 32 random bytes, base64url without padding (43 chars).
///
/// Only [`hash_token`] of it is stored, so a database leak does not hand out
/// working credentials.
pub fn new_token() -> String {
    URL_SAFE_NO_PAD.encode(random_bytes::<TOKEN_BYTES>())
}

/// SHA-256 of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let digest = digest::digest(&digest::SHA256, data);
    let mut out = [0u8; 32];
    // SHA-256 output is always 32 bytes.
    out.copy_from_slice(digest.as_ref());
    out
}

/// What the database stores for a token: SHA-256 of the token string.
///
/// A plain hash (no salt, no key) is enough because tokens carry 256 bits of
/// entropy; it also lets the server look a token up by its hash.
pub fn hash_token(token: &str) -> Vec<u8> {
    sha256(token.as_bytes()).to_vec()
}

/// Compares two byte strings in time that depends only on their lengths, so
/// a comparison of secrets (token hashes, code hashes, PKCE challenges)
/// leaks nothing about how many leading bytes matched.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    constant_time::verify_slices_are_equal(a, b).is_ok()
}

/// HMAC-SHA-256 of `data` under `key`.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&key, data);
    let mut out = [0u8; 32];
    // HMAC-SHA-256 output is always 32 bytes.
    out.copy_from_slice(tag.as_ref());
    out
}

/// `WELDID_MASTER_KEY`: 32 random bytes that seal data at rest (signing
/// keys). Losing it makes every sealed value unrecoverable.
///
/// The bytes are wiped from memory on drop, and `Debug` never prints them.
/// The type is deliberately not `Clone`: share it by reference or `Arc`, so
/// the process holds one copy.
pub struct MasterKey(Zeroizing<[u8; 32]>);

impl MasterKey {
    pub const LEN: usize = 32;

    /// Parses the base64 form of `WELDID_MASTER_KEY`. Standard and URL-safe
    /// alphabets are accepted, padded or not, and surrounding whitespace (a
    /// trailing newline from a mounted file) is ignored. Exactly 32 bytes are
    /// required: a shorter key would silently weaken AES-256.
    ///
    /// An all-zero key is refused: it is a placeholder, never a real key.
    pub fn from_base64(value: &str) -> Result<MasterKey> {
        let value = value.trim();
        let decoded = [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD]
            .iter()
            .find_map(|engine| engine.decode(value).ok())
            .map(Zeroizing::new)
            .ok_or(Error::InvalidMasterKey)?;
        if decoded.len() != Self::LEN {
            return Err(Error::InvalidMasterKey);
        }
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&decoded);
        if key.iter().all(|&byte| byte == 0) {
            return Err(Error::InvalidMasterKey);
        }
        Ok(MasterKey(key))
    }

    /// A key from raw bytes (key generation, tests).
    pub fn from_bytes(bytes: [u8; 32]) -> MasterKey {
        MasterKey(Zeroizing::new(bytes))
    }

    /// A fresh random key.
    pub fn generate() -> MasterKey {
        MasterKey::from_bytes(random_bytes::<32>())
    }

    /// The base64 (standard, padded) form, for `weldid` to print a freshly
    /// generated key once. Never log it.
    pub fn to_base64(&self) -> Zeroizing<String> {
        Zeroizing::new(STANDARD.encode(self.0.as_slice()))
    }

    /// The HKDF salt of [`MasterKey::derive`].
    pub const DERIVE_SALT: &'static [u8] = b"weldid:hkdf:v1";

    /// A 32-byte key for one purpose, derived from the master key with
    /// HKDF-SHA-256 (RFC 5869): salt [`MasterKey::DERIVE_SALT`], the master
    /// key as input keying material, `label` as info. Different labels give
    /// independent keys, so a key derived for one use (`weldid:codes:v1`)
    /// tells nothing about the master key or about another label's key.
    ///
    /// Labels are fixed strings in the code, versioned (`…:v1`) so a later
    /// change of use can take a fresh key. The result is wiped on drop.
    pub fn derive(&self, label: &str) -> Zeroizing<[u8; 32]> {
        hkdf_sha256_32(Self::DERIVE_SALT, self.as_bytes(), label.as_bytes())
    }

    fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }
}

/// HKDF-SHA-256 with a 32-byte output: `PRK = HMAC(salt, ikm)`, then
/// `OKM = T(1) = HMAC(PRK, info || 0x01)` (RFC 5869 section 2). One block is
/// all a 32-byte key needs.
fn hkdf_sha256_32(salt: &[u8], ikm: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let prk = Zeroizing::new(hmac_sha256(salt, ikm));
    let mut block = Zeroizing::new(Vec::with_capacity(info.len() + 1));
    block.extend_from_slice(info);
    block.push(0x01);
    Zeroizing::new(hmac_sha256(prk.as_slice(), &block))
}

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MasterKey(<redacted>)")
    }
}

/// Seals and opens data at rest with the master key: AES-256-GCM, a fresh
/// random 96-bit nonce per message.
///
/// Format: `0x01` (version) || 12-byte nonce || ciphertext || 16-byte tag.
/// The version byte lets a later format (or key) coexist with stored data.
///
/// The AAD names what the value is and which row it belongs to (for a
/// signing key, `weldid:signing-key:{kid}`), so a sealed value copied into
/// another row, or used as another kind of secret, fails to open instead of
/// being accepted.
///
/// Random nonces are safe here: the number of values sealed under one key
/// (signing keys, a handful per year) is many orders of magnitude below the
/// 2^32 messages where nonce collisions start to matter.
///
/// Cloning is cheap and shares the key.
#[derive(Clone)]
pub struct Sealer {
    key: Arc<LessSafeKey>,
}

impl Sealer {
    /// Version byte of the current format.
    pub const VERSION: u8 = 0x01;
    const TAG_LEN: usize = 16;
    const OVERHEAD: usize = 1 + NONCE_LEN + Self::TAG_LEN;

    pub fn new(master_key: &MasterKey) -> Result<Sealer> {
        let key =
            UnboundKey::new(&AES_256_GCM, master_key.as_bytes()).map_err(|_| Error::Crypto)?;
        Ok(Sealer {
            key: Arc::new(LessSafeKey::new(key)),
        })
    }

    /// Encrypts and authenticates `plaintext`, bound to `aad`.
    ///
    /// Fails only if the underlying library refuses (inputs of tens of
    /// gigabytes); it never returns unsealed data.
    pub fn seal(&self, plaintext: &[u8], aad: &str) -> Result<Vec<u8>> {
        let nonce = random_bytes::<NONCE_LEN>();
        let mut body = Vec::with_capacity(plaintext.len() + Self::TAG_LEN);
        body.extend_from_slice(plaintext);
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad.as_bytes()),
                &mut body,
            )
            .map_err(|_| Error::Crypto)?;
        let mut out = Vec::with_capacity(1 + NONCE_LEN + body.len());
        out.push(Self::VERSION);
        out.extend_from_slice(&nonce);
        out.append(&mut body);
        Ok(out)
    }

    /// Decrypts a value from [`Sealer::seal`]. A wrong key, a different AAD,
    /// an unknown version, truncation or any modified byte gives
    /// `Error::Crypto`; it never panics and never returns unauthenticated
    /// plaintext.
    pub fn open(&self, sealed: &[u8], aad: &str) -> Result<Vec<u8>> {
        if sealed.len() < Self::OVERHEAD {
            return Err(Error::Crypto);
        }
        let (version, rest) = sealed.split_first().ok_or(Error::Crypto)?;
        if *version != Self::VERSION {
            return Err(Error::Crypto);
        }
        let (nonce, ciphertext) = rest.split_at_checked(NONCE_LEN).ok_or(Error::Crypto)?;
        let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| Error::Crypto)?;
        let mut buffer = ciphertext.to_vec();
        let plaintext_len = self
            .key
            .open_in_place(nonce, Aad::from(aad.as_bytes()), &mut buffer)
            .map_err(|_| Error::Crypto)?
            .len();
        buffer.truncate(plaintext_len);
        Ok(buffer)
    }
}

impl std::fmt::Debug for Sealer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Sealer(AES-256-GCM, <key redacted>)")
    }
}

/// The PKCE `S256` challenge of a verifier: base64url(SHA-256(verifier)),
/// no padding (RFC 7636 section 4.2).
pub fn pkce_s256(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(sha256(verifier.as_bytes()))
}

/// RFC 7636 section 4.1: 43 to 128 characters of `[A-Za-z0-9-._~]`. A
/// shorter verifier would carry too little entropy to stop an attacker who
/// intercepted the authorization code.
pub fn is_valid_pkce_verifier(verifier: &str) -> bool {
    (43..=128).contains(&verifier.len())
        && verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

/// A well-formed `S256` `code_challenge`: exactly the 43 base64url
/// characters of a SHA-256 digest. Checked at the authorize endpoint so a
/// malformed challenge is refused up front instead of at the token endpoint.
pub fn is_valid_pkce_challenge(challenge: &str) -> bool {
    challenge.len() == 43
        && challenge
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// True when `verifier` is valid and its `S256` challenge equals
/// `challenge`, compared in constant time.
pub fn verify_pkce_s256(verifier: &str, challenge: &str) -> bool {
    is_valid_pkce_verifier(verifier)
        && constant_time_eq(pkce_s256(verifier).as_bytes(), challenge.as_bytes())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_43_chars_of_base64url_and_unique() {
        let a = new_token();
        let b = new_token();
        assert_ne!(a, b);
        assert_eq!(a.len(), 43);
        assert!(
            a.bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        );
        assert_eq!(URL_SAFE_NO_PAD.decode(&a).unwrap().len(), TOKEN_BYTES);
    }

    #[test]
    fn sha256_known_answer() {
        // FIPS 180-2 test vector.
        assert_eq!(
            hex::encode(sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(hash_token("abc"), sha256(b"abc").to_vec());
        assert_ne!(hash_token("abc"), hash_token("abd"));
    }

    #[test]
    fn hmac_known_answer() {
        // RFC 4231 test case 2.
        assert_eq!(
            hex::encode(hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn constant_time_eq_compares_content_and_length() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(constant_time_eq(b"", b""));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
        assert!(!constant_time_eq(b"abc", b""));
    }

    #[test]
    fn master_key_parsing() {
        let bytes = random_bytes::<32>();
        for encoded in [
            STANDARD.encode(bytes),
            STANDARD_NO_PAD.encode(bytes),
            URL_SAFE.encode(bytes),
            URL_SAFE_NO_PAD.encode(bytes),
            format!("  {}\n", STANDARD.encode(bytes)),
        ] {
            let key = MasterKey::from_base64(&encoded).unwrap();
            assert_eq!(key.as_bytes(), bytes);
        }
        assert!(MasterKey::from_base64(&STANDARD.encode([7u8; 31])).is_err());
        assert!(MasterKey::from_base64(&STANDARD.encode([7u8; 33])).is_err());
        assert!(MasterKey::from_base64(&STANDARD.encode([0u8; 32])).is_err());
        assert!(MasterKey::from_base64("").is_err());
        assert!(MasterKey::from_base64("not base64 at all!").is_err());
        let key = MasterKey::from_bytes(bytes);
        assert_eq!(
            MasterKey::from_base64(&key.to_base64()).unwrap().as_bytes(),
            bytes
        );
    }

    #[test]
    fn hkdf_rfc5869_test_case_1() {
        // RFC 5869 A.1: the first 32 bytes of the 42-byte OKM are T(1).
        let ikm = [0x0b_u8; 22];
        let salt: Vec<u8> = (0x00..=0x0c).collect();
        let info: Vec<u8> = (0xf0..=0xf9).collect();
        assert_eq!(
            hex::encode(hkdf_sha256_32(&salt, &ikm, &info).as_slice()),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        );
    }

    #[test]
    fn derived_keys_depend_on_label_and_master_key() {
        let key = MasterKey::from_bytes([7; 32]);
        let codes = key.derive("weldid:codes:v1");
        assert_eq!(codes.as_slice(), key.derive("weldid:codes:v1").as_slice());
        assert_ne!(codes.as_slice(), key.derive("weldid:codes:v2").as_slice());
        assert_ne!(codes.as_slice(), key.as_bytes());
        let other = MasterKey::from_bytes([8; 32]);
        assert_ne!(codes.as_slice(), other.derive("weldid:codes:v1").as_slice());
        assert_eq!(
            codes.as_slice(),
            hkdf_sha256_32(MasterKey::DERIVE_SALT, &[7; 32], b"weldid:codes:v1").as_slice()
        );
    }

    #[test]
    fn master_key_debug_hides_the_key() {
        let key = MasterKey::from_bytes([0xab; 32]);
        let printed = format!("{key:?}");
        assert!(!printed.contains("ab"), "{printed}");
        assert!(!printed.contains("171"), "{printed}");
        assert!(printed.contains("redacted"));
        let cipher = Sealer::new(&key).unwrap();
        assert!(format!("{cipher:?}").contains("redacted"));
    }

    fn new_cipher() -> Sealer {
        Sealer::new(&MasterKey::generate()).unwrap()
    }

    #[test]
    fn seal_round_trips() {
        let cipher = new_cipher();
        for plaintext in [&b""[..], b"x", b"a signing key", &[0u8; 4096]] {
            let sealed = cipher.seal(plaintext, "weldid:signing-key:key_1").unwrap();
            assert_eq!(sealed.len(), plaintext.len() + 1 + 12 + 16);
            assert_eq!(sealed[0], Sealer::VERSION);
            assert_eq!(
                cipher.open(&sealed, "weldid:signing-key:key_1").unwrap(),
                plaintext
            );
        }
    }

    #[test]
    fn sealing_twice_uses_fresh_nonces() {
        let cipher = new_cipher();
        let a = cipher.seal(b"same", "aad").unwrap();
        let b = cipher.seal(b"same", "aad").unwrap();
        assert_ne!(a, b);
        assert_ne!(a[1..13], b[1..13]);
    }

    #[test]
    fn open_refuses_wrong_aad_key_and_tampering() {
        let aad = "weldid:signing-key:key_1";
        let cipher = new_cipher();
        let sealed = cipher.seal(b"secret", aad).unwrap();

        assert!(cipher.open(&sealed, "weldid:signing-key:key_2").is_err());
        assert!(cipher.open(&sealed, "").is_err());
        let other = Sealer::new(&MasterKey::generate()).unwrap();
        assert!(other.open(&sealed, aad).is_err());

        // Every single-bit flip, in every byte, is caught.
        for index in 0..sealed.len() {
            for bit in 0..8 {
                let mut tampered = sealed.clone();
                tampered[index] ^= 1 << bit;
                assert!(
                    cipher.open(&tampered, aad).is_err(),
                    "byte {index} bit {bit}"
                );
            }
        }
        // Truncation at every length, and extension.
        for len in 0..sealed.len() {
            assert!(cipher.open(&sealed[..len], aad).is_err(), "len {len}");
        }
        let mut extended = sealed.clone();
        extended.push(0);
        assert!(cipher.open(&extended, aad).is_err());
        // The original still opens.
        assert_eq!(cipher.open(&sealed, aad).unwrap(), b"secret");
    }

    #[test]
    fn pkce_rfc7636_appendix_b() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert_eq!(pkce_s256(verifier), challenge);
        assert!(is_valid_pkce_verifier(verifier));
        assert!(is_valid_pkce_challenge(challenge));
        assert!(verify_pkce_s256(verifier, challenge));
        assert!(!verify_pkce_s256(
            verifier,
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cN"
        ));
        assert!(!verify_pkce_s256(verifier, ""));
    }

    #[test]
    fn pkce_verifier_rules() {
        assert!(!is_valid_pkce_verifier(&"a".repeat(42)));
        assert!(is_valid_pkce_verifier(&"a".repeat(43)));
        assert!(is_valid_pkce_verifier(&"a".repeat(128)));
        assert!(!is_valid_pkce_verifier(&"a".repeat(129)));
        assert!(is_valid_pkce_verifier(&format!(
            "{}-._~",
            "Az09".repeat(10)
        )));
        for bad in [' ', '+', '/', '=', '%', 'é', '\n'] {
            let verifier = format!("{}{bad}", "a".repeat(50));
            assert!(!is_valid_pkce_verifier(&verifier), "{bad:?}");
        }
        // An invalid verifier never matches, even against its own challenge.
        let short = "a".repeat(42);
        assert!(!verify_pkce_s256(&short, &pkce_s256(&short)));
        assert!(!is_valid_pkce_challenge(&"a".repeat(42)));
        assert!(!is_valid_pkce_challenge(&format!("{}=", "a".repeat(42))));
    }
}
