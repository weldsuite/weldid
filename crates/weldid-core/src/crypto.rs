//! Crypto helpers. See ARCHITECTURE.md.

use aws_lc_rs::rand::{SecureRandom, SystemRandom};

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
