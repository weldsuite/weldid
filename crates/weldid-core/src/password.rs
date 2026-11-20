//! Passwords: Argon2id hashing and the password policy. See ARCHITECTURE.md.
//!
//! Every password is NFKC-normalised before it is hashed, verified or
//! measured (NIST SP 800-63B 5.1.1.2), so the same password typed on a
//! keyboard that composes characters differently (macOS vs Windows, a
//! full-width IME) still matches.
//!
//! The one other kind of hash WeldID reads is bcrypt, imported from an
//! earlier provider (`weldid admin user import`, Clerk's digests). It is
//! verified on the password exactly as typed, since that is what the earlier
//! provider hashed, and replaced with Argon2id at the first sign-in that
//! succeeds ([`PasswordHasher::needs_rehash`]). WeldID never makes one.

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, OnceLock};

use argon2::password_hash::{PasswordHash, PasswordHasher as _, PasswordVerifier as _, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use unicode_normalization::UnicodeNormalization as _;
use zeroize::Zeroizing;

use crate::crypto::{new_token, random_bytes};
use crate::error::{Error, Result};

/// Argon2id cost parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordParams {
    /// Memory in KiB.
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl PasswordParams {
    /// OWASP's first recommended Argon2id configuration: 19 MiB, 2
    /// iterations, 1 lane. Expensive enough that an offline guess costs real
    /// memory, cheap enough to run on every sign-in.
    pub const OWASP: PasswordParams = PasswordParams {
        memory_kib: 19_456,
        iterations: 2,
        parallelism: 1,
    };
}

impl Default for PasswordParams {
    fn default() -> PasswordParams {
        PasswordParams::OWASP
    }
}

/// Hashes refused outright by [`PasswordHasher::verify`]: a hash asking for
/// more than this would let whoever can write the users table make one
/// sign-in attempt cost gigabytes of memory or minutes of CPU.
const MAX_VERIFY_MEMORY_KIB: u32 = 1 << 20;
const MAX_VERIFY_ITERATIONS: u32 = 16;
const MAX_VERIFY_PARALLELISM: u32 = 16;

/// The bcrypt costs an imported hash may have. 4 is bcrypt's own minimum;
/// above 14 (about a second per check) a hash costs more than any provider
/// uses, and would let whoever can write the users table make one sign-in
/// attempt expensive.
const MIN_BCRYPT_COST: u32 = 4;
const MAX_BCRYPT_COST: u32 = 14;

/// The cost of `hash` when it is a bcrypt hash WeldID verifies: `$2a$`,
/// `$2b$` or `$2y$` (the same algorithm; `$2x$`, the buggy variant, is
/// refused), a cost from [`MIN_BCRYPT_COST`] to [`MAX_BCRYPT_COST`], and a
/// well-formed salt and digest.
fn bcrypt_cost(hash: &str) -> Option<u32> {
    if !["$2a$", "$2b$", "$2y$"]
        .iter()
        .any(|prefix| hash.starts_with(prefix))
    {
        return None;
    }
    let parts: bcrypt::HashParts = hash.parse().ok()?;
    let cost = parts.get_cost();
    (MIN_BCRYPT_COST..=MAX_BCRYPT_COST)
        .contains(&cost)
        .then_some(cost)
}

/// True when `hash` is a password hash an import may carry: a bcrypt hash
/// WeldID verifies (see the module documentation). Argon2id hashes are
/// WeldID's own and never imported.
pub fn is_importable_hash(hash: &str) -> bool {
    bcrypt_cost(hash).is_some()
}

/// Hashes and verifies passwords with Argon2id.
///
/// Cloning is cheap, and clones share the dummy hash: a hasher cloned into
/// per-request state must not make its own (that would make every unknown
/// email pay for an extra hash, which is exactly the timing difference the
/// dummy exists to hide).
#[derive(Debug, Clone)]
pub struct PasswordHasher {
    params: Params,
    /// A hash of a random password with the current parameters, for
    /// [`PasswordHasher::verify_dummy`]. Made on first use.
    dummy: Arc<OnceLock<String>>,
    /// Argon2id computations run by [`PasswordHasher::verify`] (and so by
    /// the dummy verify), shared by clones.
    verifications: Arc<AtomicU64>,
}

impl PasswordHasher {
    pub fn new(params: PasswordParams) -> Result<PasswordHasher> {
        let params = Params::new(
            params.memory_kib,
            params.iterations,
            params.parallelism,
            None,
        )
        .map_err(|_| Error::PasswordHash)?;
        Ok(PasswordHasher {
            params,
            dummy: Arc::new(OnceLock::new()),
            verifications: Arc::new(AtomicU64::new(0)),
        })
    }

    fn argon2(&self) -> Argon2<'static> {
        Argon2::new(Algorithm::Argon2id, Version::V0x13, self.params.clone())
    }

    /// The PHC string (`$argon2id$v=19$m=…,t=…,p=…$salt$hash`) of `password`,
    /// with a fresh 128-bit salt.
    pub fn hash(&self, password: &str) -> Result<String> {
        let normalized = normalize(password);
        let salt =
            SaltString::encode_b64(&random_bytes::<16>()).map_err(|_| Error::PasswordHash)?;
        let hash = self
            .argon2()
            .hash_password(normalized.as_bytes(), &salt)
            .map_err(|_| Error::PasswordHash)?;
        Ok(hash.to_string())
    }

    /// True when `password` matches the PHC string `phc`. The parameters
    /// come from the hash itself, so hashes made with older parameters keep
    /// working (see [`PasswordHasher::needs_rehash`]). A malformed hash, an
    /// unsupported algorithm or absurd parameters give `false`, never a
    /// panic.
    ///
    /// An imported bcrypt hash ([`is_importable_hash`]) is checked against
    /// the password as typed, not normalised: the earlier provider hashed
    /// what it was sent. bcrypt reads at most 72 bytes of it, as it did
    /// there.
    pub fn verify(&self, password: &str, phc: &str) -> bool {
        if bcrypt_cost(phc).is_some() {
            self.verifications.fetch_add(1, Ordering::Relaxed);
            // Compares the digest in constant time.
            return bcrypt::verify(password.as_bytes(), phc).unwrap_or(false);
        }
        let Ok(parsed) = PasswordHash::new(phc) else {
            return false;
        };
        let Ok(params) = Params::try_from(&parsed) else {
            return false;
        };
        if params.m_cost() > MAX_VERIFY_MEMORY_KIB
            || params.t_cost() > MAX_VERIFY_ITERATIONS
            || params.p_cost() > MAX_VERIFY_PARALLELISM
        {
            return false;
        }
        let normalized = normalize(password);
        self.verifications.fetch_add(1, Ordering::Relaxed);
        // `verify_password` takes algorithm, version and parameters from the
        // hash and compares the output in constant time.
        self.argon2()
            .verify_password(normalized.as_bytes(), &parsed)
            .is_ok()
    }

    /// True when `phc` should be replaced by a fresh hash after a successful
    /// sign-in: not Argon2id version 0x13 (an imported bcrypt hash, say),
    /// weaker parameters than the current ones, a short output, or
    /// unreadable.
    pub fn needs_rehash(&self, phc: &str) -> bool {
        let Ok(parsed) = PasswordHash::new(phc) else {
            return true;
        };
        if parsed.algorithm != Algorithm::Argon2id.ident()
            || parsed.version != Some(Version::V0x13.into())
        {
            return true;
        }
        let Ok(params) = Params::try_from(&parsed) else {
            return true;
        };
        let short_output = parsed
            .hash
            .is_none_or(|output| output.len() < Params::DEFAULT_OUTPUT_LEN);
        short_output
            || params.m_cost() < self.params.m_cost()
            || params.t_cost() < self.params.t_cost()
            || params.p_cost() < self.params.p_cost()
    }

    /// Runs a full verification against a dummy hash and throws the result
    /// away. Called when the account does not exist (or has no password), so
    /// an unknown email costs the same Argon2id time as a wrong password and
    /// response timing does not reveal which emails have accounts.
    ///
    /// The dummy hash is made on the first call; call this once at startup
    /// so the first unknown email is not slower than the rest.
    pub fn verify_dummy(&self, password: &str) {
        let dummy = self.dummy.get_or_init(|| {
            // The random password is never kept: nothing can match the hash.
            self.hash(&new_token()).unwrap_or_default()
        });
        std::hint::black_box(self.verify(password, dummy));
    }

    /// How many Argon2id verifications this hasher and its clones have
    /// run, the dummy ones included. Rule 15 says an unknown account costs
    /// exactly what a wrong password costs; this count is how a test sees
    /// that without measuring time.
    pub fn verifications(&self) -> u64 {
        self.verifications.load(Ordering::Relaxed)
    }
}

impl Default for PasswordHasher {
    /// [`PasswordParams::OWASP`].
    fn default() -> PasswordHasher {
        PasswordHasher {
            params: Params::DEFAULT,
            dummy: Arc::new(OnceLock::new()),
            verifications: Arc::new(AtomicU64::new(0)),
        }
    }
}

/// NFKC form of a password, wiped from memory when dropped.
fn normalize(password: &str) -> Zeroizing<String> {
    Zeroizing::new(password.nfkc().collect())
}

/// Why a new password was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PasswordProblem {
    #[error("password is too short")]
    TooShort,
    #[error("password is too long")]
    TooLong,
    #[error("password is too common")]
    Common,
    #[error("password contains your name or email address")]
    ContainsPersonalInfo,
}

/// Rules for a new password (sign-up, change, reset), following NIST SP
/// 800-63B: a minimum length, a generous maximum, no common passwords, and
/// nothing taken from the account itself. No composition rules (they make
/// passwords harder to remember, not harder to guess).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordPolicy {
    /// In Unicode scalar values, after NFKC.
    pub min_length: usize,
    /// In Unicode scalar values, after NFKC. Long enough for any passphrase
    /// or password manager, short enough to bound the work per request.
    pub max_length: usize,
}

/// Name or email parts shorter than this are not checked: three letters
/// ("jan", "bob") occur in too many unrelated passwords to be meaningful.
const MIN_PERSONAL_TOKEN_CHARS: usize = 4;

impl PasswordPolicy {
    pub const MAX_LENGTH: usize = 256;

    pub fn new(min_length: usize) -> PasswordPolicy {
        PasswordPolicy {
            min_length,
            max_length: Self::MAX_LENGTH,
        }
    }

    /// Checks a new password. `context` holds what the account already
    /// reveals: its email address and name(s). The password may not contain
    /// the email's local part or a name token of 4+ characters,
    /// case-insensitively. Problems are reported in the order length,
    /// commonness, personal information.
    pub fn check(&self, password: &str, context: &[&str]) -> Result<(), PasswordProblem> {
        let normalized = normalize(password);
        let length = normalized.chars().count();
        if length < self.min_length {
            return Err(PasswordProblem::TooShort);
        }
        if length > self.max_length {
            return Err(PasswordProblem::TooLong);
        }
        let folded = Zeroizing::new(normalized.to_lowercase());
        if is_common(&folded) {
            return Err(PasswordProblem::Common);
        }
        if personal_tokens(context)
            .iter()
            .any(|token| folded.contains(token.as_str()))
        {
            return Err(PasswordProblem::ContainsPersonalInfo);
        }
        Ok(())
    }
}

/// The parts of the account's email and name that a password may not
/// contain, lowercased: the email's local part, and every alphanumeric run
/// of the local part and of each name.
fn personal_tokens(context: &[&str]) -> Vec<String> {
    let mut tokens: Vec<String> = Vec::new();
    for item in context {
        let folded: String = item.trim().nfkc().collect::<String>().to_lowercase();
        let base = folded
            .rsplit_once('@')
            .map_or(folded.as_str(), |(local, _)| local);
        let candidates = std::iter::once(base).chain(base.split(|c: char| !c.is_alphanumeric()));
        for candidate in candidates {
            if candidate.chars().count() >= MIN_PERSONAL_TOKEN_CHARS
                && !tokens.iter().any(|t| t == candidate)
            {
                tokens.push(candidate.to_owned());
            }
        }
    }
    tokens
}

/// The embedded list (see `data/common-passwords.LICENSE`), NFKC and
/// lowercased, built once on first use.
static COMMON_PASSWORDS: LazyLock<HashSet<String>> = LazyLock::new(|| {
    include_str!("../data/common-passwords.txt")
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| line.nfkc().collect::<String>().to_lowercase())
        .collect()
});

/// `folded` must already be NFKC and lowercase.
fn is_common(folded: &str) -> bool {
    COMMON_PASSWORDS.contains(folded)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// Cheap parameters so the tests run fast; production uses OWASP.
    fn hasher() -> PasswordHasher {
        PasswordHasher::new(PasswordParams {
            memory_kib: 64,
            iterations: 1,
            parallelism: 1,
        })
        .unwrap()
    }

    #[test]
    fn default_parameters_are_owasp() {
        assert_eq!(PasswordParams::default(), PasswordParams::OWASP);
        let default = PasswordHasher::default();
        assert_eq!(default.params.m_cost(), 19_456);
        assert_eq!(default.params.t_cost(), 2);
        assert_eq!(default.params.p_cost(), 1);
        let explicit = PasswordHasher::new(PasswordParams::OWASP).unwrap();
        assert_eq!(explicit.params, default.params);
    }

    #[test]
    fn hashes_and_verifies() {
        let hasher = hasher();
        let phc = hasher.hash("correct horse battery staple").unwrap();
        assert!(phc.starts_with("$argon2id$v=19$m=64,t=1,p=1$"), "{phc}");
        assert!(hasher.verify("correct horse battery staple", &phc));
        assert!(!hasher.verify("correct horse battery stapl", &phc));
        assert!(!hasher.verify("Correct horse battery staple", &phc));
        assert!(!hasher.verify("", &phc));
        // Fresh salt every time.
        assert_ne!(phc, hasher.hash("correct horse battery staple").unwrap());
    }

    #[test]
    fn verification_uses_the_parameters_in_the_hash() {
        let old = PasswordHasher::new(PasswordParams {
            memory_kib: 32,
            iterations: 1,
            parallelism: 1,
        })
        .unwrap();
        let phc = old.hash("hunter2hunter2").unwrap();
        let current = hasher();
        assert!(current.verify("hunter2hunter2", &phc));
        assert!(current.needs_rehash(&phc));
        assert!(!current.needs_rehash(&current.hash("x").unwrap()));
    }

    #[test]
    fn unicode_is_normalized_before_hashing() {
        let hasher = hasher();
        // "é" precomposed (U+00E9) and decomposed (e + U+0301).
        let phc = hasher.hash("caf\u{e9} au lait!").unwrap();
        assert!(hasher.verify("cafe\u{301} au lait!", &phc));
        // Full-width letters are the same password under NFKC.
        let phc = hasher.hash("password").unwrap();
        assert!(hasher.verify("\u{ff50}assword", &phc));
    }

    #[test]
    fn malformed_hashes_never_verify() {
        let hasher = hasher();
        let good = hasher.hash("pw").unwrap();
        let truncated = &good[..good.len() - 5];
        let unknown_algorithm = good.replace("$argon2id$", "$argon2xx$");
        for bad in [
            "",
            "pw",
            "$argon2id$",
            "$argon2id$v=19$m=64,t=1,p=1$",
            "$pbkdf2-sha256$i=1000$c2FsdA$aGFzaA",
            // bcrypt above the highest cost WeldID runs, and the `$2x$`
            // variant: refused without running.
            "$2b$15$abcdefghijklmnopqrstuuJ8wBpd1bQ6x2fiJ8nHvJ5dQkh6r0rS",
            "$2x$04$abcdefghijklmnopqrstuuJ8wBpd1bQ6x2fiJ8nHvJ5dQkh6r0rS",
            truncated,
            unknown_algorithm.as_str(),
        ] {
            assert!(!hasher.verify("pw", bad), "{bad}");
            assert!(hasher.needs_rehash(bad), "{bad}");
        }
        // Absurd costs are refused without running them.
        assert!(!hasher.verify("pw", &good.replace("m=64", "m=4194304")));
        assert!(!hasher.verify("pw", &good.replace("t=1", "t=1000")));
        assert!(!hasher.verify("pw", &good.replace("p=1", "p=64")));
        assert!(hasher.verify("pw", &good));
    }

    #[test]
    fn rehash_rules() {
        let current = hasher();
        let argon2i = Argon2::new(
            Algorithm::Argon2i,
            Version::V0x13,
            Params::new(64, 1, 1, None).unwrap(),
        );
        let salt = SaltString::encode_b64(&[1u8; 16]).unwrap();
        let phc = argon2i.hash_password(b"pw", &salt).unwrap().to_string();
        assert!(current.verify("pw", &phc), "argon2i hashes still verify");
        assert!(current.needs_rehash(&phc), "but are upgraded");

        let stronger = PasswordHasher::new(PasswordParams {
            memory_kib: 128,
            iterations: 2,
            parallelism: 1,
        })
        .unwrap();
        let phc = stronger.hash("pw").unwrap();
        assert!(!current.needs_rehash(&phc), "stronger than current is fine");
        assert!(stronger.needs_rehash(&current.hash("pw").unwrap()));
    }

    /// A bcrypt hash as another provider (Clerk) makes them.
    fn bcrypt_hash(password: &str, cost: u32, version: bcrypt::Version) -> String {
        bcrypt::hash_with_salt(password.as_bytes(), cost, [7u8; 16])
            .unwrap()
            .format_for_version(version)
    }

    #[test]
    fn imported_bcrypt_hashes_verify_and_are_replaced() {
        let hasher = hasher();
        for version in [
            bcrypt::Version::TwoA,
            bcrypt::Version::TwoB,
            bcrypt::Version::TwoY,
        ] {
            let hash = bcrypt_hash("Tr0ub4dor&3 horse", 4, version);
            assert!(is_importable_hash(&hash), "{hash}");
            assert!(hasher.verify("Tr0ub4dor&3 horse", &hash), "{hash}");
            assert!(!hasher.verify("Tr0ub4dor&3 hors", &hash));
            assert!(!hasher.verify("tr0ub4dor&3 horse", &hash));
            assert!(!hasher.verify("", &hash));
            // Never kept: the first sign-in replaces it with Argon2id.
            assert!(hasher.needs_rehash(&hash));
        }
        let before = hasher.verifications();
        hasher.verify("x", &bcrypt_hash("y", 4, bcrypt::Version::TwoB));
        assert_eq!(hasher.verifications(), before + 1, "counted like Argon2id");
    }

    #[test]
    fn bcrypt_checks_the_password_as_typed() {
        // The earlier provider hashed the bytes it was sent; the
        // decomposed spelling of the same password is another password to
        // bcrypt, unlike to Argon2id (which normalises).
        let hasher = hasher();
        let hash = bcrypt_hash("caf\u{e9} au lait!", 4, bcrypt::Version::TwoB);
        assert!(hasher.verify("caf\u{e9} au lait!", &hash));
        assert!(!hasher.verify("cafe\u{301} au lait!", &hash));
        // bcrypt reads 72 bytes, there and here.
        let long = "x".repeat(72);
        let hash = bcrypt_hash(&long, 4, bcrypt::Version::TwoB);
        assert!(hasher.verify(&format!("{long}tail"), &hash));
    }

    #[test]
    fn only_bcrypt_within_the_costs_is_importable() {
        let hasher = hasher();
        assert!(is_importable_hash(&bcrypt_hash(
            "pw",
            4,
            bcrypt::Version::TwoB
        )));
        let cost_10 = bcrypt_hash("pw", 4, bcrypt::Version::TwoB).replacen("$04$", "$10$", 1);
        assert!(is_importable_hash(&cost_10));
        let cost_14 = cost_10.replacen("$10$", "$14$", 1);
        assert!(is_importable_hash(&cost_14));
        for refused in [
            cost_10.replacen("$10$", "$15$", 1),
            cost_10.replacen("$10$", "$03$", 1),
            cost_10.replacen("$10$", "$31$", 1),
            cost_10.replacen("$2b$", "$2x$", 1),
            cost_10.replacen("$2b$", "$2c$", 1),
            cost_10[..59].to_owned(),
            format!("{cost_10}x"),
            String::new(),
        ] {
            assert!(!is_importable_hash(&refused), "{refused}");
            assert!(!hasher.verify("pw", &refused), "{refused}");
        }
        // WeldID's own hashes are never imported.
        assert!(!is_importable_hash(&hasher.hash("pw").unwrap()));
    }

    #[test]
    fn verify_dummy_runs_and_matches_nothing() {
        let hasher = hasher();
        hasher.verify_dummy("anything");
        let dummy = hasher.dummy.get().unwrap().clone();
        assert!(dummy.starts_with("$argon2id$v=19$m=64,t=1,p=1$"));
        assert!(!hasher.verify("anything", &dummy));
        assert!(!hasher.verify("", &dummy));
        hasher.verify_dummy("again");
        assert_eq!(hasher.dummy.get().unwrap(), &dummy, "made once");
        let clone = hasher.clone();
        clone.verify_dummy("clone");
        assert_eq!(clone.dummy.get().unwrap(), &dummy, "shared with clones");
        // Each dummy verify is one Argon2id run, like a real one, counted
        // across clones; an unreadable hash runs nothing.
        assert_eq!(hasher.verifications(), 5);
        assert!(!hasher.verify("anything", "not a hash"));
        assert_eq!(clone.verifications(), 5);
    }

    #[test]
    fn hash_output_does_not_contain_the_password() {
        let hasher = hasher();
        let phc = hasher.hash("SuperSecretValue123").unwrap();
        assert!(!phc.contains("SuperSecretValue123"));
        assert!(!format!("{hasher:?}").contains("SuperSecretValue123"));
    }

    #[test]
    fn length_rules() {
        let policy = PasswordPolicy::new(10);
        assert_eq!(policy.max_length, 256);
        assert_eq!(
            policy.check("Kx7#vQ2!m", &[]),
            Err(PasswordProblem::TooShort)
        );
        assert_eq!(policy.check("Kx7#vQ2!mZ", &[]), Ok(()));
        let long = "Kx7#vQ2!mZ".repeat(26);
        assert_eq!(policy.check(&long[..256], &[]), Ok(()));
        assert_eq!(
            policy.check(&long[..257], &[]),
            Err(PasswordProblem::TooLong)
        );
    }

    #[test]
    fn length_counts_scalar_values_after_nfkc() {
        let policy = PasswordPolicy::new(10);
        // Ten 2-byte characters are ten characters, not twenty.
        let ten = "\u{e9}\u{e8}\u{ea}\u{eb}\u{e0}\u{e2}\u{ee}\u{ef}\u{f4}\u{fb}";
        assert_eq!(policy.check(ten, &[]), Ok(()));
        // Nine characters, even though one is typed as two code points that
        // NFKC composes into one.
        let nine = "e\u{301}\u{e8}\u{ea}\u{eb}\u{e0}\u{e2}\u{ee}\u{ef}\u{f4}";
        assert_eq!(nine.chars().count(), 10);
        assert_eq!(policy.check(nine, &[]), Err(PasswordProblem::TooShort));
        // A ligature expands under NFKC ("ﬃ" is three letters).
        assert_eq!(PasswordPolicy::new(3).check("\u{fb03}", &[]), Ok(()));
    }

    #[test]
    fn common_passwords_are_refused_case_insensitively() {
        let policy = PasswordPolicy::new(8);
        for common in [
            "password123",
            "Password123",
            "PASSWORD123",
            "qwertyuiop",
            "1234567890",
            "iloveyou1",
            "Welkom01",
        ] {
            assert_eq!(
                policy.check(common, &[]),
                Err(PasswordProblem::Common),
                "{common}"
            );
        }
        // Full-width variants normalise onto the list too.
        assert_eq!(
            policy.check("\u{ff50}assword123", &[]),
            Err(PasswordProblem::Common)
        );
        assert_eq!(policy.check("correct horse battery staple", &[]), Ok(()));
        assert!(
            COMMON_PASSWORDS.len() > 95_000,
            "{}",
            COMMON_PASSWORDS.len()
        );
        assert!(!COMMON_PASSWORDS.contains(""));
    }

    #[test]
    fn personal_information_is_refused() {
        let policy = PasswordPolicy::new(10);
        let context = ["Jan.Jansen@example.com", "Jan de Vries"];
        assert_eq!(
            policy.check("my-jansen-pass!", &context),
            Err(PasswordProblem::ContainsPersonalInfo)
        );
        assert_eq!(
            policy.check("JAN.JANSEN-2024!", &context),
            Err(PasswordProblem::ContainsPersonalInfo)
        );
        assert_eq!(
            policy.check("hello Vries 99!", &context),
            Err(PasswordProblem::ContainsPersonalInfo)
        );
        // Short tokens ("jan", "de") and the email domain are not checked.
        assert_eq!(policy.check("jan-de-tuin-9!", &context), Ok(()));
        assert_eq!(policy.check("example-tuin-9!", &context), Ok(()));
        // A short local part is not checked either.
        assert_eq!(
            policy.check("bob-tuinhuis-9!", &["bob@example.com"]),
            Ok(())
        );
        assert_eq!(policy.check("bob-tuinhuis-9!", &["", "  "]), Ok(()));
        // Length comes first, then commonness.
        assert_eq!(
            policy.check("jansen", &context),
            Err(PasswordProblem::TooShort)
        );
        assert_eq!(
            policy.check("password123", &["password123@example.com"]),
            Err(PasswordProblem::Common)
        );
    }

    #[test]
    fn personal_tokens_are_split_and_deduplicated() {
        assert_eq!(
            personal_tokens(&["Anna-Lena.Schmidt@example.org", "Anna-Lena Schmidt"]),
            vec![
                "anna-lena.schmidt",
                "anna",
                "lena",
                "schmidt",
                "anna-lena schmidt"
            ]
        );
    }
}
