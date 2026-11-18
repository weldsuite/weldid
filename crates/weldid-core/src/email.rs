//! Email addresses. One normalisation is used for sign-up, sign-in, reset
//! and the admin API, so two spellings of one address can never become two
//! accounts, and an address that exists can't be probed under another
//! spelling. See ARCHITECTURE.md ("Flows", enumeration rule).

use unicode_normalization::UnicodeNormalization as _;

/// An email address as typed (`display`, used when writing to the person)
/// and the key it is stored and looked up under (`normalized`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NormalizedEmail {
    /// Trimmed and NFKC-normalised, case kept as typed.
    pub display: String,
    /// `display` with the local part lowercased and the domain in ASCII
    /// (IDNA), lowercase. The unique key of an account.
    pub normalized: String,
}

/// Why an email address was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EmailProblem {
    #[error("email address is empty")]
    Empty,
    #[error("email address contains spaces, control or invisible characters")]
    InvalidCharacter,
    #[error("email address must contain exactly one @")]
    AtSign,
    #[error("the part before the @ is not valid")]
    LocalPart,
    #[error("the domain is not valid")]
    Domain,
    #[error("email address is too long")]
    TooLong,
}

impl NormalizedEmail {
    /// RFC 5321 limits.
    pub const MAX_LENGTH: usize = 254;
    pub const MAX_LOCAL_LENGTH: usize = 64;
    pub const MAX_DOMAIN_LENGTH: usize = 253;

    /// Parses and normalises an address:
    ///
    /// - trims surrounding whitespace, applies NFKC (full-width `＠` and
    ///   letters become ASCII);
    /// - refuses whitespace, control characters and invisible formatting
    ///   characters anywhere inside (zero-width and bidi controls would let
    ///   two addresses look identical);
    /// - requires exactly one `@`, a dot-atom local part of 1 to 64 bytes
    ///   (RFC 5322 `atext` plus UTF-8, RFC 6531; no quoted local parts, which
    ///   no real mailbox needs and which complicate every header they touch);
    /// - converts the domain to ASCII with IDNA (UTS 46, STD3 rules, DNS
    ///   lengths) and requires at least one dot and a non-numeric TLD (no IP
    ///   addresses, no `localhost`);
    /// - lowercases the whole address. Lowercasing the local part is a
    ///   deliberate choice: RFC 5321 lets a mail server treat case as
    ///   significant, but no common provider does, and treating
    ///   `Jan@x` and `jan@x` as two accounts would invite duplicates and
    ///   lookalike sign-ups.
    ///
    /// No provider-specific rewriting: `+tags` and dots are kept, because
    /// they are significant at most providers.
    pub fn parse(input: &str) -> Result<NormalizedEmail, EmailProblem> {
        // Refuse absurd input before normalising it.
        if input.len() > 4 * Self::MAX_LENGTH {
            return Err(EmailProblem::TooLong);
        }
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(EmailProblem::Empty);
        }
        let display: String = trimmed.nfkc().collect();
        if display
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || is_invisible(c))
        {
            return Err(EmailProblem::InvalidCharacter);
        }
        let mut parts = display.split('@');
        let (Some(local), Some(domain), None) = (parts.next(), parts.next(), parts.next()) else {
            return Err(EmailProblem::AtSign);
        };
        if !is_valid_local_part(local) {
            return Err(EmailProblem::LocalPart);
        }
        let ascii_domain = domain_to_ascii(domain).ok_or(EmailProblem::Domain)?;

        let local_folded: String = local.to_lowercase().nfkc().collect();
        if !is_valid_local_part(&local_folded) {
            return Err(EmailProblem::LocalPart);
        }
        let normalized = format!("{local_folded}@{ascii_domain}");
        if normalized.len() > Self::MAX_LENGTH {
            return Err(EmailProblem::TooLong);
        }
        Ok(NormalizedEmail {
            display,
            normalized,
        })
    }

    /// The ASCII domain of the normalised address.
    pub fn domain(&self) -> &str {
        self.normalized
            .rsplit_once('@')
            .map_or("", |(_, domain)| domain)
    }
}

impl std::fmt::Display for NormalizedEmail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.display)
    }
}

/// Dot-atom of RFC 5322 `atext` characters, extended with any non-ASCII
/// character (RFC 6531), 1 to 64 bytes.
fn is_valid_local_part(local: &str) -> bool {
    !local.is_empty()
        && local.len() <= NormalizedEmail::MAX_LOCAL_LENGTH
        && !local.starts_with('.')
        && !local.ends_with('.')
        && !local.contains("..")
        && local
            .chars()
            .all(|c| c == '.' || !c.is_ascii() || is_atext(c))
}

fn is_atext(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(
            c,
            '!' | '#'
                | '$'
                | '%'
                | '&'
                | '\''
                | '*'
                | '+'
                | '-'
                | '/'
                | '='
                | '?'
                | '^'
                | '_'
                | '`'
                | '{'
                | '|'
                | '}'
                | '~'
        )
}

/// Zero-width, bidi and other format characters that render as nothing.
fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00ad}'
            | '\u{034f}'
            | '\u{061c}'
            | '\u{115f}'
            | '\u{1160}'
            | '\u{17b4}'
            | '\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{fff8}'
            | '\u{e0000}'..='\u{e0fff}'
    )
}

/// IDNA (UTS 46) to ASCII with STD3 rules and DNS length checks, then the
/// mail-specific rules: a dot, and a TLD that isn't all digits.
fn domain_to_ascii(domain: &str) -> Option<String> {
    if domain.is_empty() {
        return None;
    }
    let ascii = idna::domain_to_ascii_strict(domain).ok()?;
    if ascii.is_empty() || ascii.len() > NormalizedEmail::MAX_DOMAIN_LENGTH || !ascii.contains('.')
    {
        return None;
    }
    let tld = ascii.rsplit('.').next()?;
    if tld.is_empty() || tld.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(ascii.to_ascii_lowercase())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn normalized(input: &str) -> String {
        NormalizedEmail::parse(input).unwrap().normalized
    }

    #[test]
    fn trims_and_lowercases() {
        let email = NormalizedEmail::parse("  Jan.Jansen@Example.COM \n").unwrap();
        assert_eq!(email.display, "Jan.Jansen@Example.COM");
        assert_eq!(email.normalized, "jan.jansen@example.com");
        assert_eq!(email.domain(), "example.com");
        assert_eq!(email.to_string(), "Jan.Jansen@Example.COM");
    }

    #[test]
    fn keeps_plus_tags_and_dots() {
        assert_eq!(normalized("User+Tag@example.com"), "user+tag@example.com");
        assert_eq!(normalized("j.a.n@gmail.com"), "j.a.n@gmail.com");
        assert_ne!(normalized("j.a.n@gmail.com"), normalized("jan@gmail.com"));
        assert_eq!(
            normalized("o'brien{x}|y~z@example.com"),
            "o'brien{x}|y~z@example.com"
        );
    }

    #[test]
    fn internationalised_addresses() {
        assert_eq!(normalized("jan@B\u{fc}cher.de"), "jan@xn--bcher-kva.de");
        assert_eq!(normalized("jan@xn--bcher-kva.de"), "jan@xn--bcher-kva.de");
        assert_eq!(
            normalized("J\u{dc}RGEN@example.de"),
            "j\u{fc}rgen@example.de"
        );
        // Full-width @ and dot (from some IMEs) normalise to ASCII.
        assert_eq!(
            normalized("Jan\u{ff20}example\u{ff0e}com"),
            "jan@example.com"
        );
        // Decomposed and precomposed forms are the same account.
        assert_eq!(
            normalized("jose\u{301}@example.com"),
            normalized("jos\u{e9}@example.com")
        );
    }

    /// Characters where case mapping and Unicode normalisation interact:
    /// compatibility forms (full width, ligatures, Kelvin and Ohm signs,
    /// roman numerals), letters whose lowercase is longer or composes
    /// differently (`İ`, `ẞ`, `ǅ`, final sigma), combining marks that only
    /// compose with the lowercase letter (`W` + ring, `J` + caron), and the
    /// characters `parse` refuses (`@`, spaces, controls, invisibles).
    const TRICKY: &[char] = &[
        'A', 'Z', 'a', 'z', '0', '9', '.', '+', '-', '_', '\'', '~', '!', '#', '{', '|', '\u{c9}',
        '\u{e9}', '\u{dc}', '\u{fc}', '\u{df}', '\u{1e9e}', '\u{130}', '\u{131}', '\u{3a3}',
        '\u{3c2}', '\u{3c3}', '\u{390}', '\u{3f4}', '\u{212a}', '\u{212b}', '\u{2126}', '\u{fb01}',
        '\u{fb00}', '\u{2168}', '\u{2178}', '\u{2460}', '\u{ff21}', '\u{ff41}', '\u{ff20}',
        '\u{ff0e}', 'W', 'J', 'Y', 'w', 'j', '\u{30a}', '\u{30c}', '\u{301}', '\u{308}', '\u{345}',
        '\u{1c4}', '\u{1c5}', '\u{1c6}', '\u{149}', '\u{1e98}', '\u{1f0}', '\u{13a0}', '\u{ab70}',
        '\u{1c90}', '\u{10d0}', '\u{24b6}', '\u{1d2c}', '\u{fb8e}',
    ];

    /// What `parse` refuses inside an address.
    const REFUSED: &[char] = &[
        '\u{3000}', '\u{200b}', '\u{202e}', '\u{0}', '@', ' ', '"', ',',
    ];

    fn tricky_text(max: usize) -> impl proptest::strategy::Strategy<Value = String> {
        use proptest::prelude::*;
        proptest::collection::vec(
            prop_oneof![
                16 => proptest::sample::select(TRICKY),
                2 => any::<char>(),
                1 => proptest::sample::select(REFUSED),
            ],
            1..max,
        )
        .prop_map(|chars| chars.into_iter().collect())
    }

    fn domain() -> impl proptest::strategy::Strategy<Value = String> {
        use proptest::prelude::*;
        prop_oneof![
            proptest::sample::select(
                &[
                    "example.com",
                    "Example.COM",
                    "B\u{fc}cher.de",
                    "B\u{dc}CHER.de",
                    "xn--bcher-kva.de",
                    "\u{ff45}\u{ff58}\u{ff41}\u{ff4d}\u{ff50}\u{ff4c}\u{ff45}.com",
                    "stra\u{df}e.de",
                    "STRASSE.de",
                    "\u{3a3}\u{399}\u{3a3}\u{3a5}\u{3a6}\u{39f}\u{3a3}.gr",
                    "\u{130}stanbul.tr",
                    "sub.example.co.uk",
                ][..]
            )
            .prop_map(str::to_owned),
            (tricky_text(12), tricky_text(5)).prop_map(|(label, tld)| format!("{label}.{tld}")),
        ]
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(20_000))]

        /// Rule 15: one normalisation, so an address and its normalised
        /// form are one account. Whatever `parse` accepts, its normalised
        /// form (and its display form) parse again to the same key.
        #[test]
        fn normalisation_is_idempotent(local in tricky_text(20), domain in domain()) {
            let input = format!("{local}@{domain}");
            if let Ok(first) = NormalizedEmail::parse(&input) {
                let again = NormalizedEmail::parse(&first.normalized);
                proptest::prop_assert_eq!(
                    again.as_ref().map(|email| email.normalized.as_str()),
                    Ok(first.normalized.as_str()),
                    "normalised form of {:?}", input
                );
                let display = NormalizedEmail::parse(&first.display);
                proptest::prop_assert_eq!(
                    display.as_ref().map(|email| email.normalized.as_str()),
                    Ok(first.normalized.as_str()),
                    "display form of {:?}", input
                );
            }
        }
    }

    /// The generators above produce enough valid addresses for the
    /// property to mean something (a change that made nearly every
    /// generated address invalid would make it pass vacuously).
    #[test]
    fn the_generators_make_valid_addresses() {
        use proptest::strategy::{Strategy as _, ValueTree as _};
        let mut runner = proptest::test_runner::TestRunner::deterministic();
        let strategy = (tricky_text(20), domain());
        let (mut valid, mut changed) = (0, 0);
        for _ in 0..2_000 {
            let (local, domain) = strategy.new_tree(&mut runner).unwrap().current();
            let input = format!("{local}@{domain}");
            if let Ok(email) = NormalizedEmail::parse(&input) {
                valid += 1;
                changed += usize::from(email.normalized != input);
            }
        }
        assert!(valid > 400, "{valid} of 2000 valid");
        assert!(changed > 200, "{changed} of 2000 changed by normalisation");
    }

    #[test]
    fn normalisation_examples_are_idempotent() {
        for input in [
            "Jan.Jansen@Example.COM",
            "jan@B\u{fc}cher.de",
            "J\u{dc}RGEN@example.de",
            "\u{130}stanbul@example.com",
            "Stra\u{df}e@example.com",
            "user+tag@sub.example.co.uk",
        ] {
            let once = normalized(input);
            assert_eq!(normalized(&once), once, "{input}");
        }
    }

    #[test]
    fn refuses_malformed_addresses() {
        let cases: &[(&str, EmailProblem)] = &[
            ("", EmailProblem::Empty),
            ("   ", EmailProblem::Empty),
            ("jan", EmailProblem::AtSign),
            ("a@b@example.com", EmailProblem::AtSign),
            ("jan @example.com", EmailProblem::InvalidCharacter),
            ("jan@exa mple.com", EmailProblem::InvalidCharacter),
            ("jan\n@example.com", EmailProblem::InvalidCharacter),
            ("jan\u{0}@example.com", EmailProblem::InvalidCharacter),
            ("ja\u{200b}n@example.com", EmailProblem::InvalidCharacter),
            ("jan@exam\u{202e}ple.com", EmailProblem::InvalidCharacter),
            ("\u{feff}jan@example.com", EmailProblem::InvalidCharacter),
            ("@example.com", EmailProblem::LocalPart),
            (".jan@example.com", EmailProblem::LocalPart),
            ("jan.@example.com", EmailProblem::LocalPart),
            ("ja..n@example.com", EmailProblem::LocalPart),
            ("\"jan\"@example.com", EmailProblem::LocalPart),
            ("jan<x>@example.com", EmailProblem::LocalPart),
            ("jan(comment)@example.com", EmailProblem::LocalPart),
            ("jan,x@example.com", EmailProblem::LocalPart),
            ("jan\\x@example.com", EmailProblem::LocalPart),
            ("jan@", EmailProblem::Domain),
            ("jan@localhost", EmailProblem::Domain),
            ("jan@example..com", EmailProblem::Domain),
            ("jan@.example.com", EmailProblem::Domain),
            ("jan@example.com.", EmailProblem::Domain),
            ("jan@-example.com", EmailProblem::Domain),
            ("jan@exa_mple.com", EmailProblem::Domain),
            ("jan@1.2.3.4", EmailProblem::Domain),
            ("jan@[127.0.0.1]", EmailProblem::Domain),
            ("jan@example.com:25", EmailProblem::Domain),
            ("jan@example.com/x", EmailProblem::Domain),
        ];
        for (input, problem) in cases {
            assert_eq!(NormalizedEmail::parse(input), Err(*problem), "{input:?}");
        }
    }

    #[test]
    fn length_limits() {
        let local64 = "a".repeat(64);
        assert!(NormalizedEmail::parse(&format!("{local64}@example.com")).is_ok());
        assert_eq!(
            NormalizedEmail::parse(&format!("{}@example.com", "a".repeat(65))),
            Err(EmailProblem::LocalPart)
        );
        // 64 bytes, not 64 characters: 33 two-byte letters are too many.
        assert_eq!(
            NormalizedEmail::parse(&format!("{}@example.com", "\u{e9}".repeat(33))),
            Err(EmailProblem::LocalPart)
        );

        let label = "a".repeat(63);
        let domain_253 = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        assert_eq!(domain_253.len(), 253);
        // A 253-byte domain is fine on its own, but the total limit applies.
        assert_eq!(
            NormalizedEmail::parse(&format!("x@{domain_253}")),
            Err(EmailProblem::TooLong)
        );
        let domain_254 = format!("{label}.{label}.{label}.{}", "b".repeat(62));
        assert_eq!(
            NormalizedEmail::parse(&format!("x@{domain_254}")),
            Err(EmailProblem::Domain)
        );
        assert_eq!(
            NormalizedEmail::parse(&format!("x@{}.com", "a".repeat(64))),
            Err(EmailProblem::Domain),
            "label over 63"
        );

        // Exactly 254 in total.
        let domain_189 = format!("{label}.{label}.{}", "c".repeat(61));
        assert_eq!(domain_189.len(), 189);
        let email = format!("{local64}@{domain_189}");
        assert_eq!(email.len(), 254);
        assert!(NormalizedEmail::parse(&email).is_ok());
        let domain_190 = format!("{label}.{label}.{}", "c".repeat(62));
        let email = format!("{local64}@{domain_190}");
        assert_eq!(email.len(), 255);
        assert_eq!(NormalizedEmail::parse(&email), Err(EmailProblem::TooLong));

        assert_eq!(
            NormalizedEmail::parse(&"a".repeat(10_000)),
            Err(EmailProblem::TooLong)
        );
    }
}
