//! Enterprise SSO (phase 5): the rules for the email domains a workspace's
//! connection serves, and the DNS TXT record that proves a domain. See
//! ARCHITECTURE.md ("Enterprise SSO") and rules 6 and 13.
//!
//! A domain is proven with a TXT record at `_weldsuite-sso.<domain>` whose
//! value is `weldsuite-sso-verification=<token>`, the same record ADR
//! SEC-010 uses on WeldSuite Global. Each claim of a domain gets a fresh
//! 128-bit token ([`new_token`], 32 hex characters).
//!
//! [`normalize_domain`] is the one parser of a claimed domain: lowercase
//! ASCII (an internationalised name becomes its `xn--` form), at least two
//! labels, never an IP address, never a public suffix on its own (`com`,
//! `co.uk`), and never a public mailbox provider's domain
//! ([`is_public_mailbox_domain`]): nobody can prove those, and a claim on one
//! is refused up front.

use crate::crypto::random_bytes;

/// The label in front of a domain where its proof lives.
pub const RECORD_LABEL: &str = "_weldsuite-sso";
/// What the TXT record's value starts with; the token follows.
pub const RECORD_PREFIX: &str = "weldsuite-sso-verification=";

/// Domains of public mailbox providers (the list WeldSuite's own SSO
/// settings use). Everybody's address there is the provider's, so no
/// workspace may claim one.
pub const PUBLIC_MAILBOX_DOMAINS: &[&str] = &[
    "gmail.com",
    "googlemail.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "msn.com",
    "yahoo.com",
    "ymail.com",
    "icloud.com",
    "me.com",
    "mac.com",
    "aol.com",
    "proton.me",
    "protonmail.com",
    "pm.me",
    "gmx.com",
    "gmx.net",
    "gmx.de",
    "web.de",
    "mail.com",
    "zoho.com",
    "yandex.com",
    "yandex.ru",
    "hey.com",
    "fastmail.com",
    "tutanota.com",
    "tuta.io",
    "qq.com",
    "163.com",
    "126.com",
    "naver.com",
    "hotmail.nl",
    "live.nl",
    "outlook.nl",
    "hotmail.be",
    "live.be",
    "outlook.be",
    "hotmail.fr",
    "live.fr",
    "outlook.fr",
    "hotmail.de",
    "outlook.de",
    "hotmail.co.uk",
    "live.co.uk",
    "yahoo.co.uk",
    "yahoo.fr",
    "yahoo.de",
    "ziggo.nl",
    "kpnmail.nl",
    "planet.nl",
    "home.nl",
    "hetnet.nl",
    "telenet.be",
    "skynet.be",
    "orange.fr",
    "free.fr",
    "wanadoo.fr",
    "laposte.net",
    "t-online.de",
    "btinternet.com",
    "privaterelay.appleid.com",
];

/// Why a claimed domain was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DomainProblem {
    /// Not a host name: empty, a single label, an IP address, a URL, a
    /// character outside letters, digits, `-` and `.`, or too long.
    #[error("not a valid domain name")]
    Invalid,
    /// A public mailbox provider's domain (`gmail.com`, `outlook.com`, …).
    #[error("a public mailbox provider's domain")]
    PublicMailbox,
    /// A public suffix on its own (`com`, `co.uk`): no one owns it.
    #[error("a public suffix")]
    PublicSuffix,
}

/// A claimed domain in its one stored form: trimmed, without a trailing
/// dot, IDNA to ASCII (UTS 46, STD3 rules), lowercase. Refuses what
/// [`DomainProblem`] lists. The domain of a normalised email address
/// (`weldid_core::email::NormalizedEmail::domain`) is in the same form, so
/// the two compare as strings.
pub fn normalize_domain(input: &str) -> Result<String, DomainProblem> {
    let trimmed = input.trim();
    let trimmed = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if trimmed.is_empty() || trimmed.len() > 253 * 4 {
        return Err(DomainProblem::Invalid);
    }
    let ascii = idna::domain_to_ascii_strict(trimmed)
        .map_err(|_| DomainProblem::Invalid)?
        .to_ascii_lowercase();
    if !is_host_name(&ascii) {
        return Err(DomainProblem::Invalid);
    }
    if is_public_mailbox_domain(&ascii) {
        return Err(DomainProblem::PublicMailbox);
    }
    // A registrable part must remain once the public suffix is taken off.
    if psl::domain_str(&ascii).is_none() {
        return Err(DomainProblem::PublicSuffix);
    }
    Ok(ascii)
}

/// Two or more labels of `[a-z0-9-]`, 1 to 63 bytes each and not starting
/// or ending with `-`, at most 253 bytes, and a top-level label that isn't
/// all digits (no IPv4 address).
fn is_host_name(name: &str) -> bool {
    if name.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = name.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    let labels_ok = labels.iter().all(|label| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    });
    labels_ok
        && labels
            .last()
            .is_some_and(|tld| !tld.bytes().all(|b| b.is_ascii_digit()))
}

/// True for a public mailbox provider's domain (exact, lowercase ASCII).
pub fn is_public_mailbox_domain(domain: &str) -> bool {
    PUBLIC_MAILBOX_DOMAINS.contains(&domain)
}

/// A fresh proof token: 128 random bits as 32 lowercase hex characters.
pub fn new_token() -> String {
    hex::encode(random_bytes::<16>())
}

/// The fully qualified name to look the proof up at:
/// `_weldsuite-sso.<domain>.`. The trailing dot keeps a resolver's search
/// domains out of it (`ndots` in a Kubernetes pod would otherwise try
/// `_weldsuite-sso.acme.com.<namespace>.svc.cluster.local` first).
pub fn record_lookup_name(domain: &str) -> String {
    format!("{RECORD_LABEL}.{domain}.")
}

/// The record name as an admin types it into their DNS:
/// `_weldsuite-sso.<domain>`.
pub fn record_name(domain: &str) -> String {
    format!("{RECORD_LABEL}.{domain}")
}

/// The record's value: `weldsuite-sso-verification=<token>`.
pub fn record_value(token: &str) -> String {
    format!("{RECORD_PREFIX}{token}")
}

/// Whether one of the TXT records found holds exactly the value of
/// `token` (surrounding whitespace aside). Each record is the
/// concatenation of its character strings.
pub fn records_prove(records: &[String], token: &str) -> bool {
    let expected = record_value(token);
    records.iter().any(|record| record.trim() == expected)
}

/// A display name of a connection ("Acme SSO"): trimmed, 1 to 64
/// characters, no control, zero-width or bidirectional characters (it is
/// shown on the sign-in page to anyone who types an address of the domain).
pub fn clean_display_name(raw: &str) -> Option<String> {
    let name: String = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let ok = !name.is_empty()
        && name.chars().count() <= 64
        && !name.chars().any(|c| c.is_control() || is_invisible(c));
    ok.then_some(name)
}

/// Zero-width, bidirectional and other format characters.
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

/// The opaque reference of a workspace (WeldSuite's `workspaces.id`): 1 to
/// 64 of `[A-Za-z0-9_-]`. WeldID never interprets it.
pub fn is_valid_tenant_ref(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn domains_are_normalised_to_lowercase_ascii() {
        for (input, expected) in [
            ("acme.com", "acme.com"),
            (" Acme.COM ", "acme.com"),
            ("acme.com.", "acme.com"),
            ("eu.acme.co.uk", "eu.acme.co.uk"),
            ("acme.co.uk", "acme.co.uk"),
            ("bücher.de", "xn--bcher-kva.de"),
            ("xn--bcher-kva.de", "xn--bcher-kva.de"),
            ("my-company.nl", "my-company.nl"),
        ] {
            assert_eq!(normalize_domain(input).as_deref(), Ok(expected), "{input}");
        }
    }

    #[test]
    fn hosts_that_are_not_domains_are_refused() {
        for input in [
            "",
            ".",
            "acme",
            "localhost",
            "127.0.0.1",
            "10.0.0.1",
            "[::1]",
            "https://acme.com",
            "acme.com/path",
            "ada@acme.com",
            "acme..com",
            "-acme.com",
            "acme-.com",
            "acme.com:443",
            "acme .com",
            "_weldsuite-sso.acme.com",
            &format!("{}.com", "a".repeat(64)),
            &format!("{}.com", "a.".repeat(130)),
        ] {
            assert_eq!(
                normalize_domain(input),
                Err(DomainProblem::Invalid),
                "{input:?}"
            );
        }
    }

    #[test]
    fn public_mailbox_domains_are_refused() {
        for input in [
            "gmail.com",
            "Outlook.com",
            "hotmail.co.uk",
            "proton.me",
            "ziggo.nl",
        ] {
            assert_eq!(
                normalize_domain(input),
                Err(DomainProblem::PublicMailbox),
                "{input}"
            );
        }
        // A company's own subdomain of nothing public is fine.
        assert!(normalize_domain("mail.acme.com").is_ok());
    }

    #[test]
    fn public_suffixes_alone_are_refused() {
        for input in ["co.uk", "com.au", "github.io", "s3.amazonaws.com"] {
            assert_eq!(
                normalize_domain(input),
                Err(DomainProblem::PublicSuffix),
                "{input}"
            );
        }
        assert!(normalize_domain("acme.github.io").is_ok());
    }

    #[test]
    fn the_record_and_its_proof() {
        let token = new_token();
        assert_eq!(token.len(), 32);
        assert!(
            token
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        assert_ne!(token, new_token());
        assert_eq!(record_name("acme.com"), "_weldsuite-sso.acme.com");
        assert_eq!(record_lookup_name("acme.com"), "_weldsuite-sso.acme.com.");
        let value = record_value(&token);
        assert!(value.starts_with("weldsuite-sso-verification="));
        assert!(records_prove(
            &["v=spf1 -all".to_owned(), format!(" {value} ")],
            &token
        ));
        assert!(!records_prove(&[record_value("other")], &token));
        assert!(!records_prove(&[format!("{value}x")], &token));
        assert!(!records_prove(std::slice::from_ref(&token), &token));
        assert!(!records_prove(&[], &token));
    }

    #[test]
    fn display_names_are_one_visible_line() {
        assert_eq!(
            clean_display_name("  Acme   SSO "),
            Some("Acme SSO".to_owned())
        );
        assert_eq!(clean_display_name(""), None);
        assert_eq!(clean_display_name("Acme\u{202e}OSS"), None);
        assert_eq!(clean_display_name("Acme\u{0}"), None);
        assert_eq!(clean_display_name(&"a".repeat(65)), None);
    }

    #[test]
    fn tenant_refs_are_opaque_but_bounded() {
        assert!(is_valid_tenant_ref("ws_01JD7Q4V9Z8K3M2N6P5R4S3T2W"));
        assert!(!is_valid_tenant_ref(""));
        assert!(!is_valid_tenant_ref("ws 1"));
        assert!(!is_valid_tenant_ref("ws/1"));
        assert!(!is_valid_tenant_ref(&"a".repeat(65)));
    }
}
