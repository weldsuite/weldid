//! Renders every auth email, in en and nl and both brand shapes, to HTML
//! files (and the plain text next to them) to look at in a browser:
//!
//! ```text
//! cargo run -p weldid-mail --example preview -- <dir>
//! ```
//!
//! Without `<dir>` the files go to `weldid-mail-preview` in the temp dir.

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::PathBuf;

use time::macros::datetime;
use weldid_core::locale::Locale;
use weldid_mail::{AuthEmail, MailBranding, SecondFactor, render};

fn emails() -> Vec<(&'static str, AuthEmail)> {
    let when = datetime!(2026-11-16 14:05 UTC);
    let code = || "482913".to_owned();
    vec![
        (
            "verify-email",
            AuthEmail::VerifyEmail {
                code: code(),
                minutes: 10,
            },
        ),
        (
            "sign-in-code",
            AuthEmail::SignInCode {
                code: code(),
                minutes: 10,
            },
        ),
        (
            "password-reset",
            AuthEmail::PasswordReset {
                code: code(),
                minutes: 10,
            },
        ),
        (
            "email-change-code",
            AuthEmail::EmailChangeCode {
                code: code(),
                minutes: 10,
            },
        ),
        (
            "email-changed",
            AuthEmail::EmailChanged {
                new_email: "ann.new@example.com".to_owned(),
            },
        ),
        ("password-changed", AuthEmail::PasswordChanged { when }),
        (
            "new-sign-in",
            AuthEmail::NewSignIn {
                when,
                device: "Firefox on Windows".to_owned(),
                ip: "203.0.113.24".to_owned(),
            },
        ),
        ("sign-up-attempt", AuthEmail::SignUpAttempt),
        (
            "second-factor-added-app",
            AuthEmail::SecondFactorAdded {
                kind: SecondFactor::AuthenticatorApp,
            },
        ),
        (
            "second-factor-added-passkey",
            AuthEmail::SecondFactorAdded {
                kind: SecondFactor::Passkey,
            },
        ),
        (
            "second-factor-added-recovery",
            AuthEmail::SecondFactorAdded {
                kind: SecondFactor::RecoveryCodes,
            },
        ),
        (
            "second-factor-removed-passkey",
            AuthEmail::SecondFactorRemoved {
                kind: SecondFactor::Passkey,
            },
        ),
    ]
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::args_os().nth(1).map_or_else(
        || std::env::temp_dir().join("weldid-mail-preview"),
        PathBuf::from,
    );
    std::fs::create_dir_all(&dir)?;
    let mut index = String::from("<!DOCTYPE html><meta charset=\"utf-8\"><ul>");
    // The logo URL is a placeholder: point it at a real file, or let the
    // browser show the alt text.
    let brands = [
        ("wordmark", "WeldSuite", None),
        (
            "logo",
            "Acme Cloud",
            Some("https://auth.example.com/assets/logo.png"),
        ),
    ];
    for (brand_key, product_name, logo_url) in brands {
        let branding = MailBranding {
            product_name: product_name.to_owned(),
            logo_url: logo_url.map(str::to_owned),
        };
        for (name, email) in emails() {
            for locale in [Locale::En, Locale::Nl] {
                let rendered = render(&email, locale, &branding)?;
                let file = format!("{name}.{}.{brand_key}", locale.as_str());
                std::fs::write(dir.join(format!("{file}.html")), &rendered.html)?;
                std::fs::write(
                    dir.join(format!("{file}.txt")),
                    format!("Subject: {}\n\n{}\n", rendered.subject, rendered.text),
                )?;
                write!(
                    index,
                    "<li><a href=\"{file}.html\">{file}</a> (<a href=\"{file}.txt\">text</a>)</li>"
                )?;
            }
        }
    }
    index.push_str("</ul>");
    std::fs::write(dir.join("index.html"), index)?;
    writeln!(std::io::stdout(), "{}", dir.display())?;
    Ok(())
}
