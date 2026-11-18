//! Every auth email, rendered through the public API in both locales and
//! both brand shapes.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::sync::Arc;

use time::macros::datetime;
use weldid_core::locale::Locale;
use weldid_mail::{AuthEmail, MailBranding, Mailer, MemoryMailer, SecondFactor, render};

const LOCALES: [Locale; 2] = [Locale::En, Locale::Nl];

fn code(code: &str) -> [AuthEmail; 4] {
    let (code, minutes) = (code.to_owned(), 10);
    [
        AuthEmail::VerifyEmail {
            code: code.clone(),
            minutes,
        },
        AuthEmail::SignInCode {
            code: code.clone(),
            minutes,
        },
        AuthEmail::PasswordReset {
            code: code.clone(),
            minutes,
        },
        AuthEmail::EmailChangeCode { code, minutes },
    ]
}

/// One of each email, and each second factor.
fn every_email() -> Vec<AuthEmail> {
    let when = datetime!(2026-11-16 14:05 UTC);
    let mut all = code("482913").to_vec();
    all.extend([
        AuthEmail::EmailChanged {
            new_email: "ann.new@example.com".to_owned(),
        },
        AuthEmail::PasswordChanged { when },
        AuthEmail::NewSignIn {
            when,
            device: "Firefox on Windows".to_owned(),
            ip: "203.0.113.24".to_owned(),
        },
        AuthEmail::SignUpAttempt,
    ]);
    for kind in [
        SecondFactor::AuthenticatorApp,
        SecondFactor::Passkey,
        SecondFactor::RecoveryCodes,
    ] {
        all.push(AuthEmail::SecondFactorAdded { kind });
        all.push(AuthEmail::SecondFactorRemoved { kind });
    }
    all
}

/// A logo the install serves itself.
const LOGO: &str = "https://auth.example.com/assets/logo-3f9a1c.png";
const DOCTYPE_ID: &str = "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd";

fn branding(name: &str) -> MailBranding {
    MailBranding {
        product_name: name.to_owned(),
        logo_url: None,
    }
}

fn with_logo(name: &str, logo: &str) -> MailBranding {
    MailBranding {
        product_name: name.to_owned(),
        logo_url: Some(logo.to_owned()),
    }
}

#[test]
fn every_email_renders_in_en_and_nl() {
    weldid_mail::check_catalog().expect("catalog");
    for brand in [branding("WeldSuite"), with_logo("Acme Cloud", LOGO)] {
        for email in every_email() {
            let en = render(&email, Locale::En, &brand).expect("en");
            let nl = render(&email, Locale::Nl, &brand).expect("nl");
            for (locale, rendered) in [("en", &en), ("nl", &nl)] {
                let what = format!("{} {locale} {}", email.template_id(), brand.product_name);
                assert!(!rendered.subject.is_empty(), "{what}");
                assert!(
                    !rendered.subject.contains(['\r', '\n']),
                    "{what}: {}",
                    rendered.subject
                );
                assert!(rendered.html.starts_with("<!DOCTYPE html"), "{what}");
                assert!(
                    rendered
                        .html
                        .contains(&format!("<html dir=\"ltr\" lang=\"{locale}\">")),
                    "{what}"
                );
                for part in [&rendered.subject, &rendered.html, &rendered.text] {
                    assert!(
                        !part.contains("{{") && !part.contains("}}"),
                        "{what}: {part}"
                    );
                }
                let sent_via = if locale == "en" {
                    "Sent via"
                } else {
                    "Verzonden via"
                };
                assert!(
                    rendered.text.ends_with(&format!("{sent_via} WeldSuite")),
                    "{what}"
                );
                // Nothing points anywhere the install didn't configure.
                let html = rendered.html.replace(DOCTYPE_ID, "").replace(LOGO, "");
                for url in ["http://", "https://", "href="] {
                    assert!(!html.contains(url), "{what}: {url}");
                    assert!(!rendered.text.contains(url), "{what}: {url}");
                }
            }
            assert_ne!(en.subject, nl.subject, "{}", email.template_id());
            assert_ne!(en.text, nl.text, "{}", email.template_id());
        }
    }
}

#[test]
fn codes_are_in_the_subject_the_html_and_the_text() {
    for email in code("482913") {
        for locale in LOCALES {
            let rendered = render(&email, locale, &branding("WeldSuite")).expect("renders");
            assert!(
                rendered.subject.ends_with(": 482913"),
                "{}",
                rendered.subject
            );
            assert!(rendered.html.contains(">482913</p>"));
            assert!(rendered.text.contains("\n\n482913\n\n"));
            assert!(rendered.text.contains(" 10 "));
        }
    }
}

/// Rule 10 (GHSA-v333-7h2p-5fhv): every value an email prints that came
/// from outside WeldID's own text (an address, the device and IP of a
/// sign-in, the workspace's product name and logo URL, and the codes, which
/// are WeldID's own but printed the same way) is escaped in the HTML part,
/// in every email, locale and brand shape. The subject and the plain text
/// aren't HTML and carry the value as written.
#[test]
fn user_values_are_escaped() {
    const HOSTILE: &str = "x\"'><script>alert(1)</script><img src=x onerror=alert(2)>&amp;";
    let when = datetime!(2026-11-16 14:05 UTC);
    let mut emails = code(HOSTILE).to_vec();
    emails.extend([
        AuthEmail::EmailChanged {
            new_email: format!("{HOSTILE}@example.com"),
        },
        AuthEmail::NewSignIn {
            when,
            device: HOSTILE.to_owned(),
            ip: HOSTILE.to_owned(),
        },
    ]);
    // The rest print no outside value but the brand.
    emails.extend(every_email().into_iter().filter(|email| {
        matches!(
            email,
            AuthEmail::PasswordChanged { .. }
                | AuthEmail::SignUpAttempt
                | AuthEmail::SecondFactorAdded { .. }
                | AuthEmail::SecondFactorRemoved { .. }
        )
    }));
    let logo = format!("https://auth.example.com/assets/logo.png?{HOSTILE}");
    let escaped_markup = "&lt;script&gt;alert(1)&lt;/script&gt;";
    for brand in [branding(HOSTILE), with_logo(HOSTILE, &logo)] {
        for email in &emails {
            for locale in LOCALES {
                let rendered = render(email, locale, &brand).expect("renders");
                let what = format!(
                    "{} {locale:?} logo={}",
                    email.template_id(),
                    brand.logo_url.is_some()
                );
                // (The logo shape has its own `<img`, with the URL escaped
                // in its `src`.)
                for raw in ["<script", "<img src=x", "\"'>"] {
                    assert!(!rendered.html.contains(raw), "{what}: {raw} in the HTML");
                }
                assert!(rendered.html.contains(escaped_markup), "{what}");
                // An `&` the value carried is escaped too, not taken as an
                // entity.
                assert!(rendered.html.contains("&amp;amp;"), "{what}");
            }
        }
    }
    // As written in the subject and the text.
    let rendered = render(
        &AuthEmail::NewSignIn {
            when,
            device: HOSTILE.to_owned(),
            ip: "203.0.113.24".to_owned(),
        },
        Locale::En,
        &branding(HOSTILE),
    )
    .expect("renders");
    assert!(rendered.subject.contains(HOSTILE));
    assert!(rendered.text.contains(HOSTILE));
}

#[test]
fn the_header_shows_the_logo_or_a_wordmark() {
    let email = AuthEmail::SignUpAttempt;
    let logo = render(&email, Locale::En, &with_logo("Acme Cloud", LOGO)).expect("renders");
    assert!(logo.html.contains(&format!(
        "<img alt=\"Acme Cloud\" height=\"28\" src=\"{LOGO}\""
    )));
    assert!(!logo.html.contains(">Acme Cloud</p>"));
    assert!(logo.html.contains(">Sent via WeldSuite</p>"));
    assert!(logo.text.starts_with(
        "Sign up

"
    ));
    assert!(logo.text.ends_with(
        "

Sent via WeldSuite"
    ));

    let wordmark = render(&email, Locale::Nl, &branding("Acme Cloud")).expect("renders");
    assert!(!wordmark.html.contains("<img"));
    assert!(wordmark.html.contains(">Acme Cloud</p>"));
    assert!(wordmark.html.contains(">Verzonden via WeldSuite</p>"));
    assert!(wordmark.text.starts_with(
        "Acme Cloud

"
    ));
    assert!(wordmark.text.ends_with(
        "

Verzonden via WeldSuite"
    ));
    assert_eq!(wordmark.subject, "Je hebt al een Acme Cloud-account");

    // A logo that isn't an absolute https URL is ignored, not rendered.
    for bad in [
        "http://auth.example.com/logo.png",
        "/assets/logo.png",
        "javascript:alert(1)",
    ] {
        let rendered = render(&email, Locale::En, &with_logo("Acme Cloud", bad)).expect("renders");
        assert!(!rendered.html.contains("<img"), "{bad}");
        assert!(rendered.html.contains(">Acme Cloud</p>"), "{bad}");
    }

    // The logo URL is escaped like any value.
    let quoted = "https://auth.example.com/logo.png?a=1&b=\"x\"";
    let rendered = render(&email, Locale::En, &with_logo("Acme", quoted)).expect("renders");
    assert!(
        rendered
            .html
            .contains("src=\"https://auth.example.com/logo.png?a=1&amp;b=%22x%22\"")
    );

    // No product name: the platform's own.
    let unnamed = render(&email, Locale::En, &branding("  ")).expect("renders");
    assert_eq!(
        unnamed.subject,
        "You already have an account with WeldSuite"
    );
}

#[test]
fn notices_carry_their_details() {
    let when = datetime!(2026-11-16 14:05 UTC);
    let email = AuthEmail::NewSignIn {
        when,
        device: "Firefox on Windows".to_owned(),
        ip: "203.0.113.24".to_owned(),
    };
    let en = render(&email, Locale::En, &branding("WeldSuite")).expect("en");
    assert!(
        en.text
            .contains("When: Monday, November 16, 2026, 2:05 PM UTC")
    );
    assert!(en.text.contains("Device: Firefox on Windows"));
    assert!(en.text.contains("IP address: 203.0.113.24"));
    let nl = render(&email, Locale::Nl, &branding("WeldSuite")).expect("nl");
    assert!(
        nl.text
            .contains("Wanneer: maandag 16 november 2026, 14:05 UTC")
    );

    let changed = AuthEmail::EmailChanged {
        new_email: "ann.new@example.com".to_owned(),
    };
    let rendered = render(&changed, Locale::En, &branding("WeldSuite")).expect("renders");
    assert!(
        rendered.html.contains(
            "<strong style=\"color:#09090b;font-weight:600\">ann.new@example.com</strong>"
        )
    );

    let added = render(
        &AuthEmail::SecondFactorAdded {
            kind: SecondFactor::Passkey,
        },
        Locale::Nl,
        &branding("WeldSuite"),
    )
    .expect("renders");
    assert_eq!(
        added.subject,
        "Er is een passkey toegevoegd aan je WeldSuite-account"
    );
}

#[tokio::test]
async fn the_memory_mailer_captures_rendered_mail() {
    let memory = Arc::new(MemoryMailer::new());
    let mailer: Arc<dyn Mailer> = memory.clone();
    let brand = branding("WeldSuite");

    let sign_in = render(
        &AuthEmail::SignInCode {
            code: "482913".to_owned(),
            minutes: 10,
        },
        Locale::Nl,
        &brand,
    )
    .expect("renders");
    mailer
        .send(sign_in.to("ann@example.com"))
        .await
        .expect("sent");
    let notice = render(
        &AuthEmail::NewSignIn {
            when: datetime!(2026-11-16 14:05 UTC),
            device: "Safari on iPhone".to_owned(),
            ip: "2001:db8::1".to_owned(),
        },
        Locale::Nl,
        &brand,
    )
    .expect("renders");
    mailer
        .send(notice.to("ann@example.com"))
        .await
        .expect("sent");

    assert_eq!(memory.sent_to("ann@example.com").len(), 2);
    assert_eq!(
        memory.last_code_for("ANN@example.com").as_deref(),
        Some("482913")
    );
    let last = memory.last_to("ann@example.com").expect("last");
    assert_eq!(last.subject, "Nieuwe inlog op je WeldSuite-account");
    assert!(!format!("{last:?}").contains("482913"));
}
