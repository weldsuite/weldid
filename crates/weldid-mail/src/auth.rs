//! The auth emails: which template each one uses, the values it fills in,
//! and [`render`].

use std::collections::BTreeMap;
use std::fmt;

use minijinja::Value;
use time::OffsetDateTime;
use weldid_core::locale::Locale;

use crate::catalog::{self, Brand};
use crate::date::format_when;
use crate::{OutgoingEmail, Result};

/// The longest device description an email shows, in characters. It comes
/// from the `User-Agent` header, which the client chooses.
const DEVICE_MAX_CHARS: usize = 120;

/// The product the emails speak for (`[branding]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailBranding {
    /// The header's wordmark when there is no logo, and the logo's alt text.
    pub product_name: String,
    /// The logo in the header: an absolute `https` URL the install serves
    /// itself (`{public_url}/assets/<hashed logo>`). Anything else is ignored
    /// and the wordmark is used.
    pub logo_url: Option<String>,
}

impl MailBranding {
    /// [`Self::logo_url`] when it is an absolute `https` URL with a host and
    /// no credentials, normalised as the URL parser writes it.
    fn logo(&self) -> Option<String> {
        let url = url::Url::parse(self.logo_url.as_deref()?.trim()).ok()?;
        let usable = url.scheme() == "https"
            && url.host_str().is_some_and(|host| !host.is_empty())
            && url.username().is_empty()
            && url.password().is_none();
        usable.then(|| url.to_string())
    }
}

/// A second factor that was added to or removed from an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SecondFactor {
    /// TOTP codes from an authenticator app.
    AuthenticatorApp,
    Passkey,
    /// A set of recovery codes (adding one replaces the previous set).
    RecoveryCodes,
}

impl SecondFactor {
    /// The template flag that picks this factor's variant.
    fn flag(self) -> &'static str {
        match self {
            SecondFactor::AuthenticatorApp => "authenticator_app",
            SecondFactor::Passkey => "passkey",
            SecondFactor::RecoveryCodes => "recovery_codes",
        }
    }
}

/// One auth email and what it says. `Debug` never shows a code.
#[derive(Clone, PartialEq, Eq)]
pub enum AuthEmail {
    /// Confirms the address of a new account (or one not verified yet).
    VerifyEmail {
        code: String,
        minutes: u32,
    },
    /// A code that signs the user in.
    SignInCode {
        code: String,
        minutes: u32,
    },
    /// A code that lets the user choose a new password.
    PasswordReset {
        code: String,
        minutes: u32,
    },
    /// Sent to the **new** address of an email change.
    EmailChangeCode {
        code: String,
        minutes: u32,
    },
    /// Sent to the **old** address once the change is done.
    EmailChanged {
        new_email: String,
    },
    PasswordChanged {
        when: OffsetDateTime,
    },
    /// `device` is a short description ("Firefox on Windows").
    NewSignIn {
        when: OffsetDateTime,
        device: String,
        ip: String,
    },
    /// Someone tried to sign up with an address that already has an
    /// account. The sign-up page answers as for a new address and this
    /// email tells the owner, so the page never reveals that the account
    /// exists.
    SignUpAttempt,
    SecondFactorAdded {
        kind: SecondFactor,
    },
    SecondFactorRemoved {
        kind: SecondFactor,
    },
}

impl AuthEmail {
    /// The catalog template (`catalog/{id}.json`). Safe to log.
    pub fn template_id(&self) -> &'static str {
        match self {
            AuthEmail::VerifyEmail { .. } => "auth.verify-email",
            AuthEmail::SignInCode { .. } => "auth.sign-in-code",
            AuthEmail::PasswordReset { .. } => "auth.password-reset",
            AuthEmail::EmailChangeCode { .. } => "auth.email-change-code",
            AuthEmail::EmailChanged { .. } => "auth.email-changed",
            AuthEmail::PasswordChanged { .. } => "auth.password-changed",
            AuthEmail::NewSignIn { .. } => "auth.new-sign-in",
            AuthEmail::SignUpAttempt => "auth.sign-up-attempt",
            AuthEmail::SecondFactorAdded { .. } => "auth.second-factor-added",
            AuthEmail::SecondFactorRemoved { .. } => "auth.second-factor-removed",
        }
    }
}

impl fmt::Debug for AuthEmail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = f.debug_struct("AuthEmail");
        out.field("template", &self.template_id());
        match self {
            AuthEmail::VerifyEmail { minutes, .. }
            | AuthEmail::SignInCode { minutes, .. }
            | AuthEmail::PasswordReset { minutes, .. }
            | AuthEmail::EmailChangeCode { minutes, .. } => {
                out.field("code", &"<redacted>").field("minutes", minutes);
            }
            AuthEmail::SecondFactorAdded { kind } | AuthEmail::SecondFactorRemoved { kind } => {
                out.field("kind", kind);
            }
            AuthEmail::EmailChanged { .. }
            | AuthEmail::PasswordChanged { .. }
            | AuthEmail::NewSignIn { .. }
            | AuthEmail::SignUpAttempt => {}
        }
        out.finish_non_exhaustive()
    }
}

/// A rendered email: subject, HTML and its plain-text alternative. `Debug`
/// shows none of them (they may hold a code).
#[derive(Clone, PartialEq, Eq)]
pub struct Rendered {
    pub subject: String,
    pub html: String,
    pub text: String,
}

impl Rendered {
    /// The email to hand to a [`Mailer`](crate::Mailer).
    pub fn to(self, to: impl Into<String>) -> OutgoingEmail {
        OutgoingEmail {
            to: to.into(),
            subject: self.subject,
            html: self.html,
            text: self.text,
        }
    }
}

impl fmt::Debug for Rendered {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Rendered").finish_non_exhaustive()
    }
}

fn text(value: &str) -> Value {
    Value::from(value)
}

/// At most [`DEVICE_MAX_CHARS`] characters, whitespace collapsed.
fn device_description(device: &str) -> String {
    let collapsed = device.split_whitespace().collect::<Vec<_>>().join(" ");
    match collapsed.char_indices().nth(DEVICE_MAX_CHARS) {
        Some((cut, _)) => format!("{}…", collapsed[..cut].trim_end()),
        None => collapsed,
    }
}

/// Renders `email` in `locale` for `branding`.
pub fn render(email: &AuthEmail, locale: Locale, branding: &MailBranding) -> Result<Rendered> {
    let product_name = match branding.product_name.trim() {
        "" => "WeldSuite",
        name => name,
    };
    let logo = branding.logo();
    let brand = logo.as_deref().map_or(Brand::Wordmark, Brand::Logo);

    let mut vars = BTreeMap::new();
    vars.insert("product_name".to_owned(), text(product_name));
    let mut flags = Vec::new();
    match email {
        AuthEmail::VerifyEmail { code, minutes }
        | AuthEmail::SignInCode { code, minutes }
        | AuthEmail::PasswordReset { code, minutes }
        | AuthEmail::EmailChangeCode { code, minutes } => {
            vars.insert("code".to_owned(), text(code.trim()));
            vars.insert("minutes".to_owned(), Value::from(*minutes));
        }
        AuthEmail::EmailChanged { new_email } => {
            vars.insert("new_email".to_owned(), text(new_email.trim()));
        }
        AuthEmail::PasswordChanged { when } => {
            vars.insert("when".to_owned(), Value::from(format_when(*when, locale)));
        }
        AuthEmail::NewSignIn { when, device, ip } => {
            vars.insert("when".to_owned(), Value::from(format_when(*when, locale)));
            vars.insert("device".to_owned(), Value::from(device_description(device)));
            vars.insert("ip".to_owned(), text(ip.trim()));
        }
        AuthEmail::SignUpAttempt => {}
        AuthEmail::SecondFactorAdded { kind } | AuthEmail::SecondFactorRemoved { kind } => {
            flags.push(kind.flag());
        }
    }
    catalog::render(
        email.template_id(),
        locale.as_str(),
        brand,
        product_name,
        &flags,
        vars,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn devices_are_cut_and_collapsed() {
        assert_eq!(
            device_description("  Firefox \n on   Windows "),
            "Firefox on Windows"
        );
        let long = "x".repeat(500);
        let cut = device_description(&long);
        assert_eq!(cut.chars().count(), DEVICE_MAX_CHARS + 1);
        assert!(cut.ends_with('…'));
    }

    #[test]
    fn only_absolute_https_logos_are_used() {
        let logo = |url: &str| {
            MailBranding {
                product_name: "Acme".to_owned(),
                logo_url: Some(url.to_owned()),
            }
            .logo()
        };
        assert_eq!(
            logo(" https://Auth.Example.com/assets/logo-3f9a.png ").as_deref(),
            Some("https://auth.example.com/assets/logo-3f9a.png")
        );
        for refused in [
            "http://auth.example.com/assets/logo.png",
            "/assets/logo.png",
            "assets/logo.png",
            "javascript:alert(1)",
            "data:image/png;base64,AAAA",
            "https://user:secret@auth.example.com/logo.png",
            "",
        ] {
            assert_eq!(logo(refused), None, "{refused}");
        }
        let none = MailBranding {
            product_name: "Acme".to_owned(),
            logo_url: None,
        };
        assert_eq!(none.logo(), None);
    }

    #[test]
    fn debug_hides_codes() {
        let email = AuthEmail::SignInCode {
            code: "482913".to_owned(),
            minutes: 10,
        };
        let debug = format!("{email:?}");
        assert!(!debug.contains("482913"), "{debug}");
        assert!(debug.contains("auth.sign-in-code"));
    }
}
