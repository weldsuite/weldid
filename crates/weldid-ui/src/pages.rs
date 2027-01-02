//! The pages and their contexts. Plain data: strings, options, vectors and
//! booleans. Every message is an i18n key (see `locales/en.json`), never free
//! text, so a page can't show an untranslated or attacker-chosen sentence.

use serde::Serialize;

use crate::apps::{AccountApps, Consent};
use crate::links;
use crate::two_step::{AccountTwoStep, MfaChallenge, MfaEnroll, RecoveryCodes, TotpSetup};

/// One field's error: the input's `name` and the message key.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct FieldError {
    pub field: String,
    pub key: String,
}

/// What went wrong with a submitted form. Form-level messages are shown at
/// the top (an `aria-live` summary); field messages under their field, and
/// linked from the summary.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Errors {
    pub form: Vec<String>,
    pub fields: Vec<FieldError>,
}

impl Errors {
    pub fn none() -> Errors {
        Errors::default()
    }

    /// One form-level message.
    pub fn form(key: impl Into<String>) -> Errors {
        Errors {
            form: vec![key.into()],
            fields: Vec::new(),
        }
    }

    /// One message under the field `field`.
    pub fn field(field: impl Into<String>, key: impl Into<String>) -> Errors {
        Errors::none().and_field(field, key)
    }

    #[must_use]
    pub fn and_form(mut self, key: impl Into<String>) -> Errors {
        self.form.push(key.into());
        self
    }

    #[must_use]
    pub fn and_field(mut self, field: impl Into<String>, key: impl Into<String>) -> Errors {
        self.fields.push(FieldError {
            field: field.into(),
            key: key.into(),
        });
        self
    }

    pub fn is_empty(&self) -> bool {
        self.form.is_empty() && self.fields.is_empty()
    }

    fn first_field(&self) -> Option<&str> {
        self.fields.first().map(|error| error.field.as_str())
    }

    fn keys(&self) -> impl Iterator<Item = &str> {
        self.form
            .iter()
            .map(String::as_str)
            .chain(self.fields.iter().map(|error| error.key.as_str()))
    }
}

/// `P/login`: the email step. `email` is the `login_hint`, or what was typed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct LoginEmail {
    pub email: String,
    /// A success message key, e.g. `notice.signed_out` or
    /// `notice.password_reset`.
    pub notice: Option<String>,
    pub errors: Errors,
}

/// The second step: password, or an emailed code. Known and unknown emails
/// get this same page.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct LoginMethods {
    pub flow: String,
    pub email: String,
    pub errors: Errors,
}

/// The second step for an address whose domain signs in through an
/// organisation's identity provider (enterprise SSO): "Continue with
/// {connection}". Decided by the domain alone, so every address of the
/// domain gets this page, whether or not it has an account.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct LoginSso {
    /// The `sign_in` flow of the address (posted to `P/sso/start`).
    pub flow: String,
    pub email: String,
    /// The address's domain, as the page names it.
    pub domain: String,
    /// The connection's display name ("Acme SSO").
    pub connection_name: String,
    /// The connection enforces SSO: no other way to sign in is offered.
    pub enforced: bool,
    pub errors: Errors,
}

/// Enter the emailed sign-in code.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct LoginCode {
    pub flow: String,
    pub email: String,
    /// A success message key, e.g. `notice.code_sent` after a resend.
    pub notice: Option<String>,
    pub errors: Errors,
}

/// `P/signup`. Shown only when the issuer allows self-registration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Signup {
    pub given_name: String,
    pub family_name: String,
    pub email: String,
    pub password_min_length: u32,
    /// Somebody without an email address can choose one (`[new_addresses]`):
    /// links to `P/signup/new-address`.
    pub new_address: bool,
    pub errors: Errors,
}

/// `P/signup/new-address`: the name and the new address, for somebody
/// without an email address.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct NewAddress {
    pub given_name: String,
    pub family_name: String,
    /// The part before the `@`.
    pub address: String,
    pub domain: String,
    pub errors: Errors,
}

/// The second step of `P/signup/new-address`: a password for the address,
/// which was free a moment ago. The names and the address travel along in
/// the form and are checked again.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct NewAddressPassword {
    pub given_name: String,
    pub family_name: String,
    pub address: String,
    pub email: String,
    pub password_min_length: u32,
    pub errors: Errors,
}

/// The recovery code of an account with such an address, shown once: after
/// sign-up, and after it was used (`replaced`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct AddressCode {
    pub email: String,
    pub code: String,
    pub replaced: bool,
    /// Set by the renderer: the code as a text file.
    pub download: String,
}

/// `P/recover`: a new password with the recovery code. Worded so it doesn't
/// say whether the address has an account.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Recover {
    pub email: String,
    pub password_min_length: u32,
    pub errors: Errors,
}

/// `P/verify`: the code sent to a new account's address.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct VerifyEmail {
    pub flow: String,
    pub email: String,
    pub notice: Option<String>,
    pub errors: Errors,
}

/// `P/forgot`: the address to send a reset code to.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Forgot {
    pub email: String,
    /// Some accounts have a recovery code (`[new_addresses]`): links to
    /// `P/recover`.
    pub recovery: bool,
    pub errors: Errors,
}

/// `P/reset`: the code and a new password. Worded so it doesn't say whether
/// the address has an account.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Reset {
    pub flow: String,
    pub email: String,
    pub password_min_length: u32,
    pub notice: Option<String>,
    pub errors: Errors,
}

/// "If an account exists for {email}, we've sent you an email."
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct CheckEmail {
    pub email: String,
    /// Path under the issuer prefix for "Enter the code" (`/reset?flow=…`).
    pub continue_path: Option<String>,
    /// Path under the issuer prefix for "Use a different email".
    pub retry_path: Option<String>,
}

/// A hidden form field carried through a confirmation page.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct HiddenField {
    pub name: String,
    pub value: String,
}

/// One account of the accounts page.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct AccountItem {
    /// Its session in this browser, posted as `account`.
    pub id: String,
    pub name: String,
    pub email: String,
    /// The letter avatar's path on this origin.
    pub avatar: Option<String>,
    /// The one in use.
    pub current: bool,
}

/// `P/accounts`: the accounts this browser is signed in to. With an auth
/// request, which one to continue with; "use another account" shows then.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Accounts {
    pub accounts: Vec<AccountItem>,
    pub errors: Errors,
}

/// `P/logout`: confirm signing out (a POST, never a GET side effect).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct LogoutConfirm {
    pub email: Option<String>,
    /// How many accounts it signs out of; with more than one the page says so
    /// instead of naming `email`.
    pub accounts: usize,
    /// Posted back with the confirmation (e.g. the logout request id).
    pub hidden: Vec<HiddenField>,
    /// "Stay signed in": a local path or an http(s) URL. Defaults to the
    /// account page.
    pub cancel_href: Option<String>,
    /// Where the form posts, under the issuer prefix: `/logout` when unset;
    /// `/oauth/logout` for a sign-out a client asked for (RP-initiated
    /// logout). A local path only.
    pub post_path: Option<String>,
}

/// A link button on the error page.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ErrorAction {
    /// A local path (`/login?ar=…`) or an http(s) URL; anything else is
    /// dropped.
    pub href: String,
    /// Message key of the label.
    pub label: String,
}

/// A full-page error (bad client, expired flow, …).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ErrorPage {
    /// Message key of the heading.
    pub title: String,
    /// Message key of the explanation.
    pub message: String,
    pub action: Option<ErrorAction>,
    /// Shown as a reference for support.
    pub request_id: Option<String>,
}

/// `P/account`: profile name, email address and links to the other pages.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct AccountOverview {
    pub given_name: String,
    pub family_name: String,
    pub email: String,
    pub email_verified: bool,
    /// The change-email field's value after a failed attempt.
    pub new_email: String,
    pub notice: Option<String>,
    pub errors: Errors,
}

/// `P/account/password`. The username for password managers comes from
/// `Common::user_email`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct AccountPassword {
    /// False for an account that only ever signed in with codes: no
    /// "current password" field.
    pub has_password: bool,
    pub password_min_length: u32,
    pub notice: Option<String>,
    pub errors: Errors,
}

/// The code sent to a new email address.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct AccountEmailVerify {
    pub flow: String,
    pub new_email: String,
    pub notice: Option<String>,
    pub errors: Errors,
}

/// One signed-in browser.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SessionItem {
    /// The session id posted to revoke it (`ses_…`).
    pub id: String,
    /// "Chrome", "Firefox", … (parsed from the user agent by the server).
    pub browser: Option<String>,
    /// "Windows", "macOS", "iOS", …
    pub os: Option<String>,
    pub mobile: bool,
    pub ip: Option<String>,
    /// Unix seconds.
    pub signed_in_at: i64,
    /// Unix seconds.
    pub last_seen_at: i64,
    /// The session of this request ("This device").
    pub current: bool,
}

/// `P/account/sessions`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct AccountSessions {
    /// Unix seconds; relative times ("5 minutes ago") are measured from it.
    pub now: i64,
    pub sessions: Vec<SessionItem>,
    pub notice: Option<String>,
    pub errors: Errors,
}

/// One entry of the security activity list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SecurityEvent {
    /// Audit kind: `sign_in`, `sign_in_failed`, `sign_out`,
    /// `password_changed`, `password_reset`, `email_changed`,
    /// `email_verified`, `session_revoked`, `sessions_revoked`,
    /// `profile_updated`, `account_created`, `locked_out`. Others show as a
    /// generic "Account activity".
    pub kind: String,
    /// Unix seconds.
    pub at: i64,
    pub ip: Option<String>,
    pub browser: Option<String>,
    pub os: Option<String>,
}

/// `P/account/security`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct AccountSecurity {
    /// Unix seconds; relative times are measured from it.
    pub now: i64,
    pub events: Vec<SecurityEvent>,
}

/// A social sign-in provider: its id (`google`, `microsoft`, `apple`; the
/// brand icon and the route) and its brand name.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SocialOption {
    pub id: String,
    pub name: String,
}

/// One outside account linked to the signed-in account.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct LinkedIdentityItem {
    /// The id posted to unlink it (`fid_…`).
    pub id: String,
    /// `google`, `microsoft` or `apple`; `sso` for an organisation's
    /// identity provider.
    pub provider: String,
    /// The brand name, or the SSO connection's display name.
    pub provider_name: String,
    /// Signed in through an organisation's identity provider (enterprise
    /// SSO).
    pub sso: bool,
    /// The organisation requires this sign-in (its connection enforces SSO):
    /// no "Disconnect".
    pub locked: bool,
    /// The email the provider gave last.
    pub email: Option<String>,
    /// Unix seconds.
    pub linked_at: i64,
    /// Unix seconds.
    pub last_used_at: Option<i64>,
}

/// `P/account/linked`: the outside accounts the person signs in with, and
/// the enabled providers they can still connect.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct AccountLinked {
    /// Unix seconds; relative times are measured from it.
    pub now: i64,
    pub linked: Vec<LinkedIdentityItem>,
    pub available: Vec<SocialOption>,
    pub notice: Option<String>,
    pub errors: Errors,
}

/// A provider vouched for an email that already has an account: sign in to
/// that account (password or code, then any second factor) to connect the
/// provider. Never linked by email alone.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct FederationConnect {
    /// The `sign_in` flow of that address (posted to `P/login/password` and
    /// `P/login/code/send`).
    pub flow: String,
    pub email: String,
    pub provider_name: String,
    pub errors: Errors,
}

/// The code that proves an address a provider didn't verify. Worded so it
/// doesn't say whether the address has an account.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct FederationVerify {
    pub flow: String,
    pub email: String,
    pub provider_name: String,
    pub notice: Option<String>,
    pub errors: Errors,
}

/// A sign-in with a provider that didn't work. `title` and `message` are
/// message keys whose text names the provider (`{provider}`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct FederationError {
    pub title: String,
    pub message: String,
    pub provider_name: String,
    /// A local path only.
    pub action: Option<ErrorAction>,
}

/// Every page WeldID renders, with its context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum Page {
    LoginEmail(LoginEmail),
    LoginMethods(LoginMethods),
    LoginSso(LoginSso),
    LoginCode(LoginCode),
    Signup(Signup),
    NewAddress(NewAddress),
    NewAddressPassword(NewAddressPassword),
    AddressCode(AddressCode),
    Recover(Recover),
    VerifyEmail(VerifyEmail),
    Forgot(Forgot),
    Reset(Reset),
    CheckEmail(CheckEmail),
    Accounts(Accounts),
    LogoutConfirm(LogoutConfirm),
    Error(ErrorPage),
    AccountOverview(AccountOverview),
    AccountPassword(AccountPassword),
    AccountEmailVerify(AccountEmailVerify),
    AccountSessions(AccountSessions),
    AccountSecurity(AccountSecurity),
    AccountLinked(AccountLinked),
    FederationConnect(FederationConnect),
    FederationVerify(FederationVerify),
    FederationError(FederationError),
    MfaChallenge(MfaChallenge),
    MfaEnroll(MfaEnroll),
    TotpSetup(TotpSetup),
    RecoveryCodes(RecoveryCodes),
    AccountTwoStep(AccountTwoStep),
    Consent(Consent),
    AccountApps(AccountApps),
}

impl Page {
    /// Stable page name (the template's file stem), used by previews.
    pub fn name(&self) -> &'static str {
        match self {
            Page::LoginEmail(_) => "login_email",
            Page::LoginMethods(_) => "login_methods",
            Page::LoginSso(_) => "login_sso",
            Page::LoginCode(_) => "login_code",
            Page::Signup(_) => "signup",
            Page::NewAddress(_) => "new_address",
            Page::NewAddressPassword(_) => "new_address_password",
            Page::AddressCode(_) => "address_code",
            Page::Recover(_) => "recover",
            Page::VerifyEmail(_) => "verify_email",
            Page::Forgot(_) => "forgot",
            Page::Reset(_) => "reset",
            Page::CheckEmail(_) => "check_email",
            Page::Accounts(_) => "accounts",
            Page::LogoutConfirm(_) => "logout_confirm",
            Page::Error(_) => "error",
            Page::AccountOverview(_) => "account_overview",
            Page::AccountPassword(_) => "account_password",
            Page::AccountEmailVerify(_) => "account_email_verify",
            Page::AccountSessions(_) => "account_sessions",
            Page::AccountSecurity(_) => "account_security",
            Page::AccountLinked(_) => "account_linked",
            Page::FederationConnect(_) => "federation_connect",
            Page::FederationVerify(_) => "federation_verify",
            Page::FederationError(_) => "federation_error",
            Page::MfaChallenge(_) => "mfa_challenge",
            Page::MfaEnroll(_) => "mfa_enroll",
            Page::TotpSetup(_) => "totp_setup",
            Page::RecoveryCodes(_) => "recovery_codes",
            Page::AccountTwoStep(_) => "account_two_step",
            Page::Consent(_) => "consent",
            Page::AccountApps(_) => "account_apps",
        }
    }

    pub(crate) fn template(&self) -> String {
        format!("{}.html", self.name())
    }

    /// The account navigation item to highlight.
    pub(crate) fn section(&self) -> Option<&'static str> {
        match self {
            Page::AccountOverview(_) | Page::AccountEmailVerify(_) => Some("profile"),
            Page::AccountPassword(_) => Some("password"),
            Page::AccountSessions(_) => Some("sessions"),
            Page::AccountSecurity(_) => Some("security"),
            Page::AccountLinked(_) => Some("linked"),
            Page::AccountApps(_) => Some("apps"),
            Page::AccountTwoStep(_) => Some("two_step"),
            Page::TotpSetup(page) if page.in_account => Some("two_step"),
            Page::RecoveryCodes(page) if page.in_account => Some("two_step"),
            _ => None,
        }
    }

    pub(crate) fn now(&self) -> i64 {
        match self {
            Page::AccountSessions(page) => page.now,
            Page::AccountSecurity(page) => page.now,
            Page::AccountLinked(page) => page.now,
            Page::AccountTwoStep(page) => page.now,
            Page::AccountApps(page) => page.now,
            _ => 0,
        }
    }

    fn errors(&self) -> Option<&Errors> {
        match self {
            Page::LoginEmail(page) => Some(&page.errors),
            Page::LoginMethods(page) => Some(&page.errors),
            Page::LoginSso(page) => Some(&page.errors),
            Page::LoginCode(page) => Some(&page.errors),
            Page::Signup(page) => Some(&page.errors),
            Page::NewAddress(page) => Some(&page.errors),
            Page::NewAddressPassword(page) => Some(&page.errors),
            Page::Recover(page) => Some(&page.errors),
            Page::VerifyEmail(page) => Some(&page.errors),
            Page::Forgot(page) => Some(&page.errors),
            Page::Reset(page) => Some(&page.errors),
            Page::AccountOverview(page) => Some(&page.errors),
            Page::AccountPassword(page) => Some(&page.errors),
            Page::AccountEmailVerify(page) => Some(&page.errors),
            Page::AccountSessions(page) => Some(&page.errors),
            Page::AccountLinked(page) => Some(&page.errors),
            Page::FederationConnect(page) => Some(&page.errors),
            Page::FederationVerify(page) => Some(&page.errors),
            Page::MfaChallenge(page) => Some(&page.errors),
            Page::MfaEnroll(page) => Some(&page.errors),
            Page::TotpSetup(page) => Some(&page.errors),
            Page::AccountTwoStep(page) => Some(&page.errors),
            Page::AccountApps(page) => Some(&page.errors),
            Page::Accounts(page) => Some(&page.errors),
            Page::CheckEmail(_)
            | Page::Consent(_)
            | Page::LogoutConfirm(_)
            | Page::Error(_)
            | Page::AccountSecurity(_)
            | Page::FederationError(_)
            | Page::AddressCode(_)
            | Page::RecoveryCodes(_) => None,
        }
    }

    /// The field that gets `autofocus`: the first one with an error, else
    /// the page's first field. Account overview only focuses on an error, so
    /// a settings page doesn't open with a caret in it.
    pub(crate) fn focus(&self) -> Option<String> {
        if let Some(field) = self.errors().and_then(Errors::first_field) {
            return Some(field.to_owned());
        }
        let first = match self {
            Page::LoginEmail(_) | Page::Forgot(_) => "email",
            Page::Recover(page) if page.email.is_empty() => "email",
            Page::LoginMethods(_) | Page::FederationConnect(_) | Page::NewAddressPassword(_) => {
                "password"
            }
            Page::LoginCode(_)
            | Page::FederationVerify(_)
            | Page::VerifyEmail(_)
            | Page::Reset(_)
            | Page::Recover(_)
            | Page::AccountEmailVerify(_)
            | Page::TotpSetup(_) => "code",
            Page::Signup(_) | Page::NewAddress(_) => "given_name",
            Page::AccountPassword(page) if page.has_password => "current_password",
            Page::AccountPassword(_) => "new_password",
            Page::MfaChallenge(page) if page.method != "passkey" => "code",
            _ => return None,
        };
        Some(first.to_owned())
    }

    /// Every message key the page will look up, for validation.
    pub(crate) fn message_keys(&self) -> Vec<&str> {
        let mut keys: Vec<&str> = self
            .errors()
            .map(|errors| errors.keys().collect())
            .unwrap_or_default();
        let notice = match self {
            Page::LoginEmail(page) => page.notice.as_deref(),
            Page::LoginCode(page) => page.notice.as_deref(),
            Page::VerifyEmail(page) => page.notice.as_deref(),
            Page::Reset(page) => page.notice.as_deref(),
            Page::AccountOverview(page) => page.notice.as_deref(),
            Page::AccountPassword(page) => page.notice.as_deref(),
            Page::AccountEmailVerify(page) => page.notice.as_deref(),
            Page::AccountSessions(page) => page.notice.as_deref(),
            Page::AccountLinked(page) => page.notice.as_deref(),
            Page::FederationVerify(page) => page.notice.as_deref(),
            Page::MfaChallenge(page) => page.notice.as_deref(),
            Page::RecoveryCodes(page) => page.notice.as_deref(),
            Page::AccountTwoStep(page) => page.notice.as_deref(),
            Page::AccountApps(page) => page.notice.as_deref(),
            _ => None,
        };
        keys.extend(notice);
        if let Page::Error(page) = self {
            keys.push(&page.title);
            keys.push(&page.message);
            if let Some(action) = &page.action {
                keys.push(&action.label);
            }
        }
        if let Page::FederationError(page) = self {
            keys.push(&page.title);
            keys.push(&page.message);
            if let Some(action) = &page.action {
                keys.push(&action.label);
            }
        }
        keys
    }

    /// Drops links that aren't local paths or http(s) URLs, so a context
    /// built from request data can't produce a `javascript:` link or a
    /// protocol-relative one to another host.
    pub(crate) fn sanitize(&mut self) {
        match self {
            Page::Error(page) => {
                if page
                    .action
                    .as_ref()
                    .is_some_and(|action| !links::is_safe_href(&action.href))
                {
                    page.action = None;
                }
            }
            Page::LogoutConfirm(page) => {
                if page
                    .cancel_href
                    .as_deref()
                    .is_some_and(|href| !links::is_safe_href(href))
                {
                    page.cancel_href = None;
                }
                if page
                    .post_path
                    .as_deref()
                    .is_some_and(|path| !links::is_local_path(path))
                {
                    page.post_path = None;
                }
            }
            Page::CheckEmail(page) => {
                if page
                    .continue_path
                    .as_deref()
                    .is_some_and(|path| !links::is_local_path(path))
                {
                    page.continue_path = None;
                }
                if page
                    .retry_path
                    .as_deref()
                    .is_some_and(|path| !links::is_local_path(path))
                {
                    page.retry_path = None;
                }
            }
            Page::FederationError(page) => {
                if page
                    .action
                    .as_ref()
                    .is_some_and(|action| !links::is_local_path(&action.href))
                {
                    page.action = None;
                }
            }
            Page::TotpSetup(page) => {
                if !page.qr.is_well_formed() {
                    page.qr = crate::two_step::QrCode::default();
                }
            }
            // Always the codes as a text file, never a URL from elsewhere.
            Page::AddressCode(page) => {
                page.download =
                    crate::two_step::RecoveryCodes::download_href(std::slice::from_ref(&page.code));
            }
            Page::RecoveryCodes(page) => {
                page.download = crate::two_step::RecoveryCodes::download_href(&page.codes);
            }
            _ => {}
        }
    }
}
