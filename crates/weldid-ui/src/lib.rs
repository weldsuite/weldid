//! WeldID's server-rendered pages: sign-in, sign-up, password reset and the
//! account pages, in English and Dutch. See ARCHITECTURE.md ("Sign-in UI").
//!
//! The pages are minijinja templates embedded in the binary, autoescaped,
//! with one stylesheet and one script served under content-hashed names. They
//! work under the strict CSP of every page: no inline script or style, no
//! inline event handler; the one `<script>` carries the request's nonce.
//!
//! ```text
//! let ui = Ui::new(Branding { product_name: "WeldSuite".into(), accent: None, logo_svg: None })?;
//! let html = ui.render(Page::LoginEmail(LoginEmail::default()), Locale::Nl, &common)?;
//! ```
//!
//! # Forms
//!
//! Every form posts `csrf`; flow steps also post `flow`, and the first form
//! of a sign-in (`login`, `signup`, `forgot`) posts `ar` when
//! `Common::auth_request` is set. Paths are under the issuer prefix `P`.
//!
//! | Page | Form | POST | Fields |
//! |---|---|---|---|
//! | `login_email` | continue | `P/login` | `email` |
//! | `login_methods` | password | `P/login/password` | `flow`, `password` |
//! | `login_methods`, `login_code` | send code | `P/login/code/send` | `flow` |
//! | `login_code` | verify | `P/login/code` | `flow`, `code` |
//! | `login_sso` | continue with the organisation's IdP | `P/sso/start` | `flow` |
//! | `login_sso` | another way (when SSO isn't enforced) | `P/login` | `email`, `method=other` |
//! | `signup` | create | `P/signup` | `given_name`, `family_name`, `email`, `password` |
//! | `verify_email` | verify / resend | `P/verify`, `P/verify/resend` | `flow`, `code` |
//! | `forgot` | send code | `P/forgot` | `email` |
//! | `reset` | reset / resend | `P/reset`, `P/reset/resend` | `flow`, `code`, `password` |
//! | `accounts` | use / sign out of an account | `P/accounts` | `account` (`ar`, `action=sign_out`) |
//! | `logout_confirm`, account header | sign out | `P/logout` | `LogoutConfirm::hidden` |
//! | `account_overview` | name | `P/account/profile` | `given_name`, `family_name` |
//! | `account_overview` | email | `P/account/email` | `new_email` |
//! | `account_email_verify` | verify / resend | `P/account/email/verify`, `P/account/email/resend` | `flow`, `code` |
//! | `account_password` | change | `P/account/password` | `current_password`, `new_password` |
//! | `account_sessions` | revoke one / others | `P/account/sessions/revoke`, `P/account/sessions/revoke-others` | `session_id` |
//! | `login_email`, `signup` | continue with a provider | `P/federation/{provider}/start` | (`ar`) |
//! | `account_linked` | connect / disconnect | `P/federation/{provider}/start`, `P/account/linked/unlink` | `purpose=link`; `identity` |
//! | `federation_connect` | password / send code | `P/login/password`, `P/login/code/send` | `flow`, `password` |
//! | `federation_verify` | verify / resend | `P/federation/verify`, `P/federation/verify/resend` | `flow`, `code` |
//! | `consent` | allow / deny | `P/consent` | `ar`, `consent`, `decision` (`allow` or `deny`) |
//! | `account_apps` | disconnect | `P/account/apps/revoke` | `grant` |
//!
//! The Linked accounts page shows for the providers [`Ui::with_social`]
//! enabled on the page's issuer. The sign-in and sign-up pages have no
//! provider buttons.
//!
//! Two-step verification (`two_step`):
//!
//! | Page | Form | POST | Fields |
//! |---|---|---|---|
//! | `login_email` | sign in with a passkey | `P/passkey/login` | `credential` (`ar`) |
//! | `mfa_challenge` | authenticator code / recovery code | `P/mfa`, `P/mfa/recovery` | `code` (`ar`) |
//! | `mfa_challenge` | passkey | `P/mfa/passkey` | `credential` (`ar`) |
//! | `mfa_enroll` | authenticator app / passkey | `P/mfa/enroll/totp`, `P/mfa/enroll/passkey` | (`ar`); `credential`, `name` |
//! | `totp_setup` | confirm | `P/mfa/enroll/totp/confirm`, `P/account/two-step/totp/confirm` | `setup`, `code` (`ar`) |
//! | `recovery_codes` | continue | `P/mfa/continue` (sign-in only) | (`ar`) |
//! | `account_two_step` | add, rename, remove, new codes | `P/account/two-step/{totp,totp/remove,passkey,passkey/rename,passkey/remove,recovery-codes}` | `credential`, `name`, `passkey` |
//!
//! A passkey form (`data-passkey`) is completed by the script: it asks
//! `data-options` (JSON, `X-CSRF-Token`; carrying `ar` on a sign-in page of
//! an auth request) for the WebAuthn options, runs the browser's ceremony
//! and posts the result in `credential` (JSON).
//!
//! Links: `P/login`, `P/signup`, `P/forgot` (carrying `ar`), `P/account`,
//! `P/account/password`, `P/account/sessions`, `P/account/security`, and the
//! account menu's language links (the current URL with `?lang=en|nl`, see
//! [`LANG_PARAM`]). Assets: `P/assets/{Asset::path}`.

mod apps;
mod assets;
mod i18n;
mod links;
mod pages;
pub mod preview;
#[cfg(test)]
mod tests;
mod two_step;

use std::sync::Arc;

use minijinja::syntax::SyntaxConfig;
use minijinja::value::{Kwargs, Serde, Value};
use minijinja::{AutoEscape, Environment, ErrorKind, State, UndefinedBehavior};
use serde::Serialize;
use weldid_core::locale::Locale;

pub use apps::{AccountApps, ConnectedApp, Consent, ConsentScope};
pub use assets::Asset;
pub use links::LANG_PARAM;
pub use pages::{
    AccountEmailVerify, AccountItem, AccountOverview, AccountPassword, AccountSecurity,
    AccountSessions, Accounts, AddressCode, CheckEmail, ErrorAction, ErrorPage, Errors, FieldError,
    Forgot, HiddenField, LoginCode, LoginEmail, LoginMethods, LoginSso, LogoutConfirm, NewAddress,
    NewAddressPassword, Page, Recover, Reset, SecurityEvent, SessionItem, Signup, VerifyEmail,
};
pub use pages::{
    AccountLinked, FederationConnect, FederationError, FederationVerify, LinkedIdentityItem,
    SocialOption,
};
pub use two_step::{
    AccountTwoStep, MfaChallenge, MfaEnroll, PasskeyItem, QrCode, RecoveryCodes, TotpItem,
    TotpSetup,
};

use crate::assets::AssetNames;
use crate::i18n::Catalogs;
use crate::links::LangLink;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("branding accent must be a #rrggbb colour")]
    InvalidAccent,
    #[error("branding logo refused: {0}")]
    InvalidLogo(&'static str),
    #[error("issuer prefix must be empty or /segment")]
    InvalidPrefix,
    #[error("message catalog: {0}")]
    Catalog(String),
    #[error("unknown message key {0:?}")]
    UnknownMessage(String),
    #[error("message {0:?} needs the argument {1:?}")]
    MissingArgument(String, String),
    #[error("timestamp {0} is out of range")]
    InvalidTimestamp(i64),
    #[error("template: {0:#}")]
    Template(#[from] minijinja::Error),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// How the pages present the install (`[branding]` in `weldid.toml`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Branding {
    pub product_name: String,
    /// `#rrggbb`; colours the primary buttons and focus rings.
    pub accent: Option<String>,
    /// An SVG document shown instead of the WeldSuite logo.
    pub logo_svg: Option<String>,
}

impl Default for Branding {
    fn default() -> Branding {
        Branding {
            product_name: "WeldSuite".to_owned(),
            accent: None,
            logo_svg: None,
        }
    }
}

/// What every page needs from the request.
#[derive(Debug, Clone, Copy, Default)]
pub struct Common<'a> {
    /// The issuer's path prefix: `""` or `"/staff"`.
    pub issuer_prefix: &'a str,
    /// The session's CSRF token, posted back by every form.
    pub csrf: &'a str,
    /// The CSP nonce of this response.
    pub nonce: &'a str,
    /// Show "Create an account" (the issuer allows self-registration).
    pub can_sign_up: bool,
    /// The request's path and query, for the language links. Anything that
    /// isn't a local path is ignored.
    pub current_path_and_query: &'a str,
    /// The auth request (`ar_…`) a sign-in page belongs to; kept on links
    /// between sign-in pages and posted by the first form.
    pub auth_request: Option<&'a str>,
    /// The client the person is signing in to ("to continue to {client}").
    pub client_name: Option<&'a str>,
    /// The signed-in person's email, shown in the account menu.
    pub user_email: Option<&'a str>,
    /// The signed-in person's name, above their email in the account menu.
    pub user_name: Option<&'a str>,
    /// Their letter avatar's path on this origin
    /// (`weldid_core::avatar::Avatar::path`). The CSP allows no other host.
    pub user_avatar: Option<&'a str>,
    /// This browser is signed in to other accounts too: the account menu
    /// links to them.
    pub other_accounts: bool,
}

/// The page renderer. Build once at start; cheap to share.
pub struct Ui {
    env: Environment<'static>,
    catalogs: Arc<Catalogs>,
    assets: Vec<Asset>,
    names: AssetNames,
    brand_css: String,
    product_name: String,
    /// The social sign-in providers enabled per issuer prefix
    /// ([`Ui::with_social`]).
    social: Vec<(String, Vec<&'static str>)>,
}

impl std::fmt::Debug for Ui {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ui")
            .field("product_name", &self.product_name)
            .field("names", &self.names)
            .finish_non_exhaustive()
    }
}

/// Every template, by name.
pub(crate) const TEMPLATES: &[(&str, &str)] = &[
    ("base.html", include_str!("../templates/base.html")),
    ("auth.html", include_str!("../templates/auth.html")),
    ("account.html", include_str!("../templates/account.html")),
    ("macros.html", include_str!("../templates/macros.html")),
    ("brand.html", include_str!("../templates/brand.html")),
    ("logo.svg", include_str!("../templates/logo.svg")),
    (
        "login_email.html",
        include_str!("../templates/login_email.html"),
    ),
    (
        "login_methods.html",
        include_str!("../templates/login_methods.html"),
    ),
    (
        "login_code.html",
        include_str!("../templates/login_code.html"),
    ),
    (
        "login_sso.html",
        include_str!("../templates/login_sso.html"),
    ),
    ("signup.html", include_str!("../templates/signup.html")),
    (
        "new_address.html",
        include_str!("../templates/new_address.html"),
    ),
    (
        "new_address_password.html",
        include_str!("../templates/new_address_password.html"),
    ),
    (
        "address_code.html",
        include_str!("../templates/address_code.html"),
    ),
    ("recover.html", include_str!("../templates/recover.html")),
    (
        "verify_email.html",
        include_str!("../templates/verify_email.html"),
    ),
    ("forgot.html", include_str!("../templates/forgot.html")),
    ("reset.html", include_str!("../templates/reset.html")),
    (
        "check_email.html",
        include_str!("../templates/check_email.html"),
    ),
    ("accounts.html", include_str!("../templates/accounts.html")),
    (
        "logout_confirm.html",
        include_str!("../templates/logout_confirm.html"),
    ),
    ("error.html", include_str!("../templates/error.html")),
    (
        "account_overview.html",
        include_str!("../templates/account_overview.html"),
    ),
    (
        "account_password.html",
        include_str!("../templates/account_password.html"),
    ),
    (
        "account_email_verify.html",
        include_str!("../templates/account_email_verify.html"),
    ),
    (
        "account_sessions.html",
        include_str!("../templates/account_sessions.html"),
    ),
    (
        "account_security.html",
        include_str!("../templates/account_security.html"),
    ),
    (
        "account_linked.html",
        include_str!("../templates/account_linked.html"),
    ),
    (
        "federation_connect.html",
        include_str!("../templates/federation_connect.html"),
    ),
    (
        "federation_verify.html",
        include_str!("../templates/federation_verify.html"),
    ),
    (
        "federation_error.html",
        include_str!("../templates/federation_error.html"),
    ),
    (
        "mfa_challenge.html",
        include_str!("../templates/mfa_challenge.html"),
    ),
    (
        "mfa_enroll.html",
        include_str!("../templates/mfa_enroll.html"),
    ),
    (
        "totp_setup.html",
        include_str!("../templates/totp_setup.html"),
    ),
    (
        "recovery_codes.html",
        include_str!("../templates/recovery_codes.html"),
    ),
    (
        "account_two_step.html",
        include_str!("../templates/account_two_step.html"),
    ),
    (
        "two_step_macros.html",
        include_str!("../templates/two_step_macros.html"),
    ),
    ("consent.html", include_str!("../templates/consent.html")),
    (
        "account_apps.html",
        include_str!("../templates/account_apps.html"),
    ),
];

/// Security event kinds with their own label and icon.
const EVENT_KINDS: &[(&str, &str)] = &[
    ("sign_in", "log-in"),
    ("sign_in_failed", "circle-alert"),
    ("sign_out", "log-out"),
    ("password_changed", "key-round"),
    ("password_reset", "key-round"),
    ("email_changed", "mail"),
    ("email_verified", "mail-check"),
    ("session_revoked", "log-out"),
    ("sessions_revoked", "log-out"),
    ("profile_updated", "user"),
    ("account_created", "user"),
    ("locked_out", "shield-alert"),
    ("identity_linked", "link"),
    ("identity_unlinked", "unlink"),
    ("second_factor_added", "shield-check"),
    ("second_factor_removed", "shield-alert"),
    ("recovery_code_used", "life-buoy"),
    ("consent_given", "app-window"),
    ("app_disconnected", "unlink"),
];

/// URLs of the assets, as the templates see them.
#[derive(Serialize)]
struct AssetUrls {
    css: String,
    js: String,
    font: String,
    icon: String,
    brand: Option<String>,
    logo: Option<String>,
}

#[derive(Serialize)]
struct RenderContext<'a> {
    page: Page,
    locale: &'static str,
    product_name: &'a str,
    prefix: &'a str,
    csrf: &'a str,
    nonce: &'a str,
    can_sign_up: bool,
    ar: Option<&'a str>,
    client_name: Option<&'a str>,
    user_email: Option<&'a str>,
    user_name: Option<&'a str>,
    user_avatar: Option<&'a str>,
    other_accounts: bool,
    staff: bool,
    focus: Option<String>,
    section: Option<&'static str>,
    layout: &'static str,
    now: i64,
    assets: AssetUrls,
    languages: Vec<LangLink>,
    /// Provider ids of the social sign-in buttons (`google`, …).
    social: Vec<&'static str>,
}

fn locale_of(state: &State<'_, '_>) -> Locale {
    state
        .lookup("locale")
        .and_then(|value| value.as_str().and_then(Locale::parse_tag))
        .unwrap_or_default()
}

fn lookup_str(state: &State<'_, '_>, name: &str) -> Option<String> {
    state
        .lookup(name)
        .and_then(|value| value.as_str().map(str::to_owned))
}

fn template_error(error: &Error) -> minijinja::Error {
    minijinja::Error::new(ErrorKind::InvalidOperation, error.to_string())
}

impl Ui {
    pub fn new(branding: Branding) -> Result<Ui> {
        let (assets, names, brand_css) = assets::build(&branding)?;
        let catalogs = Arc::new(Catalogs::load()?);
        let env = environment(&catalogs)?;
        Ok(Ui {
            env,
            catalogs,
            assets,
            names,
            brand_css,
            product_name: branding.product_name,
            social: Vec::new(),
        })
    }

    /// Shows the linked accounts page for `providers` on the issuer with path
    /// prefix `issuer_prefix` (`""` or `"/staff"`), in that order. Replaces
    /// what was set for that prefix.
    pub fn with_social(
        mut self,
        issuer_prefix: &str,
        providers: &[weldid_core::social::SocialProvider],
    ) -> Result<Ui> {
        if !links::is_valid_prefix(issuer_prefix) {
            return Err(Error::InvalidPrefix);
        }
        self.social.retain(|(prefix, _)| prefix != issuer_prefix);
        if !providers.is_empty() {
            self.social.push((
                issuer_prefix.to_owned(),
                providers.iter().map(|provider| provider.as_str()).collect(),
            ));
        }
        Ok(self)
    }

    fn social_of(&self, issuer_prefix: &str) -> Vec<&'static str> {
        self.social
            .iter()
            .find(|(prefix, _)| prefix == issuer_prefix)
            .map(|(_, providers)| providers.clone())
            .unwrap_or_default()
    }

    /// The static files; serve each at `{prefix}/assets/{path}`.
    pub fn assets(&self) -> Vec<Asset> {
        self.assets.clone()
    }

    /// The branding stylesheet (empty without an accent). It is also one of
    /// [`Ui::assets`], under a hashed name.
    pub fn brand_css(&self) -> String {
        self.brand_css.clone()
    }

    /// True when `key` is a message of the catalogs: use it to check error
    /// and notice keys in server tests.
    pub fn has_message(&self, key: &str) -> bool {
        self.catalogs.contains(key)
    }

    /// Renders one page. Fails on an unknown message key or a template bug,
    /// never on user data.
    pub fn render(&self, mut page: Page, locale: Locale, common: &Common<'_>) -> Result<String> {
        if !links::is_valid_prefix(common.issuer_prefix) {
            return Err(Error::InvalidPrefix);
        }
        page.sanitize();
        if let Some(key) = page
            .message_keys()
            .into_iter()
            .find(|key| !self.catalogs.contains(key))
        {
            return Err(Error::UnknownMessage(key.to_owned()));
        }
        let prefix = common.issuer_prefix;
        let url = |name: &str| format!("{prefix}/assets/{name}");
        let template = self.env.get_template(&page.template())?;
        let context = RenderContext {
            locale: locale.as_str(),
            product_name: &self.product_name,
            prefix,
            csrf: common.csrf,
            nonce: common.nonce,
            can_sign_up: common.can_sign_up,
            ar: common.auth_request.filter(|id| !id.is_empty()),
            client_name: common.client_name.filter(|name| !name.is_empty()),
            user_email: common.user_email.filter(|email| !email.is_empty()),
            user_name: common.user_name.filter(|name| !name.trim().is_empty()),
            user_avatar: common
                .user_avatar
                .filter(|path| path.starts_with(weldid_core::avatar::PATH_PREFIX)),
            other_accounts: common.other_accounts,
            staff: prefix == weldid_core::Issuer::Staff.path_prefix(),
            focus: page.focus(),
            section: page.section(),
            layout: if page.section().is_some() {
                "account"
            } else {
                "auth"
            },
            now: page.now(),
            assets: AssetUrls {
                css: url(&self.names.css),
                js: url(&self.names.js),
                font: url(&self.names.font),
                icon: url(&self.names.icon),
                brand: self.names.brand.as_deref().map(url),
                logo: self.names.logo.as_deref().map(url),
            },
            languages: links::language_links(common.current_path_and_query, prefix, locale),
            social: self.social_of(prefix),
            page,
        };
        Ok(template.render(Serde(&context))?)
    }
}

fn environment(catalogs: &Arc<Catalogs>) -> Result<Environment<'static>> {
    let mut env = Environment::new();
    env.set_auto_escape_callback(|name| {
        let extension = std::path::Path::new(name)
            .extension()
            .and_then(|ext| ext.to_str());
        if extension
            .is_some_and(|ext| ext.eq_ignore_ascii_case("html") || ext.eq_ignore_ascii_case("svg"))
        {
            AutoEscape::Html
        } else {
            AutoEscape::None
        }
    });
    env.set_undefined_behavior(UndefinedBehavior::SemiStrict);
    // minijinja's HTML escaping, minus escaping `/` (which only makes every
    // path unreadable), and `none` prints as nothing rather than "none".
    env.set_formatter(|out, state, value| {
        if value.is_undefined() || value.is_none() {
            return Ok(());
        }
        if value.is_safe() || *state.auto_escape() != AutoEscape::Html {
            return minijinja::escape_formatter(out, state, value);
        }
        let text = value
            .as_str()
            .map_or_else(|| value.to_string(), str::to_owned);
        out.write_str(&i18n::escape_html(&text))
            .map_err(minijinja::Error::from)
    });
    env.set_syntax(
        SyntaxConfig::builder()
            .trim_blocks(true)
            .lstrip_blocks(true)
            .build()?,
    );
    for (name, source) in TEMPLATES {
        env.add_template(name, source)?;
    }
    add_message_functions(&mut env, catalogs);
    add_page_functions(&mut env, catalogs);
    Ok(env)
}

/// `t` and `tb`.
fn add_message_functions(env: &mut Environment<'static>, catalogs: &Arc<Catalogs>) {
    // t("key", name=value): the message in the page's language, as text
    // (autoescaped where it is printed).
    let messages = Arc::clone(catalogs);
    env.add_function(
        "t",
        move |state: &State<'_, '_>, key: &str, kwargs: Kwargs| {
            let text = messages
                .message(locale_of(state), key, &|name| {
                    i18n::kwarg_text(&kwargs, name)
                })
                .map_err(|error| template_error(&error))?;
            kwargs.assert_all_used()?;
            Ok(text)
        },
    );

    // tb("key", name=value): like t, with each argument in <strong>.
    let messages = Arc::clone(catalogs);
    env.add_function(
        "tb",
        move |state: &State<'_, '_>, key: &str, kwargs: Kwargs| {
            let html = bold_message(&messages, locale_of(state), key, &kwargs)?;
            kwargs.assert_all_used()?;
            Ok(Value::from_safe_string(html))
        },
    );
}

/// The message with each placeholder's value in `<strong>`. The message and
/// the values are escaped here, so the result is safe markup.
fn bold_message(
    catalogs: &Catalogs,
    locale: Locale,
    key: &str,
    kwargs: &Kwargs,
) -> Result<String, minijinja::Error> {
    let text = catalogs
        .get(locale, key)
        .ok_or_else(|| template_error(&Error::UnknownMessage(key.to_owned())))?;
    let mut html = String::new();
    let mut rest = text;
    while let Some(start) = rest.find('{') {
        let Some(len) = rest[start..].find('}') else {
            break;
        };
        let name = &rest[start + 1..start + len];
        let value = i18n::kwarg_text(kwargs, name).ok_or_else(|| {
            template_error(&Error::MissingArgument(key.to_owned(), name.to_owned()))
        })?;
        html.push_str(&i18n::escape_html(&rest[..start]));
        html.push_str("<strong>");
        html.push_str(&i18n::escape_html(&value));
        html.push_str("</strong>");
        rest = &rest[start + len + 1..];
    }
    html.push_str(&i18n::escape_html(rest));
    Ok(html)
}

/// The message key of `field`'s error on the current page, if any.
fn field_error(state: &State<'_, '_>, field: &str) -> Result<Value, minijinja::Error> {
    let fields = state
        .lookup("page")
        .map(|page| page.get_attr("errors"))
        .transpose()?
        .filter(|errors| !errors.is_undefined())
        .map(|errors| errors.get_attr("fields"))
        .transpose()?;
    let Some(fields) = fields.filter(|fields| !fields.is_undefined()) else {
        return Ok(Value::from(()));
    };
    for error in fields.try_iter()? {
        if error.get_attr("field")?.as_str() == Some(field) {
            return error.get_attr("key");
        }
    }
    Ok(Value::from(()))
}

/// "Chrome on Windows", "Chrome", or "Unknown device".
fn device_label(
    catalogs: &Catalogs,
    locale: Locale,
    browser: Option<String>,
    os: Option<String>,
) -> Result<String> {
    match (
        browser.filter(|b| !b.is_empty()),
        os.filter(|o| !o.is_empty()),
    ) {
        (Some(browser), Some(os)) => {
            catalogs.message(locale, "device.browser_on_os", &|name| match name {
                "browser" => Some(browser.clone()),
                "os" => Some(os.clone()),
                _ => None,
            })
        }
        (Some(one), None) | (None, Some(one)) => Ok(one),
        (None, None) => catalogs.message(locale, "device.unknown", &|_| None),
    }
}

/// Links, field errors, times, devices and security events.
fn add_page_functions(env: &mut Environment<'static>, catalogs: &Arc<Catalogs>) {
    // href("/signup"): a sign-in link under the issuer prefix that keeps the
    // auth request.
    env.add_function("href", |state: &State<'_, '_>, path: &str| {
        let prefix = lookup_str(state, "prefix").unwrap_or_default();
        let ar = lookup_str(state, "ar");
        links::auth_href(&prefix, path, ar.as_deref())
    });
    env.add_function("field_error", field_error);

    let messages = Arc::clone(catalogs);
    env.add_function("ago", move |state: &State<'_, '_>, at: i64| {
        let now = state
            .lookup("now")
            .and_then(|value| i64::try_from(value).ok())
            .unwrap_or(at);
        i18n::relative_time(&messages, locale_of(state), now, at)
            .map_err(|error| template_error(&error))
    });
    let messages = Arc::clone(catalogs);
    env.add_function("exact_time", move |state: &State<'_, '_>, at: i64| {
        i18n::exact_time(&messages, locale_of(state), at).map_err(|error| template_error(&error))
    });
    env.add_function("iso_time", |at: i64| {
        i18n::iso_time(at).map_err(|error| template_error(&error))
    });

    let messages = Arc::clone(catalogs);
    env.add_function(
        "device",
        move |state: &State<'_, '_>, browser: Option<String>, os: Option<String>| {
            device_label(&messages, locale_of(state), browser, os)
                .map_err(|error| template_error(&error))
        },
    );

    let messages = Arc::clone(catalogs);
    env.add_function("event_label", move |kind: &str| {
        let key = format!("event.{kind}");
        if EVENT_KINDS.iter().any(|(known, _)| *known == kind) && messages.contains(&key) {
            key
        } else {
            "event.other".to_owned()
        }
    });
    // initials("Claude Code") = "CC": an app's avatar (no logo is fetched).
    env.add_function("initials", |name: &str| apps::initials(name));
    env.add_function("event_icon", |kind: &str| {
        EVENT_KINDS
            .iter()
            .find(|(known, _)| *known == kind)
            .map_or("shield-check", |(_, icon)| icon)
            .to_owned()
    });
}
