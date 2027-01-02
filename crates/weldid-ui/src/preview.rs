//! Every page in representative states (empty, with values, with errors), in
//! every locale: for the dev-only `/dev/preview` route, the `preview` example
//! and the tests. The platform issuer has Google, Microsoft and Apple
//! enabled ([`preview_ui`]). Two-step verification is in [`two_step`].

mod apps;
mod social;
mod sso;
mod two_step;

use weldid_core::locale::Locale;

use crate::{
    AccountEmailVerify, AccountItem, AccountOverview, AccountPassword, AccountSecurity,
    AccountSessions, Accounts, AddressCode, Branding, CheckEmail, Common, ErrorAction, ErrorPage,
    Errors, Forgot, HiddenField, LoginCode, LoginEmail, LoginMethods, LogoutConfirm, NewAddress,
    NewAddressPassword, Page, Recover, Reset, Result, SecurityEvent, SessionItem, Signup, Ui,
    VerifyEmail,
};

/// 2026-11-16 13:20 UTC; relative times are measured from here.
const NOW: i64 = 1_794_835_200;
const MINUTE: i64 = 60;
const HOUR: i64 = 3600;
const DAY: i64 = 86_400;

const LOCALES: [Locale; 2] = [Locale::En, Locale::Nl];

/// One preview: a name (`login_email`, `signup-errors`, …), the page and the
/// request it is rendered for.
pub struct Sample {
    pub name: String,
    pub page: Page,
    pub common: Common<'static>,
}

fn sign_in(path: &'static str) -> Common<'static> {
    Common {
        issuer_prefix: "",
        csrf: "preview-csrf-token",
        nonce: "preview-nonce",
        can_sign_up: true,
        current_path_and_query: path,
        auth_request: Some("ar_01JD7Q4V9Z8K3M2N6P5R4S3T2W"),
        client_name: None,
        user_email: None,
        user_name: None,
        user_avatar: None,
        other_accounts: false,
    }
}

fn account(path: &'static str) -> Common<'static> {
    Common {
        issuer_prefix: "",
        csrf: "preview-csrf-token",
        nonce: "preview-nonce",
        can_sign_up: false,
        current_path_and_query: path,
        auth_request: None,
        client_name: None,
        user_email: Some("sanne@acme.nl"),
        user_name: Some("Sanne de Vries"),
        user_avatar: Some("/avatars/v1/5-53.svg"),
        other_accounts: true,
    }
}

fn sample(name: &str, page: Page, common: Common<'static>) -> Sample {
    Sample {
        name: name.to_owned(),
        page,
        common,
    }
}

fn session(
    id: &str,
    browser: &str,
    os: &str,
    mobile: bool,
    ip: &str,
    signed_in: i64,
    seen: i64,
) -> SessionItem {
    SessionItem {
        id: id.to_owned(),
        browser: Some(browser.to_owned()),
        os: Some(os.to_owned()),
        mobile,
        ip: Some(ip.to_owned()),
        signed_in_at: NOW - signed_in,
        last_seen_at: NOW - seen,
        current: false,
    }
}

fn event(
    kind: &str,
    ago: i64,
    browser: Option<&str>,
    os: Option<&str>,
    ip: Option<&str>,
) -> SecurityEvent {
    SecurityEvent {
        kind: kind.to_owned(),
        at: NOW - ago,
        ip: ip.map(str::to_owned),
        browser: browser.map(str::to_owned),
        os: os.map(str::to_owned),
    }
}

/// The preview set.
pub fn samples() -> Vec<Sample> {
    let mut samples = base_samples();
    samples.extend(social::samples());
    samples.extend(sso::samples());
    samples.extend(two_step::samples());
    samples.extend(apps::samples());
    samples
}

#[allow(clippy::too_many_lines)] // One literal per state; splitting it up hides nothing.
fn base_samples() -> Vec<Sample> {
    let email = "sanne@acme.nl".to_owned();
    let flow = "flw_01JD7Q5B2C3D4E5F6G7H8J9K0M".to_owned();
    let mut current = session(
        "ses_current",
        "Chrome",
        "Windows",
        false,
        "84.241.192.10",
        3 * DAY,
        0,
    );
    current.current = true;
    let sessions = vec![
        current.clone(),
        session(
            "ses_phone",
            "Safari",
            "iOS",
            true,
            "31.20.144.7",
            9 * DAY,
            2 * HOUR,
        ),
        session(
            "ses_laptop",
            "Firefox",
            "macOS",
            false,
            "145.53.8.212",
            21 * DAY,
            4 * DAY,
        ),
    ];
    vec![
        sample(
            "login_email",
            Page::LoginEmail(LoginEmail::default()),
            sign_in("/login?ar=ar_01JD7Q4V9Z8K3M2N6P5R4S3T2W"),
        ),
        sample(
            "login_email-client",
            Page::LoginEmail(LoginEmail {
                email: email.clone(),
                ..LoginEmail::default()
            }),
            Common {
                client_name: Some("WeldSuite"),
                ..sign_in("/login?ar=ar_01JD7Q4V9Z8K3M2N6P5R4S3T2W")
            },
        ),
        sample(
            "login_email-errors",
            Page::LoginEmail(LoginEmail {
                email: "sanne@acme".to_owned(),
                errors: Errors::field("email", "err.email_invalid"),
                ..LoginEmail::default()
            }),
            sign_in("/login"),
        ),
        sample(
            "login_email-notice",
            Page::LoginEmail(LoginEmail {
                notice: Some("notice.signed_out".to_owned()),
                ..LoginEmail::default()
            }),
            Common {
                can_sign_up: false,
                auth_request: None,
                ..sign_in("/login")
            },
        ),
        sample(
            "login_email-staff",
            Page::LoginEmail(LoginEmail::default()),
            Common {
                issuer_prefix: "/staff",
                can_sign_up: false,
                ..sign_in("/staff/login")
            },
        ),
        sample(
            "login_methods",
            Page::LoginMethods(LoginMethods {
                flow: flow.clone(),
                email: email.clone(),
                errors: Errors::none(),
            }),
            sign_in("/login"),
        ),
        sample(
            "login_methods-errors",
            Page::LoginMethods(LoginMethods {
                flow: flow.clone(),
                email: email.clone(),
                errors: Errors::form("err.credentials"),
            }),
            sign_in("/login"),
        ),
        sample(
            "login_code",
            Page::LoginCode(LoginCode {
                flow: flow.clone(),
                email: email.clone(),
                ..LoginCode::default()
            }),
            sign_in("/login/code"),
        ),
        sample(
            "login_code-errors",
            Page::LoginCode(LoginCode {
                flow: flow.clone(),
                email: email.clone(),
                notice: Some("notice.code_sent".to_owned()),
                errors: Errors::field("code", "err.code_invalid"),
            }),
            sign_in("/login/code"),
        ),
        sample(
            "signup",
            Page::Signup(Signup {
                password_min_length: 10,
                ..Signup::default()
            }),
            sign_in("/signup"),
        ),
        sample(
            "signup-errors",
            Page::Signup(Signup {
                given_name: String::new(),
                family_name: "de Vries".to_owned(),
                email: "sanne@acme".to_owned(),
                password_min_length: 10,
                new_address: true,
                errors: Errors::field("given_name", "err.given_name_required")
                    .and_field("email", "err.email_invalid")
                    .and_field("password", "err.password_too_short"),
            }),
            sign_in("/signup"),
        ),
        sample(
            "new_address",
            Page::NewAddress(NewAddress {
                domain: "mail.example.com".to_owned(),
                ..NewAddress::default()
            }),
            sign_in("/signup/new-address"),
        ),
        sample(
            "new_address-errors",
            Page::NewAddress(NewAddress {
                given_name: "Sanne".to_owned(),
                family_name: "de Vries".to_owned(),
                address: "sanne".to_owned(),
                domain: "mail.example.com".to_owned(),
                errors: Errors::field("address", "err.address_taken"),
            }),
            sign_in("/signup/new-address"),
        ),
        sample(
            "new_address_password",
            Page::NewAddressPassword(NewAddressPassword {
                given_name: "Sanne".to_owned(),
                family_name: "de Vries".to_owned(),
                address: "sanne.devries".to_owned(),
                email: "sanne.devries@mail.example.com".to_owned(),
                password_min_length: 10,
                errors: Errors::none(),
            }),
            sign_in("/signup/new-address"),
        ),
        sample(
            "address_code",
            Page::AddressCode(AddressCode {
                email: "sanne.devries@mail.example.com".to_owned(),
                code: "7K2QM-X9D4T-PB3WJ-H6RVN-C8E5Z".to_owned(),
                ..AddressCode::default()
            }),
            sign_in("/signup/new-address"),
        ),
        sample(
            "address_code-replaced",
            Page::AddressCode(AddressCode {
                email: "sanne.devries@mail.example.com".to_owned(),
                code: "7K2QM-X9D4T-PB3WJ-H6RVN-C8E5Z".to_owned(),
                replaced: true,
                ..AddressCode::default()
            }),
            sign_in("/recover"),
        ),
        sample(
            "recover",
            Page::Recover(Recover {
                password_min_length: 10,
                ..Recover::default()
            }),
            sign_in("/recover"),
        ),
        sample(
            "recover-errors",
            Page::Recover(Recover {
                email: "sanne.devries@mail.example.com".to_owned(),
                password_min_length: 10,
                errors: Errors::field("code", "err.address_code_invalid"),
            }),
            sign_in("/recover"),
        ),
        sample(
            "verify_email",
            Page::VerifyEmail(VerifyEmail {
                flow: flow.clone(),
                email: email.clone(),
                ..VerifyEmail::default()
            }),
            sign_in("/verify"),
        ),
        sample(
            "verify_email-errors",
            Page::VerifyEmail(VerifyEmail {
                flow: flow.clone(),
                email: email.clone(),
                notice: None,
                errors: Errors::field("code", "err.code_expired"),
            }),
            sign_in("/verify"),
        ),
        sample(
            "forgot",
            Page::Forgot(Forgot::default()),
            sign_in("/forgot"),
        ),
        sample(
            "forgot-errors",
            Page::Forgot(Forgot {
                email: String::new(),
                recovery: true,
                errors: Errors::field("email", "err.email_required"),
            }),
            sign_in("/forgot"),
        ),
        sample(
            "reset",
            Page::Reset(Reset {
                flow: flow.clone(),
                email: email.clone(),
                password_min_length: 10,
                ..Reset::default()
            }),
            sign_in("/reset"),
        ),
        sample(
            "reset-errors",
            Page::Reset(Reset {
                flow: flow.clone(),
                email: email.clone(),
                password_min_length: 10,
                notice: None,
                errors: Errors::form("err.rate_limited").and_field("code", "err.code_required"),
            }),
            sign_in("/reset"),
        ),
        sample(
            "check_email",
            Page::CheckEmail(CheckEmail {
                email: email.clone(),
                continue_path: Some(format!("/reset?flow={flow}")),
                retry_path: Some("/forgot".to_owned()),
            }),
            sign_in("/forgot"),
        ),
        sample(
            "accounts",
            Page::Accounts(Accounts {
                accounts: vec![
                    AccountItem {
                        id: "ses_01JD7Q4V9Z8K3M2N6P5R4S3T2W".to_owned(),
                        name: "Anna de Vries".to_owned(),
                        email: email.clone(),
                        avatar: Some("/avatars/v1/5-53.svg".to_owned()),
                        current: true,
                    },
                    AccountItem {
                        id: "ses_01JD7Q4V9Z8K3M2N6P5R4S3T2X".to_owned(),
                        name: "Anna de Vries".to_owned(),
                        email: "anna@example.org".to_owned(),
                        avatar: None,
                        current: false,
                    },
                ],
                errors: Errors::none(),
            }),
            sign_in("/accounts?ar=ar_01JD7Q4V9Z8K3M2N6P5R4S3T2W"),
        ),
        sample(
            "logout_confirm",
            Page::LogoutConfirm(LogoutConfirm {
                email: Some(email.clone()),
                accounts: 1,
                hidden: vec![HiddenField {
                    name: "logout_request".to_owned(),
                    value: "lr_01JD7Q".to_owned(),
                }],
                cancel_href: None,
                post_path: None,
            }),
            Common {
                client_name: Some("WeldSuite"),
                auth_request: None,
                ..sign_in("/logout")
            },
        ),
        sample(
            "error",
            Page::Error(ErrorPage {
                title: "error.invalid_client.title".to_owned(),
                message: "error.invalid_client.message".to_owned(),
                action: None,
                request_id: Some("req_01JD7Q6H4K".to_owned()),
            }),
            Common {
                auth_request: None,
                ..sign_in("/oauth/authorize?client_id=unknown")
            },
        ),
        sample(
            "error-action",
            Page::Error(ErrorPage {
                title: "error.expired.title".to_owned(),
                message: "error.expired.message".to_owned(),
                action: Some(ErrorAction {
                    href: "/login".to_owned(),
                    label: "action.go_to_sign_in".to_owned(),
                }),
                request_id: None,
            }),
            Common {
                auth_request: None,
                ..sign_in("/login")
            },
        ),
        sample(
            "account_overview",
            Page::AccountOverview(AccountOverview {
                given_name: "Sanne".to_owned(),
                family_name: "de Vries".to_owned(),
                email: email.clone(),
                email_verified: true,
                ..AccountOverview::default()
            }),
            account("/account"),
        ),
        sample(
            "account_overview-errors",
            Page::AccountOverview(AccountOverview {
                given_name: "Sanne".to_owned(),
                family_name: "de Vries".to_owned(),
                email: email.clone(),
                email_verified: false,
                new_email: "sanne@acme.nl".to_owned(),
                notice: Some("notice.profile_saved".to_owned()),
                errors: Errors::field("new_email", "err.email_same"),
            }),
            account("/account"),
        ),
        sample(
            "account_password",
            Page::AccountPassword(AccountPassword {
                has_password: true,
                password_min_length: 10,
                ..AccountPassword::default()
            }),
            account("/account/password"),
        ),
        sample(
            "account_password-errors",
            Page::AccountPassword(AccountPassword {
                has_password: true,
                password_min_length: 10,
                notice: None,
                errors: Errors::field("current_password", "err.current_password"),
            }),
            account("/account/password"),
        ),
        sample(
            "account_password-set",
            Page::AccountPassword(AccountPassword {
                has_password: false,
                password_min_length: 10,
                ..AccountPassword::default()
            }),
            account("/account/password"),
        ),
        sample(
            "account_email_verify",
            Page::AccountEmailVerify(AccountEmailVerify {
                flow: flow.clone(),
                new_email: "sanne.devries@acme.nl".to_owned(),
                notice: Some("notice.code_sent".to_owned()),
                errors: Errors::none(),
            }),
            account("/account/email/verify"),
        ),
        sample(
            "account_sessions",
            Page::AccountSessions(AccountSessions {
                now: NOW,
                sessions,
                notice: Some("notice.session_revoked".to_owned()),
                errors: Errors::none(),
            }),
            account("/account/sessions"),
        ),
        sample(
            "account_sessions-single",
            Page::AccountSessions(AccountSessions {
                now: NOW,
                sessions: vec![current],
                notice: None,
                errors: Errors::none(),
            }),
            account("/account/sessions"),
        ),
        sample(
            "account_security",
            Page::AccountSecurity(AccountSecurity {
                now: NOW,
                events: vec![
                    event(
                        "sign_in",
                        3 * MINUTE,
                        Some("Chrome"),
                        Some("Windows"),
                        Some("84.241.192.10"),
                    ),
                    event(
                        "sign_in_failed",
                        2 * HOUR,
                        Some("Firefox"),
                        Some("Linux"),
                        Some("185.220.101.4"),
                    ),
                    event(
                        "password_changed",
                        DAY + 3 * HOUR,
                        Some("Chrome"),
                        Some("Windows"),
                        Some("84.241.192.10"),
                    ),
                    event(
                        "session_revoked",
                        3 * DAY,
                        Some("Safari"),
                        Some("iOS"),
                        Some("31.20.144.7"),
                    ),
                    event("email_verified", 12 * DAY, None, None, None),
                    event(
                        "account_created",
                        40 * DAY,
                        Some("Edge"),
                        Some("Windows"),
                        Some("84.241.192.10"),
                    ),
                ],
            }),
            account("/account/security"),
        ),
        sample(
            "account_security-empty",
            Page::AccountSecurity(AccountSecurity {
                now: NOW,
                events: Vec::new(),
            }),
            account("/account/security"),
        ),
    ]
}

/// The renderer of the previews: `branding`, with Google, Microsoft and
/// Apple enabled on the platform issuer (none on staff).
pub fn preview_ui(branding: Branding) -> Result<Ui> {
    Ui::new(branding)?.with_social("", &weldid_core::social::SocialProvider::ALL)
}

/// Renders every sample in every locale with the default branding.
pub fn try_all_pages() -> Result<Vec<(String, Locale, String)>> {
    let ui = preview_ui(Branding::default())?;
    let mut pages = Vec::new();
    for Sample { name, page, common } in samples() {
        for locale in LOCALES {
            let html = ui.render(page.clone(), locale, &common)?;
            pages.push((name.clone(), locale, html));
        }
    }
    Ok(pages)
}

/// Like [`try_all_pages`], but a page that fails to render becomes a page
/// showing the error, so a dev preview never comes up empty.
pub fn all_pages() -> Vec<(String, Locale, String)> {
    match try_all_pages() {
        Ok(pages) => pages,
        Err(error) => {
            let message = crate::i18n::escape_html(&error.to_string());
            vec![(
                "error".to_owned(),
                Locale::En,
                format!("<!doctype html><title>Preview failed</title><pre>{message}</pre>"),
            )]
        }
    }
}
