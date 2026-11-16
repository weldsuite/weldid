//! Previews of the social sign-in pages: linked accounts, connecting an
//! existing account, confirming an unverified email, and the error page.

use super::{DAY, HOUR, NOW, Sample, account, sample, sign_in};
use crate::{
    AccountLinked, ErrorAction, Errors, FederationConnect, FederationError, FederationVerify,
    LinkedIdentityItem, Page, SocialOption,
};

fn option(id: &str, name: &str) -> SocialOption {
    SocialOption {
        id: id.to_owned(),
        name: name.to_owned(),
    }
}

fn linked(id: &str, provider: &str, name: &str, email: &str, ago: i64) -> LinkedIdentityItem {
    LinkedIdentityItem {
        id: id.to_owned(),
        provider: provider.to_owned(),
        provider_name: name.to_owned(),
        sso: false,
        locked: false,
        email: Some(email.to_owned()),
        linked_at: NOW - ago,
        last_used_at: Some(NOW - 2 * HOUR),
    }
}

#[allow(clippy::too_many_lines)] // One literal per state; splitting it up hides nothing.
pub(super) fn samples() -> Vec<Sample> {
    let email = "sanne@acme.nl".to_owned();
    let flow = "flw_01JD7Q5B2C3D4E5F6G7H8J9K0M".to_owned();
    vec![
        sample(
            "account_linked",
            Page::AccountLinked(AccountLinked {
                now: NOW,
                linked: vec![
                    linked(
                        "fid_01JD7Q8A",
                        "google",
                        "Google",
                        "sanne.devries@gmail.com",
                        30 * DAY,
                    ),
                    linked("fid_01JD7Q8B", "microsoft", "Microsoft", &email, 3 * DAY),
                ],
                available: vec![option("apple", "Apple")],
                notice: Some("notice.identity_linked".to_owned()),
                errors: Errors::none(),
            }),
            account("/account/linked"),
        ),
        sample(
            "account_linked-errors",
            Page::AccountLinked(AccountLinked {
                now: NOW,
                linked: vec![linked(
                    "fid_01JD7Q8A",
                    "google",
                    "Google",
                    "sanne.devries@gmail.com",
                    30 * DAY,
                )],
                available: vec![option("microsoft", "Microsoft"), option("apple", "Apple")],
                notice: None,
                errors: Errors::form("err.unlink_last_method"),
            }),
            account("/account/linked"),
        ),
        sample(
            "account_linked-empty",
            Page::AccountLinked(AccountLinked {
                now: NOW,
                linked: Vec::new(),
                available: vec![
                    option("google", "Google"),
                    option("microsoft", "Microsoft"),
                    option("apple", "Apple"),
                ],
                notice: None,
                errors: Errors::none(),
            }),
            account("/account/linked"),
        ),
        sample(
            "federation_connect",
            Page::FederationConnect(FederationConnect {
                flow: flow.clone(),
                email: email.clone(),
                provider_name: "Google".to_owned(),
                errors: Errors::none(),
            }),
            sign_in("/federation/google/callback"),
        ),
        sample(
            "federation_verify",
            Page::FederationVerify(FederationVerify {
                flow: flow.clone(),
                email: email.clone(),
                provider_name: "Microsoft".to_owned(),
                notice: None,
                errors: Errors::none(),
            }),
            sign_in("/federation/microsoft/callback"),
        ),
        sample(
            "federation_verify-errors",
            Page::FederationVerify(FederationVerify {
                flow,
                email,
                provider_name: "Microsoft".to_owned(),
                notice: Some("notice.code_sent".to_owned()),
                errors: Errors::field("code", "err.code_invalid"),
            }),
            sign_in("/federation/verify"),
        ),
        sample(
            "federation_error",
            Page::FederationError(FederationError {
                title: "error.federation_failed.title".to_owned(),
                message: "error.federation_failed.message".to_owned(),
                provider_name: "Apple".to_owned(),
                action: Some(ErrorAction {
                    href: "/login".to_owned(),
                    label: "action.try_again".to_owned(),
                }),
            }),
            sign_in("/federation/apple/finish"),
        ),
        sample(
            "federation_error-cancelled",
            Page::FederationError(FederationError {
                title: "error.federation_cancelled.title".to_owned(),
                message: "error.federation_cancelled.message".to_owned(),
                provider_name: "Google".to_owned(),
                action: Some(ErrorAction {
                    href: "/login".to_owned(),
                    label: "action.try_again".to_owned(),
                }),
            }),
            sign_in("/federation/google/callback"),
        ),
        sample(
            "federation_error-no_email",
            Page::FederationError(FederationError {
                title: "error.federation_no_email.title".to_owned(),
                message: "error.federation_no_email.message".to_owned(),
                provider_name: "Microsoft".to_owned(),
                action: Some(ErrorAction {
                    href: "/signup".to_owned(),
                    label: "login.create_account".to_owned(),
                }),
            }),
            sign_in("/federation/microsoft/callback"),
        ),
    ]
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use weldid_core::locale::Locale;
    use weldid_core::social::SocialProvider;

    use super::super::sign_in;
    use crate::{AccountLinked, Branding, Common, LoginEmail, Page, Signup, Ui};

    fn ui(providers: &[SocialProvider]) -> Ui {
        Ui::new(Branding::default())
            .unwrap()
            .with_social("", providers)
            .unwrap()
    }

    #[test]
    fn provider_buttons_start_a_sign_in_with_csrf_and_the_auth_request() {
        let ui = ui(&[SocialProvider::Google, SocialProvider::Apple]);
        for page in [
            Page::LoginEmail(LoginEmail::default()),
            Page::Signup(Signup::default()),
        ] {
            let html = ui
                .render(page, Locale::En, &sign_in("/login"))
                .unwrap()
                .replace("&#x2f;", "/");
            for provider in ["google", "apple"] {
                let action = format!("action=\"/federation/{provider}/start\"");
                let at = html.find(&action).unwrap_or_else(|| panic!("{provider}"));
                let form = &html[at..at + html[at..].find("</form>").unwrap()];
                assert!(form.contains("name=\"csrf\" value=\"preview-csrf-token\""));
                assert!(form.contains("name=\"ar\" value=\"ar_01JD7Q4V9Z8K3M2N6P5R4S3T2W\""));
            }
            assert!(html.contains("Continue with Google") && html.contains("Continue with Apple"));
            assert!(!html.contains("/federation/microsoft/start"));
            // The marks are drawn with attributes, never a style.
            assert!(html.contains("fill=\"#4285F4\"") && !html.contains("style="));
        }
        let nl = ui
            .render(
                Page::LoginEmail(LoginEmail::default()),
                Locale::Nl,
                &sign_in("/login"),
            )
            .unwrap();
        assert!(nl.contains("Doorgaan met Google") && nl.contains("Ga verder met Apple"));
    }

    #[test]
    fn providers_show_only_where_enabled() {
        let ui = ui(&[SocialProvider::Microsoft]);
        let staff = Common {
            issuer_prefix: "/staff",
            ..sign_in("/staff/login")
        };
        let html = ui
            .render(Page::LoginEmail(LoginEmail::default()), Locale::En, &staff)
            .unwrap();
        assert!(!html.contains("federation"), "staff has no providers");
        let account = ui
            .render(
                Page::AccountLinked(AccountLinked::default()),
                Locale::En,
                &Common {
                    issuer_prefix: "/staff",
                    ..super::super::account("/staff/account/linked")
                },
            )
            .unwrap();
        assert!(!account.contains("Linked accounts</span>"));
        let html = ui
            .render(
                Page::LoginEmail(LoginEmail::default()),
                Locale::En,
                &sign_in("/login"),
            )
            .unwrap();
        assert!(html.contains("Sign in with Microsoft"));
        // Turned off again.
        let html = ui
            .with_social("", &[])
            .unwrap()
            .render(
                Page::LoginEmail(LoginEmail::default()),
                Locale::En,
                &sign_in("/login"),
            )
            .unwrap();
        assert!(!html.contains("federation"));
        assert!(
            Ui::new(Branding::default())
                .unwrap()
                .with_social("/\"x", &SocialProvider::ALL)
                .is_err()
        );
    }
}
