//! Previews of the enterprise SSO pages: the SSO step of sign-in (offered,
//! and enforced), the error pages of a refused callback and of an address
//! that must sign in through its organisation, and an SSO sign-in on the
//! linked-accounts page.

use super::{DAY, HOUR, NOW, Sample, account, sample, sign_in};
use crate::{
    AccountLinked, ErrorAction, ErrorPage, Errors, LinkedIdentityItem, LoginSso, Page, SocialOption,
};

fn login_sso(enforced: bool) -> LoginSso {
    LoginSso {
        flow: "flw_01JD7Q5B2C3D4E5F6G7H8J9K0M".to_owned(),
        email: "sanne@acme.nl".to_owned(),
        domain: "acme.nl".to_owned(),
        connection_name: "Acme Entra ID".to_owned(),
        enforced,
        errors: Errors::none(),
    }
}

/// An error page as the server shows it (its button starts over at
/// `P/login`).
fn error(title: &str, message: &str, label: &str) -> Page {
    Page::Error(ErrorPage {
        title: title.to_owned(),
        message: message.to_owned(),
        action: Some(ErrorAction {
            href: "/login".to_owned(),
            label: label.to_owned(),
        }),
        request_id: None,
    })
}

fn sso_identity(locked: bool) -> LinkedIdentityItem {
    LinkedIdentityItem {
        id: "fid_01JD7Q8C".to_owned(),
        provider: "sso".to_owned(),
        provider_name: "Acme Entra ID".to_owned(),
        sso: true,
        locked,
        email: Some("sanne@acme.nl".to_owned()),
        linked_at: NOW - 12 * DAY,
        last_used_at: Some(NOW - HOUR),
    }
}

pub(super) fn samples() -> Vec<Sample> {
    vec![
        sample(
            "login_sso",
            Page::LoginSso(login_sso(false)),
            sign_in("/login"),
        ),
        sample(
            "login_sso-enforced",
            Page::LoginSso(login_sso(true)),
            sign_in("/login"),
        ),
        sample(
            "sso_error",
            error(
                "error.sso_failed.title",
                "error.sso_failed.message",
                "action.try_again",
            ),
            sign_in("/login"),
        ),
        sample(
            "sso_error-cancelled",
            error(
                "error.sso_cancelled.title",
                "error.sso_cancelled.message",
                "action.try_again",
            ),
            sign_in("/login"),
        ),
        sample(
            "sso_required",
            error(
                "error.sso_required.title",
                "error.sso_required.message",
                "action.go_to_sign_in",
            ),
            sign_in("/login"),
        ),
        sample(
            "account_linked-sso",
            Page::AccountLinked(AccountLinked {
                now: NOW,
                linked: vec![sso_identity(true)],
                available: vec![SocialOption {
                    id: "google".to_owned(),
                    name: "Google".to_owned(),
                }],
                notice: None,
                errors: Errors::none(),
            }),
            account("/account/linked"),
        ),
        sample(
            "account_linked-sso-errors",
            Page::AccountLinked(AccountLinked {
                now: NOW,
                linked: vec![sso_identity(true)],
                available: Vec::new(),
                notice: None,
                errors: Errors::form("err.unlink_sso_enforced"),
            }),
            account("/account/linked"),
        ),
    ]
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use weldid_core::locale::Locale;

    use super::super::{account, sign_in};
    use super::{login_sso, sso_identity};
    use crate::{AccountLinked, Branding, Errors, Page, Ui};

    fn ui() -> Ui {
        Ui::new(Branding::default()).unwrap()
    }

    #[test]
    fn the_sso_step_continues_to_the_connection_with_the_flow_and_csrf() {
        let html = ui()
            .render(
                Page::LoginSso(login_sso(false)),
                Locale::En,
                &sign_in("/login"),
            )
            .unwrap()
            .replace("&#x2f;", "/");
        let at = html.find("action=\"/sso/start\"").unwrap();
        let form = &html[at..at + html[at..].find("</form>").unwrap()];
        assert!(form.contains("name=\"csrf\" value=\"preview-csrf-token\""));
        assert!(form.contains("name=\"flow\" value=\"flw_01JD7Q5B2C3D4E5F6G7H8J9K0M\""));
        assert!(form.contains("Continue with Acme Entra ID"));
        // The domain is named, and another way is offered.
        assert!(html.contains("<strong>acme.nl</strong> uses single sign-on"));
        assert!(html.contains("name=\"method\" value=\"other\""));
        let nl = ui()
            .render(
                Page::LoginSso(login_sso(false)),
                Locale::Nl,
                &sign_in("/login"),
            )
            .unwrap();
        assert!(nl.contains("Doorgaan met Acme Entra ID"));
    }

    #[test]
    fn an_enforced_sso_step_offers_no_other_way() {
        let html = ui()
            .render(
                Page::LoginSso(login_sso(true)),
                Locale::En,
                &sign_in("/login"),
            )
            .unwrap();
        assert!(!html.contains("name=\"method\" value=\"other\""));
        assert!(!html.contains("/login/password") && !html.contains("/login/code"));
        assert!(html.contains("requires single sign-on"));
    }

    #[test]
    fn a_required_sso_sign_in_has_no_disconnect() {
        let page = |locked| {
            ui().render(
                Page::AccountLinked(AccountLinked {
                    linked: vec![sso_identity(locked)],
                    errors: Errors::none(),
                    ..AccountLinked::default()
                }),
                Locale::En,
                &account("/account/linked"),
            )
            .unwrap()
            .replace("&#x2f;", "/")
        };
        let locked = page(true);
        assert!(locked.contains("Acme Entra ID") && locked.contains("Single sign-on"));
        assert!(locked.contains("Required by your organization"));
        assert!(!locked.contains("/account/linked/unlink"));
        let open = page(false);
        assert!(open.contains("/account/linked/unlink"));
    }
}
