//! Previews of the consent page and "Connected apps".

use super::{DAY, HOUR, NOW, Sample, account, sample, sign_in};
use crate::{AccountApps, ConnectedApp, Consent, ConsentScope, Errors, Page};

fn scope(id: &str, new: bool) -> ConsentScope {
    ConsentScope {
        id: if ["openid", "profile", "email", "offline_access", "roles"].contains(&id) {
            id.to_owned()
        } else {
            "other".to_owned()
        },
        name: id.to_owned(),
        new,
    }
}

fn consent(name: &str, host: &str) -> Consent {
    Consent {
        client_name: name.to_owned(),
        redirect_host: host.to_owned(),
        on_this_device: false,
        self_described: true,
        api_access: true,
        more: false,
        scopes: ["openid", "profile", "email", "offline_access"]
            .iter()
            .map(|id| scope(id, false))
            .collect(),
        email: "sanne@acme.nl".to_owned(),
        consent: "preview-consent-token".to_owned(),
    }
}

fn app(id: &str, name: &str, host: &str, scopes: &[&str], allowed: i64) -> ConnectedApp {
    ConnectedApp {
        id: id.to_owned(),
        name: name.to_owned(),
        redirect_host: host.to_owned(),
        scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
        self_described: true,
        allowed_at: NOW - allowed,
        last_used_at: Some(NOW - 3 * HOUR),
    }
}

pub(super) fn samples() -> Vec<Sample> {
    let all = ["openid", "profile", "email", "offline_access"];
    vec![
        // A CLI client (Claude Code) on this computer: the loopback warning.
        sample(
            "consent",
            Page::Consent(Consent {
                on_this_device: true,
                ..consent("Claude Code", "localhost")
            }),
            sign_in("/consent?ar=ar_01JD7Q4V9Z8K3M2N6P5R4S3T2W"),
        ),
        // A web client (a metadata document at its own host).
        sample(
            "consent-web",
            Page::Consent(consent("Claude", "claude.ai")),
            sign_in("/consent?ar=ar_01JD7Q4V9Z8K3M2N6P5R4S3T2W"),
        ),
        // Allowed before; now it asks for more.
        sample(
            "consent-more",
            Page::Consent(Consent {
                more: true,
                on_this_device: true,
                scopes: vec![
                    scope("openid", false),
                    scope("email", false),
                    scope("offline_access", true),
                    scope("files:read", true),
                ],
                ..consent("Cursor", "127.0.0.1")
            }),
            sign_in("/consent?ar=ar_01JD7Q4V9Z8K3M2N6P5R4S3T2W"),
        ),
        // An app the install's operator configured (not first-party).
        sample(
            "consent-operator",
            Page::Consent(Consent {
                self_described: false,
                api_access: false,
                scopes: vec![scope("openid", false), scope("email", false)],
                ..consent("Acme Reports", "reports.acme.nl")
            }),
            sign_in("/consent?ar=ar_01JD7Q4V9Z8K3M2N6P5R4S3T2W"),
        ),
        sample(
            "account_apps",
            Page::AccountApps(AccountApps {
                now: NOW,
                apps: vec![
                    app("grt_01JD7Q9A", "Claude Code", "localhost", &all, 12 * DAY),
                    app(
                        "grt_01JD7Q9B",
                        "Cursor",
                        "127.0.0.1",
                        &["openid", "email"],
                        40 * DAY,
                    ),
                    ConnectedApp {
                        self_described: false,
                        last_used_at: None,
                        ..app(
                            "grt_01JD7Q9C",
                            "Acme Reports",
                            "reports.acme.nl",
                            &["openid", "email", "reports:read"],
                            2 * DAY,
                        )
                    },
                ],
                notice: Some("notice.app_disconnected".to_owned()),
                errors: Errors::none(),
            }),
            account("/account/apps"),
        ),
        sample(
            "account_apps-empty",
            Page::AccountApps(AccountApps {
                now: NOW,
                apps: Vec::new(),
                notice: None,
                errors: Errors::none(),
            }),
            account("/account/apps"),
        ),
    ]
}
