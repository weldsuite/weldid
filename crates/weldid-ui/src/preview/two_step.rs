//! Previews of two-step verification: the challenge with each method, the
//! choice of a first method, setting up an authenticator app, the recovery
//! codes shown once (during sign-in and on the account page), and the
//! account's "Two-step verification" page.

use super::{DAY, HOUR, MINUTE, NOW, Sample, account, sample, sign_in};
use crate::{
    AccountTwoStep, Common, Errors, MfaChallenge, MfaEnroll, Page, PasskeyItem, QrCode,
    RecoveryCodes, TotpItem, TotpSetup,
};

/// The key of RFC 6238's test secret, as the setup page shows it.
const KEY: &str = "GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ";

fn qr() -> QrCode {
    QrCode::of(
        "otpauth://totp/WeldSuite:sanne%40acme.nl?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=WeldSuite&algorithm=SHA1&digits=6&period=30",
    )
    .unwrap_or_default()
}

fn codes() -> Vec<String> {
    [
        "k7m2p-9xq4t",
        "3hv8w-c2nzr",
        "f6tj9-mb4ks",
        "q2xr7-8dgwe",
        "zn5c3-hp7vy",
        "w9ae4-tk2mq",
        "5rgd8-yx3nb",
        "c4sp6-j9wfh",
        "m8ty2-r5kcx",
        "b3nq7-e6zvd",
    ]
    .iter()
    .map(|code| (*code).to_owned())
    .collect()
}

fn challenge(method: &str, methods: &[&str], errors: Errors) -> Page {
    Page::MfaChallenge(MfaChallenge {
        method: method.to_owned(),
        methods: methods.iter().map(|m| (*m).to_owned()).collect(),
        notice: None,
        errors,
    })
}

fn passkey(id: &str, name: &str, added: i64, used: Option<i64>, synced: bool) -> PasskeyItem {
    PasskeyItem {
        id: id.to_owned(),
        name: name.to_owned(),
        added_at: NOW - added,
        last_used_at: used.map(|ago| NOW - ago),
        synced,
    }
}

fn with_client(common: Common<'static>) -> Common<'static> {
    Common {
        client_name: Some("WeldSuite"),
        ..common
    }
}

#[allow(clippy::too_many_lines)] // One literal per state; splitting it up hides nothing.
pub(super) fn samples() -> Vec<Sample> {
    vec![
        sample(
            "mfa_challenge",
            challenge("totp", &["totp", "passkey", "recovery"], Errors::none()),
            sign_in("/mfa"),
        ),
        sample(
            "mfa_challenge-errors",
            challenge(
                "totp",
                &["totp", "recovery"],
                Errors::field("code", "err.totp_invalid"),
            ),
            sign_in("/mfa"),
        ),
        sample(
            "mfa_challenge-passkey",
            challenge("passkey", &["passkey", "recovery"], Errors::none()),
            sign_in("/mfa?method=passkey"),
        ),
        sample(
            "mfa_challenge-passkey_failed",
            challenge(
                "passkey",
                &["totp", "passkey", "recovery"],
                Errors::form("err.passkey_failed"),
            ),
            sign_in("/mfa?method=passkey"),
        ),
        sample(
            "mfa_challenge-recovery",
            challenge("recovery", &["totp", "recovery"], Errors::none()),
            sign_in("/mfa?method=recovery"),
        ),
        sample(
            "mfa_challenge-recovery_errors",
            challenge(
                "recovery",
                &["totp", "recovery"],
                Errors::field("code", "err.recovery_invalid"),
            ),
            sign_in("/mfa?method=recovery"),
        ),
        sample(
            "mfa_enroll",
            Page::MfaEnroll(MfaEnroll {
                asked_by_app: false,
                errors: Errors::none(),
            }),
            sign_in("/mfa/enroll"),
        ),
        sample(
            "mfa_enroll-client",
            Page::MfaEnroll(MfaEnroll {
                asked_by_app: true,
                errors: Errors::none(),
            }),
            with_client(sign_in("/mfa/enroll")),
        ),
        sample(
            "mfa_enroll-errors",
            Page::MfaEnroll(MfaEnroll {
                asked_by_app: false,
                errors: Errors::form("err.setup_expired"),
            }),
            sign_in("/mfa/enroll"),
        ),
        sample(
            "totp_setup",
            Page::TotpSetup(TotpSetup {
                in_account: false,
                setup: "otp_01JD7Q9C2D3E4F5G6H7J8K9M0N".to_owned(),
                secret: KEY.to_owned(),
                qr: qr(),
                errors: Errors::none(),
            }),
            sign_in("/mfa/enroll/totp"),
        ),
        sample(
            "totp_setup-errors",
            Page::TotpSetup(TotpSetup {
                in_account: false,
                setup: "otp_01JD7Q9C2D3E4F5G6H7J8K9M0N".to_owned(),
                secret: KEY.to_owned(),
                qr: qr(),
                errors: Errors::field("code", "err.totp_invalid"),
            }),
            sign_in("/mfa/enroll/totp/confirm"),
        ),
        sample(
            "totp_setup-account",
            Page::TotpSetup(TotpSetup {
                in_account: true,
                setup: "otp_01JD7Q9C2D3E4F5G6H7J8K9M0N".to_owned(),
                secret: KEY.to_owned(),
                qr: qr(),
                errors: Errors::none(),
            }),
            account("/account/two-step/totp"),
        ),
        sample(
            "recovery_codes",
            Page::RecoveryCodes(RecoveryCodes {
                in_account: false,
                codes: codes(),
                notice: Some("notice.totp_added".to_owned()),
                download: String::new(),
            }),
            sign_in("/mfa/enroll/totp/confirm"),
        ),
        sample(
            "recovery_codes-account",
            Page::RecoveryCodes(RecoveryCodes {
                in_account: true,
                codes: codes(),
                notice: Some("notice.recovery_codes_new".to_owned()),
                download: String::new(),
            }),
            account("/account/two-step/recovery-codes"),
        ),
        sample(
            "account_two_step",
            Page::AccountTwoStep(AccountTwoStep {
                now: NOW,
                required: false,
                totp: Some(TotpItem {
                    added_at: NOW - 40 * DAY,
                    last_used_at: Some(NOW - 3 * HOUR),
                }),
                passkeys: vec![
                    passkey(
                        "pk_01JD7QA1",
                        "MacBook Pro",
                        12 * DAY,
                        Some(20 * MINUTE),
                        true,
                    ),
                    passkey("pk_01JD7QA2", "YubiKey 5C", 2 * DAY, None, false),
                ],
                recovery_codes_left: Some(8),
                notice: Some("notice.passkey_added".to_owned()),
                errors: Errors::none(),
            }),
            account("/account/two-step"),
        ),
        sample(
            "account_two_step-off",
            Page::AccountTwoStep(AccountTwoStep {
                now: NOW,
                required: false,
                totp: None,
                passkeys: Vec::new(),
                recovery_codes_left: None,
                notice: None,
                errors: Errors::none(),
            }),
            account("/account/two-step"),
        ),
        sample(
            "account_two_step-required",
            Page::AccountTwoStep(AccountTwoStep {
                now: NOW,
                required: true,
                totp: None,
                passkeys: vec![passkey(
                    "pk_01JD7QA1",
                    "Windows Hello",
                    5 * DAY,
                    Some(HOUR),
                    false,
                )],
                recovery_codes_left: Some(1),
                notice: None,
                errors: Errors::form("err.last_factor"),
            }),
            account("/account/two-step"),
        ),
    ]
}
