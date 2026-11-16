//! The pages of two-step verification: the second-factor step of a sign-in,
//! setting up a factor (during sign-in, when the account must have one, and
//! from the account page), the recovery codes shown once, and the account's
//! "Two-step verification" page. Plain data, like [`crate::pages`].

use std::fmt::Write as _;

use qrcodegen::{QrCode as Encoder, QrCodeEcc};
use serde::Serialize;

use crate::pages::Errors;

/// A QR code as one SVG path (no image, no inline style): `size` modules
/// square, without the quiet zone; `path` draws the dark modules in a
/// `0 0 size size` view box.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct QrCode {
    pub size: u32,
    pub path: String,
}

impl QrCode {
    /// The QR code of `text` (error correction M), or `None` when it is too
    /// long for a QR code.
    pub fn of(text: &str) -> Option<QrCode> {
        let code = Encoder::encode_text(text, QrCodeEcc::Medium).ok()?;
        let size = code.size();
        let mut path = String::new();
        for y in 0..size {
            let mut x = 0;
            while x < size {
                if code.get_module(x, y) {
                    let start = x;
                    while x < size && code.get_module(x, y) {
                        x += 1;
                    }
                    let _ = write!(path, "M{start} {y}h{}v1h-{}z", x - start, x - start);
                } else {
                    x += 1;
                }
            }
        }
        Some(QrCode {
            size: u32::try_from(size).ok()?,
            path,
        })
    }

    /// True when `path` only holds the commands [`QrCode::of`] writes:
    /// anything else is dropped before rendering.
    pub(crate) fn is_well_formed(&self) -> bool {
        self.path
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'M' | b'h' | b'v' | b'z' | b' ' | b'-'))
    }
}

/// `P/mfa`: prove a second factor to finish signing in.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct MfaChallenge {
    /// The method on screen: `totp`, `passkey` or `recovery`.
    pub method: String,
    /// The methods the account has, in the order offered: `totp`, `passkey`,
    /// `recovery`.
    pub methods: Vec<String>,
    pub notice: Option<String>,
    pub errors: Errors,
}

/// `P/mfa/enroll`: the account needs two-step verification and has none:
/// choose an authenticator app or a passkey.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct MfaEnroll {
    /// The app being signed in to asked for it (`acr_values=mfa`); else the
    /// account's organisation requires it.
    pub asked_by_app: bool,
    pub errors: Errors,
}

/// Setting up an authenticator app: the QR code, the key to type instead,
/// and the first code. During sign-in (`in_account` false) or on the
/// account page.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct TotpSetup {
    pub in_account: bool,
    /// The setup id (`otp_…`), posted back with the code.
    pub setup: String,
    /// The base32 key in groups of four.
    pub secret: String,
    pub qr: QrCode,
    pub errors: Errors,
}

/// The recovery codes, shown once. During sign-in (`in_account` false) or
/// on the account page.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RecoveryCodes {
    pub in_account: bool,
    pub codes: Vec<String>,
    /// What was just set up (`notice.totp_added`, `notice.passkey_added`,
    /// `notice.recovery_codes_new`).
    pub notice: Option<String>,
    /// A `data:` URL of the codes as a text file, for "Download". Filled in
    /// by the renderer from `codes`; whatever is set here is replaced.
    pub download: String,
}

impl RecoveryCodes {
    /// The codes as a `text/plain` `data:` URL, one per line.
    pub(crate) fn download_href(codes: &[String]) -> String {
        let mut href = String::from("data:text/plain;charset=utf-8,");
        for code in codes {
            for byte in code.bytes() {
                if byte.is_ascii_alphanumeric() || byte == b'-' {
                    href.push(char::from(byte));
                } else {
                    let _ = write!(href, "%{byte:02X}");
                }
            }
            href.push_str("%0A");
        }
        href
    }
}

/// The authenticator app on the account page.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct TotpItem {
    /// Unix seconds.
    pub added_at: i64,
    pub last_used_at: Option<i64>,
}

/// One passkey on the account page.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct PasskeyItem {
    /// The id posted to rename or remove it (`pk_…`).
    pub id: String,
    pub name: String,
    /// Unix seconds.
    pub added_at: i64,
    pub last_used_at: Option<i64>,
    /// Backed up to a password manager or cloud keychain (synced between
    /// devices), as the authenticator reports.
    pub synced: bool,
}

/// `P/account/two-step`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct AccountTwoStep {
    /// Unix seconds; relative times are measured from it.
    pub now: i64,
    /// The account must keep a second factor (the last one can't be
    /// removed).
    pub required: bool,
    pub totp: Option<TotpItem>,
    pub passkeys: Vec<PasskeyItem>,
    /// Unused recovery codes left; `None` when there is no set.
    pub recovery_codes_left: Option<u32>,
    pub notice: Option<String>,
    pub errors: Errors,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn qr_codes_are_paths_of_dark_modules() {
        let uri = "otpauth://totp/WeldSuite:sanne%40acme.nl?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=WeldSuite&algorithm=SHA1&digits=6&period=30";
        let qr = QrCode::of(uri).unwrap();
        assert!(qr.size >= 21 && qr.size <= 177);
        assert!(qr.path.starts_with("M0 0h7v1h-7z"), "finder pattern");
        assert!(qr.is_well_formed());
        assert!(
            !QrCode {
                size: 21,
                path: "M0 0\"/><script>".to_owned()
            }
            .is_well_formed()
        );
        assert!(QrCode::of(&"x".repeat(5000)).is_none());
    }

    #[test]
    fn the_download_is_a_text_file_of_the_codes() {
        let href = RecoveryCodes::download_href(&["ab2c3-d4e5f".to_owned(), "x\"<y".to_owned()]);
        assert_eq!(
            href,
            "data:text/plain;charset=utf-8,ab2c3-d4e5f%0Ax%22%3Cy%0A"
        );
    }
}
