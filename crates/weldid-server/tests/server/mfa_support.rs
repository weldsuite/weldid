//! Helpers of the two-step verification tests: authenticator codes at the
//! test clock, an authenticator app or recovery codes set up directly in the
//! store (for tests about using them), and reading the setup and recovery
//! code pages the way a person would.

use time::Duration;
use weldid_core::Issuer;
use weldid_core::ids::{RecoveryCodeId, TotpCredentialId, UserId};
use weldid_core::recovery::{self, RecoveryCodeHasher};
use weldid_core::totp::{self, TotpSecret};
use weldid_server::testing::{TestApp, TestResponse};
use weldid_store::recovery_codes::NewRecoveryCode;
use weldid_store::totp_credentials::{NewTotpSetup, totp_secret_aad};
use weldid_store::users::User;

/// The test clock in Unix seconds.
pub fn unix(app: &TestApp) -> u64 {
    u64::try_from(app.now().unix_timestamp()).unwrap()
}

/// The code the app shows now.
pub fn code_now(app: &TestApp, secret: &TotpSecret) -> String {
    secret.code_at(unix(app))
}

/// A code of the app that is right but isn't the one shown now (`steps`
/// time steps away) and doesn't happen to equal it.
pub fn code_at_step(app: &TestApp, secret: &TotpSecret, steps: i64) -> String {
    let at = i64::try_from(unix(app)).unwrap() + steps * 30;
    secret.code_at(u64::try_from(at).unwrap())
}

/// A six-digit code that isn't the app's for the current step or the ones
/// either side of it.
pub fn wrong_code(app: &TestApp, secret: &TotpSecret) -> String {
    let near: Vec<String> = (-1..=1).map(|s| code_at_step(app, secret, s)).collect();
    (0..1_000_000)
        .map(|n| format!("{n:06}"))
        .find(|code| !near.contains(code))
        .unwrap()
}

/// An authenticator app set up for `user` (straight in the store), its last
/// accepted step long ago. Returns the secret, as the person's phone has it.
pub async fn enrol_totp(app: &TestApp, issuer: Issuer, user: &User) -> TotpSecret {
    let secret = TotpSecret::generate();
    let id = TotpCredentialId::generate();
    let sealed = app
        .state
        .sealer
        .seal(secret.as_bytes(), &totp_secret_aad(issuer, &user.id, &id))
        .unwrap();
    // A setup needs the session that started it.
    let mut throwaway = app.client();
    let session = app.anonymous_session(&mut throwaway, issuer).await;
    let store = app.store();
    store
        .create_totp_setup(
            store.pool(),
            issuer,
            &NewTotpSetup {
                id: id.clone(),
                user_id: user.id.clone(),
                secret_sealed: sealed,
                session_id: session.id.clone(),
                expires_at: app.now() + Duration::minutes(15),
            },
            app.now(),
        )
        .await
        .unwrap();
    let long_ago = i64::try_from(totp::step_of(unix(app))).unwrap() - 100;
    assert!(
        store
            .confirm_totp_setup(
                store.pool(),
                issuer,
                &id,
                &user.id,
                &session.id,
                long_ago,
                app.now(),
            )
            .await
            .unwrap()
    );
    secret
}

/// A fresh set of recovery codes for `user` (straight in the store).
pub async fn give_recovery_codes(app: &TestApp, issuer: Issuer, user_id: &UserId) -> Vec<String> {
    let hasher = RecoveryCodeHasher::new(&app.state.config.secrets.master_key);
    let codes: Vec<String> = recovery::generate_set()
        .iter()
        .map(|code| code.to_string())
        .collect();
    let rows: Vec<NewRecoveryCode> = codes
        .iter()
        .map(|code| NewRecoveryCode {
            id: RecoveryCodeId::generate(),
            code_hash: hasher.hash(user_id, code),
        })
        .collect();
    let store = app.store();
    store
        .replace_recovery_codes(store.pool(), issuer, user_id, &rows, app.now())
        .await
        .unwrap();
    codes
}

/// RFC 4648 base32 (no padding, spaces ignored) to bytes.
fn base32_decode(text: &str) -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = Vec::new();
    let mut buffer: u32 = 0;
    let mut bits = 0;
    for c in text.bytes().filter(|c| !c.is_ascii_whitespace()) {
        let value = ALPHABET.iter().position(|&a| a == c).expect("base32");
        buffer = (buffer << 5) | u32::try_from(value).unwrap();
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buffer >> bits) & 0xff).unwrap());
        }
    }
    out
}

/// The text between `start` and the next `end` after it.
fn between<'a>(text: &'a str, start: &str, end: &str) -> Option<&'a str> {
    let from = text.find(start)? + start.len();
    let to = text[from..].find(end)? + from;
    Some(&text[from..to])
}

/// The key on an authenticator-app setup page, as the person types it into
/// their app.
pub fn key_on_page(page: &TestResponse) -> TotpSecret {
    let text = page.text();
    let key = between(&text, "id=\"totp-key\">", "</code>")
        .unwrap_or_else(|| panic!("no key on the page: {text}"));
    TotpSecret::from_bytes(&base32_decode(key)).expect("a 160-bit key")
}

/// The recovery codes a page shows.
pub fn recovery_codes_on_page(page: &TestResponse) -> Vec<String> {
    let text = page.text();
    let mut codes = Vec::new();
    let mut rest = text.as_str();
    while let Some(code) = between(rest, "<li><code>", "</code>") {
        codes.push(code.to_owned());
        rest = &rest[rest.find(code).unwrap() + code.len()..];
    }
    codes
}
