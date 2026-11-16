//! The pages about apps that aren't the install's own: the consent page of
//! a sign-in, and the account's "Connected apps". Plain data, like
//! [`crate::pages`].

use serde::Serialize;

use crate::pages::Errors;

/// One thing an app gets, in the words of `consent.scope.{id}`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ConsentScope {
    /// `openid`, `profile`, `email`, `offline_access`, `roles`, or `other`.
    pub id: String,
    /// The scope as the app asked for it (shown for `other`).
    pub name: String,
    /// Not allowed before: the app asks for more than it had.
    pub new: bool,
}

/// `P/consent`: an app that isn't first-party asks to use the account.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent facts the page words differently, not states"
)]
pub struct Consent {
    /// The app's name: chosen by the app itself when `self_described`.
    pub client_name: String,
    /// Where the browser goes next (the redirect URI's host), shown
    /// prominently: the one thing an impostor can't fake.
    pub redirect_host: String,
    /// The redirect is to this computer (`127.0.0.1`, `[::1]`, `localhost`):
    /// any app on it could be the one asking.
    pub on_this_device: bool,
    /// A registered or metadata-document client: its name is its own word,
    /// and it isn't made by the install's owner.
    pub self_described: bool,
    /// The app's tokens reach the install's API ("use {product} as you").
    pub api_access: bool,
    /// The person allowed this app before; it asks for more now (or asks
    /// again, `prompt=consent`).
    pub more: bool,
    pub scopes: Vec<ConsentScope>,
    /// The signed-in account.
    pub email: String,
    /// The consent token the form posts back.
    pub consent: String,
}

/// One app the person allowed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ConnectedApp {
    /// The grant id posted to disconnect it (`grt_…`).
    pub id: String,
    pub name: String,
    pub redirect_host: String,
    /// Scope names (`openid`, `email`, …); the page words the known ones.
    pub scopes: Vec<String>,
    pub self_described: bool,
    /// Unix seconds: first allowed.
    pub allowed_at: i64,
    /// Unix seconds.
    pub last_used_at: Option<i64>,
}

/// `P/account/apps`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct AccountApps {
    /// Unix seconds; relative times are measured from it.
    pub now: i64,
    pub apps: Vec<ConnectedApp>,
    pub notice: Option<String>,
    pub errors: Errors,
}

/// One or two letters for an app's avatar (no logo is ever fetched): the
/// first letters of its first two words, uppercase.
pub(crate) fn initials(name: &str) -> String {
    name.split_whitespace()
        .filter_map(|word| word.chars().find(|c| c.is_alphanumeric()))
        .take(2)
        .flat_map(char::to_uppercase)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::initials;

    #[test]
    fn initials_of_names() {
        assert_eq!(initials("Claude Code"), "CC");
        assert_eq!(initials("cursor"), "C");
        assert_eq!(initials("  Zoë's   tool box "), "ZT");
        assert_eq!(initials("(beta) MCP"), "BM");
        assert_eq!(initials(""), "");
    }
}
