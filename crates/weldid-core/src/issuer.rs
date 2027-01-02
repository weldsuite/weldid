//! The two issuers of one server. See ARCHITECTURE.md ("Issuers").

use serde::{Deserialize, Serialize};

/// One of the two issuers. Every row and every query carries one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Issuer {
    Platform,
    Staff,
}

impl Issuer {
    pub const ALL: [Issuer; 2] = [Issuer::Platform, Issuer::Staff];

    /// The id stored in the database and used in config.
    pub fn as_str(self) -> &'static str {
        match self {
            Issuer::Platform => "platform",
            Issuer::Staff => "staff",
        }
    }

    /// Path prefix of the issuer's routes: `""` or `"/staff"`.
    pub fn path_prefix(self) -> &'static str {
        match self {
            Issuer::Platform => "",
            Issuer::Staff => "/staff",
        }
    }

    /// Name of the session cookie. `__Host-` cookies are Secure, Path=/ and
    /// host-only, so another host can't set or read them.
    pub fn session_cookie(self) -> &'static str {
        match self {
            Issuer::Platform => "__Host-weldid_session",
            Issuer::Staff => "__Host-weldid_staff_session",
        }
    }

    /// Name of the cookie that holds the browser's other signed-in sessions
    /// of this issuer (several accounts in one browser). Staff has none: a
    /// browser is signed in to one staff account at a time.
    pub fn accounts_cookie(self) -> Option<&'static str> {
        match self {
            Issuer::Platform => Some("__Host-weldid_accounts"),
            Issuer::Staff => None,
        }
    }

    /// The issuer URL (`iss`) for a public URL without a trailing slash.
    pub fn url(self, public_url: &str) -> String {
        format!("{public_url}{}", self.path_prefix())
    }

    pub fn parse(value: &str) -> Option<Issuer> {
        match value {
            "platform" => Some(Issuer::Platform),
            "staff" => Some(Issuer::Staff),
            _ => None,
        }
    }
}

impl std::fmt::Display for Issuer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_and_prefixes() {
        assert_eq!(
            Issuer::Platform.url("https://auth.example.com"),
            "https://auth.example.com"
        );
        assert_eq!(
            Issuer::Staff.url("https://auth.example.com"),
            "https://auth.example.com/staff"
        );
        assert_eq!(Issuer::parse("staff"), Some(Issuer::Staff));
        assert_eq!(Issuer::parse("Staff"), None);
    }
}
