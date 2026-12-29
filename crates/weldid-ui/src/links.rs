//! Building and checking the links a page renders.

use std::fmt::Write as _;

use serde::Serialize;
use weldid_core::locale::Locale;

/// The query parameter the language links set (`?lang=nl`). The server reads
/// it, remembers the choice and renders the page in that language.
pub const LANG_PARAM: &str = "lang";

/// The locales offered in the account menu, with their names in their own language.
const LANGUAGES: [(Locale, &str); 2] = [(Locale::En, "English"), (Locale::Nl, "Nederlands")];

/// A path on this server: starts with one `/`, and has no backslash,
/// whitespace or control character (browsers treat `/\host` like `//host`).
pub(crate) fn is_local_path(value: &str) -> bool {
    value.starts_with('/')
        && !value.starts_with("//")
        && !value
            .chars()
            .any(|c| c == '\\' || c.is_whitespace() || c.is_control())
}

/// A link a page may render: a local path, or an absolute http(s) URL.
pub(crate) fn is_safe_href(value: &str) -> bool {
    if is_local_path(value) {
        return true;
    }
    let rest = value
        .strip_prefix("https://")
        .or_else(|| value.strip_prefix("http://"));
    rest.is_some_and(|rest| {
        !rest.is_empty()
            && !rest.starts_with('/')
            && !rest
                .chars()
                .any(|c| c == '\\' || c.is_whitespace() || c.is_control())
    })
}

/// A valid issuer prefix: `""` or `/segment` (letters, digits, `-`, `_`).
pub(crate) fn is_valid_prefix(prefix: &str) -> bool {
    prefix.is_empty()
        || prefix.strip_prefix('/').is_some_and(|rest| {
            !rest.is_empty()
                && rest
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
}

/// Percent-encodes a query value (everything but RFC 3986 unreserved).
pub(crate) fn encode_query_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// `prefix + path`, plus `ar=<id>` when the page belongs to an auth request,
/// so moving between sign-in pages keeps the request.
pub(crate) fn auth_href(prefix: &str, path: &str, auth_request: Option<&str>) -> String {
    let mut href = format!("{prefix}{path}");
    if let Some(id) = auth_request.filter(|id| !id.is_empty()) {
        href.push(if path.contains('?') { '&' } else { '?' });
        href.push_str("ar=");
        href.push_str(&encode_query_value(id));
    }
    href
}

/// The current URL with `lang=<code>` instead of any `lang` it had. Anything
/// that isn't a local path falls back to `fallback`.
pub(crate) fn with_lang(path_and_query: &str, fallback: &str, code: &str) -> String {
    let current = if is_local_path(path_and_query) {
        path_and_query
    } else {
        fallback
    };
    let current = current.split('#').next().unwrap_or_default();
    let (path, query) = current.split_once('?').unwrap_or((current, ""));
    let mut pairs: Vec<&str> = query
        .split('&')
        .filter(|pair| !pair.is_empty() && pair.split('=').next() != Some(LANG_PARAM))
        .collect();
    let lang = format!("{LANG_PARAM}={code}");
    pairs.push(&lang);
    format!("{path}?{}", pairs.join("&"))
}

/// One language link of the account menu.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct LangLink {
    pub(crate) code: &'static str,
    pub(crate) label: &'static str,
    pub(crate) href: String,
    pub(crate) current: bool,
}

pub(crate) fn language_links(path_and_query: &str, prefix: &str, current: Locale) -> Vec<LangLink> {
    let fallback = format!("{prefix}/login");
    LANGUAGES
        .iter()
        .map(|&(locale, label)| LangLink {
            code: locale.as_str(),
            label,
            href: with_lang(path_and_query, &fallback, locale.as_str()),
            current: locale == current,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_paths() {
        assert!(is_local_path("/login?ar=ar_1"));
        assert!(!is_local_path("//evil.example/login"));
        assert!(!is_local_path("/\\evil.example"));
        assert!(!is_local_path("https://evil.example"));
        assert!(!is_local_path("/login\n"));
        assert!(!is_local_path("javascript:alert(1)"));
    }

    #[test]
    fn safe_hrefs() {
        assert!(is_safe_href("/account"));
        assert!(is_safe_href("https://app.example.com/"));
        assert!(!is_safe_href("javascript:alert(1)"));
        assert!(!is_safe_href("data:text/html,x"));
        assert!(!is_safe_href("https:///evil"));
        assert!(!is_safe_href("//evil.example"));
        assert!(!is_safe_href("https://a b"));
    }

    #[test]
    fn prefixes() {
        assert!(is_valid_prefix(""));
        assert!(is_valid_prefix("/staff"));
        assert!(!is_valid_prefix("/"));
        assert!(!is_valid_prefix("staff"));
        assert!(!is_valid_prefix("/st\"aff"));
    }

    #[test]
    fn lang_link_keeps_query_and_replaces_lang() {
        assert_eq!(
            with_lang("/login?ar=ar_1&lang=en", "/x", "nl"),
            "/login?ar=ar_1&lang=nl"
        );
        assert_eq!(with_lang("/login", "/x", "nl"), "/login?lang=nl");
        assert_eq!(
            with_lang("/login?lang=en#top", "/x", "en"),
            "/login?lang=en"
        );
        assert_eq!(
            with_lang("//evil.example/?a=1", "/staff/login", "nl"),
            "/staff/login?lang=nl"
        );
    }

    #[test]
    fn auth_hrefs_carry_the_request() {
        assert_eq!(
            auth_href("/staff", "/signup", Some("ar_1")),
            "/staff/signup?ar=ar_1"
        );
        assert_eq!(
            auth_href("", "/reset?flow=f", Some("a b")),
            "/reset?flow=f&ar=a%20b"
        );
        assert_eq!(auth_href("", "/login", None), "/login");
    }
}
