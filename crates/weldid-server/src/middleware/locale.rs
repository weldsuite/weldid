//! The language of a request: `?lang=` (the footer's language links; also
//! remembered in the `weldid_locale` cookie) > `?ui_locales=` (OIDC) > the
//! `weldid_locale` cookie > `Accept-Language` > English.

use axum::response::Response;
use http::HeaderMap;
use http::header::{ACCEPT_LANGUAGE, COOKIE, HeaderValue, SET_COOKIE};
use weldid_core::locale::Locale;
use weldid_ui::LANG_PARAM;

/// The language cookie.
pub const LOCALE_COOKIE: &str = "weldid_locale";

/// Where a request's language came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocaleSource {
    LangParam,
    UiLocales,
    Cookie,
    AcceptLanguage,
    Default,
}

/// The language of the request (a request extension).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestLocale {
    pub locale: Locale,
    pub source: LocaleSource,
}

impl RequestLocale {
    /// True when the person chose the language (a link, a cookie) or the
    /// client asked for one on this request: a stored `ui_locales` of the
    /// auth request should not override it.
    pub fn is_explicit(&self) -> bool {
        matches!(
            self.source,
            LocaleSource::LangParam | LocaleSource::UiLocales | LocaleSource::Cookie
        )
    }
}

/// The value of `name` in a query string (form-decoded).
pub(crate) fn query_param(query: Option<&str>, name: &str) -> Option<String> {
    url::form_urlencoded::parse(query?.as_bytes())
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

/// The value of cookie `name` (the first one sent). Reads the session,
/// binding and language cookies; public for the fuzz target
/// `request_params`.
pub fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value.trim().to_owned())
}

/// Works out the request's language.
pub fn negotiate(query: Option<&str>, headers: &HeaderMap) -> RequestLocale {
    let found =
        |locale: Option<Locale>, source| locale.map(|locale| RequestLocale { locale, source });
    found(
        query_param(query, LANG_PARAM).and_then(|lang| Locale::parse_tag(&lang)),
        LocaleSource::LangParam,
    )
    .or_else(|| {
        found(
            query_param(query, "ui_locales").and_then(|list| Locale::negotiate(&list)),
            LocaleSource::UiLocales,
        )
    })
    .or_else(|| {
        found(
            cookie(headers, LOCALE_COOKIE).and_then(|value| Locale::parse_tag(&value)),
            LocaleSource::Cookie,
        )
    })
    .or_else(|| {
        found(
            headers
                .get(ACCEPT_LANGUAGE)
                .and_then(|value| value.to_str().ok())
                .and_then(Locale::negotiate),
            LocaleSource::AcceptLanguage,
        )
    })
    .unwrap_or(RequestLocale {
        locale: Locale::En,
        source: LocaleSource::Default,
    })
}

/// Remembers the chosen language for a year.
pub(crate) fn set_cookie(response: &mut Response, locale: Locale) {
    let value = format!(
        "{LOCALE_COOKIE}={}; Path=/; Max-Age=31536000; Secure; HttpOnly; SameSite=Lax",
        locale.as_str()
    );
    if let Ok(value) = HeaderValue::from_str(&value) {
        response.headers_mut().append(SET_COOKIE, value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(
                http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value.parse().unwrap(),
            );
        }
        map
    }

    #[test]
    fn precedence() {
        let all = headers(&[
            ("cookie", "a=b; weldid_locale=en"),
            ("accept-language", "en"),
        ]);
        assert_eq!(
            negotiate(Some("lang=nl&ui_locales=en"), &all),
            RequestLocale {
                locale: Locale::Nl,
                source: LocaleSource::LangParam
            }
        );
        assert_eq!(
            negotiate(Some("ui_locales=de%20nl"), &all),
            RequestLocale {
                locale: Locale::Nl,
                source: LocaleSource::UiLocales
            }
        );
        let cookie_nl = headers(&[("cookie", "weldid_locale=nl"), ("accept-language", "en")]);
        assert_eq!(negotiate(None, &cookie_nl).locale, Locale::Nl);
        assert_eq!(negotiate(None, &cookie_nl).source, LocaleSource::Cookie);
        let accept = headers(&[("accept-language", "de-DE, nl;q=0.8")]);
        assert_eq!(negotiate(Some("lang=fr"), &accept).locale, Locale::Nl);
        assert_eq!(
            negotiate(None, &accept).source,
            LocaleSource::AcceptLanguage
        );
        let nothing = negotiate(Some("ui_locales=de"), &HeaderMap::new());
        assert_eq!(
            nothing,
            RequestLocale {
                locale: Locale::En,
                source: LocaleSource::Default
            }
        );
        assert!(!nothing.is_explicit());
    }
}
