//! A short description of a browser from its `User-Agent` ("Firefox on
//! Windows"), for the sessions page and the new sign-in email. Only a few
//! well-known tokens are recognised; anything else is "unknown". The user
//! agent is chosen by the client, so this is a hint for people, never input
//! to a decision.

use weldid_core::locale::Locale;

/// What a user agent says about the browser.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Device {
    pub browser: Option<&'static str>,
    pub os: Option<&'static str>,
    pub mobile: bool,
}

impl Device {
    /// Reads the browser, operating system and form factor.
    pub fn parse(user_agent: Option<&str>) -> Device {
        let Some(ua) = user_agent else {
            return Device::default();
        };
        let has = |token: &str| ua.contains(token);
        let browser = if has("Edg/") || has("EdgA/") || has("EdgiOS/") {
            Some("Edge")
        } else if has("OPR/") || has("Opera") {
            Some("Opera")
        } else if has("Firefox/") || has("FxiOS/") {
            Some("Firefox")
        } else if has("Chrome/") || has("CriOS/") || has("Chromium/") {
            Some("Chrome")
        } else if has("Safari/") && (has("Version/") || has("Mobile/")) {
            Some("Safari")
        } else {
            None
        };
        let os = if has("iPhone") || has("iPad") || has("iPod") {
            Some("iOS")
        } else if has("Android") {
            Some("Android")
        } else if has("Windows") {
            Some("Windows")
        } else if has("CrOS") {
            Some("ChromeOS")
        } else if has("Macintosh") || has("Mac OS X") {
            Some("macOS")
        } else if has("Linux") {
            Some("Linux")
        } else {
            None
        };
        Device {
            browser,
            os,
            mobile: has("Mobile") || has("iPhone") || has("Android"),
        }
    }

    /// "Firefox on Windows" (or "Firefox op Windows"), one of the two, or
    /// "Unknown device".
    pub fn describe(&self, locale: Locale) -> String {
        match (self.browser, self.os) {
            (Some(browser), Some(os)) => match locale {
                Locale::En => format!("{browser} on {os}"),
                Locale::Nl => format!("{browser} op {os}"),
            },
            (Some(one), None) | (None, Some(one)) => one.to_owned(),
            (None, None) => match locale {
                Locale::En => "Unknown device".to_owned(),
                Locale::Nl => "Onbekend apparaat".to_owned(),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn common_browsers() {
        let cases = [
            (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36",
                Some("Chrome"),
                Some("Windows"),
                false,
            ),
            (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36 Edg/130.0",
                Some("Edge"),
                Some("Windows"),
                false,
            ),
            (
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 14.5; rv:131.0) Gecko/20100101 Firefox/131.0",
                Some("Firefox"),
                Some("macOS"),
                false,
            ),
            (
                "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1",
                Some("Safari"),
                Some("iOS"),
                true,
            ),
            (
                "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Mobile Safari/537.36",
                Some("Chrome"),
                Some("Android"),
                true,
            ),
            ("curl/8.5.0", None, None, false),
        ];
        for (ua, browser, os, mobile) in cases {
            let device = Device::parse(Some(ua));
            assert_eq!(
                (device.browser, device.os, device.mobile),
                (browser, os, mobile),
                "{ua}"
            );
        }
        assert_eq!(Device::parse(None), Device::default());
    }

    #[test]
    fn descriptions() {
        let device = Device::parse(Some("Firefox/131.0 (Windows NT 10.0)"));
        assert_eq!(device.describe(Locale::En), "Firefox on Windows");
        assert_eq!(device.describe(Locale::Nl), "Firefox op Windows");
        assert_eq!(Device::default().describe(Locale::En), "Unknown device");
    }
}
