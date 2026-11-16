//! Message catalogs (`locales/*.json`), `{name}` placeholders, and the
//! relative times on the account pages.

use std::collections::HashMap;

use minijinja::value::{Kwargs, Value};
use time::OffsetDateTime;
use weldid_core::locale::Locale;

use crate::{Error, Result};

pub(crate) const EN_JSON: &str = include_str!("../locales/en.json");
pub(crate) const NL_JSON: &str = include_str!("../locales/nl.json");

/// Every locale's messages, flat `key → text`.
#[derive(Debug)]
pub(crate) struct Catalogs {
    en: HashMap<String, String>,
    nl: HashMap<String, String>,
}

impl Catalogs {
    pub(crate) fn load() -> Result<Catalogs> {
        Ok(Catalogs {
            en: parse("en", EN_JSON)?,
            nl: parse("nl", NL_JSON)?,
        })
    }

    fn of(&self, locale: Locale) -> &HashMap<String, String> {
        match locale {
            Locale::En => &self.en,
            Locale::Nl => &self.nl,
        }
    }

    /// The message, falling back to English. The catalogs have the same keys
    /// (a test checks it), so the fallback only matters during development.
    pub(crate) fn get(&self, locale: Locale, key: &str) -> Option<&str> {
        self.of(locale)
            .get(key)
            .or_else(|| self.en.get(key))
            .map(String::as_str)
    }

    pub(crate) fn contains(&self, key: &str) -> bool {
        self.en.contains_key(key)
    }

    #[cfg(test)]
    pub(crate) fn keys(&self, locale: Locale) -> std::collections::BTreeSet<&str> {
        self.of(locale).keys().map(String::as_str).collect()
    }

    /// Looks a key up and fills its placeholders; a missing key or argument
    /// is an error, so a typo fails a test instead of showing a raw key.
    pub(crate) fn message(
        &self,
        locale: Locale,
        key: &str,
        args: &dyn Fn(&str) -> Option<String>,
    ) -> Result<String> {
        let text = self
            .get(locale, key)
            .ok_or_else(|| Error::UnknownMessage(key.to_owned()))?;
        fill(text, |name| {
            args(name).ok_or_else(|| Error::MissingArgument(key.to_owned(), name.to_owned()))
        })
    }
}

fn parse(locale: &str, json: &str) -> Result<HashMap<String, String>> {
    serde_json::from_str(json)
        .map_err(|error| Error::Catalog(format!("locales/{locale}.json: {error}")))
}

/// Replaces each `{name}` in `text` with `arg(name)`.
pub(crate) fn fill(text: &str, mut arg: impl FnMut(&str) -> Result<String>) -> Result<String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(end) = after.find('}') else {
            out.push_str(&rest[start..]);
            return Ok(out);
        };
        out.push_str(&arg(&after[..end])?);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

/// The `{name}` placeholders of a message, in order.
#[cfg(test)]
pub(crate) fn placeholders(text: &str) -> Vec<String> {
    let mut names = Vec::new();
    // `fill` with a recording callback; it can't fail.
    let _ = fill(text, |name| {
        names.push(name.to_owned());
        Ok(String::new())
    });
    names
}

/// HTML-escapes text for element content and quoted attribute values.
pub(crate) fn escape_html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(c),
        }
    }
    out
}

/// Reads a keyword argument as display text.
pub(crate) fn kwarg_text(kwargs: &Kwargs, name: &str) -> Option<String> {
    let value: Value = kwargs.get(name).ok()?;
    if value.is_undefined() || value.is_none() {
        return None;
    }
    Some(
        value
            .as_str()
            .map_or_else(|| value.to_string(), str::to_owned),
    )
}

const MINUTE: i64 = 60;
const HOUR: i64 = 60 * MINUTE;
const DAY: i64 = 24 * HOUR;

/// "Just now", "5 minutes ago", "Yesterday", "3 days ago", else the date.
pub(crate) fn relative_time(
    catalogs: &Catalogs,
    locale: Locale,
    now: i64,
    at: i64,
) -> Result<String> {
    let elapsed = now.saturating_sub(at);
    let counted = |unit: &str, count: i64| {
        let key = if count == 1 {
            format!("time.{unit}.one")
        } else {
            format!("time.{unit}.other")
        };
        catalogs.message(locale, &key, &|name| {
            (name == "count").then(|| count.to_string())
        })
    };
    if elapsed < MINUTE {
        catalogs.message(locale, "time.just_now", &|_| None)
    } else if elapsed < HOUR {
        counted("minutes", elapsed / MINUTE)
    } else if elapsed < DAY {
        counted("hours", elapsed / HOUR)
    } else if elapsed < 7 * DAY {
        counted("days", elapsed / DAY)
    } else {
        date(catalogs, locale, at)
    }
}

fn datetime(at: i64) -> Result<OffsetDateTime> {
    OffsetDateTime::from_unix_timestamp(at).map_err(|_| Error::InvalidTimestamp(at))
}

/// "12 Nov 2026" / "12 nov 2026" (UTC).
pub(crate) fn date(catalogs: &Catalogs, locale: Locale, at: i64) -> Result<String> {
    let moment = datetime(at)?;
    let month = catalogs.message(
        locale,
        &format!("time.month.{}", u8::from(moment.month())),
        &|_| None,
    )?;
    catalogs.message(locale, "time.date", &|name| match name {
        "day" => Some(moment.day().to_string()),
        "month" => Some(month.clone()),
        "year" => Some(moment.year().to_string()),
        _ => None,
    })
}

/// "12 Nov 2026, 14:03 UTC". The script swaps in the visitor's local time.
pub(crate) fn exact_time(catalogs: &Catalogs, locale: Locale, at: i64) -> Result<String> {
    let moment = datetime(at)?;
    let day = date(catalogs, locale, at)?;
    let clock = format!("{:02}:{:02}", moment.hour(), moment.minute());
    catalogs.message(locale, "time.exact", &|name| match name {
        "date" => Some(day.clone()),
        "time" => Some(clock.clone()),
        _ => None,
    })
}

/// RFC 3339 in UTC, for `<time datetime>`.
pub(crate) fn iso_time(at: i64) -> Result<String> {
    let moment = datetime(at)?;
    let (year, month, day) = (moment.year(), u8::from(moment.month()), moment.day());
    let (hour, minute, second) = (moment.hour(), moment.minute(), moment.second());
    Ok(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fills_placeholders() -> Result<()> {
        let text = fill("Hi {name}, {n}!", |name| Ok(format!("<{name}>")))?;
        assert_eq!(text, "Hi <name>, <n>!");
        assert_eq!(
            placeholders("{a} and {b}"),
            vec!["a".to_owned(), "b".to_owned()]
        );
        assert_eq!(
            fill("no } placeholders {", |_| Ok(String::new()))?,
            "no } placeholders {"
        );
        Ok(())
    }

    #[test]
    fn escapes() {
        assert_eq!(
            escape_html(r#""><script>&'"#),
            "&quot;&gt;&lt;script&gt;&amp;&#x27;"
        );
    }

    #[test]
    fn relative_times() -> Result<()> {
        let catalogs = Catalogs::load()?;
        let now = 1_763_300_000;
        let en = |at| relative_time(&catalogs, Locale::En, now, at);
        assert_eq!(en(now - 5)?, "just now");
        assert_eq!(en(now - 60)?, "1 minute ago");
        assert_eq!(en(now - 5 * 60)?, "5 minutes ago");
        assert_eq!(en(now - 2 * 3600)?, "2 hours ago");
        assert_eq!(en(now - 86_400)?, "yesterday");
        assert_eq!(en(now - 3 * 86_400)?, "3 days ago");
        assert_eq!(en(now + 30)?, "just now");
        assert_eq!(
            relative_time(&catalogs, Locale::Nl, now, now - 5 * 60)?,
            "5 minuten geleden"
        );
        assert_eq!(date(&catalogs, Locale::Nl, 1_763_300_000)?, "16 nov 2025");
        assert_eq!(
            exact_time(&catalogs, Locale::En, 1_763_300_000)?,
            "16 Nov 2025, 13:33 UTC"
        );
        assert_eq!(iso_time(1_763_300_000)?, "2025-11-16T13:33:20Z");
        Ok(())
    }
}
