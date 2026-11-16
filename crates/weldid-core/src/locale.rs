//! UI and email languages. en and nl are maintained; anything else falls
//! back to en.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Locale {
    #[default]
    En,
    Nl,
}

impl Locale {
    pub fn as_str(self) -> &'static str {
        match self {
            Locale::En => "en",
            Locale::Nl => "nl",
        }
    }

    /// Parses one language tag (`nl`, `nl-NL`, `NL_be`). Unknown → `None`.
    pub fn parse_tag(tag: &str) -> Option<Locale> {
        let primary = tag.trim().split(['-', '_']).next()?.to_ascii_lowercase();
        match primary.as_str() {
            "en" => Some(Locale::En),
            "nl" => Some(Locale::Nl),
            _ => None,
        }
    }

    /// The first supported tag of a space- or comma-separated list
    /// (`ui_locales`, or `Accept-Language` read in order, weights ignored).
    pub fn negotiate(list: &str) -> Option<Locale> {
        list.split([' ', ','])
            .map(|part| part.split(';').next().unwrap_or_default())
            .find_map(Locale::parse_tag)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negotiates_first_supported() {
        assert_eq!(Locale::negotiate("de-DE nl-NL en"), Some(Locale::Nl));
        assert_eq!(Locale::negotiate("fr;q=0.9, en-GB;q=0.8"), Some(Locale::En));
        assert_eq!(Locale::negotiate("de fr"), None);
    }
}
