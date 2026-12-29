//! Letter avatars: the `picture` of an account that has none of its own,
//! as Google does it. A coloured square with one white letter in the middle.
//!
//! - The colour follows from the user id: the same for one person every
//!   time, spread over [`PALETTE`] across people. Nothing is stored.
//! - The letter is the first letter or digit of the person's given name,
//!   else of their name, else of their email address, in uppercase. It is
//!   read whenever the user is shown, so a rename gives a new picture.
//!
//! The picture is never stored either. [`Avatar::of`] derives it when a user
//! is shown (ID token, userinfo, admin API, outbox), and its path names
//! everything [`Avatar::svg`] draws, so the route that serves it reads no
//! account and answers the same for anyone. See ARCHITECTURE.md ("Letter
//! avatars").

use unicode_normalization::UnicodeNormalization as _;

use crate::crypto::sha256;

/// Where the pictures are served, on the public origin (one set for both
/// issuers). The `v1` goes up whenever the drawing changes, so a picture a
/// browser cached for a year never goes stale.
pub const PATH_PREFIX: &str = "/avatars/v1/";

/// The file name's extension.
const EXTENSION: &str = ".svg";

/// The background colours. White text on each has a contrast ratio of at
/// least 4.5:1 (WCAG AA for normal text; the letter is large text, which
/// needs only 3:1). Appending a colour moves people to other colours:
/// change the drawing's version ([`PATH_PREFIX`]) with it.
pub const PALETTE: [&str; 12] = [
    "#C62828", // red
    "#AD1457", // pink
    "#6A1B9A", // purple
    "#4527A0", // deep purple
    "#283593", // indigo
    "#1565C0", // blue
    "#0277BD", // light blue
    "#00838F", // cyan
    "#00695C", // teal
    "#2E7D32", // green
    "#BF360C", // deep orange
    "#5D4037", // brown
];

/// The letter's colour.
pub const TEXT_COLOR: &str = "#FFFFFF";

/// The drawing's size in pixels; it scales, the clients pick the size.
const SIZE: u32 = 128;

/// System fonts only: a picture in an `<img>` loads no web fonts.
const FONT_FAMILY: &str =
    "Inter, Roboto, 'Segoe UI', 'Helvetica Neue', Arial, 'Noto Sans', sans-serif";

/// One letter avatar: a colour of [`PALETTE`] and the letter on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Avatar {
    color: usize,
    letter: char,
}

impl Avatar {
    /// The avatar of a person. `None` only when the given name, the name and
    /// the email address hold no letter or digit at all.
    pub fn of(user_id: &str, given_name: Option<&str>, name: &str, email: &str) -> Option<Avatar> {
        let letter = given_name
            .into_iter()
            .chain([name, email])
            .find_map(first_letter)?;
        Some(Avatar {
            color: color_of(user_id),
            letter,
        })
    }

    /// The avatar a file name under [`PATH_PREFIX`] names: `{colour}-{letter}.svg`,
    /// the colour's index in [`PALETTE`] in decimal and the letter's code
    /// point in lowercase hex, both without leading zeros. Only the form
    /// [`Avatar::file_name`] writes is accepted, so each picture has one URL
    /// (and one cache entry).
    pub fn from_file_name(file: &str) -> Option<Avatar> {
        let (color, letter) = file.strip_suffix(EXTENSION)?.split_once('-')?;
        let color = canonical_number(color, 10)?;
        let code = canonical_number(letter, 16)?;
        if color >= PALETTE.len() {
            return None;
        }
        let letter = char::from_u32(u32::try_from(code).ok()?)?;
        let avatar = Avatar { color, letter };
        (is_avatar_letter(letter) && avatar.file_name() == file).then_some(avatar)
    }

    /// `{colour}-{letter}.svg` (see [`Avatar::from_file_name`]).
    pub fn file_name(&self) -> String {
        format!("{}-{:x}{EXTENSION}", self.color, u32::from(self.letter))
    }

    /// The picture's path on the public origin.
    pub fn path(&self) -> String {
        format!("{PATH_PREFIX}{}", self.file_name())
    }

    /// The picture's URL on the install's `public_url`.
    pub fn url(&self, public_url: &str) -> String {
        format!("{public_url}{}", self.path())
    }

    /// The background colour, `#RRGGBB`.
    pub fn color(&self) -> &'static str {
        PALETTE.get(self.color).copied().unwrap_or(PALETTE[0])
    }

    pub fn letter(&self) -> char {
        self.letter
    }

    /// The picture: a full square (clients round it to their own shape),
    /// the letter centred. No script, no style element, no external
    /// reference, and the letter written as a character reference, so the
    /// document is the same whatever the letter is.
    pub fn svg(&self) -> String {
        let half = SIZE / 2;
        format!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{SIZE}\" height=\"{SIZE}\" \
             viewBox=\"0 0 {SIZE} {SIZE}\">\
             <rect width=\"{SIZE}\" height=\"{SIZE}\" fill=\"{color}\"/>\
             <text x=\"{half}\" y=\"{half}\" dy=\"0.35em\" fill=\"{TEXT_COLOR}\" \
             font-family=\"{FONT_FAMILY}\" font-size=\"{half}\" font-weight=\"500\" \
             text-anchor=\"middle\">&#x{code:x};</text></svg>",
            color = self.color(),
            code = u32::from(self.letter),
        )
    }
}

/// The first letter or digit of `text` (after NFC, so a letter typed with a
/// separate accent keeps it), in uppercase.
fn first_letter(text: &str) -> Option<char> {
    text.nfc().find(|c| c.is_alphanumeric()).map(uppercase)
}

/// `c` in uppercase when that is one character (`ß` uppercases to `SS`
/// and stays `ß`).
fn uppercase(c: char) -> char {
    let mut upper = c.to_uppercase();
    match (upper.next(), upper.next()) {
        (Some(upper), None) => upper,
        _ => c,
    }
}

/// A letter [`first_letter`] can give.
fn is_avatar_letter(c: char) -> bool {
    c.is_alphanumeric() && uppercase(c) == c
}

/// The colour of a user id: its SHA-256 picks from [`PALETTE`].
fn color_of(user_id: &str) -> usize {
    let digest = sha256(user_id.as_bytes());
    usize::from(u16::from_be_bytes([digest[0], digest[1]])) % PALETTE.len()
}

/// A number in `radix` without a sign, leading zeros or uppercase digits;
/// at most six digits.
fn canonical_number(text: &str, radix: u32) -> Option<usize> {
    let canonical = !text.is_empty()
        && text.len() <= 6
        && (text == "0" || !text.starts_with('0'))
        && text
            .chars()
            .all(|c| c.is_digit(radix) && !c.is_ascii_uppercase());
    if !canonical {
        return None;
    }
    usize::from_str_radix(text, radix).ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn letter(given: Option<&str>, name: &str, email: &str) -> Option<char> {
        Avatar::of("usr_1", given, name, email).map(|avatar| avatar.letter())
    }

    #[test]
    fn letter_of_given_name_then_name_then_email() {
        assert_eq!(
            letter(Some("ada"), "Ada Lovelace", "x@example.com"),
            Some('A')
        );
        assert_eq!(letter(None, "grace hopper", "x@example.com"), Some('G'));
        assert_eq!(letter(Some(""), "", "bob@example.com"), Some('B'));
        assert_eq!(letter(Some("  "), "  ", "  bob@example.com"), Some('B'));
        // Skips what is not a letter or digit.
        assert_eq!(letter(Some("\"Zoë\""), "", "x@example.com"), Some('Z'));
        assert_eq!(letter(Some("🙂 eve"), "", "x@example.com"), Some('E'));
        assert_eq!(letter(None, "", "_.007@example.com"), Some('0'));
        // Nothing usable anywhere.
        assert_eq!(letter(Some("🙂"), "--", "@"), None);
    }

    #[test]
    fn letters_of_other_scripts() {
        assert_eq!(letter(Some("élodie"), "", ""), Some('É'));
        // A separate combining accent is composed first.
        assert_eq!(letter(Some("e\u{301}lodie"), "", ""), Some('É'));
        assert_eq!(letter(Some("ömer"), "", ""), Some('Ö'));
        assert_eq!(letter(Some("жанна"), "", ""), Some('Ж'));
        assert_eq!(letter(Some("王小明"), "", ""), Some('王'));
        assert_eq!(letter(Some("ßen"), "", ""), Some('ß'));
    }

    #[test]
    fn colour_is_the_same_for_one_user_and_spread_across_users() {
        let a = Avatar::of("usr_01J9ZK3Q", Some("Ada"), "", "").unwrap();
        let b = Avatar::of("usr_01J9ZK3Q", Some("Zed"), "", "").unwrap();
        assert_eq!(a.color(), b.color());
        let used: std::collections::HashSet<&str> = (0..500)
            .map(|n| {
                Avatar::of(&format!("usr_{n}"), Some("A"), "", "")
                    .unwrap()
                    .color()
            })
            .collect();
        assert_eq!(used.len(), PALETTE.len());
    }

    #[test]
    fn file_names_round_trip() {
        for given in ["ada", "élodie", "жанна", "王", "ß", "7", "𝔄bc"] {
            for n in 0..20 {
                let avatar = Avatar::of(&format!("usr_{n}"), Some(given), "", "").unwrap();
                let file = avatar.file_name();
                assert_eq!(Avatar::from_file_name(&file), Some(avatar), "{file}");
            }
        }
        let ada = Avatar {
            color: 3,
            letter: 'A',
        };
        assert_eq!(ada.file_name(), "3-41.svg");
        assert_eq!(
            ada.url("https://auth.example.com"),
            "https://auth.example.com/avatars/v1/3-41.svg"
        );
    }

    #[test]
    fn only_canonical_file_names_are_accepted() {
        for file in ["3-41.svg", "0-41.svg", "11-416.svg", "4-1d504.svg"] {
            assert!(Avatar::from_file_name(file).is_some(), "{file}");
        }
        for file in [
            "3-41",     // no extension
            "3-41.png", // another extension
            "3-41.SVG",
            "341.svg",   // no separator
            "-41.svg",   // no colour
            "3-.svg",    // no letter
            "12-41.svg", // no such colour
            "03-41.svg", // leading zero
            "3-041.svg",
            "+3-41.svg", // sign
            "3-+41.svg",
            "3-4A.svg",      // uppercase hex
            "3-61.svg",      // `a`: not uppercase
            "3-20.svg",      // a space
            "3-3c.svg",      // `<`
            "3-d800.svg",    // a surrogate, not a character
            "3-110000.svg",  // past the last code point
            "3-1000041.svg", // too long
            "3-41.svg.svg",
            "3-41-1.svg",
            "a-41.svg",
        ] {
            assert_eq!(Avatar::from_file_name(file), None, "{file}");
        }
    }

    #[test]
    fn svg_draws_the_letter_on_the_colour() {
        let avatar = Avatar {
            color: 5,
            letter: 'Ж',
        };
        let svg = avatar.svg();
        assert!(svg.starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\""));
        assert!(svg.contains("fill=\"#1565C0\""));
        assert!(svg.contains(">&#x416;</text>"));
        assert!(!svg.contains("<script") && !svg.contains("<style") && !svg.contains("href"));
    }

    /// WCAG 2 relative luminance and contrast ratio.
    fn contrast(a: &str, b: &str) -> f64 {
        fn luminance(hex: &str) -> f64 {
            let channel = |at: usize| {
                let value = f64::from(u8::from_str_radix(&hex[at..at + 2], 16).unwrap()) / 255.0;
                if value <= 0.039_28 {
                    value / 12.92
                } else {
                    ((value + 0.055) / 1.055).powf(2.4)
                }
            };
            0.2126 * channel(1) + 0.7152 * channel(3) + 0.0722 * channel(5)
        }
        let (a, b) = (luminance(a), luminance(b));
        (a.max(b) + 0.05) / (a.min(b) + 0.05)
    }

    #[test]
    fn every_colour_passes_contrast_with_white_text() {
        for color in PALETTE {
            let ratio = contrast(color, TEXT_COLOR);
            assert!(ratio >= 4.5, "{color}: {ratio:.2}");
        }
    }
}
