//! Dates in the auth emails, written as the platform's email writes them
//! (`formatDate` and `formatTime` with the zone, `Intl.DateTimeFormat` for
//! `en-US` and `nl-NL`), in UTC: the recipient's zone isn't known here.

use time::{OffsetDateTime, UtcOffset, Weekday};
use weldid_core::locale::Locale;

const MONTHS_EN: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];
const MONTHS_NL: [&str; 12] = [
    "januari",
    "februari",
    "maart",
    "april",
    "mei",
    "juni",
    "juli",
    "augustus",
    "september",
    "oktober",
    "november",
    "december",
];

fn weekday(day: Weekday, locale: Locale) -> &'static str {
    let (en, nl) = match day {
        Weekday::Monday => ("Monday", "maandag"),
        Weekday::Tuesday => ("Tuesday", "dinsdag"),
        Weekday::Wednesday => ("Wednesday", "woensdag"),
        Weekday::Thursday => ("Thursday", "donderdag"),
        Weekday::Friday => ("Friday", "vrijdag"),
        Weekday::Saturday => ("Saturday", "zaterdag"),
        Weekday::Sunday => ("Sunday", "zondag"),
    };
    match locale {
        Locale::En => en,
        Locale::Nl => nl,
    }
}

/// "Monday, November 16, 2026, 2:05 PM UTC" / "maandag 16 november 2026,
/// 14:05 UTC".
pub(crate) fn format_when(at: OffsetDateTime, locale: Locale) -> String {
    let at = at.to_offset(UtcOffset::UTC);
    let month = usize::from(u8::from(at.month())) - 1;
    let (day, year) = (at.day(), at.year());
    let (hour, minute) = (at.hour(), at.minute());
    let weekday = weekday(at.weekday(), locale);
    match locale {
        Locale::En => {
            let suffix = if hour < 12 { "AM" } else { "PM" };
            let twelve = match hour % 12 {
                0 => 12,
                h => h,
            };
            format!(
                "{weekday}, {} {day}, {year}, {twelve}:{minute:02} {suffix} UTC",
                MONTHS_EN[month]
            )
        }
        Locale::Nl => format!(
            "{weekday} {day} {} {year}, {hour:02}:{minute:02} UTC",
            MONTHS_NL[month]
        ),
    }
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;

    use super::*;

    /// Node's `Intl.DateTimeFormat` for the same instants, zone UTC.
    #[test]
    fn dates_like_intl() {
        let at = datetime!(2026-11-16 14:05 UTC);
        assert_eq!(
            format_when(at, Locale::En),
            "Monday, November 16, 2026, 2:05 PM UTC"
        );
        assert_eq!(
            format_when(at, Locale::Nl),
            "maandag 16 november 2026, 14:05 UTC"
        );
        let midnight = datetime!(2001-02-03 00:30 UTC);
        assert_eq!(
            format_when(midnight, Locale::En),
            "Saturday, February 3, 2001, 12:30 AM UTC"
        );
        assert_eq!(
            format_when(midnight, Locale::Nl),
            "zaterdag 3 februari 2001, 00:30 UTC"
        );
    }

    #[test]
    fn other_offsets_are_written_in_utc() {
        // 00:30 in Amsterdam on the 17th is still the 16th in UTC.
        let at = datetime!(2026-11-17 00:30 +01:00);
        assert_eq!(
            format_when(at, Locale::Nl),
            "maandag 16 november 2026, 23:30 UTC"
        );
    }
}
