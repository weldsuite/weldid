//! Escaping and the filters the templates call. Copied from weldsuite's
//! `rust/crates/emails/src/escape.rs`, so values land in the HTML and the
//! plain text exactly as the platform's own email writes them.

use minijinja::Value;

/// React's text and attribute escaping (`escapeTextForBrowser`).
pub(crate) fn escape_html(text: &str, out: &mut String) {
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            c => out.push(c),
        }
    }
}

/// Runs of whitespace as one space, as html-to-text writes inline text (its
/// `whitespaceCharacters`: space, tab, CR, LF, form feed, zero-width space).
pub(crate) fn collapse(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut space = false;
    for c in value.chars() {
        if matches!(c, ' ' | '\t' | '\r' | '\n' | '\u{c}' | '\u{200b}') {
            if !space {
                out.push(' ');
            }
            space = true;
        } else {
            out.push(c);
            space = false;
        }
    }
    out
}

/// React Email's `<Preview>`: the text cut at 150 UTF-16 units, then filler
/// characters up to 150 so clients don't show the body after it.
pub(crate) fn preview_block(text: &str) -> Value {
    const MAX: usize = 150;
    const FILLER: &str = "\u{a0}\u{200c}\u{200b}\u{200d}\u{200e}\u{200f}\u{feff}";
    let units: Vec<u16> = text.encode_utf16().collect();
    let text = if units.len() > MAX {
        String::from_utf16_lossy(&units[..MAX])
    } else {
        text.to_owned()
    };
    let mut out = String::with_capacity(text.len());
    escape_html(&text, &mut out);
    let length = text.encode_utf16().count();
    if length < MAX {
        out.push_str("<div>");
        out.push_str(&FILLER.repeat(MAX - length));
        out.push_str("</div>");
    }
    Value::from_safe_string(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn escaped(text: &str) -> String {
        let mut out = String::new();
        escape_html(text, &mut out);
        out
    }

    #[test]
    fn escapes_like_react() {
        assert_eq!(
            escaped(r#"<a href="x">Tom & Jerry's</a>"#),
            "&lt;a href=&quot;x&quot;&gt;Tom &amp; Jerry&#x27;s&lt;/a&gt;"
        );
    }

    #[test]
    fn collapses_like_html_to_text() {
        assert_eq!(collapse("a  b\r\n\tc"), "a b c");
    }

    #[test]
    fn previews_are_padded_to_150() {
        let block = preview_block("Your code is 123456.").to_string();
        assert!(block.starts_with("Your code is 123456.<div>"));
        assert_eq!(block.matches('\u{feff}').count(), 150 - 20);
        assert!(
            !preview_block(&"x".repeat(160))
                .to_string()
                .contains("<div>")
        );
    }
}
