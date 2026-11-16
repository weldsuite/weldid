//! Static files under `P/assets/`, named by content hash so they can be cached
//! forever, and the branding stylesheet.

use std::fmt::Write as _;

use aws_lc_rs::digest;

use crate::{Branding, Error, Result};

const CSS: &str = include_str!("../assets/weldid.css");
const JS: &str = include_str!("../assets/weldid.js");
const FONT: &[u8] = include_bytes!("../assets/fonts/inter-latin-wght-normal.woff2");
const ICON: &str = include_str!("../assets/icon.svg");
/// The stylesheet refers to the font by this name; it is replaced by the
/// hashed name before the stylesheet itself is hashed.
const FONT_PLACEHOLDER: &str = "__INTER_WOFF2__";

/// One static file. Serve it at `{issuer prefix}/assets/{path}` with
/// `Content-Type: content_type`; when `immutable`, with
/// `Cache-Control: public, max-age=31536000, immutable`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asset {
    /// File name, e.g. `weldid.3f2a9c1d0b7e4a65.css`. No slashes.
    pub path: String,
    pub content_type: &'static str,
    pub bytes: Vec<u8>,
    pub immutable: bool,
}

/// File names of the assets a page links to.
#[derive(Debug, Clone)]
pub(crate) struct AssetNames {
    pub(crate) css: String,
    pub(crate) js: String,
    pub(crate) font: String,
    pub(crate) icon: String,
    pub(crate) brand: Option<String>,
    pub(crate) logo: Option<String>,
}

/// `stem.<first 16 hex digits of SHA-256>.ext`.
pub(crate) fn hashed_name(stem: &str, ext: &str, bytes: &[u8]) -> String {
    let hash = digest::digest(&digest::SHA256, bytes);
    let mut name = format!("{stem}.");
    for byte in hash.as_ref().iter().take(8) {
        let _ = write!(name, "{byte:02x}");
    }
    let _ = write!(name, ".{ext}");
    name
}

fn asset(stem: &str, ext: &str, content_type: &'static str, bytes: Vec<u8>) -> Asset {
    Asset {
        path: hashed_name(stem, ext, &bytes),
        content_type,
        bytes,
        immutable: true,
    }
}

/// Builds every asset for `branding` (validated here).
pub(crate) fn build(branding: &Branding) -> Result<(Vec<Asset>, AssetNames, String)> {
    let font = asset("inter", "woff2", "font/woff2", FONT.to_vec());
    let css_source = CSS.replace(FONT_PLACEHOLDER, &font.path);
    let css = asset(
        "weldid",
        "css",
        "text/css; charset=utf-8",
        css_source.into_bytes(),
    );
    let js = asset(
        "weldid",
        "js",
        "text/javascript; charset=utf-8",
        JS.as_bytes().to_vec(),
    );
    let icon = asset("icon", "svg", "image/svg+xml", ICON.as_bytes().to_vec());

    let brand_css = brand_css(branding.accent.as_deref())?;
    let brand = (!brand_css.is_empty()).then(|| {
        asset(
            "brand",
            "css",
            "text/css; charset=utf-8",
            brand_css.clone().into_bytes(),
        )
    });

    let logo = match &branding.logo_svg {
        Some(svg) => {
            check_logo(svg)?;
            Some(asset(
                "logo",
                "svg",
                "image/svg+xml",
                svg.as_bytes().to_vec(),
            ))
        }
        None => None,
    };

    let names = AssetNames {
        css: css.path.clone(),
        js: js.path.clone(),
        font: font.path.clone(),
        icon: icon.path.clone(),
        brand: brand.as_ref().map(|asset| asset.path.clone()),
        logo: logo.as_ref().map(|asset| asset.path.clone()),
    };
    let mut assets = vec![css, js, font, icon];
    assets.extend(brand);
    assets.extend(logo);
    Ok((assets, names, brand_css))
}

/// Parses `#rrggbb`. Anything else is refused: the value ends up in a
/// stylesheet, and a lenient parser would be a CSS injection.
pub(crate) fn parse_accent(accent: &str) -> Result<[u8; 3]> {
    let hex = accent.strip_prefix('#').ok_or(Error::InvalidAccent)?;
    if hex.len() != 6 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(Error::InvalidAccent);
    }
    let channel =
        |at: usize| u8::from_str_radix(&hex[at..at + 2], 16).map_err(|_| Error::InvalidAccent);
    Ok([channel(0)?, channel(2)?, channel(4)?])
}

/// WCAG relative luminance of an sRGB colour.
fn luminance([r, g, b]: [u8; 3]) -> f64 {
    let linear = |channel: u8| {
        let c = f64::from(channel) / 255.0;
        if c <= 0.039_28 {
            c / 12.92
        } else {
            ((c + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * linear(r) + 0.7152 * linear(g) + 0.0722 * linear(b)
}

/// The branding stylesheet: the accent as CSS variables, with a readable text
/// colour for it. Empty without an accent.
pub(crate) fn brand_css(accent: Option<&str>) -> Result<String> {
    let Some(accent) = accent else {
        return Ok(String::new());
    };
    let rgb = parse_accent(accent)?;
    let [r, g, b] = rgb;
    // White text unless dark text (#111827, luminance 0.0091) has more
    // contrast on the accent.
    let accent_luminance = luminance(rgb) + 0.05;
    let on_dark = accent_luminance / (0.0091 + 0.05);
    let on_white = 1.05 / accent_luminance;
    let foreground = if on_dark > on_white {
        "#111827"
    } else {
        "#ffffff"
    };
    Ok(format!(
        ":root{{--brand:#{r:02x}{g:02x}{b:02x};--brand-fg:{foreground};\
         --brand-ring:rgb({r} {g} {b} / 0.28);--brand-soft:rgb({r} {g} {b} / 0.1)}}\n"
    ))
}

/// A custom logo is served as its own file and shown with `<img>`, where an
/// SVG can't run script. It is still refused if it carries anything active,
/// because someone could open the file directly.
fn check_logo(svg: &str) -> Result<()> {
    let lower = svg.to_ascii_lowercase();
    if !lower.contains("<svg") {
        return Err(Error::InvalidLogo("not an SVG document"));
    }
    if svg.len() > 256 * 1024 {
        return Err(Error::InvalidLogo("larger than 256 KiB"));
    }
    let refused = [
        ("<script", "contains a script"),
        ("<foreignobject", "contains foreignObject"),
        ("<iframe", "contains an iframe"),
        ("<embed", "contains an embed"),
        ("<object", "contains an object"),
        ("javascript:", "contains a javascript: URL"),
        ("<!entity", "declares entities"),
        ("@import", "imports a stylesheet"),
    ];
    if let Some((_, reason)) = refused.iter().find(|(needle, _)| lower.contains(needle)) {
        return Err(Error::InvalidLogo(reason));
    }
    if has_event_attribute(&lower) {
        return Err(Error::InvalidLogo("has an event handler attribute"));
    }
    Ok(())
}

/// True when some tag has an `on…=` attribute.
fn has_event_attribute(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    lower.match_indices("on").any(|(at, _)| {
        let before_is_space = at > 0
            && matches!(
                bytes[at - 1],
                b' ' | b'\t' | b'\n' | b'\r' | b'\x0c' | b'/' | b'"' | b'\''
            );
        let name_end = lower[at + 2..]
            .find(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
            .map_or(lower.len(), |end| at + 2 + end);
        let has_name = name_end > at + 2;
        let after = lower[name_end..].trim_start();
        before_is_space && has_name && after.starts_with('=')
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accents() -> Result<()> {
        assert_eq!(parse_accent("#4F46e5")?, [0x4f, 0x46, 0xe5]);
        for bad in [
            "4f46e5",
            "#4f46e",
            "#4f46e5ff",
            "#xyzxyz",
            "red",
            "#4f46e5;}body{",
            "",
        ] {
            assert!(parse_accent(bad).is_err(), "{bad} should be refused");
        }
        let css = brand_css(Some("#4F46E5"))?;
        assert!(css.contains("--brand:#4f46e5;--brand-fg:#ffffff"));
        assert!(brand_css(Some("#fde047"))?.contains("--brand-fg:#111827"));
        assert_eq!(brand_css(None)?, "");
        Ok(())
    }

    #[test]
    fn logos() {
        let ok = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><path d="M0 0h10v10z" fill="#3673ed"/></svg>"##;
        assert!(check_logo(ok).is_ok());
        assert!(check_logo("<svg><script>alert(1)</script></svg>").is_err());
        assert!(check_logo(r#"<svg onload="alert(1)"></svg>"#).is_err());
        assert!(check_logo(r#"<svg><a href="javascript:alert(1)"/></svg>"#).is_err());
        assert!(check_logo("<html></html>").is_err());
        // "on" inside words and values is fine.
        assert!(check_logo(r#"<svg><g id="button" data-x="only"/></svg>"#).is_ok());
    }

    #[test]
    #[allow(clippy::case_sensitive_file_extension_comparisons)]
    fn hashed_names() {
        let a = hashed_name("weldid", "css", b"a");
        assert_eq!(a, hashed_name("weldid", "css", b"a"));
        assert_ne!(a, hashed_name("weldid", "css", b"b"));
        assert!(
            a.starts_with("weldid.") && a.ends_with(".css") && a.len() == "weldid..css".len() + 16
        );
    }
}
