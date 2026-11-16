//! The templates (`catalog/auth.*.json`) and the layout
//! (`catalog/layouts.json`), compiled once into one minijinja environment.
//! The renderer follows weldsuite's `rust/crates/emails/src/catalog.rs`: the
//! same template names, escaping, filters and variant selection, so the
//! export from `@weldsuite/emails` can replace the hand-written files later
//! without touching this code.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use minijinja::{AutoEscape, Environment, UndefinedBehavior, Value};
use serde::Deserialize;

use crate::escape::{collapse, escape_html, preview_block};
use crate::{Error, Rendered, Result};

/// Every catalog file. `every_catalog_file_is_compiled_in` fails when one
/// is added to `catalog/` but not here.
const TEMPLATE_FILES: &[(&str, &str)] = &[
    (
        "auth.email-change-code",
        include_str!("../catalog/auth.email-change-code.json"),
    ),
    (
        "auth.email-changed",
        include_str!("../catalog/auth.email-changed.json"),
    ),
    (
        "auth.new-sign-in",
        include_str!("../catalog/auth.new-sign-in.json"),
    ),
    (
        "auth.password-changed",
        include_str!("../catalog/auth.password-changed.json"),
    ),
    (
        "auth.password-reset",
        include_str!("../catalog/auth.password-reset.json"),
    ),
    (
        "auth.second-factor-added",
        include_str!("../catalog/auth.second-factor-added.json"),
    ),
    (
        "auth.second-factor-removed",
        include_str!("../catalog/auth.second-factor-removed.json"),
    ),
    (
        "auth.sign-in-code",
        include_str!("../catalog/auth.sign-in-code.json"),
    ),
    (
        "auth.sign-up-attempt",
        include_str!("../catalog/auth.sign-up-attempt.json"),
    ),
    (
        "auth.verify-email",
        include_str!("../catalog/auth.verify-email.json"),
    ),
];
const LAYOUTS: &str = include_str!("../catalog/layouts.json");

#[derive(Deserialize)]
struct LayoutFile {
    layouts: BTreeMap<String, BTreeMap<String, Layout>>,
}

#[derive(Deserialize)]
struct Layout {
    plain: String,
    footer: String,
}

#[derive(Deserialize)]
struct TemplateFile {
    id: String,
    flags: Vec<String>,
    variants: BTreeMap<String, BTreeMap<String, Variant>>,
}

#[derive(Deserialize)]
struct Variant {
    subject: String,
    preview: String,
    footer: Option<String>,
    html: String,
    text: BTreeMap<String, String>,
}

/// The header of an email: which exported layout and plain text it uses.
/// Both end with an unlinked "Sent via `WeldSuite`" line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Brand<'a> {
    /// The product name as a text wordmark.
    Wordmark,
    /// The logo at this absolute `https` URL (checked by the caller).
    Logo(&'a str),
}

impl Brand<'_> {
    fn key(self) -> &'static str {
        match self {
            Brand::Wordmark => "workspace",
            Brand::Logo(_) => "workspace_logo",
        }
    }
}

struct Catalog {
    env: Environment<'static>,
    /// Each template's flags, in the order its variant keys use.
    flags: BTreeMap<String, Vec<String>>,
    /// The variants (`{id}/{locale}/{key}`) that have a footer.
    footers: BTreeSet<String>,
}

fn template_name(id: &str, locale: &str, key: &str, part: &str) -> String {
    format!("{id}/{locale}/{key}/{part}")
}

fn build() -> Result<Catalog, String> {
    let mut env = Environment::new();
    env.set_undefined_behavior(UndefinedBehavior::Strict);
    env.set_auto_escape_callback(|name| {
        if name.ends_with("/html") || name.starts_with("layout/") {
            AutoEscape::Html
        } else {
            AutoEscape::None
        }
    });
    // React's escaping, not minijinja's (which writes `&#x2f;` for `/`).
    env.set_formatter(|out, state, value| {
        let text = if matches!(state.auto_escape(), AutoEscape::Html) && !value.is_safe() {
            let mut text = String::new();
            escape_html(&value.to_string(), &mut text);
            text
        } else {
            value.to_string()
        };
        out.write_str(&text).map_err(minijinja::Error::from)
    });
    env.add_filter("collapse", |value: Value| collapse(&value.to_string()));
    env.add_filter("preview_block", |value: String| preview_block(&value));

    let layouts: LayoutFile =
        serde_json::from_str(LAYOUTS).map_err(|error| format!("layouts.json: {error}"))?;
    for (locale, brands) in layouts.layouts {
        for (brand, layout) in brands {
            for (shape, source) in [("plain", layout.plain), ("footer", layout.footer)] {
                env.add_template_owned(format!("layout/{locale}/{brand}/{shape}"), source)
                    .map_err(|error| format!("layout {locale}/{brand}/{shape}: {error}"))?;
            }
        }
    }

    let mut flags = BTreeMap::new();
    let mut footers = BTreeSet::new();
    for (file, json) in TEMPLATE_FILES {
        let template: TemplateFile =
            serde_json::from_str(json).map_err(|error| format!("{file}.json: {error}"))?;
        if template.id != *file {
            return Err(format!("{file}.json has id {}", template.id));
        }
        for (locale, variants) in template.variants {
            for (key, variant) in variants {
                let name = |part: &str| template_name(&template.id, &locale, &key, part);
                let mut parts = vec![
                    (name("subject"), variant.subject),
                    (name("preview"), variant.preview),
                    (name("html"), variant.html),
                ];
                if let Some(footer) = variant.footer {
                    footers.insert(format!("{}/{locale}/{key}", template.id));
                    parts.push((name("footer"), footer));
                }
                for (brand, text) in variant.text {
                    parts.push((name(&format!("text/{brand}")), text));
                }
                for (part, source) in parts {
                    env.add_template_owned(part.clone(), source)
                        .map_err(|error| format!("{part}: {error}"))?;
                }
            }
        }
        flags.insert(template.id, template.flags);
    }
    Ok(Catalog {
        env,
        flags,
        footers,
    })
}

static CATALOG: LazyLock<Result<Catalog, String>> = LazyLock::new(build);

fn catalog() -> Result<&'static Catalog> {
    CATALOG
        .as_ref()
        .map_err(|error| Error::Template(error.clone()))
}

/// Compiles the catalog, so a broken one stops the server at start instead
/// of failing the first sign-in.
pub fn check() -> Result<()> {
    catalog().map(|_| ())
}

fn render_part(catalog: &Catalog, name: &str, ctx: &Value) -> Result<String> {
    Ok(catalog.env.get_template(name)?.render(ctx)?)
}

/// Renders template `id`: `flags` picks the variant (the set ones, in any
/// order), `vars` fills its placeholders, the layout is wrapped around it.
pub(crate) fn render(
    id: &str,
    locale: &str,
    brand: Brand<'_>,
    brand_name: &str,
    flags: &[&str],
    mut vars: BTreeMap<String, Value>,
) -> Result<Rendered> {
    let catalog = catalog()?;
    let known = catalog
        .flags
        .get(id)
        .ok_or_else(|| Error::Template(format!("unknown template {id}")))?;
    if let Some(flag) = flags.iter().find(|f| !known.iter().any(|k| k == *f)) {
        return Err(Error::Template(format!("{id} has no flag {flag}")));
    }
    let key = known
        .iter()
        .filter(|k| flags.contains(&k.as_str()))
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join("+");
    let name = |part: &str| template_name(id, locale, &key, part);

    vars.insert("__brand_name".to_owned(), Value::from(brand_name));
    let ctx = Value::from(vars);

    // `subject(...).replace(/[\r\n]+/g, ' ').trim()`
    let subject = render_part(catalog, &name("subject"), &ctx)?
        .split(['\r', '\n'])
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
        .trim()
        .to_owned();
    let preview = render_part(catalog, &name("preview"), &ctx)?;
    let has_footer = catalog.footers.contains(&format!("{id}/{locale}/{key}"));
    let content = render_part(catalog, &name("html"), &ctx)?;

    let mut layout = BTreeMap::new();
    layout.insert("__preview".to_owned(), Value::from(preview));
    layout.insert("__content".to_owned(), Value::from_safe_string(content));
    layout.insert("__brand_name".to_owned(), Value::from(brand_name));
    if let Brand::Logo(url) = brand {
        layout.insert("__logo_url".to_owned(), Value::from(url));
    }
    if has_footer {
        let footer = render_part(catalog, &name("footer"), &ctx)?;
        layout.insert("__footer".to_owned(), Value::from(footer));
    }
    let shape = if has_footer { "footer" } else { "plain" };
    let html = render_part(
        catalog,
        &format!("layout/{locale}/{}/{shape}", brand.key()),
        &Value::from(layout),
    )?;
    let text = render_part(catalog, &name(&format!("text/{}", brand.key())), &ctx)?;
    Ok(Rendered {
        subject,
        html,
        text,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCALES: [&str; 2] = ["en", "nl"];
    const BRANDS: [&str; 2] = ["workspace", "workspace_logo"];

    fn files() -> Vec<TemplateFile> {
        TEMPLATE_FILES
            .iter()
            .map(|(file, json)| {
                serde_json::from_str(json).unwrap_or_else(|error| panic!("{file}: {error}"))
            })
            .collect()
    }

    #[test]
    fn the_catalog_compiles() {
        check().expect("catalog");
    }

    /// A file in `catalog/` that isn't listed would never be sent.
    #[test]
    fn every_catalog_file_is_compiled_in() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/catalog");
        let mut on_disk: Vec<String> = std::fs::read_dir(dir)
            .expect("catalog dir")
            .filter_map(Result::ok)
            .filter_map(|entry| {
                entry
                    .file_name()
                    .to_str()?
                    .strip_suffix(".json")
                    .filter(|name| name.starts_with("auth."))
                    .map(str::to_owned)
            })
            .collect();
        on_disk.sort();
        let listed: Vec<String> = TEMPLATE_FILES
            .iter()
            .map(|(id, _)| (*id).to_owned())
            .collect();
        assert_eq!(listed, on_disk);
    }

    /// en and nl offer the same templates, the same variants, and a plain
    /// text for every brand.
    #[test]
    fn both_locales_have_the_same_template_set() {
        for file in files() {
            let locales: Vec<&str> = file.variants.keys().map(String::as_str).collect();
            assert_eq!(locales, LOCALES, "{}", file.id);
            let keys = |locale: &str| -> Vec<String> {
                file.variants[locale].keys().cloned().collect::<Vec<_>>()
            };
            assert_eq!(keys("en"), keys("nl"), "{}", file.id);
            for (locale, variants) in &file.variants {
                for (key, variant) in variants {
                    let brands: Vec<&str> = variant.text.keys().map(String::as_str).collect();
                    assert_eq!(brands, BRANDS, "{}/{locale}/{key}", file.id);
                    let en = &file.variants["en"][key];
                    assert_eq!(
                        variant.footer.is_some(),
                        en.footer.is_some(),
                        "{}/{locale}/{key}: footer in one locale only",
                        file.id
                    );
                }
            }
        }
    }

    /// `WeldID` runs on installs where nothing may point at a host the
    /// operator didn't configure: no URL in any layout or template (the
    /// XHTML DOCTYPE's identifier is never fetched).
    #[test]
    fn the_catalog_holds_no_urls() {
        const DOCTYPE_ID: &str = "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd";
        for (file, json) in TEMPLATE_FILES.iter().chain([&("layouts", LAYOUTS)]) {
            let json = json.replace(DOCTYPE_ID, "");
            assert!(!json.contains("http://"), "{file}");
            assert!(!json.contains("https://"), "{file}");
            assert!(!json.contains("href="), "{file}");
        }
    }

    #[test]
    fn every_locale_and_brand_has_a_layout() {
        let catalog = catalog().expect("catalog");
        for locale in LOCALES {
            for brand in BRANDS {
                for shape in ["plain", "footer"] {
                    assert!(
                        catalog
                            .env
                            .get_template(&format!("layout/{locale}/{brand}/{shape}"))
                            .is_ok()
                    );
                }
            }
        }
    }

    #[test]
    fn unknown_templates_flags_and_placeholders_are_refused() {
        let vars = |pairs: &[(&str, &str)]| {
            pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), Value::from(*v)))
                .collect::<BTreeMap<_, _>>()
        };
        assert!(matches!(
            render("nope", "en", Brand::Wordmark, "WeldSuite", &[], vars(&[])),
            Err(Error::Template(_))
        ));
        assert!(matches!(
            render(
                "auth.sign-up-attempt",
                "en",
                Brand::Wordmark,
                "WeldSuite",
                &["bogus"],
                vars(&[("product_name", "WeldSuite")])
            ),
            Err(Error::Template(_))
        ));
        // A missing placeholder is an error, not an empty string.
        assert!(matches!(
            render(
                "auth.sign-up-attempt",
                "en",
                Brand::Wordmark,
                "WeldSuite",
                &[],
                vars(&[])
            ),
            Err(Error::Template(_))
        ));
        // A locale without templates is an error too.
        assert!(matches!(
            render(
                "auth.sign-up-attempt",
                "de",
                Brand::Wordmark,
                "WeldSuite",
                &[],
                vars(&[("product_name", "WeldSuite")])
            ),
            Err(Error::Template(_))
        ));
    }
}
