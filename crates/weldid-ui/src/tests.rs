#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::case_sensitive_file_extension_comparisons
)]

use std::collections::{BTreeMap, BTreeSet};

use weldid_core::locale::Locale;

use crate::i18n::{Catalogs, placeholders};
use crate::preview::{samples, try_all_pages};
use crate::{
    AccountOverview, Branding, Common, Error, Errors, LoginCode, LoginEmail, LoginMethods, Page,
    TEMPLATES, Ui,
};

fn ui() -> Ui {
    Ui::new(Branding::default()).expect("ui")
}

fn common() -> Common<'static> {
    Common {
        issuer_prefix: "",
        csrf: "csrf-token",
        nonce: "nonce-123",
        can_sign_up: true,
        current_path_and_query: "/login?ar=ar_1",
        auth_request: Some("ar_1"),
        client_name: None,
        user_email: Some("sanne@acme.nl"),
        user_name: Some("Sanne de Vries"),
        user_avatar: Some("/avatars/v1/5-53.svg"),
        other_accounts: false,
    }
}

/// The source of the parts of a template that are template code.
fn code_spans(source: &str) -> Vec<&str> {
    let mut spans = Vec::new();
    let mut rest = source;
    while let Some(start) = rest.find(['{']) {
        let open = &rest[start..];
        let close = match open.get(..2) {
            Some("{{") => "}}",
            Some("{%") => "%}",
            Some("{#") => "#}",
            _ => {
                rest = &rest[start + 1..];
                continue;
            }
        };
        let end = open.find(close).expect("unclosed template tag");
        spans.push(&open[2..end]);
        rest = &open[end + 2..];
    }
    spans
}

/// The template with every `{{ }}`, `{% %}` and `{# #}` removed.
fn without_code(source: &str) -> String {
    let mut out = String::new();
    let mut rest = source;
    while let Some(start) = rest.find('{') {
        let open = &rest[start..];
        let close = match open.get(..2) {
            Some("{{") => "}}",
            Some("{%") => "%}",
            Some("{#") => "#}",
            _ => {
                out.push_str(&rest[..=start]);
                rest = &rest[start + 1..];
                continue;
            }
        };
        out.push_str(&rest[..start]);
        let end = open.find(close).expect("unclosed template tag");
        rest = &open[end + 2..];
    }
    out.push_str(rest);
    out
}

/// String literals in template code.
fn literals(code: &str) -> Vec<&str> {
    code.split('"').skip(1).step_by(2).collect()
}

fn looks_like_key(literal: &str) -> bool {
    let has_dot = literal.contains('.');
    let charset = literal
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '.');
    has_dot
        && charset
        && !literal.ends_with(".html")
        && !literal.ends_with(".svg")
        && !literal.starts_with('.')
}

#[test]
fn catalogs_have_the_same_keys_and_placeholders() {
    let catalogs = Catalogs::load().unwrap();
    let en = catalogs.keys(Locale::En);
    let nl = catalogs.keys(Locale::Nl);
    let only_en: Vec<_> = en.difference(&nl).collect();
    let only_nl: Vec<_> = nl.difference(&en).collect();
    assert!(
        only_en.is_empty() && only_nl.is_empty(),
        "only in en: {only_en:?}; only in nl: {only_nl:?}"
    );
    for key in &en {
        let mut a = placeholders(catalogs.get(Locale::En, key).unwrap());
        let mut b = placeholders(catalogs.get(Locale::Nl, key).unwrap());
        a.sort();
        b.sort();
        assert_eq!(a, b, "placeholders of {key} differ between en and nl");
        assert!(
            !catalogs.get(Locale::Nl, key).unwrap().trim().is_empty(),
            "{key} is empty in nl"
        );
    }
}

#[test]
fn every_key_a_template_uses_exists() {
    let catalogs = Catalogs::load().unwrap();
    let mut used = BTreeSet::new();
    for (name, source) in TEMPLATES {
        for code in code_spans(source) {
            for literal in literals(code)
                .into_iter()
                .filter(|literal| looks_like_key(literal))
            {
                assert!(
                    catalogs.contains(literal),
                    "{name} uses the unknown message key {literal:?}"
                );
                used.insert(literal);
            }
        }
    }
    assert!(
        used.len() > 100,
        "the key scan found only {} keys",
        used.len()
    );
}

/// Keys the server passes in (errors, notices, error pages, actions) or the
/// renderer builds (events, times, devices) aren't in templates literally.
const DYNAMIC_KEYS: [&str; 7] = [
    "err.", "notice.", "error.", "action.", "event.", "time.", "device.",
];

#[test]
fn every_catalog_key_is_used() {
    let catalogs = Catalogs::load().unwrap();
    let mut literal = BTreeSet::new();
    for (_, source) in TEMPLATES {
        for code in code_spans(source) {
            literal.extend(literals(code));
        }
    }
    for key in catalogs.keys(Locale::En) {
        let dynamic = DYNAMIC_KEYS.iter().any(|prefix| key.starts_with(prefix));
        assert!(
            dynamic || literal.contains(key),
            "{key} is in the catalogs but no template uses it"
        );
    }
}

#[test]
fn templates_have_no_hardcoded_text() {
    // Attributes a person reads or hears.
    const READ: [&str; 6] = [
        "placeholder",
        "aria-label",
        "title",
        "alt",
        "data-label-show",
        "data-label-hide",
    ];
    for (name, source) in TEMPLATES.iter().filter(|(name, _)| name.ends_with(".html")) {
        let plain = without_code(source);
        let mut text = String::new();
        let mut rest = plain.as_str();
        while let Some(start) = rest.find('<') {
            text.push_str(&rest[..start]);
            let end = rest[start..].find('>').expect("unclosed tag") + start;
            let tag = &rest[start..=end];
            for attribute in READ {
                let needle = format!(" {attribute}=\"");
                if let Some(at) = tag.find(&needle) {
                    let value = tag[at + needle.len()..]
                        .split('"')
                        .next()
                        .unwrap_or_default();
                    assert!(
                        !value.chars().any(char::is_alphabetic),
                        "{name}: {attribute}={value:?} is hardcoded; use t()"
                    );
                }
            }
            rest = &rest[end + 1..];
        }
        text.push_str(rest);
        let letters: String = text.chars().filter(|c| c.is_alphabetic()).collect();
        assert!(
            letters.is_empty(),
            "{name} has text outside t(): {:?}",
            text.split_whitespace().collect::<Vec<_>>()
        );
    }
}

#[test]
fn every_page_renders_in_every_locale() {
    let pages = try_all_pages().unwrap();
    let names: BTreeSet<&str> = pages
        .iter()
        .map(|(name, _, _)| name.split('-').next().unwrap())
        .collect();
    let variants = [
        "login_email",
        "login_methods",
        "login_code",
        "signup",
        "verify_email",
        "forgot",
        "reset",
        "check_email",
        "accounts",
        "logout_confirm",
        "error",
        "account_overview",
        "account_password",
        "account_email_verify",
        "account_sessions",
        "account_security",
        "account_linked",
        "federation_connect",
        "federation_verify",
        "federation_error",
        "mfa_challenge",
        "mfa_enroll",
        "totp_setup",
        "recovery_codes",
        "account_two_step",
        "consent",
        "account_apps",
    ];
    for variant in variants {
        assert!(names.contains(variant), "no preview of {variant}");
    }
    for sample in samples() {
        for locale in [Locale::En, Locale::Nl] {
            assert!(
                pages
                    .iter()
                    .any(|(name, l, _)| *name == sample.name && *l == locale),
                "{} not rendered in {locale:?}",
                sample.name
            );
        }
    }
    // A Dutch page is actually Dutch.
    let (_, _, login_nl) = pages
        .iter()
        .find(|(name, l, _)| name == "login_email" && *l == Locale::Nl)
        .unwrap();
    assert!(login_nl.contains("lang=\"nl\"") && login_nl.contains("Doorgaan"));
}

/// True when some tag in `html` has an `on…=` attribute.
fn has_event_handler(html: &str) -> bool {
    let lower = html.to_ascii_lowercase();
    let mut rest = lower.as_str();
    while let Some(start) = rest.find('<') {
        let Some(len) = rest[start..].find('>') else {
            break;
        };
        let tag = &rest[start..start + len];
        let mut words = tag.split(|c: char| c.is_whitespace() || c == '/' || c == '"' || c == '\'');
        if words.any(|word| {
            word.strip_prefix("on")
                .and_then(|w| w.split_once('='))
                .is_some_and(|(name, _)| {
                    !name.is_empty() && name.chars().all(|c| c.is_ascii_alphabetic())
                })
        }) {
            return true;
        }
        rest = &rest[start + len..];
    }
    false
}

#[test]
fn pages_satisfy_the_csp() {
    for (name, locale, html) in try_all_pages().unwrap() {
        let label = format!("{name} ({locale:?})");
        let scripts = html.matches("<script").count();
        assert_eq!(scripts, 1, "{label}: expected one script");
        for (at, _) in html.match_indices("<script") {
            let tag = &html[at..at + html[at..].find('>').unwrap()];
            assert!(
                tag.contains("nonce=\"preview-nonce\"") && tag.contains(" src=\""),
                "{label}: script without nonce"
            );
        }
        assert!(!html.contains("style="), "{label}: style attribute");
        assert!(!html.contains("<style"), "{label}: style element");
        assert!(!has_event_handler(&html), "{label}: inline event handler");
        assert!(!html.contains("javascript:"), "{label}: javascript: URL");
        assert_eq!(
            html.matches("<form").count(),
            html.matches("name=\"csrf\" value=\"preview-csrf-token\"")
                .count(),
            "{label}: a form without csrf"
        );
        assert!(
            html.matches(" autofocus").count() <= 1,
            "{label}: more than one autofocus"
        );
    }
}

#[test]
fn event_handler_scan_works() {
    assert!(has_event_handler(r#"<img src=x onerror="alert(1)">"#));
    assert!(has_event_handler(r#"<a href="/" onclick='x'>"#));
    assert!(!has_event_handler(
        r#"<a class="identity-switch" href="/">Not you?</a>"#
    ));
    assert!(!has_event_handler("<p>once=upon a time</p>"));
}

#[test]
fn user_data_is_escaped() {
    let ui = ui();
    let evil = "\"><script>alert(1)</script>";
    let common = Common {
        client_name: Some("<b>Evil</b>"),
        ..common()
    };
    let html = ui
        .render(
            Page::LoginEmail(LoginEmail {
                email: evil.to_owned(),
                ..LoginEmail::default()
            }),
            Locale::En,
            &common,
        )
        .unwrap();
    assert!(!html.contains("<script>alert"), "email not escaped");
    assert!(
        html.contains("&quot;&gt;&lt;script&gt;alert(1)&lt;&#x2f;script&gt;")
            || html.contains("&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;")
    );
    assert!(!html.contains("<b>Evil</b>"), "client name not escaped");

    // tb(): the argument inside <strong> is escaped too.
    let page = Page::LoginCode(LoginCode {
        flow: "f\"x".to_owned(),
        email: evil.to_owned(),
        ..LoginCode::default()
    });
    let html = ui.render(page, Locale::Nl, &common).unwrap();
    assert!(!html.contains("<script>alert"));
    assert!(html.contains("<strong>&quot;&gt;&lt;script&gt;"));
    assert!(!html.contains("value=\"f\"x\""));

    // The identity chip and the hidden username on the password step.
    let page = Page::LoginMethods(LoginMethods {
        flow: "flw".to_owned(),
        email: evil.to_owned(),
        errors: Errors::none(),
    });
    let html = ui.render(page, Locale::En, &common).unwrap();
    assert!(!html.contains("<script>alert"));
}

#[test]
fn unknown_message_keys_fail() {
    let page = Page::LoginEmail(LoginEmail {
        errors: Errors::form("err.nope"),
        ..LoginEmail::default()
    });
    assert!(
        matches!(ui().render(page, Locale::En, &common()), Err(Error::UnknownMessage(key)) if key == "err.nope")
    );
    assert!(ui().has_message("err.credentials"));
}

#[test]
fn unsafe_links_are_dropped() {
    let page = Page::Error(crate::ErrorPage {
        title: "error.server.title".to_owned(),
        message: "error.server.message".to_owned(),
        action: Some(crate::ErrorAction {
            href: "javascript:alert(1)".to_owned(),
            label: "action.try_again".to_owned(),
        }),
        request_id: None,
    });
    let html = ui().render(page, Locale::En, &common()).unwrap();
    assert!(!html.contains("javascript:"));
    assert!(!html.contains("Try again"));

    // A hostile current URL can't make the language links leave the site.
    let hostile = Common {
        current_path_and_query: "//evil.example/x",
        ..common()
    };
    let html = ui()
        .render(
            Page::AccountOverview(AccountOverview::default()),
            Locale::En,
            &hostile,
        )
        .unwrap();
    assert!(!html.contains("evil.example"));
    assert!(
        html.contains("href=\"&#x2f;login?lang=nl\"") || html.contains("href=\"/login?lang=nl\"")
    );
}

#[test]
fn issuer_prefix_is_checked() {
    let bad = Common {
        issuer_prefix: "/\"><x",
        ..common()
    };
    assert!(matches!(
        ui().render(Page::LoginEmail(LoginEmail::default()), Locale::En, &bad),
        Err(Error::InvalidPrefix)
    ));
}

#[test]
fn language_links_keep_the_query() {
    let overview = ui()
        .render(
            Page::AccountOverview(AccountOverview::default()),
            Locale::En,
            &common(),
        )
        .unwrap()
        .replace("&amp;", "&")
        .replace("&#x2f;", "/");
    assert!(
        overview.contains("href=\"/login?ar=ar_1&lang=nl\""),
        "{overview}"
    );
    // The sign-in pages have no language links; their own links keep the
    // auth request.
    let html = ui()
        .render(
            Page::LoginEmail(LoginEmail::default()),
            Locale::En,
            &common(),
        )
        .unwrap();
    let unescaped = html.replace("&amp;", "&").replace("&#x2f;", "/");
    assert!(!unescaped.contains("lang=nl"), "{unescaped}");
    assert!(unescaped.contains("href=\"/signup?ar=ar_1\""));
    assert!(unescaped.contains("<input type=\"hidden\" name=\"ar\" value=\"ar_1\">"));
}

#[test]
fn focus_goes_to_the_first_error() {
    let page = Page::LoginEmail(LoginEmail {
        errors: Errors::field("email", "err.email_invalid"),
        ..LoginEmail::default()
    });
    let html = ui().render(page, Locale::En, &common()).unwrap();
    let input = &html[html.find("id=\"f-email\"").unwrap()..];
    let input = &input[..input.find('>').unwrap()];
    assert!(
        input.contains(" autofocus") && input.contains("aria-invalid=\"true\""),
        "{input}"
    );
    assert!(
        input.contains("aria-describedby=\"f-email-error\""),
        "{input}"
    );
    assert!(html.contains("role=\"alert\""));
}

#[test]
fn assets_are_hashed_and_linked() {
    let ui = ui();
    let assets = ui.assets();
    let names: BTreeMap<&str, &crate::Asset> = assets
        .iter()
        .map(|asset| (asset.path.as_str(), asset))
        .collect();
    let css = assets
        .iter()
        .find(|asset| asset.path.starts_with("weldid.") && asset.path.ends_with(".css"))
        .unwrap();
    let font = assets
        .iter()
        .find(|asset| asset.path.ends_with(".woff2"))
        .unwrap();
    let css_text = String::from_utf8(css.bytes.clone()).unwrap();
    assert!(
        css_text.contains(&font.path),
        "the stylesheet points at the hashed font"
    );
    assert!(!css_text.contains("__INTER_WOFF2__"));
    assert!(
        assets
            .iter()
            .all(|asset| asset.immutable && !asset.path.contains('/'))
    );
    assert!(
        names
            .keys()
            .any(|name| name.starts_with("weldid.") && name.ends_with(".js"))
    );
    assert!(
        !names.keys().any(|name| name.starts_with("brand.")),
        "no brand stylesheet without an accent"
    );
    assert_eq!(ui.brand_css(), "");

    let html = ui
        .render(
            Page::LoginEmail(LoginEmail::default()),
            Locale::En,
            &Common {
                issuer_prefix: "/staff",
                ..common()
            },
        )
        .unwrap();
    assert!(
        html.contains(&format!("/staff/assets/{}", css.path))
            || html.contains(&format!("&#x2f;staff&#x2f;assets&#x2f;{}", css.path))
    );
}

#[test]
fn branding_is_validated_and_served() {
    let refused = Ui::new(Branding {
        accent: Some("#fff; } body { x".to_owned()),
        ..Branding::default()
    });
    assert!(matches!(refused, Err(Error::InvalidAccent)));
    let refused = Ui::new(Branding {
        logo_svg: Some("<svg onload=alert(1)>".to_owned()),
        ..Branding::default()
    });
    assert!(matches!(refused, Err(Error::InvalidLogo(_))));

    let ui = Ui::new(Branding {
        product_name: "Acme".to_owned(),
        accent: Some("#4F46E5".to_owned()),
        logo_svg: Some(r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"><rect width="1" height="1"/></svg>"#.to_owned()),
    })
    .unwrap();
    assert!(ui.brand_css().contains("--brand:#4f46e5"));
    let assets = ui.assets();
    let brand = assets
        .iter()
        .find(|asset| asset.path.starts_with("brand."))
        .unwrap();
    let logo = assets
        .iter()
        .find(|asset| asset.path.starts_with("logo."))
        .unwrap();
    assert_eq!(logo.content_type, "image/svg+xml");
    let html = ui
        .render(
            Page::LoginEmail(LoginEmail::default()),
            Locale::En,
            &common(),
        )
        .unwrap();
    let html = html.replace("&#x2f;", "/");
    assert!(html.contains(&brand.path) && html.contains(&logo.path));
    assert!(html.contains("alt=\"Acme\""));
    assert!(html.contains("· Acme</title>"));
}

#[test]
fn ui_can_be_shared_between_threads() {
    fn shared<T: Send + Sync>() {}
    shared::<Ui>();
}

#[test]
fn logout_confirm_posts_where_it_is_told() {
    let render = |post_path: Option<&str>| {
        ui().render(
            Page::LogoutConfirm(crate::LogoutConfirm {
                post_path: post_path.map(str::to_owned),
                ..crate::LogoutConfirm::default()
            }),
            Locale::En,
            &Common {
                issuer_prefix: "/staff",
                ..common()
            },
        )
        .unwrap()
    };
    assert!(render(None).contains("action=\"/staff/logout\""));
    let rp = render(Some("/oauth/logout"));
    assert!(
        rp.contains("action=\"/staff&#x2f;oauth&#x2f;logout\"")
            || rp.contains("action=\"/staff/oauth/logout\""),
        "{rp}"
    );
    // Only a local path: anything else falls back to the default.
    for hostile in ["https://evil.example/x", "//evil.example", r"/\evil"] {
        let html = render(Some(hostile));
        assert!(html.contains("action=\"/staff/logout\""), "{hostile}");
        assert!(!html.contains("evil"), "{hostile}");
    }
}

/// Rule 10 (GHSA-hfrg-4jwr-jfpj): every template is compiled with HTML
/// autoescaping. The environment chooses escaping by template name, so
/// every registered name must be one it escapes, every file in
/// `templates/` must be registered, and a value printed under each name
/// comes out escaped.
#[test]
fn autoescape_is_on_for_every_template() {
    let names: BTreeSet<&str> = TEMPLATES.iter().map(|(name, _)| *name).collect();
    for name in &names {
        assert!(
            name.ends_with(".html") || name.ends_with(".svg"),
            "{name}: only .html and .svg templates are escaped"
        );
    }
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("templates");
    let mut files = 0;
    for entry in std::fs::read_dir(&dir).unwrap() {
        let file = entry.unwrap().file_name().into_string().unwrap();
        assert!(names.contains(file.as_str()), "{file} is not in TEMPLATES");
        files += 1;
    }
    assert_eq!(files, names.len());

    // The real environment, under each template's own name.
    let ui = ui();
    let hostile = "<script>alert(1)</script>\"'&";
    for name in &names {
        let mut env = ui.env.clone();
        env.add_template_owned(
            (*name).to_owned(),
            "{{ v }}|{{ v ~ '' }}|{{ t('error.not_found.title') ~ v }}",
        )
        .unwrap();
        let out = env
            .get_template(name)
            .unwrap()
            .render(minijinja::context! { v => hostile, locale => "en" })
            .unwrap();
        assert!(!out.contains('<'), "{name}: {out}");
        assert!(!out.contains('"'), "{name}: {out}");
        assert!(out.contains("&lt;script&gt;"), "{name}: {out}");
    }
}

/// Every `.rs` file under `dir`.
fn rust_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

/// Rule 10: no template marks a value as safe or turns escaping off, and
/// the only Rust code that hands the templates ready-made markup is `tb`,
/// which escapes the message and every argument itself.
#[test]
fn no_template_marks_input_safe() {
    // Filters that mark or produce markup, and the escaping switches.
    let refused_filters = ["safe", "escape", "e", "urlize", "tojson", "markup"];
    for (name, source) in TEMPLATES {
        for code in code_spans(source) {
            let first_word = |text: &str| -> String {
                text.trim_start()
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect()
            };
            // `x | safe`, `{% filter safe %}`.
            let mut filters: Vec<String> = code.split('|').skip(1).map(first_word).collect();
            let statement = first_word(code.trim_start_matches(['-', '+']));
            if statement == "filter" {
                let after = code.trim_start_matches(['-', '+']).trim_start();
                filters.push(first_word(&after["filter".len()..]));
            }
            for filter in &filters {
                assert!(
                    !refused_filters.contains(&filter.as_str()),
                    "{name}: filter `{filter}` in {{{code}}}"
                );
            }
            assert_ne!(statement, "autoescape", "{name}: {{{code}}}");
        }
    }
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    assert!(files.len() > 5, "{files:?}");
    let mut safe_strings = Vec::new();
    for path in files {
        let file = path
            .strip_prefix(&src)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if file == "tests.rs" {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        for marker in ["from_safe_string", "mark_safe", "AutoEscape::None"] {
            safe_strings.extend(
                text.match_indices(marker)
                    .map(|_| format!("{file}: {marker}")),
            );
        }
    }
    safe_strings.sort();
    assert_eq!(
        safe_strings,
        [
            // The callback: no escaping for names that aren't .html or
            // .svg (there are none; see the test above).
            "lib.rs: AutoEscape::None",
            // `tb`, which escapes the message and its arguments.
            "lib.rs: from_safe_string",
        ],
        "new ways to put unescaped text into a page"
    );
}
