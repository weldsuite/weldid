//! `/.well-known/security.txt` (RFC 9116): where to report a weakness.

use http::StatusCode;
use time::Duration;
use weldid_core::config::SecurityTxtConfig;
use weldid_server::testing::TestApp;

use crate::signin_support::browser;

/// The fields of a security.txt, in order, with the comments and blank
/// lines left out; panics on a line that is neither (RFC 9116 section 4).
fn fields(body: &str) -> Vec<(String, String)> {
    body.lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            let (name, value) = line
                .split_once(": ")
                .unwrap_or_else(|| panic!("not a field: {line:?}"));
            assert!(
                name.bytes().all(|b| b.is_ascii_alphabetic() || b == b'-'),
                "{line:?}"
            );
            assert!(!value.is_empty() && value.trim() == value, "{line:?}");
            (name.to_owned(), value.to_owned())
        })
        .collect()
}

fn values<'a>(fields: &'a [(String, String)], name: &str) -> Vec<&'a str> {
    fields
        .iter()
        .filter(|(field, _)| field.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
        .collect()
}

/// RFC 9116 on the default configuration: plain text over the public
/// origin, at least one `Contact`, exactly one `Expires` in the future and
/// less than a year away, one `Canonical` naming this very URL (from
/// `public_url`, whatever `Host` or forwarded headers say), the policy, and
/// only fields the RFC defines. One file for the origin: the staff prefix
/// has none.
#[tokio::test]
async fn security_txt_follows_rfc_9116() {
    let app = TestApp::new().await;
    let mut client = browser(&app);
    let response = client
        .request(
            http::Request::get("/.well-known/security.txt")
                .header("x-forwarded-host", "evil.example")
                .header("forwarded", "host=evil.example;proto=https")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(
        response.header("content-type"),
        Some("text/plain; charset=utf-8")
    );
    assert_eq!(response.header("x-content-type-options"), Some("nosniff"));
    assert!(response.header("set-cookie").is_none());
    let body = response.text();
    assert!(!body.contains("evil"), "{body}");
    let fields = fields(&body);
    for (name, _) in &fields {
        assert!(
            [
                "Acknowledgments",
                "Canonical",
                "Contact",
                "Encryption",
                "Expires",
                "Hiring",
                "Policy",
                "Preferred-Languages",
            ]
            .contains(&name.as_str()),
            "{name} is not an RFC 9116 field"
        );
    }
    assert_eq!(
        values(&fields, "Contact"),
        [SecurityTxtConfig::WELDID_REPORTING]
    );
    assert_eq!(
        values(&fields, "Policy"),
        [SecurityTxtConfig::WELDID_POLICY]
    );
    assert_eq!(
        values(&fields, "Canonical"),
        [format!("{}/.well-known/security.txt", TestApp::PUBLIC_URL).as_str()]
    );
    assert_eq!(values(&fields, "Preferred-Languages"), ["en, nl"]);

    // Exactly one Expires, an RFC 3339 date-time, later than now and
    // sooner than a year.
    let expires_field = values(&fields, "Expires");
    assert_eq!(expires_field.len(), 1);
    let expires = time::OffsetDateTime::parse(
        expires_field[0],
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    let now = app.now();
    assert!(expires > now + Duration::days(150), "{expires}");
    assert!(expires < now + Duration::days(365), "{expires}");
    // The same all day; the next day's moves on.
    app.advance(Duration::days(1));
    let later = client.get("/.well-known/security.txt").await.text();
    assert_ne!(values(&self::fields(&later), "Expires"), expires_field);

    let staff = client.get("/staff/.well-known/security.txt").await;
    assert_eq!(staff.status, StatusCode::NOT_FOUND);
}

/// An operator's own contacts and policy, in the order configured.
#[tokio::test]
async fn security_txt_lists_the_operators_contacts() {
    let toml = format!(
        "{}\n[security_txt]\ncontacts = [\"mailto:security@example.com\", \"https://example.com/security\"]\npolicy = \"https://example.com/security-policy\"\n",
        TestApp::default_toml()
    );
    let app = TestApp::with_toml(&toml).await;
    let body = browser(&app).get("/.well-known/security.txt").await.text();
    let fields = fields(&body);
    assert_eq!(
        values(&fields, "Contact"),
        [
            "mailto:security@example.com",
            "https://example.com/security"
        ]
    );
    assert_eq!(
        values(&fields, "Policy"),
        ["https://example.com/security-policy"]
    );
}
