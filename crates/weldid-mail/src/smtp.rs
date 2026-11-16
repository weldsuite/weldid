//! [`SmtpMailer`]: the auth emails through an SMTP relay
//! (`WELDID_SMTP_URL`), as text and HTML alternatives.
//!
//! The URL looks like weldsuite's `SMTP_URL`, but is stricter: plain SMTP is
//! never the default.
//!
//! | URL | Connection | Default port |
//! |---|---|---|
//! | `smtps://user:password@relay.example.com` | TLS from the first byte | 465 |
//! | `smtp://user:password@relay.example.com` (or `?tls=required`) | STARTTLS, refused when the relay doesn't offer it | 587 |
//! | `smtp://mailpit:1025?tls=none` | plain, only to a host inside the cluster | 25 |
//!
//! A host is inside the cluster when it is `localhost` (or `*.localhost`), a
//! loopback address, a single-label name (`mailpit`, a Compose or same-
//! namespace service) or a Kubernetes service name (`*.svc`,
//! `*.cluster.local`). User name and password are percent-decoded.
//! Certificates are checked against the system's roots.

use std::net::IpAddr;
use std::time::Duration;

use lettre::message::{Mailbox, MultiPart};
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::client::{Tls, TlsParameters};
use lettre::{Address, AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use url::Url;

use crate::{BoxFuture, Error, Mailer, OutgoingEmail, Result};

/// How long one SMTP command may take. A sign-in waits for its code to be
/// handed over, so a stuck relay must fail fast.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Security {
    /// `smtps://`: TLS from the first byte.
    Implicit,
    /// `smtp://`: STARTTLS, required.
    StartTls,
    /// `smtp://…?tls=none`: plain, inside the cluster only.
    None,
}

/// A parsed relay URL.
#[derive(PartialEq, Eq)]
struct Relay {
    host: String,
    port: u16,
    security: Security,
    credentials: Option<(String, String)>,
}

fn config(message: impl Into<String>) -> Error {
    Error::Config(message.into())
}

/// `%XX` escapes of a URL's user name or password.
fn percent_decode(value: &str) -> Result<String> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&byte) = bytes.get(i) {
        if byte == b'%' {
            let decoded = bytes
                .get(i + 1..i + 3)
                .and_then(|hex| std::str::from_utf8(hex).ok())
                .and_then(|hex| u8::from_str_radix(hex, 16).ok())
                .ok_or_else(|| config("SMTP URL: a bad %-escape in the user name or password"))?;
            out.push(decoded);
            i += 3;
        } else {
            out.push(byte);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| config("SMTP URL: the user name or password isn't UTF-8"))
}

fn is_in_cluster(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if let Ok(ip) = host.parse::<IpAddr>() {
        return ip.is_loopback();
    }
    let labels: Vec<&str> = host.split('.').collect();
    !host.is_empty()
        && (labels.len() == 1
            || labels.ends_with(&["localhost"])
            || labels.ends_with(&["svc"])
            || labels.ends_with(&["cluster", "local"]))
}

/// Parses a relay URL (see the module docs). Errors never repeat the URL:
/// it holds the password.
fn parse(raw: &str) -> Result<Relay> {
    let url = Url::parse(raw.trim()).map_err(|error| config(format!("SMTP URL: {error}")))?;
    let mut security = match url.scheme() {
        "smtps" => Security::Implicit,
        "smtp" => Security::StartTls,
        other => {
            return Err(config(format!(
                "SMTP URL: scheme {other:?} isn't supported, use smtp:// or smtps://"
            )));
        }
    };
    let mut tls_seen = false;
    for (key, value) in url.query_pairs() {
        if key != "tls" {
            return Err(config("SMTP URL: only the tls parameter is supported"));
        }
        if std::mem::replace(&mut tls_seen, true) {
            return Err(config("SMTP URL: tls is given twice"));
        }
        if security == Security::Implicit {
            return Err(config(
                "SMTP URL: smtps:// always uses TLS and takes no tls parameter",
            ));
        }
        security = match value.as_ref() {
            "required" => Security::StartTls,
            "none" => Security::None,
            _ => {
                return Err(config(
                    "SMTP URL: tls must be required or none (opportunistic STARTTLS isn't allowed)",
                ));
            }
        };
    }
    if !matches!(url.path(), "" | "/") || url.fragment().is_some() {
        return Err(config("SMTP URL: a path or fragment isn't supported"));
    }
    let host = url
        .host_str()
        .map(|host| host.trim_start_matches('[').trim_end_matches(']'))
        .filter(|host| !host.is_empty())
        .ok_or_else(|| config("SMTP URL: no host"))?
        .to_owned();
    if security == Security::None && !is_in_cluster(&host) {
        return Err(config(format!(
            "SMTP URL: tls=none is only allowed for a relay inside the cluster \
             (localhost, a single-label name, *.svc or *.cluster.local), not {host}"
        )));
    }
    let port = url.port().unwrap_or(match security {
        Security::Implicit => 465,
        Security::StartTls => 587,
        Security::None => 25,
    });
    let credentials = match (url.username(), url.password()) {
        ("", None) => None,
        ("", Some(_)) => return Err(config("SMTP URL: a password without a user name")),
        (user, password) => Some((
            percent_decode(user)?,
            percent_decode(password.unwrap_or_default())?,
        )),
    };
    Ok(Relay {
        host,
        port,
        security,
        credentials,
    })
}

/// An SMTP relay. Connects lazily, on the first send, through a small
/// connection pool.
#[derive(Clone)]
pub struct SmtpMailer {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
    /// `host:port`, for logs.
    relay: String,
    security: Security,
}

impl std::fmt::Debug for SmtpMailer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmtpMailer")
            .field("relay", &self.relay)
            .field("security", &self.security)
            .field("from", &self.from.email.to_string())
            .finish_non_exhaustive()
    }
}

impl SmtpMailer {
    /// A relay from its URL (see the module docs), sending from `from`
    /// (`"WeldSuite <no-reply@example.com>"`, `[mail] from`). Must be called
    /// inside a Tokio runtime: the pool runs an upkeep task.
    pub fn from_url(url: &str, from: &str) -> Result<Self> {
        let relay = parse(url)?;
        let from: Mailbox = from
            .trim()
            .parse()
            .map_err(|_| config("mail from isn't a valid address (\"Name <address>\")"))?;
        tokio::runtime::Handle::try_current()
            .map_err(|_| config("the SMTP mailer must be created inside a Tokio runtime"))?;

        let tls = || {
            TlsParameters::new(relay.host.clone())
                .map_err(|error| config(format!("SMTP TLS for {}: {error}", relay.host)))
        };
        let mut builder = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&relay.host)
            .port(relay.port)
            .timeout(Some(COMMAND_TIMEOUT))
            .tls(match relay.security {
                Security::Implicit => Tls::Wrapper(tls()?),
                Security::StartTls => Tls::Required(tls()?),
                Security::None => Tls::None,
            });
        if let Some((user, password)) = &relay.credentials {
            builder = builder.credentials(Credentials::new(user.clone(), password.clone()));
        }
        Ok(Self {
            transport: builder.build(),
            from,
            relay: format!("{}:{}", relay.host, relay.port),
            security: relay.security,
        })
    }

    /// Whether the relay answers (`NOOP`), for a readiness check.
    pub async fn test_connection(&self) -> Result<bool> {
        self.transport
            .test_connection()
            .await
            .map_err(|error| Error::Delivery(error.to_string()))
    }

    /// The MIME message: plain text and HTML as alternatives.
    fn message(&self, email: OutgoingEmail) -> Result<Message> {
        let to: Address = email.to.trim().parse().map_err(|_| Error::Recipient)?;
        Message::builder()
            .from(self.from.clone())
            .to(Mailbox::new(None, to))
            .subject(email.subject)
            .multipart(MultiPart::alternative_plain_html(email.text, email.html))
            .map_err(|error| Error::Delivery(format!("building the message: {error}")))
    }
}

impl Mailer for SmtpMailer {
    fn send(&self, email: OutgoingEmail) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let message = self.message(email)?;
            self.transport
                .send(message)
                .await
                .map_err(|error| Error::Delivery(error.to_string()))?;
            tracing::debug!(relay = %self.relay, "email handed to the SMTP relay");
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn relay(url: &str) -> Relay {
        parse(url).unwrap_or_else(|error| panic!("{url}: {error}"))
    }

    fn refused(url: &str) -> String {
        match parse(url) {
            Ok(_) => panic!("{url} was accepted"),
            Err(error) => error.to_string(),
        }
    }

    #[test]
    fn starttls_by_default_implicit_tls_for_smtps() {
        let r = relay("smtp://relay.example.com");
        assert_eq!(
            (r.host.as_str(), r.port, r.security),
            ("relay.example.com", 587, Security::StartTls)
        );
        assert!(r.credentials.is_none());
        let r = relay("smtp://u:p%40ss%3Aw@relay.example.com:2525?tls=required");
        assert_eq!((r.port, r.security), (2525, Security::StartTls));
        assert_eq!(r.credentials, Some(("u".to_owned(), "p@ss:w".to_owned())));
        let r = relay("smtps://u:p@relay.example.com");
        assert_eq!((r.port, r.security), (465, Security::Implicit));
    }

    #[test]
    fn plain_smtp_only_inside_the_cluster() {
        for url in [
            "smtp://mailpit:1025?tls=none",
            "smtp://localhost?tls=none",
            "smtp://127.0.0.1:1025?tls=none",
            "smtp://[::1]:1025?tls=none",
            "smtp://postfix.mail.svc?tls=none",
            "smtp://postfix.mail.svc.cluster.local.?tls=none",
        ] {
            assert_eq!(relay(url).security, Security::None, "{url}");
        }
        assert_eq!(relay("smtp://mailpit?tls=none").port, 25);
        assert_eq!(relay("smtp://[::1]:1025?tls=none").host, "::1");
        for url in [
            "smtp://relay.example.com?tls=none",
            "smtp://10.0.0.5?tls=none",
            "smtp://203.0.113.9?tls=none",
        ] {
            assert!(refused(url).contains("inside the cluster"), "{url}");
        }
    }

    #[test]
    fn other_urls_are_refused() {
        for url in [
            "http://relay.example.com",
            "smtp://relay.example.com?tls=opportunistic",
            "smtp://relay.example.com?tls=none&tls=required",
            "smtps://relay.example.com?tls=none",
            "smtp://relay.example.com?ehlo=me",
            "smtp://relay.example.com/ehlo-name",
            "smtp://:password@relay.example.com",
            "smtp://u:bad%zz@relay.example.com",
            "not a url",
        ] {
            refused(url);
        }
    }

    #[test]
    fn errors_never_repeat_the_password() {
        for url in [
            "smtp://user:hunter2@relay.example.com?tls=none",
            "smtp://user:hunter2@relay.example.com/path",
            "smtp://user:hunter2@relay.example.com?hunter2=1",
            "ftp://user:hunter2@relay.example.com",
        ] {
            let error = refused(url);
            assert!(!error.contains("hunter2"), "{error}");
        }
    }

    #[test]
    fn needs_a_runtime() {
        assert!(matches!(
            SmtpMailer::from_url("smtp://relay.example.com", "a@example.com"),
            Err(Error::Config(_))
        ));
    }

    #[tokio::test]
    async fn builds_the_mime_message() {
        let mailer = SmtpMailer::from_url(
            "smtp://user:hunter2@relay.example.com",
            "WeldSuite <no-reply@example.com>",
        )
        .expect("mailer");
        let debug = format!("{mailer:?}");
        assert!(!debug.contains("hunter2") && debug.contains("relay.example.com:587"));

        let email = OutgoingEmail {
            to: " ann@example.com ".to_owned(),
            subject: "Your WeldSuite sign-in code: 482913".to_owned(),
            html: "<p>482913</p>".to_owned(),
            text: "482913".to_owned(),
        };
        let raw = String::from_utf8(mailer.message(email.clone()).expect("message").formatted())
            .expect("utf-8");
        assert!(
            raw.contains("From: WeldSuite <no-reply@example.com>"),
            "{raw}"
        );
        assert!(raw.contains("To: ann@example.com"), "{raw}");
        assert!(raw.contains("Subject: Your WeldSuite sign-in code: 482913"));
        assert!(raw.contains("multipart/alternative"));
        assert!(raw.contains("text/plain") && raw.contains("text/html"));

        let bad = OutgoingEmail {
            to: "not an address".to_owned(),
            ..email
        };
        assert!(matches!(mailer.message(bad), Err(Error::Recipient)));
        assert!(SmtpMailer::from_url("smtp://relay.example.com", "nope").is_err());
    }

    /// Against a real relay (Mailpit) when `WELDID_TEST_SMTP_URL` is set,
    /// e.g. `smtp://127.0.0.1:1025?tls=none`.
    #[tokio::test]
    async fn sends_through_a_relay() {
        let Ok(url) = std::env::var("WELDID_TEST_SMTP_URL") else {
            return;
        };
        let mailer = SmtpMailer::from_url(&url, "WeldID test <weldid@example.com>").expect("url");
        assert!(mailer.test_connection().await.expect("connection"));
        mailer
            .send(OutgoingEmail {
                to: "ann@example.com".to_owned(),
                subject: "WeldID test".to_owned(),
                html: "<p>Hello</p>".to_owned(),
                text: "Hello".to_owned(),
            })
            .await
            .expect("sent");
    }
}
