//! The [`Mailer`] port and [`MemoryMailer`], the one tests use.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::{Error, Result};

/// A boxed future, so [`Mailer`] can be used as `Arc<dyn Mailer>`.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// One email to one recipient. `Debug` shows only the recipient: the
/// subject and body may hold a code.
#[derive(Clone, PartialEq, Eq)]
pub struct OutgoingEmail {
    pub to: String,
    pub subject: String,
    pub html: String,
    pub text: String,
}

impl fmt::Debug for OutgoingEmail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutgoingEmail")
            .field("to", &self.to)
            .finish_non_exhaustive()
    }
}

/// Sends email. Implementations: [`SmtpMailer`](crate::SmtpMailer) and
/// [`MemoryMailer`].
pub trait Mailer: Send + Sync {
    /// Hands `email` to the transport. `Ok` means accepted for delivery, not
    /// delivered.
    fn send(&self, email: OutgoingEmail) -> BoxFuture<'_, Result<()>>;
}

/// Keeps every email it is given, for tests: what was sent to whom, and the
/// last code an address received.
#[derive(Debug, Default)]
pub struct MemoryMailer {
    sent: Mutex<Vec<OutgoingEmail>>,
    failing: AtomicBool,
}

fn same_address(a: &str, b: &str) -> bool {
    a.trim().eq_ignore_ascii_case(b.trim())
}

/// The code an email carries: the first line of its plain text that is only
/// digits (the code block), as a person would read it.
fn code_in(email: &OutgoingEmail) -> Option<String> {
    email
        .text
        .lines()
        .map(str::trim)
        .find(|line| (4..=12).contains(&line.len()) && line.bytes().all(|b| b.is_ascii_digit()))
        .map(str::to_owned)
}

impl MemoryMailer {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, Vec<OutgoingEmail>> {
        self.sent.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Everything sent so far, oldest first.
    pub fn sent(&self) -> Vec<OutgoingEmail> {
        self.lock().clone()
    }

    /// Everything sent to `address` (case-insensitive), oldest first.
    pub fn sent_to(&self, address: &str) -> Vec<OutgoingEmail> {
        self.lock()
            .iter()
            .filter(|email| same_address(&email.to, address))
            .cloned()
            .collect()
    }

    /// The last email sent to `address`.
    pub fn last_to(&self, address: &str) -> Option<OutgoingEmail> {
        self.lock()
            .iter()
            .rev()
            .find(|email| same_address(&email.to, address))
            .cloned()
    }

    /// The code in the last email to `address` that carries one.
    pub fn last_code_for(&self, address: &str) -> Option<String> {
        self.lock()
            .iter()
            .rev()
            .filter(|email| same_address(&email.to, address))
            .find_map(code_in)
    }

    pub fn clear(&self) {
        self.lock().clear();
    }

    /// While `true`, every send fails and nothing is recorded, like a relay
    /// that is down.
    pub fn fail_sends(&self, failing: bool) {
        self.failing.store(failing, Ordering::SeqCst);
    }
}

impl Mailer for MemoryMailer {
    fn send(&self, email: OutgoingEmail) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            if self.failing.load(Ordering::SeqCst) {
                return Err(Error::Delivery(
                    "the memory mailer is set to fail".to_owned(),
                ));
            }
            self.lock().push(email);
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    fn email(to: &str, text: &str) -> OutgoingEmail {
        OutgoingEmail {
            to: to.to_owned(),
            subject: "Subject 123456".to_owned(),
            html: "<p>123456</p>".to_owned(),
            text: text.to_owned(),
        }
    }

    #[tokio::test]
    async fn records_and_finds_codes() {
        let memory = Arc::new(MemoryMailer::new());
        let mailer: Arc<dyn Mailer> = memory.clone();
        mailer
            .send(email(
                "Ann@Example.com",
                "Your code\n\n111111\n\nExpires in 10 minutes.",
            ))
            .await
            .expect("sent");
        mailer
            .send(email("bob@example.com", "Your code\n\n222222"))
            .await
            .expect("sent");
        mailer
            .send(email("ann@example.com", "Your code\n\n333333"))
            .await
            .expect("sent");
        // A notice without a code doesn't hide the last code.
        mailer
            .send(email(
                "ann@example.com",
                "New sign-in\n\nIP address: 10.0.0.1",
            ))
            .await
            .expect("sent");

        assert_eq!(memory.sent().len(), 4);
        assert_eq!(memory.sent_to("ANN@example.com").len(), 3);
        assert_eq!(
            memory.last_code_for(" ann@example.com ").as_deref(),
            Some("333333")
        );
        assert_eq!(
            memory.last_code_for("bob@example.com").as_deref(),
            Some("222222")
        );
        assert_eq!(memory.last_code_for("carol@example.com"), None);
        assert!(
            memory
                .last_to("ann@example.com")
                .is_some_and(|last| last.text.starts_with("New sign-in"))
        );
        memory.clear();
        assert_eq!(memory.sent(), Vec::new());
    }

    #[tokio::test]
    async fn can_fail_like_a_relay_that_is_down() {
        let memory = MemoryMailer::new();
        memory.fail_sends(true);
        assert!(matches!(
            memory.send(email("ann@example.com", "x")).await,
            Err(Error::Delivery(_))
        ));
        assert_eq!(memory.sent(), Vec::new());
        memory.fail_sends(false);
        memory
            .send(email("ann@example.com", "x"))
            .await
            .expect("sent");
        assert_eq!(memory.sent().len(), 1);
    }

    #[test]
    fn debug_shows_only_the_recipient() {
        let debug = format!("{:?}", email("ann@example.com", "123456"));
        assert!(debug.contains("ann@example.com"));
        assert!(!debug.contains("123456"), "{debug}");
    }
}
