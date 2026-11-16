//! The email of `WeldID`: the [`Mailer`] port (SMTP in production, in
//! memory in tests) and the auth emails, rendered in English and Dutch so they
//! look exactly like the other system email of `WeldSuite`. See
//! ARCHITECTURE.md.
//!
//! # Where the templates come from
//!
//! The system email of `WeldSuite` is written once, as React Email templates
//! (`packages/core/emails` in the weldsuite repo), and exported to minijinja
//! templates (`rust/catalogs/emails`) that its Rust backend renders. This
//! crate uses the same catalog format, the same layout (`catalog/layouts.json`,
//! copied from that export) and the same renderer rules (React's escaping,
//! the plain text html-to-text writes), so an auth email cannot be told apart
//! from any other email the platform sends.
//!
//! The auth templates (`catalog/auth.*.json`) are hand-written from the same
//! building blocks for now. A follow-up exports them from `@weldsuite/emails`
//! instead; until then, keep their markup identical to the export.
//!
//! # Brand
//!
//! The header shows [`MailBranding::logo_url`] when it is an absolute `https`
//! URL (the install serves it), else [`MailBranding::product_name`] as a
//! wordmark, like the workspace-branded mail of the platform. The footer ends
//! with "Sent via `WeldSuite`" as plain text. Nothing in an email points at a
//! host the operator didn't configure: `WeldID` runs on EU and self-hosted
//! installs, so the layout's link and the platform's own logo are left out.

#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]

mod auth;
mod catalog;
mod date;
mod error;
mod escape;
mod mailer;
mod smtp;

pub use auth::{AuthEmail, MailBranding, Rendered, SecondFactor, render};
pub use catalog::check as check_catalog;
pub use error::{Error, Result};
pub use mailer::{BoxFuture, Mailer, MemoryMailer, OutgoingEmail};
pub use smtp::SmtpMailer;
