//! Errors. None carries a secret: not the SMTP URL (it holds the relay's
//! password), not a rendered email (it holds a code).

#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The SMTP URL or the From address can't be used.
    #[error("mail configuration: {0}")]
    Config(String),
    /// A recipient address that isn't a valid email address.
    #[error("invalid recipient address")]
    Recipient,
    /// The relay refused the message, or could not be reached.
    #[error("mail delivery failed: {0}")]
    Delivery(String),
    /// A template didn't render. A bug in the catalog: the tests render every
    /// template.
    #[error("email template: {0}")]
    Template(String),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

impl From<minijinja::Error> for Error {
    fn from(error: minijinja::Error) -> Self {
        Self::Template(error.to_string())
    }
}
