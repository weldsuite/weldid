//! Store errors. Messages never carry a bound value: Postgres reports the
//! constraint or the statement, not the token or the email behind it.

/// What a repository call can fail with.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// Another live user of the issuer already has this email.
    #[error("email address already in use")]
    EmailTaken,
    /// Another unique constraint refused the row (an id or token hash that
    /// is already taken, a second active code for one flow and purpose).
    #[error("conflict on {constraint}")]
    Conflict { constraint: String },
    /// The caller asked for something the store refuses (such as setting a
    /// user's status to `deleted` instead of calling `soft_delete_user`).
    #[error("invalid request: {0}")]
    Invalid(&'static str),
    #[error("database: {0}")]
    Database(#[source] sqlx::Error),
    #[error("migration: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),
}

impl From<sqlx::Error> for StoreError {
    fn from(error: sqlx::Error) -> Self {
        if let Some(db) = error.as_database_error()
            && db.is_unique_violation()
        {
            return match db.constraint() {
                Some("users_issuer_email") => StoreError::EmailTaken,
                Some(constraint) => StoreError::Conflict {
                    constraint: constraint.to_owned(),
                },
                None => StoreError::Conflict {
                    constraint: String::from("unknown"),
                },
            };
        }
        StoreError::Database(error)
    }
}

pub type Result<T, E = StoreError> = std::result::Result<T, E>;
