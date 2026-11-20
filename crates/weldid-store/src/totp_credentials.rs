//! `totp_credentials`: authenticator apps. See ARCHITECTURE.md ("Second
//! factors").
//!
//! A row starts as a setup in progress: the sealed secret, bound to the
//! session that started it and expiring soon. A code from the app confirms
//! it ([`Store::confirm_totp_setup`]), which also records that code's time
//! step. From then on a step is accepted only when it is later than the last
//! one accepted ([`Store::use_totp_step`], one statement), so a code works
//! once, even when two requests race.

use sqlx::{Acquire, PgExecutor, Postgres};
use time::OffsetDateTime;
use weldid_core::Issuer;
use weldid_core::ids::{SessionId, TotpCredentialId, UserId};

use crate::row::{OptText, Text};
use crate::{Result, Store};

impl From<Text> for TotpCredentialId {
    fn from(value: Text) -> Self {
        TotpCredentialId::from_db(value.as_str().to_owned())
    }
}

#[derive(Clone, sqlx::FromRow)]
pub struct TotpCredential {
    #[sqlx(try_from = "Text")]
    pub id: TotpCredentialId,
    #[sqlx(try_from = "Text")]
    pub issuer: Issuer,
    #[sqlx(try_from = "Text")]
    pub user_id: UserId,
    /// Sealed with the master key; AAD [`totp_secret_aad`].
    pub secret_sealed: Vec<u8>,
    pub created_at: OffsetDateTime,
    pub confirmed_at: Option<OffsetDateTime>,
    #[sqlx(try_from = "OptText")]
    pub setup_session_id: Option<SessionId>,
    pub setup_expires_at: Option<OffsetDateTime>,
    pub last_used_step: Option<i64>,
    pub last_used_at: Option<OffsetDateTime>,
}

impl std::fmt::Debug for TotpCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TotpCredential")
            .field("id", &self.id)
            .field("issuer", &self.issuer)
            .field("user_id", &self.user_id)
            .field("confirmed_at", &self.confirmed_at)
            .field("last_used_step", &self.last_used_step)
            .finish_non_exhaustive()
    }
}

/// The AAD a TOTP secret is sealed under: the issuer, the user and the
/// credential, so a sealed secret moved to another row doesn't open.
pub fn totp_secret_aad(issuer: Issuer, user_id: &UserId, id: &TotpCredentialId) -> String {
    format!("weldid:totp:{issuer}:{user_id}:{id}")
}

/// A setup in progress.
pub struct NewTotpSetup {
    pub id: TotpCredentialId,
    pub user_id: UserId,
    pub secret_sealed: Vec<u8>,
    pub session_id: SessionId,
    pub expires_at: OffsetDateTime,
}

#[allow(
    clippy::unused_self,
    reason = "writes run on the caller's executor; they are Store methods for one namespace"
)]
impl Store {
    /// Starts a setup, replacing the user's other unconfirmed ones.
    pub async fn create_totp_setup<'a>(
        &self,
        db: impl Acquire<'a, Database = Postgres>,
        issuer: Issuer,
        new: &NewTotpSetup,
        now: OffsetDateTime,
    ) -> Result<()> {
        let mut tx = db.begin().await?;
        sqlx::query(
            "delete from totp_credentials where user_id = $1 and issuer = $2 and confirmed_at is null",
        )
        .bind(new.user_id.as_str())
        .bind(issuer.as_str())
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "insert into totp_credentials (id, issuer, user_id, secret_sealed, created_at,
                 setup_session_id, setup_expires_at)
             values ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(new.id.as_str())
        .bind(issuer.as_str())
        .bind(new.user_id.as_str())
        .bind(&new.secret_sealed)
        .bind(now)
        .bind(new.session_id.as_str())
        .bind(new.expires_at)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Stores an authenticator imported from an earlier provider
    /// (`weldid admin user import`): confirmed as it is, since the person
    /// set it up there, with no step used yet. A user has at most one
    /// confirmed authenticator ([`StoreError::Conflict`] on
    /// `totp_credentials_one_per_user` otherwise).
    ///
    /// [`StoreError::Conflict`]: crate::StoreError::Conflict
    pub async fn create_imported_totp_credential<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        id: &TotpCredentialId,
        user_id: &UserId,
        secret_sealed: &[u8],
        now: OffsetDateTime,
    ) -> Result<()> {
        sqlx::query(
            "insert into totp_credentials (id, issuer, user_id, secret_sealed, created_at, confirmed_at)
             values ($1, $2, $3, $4, $5, $5)",
        )
        .bind(id.as_str())
        .bind(issuer.as_str())
        .bind(user_id.as_str())
        .bind(secret_sealed)
        .bind(now)
        .execute(ex)
        .await?;
        Ok(())
    }

    /// A setup of `user_id` started by `session_id`, not confirmed and not
    /// expired.
    pub async fn find_totp_setup(
        &self,
        issuer: Issuer,
        id: &TotpCredentialId,
        user_id: &UserId,
        session_id: &SessionId,
        now: OffsetDateTime,
    ) -> Result<Option<TotpCredential>> {
        let found = sqlx::query_as::<_, TotpCredential>(
            "select * from totp_credentials
             where id = $1 and issuer = $2 and user_id = $3 and setup_session_id = $4
                 and confirmed_at is null and setup_expires_at > $5",
        )
        .bind(id.as_str())
        .bind(issuer.as_str())
        .bind(user_id.as_str())
        .bind(session_id.as_str())
        .bind(now)
        .fetch_optional(&self.pool)
        .await?;
        Ok(found)
    }

    /// Confirms a setup with the time step of the code that proved it. False
    /// (nothing changed) when the setup isn't this session's, expired, was
    /// confirmed already, or the user has a confirmed app meanwhile.
    #[allow(
        clippy::too_many_arguments,
        reason = "every one of them binds the row: id, issuer, user, session, step"
    )]
    pub async fn confirm_totp_setup<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        id: &TotpCredentialId,
        user_id: &UserId,
        session_id: &SessionId,
        step: i64,
        now: OffsetDateTime,
    ) -> Result<bool> {
        let done = sqlx::query(
            "update totp_credentials set confirmed_at = $5, setup_session_id = null,
                 setup_expires_at = null, last_used_step = $6, last_used_at = $5
             where id = $1 and issuer = $2 and user_id = $3 and setup_session_id = $4
                 and confirmed_at is null and setup_expires_at > $5
                 and not exists (select 1 from totp_credentials other
                     where other.user_id = $3 and other.issuer = $2 and other.confirmed_at is not null)",
        )
        .bind(id.as_str())
        .bind(issuer.as_str())
        .bind(user_id.as_str())
        .bind(session_id.as_str())
        .bind(now)
        .bind(step)
        .execute(ex)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// The user's confirmed authenticator app.
    pub async fn find_totp_credential(
        &self,
        issuer: Issuer,
        user_id: &UserId,
    ) -> Result<Option<TotpCredential>> {
        let found = sqlx::query_as::<_, TotpCredential>(
            "select * from totp_credentials
             where user_id = $1 and issuer = $2 and confirmed_at is not null",
        )
        .bind(user_id.as_str())
        .bind(issuer.as_str())
        .fetch_optional(&self.pool)
        .await?;
        Ok(found)
    }

    /// Accepts time step `step` of the user's confirmed app, once: true only
    /// when it is later than every step accepted before. One statement, so
    /// two requests with the same code can't both pass.
    pub async fn use_totp_step<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        id: &TotpCredentialId,
        user_id: &UserId,
        step: i64,
        now: OffsetDateTime,
    ) -> Result<bool> {
        let done = sqlx::query(
            "update totp_credentials set last_used_step = $4, last_used_at = $5
             where id = $1 and issuer = $2 and user_id = $3 and confirmed_at is not null
                 and (last_used_step is null or last_used_step < $4)",
        )
        .bind(id.as_str())
        .bind(issuer.as_str())
        .bind(user_id.as_str())
        .bind(step)
        .bind(now)
        .execute(ex)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// Removes the user's authenticator app (and any setup in progress).
    /// True when a confirmed one was removed.
    pub async fn delete_totp_credentials<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        user_id: &UserId,
    ) -> Result<bool> {
        let confirmed: Vec<bool> = sqlx::query_scalar(
            "delete from totp_credentials where user_id = $1 and issuer = $2
             returning confirmed_at is not null",
        )
        .bind(user_id.as_str())
        .bind(issuer.as_str())
        .fetch_all(ex)
        .await?;
        Ok(confirmed.into_iter().any(|was| was))
    }
}
