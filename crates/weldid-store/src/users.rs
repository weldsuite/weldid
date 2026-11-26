//! `users`: people who sign in to one issuer.
//!
//! Lookups skip deleted users: a deleted user is anonymised and treated as
//! if it never existed. Writes never touch a deleted user either.

use serde_json::Value;
use sqlx::{Acquire, PgExecutor, Postgres};
use time::OffsetDateTime;
use weldid_core::Issuer;
use weldid_core::ids::UserId;
use weldid_core::locale::Locale;

use crate::row::{OptText, Text, UnknownValue};
use crate::{Result, Store, StoreError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserStatus {
    Active,
    Disabled,
    Deleted,
}

impl UserStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            UserStatus::Active => "active",
            UserStatus::Disabled => "disabled",
            UserStatus::Deleted => "deleted",
        }
    }
}

impl TryFrom<Text> for UserStatus {
    type Error = UnknownValue;

    fn try_from(value: Text) -> Result<Self, Self::Error> {
        match value.as_str() {
            "active" => Ok(UserStatus::Active),
            "disabled" => Ok(UserStatus::Disabled),
            "deleted" => Ok(UserStatus::Deleted),
            _ => Err(UnknownValue),
        }
    }
}

#[derive(Clone, sqlx::FromRow)]
pub struct User {
    #[sqlx(try_from = "Text")]
    pub id: UserId,
    #[sqlx(try_from = "Text")]
    pub issuer: Issuer,
    pub email: String,
    pub email_normalized: String,
    pub email_verified_at: Option<OffsetDateTime>,
    pub name: String,
    pub given_name: Option<String>,
    pub family_name: Option<String>,
    pub picture_url: Option<String>,
    #[sqlx(try_from = "OptText")]
    pub locale: Option<Locale>,
    #[sqlx(try_from = "Text")]
    pub status: UserStatus,
    /// Argon2id PHC string; `None` for a user without a password.
    pub password_hash: Option<String>,
    pub password_changed_at: Option<OffsetDateTime>,
    pub metadata: Value,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
    pub deleted_at: Option<OffsetDateTime>,
}

impl std::fmt::Debug for User {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("User")
            .field("id", &self.id)
            .field("issuer", &self.issuer)
            .field("email", &self.email)
            .field("email_verified_at", &self.email_verified_at)
            .field("status", &self.status)
            .field(
                "password_hash",
                &self.password_hash.as_ref().map(|_| "[redacted]"),
            )
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .field("deleted_at", &self.deleted_at)
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub struct NewUser {
    pub id: UserId,
    pub email: String,
    /// `weldid_core::email` normalisation of `email`; unique per issuer.
    pub email_normalized: String,
    pub email_verified_at: Option<OffsetDateTime>,
    pub name: String,
    pub given_name: Option<String>,
    pub family_name: Option<String>,
    pub picture_url: Option<String>,
    pub locale: Option<Locale>,
    /// Argon2id PHC string; `Debug` redacts it.
    pub password_hash: Option<String>,
    pub metadata: Value,
}

impl std::fmt::Debug for NewUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewUser")
            .field("id", &self.id)
            .field("email", &self.email)
            .field("email_verified_at", &self.email_verified_at)
            .field(
                "password_hash",
                &self.password_hash.as_ref().map(|_| "[redacted]"),
            )
            .finish_non_exhaustive()
    }
}

/// A partial profile update: `None` leaves a field alone, `Some(None)`
/// clears a nullable one.
#[derive(Debug, Clone, Default)]
pub struct ProfileUpdate {
    pub name: Option<String>,
    pub given_name: Option<Option<String>>,
    pub family_name: Option<Option<String>>,
    pub picture_url: Option<Option<String>>,
    pub locale: Option<Option<Locale>>,
    pub metadata: Option<Value>,
}

#[allow(
    clippy::unused_self,
    reason = "writes run on the caller's executor; they are Store methods for one namespace"
)]
impl Store {
    /// Inserts a user. [`StoreError::EmailTaken`] when a live user of the
    /// issuer has the same normalised email.
    pub async fn create_user<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        new: &NewUser,
        now: OffsetDateTime,
    ) -> Result<User> {
        let user = sqlx::query_as::<_, User>(
            "insert into users (id, issuer, email, email_normalized, email_verified_at, name, given_name,
                 family_name, picture_url, locale, password_hash, password_changed_at, metadata,
                 created_at, updated_at)
             values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11,
                 case when $11::text is null then null else $12 end, $13, $12, $12)
             returning *",
        )
        .bind(new.id.as_str())
        .bind(issuer.as_str())
        .bind(&new.email)
        .bind(&new.email_normalized)
        .bind(new.email_verified_at)
        .bind(&new.name)
        .bind(new.given_name.as_deref())
        .bind(new.family_name.as_deref())
        .bind(new.picture_url.as_deref())
        .bind(new.locale.map(Locale::as_str))
        .bind(new.password_hash.as_deref())
        .bind(now)
        .bind(&new.metadata)
        .fetch_one(ex)
        .await?;
        Ok(user)
    }

    /// Finds a live user by id.
    pub async fn find_user_by_id(&self, issuer: Issuer, id: &UserId) -> Result<Option<User>> {
        let user = sqlx::query_as::<_, User>(
            "select * from users where id = $1 and issuer = $2 and deleted_at is null",
        )
        .bind(id.as_str())
        .bind(issuer.as_str())
        .fetch_optional(&self.pool)
        .await?;
        Ok(user)
    }

    /// Finds a live user by normalised email.
    pub async fn find_user_by_email(
        &self,
        issuer: Issuer,
        email_normalized: &str,
    ) -> Result<Option<User>> {
        let user = sqlx::query_as::<_, User>(
            "select * from users where issuer = $1 and email_normalized = $2 and deleted_at is null",
        )
        .bind(issuer.as_str())
        .bind(email_normalized)
        .fetch_optional(&self.pool)
        .await?;
        Ok(user)
    }

    /// Applies a partial profile update; `None` when there is no live user.
    pub async fn update_user_profile<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        id: &UserId,
        update: &ProfileUpdate,
        now: OffsetDateTime,
    ) -> Result<Option<User>> {
        let user = sqlx::query_as::<_, User>(
            "update users set
                 name = coalesce($3, name),
                 given_name = case when $4 then $5 else given_name end,
                 family_name = case when $6 then $7 else family_name end,
                 picture_url = case when $8 then $9 else picture_url end,
                 locale = case when $10 then $11 else locale end,
                 metadata = coalesce($12, metadata),
                 updated_at = $13
             where id = $1 and issuer = $2 and deleted_at is null
             returning *",
        )
        .bind(id.as_str())
        .bind(issuer.as_str())
        .bind(update.name.as_deref())
        .bind(update.given_name.is_some())
        .bind(update.given_name.as_ref().and_then(Option::as_deref))
        .bind(update.family_name.is_some())
        .bind(update.family_name.as_ref().and_then(Option::as_deref))
        .bind(update.picture_url.is_some())
        .bind(update.picture_url.as_ref().and_then(Option::as_deref))
        .bind(update.locale.is_some())
        .bind(update.locale.flatten().map(Locale::as_str))
        .bind(update.metadata.as_ref())
        .bind(now)
        .fetch_optional(ex)
        .await?;
        Ok(user)
    }

    /// Sets (or, with `None`, removes) the password hash. False when there
    /// is no live user.
    pub async fn set_user_password<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        id: &UserId,
        password_hash: Option<&str>,
        changed_at: OffsetDateTime,
    ) -> Result<bool> {
        let done = sqlx::query(
            "update users set password_hash = $3, password_changed_at = $4, updated_at = $4
             where id = $1 and issuer = $2 and deleted_at is null",
        )
        .bind(id.as_str())
        .bind(issuer.as_str())
        .bind(password_hash)
        .bind(changed_at)
        .execute(ex)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// Replaces the password hash with an upgraded one of the same password
    /// (a rehash at sign-in), only while it is still `old`: a reset or
    /// change made since the password was checked keeps its password. An
    /// account without a change time gets `at` as one.
    pub async fn rehash_user_password<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        id: &UserId,
        old: &str,
        new: &str,
        at: OffsetDateTime,
    ) -> Result<bool> {
        let done = sqlx::query(
            "update users set password_hash = $4,
                 password_changed_at = coalesce(password_changed_at, $5)
             where id = $1 and issuer = $2 and deleted_at is null and password_hash = $3",
        )
        .bind(id.as_str())
        .bind(issuer.as_str())
        .bind(old)
        .bind(new)
        .bind(at)
        .execute(ex)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// Whether the user's password hash is still `expected` (`None`: no
    /// password), the row locked until the transaction ends when it is. A
    /// password check binds a session only while the password it verified
    /// stands; a reset, change or claim then waits for that binding (and
    /// signs it out) instead of passing it.
    pub async fn lock_user_if_password_is<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        id: &UserId,
        expected: Option<&str>,
    ) -> Result<bool> {
        let found: Option<i32> = sqlx::query_scalar(
            "select 1 from users
             where id = $1 and issuer = $2 and deleted_at is null
               and password_hash is not distinct from $3
             for update",
        )
        .bind(id.as_str())
        .bind(issuer.as_str())
        .bind(expected)
        .fetch_optional(ex)
        .await?;
        Ok(found.is_some())
    }

    /// Marks the email verified, but only while it is still
    /// `email_normalized` (the address the code went to). Keeps the first
    /// verification time. False when the user or the address doesn't match.
    pub async fn mark_user_email_verified<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        id: &UserId,
        email_normalized: &str,
        at: OffsetDateTime,
    ) -> Result<bool> {
        let done = sqlx::query(
            "update users set email_verified_at = coalesce(email_verified_at, $4), updated_at = $4
             where id = $1 and issuer = $2 and email_normalized = $3 and deleted_at is null",
        )
        .bind(id.as_str())
        .bind(issuer.as_str())
        .bind(email_normalized)
        .bind(at)
        .execute(ex)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// Verifies an address that was never verified and drops the account's
    /// password, in one statement, while the address is still
    /// `email_normalized`. Such an account was never proven by the
    /// address's owner, so its password was chosen by whoever signed it up,
    /// who may not be the owner (pre-account takeover). `Some(true)` when a
    /// password was dropped, `Some(false)` when there was none, `None` when
    /// nothing changed: the address was verified already, or the user or
    /// the address doesn't match.
    pub async fn claim_unverified_user<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        id: &UserId,
        email_normalized: &str,
        at: OffsetDateTime,
    ) -> Result<Option<bool>> {
        // `old` is read from the statement's snapshot: the values before
        // this update. A parallel claim waits for the row lock, then finds
        // the address verified and changes nothing.
        let had_password = sqlx::query_scalar::<_, bool>(
            "update users u set email_verified_at = $4, updated_at = $4, password_hash = null,
                 password_changed_at = case when old.had then $4 else u.password_changed_at end
             from (select id, password_hash is not null as had from users
                   where id = $1 and issuer = $2) old
             where u.id = old.id and u.issuer = $2 and u.email_normalized = $3
                 and u.deleted_at is null and u.email_verified_at is null
             returning old.had",
        )
        .bind(id.as_str())
        .bind(issuer.as_str())
        .bind(email_normalized)
        .bind(at)
        .fetch_optional(ex)
        .await?;
        Ok(had_password)
    }

    /// Replaces the email. `verified_at` is when the new address was proven
    /// (`None` leaves it unverified). [`StoreError::EmailTaken`] when another
    /// live user has it; `None` when there is no live user.
    #[allow(
        clippy::too_many_arguments,
        reason = "the one address change, spelled out"
    )]
    pub async fn change_user_email<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        id: &UserId,
        email: &str,
        email_normalized: &str,
        verified_at: Option<OffsetDateTime>,
        now: OffsetDateTime,
    ) -> Result<Option<User>> {
        let user = sqlx::query_as::<_, User>(
            "update users set email = $3, email_normalized = $4, email_verified_at = $5, updated_at = $6
             where id = $1 and issuer = $2 and deleted_at is null
             returning *",
        )
        .bind(id.as_str())
        .bind(issuer.as_str())
        .bind(email)
        .bind(email_normalized)
        .bind(verified_at)
        .bind(now)
        .fetch_optional(ex)
        .await?;
        Ok(user)
    }

    /// Activates or disables a live user. Deleting goes through
    /// [`Store::soft_delete_user`]; asking for `Deleted` here is refused.
    pub async fn set_user_status<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        id: &UserId,
        status: UserStatus,
        now: OffsetDateTime,
    ) -> Result<bool> {
        if status == UserStatus::Deleted {
            return Err(StoreError::Invalid("delete a user with soft_delete_user"));
        }
        let done = sqlx::query(
            "update users set status = $3, updated_at = $4
             where id = $1 and issuer = $2 and deleted_at is null",
        )
        .bind(id.as_str())
        .bind(issuer.as_str())
        .bind(status.as_str())
        .bind(now)
        .execute(ex)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// Deletes a user: anonymises the row (email `deleted+<id>@invalid`, no
    /// name, password, picture, locale or metadata, status `deleted`),
    /// revokes every session and refresh token of the user, unlinks its
    /// outside identities and deletes its second factors and the grants it
    /// gave apps, in one transaction. The id stays, so audit events
    /// keep pointing at it. False when there is no live user.
    pub async fn soft_delete_user<'a>(
        &self,
        db: impl Acquire<'a, Database = Postgres>,
        issuer: Issuer,
        id: &UserId,
        now: OffsetDateTime,
    ) -> Result<bool> {
        let mut tx = db.begin().await?;
        let done = sqlx::query(
            "update users set
                 email = 'deleted+' || id || '@invalid',
                 email_normalized = 'deleted+' || id || '@invalid',
                 email_verified_at = null,
                 name = '', given_name = null, family_name = null, picture_url = null, locale = null,
                 password_hash = null, password_changed_at = null, metadata = '{}',
                 status = 'deleted', deleted_at = $3, updated_at = $3
             where id = $1 and issuer = $2 and deleted_at is null",
        )
        .bind(id.as_str())
        .bind(issuer.as_str())
        .bind(now)
        .execute(&mut *tx)
        .await?;
        if done.rows_affected() == 0 {
            return Ok(false);
        }
        crate::sessions::revoke_user_sessions_in(&mut tx, issuer, id, None, now).await?;
        // Linked outside identities go too (they hold the provider's email).
        self.delete_user_linked_identities(&mut *tx, issuer, id)
            .await?;
        // So do second factors (sealed TOTP secrets, passkeys, recovery codes).
        crate::second_factors::delete_second_factors_in(&mut tx, issuer, id).await?;
        // And what the user allowed apps (their refresh tokens are revoked
        // with the sessions above).
        self.delete_user_client_grants(&mut *tx, issuer, id).await?;
        tx.commit().await?;
        Ok(true)
    }
}
