//! `webauthn_credentials`: passkeys and security keys. See ARCHITECTURE.md
//! ("Second factors").
//!
//! The credential itself (public key, signature counter, backup flags) is
//! webauthn-rs's `Passkey`, stored as JSON; the store doesn't interpret it.
//! A credential id is unique per issuer. Every write names the user, so a
//! passkey id taken from one account's page can't touch another's.

use serde_json::Value;
use sqlx::PgExecutor;
use sqlx::types::Json;
use time::OffsetDateTime;
use weldid_core::Issuer;
use weldid_core::ids::{PasskeyId, UserId};

use crate::row::Text;
use crate::{Result, Store};

impl From<Text> for PasskeyId {
    fn from(value: Text) -> Self {
        PasskeyId::from_db(value.as_str().to_owned())
    }
}

#[derive(Clone, sqlx::FromRow)]
pub struct WebauthnCredential {
    #[sqlx(try_from = "Text")]
    pub id: PasskeyId,
    #[sqlx(try_from = "Text")]
    pub issuer: Issuer,
    #[sqlx(try_from = "Text")]
    pub user_id: UserId,
    pub credential_id: Vec<u8>,
    /// The WebAuthn user handle: 16 bytes, the same for all of a user's
    /// passkeys.
    pub user_handle: Vec<u8>,
    /// webauthn-rs `Passkey` (public key, counter, flags).
    pub passkey: Value,
    /// Chosen by the person ("Laptop", "Security key"); shown on the account
    /// page only.
    pub name: String,
    pub sign_count: i64,
    pub backup_eligible: bool,
    pub backup_state: bool,
    pub created_at: OffsetDateTime,
    pub last_used_at: Option<OffsetDateTime>,
}

impl std::fmt::Debug for WebauthnCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebauthnCredential")
            .field("id", &self.id)
            .field("issuer", &self.issuer)
            .field("user_id", &self.user_id)
            .field("sign_count", &self.sign_count)
            .field("backup_eligible", &self.backup_eligible)
            .field("backup_state", &self.backup_state)
            .finish_non_exhaustive()
    }
}

pub struct NewWebauthnCredential {
    pub id: PasskeyId,
    pub user_id: UserId,
    pub credential_id: Vec<u8>,
    pub user_handle: Vec<u8>,
    pub passkey: Value,
    pub name: String,
    pub sign_count: i64,
    pub backup_eligible: bool,
    pub backup_state: bool,
}

/// What a successful authentication changes on a credential.
pub struct WebauthnUse {
    pub passkey: Value,
    pub sign_count: i64,
    pub backup_eligible: bool,
    pub backup_state: bool,
}

#[allow(
    clippy::unused_self,
    reason = "writes run on the caller's executor; they are Store methods for one namespace"
)]
impl Store {
    /// Stores a new credential. A credential id already registered with the
    /// issuer (to anyone) is a `Conflict`.
    pub async fn insert_webauthn_credential<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        new: &NewWebauthnCredential,
        now: OffsetDateTime,
    ) -> Result<WebauthnCredential> {
        let row = sqlx::query_as::<_, WebauthnCredential>(
            "insert into webauthn_credentials (id, issuer, user_id, credential_id, user_handle,
                 passkey, name, sign_count, backup_eligible, backup_state, created_at)
             values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
             returning *",
        )
        .bind(new.id.as_str())
        .bind(issuer.as_str())
        .bind(new.user_id.as_str())
        .bind(&new.credential_id)
        .bind(&new.user_handle)
        .bind(Json(&new.passkey))
        .bind(&new.name)
        .bind(new.sign_count)
        .bind(new.backup_eligible)
        .bind(new.backup_state)
        .bind(now)
        .fetch_one(ex)
        .await?;
        Ok(row)
    }

    /// The user's credentials, oldest first.
    pub async fn list_webauthn_credentials(
        &self,
        issuer: Issuer,
        user_id: &UserId,
    ) -> Result<Vec<WebauthnCredential>> {
        let rows = sqlx::query_as::<_, WebauthnCredential>(
            "select * from webauthn_credentials where user_id = $1 and issuer = $2
             order by created_at, id",
        )
        .bind(user_id.as_str())
        .bind(issuer.as_str())
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    /// The credential an authenticator named (a passkey sign-in: the user
    /// is not known yet).
    pub async fn find_webauthn_credential_by_credential_id(
        &self,
        issuer: Issuer,
        credential_id: &[u8],
    ) -> Result<Option<WebauthnCredential>> {
        let row = sqlx::query_as::<_, WebauthnCredential>(
            "select * from webauthn_credentials where credential_id = $1 and issuer = $2",
        )
        .bind(credential_id)
        .bind(issuer.as_str())
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }

    /// The user's WebAuthn user handle, if any passkey has one yet.
    pub async fn webauthn_user_handle(
        &self,
        issuer: Issuer,
        user_id: &UserId,
    ) -> Result<Option<Vec<u8>>> {
        let handle = sqlx::query_scalar(
            "select user_handle from webauthn_credentials where user_id = $1 and issuer = $2
             order by created_at, id limit 1",
        )
        .bind(user_id.as_str())
        .bind(issuer.as_str())
        .fetch_optional(&self.pool)
        .await?;
        Ok(handle)
    }

    /// Records a successful authentication: the updated credential, its
    /// counter and flags, and when it was used. The counter only moves
    /// forward (a credential without a counter stays at 0): false when
    /// another request recorded a higher counter meanwhile, or the
    /// credential is gone.
    pub async fn record_webauthn_use<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        id: &PasskeyId,
        user_id: &UserId,
        used: &WebauthnUse,
        now: OffsetDateTime,
    ) -> Result<bool> {
        let done = sqlx::query(
            "update webauthn_credentials set passkey = $4, sign_count = $5, backup_eligible = $6,
                 backup_state = $7, last_used_at = $8
             where id = $1 and issuer = $2 and user_id = $3
                 and (sign_count < $5 or (sign_count = 0 and $5 = 0))",
        )
        .bind(id.as_str())
        .bind(issuer.as_str())
        .bind(user_id.as_str())
        .bind(Json(&used.passkey))
        .bind(used.sign_count)
        .bind(used.backup_eligible)
        .bind(used.backup_state)
        .bind(now)
        .execute(ex)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// Renames one of the user's credentials. False when it isn't theirs.
    pub async fn rename_webauthn_credential<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        id: &PasskeyId,
        user_id: &UserId,
        name: &str,
    ) -> Result<bool> {
        let done = sqlx::query(
            "update webauthn_credentials set name = $4 where id = $1 and issuer = $2 and user_id = $3",
        )
        .bind(id.as_str())
        .bind(issuer.as_str())
        .bind(user_id.as_str())
        .bind(name)
        .execute(ex)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// Deletes one of the user's credentials. False when it isn't theirs.
    pub async fn delete_webauthn_credential<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        id: &PasskeyId,
        user_id: &UserId,
    ) -> Result<bool> {
        let done = sqlx::query(
            "delete from webauthn_credentials where id = $1 and issuer = $2 and user_id = $3",
        )
        .bind(id.as_str())
        .bind(issuer.as_str())
        .bind(user_id.as_str())
        .execute(ex)
        .await?;
        Ok(done.rows_affected() == 1)
    }
}
