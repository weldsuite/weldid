//! `passkey_ceremonies`: the server's half of a WebAuthn ceremony between
//! the options it sent and the browser's answer. See ARCHITECTURE.md
//! ("Second factors") and THREAT-MODEL.md.
//!
//! The state (the challenge and what it may be answered with) never leaves
//! the server: the browser gets the options, the row keeps the state sealed
//! with the master key and bound to the session. A ceremony is taken with
//! `delete … returning` ([`Store::take_passkey_ceremony`]), so it is used
//! at most once, and a new one replaces the session's previous one of the
//! same purpose.

use sqlx::{Acquire, PgExecutor, Postgres};
use time::OffsetDateTime;
use weldid_core::Issuer;
use weldid_core::ids::{CeremonyId, SessionId, UserId};

use crate::row::{OptText, Text, UnknownValue};
use crate::{Result, Store};

impl From<Text> for CeremonyId {
    fn from(value: Text) -> Self {
        CeremonyId::from_db(value.as_str().to_owned())
    }
}

/// What a ceremony is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CeremonyPurpose {
    /// Registering a passkey for the signed-in user.
    Register,
    /// Proving a passkey of the signed-in user (second factor).
    Authenticate,
    /// Signing in with a discoverable passkey (the user is unknown until
    /// the answer names a credential).
    SignIn,
}

impl CeremonyPurpose {
    pub fn as_str(self) -> &'static str {
        match self {
            CeremonyPurpose::Register => "register",
            CeremonyPurpose::Authenticate => "authenticate",
            CeremonyPurpose::SignIn => "sign_in",
        }
    }
}

impl TryFrom<Text> for CeremonyPurpose {
    type Error = UnknownValue;

    fn try_from(value: Text) -> Result<Self, Self::Error> {
        match value.as_str() {
            "register" => Ok(CeremonyPurpose::Register),
            "authenticate" => Ok(CeremonyPurpose::Authenticate),
            "sign_in" => Ok(CeremonyPurpose::SignIn),
            _ => Err(UnknownValue),
        }
    }
}

/// The AAD a ceremony's state is sealed under: a sealed state moved to
/// another session, purpose or row doesn't open.
pub fn ceremony_aad(
    issuer: Issuer,
    id: &CeremonyId,
    session_id: &SessionId,
    purpose: CeremonyPurpose,
) -> String {
    format!(
        "weldid:passkey-ceremony:{issuer}:{id}:{session_id}:{}",
        purpose.as_str()
    )
}

#[derive(Clone, sqlx::FromRow)]
pub struct PasskeyCeremony {
    #[sqlx(try_from = "Text")]
    pub id: CeremonyId,
    #[sqlx(try_from = "Text")]
    pub issuer: Issuer,
    #[sqlx(try_from = "Text")]
    pub session_id: SessionId,
    #[sqlx(try_from = "OptText")]
    pub user_id: Option<UserId>,
    #[sqlx(try_from = "Text")]
    pub purpose: CeremonyPurpose,
    pub state_sealed: Vec<u8>,
    pub created_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}

impl std::fmt::Debug for PasskeyCeremony {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasskeyCeremony")
            .field("id", &self.id)
            .field("issuer", &self.issuer)
            .field("session_id", &self.session_id)
            .field("user_id", &self.user_id)
            .field("purpose", &self.purpose)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

pub struct NewPasskeyCeremony {
    pub id: CeremonyId,
    pub session_id: SessionId,
    pub user_id: Option<UserId>,
    pub purpose: CeremonyPurpose,
    pub state_sealed: Vec<u8>,
    pub expires_at: OffsetDateTime,
}

#[allow(
    clippy::unused_self,
    reason = "writes run on the caller's executor; they are Store methods for one namespace"
)]
impl Store {
    /// Stores a ceremony, replacing the session's previous one of the same
    /// purpose. The session must be active.
    pub async fn put_passkey_ceremony<'a>(
        &self,
        db: impl Acquire<'a, Database = Postgres>,
        issuer: Issuer,
        new: &NewPasskeyCeremony,
        now: OffsetDateTime,
    ) -> Result<bool> {
        let mut tx = db.begin().await?;
        sqlx::query(
            "delete from passkey_ceremonies where session_id = $1 and purpose = $2 and issuer = $3",
        )
        .bind(new.session_id.as_str())
        .bind(new.purpose.as_str())
        .bind(issuer.as_str())
        .execute(&mut *tx)
        .await?;
        let done = sqlx::query(
            "insert into passkey_ceremonies (id, issuer, session_id, user_id, purpose, state_sealed,
                 created_at, expires_at)
             select $1, $2, s.id, $4, $5, $6, $7, $8 from sessions s
             where s.id = $3 and s.issuer = $2 and s.revoked_at is null
                 and s.idle_expires_at > $7 and s.absolute_expires_at > $7",
        )
        .bind(new.id.as_str())
        .bind(issuer.as_str())
        .bind(new.session_id.as_str())
        .bind(new.user_id.as_ref().map(UserId::as_str))
        .bind(new.purpose.as_str())
        .bind(&new.state_sealed)
        .bind(now)
        .bind(new.expires_at)
        .execute(&mut *tx)
        .await?;
        if done.rows_affected() == 0 {
            return Ok(false);
        }
        tx.commit().await?;
        Ok(true)
    }

    /// Takes (deletes and returns) the session's ceremony of `purpose`, if
    /// it hasn't expired. Whatever happens next, it can't be used again.
    pub async fn take_passkey_ceremony<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        session_id: &SessionId,
        purpose: CeremonyPurpose,
        now: OffsetDateTime,
    ) -> Result<Option<PasskeyCeremony>> {
        let taken = sqlx::query_as::<_, PasskeyCeremony>(
            "delete from passkey_ceremonies where session_id = $1 and purpose = $2 and issuer = $3
             returning *",
        )
        .bind(session_id.as_str())
        .bind(purpose.as_str())
        .bind(issuer.as_str())
        .fetch_optional(ex)
        .await?;
        Ok(taken.filter(|ceremony| ceremony.expires_at > now))
    }
}
