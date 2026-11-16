//! Questions about all of a user's second factors at once: what the
//! assessment needs to know (which kinds are set up), and removing every
//! one of them when the user is deleted. See ARCHITECTURE.md ("Second
//! factors").

use sqlx::PgConnection;
use weldid_core::Issuer;
use weldid_core::factor::FactorKind;
use weldid_core::ids::UserId;

use crate::{Result, Store};

/// What a user has set up.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EnrolledFactors {
    /// A confirmed authenticator app.
    pub totp: bool,
    pub passkeys: i64,
    pub unused_recovery_codes: i64,
}

impl EnrolledFactors {
    /// The kinds for the assessment, in `FactorKind::ALL` order. Recovery
    /// codes count only while unused ones are left.
    pub fn kinds(&self) -> Vec<FactorKind> {
        let mut kinds = Vec::new();
        if self.passkeys > 0 {
            kinds.push(FactorKind::Passkey);
        }
        if self.totp {
            kinds.push(FactorKind::Totp);
        }
        if self.unused_recovery_codes > 0 {
            kinds.push(FactorKind::RecoveryCode);
        }
        kinds
    }

    /// True when an authenticator app or a passkey is set up (recovery
    /// codes back those up; they never stand alone).
    pub fn has_primary(&self) -> bool {
        self.totp || self.passkeys > 0
    }
}

#[derive(sqlx::FromRow)]
struct EnrolledRow {
    totp: bool,
    passkeys: i64,
    unused_recovery_codes: i64,
}

const ENROLLED: &str = "select
     exists (select 1 from totp_credentials
         where user_id = $1 and issuer = $2 and confirmed_at is not null) as totp,
     (select count(*) from webauthn_credentials
         where user_id = $1 and issuer = $2) as passkeys,
     (select count(*) from recovery_codes
         where user_id = $1 and issuer = $2 and used_at is null) as unused_recovery_codes";

impl From<EnrolledRow> for EnrolledFactors {
    fn from(row: EnrolledRow) -> Self {
        EnrolledFactors {
            totp: row.totp,
            passkeys: row.passkeys,
            unused_recovery_codes: row.unused_recovery_codes,
        }
    }
}

#[allow(
    clippy::unused_self,
    reason = "writes run on the caller's executor; they are Store methods for one namespace"
)]
impl Store {
    /// The user's second factors, read now (one query; the assessment
    /// never caches it).
    pub async fn enrolled_second_factors(
        &self,
        issuer: Issuer,
        user_id: &UserId,
    ) -> Result<EnrolledFactors> {
        let row = sqlx::query_as::<_, EnrolledRow>(ENROLLED)
            .bind(user_id.as_str())
            .bind(issuer.as_str())
            .fetch_one(&self.pool)
            .await?;
        Ok(row.into())
    }

    /// Starts a change of the user's second factors in the caller's
    /// transaction: locks the user's row (so changes of one user run one
    /// after another, and two removals can't both see "another factor is
    /// left") and reads what is set up. `None` when there is no live user.
    pub async fn lock_second_factors(
        &self,
        conn: &mut PgConnection,
        issuer: Issuer,
        user_id: &UserId,
    ) -> Result<Option<EnrolledFactors>> {
        let locked: Option<i32> = sqlx::query_scalar(
            "select 1 from users where id = $1 and issuer = $2 and deleted_at is null for update",
        )
        .bind(user_id.as_str())
        .bind(issuer.as_str())
        .fetch_optional(&mut *conn)
        .await?;
        if locked.is_none() {
            return Ok(None);
        }
        let row = sqlx::query_as::<_, EnrolledRow>(ENROLLED)
            .bind(user_id.as_str())
            .bind(issuer.as_str())
            .fetch_one(&mut *conn)
            .await?;
        Ok(Some(row.into()))
    }
}

#[allow(
    clippy::unused_self,
    reason = "a Store method like the other purges, for one namespace"
)]
impl Store {
    /// Purging (the background job): passkey ceremonies and authenticator-app
    /// setups whose time is up. Both are refused once expired anyway; this
    /// only keeps the tables small. Returns the rows deleted.
    pub async fn purge_second_factor_leftovers(
        &self,
        issuer: Issuer,
        now: time::OffsetDateTime,
    ) -> Result<u64> {
        let ceremonies =
            sqlx::query("delete from passkey_ceremonies where issuer = $1 and expires_at <= $2")
                .bind(issuer.as_str())
                .bind(now)
                .execute(&self.pool)
                .await?
                .rows_affected();
        let setups = sqlx::query(
            "delete from totp_credentials
             where issuer = $1 and confirmed_at is null and setup_expires_at <= $2",
        )
        .bind(issuer.as_str())
        .bind(now)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(ceremonies + setups)
    }
}

/// Deletes every second factor of a user and their ceremonies, on a
/// connection already in a transaction (deleting the user).
pub(crate) async fn delete_second_factors_in(
    conn: &mut PgConnection,
    issuer: Issuer,
    user_id: &UserId,
) -> Result<()> {
    for statement in [
        "delete from totp_credentials where user_id = $1 and issuer = $2",
        "delete from webauthn_credentials where user_id = $1 and issuer = $2",
        "delete from recovery_codes where user_id = $1 and issuer = $2",
        "delete from passkey_ceremonies where user_id = $1 and issuer = $2",
    ] {
        sqlx::query(statement)
            .bind(user_id.as_str())
            .bind(issuer.as_str())
            .execute(&mut *conn)
            .await?;
    }
    Ok(())
}
