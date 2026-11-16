//! `recovery_codes`: one set of single-use codes per user, stored as keyed
//! hashes (`weldid_core::recovery::RecoveryCodeHasher`). See ARCHITECTURE.md
//! ("Second factors").
//!
//! A code is consumed in one statement ([`Store::consume_recovery_code`]):
//! when two requests present the same code at once, exactly one of them
//! succeeds.

use sqlx::{Acquire, PgExecutor, Postgres};
use time::OffsetDateTime;
use weldid_core::Issuer;
use weldid_core::ids::{RecoveryCodeId, UserId};

use crate::{Result, Store};

/// One code of a new set.
pub struct NewRecoveryCode {
    pub id: RecoveryCodeId,
    /// `RecoveryCodeHasher::hash` of the code. Never logged.
    pub code_hash: Vec<u8>,
}

#[allow(
    clippy::unused_self,
    reason = "writes run on the caller's executor; they are Store methods for one namespace"
)]
impl Store {
    /// Replaces the user's codes (used or not) with a new set, in one
    /// transaction.
    pub async fn replace_recovery_codes<'a>(
        &self,
        db: impl Acquire<'a, Database = Postgres>,
        issuer: Issuer,
        user_id: &UserId,
        codes: &[NewRecoveryCode],
        now: OffsetDateTime,
    ) -> Result<()> {
        let mut tx = db.begin().await?;
        sqlx::query("delete from recovery_codes where user_id = $1 and issuer = $2")
            .bind(user_id.as_str())
            .bind(issuer.as_str())
            .execute(&mut *tx)
            .await?;
        for code in codes {
            sqlx::query(
                "insert into recovery_codes (id, issuer, user_id, code_hash, created_at)
                 values ($1, $2, $3, $4, $5)",
            )
            .bind(code.id.as_str())
            .bind(issuer.as_str())
            .bind(user_id.as_str())
            .bind(&code.code_hash)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Uses the user's unused code with this hash: true once, false for an
    /// unknown, used or another user's code. One statement: concurrent uses
    /// of one code can't both succeed.
    pub async fn consume_recovery_code<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        user_id: &UserId,
        code_hash: &[u8],
        now: OffsetDateTime,
    ) -> Result<bool> {
        let done = sqlx::query(
            "update recovery_codes set used_at = $4
             where user_id = $1 and issuer = $2 and code_hash = $3 and used_at is null",
        )
        .bind(user_id.as_str())
        .bind(issuer.as_str())
        .bind(code_hash)
        .bind(now)
        .execute(ex)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// How many of the user's codes are still unused.
    pub async fn count_unused_recovery_codes(
        &self,
        issuer: Issuer,
        user_id: &UserId,
    ) -> Result<i64> {
        let count = sqlx::query_scalar(
            "select count(*) from recovery_codes where user_id = $1 and issuer = $2 and used_at is null",
        )
        .bind(user_id.as_str())
        .bind(issuer.as_str())
        .fetch_one(&self.pool)
        .await?;
        Ok(count)
    }

    /// Deletes the user's codes (their last other second factor is gone).
    pub async fn delete_recovery_codes<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        user_id: &UserId,
    ) -> Result<u64> {
        let done = sqlx::query("delete from recovery_codes where user_id = $1 and issuer = $2")
            .bind(user_id.as_str())
            .bind(issuer.as_str())
            .execute(ex)
            .await?;
        Ok(done.rows_affected())
    }
}
