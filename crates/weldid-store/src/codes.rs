//! `codes`: one-time codes sent by email, owned by a flow. See
//! ARCHITECTURE.md ("Flows"): 6 digits, 10 minutes, at most 5 attempts,
//! single use, stored as HMAC-SHA-256 under a key derived from the master key
//! (`weldid_core::codes::CodeHasher`; the store never sees the key), compared
//! in constant time.
//!
//! A flow has at most one usable code per purpose (a unique index): sending
//! a new code deletes the unused one.

use sqlx::{Acquire, Postgres};
use time::OffsetDateTime;
use weldid_core::Issuer;
use weldid_core::ids::{CodeId, FlowId};

use crate::row::{Text, constant_time_eq};
use crate::{Result, Store};

pub struct NewCode {
    pub id: CodeId,
    pub flow_id: FlowId,
    /// What the code proves (`sign_in`, `verify_email`, …); free text.
    pub purpose: String,
    /// `CodeHasher::hash` of the code (keyed, bound to the flow). Never
    /// logged: with the master key, it is as good as the code.
    pub code_hash: Vec<u8>,
    pub max_attempts: i32,
    pub expires_at: OffsetDateTime,
}

/// The outcome of [`Store::check_code`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeCheck {
    /// The code matched and is now consumed.
    Ok,
    /// The code didn't match; `remaining` attempts are left (0: the next
    /// check is [`CodeCheck::Exhausted`]).
    Wrong {
        remaining: u32,
    },
    /// Every attempt is used up; only a new code helps.
    Exhausted,
    Expired,
    /// No usable code for this flow and purpose (never sent, replaced, or
    /// already used).
    NotFound,
}

#[derive(sqlx::FromRow)]
struct CodeRow {
    #[sqlx(try_from = "Text")]
    id: CodeId,
    code_hash: Vec<u8>,
    attempts: i32,
    max_attempts: i32,
    expires_at: OffsetDateTime,
}

#[allow(
    clippy::unused_self,
    reason = "writes run on the caller's executor; they are Store methods for one namespace"
)]
impl Store {
    /// Stores a code for an active flow of this issuer, deleting the flow's
    /// unused code for the same purpose in the same transaction. False (and
    /// nothing changed) when the flow is consumed, expired or unknown.
    pub async fn create_code<'a>(
        &self,
        db: impl Acquire<'a, Database = Postgres>,
        issuer: Issuer,
        new: &NewCode,
        now: OffsetDateTime,
    ) -> Result<bool> {
        let mut tx = db.begin().await?;
        sqlx::query("delete from codes where flow_id = $1 and purpose = $2 and issuer = $3 and consumed_at is null")
            .bind(new.flow_id.as_str())
            .bind(&new.purpose)
            .bind(issuer.as_str())
            .execute(&mut *tx)
            .await?;
        let done = sqlx::query(
            "insert into codes (id, issuer, flow_id, purpose, code_hash, max_attempts, created_at, expires_at)
             select $1, $2, f.id, $4, $5, $6, $7, $8 from flows f
             where f.id = $3 and f.issuer = $2 and f.consumed_at is null and f.expires_at > $7",
        )
        .bind(new.id.as_str())
        .bind(issuer.as_str())
        .bind(new.flow_id.as_str())
        .bind(&new.purpose)
        .bind(&new.code_hash)
        .bind(new.max_attempts)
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

    /// True when the flow has a usable code for `purpose`: not consumed, not
    /// expired, attempts left.
    pub async fn has_usable_code(
        &self,
        issuer: Issuer,
        flow_id: &FlowId,
        purpose: &str,
        now: OffsetDateTime,
    ) -> Result<bool> {
        let found: Option<i32> = sqlx::query_scalar(
            "select 1 from codes
             where flow_id = $1 and purpose = $2 and issuer = $3 and consumed_at is null
                 and expires_at > $4 and attempts < max_attempts",
        )
        .bind(flow_id.as_str())
        .bind(purpose)
        .bind(issuer.as_str())
        .bind(now)
        .fetch_optional(&self.pool)
        .await?;
        Ok(found.is_some())
    }

    /// Checks a candidate code (its `CodeHasher` hash) against the flow's usable code
    /// for `purpose`. The code row is locked for the check, the attempt is
    /// counted before the comparison, and a match consumes the code, so a
    /// code succeeds at most once and concurrent checks can't exceed the
    /// attempt limit.
    pub async fn check_code<'a>(
        &self,
        db: impl Acquire<'a, Database = Postgres>,
        issuer: Issuer,
        flow_id: &FlowId,
        purpose: &str,
        candidate_hash: &[u8],
        now: OffsetDateTime,
    ) -> Result<CodeCheck> {
        let mut tx = db.begin().await?;
        let code = sqlx::query_as::<_, CodeRow>(
            "select id, code_hash, attempts, max_attempts, expires_at from codes
             where flow_id = $1 and purpose = $2 and issuer = $3 and consumed_at is null
             for update",
        )
        .bind(flow_id.as_str())
        .bind(purpose)
        .bind(issuer.as_str())
        .fetch_optional(&mut *tx)
        .await?;
        let Some(code) = code else {
            return Ok(CodeCheck::NotFound);
        };
        if code.expires_at <= now {
            return Ok(CodeCheck::Expired);
        }
        if code.attempts >= code.max_attempts {
            return Ok(CodeCheck::Exhausted);
        }

        sqlx::query("update codes set attempts = attempts + 1 where id = $1 and issuer = $2")
            .bind(code.id.as_str())
            .bind(issuer.as_str())
            .execute(&mut *tx)
            .await?;
        let outcome = if constant_time_eq(&code.code_hash, candidate_hash) {
            sqlx::query("update codes set consumed_at = $3 where id = $1 and issuer = $2")
                .bind(code.id.as_str())
                .bind(issuer.as_str())
                .bind(now)
                .execute(&mut *tx)
                .await?;
            CodeCheck::Ok
        } else {
            let remaining = code
                .max_attempts
                .saturating_sub(code.attempts)
                .saturating_sub(1);
            CodeCheck::Wrong {
                remaining: u32::try_from(remaining).unwrap_or(0),
            }
        };
        tx.commit().await?;
        Ok(outcome)
    }
}
