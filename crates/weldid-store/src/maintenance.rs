//! Purging: what a background job deletes. Unlike the other writes these run
//! on the store's own pool; nothing combines with them.

use time::{Duration, OffsetDateTime};
use weldid_core::Issuer;

use crate::{Result, Store};

/// How long a dead signed-in session or refresh token (expired, revoked or
/// rotated) is kept: rotated tokens stay long enough for a replay to be
/// recognised as reuse, sessions for the account page's history. A refresh
/// token that a retry after a lost reply superseded stays until its family's
/// absolute expiry: using it is the sign that the retry was a thief's.
pub const DEAD_ROW_RETENTION: Duration = Duration::days(7);

/// How long a used authorization code is kept, so a replay is recognised
/// (and revokes what the code issued) instead of looking unknown.
pub const USED_AUTHORIZATION_CODE_RETENTION: Duration = Duration::days(1);

/// How long the admin event feed keeps an event: a consumer that is down
/// longer than this resyncs from the admin API.
pub const OUTBOX_RETENTION: Duration = Duration::days(30);

/// How long the security log keeps an event: a year of sign-ins and changes
/// for investigations and the account page, and no longer (it holds IP
/// addresses and user agents).
pub const AUDIT_RETENTION: Duration = Duration::days(365);

/// Rows [`Store::purge_expired`] deleted, per table.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PurgeReport {
    pub auth_requests: u64,
    pub flows: u64,
    pub codes: u64,
    pub authorization_codes: u64,
    pub client_assertions: u64,
    pub refresh_tokens: u64,
    pub sessions: u64,
}

impl Store {
    /// Deletes what can no longer be used: expired auth requests, flows,
    /// codes and assertion ids; unused expired authorization codes (used
    /// ones after [`USED_AUTHORIZATION_CODE_RETENTION`]); anonymous
    /// sessions once expired or revoked; signed-in sessions and refresh
    /// tokens [`DEAD_ROW_RETENTION`] after they died. A purged session's
    /// remaining refresh tokens are revoked first, so none outlives it.
    ///
    /// An expired (not revoked) session is not dead while a live refresh
    /// token (neither rotated nor revoked, before both its expiries) of a
    /// client in `kept_by` was issued in it: those clients' tokens outlive
    /// their session's expiry (`Config::session_keeping_clients`), and the
    /// session goes [`DEAD_ROW_RETENTION`] after its last such token died.
    pub async fn purge_expired(
        &self,
        issuer: Issuer,
        now: OffsetDateTime,
        kept_by: &[&str],
    ) -> Result<PurgeReport> {
        let issuer = issuer.as_str();
        let dead_before = now - DEAD_ROW_RETENTION;
        let used_code_before = now - USED_AUTHORIZATION_CODE_RETENTION;

        let auth_requests =
            sqlx::query("delete from auth_requests where issuer = $1 and expires_at <= $2")
                .bind(issuer)
                .bind(now)
                .execute(&self.pool)
                .await?
                .rows_affected();
        let flows = sqlx::query("delete from flows where issuer = $1 and expires_at <= $2")
            .bind(issuer)
            .bind(now)
            .execute(&self.pool)
            .await?
            .rows_affected();
        let codes = sqlx::query("delete from codes where issuer = $1 and expires_at <= $2")
            .bind(issuer)
            .bind(now)
            .execute(&self.pool)
            .await?
            .rows_affected();
        let authorization_codes = sqlx::query(
            "delete from authorization_codes where issuer = $1
                 and ((consumed_at is null and expires_at <= $2) or expires_at <= $3)",
        )
        .bind(issuer)
        .bind(now)
        .bind(used_code_before)
        .execute(&self.pool)
        .await?
        .rows_affected();
        let client_assertions =
            sqlx::query("delete from client_assertions where issuer = $1 and expires_at <= $2")
                .bind(issuer)
                .bind(now)
                .execute(&self.pool)
                .await?
                .rows_affected();
        let refresh_tokens = sqlx::query(
            "delete from refresh_tokens where issuer = $1
                 and (expires_at <= $2 or (superseded_at is null
                     and (idle_expires_at <= $2 or revoked_at <= $2 or rotated_at <= $2)))",
        )
        .bind(issuer)
        .bind(dead_before)
        .execute(&self.pool)
        .await?
        .rows_affected();

        // Sessions last: deleting one cascades to its auth requests, flows
        // and authorization codes, and detaches its refresh tokens. The two
        // statements share one condition and one transaction. "Kept" is the
        // condition of `list_signed_in_sessions_for_user`.
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "update refresh_tokens set revoked_at = $2
             where issuer = $1 and revoked_at is null and session_id in (
                 select s.id from sessions s where s.issuer = $1 and (
                     (s.user_id is null and (s.revoked_at is not null or s.idle_expires_at <= $2 or s.absolute_expires_at <= $2))
                     or s.revoked_at <= $3
                     or ((s.idle_expires_at <= $3 or s.absolute_expires_at <= $3)
                         and not exists (select 1 from refresh_tokens kept
                             where kept.session_id = s.id and kept.issuer = s.issuer and kept.client_id = any($4)
                                 and kept.revoked_at is null and kept.rotated_at is null
                                 and kept.expires_at > $2 and kept.idle_expires_at > $2))))",
        )
        .bind(issuer)
        .bind(now)
        .bind(dead_before)
        .bind(kept_by)
        .execute(&mut *tx)
        .await?;
        let sessions = sqlx::query(
            "delete from sessions s where s.issuer = $1 and (
                 (s.user_id is null and (s.revoked_at is not null or s.idle_expires_at <= $2 or s.absolute_expires_at <= $2))
                 or s.revoked_at <= $3
                 or ((s.idle_expires_at <= $3 or s.absolute_expires_at <= $3)
                     and not exists (select 1 from refresh_tokens kept
                         where kept.session_id = s.id and kept.issuer = s.issuer and kept.client_id = any($4)
                             and kept.revoked_at is null and kept.rotated_at is null
                             and kept.expires_at > $2 and kept.idle_expires_at > $2)))",
        )
        .bind(issuer)
        .bind(now)
        .bind(dead_before)
        .bind(kept_by)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        tx.commit().await?;
        Ok(PurgeReport {
            auth_requests,
            flows,
            codes,
            authorization_codes,
            client_assertions,
            refresh_tokens,
            sessions,
        })
    }

    /// Audit retention: deletes the issuer's audit events from before
    /// `older_than`. The only path the append-only trigger lets through.
    pub async fn purge_audit_events(
        &self,
        issuer: Issuer,
        older_than: OffsetDateTime,
    ) -> Result<u64> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("select set_config('weldid.audit_retention', 'on', true)")
            .execute(&mut *tx)
            .await?;
        let deleted = sqlx::query("delete from audit_events where issuer = $1 and at < $2")
            .bind(issuer.as_str())
            .bind(older_than)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        tx.commit().await?;
        Ok(deleted)
    }

    /// Outbox retention: deletes the issuer's admin feed events from before
    /// `older_than` ([`OUTBOX_RETENTION`] ago in the job). A reader that
    /// fell further behind than that has to resync from the admin API.
    pub async fn purge_outbox_events(
        &self,
        issuer: Issuer,
        older_than: OffsetDateTime,
    ) -> Result<u64> {
        let deleted = sqlx::query("delete from outbox_events where issuer = $1 and at < $2")
            .bind(issuer.as_str())
            .bind(older_than)
            .execute(&self.pool)
            .await?
            .rows_affected();
        Ok(deleted)
    }
}
