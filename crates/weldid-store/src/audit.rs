//! `audit_events`: the append-only security log (sign-ins, failures,
//! password and email changes, revocations). A trigger refuses UPDATE and
//! TRUNCATE, and DELETE outside [`Store::purge_audit_events`].

use serde_json::Value;
use sqlx::PgExecutor;
use time::OffsetDateTime;
use weldid_core::Issuer;
use weldid_core::ids::{SessionId, UserId};

use crate::row::{OptText, Text};
use crate::{Result, Store};

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AuditEvent {
    pub id: i64,
    pub at: OffsetDateTime,
    #[sqlx(try_from = "Text")]
    pub issuer: Issuer,
    pub kind: String,
    #[sqlx(try_from = "OptText")]
    pub user_id: Option<UserId>,
    #[sqlx(try_from = "OptText")]
    pub session_id: Option<SessionId>,
    pub client_id: Option<String>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub data: Value,
}

#[derive(Debug, Clone)]
pub struct NewAuditEvent {
    pub at: OffsetDateTime,
    pub kind: String,
    pub user_id: Option<UserId>,
    pub session_id: Option<SessionId>,
    pub client_id: Option<String>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    /// Never a secret: no token, code, password or hash.
    pub data: Value,
}

#[allow(
    clippy::unused_self,
    reason = "writes run on the caller's executor; they are Store methods for one namespace"
)]
impl Store {
    /// Appends an event; returns its id.
    pub async fn append_audit_event<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        event: &NewAuditEvent,
    ) -> Result<i64> {
        let id = sqlx::query_scalar(
            "insert into audit_events (at, issuer, kind, user_id, session_id, client_id, ip, user_agent, data)
             values ($1, $2, $3, $4, $5, $6, $7, $8, $9)
             returning id",
        )
        .bind(event.at)
        .bind(issuer.as_str())
        .bind(&event.kind)
        .bind(event.user_id.as_ref().map(UserId::as_str))
        .bind(event.session_id.as_ref().map(SessionId::as_str))
        .bind(event.client_id.as_deref())
        .bind(event.ip.as_deref())
        .bind(event.user_agent.as_deref())
        .bind(&event.data)
        .fetch_one(ex)
        .await?;
        Ok(id)
    }

    /// A user's most recent events of the given kinds at or after `since`,
    /// newest first.
    pub async fn list_audit_events_for_user_of_kinds(
        &self,
        issuer: Issuer,
        user_id: &UserId,
        kinds: &[&str],
        since: OffsetDateTime,
        limit: i64,
    ) -> Result<Vec<AuditEvent>> {
        let kinds: Vec<String> = kinds.iter().map(|kind| (*kind).to_owned()).collect();
        let events = sqlx::query_as::<_, AuditEvent>(
            "select * from audit_events
             where issuer = $1 and user_id = $2 and kind = any($3) and at >= $4
             order by at desc, id desc
             limit $5",
        )
        .bind(issuer.as_str())
        .bind(user_id.as_str())
        .bind(&kinds)
        .bind(since)
        .bind(limit.max(0))
        .fetch_all(&self.pool)
        .await?;
        Ok(events)
    }

    /// A user's most recent events, newest first.
    pub async fn list_audit_events_for_user(
        &self,
        issuer: Issuer,
        user_id: &UserId,
        limit: i64,
    ) -> Result<Vec<AuditEvent>> {
        let events = sqlx::query_as::<_, AuditEvent>(
            "select * from audit_events where issuer = $1 and user_id = $2
             order by at desc, id desc
             limit $3",
        )
        .bind(issuer.as_str())
        .bind(user_id.as_str())
        .bind(limit.max(0))
        .fetch_all(&self.pool)
        .await?;
        Ok(events)
    }
}
