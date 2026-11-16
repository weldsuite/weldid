//! `outbox_events`: the admin event feed (`GET /admin/v1/events`). Kinds:
//! `user.created`, `user.updated`, `user.email_changed`, `user.deleted`,
//! `session.revoked`.
//!
//! Append the event in the same transaction as the change it reports. The
//! id is assigned under a lock held until that transaction ends (see the
//! migration), so ids become visible in increasing order and a reader
//! paging with `after` never skips one; append it last, to hold the lock
//! briefly.

use serde_json::Value;
use sqlx::PgExecutor;
use time::OffsetDateTime;
use weldid_core::Issuer;
use weldid_core::ids::UserId;

use crate::row::{OptText, Text};
use crate::{Result, Store};

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct OutboxEvent {
    pub id: i64,
    pub at: OffsetDateTime,
    #[sqlx(try_from = "Text")]
    pub issuer: Issuer,
    pub kind: String,
    #[sqlx(try_from = "OptText")]
    pub user_id: Option<UserId>,
    pub data: Value,
}

#[derive(Debug, Clone)]
pub struct NewOutboxEvent {
    pub at: OffsetDateTime,
    pub kind: String,
    pub user_id: Option<UserId>,
    pub data: Value,
}

#[allow(
    clippy::unused_self,
    reason = "writes run on the caller's executor; they are Store methods for one namespace"
)]
impl Store {
    /// Appends an event; returns its id.
    pub async fn append_outbox_event<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        event: &NewOutboxEvent,
    ) -> Result<i64> {
        let id = sqlx::query_scalar(
            "insert into outbox_events (at, issuer, kind, user_id, data) values ($1, $2, $3, $4, $5)
             returning id",
        )
        .bind(event.at)
        .bind(issuer.as_str())
        .bind(&event.kind)
        .bind(event.user_id.as_ref().map(UserId::as_str))
        .bind(&event.data)
        .fetch_one(ex)
        .await?;
        Ok(id)
    }

    /// Up to `limit` events with an id above `after_id`, oldest first.
    pub async fn list_outbox_events_after(
        &self,
        issuer: Issuer,
        after_id: i64,
        limit: i64,
    ) -> Result<Vec<OutboxEvent>> {
        let events = sqlx::query_as::<_, OutboxEvent>(
            "select * from outbox_events where issuer = $1 and id > $2 order by id limit $3",
        )
        .bind(issuer.as_str())
        .bind(after_id)
        .bind(limit.max(0))
        .fetch_all(&self.pool)
        .await?;
        Ok(events)
    }
}
