//! Appending to the security log (`audit_events`), with the request's IP and
//! user agent. Event data never holds a secret: no token, code, password or
//! hash.
//!
//! Kinds the account page shows (`weldid_ui::SecurityEvent`): `sign_in`,
//! `sign_in_failed`, `sign_out`, `password_changed`, `password_reset`,
//! `email_changed`, `email_verified`, `session_revoked`, `sessions_revoked`,
//! `profile_updated`, `account_created`, `locked_out`. Other kinds
//! (`code_issued`, …) are evidence for operators; the account page should
//! leave them out.

use serde_json::Value;
use time::OffsetDateTime;
use weldid_core::Issuer;
use weldid_core::ids::{SessionId, UserId};
use weldid_store::audit::NewAuditEvent;

use crate::error::AppError;
use crate::render::RequestCtx;
use crate::state::AppState;

/// An audit event being built.
#[derive(Debug, Clone)]
pub struct Audit {
    event: NewAuditEvent,
}

impl Audit {
    /// An event of `kind` at `now`, with the request's IP and user agent.
    pub fn new(kind: &str, now: OffsetDateTime, request: Option<&RequestCtx>) -> Audit {
        Audit {
            event: NewAuditEvent {
                at: now,
                kind: kind.to_owned(),
                user_id: None,
                session_id: None,
                client_id: None,
                ip: request.and_then(|r| r.ip).map(|ip| ip.to_string()),
                user_agent: request.and_then(|r| r.user_agent.clone()),
                data: Value::Object(serde_json::Map::new()),
            },
        }
    }

    #[must_use]
    pub fn user(mut self, user_id: &UserId) -> Audit {
        self.event.user_id = Some(user_id.clone());
        self
    }

    #[must_use]
    pub fn session(mut self, session_id: &SessionId) -> Audit {
        self.event.session_id = Some(session_id.clone());
        self
    }

    #[must_use]
    pub fn client(mut self, client_id: &str) -> Audit {
        self.event.client_id = Some(client_id.to_owned());
        self
    }

    /// Extra details; never a secret.
    #[must_use]
    pub fn data(mut self, data: Value) -> Audit {
        self.event.data = data;
        self
    }

    /// The event, for `Store::append_audit_event` inside a transaction.
    pub fn into_event(self) -> NewAuditEvent {
        self.event
    }

    /// Appends the event on its own (outside a transaction).
    pub async fn record(self, state: &AppState, issuer: Issuer) -> Result<i64, AppError> {
        Ok(state
            .store
            .append_audit_event(state.store.pool(), issuer, &self.event)
            .await?)
    }
}
