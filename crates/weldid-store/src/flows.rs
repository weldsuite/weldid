//! `flows`: one multi-step browser task (sign in, sign up, reset password,
//! verify or change email) bound to one session. See ARCHITECTURE.md
//! ("Flows"). Every lookup and write names the session, so a flow id taken
//! to another browser is useless there.

use serde_json::Value;
use sqlx::PgExecutor;
use time::OffsetDateTime;
use weldid_core::Issuer;
use weldid_core::ids::{AuthRequestId, FlowId, SessionId, UserId};

use crate::row::{OptText, Text, UnknownValue};
use crate::{Result, Store};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowKind {
    SignIn,
    SignUp,
    ResetPassword,
    VerifyEmail,
    ChangeEmail,
}

impl FlowKind {
    pub fn as_str(self) -> &'static str {
        match self {
            FlowKind::SignIn => "sign_in",
            FlowKind::SignUp => "sign_up",
            FlowKind::ResetPassword => "reset_password",
            FlowKind::VerifyEmail => "verify_email",
            FlowKind::ChangeEmail => "change_email",
        }
    }
}

impl TryFrom<Text> for FlowKind {
    type Error = UnknownValue;

    fn try_from(value: Text) -> Result<Self, Self::Error> {
        match value.as_str() {
            "sign_in" => Ok(FlowKind::SignIn),
            "sign_up" => Ok(FlowKind::SignUp),
            "reset_password" => Ok(FlowKind::ResetPassword),
            "verify_email" => Ok(FlowKind::VerifyEmail),
            "change_email" => Ok(FlowKind::ChangeEmail),
            _ => Err(UnknownValue),
        }
    }
}

#[derive(Clone, sqlx::FromRow)]
pub struct Flow {
    #[sqlx(try_from = "Text")]
    pub id: FlowId,
    #[sqlx(try_from = "Text")]
    pub issuer: Issuer,
    #[sqlx(try_from = "Text")]
    pub session_id: SessionId,
    #[sqlx(try_from = "Text")]
    pub kind: FlowKind,
    #[sqlx(try_from = "OptText")]
    pub auth_request_id: Option<AuthRequestId>,
    pub email_normalized: Option<String>,
    #[sqlx(try_from = "OptText")]
    pub user_id: Option<UserId>,
    /// Step state. May hold sensitive values (a pending password hash), so
    /// `Debug` leaves it out.
    pub data: Value,
    pub created_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
    pub consumed_at: Option<OffsetDateTime>,
}

impl std::fmt::Debug for Flow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Flow")
            .field("id", &self.id)
            .field("issuer", &self.issuer)
            .field("session_id", &self.session_id)
            .field("kind", &self.kind)
            .field("auth_request_id", &self.auth_request_id)
            .field("user_id", &self.user_id)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .field("consumed_at", &self.consumed_at)
            .finish_non_exhaustive()
    }
}

pub struct NewFlow {
    pub id: FlowId,
    pub session_id: SessionId,
    pub kind: FlowKind,
    pub auth_request_id: Option<AuthRequestId>,
    pub email_normalized: Option<String>,
    pub user_id: Option<UserId>,
    /// A JSON object.
    pub data: Value,
    pub expires_at: OffsetDateTime,
}

#[allow(
    clippy::unused_self,
    reason = "writes run on the caller's executor; they are Store methods for one namespace"
)]
impl Store {
    pub async fn create_flow<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        new: &NewFlow,
        now: OffsetDateTime,
    ) -> Result<Flow> {
        let flow = sqlx::query_as::<_, Flow>(
            "insert into flows (id, issuer, session_id, kind, auth_request_id, email_normalized, user_id,
                 data, created_at, expires_at)
             values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
             returning *",
        )
        .bind(new.id.as_str())
        .bind(issuer.as_str())
        .bind(new.session_id.as_str())
        .bind(new.kind.as_str())
        .bind(new.auth_request_id.as_ref().map(AuthRequestId::as_str))
        .bind(new.email_normalized.as_deref())
        .bind(new.user_id.as_ref().map(UserId::as_str))
        .bind(&new.data)
        .bind(now)
        .bind(new.expires_at)
        .fetch_one(ex)
        .await?;
        Ok(flow)
    }

    /// The flow, if it belongs to `session_id`, isn't expired and isn't
    /// consumed. Anything else is `None`, with no hint which.
    pub async fn find_active_flow(
        &self,
        issuer: Issuer,
        id: &FlowId,
        session_id: &SessionId,
        now: OffsetDateTime,
    ) -> Result<Option<Flow>> {
        let flow = sqlx::query_as::<_, Flow>(
            "select * from flows
             where id = $1 and issuer = $2 and session_id = $3 and consumed_at is null and expires_at > $4",
        )
        .bind(id.as_str())
        .bind(issuer.as_str())
        .bind(session_id.as_str())
        .bind(now)
        .fetch_optional(&self.pool)
        .await?;
        Ok(flow)
    }

    /// The newest active flow of `kind` of `session_id` (and of `user_id`,
    /// when given): a page that starts a flow on GET reuses it instead of
    /// starting (and emailing) another one on every reload.
    pub async fn find_latest_active_flow(
        &self,
        issuer: Issuer,
        session_id: &SessionId,
        kind: FlowKind,
        user_id: Option<&UserId>,
        now: OffsetDateTime,
    ) -> Result<Option<Flow>> {
        let flow = sqlx::query_as::<_, Flow>(
            "select * from flows
             where issuer = $1 and session_id = $2 and kind = $3
                 and ($4::text is null or user_id = $4)
                 and consumed_at is null and expires_at > $5
             order by created_at desc, id desc
             limit 1",
        )
        .bind(issuer.as_str())
        .bind(session_id.as_str())
        .bind(kind.as_str())
        .bind(user_id.map(UserId::as_str))
        .bind(now)
        .fetch_optional(&self.pool)
        .await?;
        Ok(flow)
    }

    /// Replaces the step state of an active flow of `session_id`.
    pub async fn update_flow_data<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        id: &FlowId,
        session_id: &SessionId,
        data: &Value,
        now: OffsetDateTime,
    ) -> Result<bool> {
        let done = sqlx::query(
            "update flows set data = $5
             where id = $1 and issuer = $2 and session_id = $3 and consumed_at is null and expires_at > $4",
        )
        .bind(id.as_str())
        .bind(issuer.as_str())
        .bind(session_id.as_str())
        .bind(now)
        .bind(data)
        .execute(ex)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// Ends an active flow of `session_id`, once: of two concurrent calls
    /// exactly one gets `true`.
    pub async fn consume_flow<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        id: &FlowId,
        session_id: &SessionId,
        now: OffsetDateTime,
    ) -> Result<bool> {
        let done = sqlx::query(
            "update flows set consumed_at = $4
             where id = $1 and issuer = $2 and session_id = $3 and consumed_at is null and expires_at > $4",
        )
        .bind(id.as_str())
        .bind(issuer.as_str())
        .bind(session_id.as_str())
        .bind(now)
        .execute(ex)
        .await?;
        Ok(done.rows_affected() == 1)
    }
}
