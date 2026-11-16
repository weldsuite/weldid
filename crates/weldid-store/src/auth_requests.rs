//! `auth_requests`: a validated `/oauth/authorize` request, waiting for the
//! browser's session to sign in. Bound to the session it was made in; the
//! caller compares [`AuthRequest::session_id`] with the caller's session.

use sqlx::PgExecutor;
use time::OffsetDateTime;
use weldid_core::Issuer;
use weldid_core::ids::{AuthRequestId, SessionId};

use crate::row::Text;
use crate::{Result, Store};

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AuthRequest {
    #[sqlx(try_from = "Text")]
    pub id: AuthRequestId,
    #[sqlx(try_from = "Text")]
    pub issuer: Issuer,
    #[sqlx(try_from = "Text")]
    pub session_id: SessionId,
    pub client_id: String,
    pub redirect_uri: String,
    pub scope: String,
    pub state: Option<String>,
    pub nonce: Option<String>,
    /// PKCE S256 challenge.
    pub code_challenge: String,
    pub prompt: Option<String>,
    pub max_age: Option<i32>,
    pub login_hint: Option<String>,
    pub ui_locales: Option<String>,
    pub acr_values: Option<String>,
    pub created_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
    pub completed_at: Option<OffsetDateTime>,
}

#[derive(Debug, Clone)]
pub struct NewAuthRequest {
    pub id: AuthRequestId,
    pub session_id: SessionId,
    pub client_id: String,
    pub redirect_uri: String,
    pub scope: String,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: String,
    pub prompt: Option<String>,
    pub max_age: Option<i32>,
    pub login_hint: Option<String>,
    pub ui_locales: Option<String>,
    pub acr_values: Option<String>,
    pub expires_at: OffsetDateTime,
}

#[allow(
    clippy::unused_self,
    reason = "writes run on the caller's executor; they are Store methods for one namespace"
)]
impl Store {
    pub async fn create_auth_request<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        new: &NewAuthRequest,
        now: OffsetDateTime,
    ) -> Result<AuthRequest> {
        let request = sqlx::query_as::<_, AuthRequest>(
            "insert into auth_requests (id, issuer, session_id, client_id, redirect_uri, scope, state,
                 nonce, code_challenge, prompt, max_age, login_hint, ui_locales, acr_values,
                 created_at, expires_at)
             values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
             returning *",
        )
        .bind(new.id.as_str())
        .bind(issuer.as_str())
        .bind(new.session_id.as_str())
        .bind(&new.client_id)
        .bind(&new.redirect_uri)
        .bind(&new.scope)
        .bind(new.state.as_deref())
        .bind(new.nonce.as_deref())
        .bind(&new.code_challenge)
        .bind(new.prompt.as_deref())
        .bind(new.max_age)
        .bind(new.login_hint.as_deref())
        .bind(new.ui_locales.as_deref())
        .bind(new.acr_values.as_deref())
        .bind(now)
        .bind(new.expires_at)
        .fetch_one(ex)
        .await?;
        Ok(request)
    }

    /// A pending request: not completed and not expired. The caller checks
    /// that its `session_id` is the caller's session.
    pub async fn find_auth_request(
        &self,
        issuer: Issuer,
        id: &AuthRequestId,
        now: OffsetDateTime,
    ) -> Result<Option<AuthRequest>> {
        let request = sqlx::query_as::<_, AuthRequest>(
            "select * from auth_requests
             where id = $1 and issuer = $2 and completed_at is null and expires_at > $3",
        )
        .bind(id.as_str())
        .bind(issuer.as_str())
        .bind(now)
        .fetch_optional(&self.pool)
        .await?;
        Ok(request)
    }

    /// Completes a pending request of `session_id`, once: of two concurrent
    /// calls exactly one gets `true`.
    pub async fn mark_auth_request_completed<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        id: &AuthRequestId,
        session_id: &SessionId,
        now: OffsetDateTime,
    ) -> Result<bool> {
        let done = sqlx::query(
            "update auth_requests set completed_at = $4
             where id = $1 and issuer = $2 and session_id = $3 and completed_at is null and expires_at > $4",
        )
        .bind(id.as_str())
        .bind(issuer.as_str())
        .bind(session_id.as_str())
        .bind(now)
        .execute(ex)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// Moves the pending requests of session `from` to session `to`, both of
    /// this issuer. Used when a browser signs in as another user: its old
    /// session is revoked and replaced, and the sign-in it was in the middle
    /// of belongs to the replacement (the same browser). Returns how many
    /// moved.
    pub async fn move_pending_auth_requests<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        from: &SessionId,
        to: &SessionId,
        now: OffsetDateTime,
    ) -> Result<u64> {
        let done = sqlx::query(
            "update auth_requests set session_id = $4
             where issuer = $1 and session_id = $2 and completed_at is null and expires_at > $3
                 and exists (select 1 from sessions s where s.id = $4 and s.issuer = $1)",
        )
        .bind(issuer.as_str())
        .bind(from.as_str())
        .bind(now)
        .bind(to.as_str())
        .execute(ex)
        .await?;
        Ok(done.rows_affected())
    }
}
