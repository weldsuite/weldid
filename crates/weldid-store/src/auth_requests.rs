//! `auth_requests`: a validated `/oauth/authorize` request, waiting for the
//! browser's session to sign in. Bound to the session it was made in; the
//! caller compares [`AuthRequest::session_id`] with the caller's session.
//!
//! A request for a resource (RFC 8707) may also wait for its tenant
//! (ARCHITECTURE.md, "Tenant selection"): a one-time challenge, of which
//! only the SHA-256 is stored ([`Store::set_tenant_challenge`]), lets the
//! relying party read the request
//! ([`Store::find_auth_request_by_tenant_challenge`]) and record a decision
//! once ([`Store::decide_tenant_challenge`]).

use sqlx::PgExecutor;
use time::OffsetDateTime;
use weldid_core::Issuer;
use weldid_core::ids::{AuthRequestId, SessionId, UserId};

use crate::row::{OptText, Text};
use crate::{Result, Store};

/// What the relying party decided about the tenant of an auth request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TenantDecision {
    /// The grant is for this tenant (opaque: 1 to 64 of `[A-Za-z0-9_-]`).
    Allow(String),
    /// The person chose none: the request ends with `access_denied`.
    Deny,
}

impl TenantDecision {
    /// The value of `tenant_decision`.
    pub fn as_str(&self) -> &'static str {
        match self {
            TenantDecision::Allow(_) => "allow",
            TenantDecision::Deny => "deny",
        }
    }

    /// The tenant of an `allow`.
    pub fn tenant_ref(&self) -> Option<&str> {
        match self {
            TenantDecision::Allow(tenant_ref) => Some(tenant_ref),
            TenantDecision::Deny => None,
        }
    }
}

/// A stored authorization request. `tenant_challenge_hash` is left out: it
/// is only ever compared in SQL.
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
    /// The RFC 8707 resource the request was accepted for, as sent.
    pub resource: Option<String>,
    /// Until when the current tenant challenge works (`None`: there is
    /// none).
    pub tenant_challenge_expires_at: Option<OffsetDateTime>,
    /// The user the last tenant challenge was made for.
    #[sqlx(try_from = "OptText")]
    pub tenant_user_id: Option<UserId>,
    /// `allow` or `deny` once decided: read it through
    /// [`AuthRequest::tenant_decision`].
    #[sqlx(rename = "tenant_decision")]
    pub tenant_decision_value: Option<String>,
    pub tenant_ref: Option<String>,
    pub tenant_decided_at: Option<OffsetDateTime>,
}

impl AuthRequest {
    /// The decision the relying party recorded about the tenant, if any.
    pub fn tenant_decision(&self) -> Option<TenantDecision> {
        match (self.tenant_decision_value.as_deref(), &self.tenant_ref) {
            (Some("allow"), Some(tenant_ref)) => Some(TenantDecision::Allow(tenant_ref.clone())),
            (Some("deny"), _) => Some(TenantDecision::Deny),
            _ => None,
        }
    }

    /// The tenant chosen for `user_id`: an `allow` recorded with a
    /// challenge made for that same user. `None` for anyone else (the
    /// browser's session may belong to another user by now), a denial, or
    /// no decision.
    pub fn tenant_chosen_by(&self, user_id: &UserId) -> Option<&str> {
        match (self.tenant_decision_value.as_deref(), &self.tenant_user_id) {
            (Some("allow"), Some(chosen_for)) if chosen_for == user_id => {
                self.tenant_ref.as_deref()
            }
            _ => None,
        }
    }

    /// The relying party recorded that no tenant was chosen.
    pub fn tenant_denied(&self) -> bool {
        self.tenant_decision_value.as_deref() == Some("deny")
    }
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
    /// RFC 8707, as accepted by the authorize endpoint.
    pub resource: Option<String>,
    pub expires_at: OffsetDateTime,
}

/// A new tenant challenge ([`Store::set_tenant_challenge`]).
#[derive(Debug, Clone, Copy)]
pub struct NewTenantChallenge<'a> {
    /// SHA-256 of the value the browser carries (never the value).
    pub hash: &'a [u8],
    /// The session's user, for whom the tenant is chosen.
    pub user_id: &'a UserId,
    /// Capped at the auth request's own expiry by the store.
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
                 created_at, expires_at, resource)
             values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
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
        .bind(new.resource.as_deref())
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
        Ok(self
            .complete_auth_request(ex, issuer, id, session_id, now)
            .await?
            .is_some())
    }

    /// As [`Store::mark_auth_request_completed`], returning the request as
    /// it was completed: what it holds at that moment (its tenant decision)
    /// is what the caller may act on.
    pub async fn complete_auth_request<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        id: &AuthRequestId,
        session_id: &SessionId,
        now: OffsetDateTime,
    ) -> Result<Option<AuthRequest>> {
        let done = sqlx::query_as::<_, AuthRequest>(
            "update auth_requests set completed_at = $4
             where id = $1 and issuer = $2 and session_id = $3 and completed_at is null and expires_at > $4
             returning *",
        )
        .bind(id.as_str())
        .bind(issuer.as_str())
        .bind(session_id.as_str())
        .bind(now)
        .fetch_optional(ex)
        .await?;
        Ok(done)
    }

    /// Whether `session_id` has a pending request that asks to choose an
    /// account (`prompt` has `select_account`).
    pub async fn is_choosing_account(
        &self,
        issuer: Issuer,
        session_id: &SessionId,
        now: OffsetDateTime,
    ) -> Result<bool> {
        let choosing = sqlx::query_scalar::<_, bool>(
            "select exists (select 1 from auth_requests
                 where issuer = $1 and session_id = $2 and completed_at is null and expires_at > $3
                     and 'select_account' = any (string_to_array(prompt, ' ')))",
        )
        .bind(issuer.as_str())
        .bind(session_id.as_str())
        .bind(now)
        .fetch_one(&self.pool)
        .await?;
        Ok(choosing)
    }

    /// Moves the pending requests of session `from` to session `to`, both of
    /// this issuer. Used when a browser signs in as another user or switches to
    /// another of its accounts: the sign-in it was in the middle of belongs
    /// to the session it uses from then on (the same browser). Returns how many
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

    /// Gives a pending request of `session_id` a new tenant challenge for
    /// `challenge.user_id`, replacing any earlier one and any decision: the
    /// expiry is the earlier of `challenge.expires_at` and the request's
    /// own. `false` when the request is no longer pending or not the
    /// session's.
    pub async fn set_tenant_challenge<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        id: &AuthRequestId,
        session_id: &SessionId,
        challenge: NewTenantChallenge<'_>,
        now: OffsetDateTime,
    ) -> Result<bool> {
        let done = sqlx::query(
            "update auth_requests set tenant_challenge_hash = $4,
                 tenant_challenge_expires_at = least($5, expires_at), tenant_user_id = $6,
                 tenant_decision = null, tenant_ref = null, tenant_decided_at = null
             where id = $1 and issuer = $2 and session_id = $3 and completed_at is null and expires_at > $7",
        )
        .bind(id.as_str())
        .bind(issuer.as_str())
        .bind(session_id.as_str())
        .bind(challenge.hash)
        .bind(challenge.expires_at)
        .bind(challenge.user_id.as_str())
        .bind(now)
        .execute(ex)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// The request a live tenant challenge belongs to: found by the
    /// challenge's SHA-256, the challenge not expired and not decided yet,
    /// the request pending, and its session still active and still the
    /// user's the challenge was made for. `None` for anything else, never
    /// telling which.
    pub async fn find_auth_request_by_tenant_challenge(
        &self,
        issuer: Issuer,
        challenge_hash: &[u8],
        now: OffsetDateTime,
    ) -> Result<Option<AuthRequest>> {
        let request = sqlx::query_as::<_, AuthRequest>(
            "select ar.* from auth_requests ar
             where ar.tenant_challenge_hash = $1 and ar.issuer = $2
                 and ar.tenant_challenge_expires_at > $3 and ar.tenant_decision is null
                 and ar.completed_at is null and ar.expires_at > $3
                 and exists (select 1 from sessions s
                     where s.id = ar.session_id and s.issuer = ar.issuer and s.user_id = ar.tenant_user_id
                         and s.revoked_at is null and s.idle_expires_at > $3 and s.absolute_expires_at > $3)",
        )
        .bind(challenge_hash)
        .bind(issuer.as_str())
        .bind(now)
        .fetch_optional(&self.pool)
        .await?;
        Ok(request)
    }

    /// Records `decision` with the live challenge whose SHA-256 is
    /// `challenge_hash` (the same conditions as
    /// [`Store::find_auth_request_by_tenant_challenge`]), once: the
    /// challenge is cleared in the same statement, so of two concurrent
    /// calls exactly one gets the request back.
    pub async fn decide_tenant_challenge<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        challenge_hash: &[u8],
        decision: &TenantDecision,
        now: OffsetDateTime,
    ) -> Result<Option<AuthRequest>> {
        let request = sqlx::query_as::<_, AuthRequest>(
            "update auth_requests ar set tenant_challenge_hash = null, tenant_challenge_expires_at = null,
                 tenant_decision = $3, tenant_ref = $4, tenant_decided_at = $5
             where ar.tenant_challenge_hash = $1 and ar.issuer = $2
                 and ar.tenant_challenge_expires_at > $5 and ar.tenant_decision is null
                 and ar.completed_at is null and ar.expires_at > $5
                 and exists (select 1 from sessions s
                     where s.id = ar.session_id and s.issuer = ar.issuer and s.user_id = ar.tenant_user_id
                         and s.revoked_at is null and s.idle_expires_at > $5 and s.absolute_expires_at > $5)
             returning ar.*",
        )
        .bind(challenge_hash)
        .bind(issuer.as_str())
        .bind(decision.as_str())
        .bind(decision.tenant_ref())
        .bind(now)
        .fetch_optional(ex)
        .await?;
        Ok(request)
    }
}
