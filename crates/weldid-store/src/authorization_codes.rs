//! `authorization_codes`: OAuth authorization codes, keyed by the code's
//! SHA-256. Single use: consuming is one conditional `UPDATE`, so of two
//! concurrent token requests exactly one gets the code. A second use is
//! reported, so the caller can revoke what the first one issued
//! ([`Store::revoke_refresh_tokens_by_authorization_code`]).

use sqlx::{Acquire, PgExecutor, Postgres};
use time::OffsetDateTime;
use weldid_core::Issuer;
use weldid_core::ids::{SessionId, UserId};

use crate::row::Text;
use crate::{Result, Store};

#[derive(Clone, sqlx::FromRow)]
pub struct AuthorizationCode {
    pub code_hash: Vec<u8>,
    #[sqlx(try_from = "Text")]
    pub issuer: Issuer,
    pub client_id: String,
    pub redirect_uri: String,
    #[sqlx(try_from = "Text")]
    pub user_id: UserId,
    #[sqlx(try_from = "Text")]
    pub session_id: SessionId,
    pub scope: String,
    pub nonce: Option<String>,
    /// PKCE S256 challenge.
    pub code_challenge: String,
    pub auth_time: OffsetDateTime,
    #[sqlx(json)]
    pub amr: Vec<String>,
    pub acr: Option<String>,
    pub created_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
    pub consumed_at: Option<OffsetDateTime>,
    /// The tenant chosen in the tenant selection step, for the `tenant`
    /// claim of the grant's access tokens.
    pub tenant_ref: Option<String>,
}

impl std::fmt::Debug for AuthorizationCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthorizationCode")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("user_id", &self.user_id)
            .field("session_id", &self.session_id)
            .field("scope", &self.scope)
            .field("amr", &self.amr)
            .field("acr", &self.acr)
            .field("expires_at", &self.expires_at)
            .field("consumed_at", &self.consumed_at)
            .field("tenant_ref", &self.tenant_ref)
            .finish_non_exhaustive()
    }
}

pub struct NewAuthorizationCode {
    pub code_hash: Vec<u8>,
    pub client_id: String,
    pub redirect_uri: String,
    pub user_id: UserId,
    pub session_id: SessionId,
    pub scope: String,
    pub nonce: Option<String>,
    pub code_challenge: String,
    pub auth_time: OffsetDateTime,
    pub amr: Vec<String>,
    pub acr: Option<String>,
    pub expires_at: OffsetDateTime,
    /// The tenant chosen in the tenant selection step, if the request had one.
    pub tenant_ref: Option<String>,
}

/// The outcome of [`Store::consume_authorization_code`].
#[derive(Debug, Clone)]
pub enum ConsumeResult {
    /// This call consumed the code. The caller still checks the client, the
    /// redirect URI and the PKCE verifier against it.
    Consumed(AuthorizationCode),
    /// The code was used before: a replay. The row says what it was for.
    AlreadyConsumed(AuthorizationCode),
    /// Unknown, another issuer's, or expired before it was used.
    NotFound,
}

#[allow(
    clippy::unused_self,
    reason = "writes run on the caller's executor; they are Store methods for one namespace"
)]
impl Store {
    pub async fn create_authorization_code<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        new: &NewAuthorizationCode,
        now: OffsetDateTime,
    ) -> Result<()> {
        sqlx::query(
            "insert into authorization_codes (code_hash, issuer, client_id, redirect_uri, user_id,
                 session_id, scope, nonce, code_challenge, auth_time, amr, acr, created_at, expires_at,
                 tenant_ref)
             values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)",
        )
        .bind(&new.code_hash)
        .bind(issuer.as_str())
        .bind(&new.client_id)
        .bind(&new.redirect_uri)
        .bind(new.user_id.as_str())
        .bind(new.session_id.as_str())
        .bind(&new.scope)
        .bind(new.nonce.as_deref())
        .bind(&new.code_challenge)
        .bind(new.auth_time)
        .bind(sqlx::types::Json(&new.amr))
        .bind(new.acr.as_deref())
        .bind(now)
        .bind(new.expires_at)
        .bind(new.tenant_ref.as_deref())
        .execute(ex)
        .await?;
        Ok(())
    }

    /// Consumes a code by its hash. The `UPDATE … WHERE consumed_at IS NULL`
    /// is the single-use gate; the follow-up `SELECT` only tells a replay
    /// from an unknown code.
    pub async fn consume_authorization_code<'a>(
        &self,
        db: impl Acquire<'a, Database = Postgres>,
        issuer: Issuer,
        code_hash: &[u8],
        now: OffsetDateTime,
    ) -> Result<ConsumeResult> {
        let mut conn = db.acquire().await?;
        let consumed = sqlx::query_as::<_, AuthorizationCode>(
            "update authorization_codes set consumed_at = $3
             where code_hash = $1 and issuer = $2 and consumed_at is null and expires_at > $3
             returning *",
        )
        .bind(code_hash)
        .bind(issuer.as_str())
        .bind(now)
        .fetch_optional(&mut *conn)
        .await?;
        if let Some(code) = consumed {
            return Ok(ConsumeResult::Consumed(code));
        }
        let used = sqlx::query_as::<_, AuthorizationCode>(
            "select * from authorization_codes
             where code_hash = $1 and issuer = $2 and consumed_at is not null",
        )
        .bind(code_hash)
        .bind(issuer.as_str())
        .fetch_optional(&mut *conn)
        .await?;
        Ok(used.map_or(ConsumeResult::NotFound, ConsumeResult::AlreadyConsumed))
    }

    /// Marks a consumed code as used a second time, at its first replay
    /// (a later replay keeps the first time).
    pub async fn mark_authorization_code_reused<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        code_hash: &[u8],
        now: OffsetDateTime,
    ) -> Result<()> {
        sqlx::query(
            "update authorization_codes set reused_at = coalesce(reused_at, $3)
             where code_hash = $1 and issuer = $2 and consumed_at is not null",
        )
        .bind(code_hash)
        .bind(issuer.as_str())
        .bind(now)
        .execute(ex)
        .await?;
        Ok(())
    }

    /// True when a code `client_id` got in `session_id` was replayed at or
    /// after `issued_at`: an access token of that client and session issued
    /// then is no longer honoured.
    pub async fn code_reused_since(
        &self,
        issuer: Issuer,
        session_id: &str,
        client_id: &str,
        issued_at: OffsetDateTime,
    ) -> Result<bool> {
        let reused = sqlx::query_scalar::<_, bool>(
            "select exists (select 1 from authorization_codes
             where issuer = $1 and session_id = $2 and client_id = $3
               and reused_at is not null and reused_at >= $4)",
        )
        .bind(issuer.as_str())
        .bind(session_id)
        .bind(client_id)
        .bind(issued_at)
        .fetch_one(&self.pool)
        .await?;
        Ok(reused)
    }
}
