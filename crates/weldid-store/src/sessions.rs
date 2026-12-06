//! `sessions`: one browser's sign-in state. See ARCHITECTURE.md ("Sessions
//! and the assessment").
//!
//! A session starts anonymous (no user, short expiry). Proving the first
//! factor binds it to the user and rotates the cookie token and the CSRF
//! token in the same statement. A session of one user is never re-bound to
//! another: the caller revokes it and starts a new one.

use sqlx::types::Json;
use sqlx::{Acquire, PgConnection, PgExecutor, Postgres};
use time::OffsetDateTime;
use weldid_core::Issuer;
use weldid_core::factor::ProvenFactor;
use weldid_core::ids::{SessionId, UserId};

use crate::row::{OptText, Text};
use crate::{Result, Store};

#[derive(Clone, sqlx::FromRow)]
pub struct Session {
    #[sqlx(try_from = "Text")]
    pub id: SessionId,
    #[sqlx(try_from = "Text")]
    pub issuer: Issuer,
    /// SHA-256 of the cookie token.
    pub token_hash: Vec<u8>,
    pub csrf_token: String,
    #[sqlx(try_from = "OptText")]
    pub user_id: Option<UserId>,
    /// The factors proven in this session, oldest first.
    #[sqlx(json)]
    pub factors: Vec<ProvenFactor>,
    /// When the first factor was proven (OIDC `auth_time`).
    pub auth_time: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
    pub last_seen_at: OffsetDateTime,
    pub idle_expires_at: OffsetDateTime,
    pub absolute_expires_at: OffsetDateTime,
    pub revoked_at: Option<OffsetDateTime>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("id", &self.id)
            .field("issuer", &self.issuer)
            .field("user_id", &self.user_id)
            .field("factors", &self.factors)
            .field("auth_time", &self.auth_time)
            .field("created_at", &self.created_at)
            .field("last_seen_at", &self.last_seen_at)
            .field("idle_expires_at", &self.idle_expires_at)
            .field("absolute_expires_at", &self.absolute_expires_at)
            .field("revoked_at", &self.revoked_at)
            .finish_non_exhaustive()
    }
}

/// A new, anonymous session.
pub struct NewSession {
    pub id: SessionId,
    pub token_hash: Vec<u8>,
    pub csrf_token: String,
    pub idle_expires_at: OffsetDateTime,
    pub absolute_expires_at: OffsetDateTime,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
}

/// Binding a session to the user who proved a first factor.
pub struct SessionBinding {
    pub user_id: UserId,
    /// SHA-256 of the new cookie token; the old one stops working.
    pub new_token_hash: Vec<u8>,
    pub new_csrf_token: String,
    /// Replaces every factor proven so far; also the new `auth_time`.
    pub factor: ProvenFactor,
    /// The signed-in session's expiries (an anonymous one has a short one).
    pub idle_expires_at: OffsetDateTime,
    pub absolute_expires_at: OffsetDateTime,
}

#[allow(
    clippy::unused_self,
    reason = "writes run on the caller's executor; they are Store methods for one namespace"
)]
impl Store {
    pub async fn create_session<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        new: &NewSession,
        now: OffsetDateTime,
    ) -> Result<Session> {
        let session = sqlx::query_as::<_, Session>(
            "insert into sessions (id, issuer, token_hash, csrf_token, created_at, last_seen_at,
                 idle_expires_at, absolute_expires_at, ip, user_agent)
             values ($1, $2, $3, $4, $5, $5, least($6, $7), $7, $8, $9)
             returning *",
        )
        .bind(new.id.as_str())
        .bind(issuer.as_str())
        .bind(&new.token_hash)
        .bind(&new.csrf_token)
        .bind(now)
        .bind(new.idle_expires_at)
        .bind(new.absolute_expires_at)
        .bind(new.ip.as_deref())
        .bind(new.user_agent.as_deref())
        .fetch_one(ex)
        .await?;
        Ok(session)
    }

    /// The session behind a cookie: not revoked, and `now` before both
    /// expiries.
    pub async fn find_active_session_by_token_hash(
        &self,
        issuer: Issuer,
        token_hash: &[u8],
        now: OffsetDateTime,
    ) -> Result<Option<Session>> {
        let session = sqlx::query_as::<_, Session>(
            "select * from sessions where token_hash = $1 and issuer = $2
                 and revoked_at is null and idle_expires_at > $3 and absolute_expires_at > $3",
        )
        .bind(token_hash)
        .bind(issuer.as_str())
        .bind(now)
        .fetch_optional(&self.pool)
        .await?;
        Ok(session)
    }

    /// An active session by id (the `sid` of a refresh token, say).
    pub async fn find_active_session(
        &self,
        issuer: Issuer,
        id: &SessionId,
        now: OffsetDateTime,
    ) -> Result<Option<Session>> {
        let session = sqlx::query_as::<_, Session>(
            "select * from sessions where id = $1 and issuer = $2
                 and revoked_at is null and idle_expires_at > $3 and absolute_expires_at > $3",
        )
        .bind(id.as_str())
        .bind(issuer.as_str())
        .bind(now)
        .fetch_optional(&self.pool)
        .await?;
        Ok(session)
    }

    /// A session by id in any state, revoked and expired included (the
    /// admin API reports what became of a session).
    pub async fn find_session(&self, issuer: Issuer, id: &SessionId) -> Result<Option<Session>> {
        let session =
            sqlx::query_as::<_, Session>("select * from sessions where id = $1 and issuer = $2")
                .bind(id.as_str())
                .bind(issuer.as_str())
                .fetch_optional(&self.pool)
                .await?;
        Ok(session)
    }

    /// Records activity and slides the idle expiry (never past the absolute
    /// one). False when the session isn't active.
    pub async fn touch_session<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        id: &SessionId,
        now: OffsetDateTime,
        idle_expires_at: OffsetDateTime,
    ) -> Result<bool> {
        let done = sqlx::query(
            "update sessions set last_seen_at = $3, idle_expires_at = least($4, absolute_expires_at)
             where id = $1 and issuer = $2
                 and revoked_at is null and idle_expires_at > $3 and absolute_expires_at > $3",
        )
        .bind(id.as_str())
        .bind(issuer.as_str())
        .bind(now)
        .bind(idle_expires_at)
        .execute(ex)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// Binds an active session to the user who proved a first factor, in
    /// one statement: sets the user, replaces the factors with `[factor]`,
    /// sets `auth_time`, rotates the cookie token hash and the CSRF token
    /// and extends the expiries. Refused (`None`) when the session isn't
    /// active or belongs to another user.
    pub async fn bind_session_user_and_rotate<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        id: &SessionId,
        binding: &SessionBinding,
        now: OffsetDateTime,
    ) -> Result<Option<Session>> {
        let session = sqlx::query_as::<_, Session>(
            "update sessions set user_id = $4, token_hash = $5, csrf_token = $6, factors = $7,
                 auth_time = $8, last_seen_at = $3, idle_expires_at = least($9, $10),
                 absolute_expires_at = $10
             where id = $1 and issuer = $2 and (user_id is null or user_id = $4)
                 and revoked_at is null and idle_expires_at > $3 and absolute_expires_at > $3
             returning *",
        )
        .bind(id.as_str())
        .bind(issuer.as_str())
        .bind(now)
        .bind(binding.user_id.as_str())
        .bind(&binding.new_token_hash)
        .bind(&binding.new_csrf_token)
        .bind(Json(std::slice::from_ref(&binding.factor)))
        .bind(binding.factor.at)
        .bind(binding.idle_expires_at)
        .bind(binding.absolute_expires_at)
        .fetch_optional(ex)
        .await?;
        Ok(session)
    }

    /// Appends a proven factor to an active session of `user_id`. False when
    /// the session isn't active or isn't that user's.
    pub async fn add_session_factor<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        id: &SessionId,
        user_id: &UserId,
        factor: &ProvenFactor,
        now: OffsetDateTime,
    ) -> Result<bool> {
        let done = sqlx::query(
            "update sessions set factors = factors || $5, last_seen_at = $3
             where id = $1 and issuer = $2 and user_id = $4
                 and revoked_at is null and idle_expires_at > $3 and absolute_expires_at > $3",
        )
        .bind(id.as_str())
        .bind(issuer.as_str())
        .bind(now)
        .bind(user_id.as_str())
        .bind(Json(std::slice::from_ref(factor)))
        .execute(ex)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// Revokes a session and the refresh tokens issued in it. False when it
    /// was already revoked (or doesn't exist).
    pub async fn revoke_session<'a>(
        &self,
        db: impl Acquire<'a, Database = Postgres>,
        issuer: Issuer,
        id: &SessionId,
        now: OffsetDateTime,
    ) -> Result<bool> {
        let mut tx = db.begin().await?;
        let done = sqlx::query(
            "update sessions set revoked_at = $3 where id = $1 and issuer = $2 and revoked_at is null",
        )
        .bind(id.as_str())
        .bind(issuer.as_str())
        .bind(now)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "update refresh_tokens set revoked_at = $3
             where session_id = $1 and issuer = $2 and revoked_at is null",
        )
        .bind(id.as_str())
        .bind(issuer.as_str())
        .bind(now)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(done.rows_affected() == 1)
    }

    /// Revokes every active session of a user except `except` (the caller's
    /// own, for "sign out other sessions" or after a password reset), and
    /// every refresh token of the user not issued in `except`. Returns the
    /// ids of the sessions it revoked.
    pub async fn revoke_user_sessions<'a>(
        &self,
        db: impl Acquire<'a, Database = Postgres>,
        issuer: Issuer,
        user_id: &UserId,
        except: Option<&SessionId>,
        now: OffsetDateTime,
    ) -> Result<Vec<SessionId>> {
        let mut tx = db.begin().await?;
        let revoked = revoke_user_sessions_in(&mut tx, issuer, user_id, except, now).await?;
        tx.commit().await?;
        Ok(revoked)
    }

    /// A user's signed-in sessions, most recently seen first: the active
    /// ones, and the expired ones a live refresh token (neither rotated nor
    /// revoked, before both its expiries) of a client in `kept_by` was
    /// issued in. Those clients' tokens outlive their session's expiry, so
    /// such a session is still a place the account is signed in, and
    /// revoking it is how to sign that app out. The same condition keeps it
    /// from [`Store::purge_expired`].
    pub async fn list_signed_in_sessions_for_user(
        &self,
        issuer: Issuer,
        user_id: &UserId,
        now: OffsetDateTime,
        kept_by: &[&str],
    ) -> Result<Vec<Session>> {
        let sessions = sqlx::query_as::<_, Session>(
            "select * from sessions s where s.user_id = $1 and s.issuer = $2 and s.revoked_at is null
                 and ((s.idle_expires_at > $3 and s.absolute_expires_at > $3)
                     or exists (select 1 from refresh_tokens kept
                         where kept.session_id = s.id and kept.issuer = s.issuer and kept.client_id = any($4)
                             and kept.revoked_at is null and kept.rotated_at is null
                             and kept.expires_at > $3 and kept.idle_expires_at > $3))
             order by s.last_seen_at desc, s.id",
        )
        .bind(user_id.as_str())
        .bind(issuer.as_str())
        .bind(now)
        .bind(kept_by)
        .fetch_all(&self.pool)
        .await?;
        Ok(sessions)
    }

    /// Records activity of a session that is not revoked, without touching
    /// its expiries: a refresh of a token that outlives the session's expiry
    /// (the account page then shows when the app was last used). False when
    /// the session is revoked (or doesn't exist).
    pub async fn mark_session_seen<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        id: &SessionId,
        now: OffsetDateTime,
    ) -> Result<bool> {
        let done = sqlx::query(
            "update sessions set last_seen_at = greatest(last_seen_at, $3)
             where id = $1 and issuer = $2 and revoked_at is null",
        )
        .bind(id.as_str())
        .bind(issuer.as_str())
        .bind(now)
        .execute(ex)
        .await?;
        Ok(done.rows_affected() == 1)
    }
}

/// [`Store::revoke_user_sessions`] on a connection that is already in a
/// transaction.
pub(crate) async fn revoke_user_sessions_in(
    conn: &mut PgConnection,
    issuer: Issuer,
    user_id: &UserId,
    except: Option<&SessionId>,
    now: OffsetDateTime,
) -> Result<Vec<SessionId>> {
    let except = except.map(SessionId::as_str);
    let revoked: Vec<Text> = sqlx::query_scalar(
        "update sessions set revoked_at = $4
         where user_id = $1 and issuer = $2 and revoked_at is null and ($3::text is null or id <> $3)
         returning id",
    )
    .bind(user_id.as_str())
    .bind(issuer.as_str())
    .bind(except)
    .bind(now)
    .fetch_all(&mut *conn)
    .await?;
    sqlx::query(
        "update refresh_tokens set revoked_at = $4
         where user_id = $1 and issuer = $2 and revoked_at is null
             and ($3::text is null or session_id is null or session_id <> $3)",
    )
    .bind(user_id.as_str())
    .bind(issuer.as_str())
    .bind(except)
    .bind(now)
    .execute(&mut *conn)
    .await?;
    Ok(revoked.into_iter().map(SessionId::from).collect())
}
