//! `refresh_tokens`: opaque refresh tokens, keyed by SHA-256, in families.
//! A family starts with one authorization code; every refresh rotates the
//! token (the old one is marked rotated, a new one joins the family with the
//! same absolute expiry). Presenting a rotated or revoked token again is
//! reuse: the whole family is revoked, except inside the grace window of
//! [`Store::rotate_refresh_token_with_grace`] (two tabs refreshing at once).

use sqlx::{Acquire, PgConnection, PgExecutor, Postgres};
use time::{Duration, OffsetDateTime};
use weldid_core::Issuer;
use weldid_core::ids::{RefreshFamilyId, RefreshTokenId, SessionId, UserId};

use crate::row::{OptText, Text};
use crate::{Result, Store};

#[derive(Clone, sqlx::FromRow)]
pub struct RefreshToken {
    #[sqlx(try_from = "Text")]
    pub id: RefreshTokenId,
    pub token_hash: Vec<u8>,
    #[sqlx(try_from = "Text")]
    pub family_id: RefreshFamilyId,
    #[sqlx(try_from = "Text")]
    pub issuer: Issuer,
    pub client_id: String,
    #[sqlx(try_from = "Text")]
    pub user_id: UserId,
    /// The session it was issued in; `None` once that session was purged.
    #[sqlx(try_from = "OptText")]
    pub session_id: Option<SessionId>,
    /// The authorization code that started the family.
    pub authorization_code_hash: Option<Vec<u8>>,
    pub scope: String,
    pub auth_time: OffsetDateTime,
    #[sqlx(json)]
    pub amr: Vec<String>,
    pub acr: Option<String>,
    pub created_at: OffsetDateTime,
    /// Absolute expiry, the same for the whole family.
    pub expires_at: OffsetDateTime,
    pub idle_expires_at: OffsetDateTime,
    pub rotated_at: Option<OffsetDateTime>,
    pub revoked_at: Option<OffsetDateTime>,
    /// The tenant of the grant (the tenant selection step), the same for
    /// the whole family: the `tenant` claim of every access token it gives.
    pub tenant_ref: Option<String>,
}

impl std::fmt::Debug for RefreshToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RefreshToken")
            .field("id", &self.id)
            .field("family_id", &self.family_id)
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("user_id", &self.user_id)
            .field("session_id", &self.session_id)
            .field("scope", &self.scope)
            .field("expires_at", &self.expires_at)
            .field("idle_expires_at", &self.idle_expires_at)
            .field("rotated_at", &self.rotated_at)
            .field("revoked_at", &self.revoked_at)
            .field("tenant_ref", &self.tenant_ref)
            .finish_non_exhaustive()
    }
}

/// The first token of a new family.
pub struct NewRefreshToken {
    pub id: RefreshTokenId,
    pub token_hash: Vec<u8>,
    pub family_id: RefreshFamilyId,
    pub client_id: String,
    pub user_id: UserId,
    pub session_id: Option<SessionId>,
    pub authorization_code_hash: Option<Vec<u8>>,
    pub scope: String,
    pub auth_time: OffsetDateTime,
    pub amr: Vec<String>,
    pub acr: Option<String>,
    pub expires_at: OffsetDateTime,
    pub idle_expires_at: OffsetDateTime,
    /// The tenant of the code that starts the family.
    pub tenant_ref: Option<String>,
}

/// The token that replaces a rotated one. Everything else is copied from
/// the old token.
pub struct Rotation {
    pub id: RefreshTokenId,
    pub token_hash: Vec<u8>,
    /// Capped at the family's absolute expiry.
    pub idle_expires_at: OffsetDateTime,
}

/// The outcome of [`Store::rotate_refresh_token`] and
/// [`Store::rotate_refresh_token_with_grace`].
#[derive(Debug, Clone)]
pub enum RotateResult {
    /// The old token is now rotated; this is its successor.
    Rotated(Box<RefreshToken>),
    /// The token was rotated moments ago (inside the grace window) and is
    /// presented again by its client: this is one more successor in the
    /// same family. The caller audits it.
    RotatedWithinGrace(Box<RefreshToken>),
    /// The token was already rotated or revoked: the whole family is now
    /// revoked.
    ReuseDetected {
        family_id: RefreshFamilyId,
        user_id: UserId,
        client_id: String,
    },
    /// Unknown, another issuer's or client's, or expired. Nothing changed.
    NotFound,
}

/// Inserts `next` as the successor of token `old_id`: same family, client,
/// user, session, scope, authentication and tenant, same absolute expiry.
async fn insert_successor(
    tx: &mut PgConnection,
    issuer: Issuer,
    old_id: &RefreshTokenId,
    next: &Rotation,
    now: OffsetDateTime,
) -> Result<RefreshToken> {
    let token = sqlx::query_as::<_, RefreshToken>(
        "insert into refresh_tokens (id, token_hash, family_id, issuer, client_id, user_id, session_id,
             authorization_code_hash, scope, auth_time, amr, acr, created_at, expires_at, idle_expires_at,
             tenant_ref)
         select $1, $2, family_id, issuer, client_id, user_id, session_id,
             authorization_code_hash, scope, auth_time, amr, acr, $5, expires_at, least($6, expires_at),
             tenant_ref
         from refresh_tokens where id = $3 and issuer = $4
         returning *",
    )
    .bind(next.id.as_str())
    .bind(&next.token_hash)
    .bind(old_id.as_str())
    .bind(issuer.as_str())
    .bind(now)
    .bind(next.idle_expires_at)
    .fetch_one(tx)
    .await?;
    Ok(token)
}

#[derive(sqlx::FromRow)]
struct Presented {
    #[sqlx(try_from = "Text")]
    id: RefreshTokenId,
    #[sqlx(try_from = "Text")]
    family_id: RefreshFamilyId,
    #[sqlx(try_from = "Text")]
    user_id: UserId,
    client_id: String,
    expires_at: OffsetDateTime,
    idle_expires_at: OffsetDateTime,
    rotated_at: Option<OffsetDateTime>,
    revoked_at: Option<OffsetDateTime>,
}

#[allow(
    clippy::unused_self,
    reason = "writes run on the caller's executor; they are Store methods for one namespace"
)]
impl Store {
    pub async fn create_refresh_token<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        new: &NewRefreshToken,
        now: OffsetDateTime,
    ) -> Result<RefreshToken> {
        let token = sqlx::query_as::<_, RefreshToken>(
            "insert into refresh_tokens (id, token_hash, family_id, issuer, client_id, user_id, session_id,
                 authorization_code_hash, scope, auth_time, amr, acr, created_at, expires_at, idle_expires_at,
                 tenant_ref)
             values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, least($15, $14), $16)
             returning *",
        )
        .bind(new.id.as_str())
        .bind(&new.token_hash)
        .bind(new.family_id.as_str())
        .bind(issuer.as_str())
        .bind(&new.client_id)
        .bind(new.user_id.as_str())
        .bind(new.session_id.as_ref().map(SessionId::as_str))
        .bind(new.authorization_code_hash.as_deref())
        .bind(&new.scope)
        .bind(new.auth_time)
        .bind(sqlx::types::Json(&new.amr))
        .bind(new.acr.as_deref())
        .bind(now)
        .bind(new.expires_at)
        .bind(new.idle_expires_at)
        .bind(new.tenant_ref.as_deref())
        .fetch_one(ex)
        .await?;
        Ok(token)
    }

    /// Rotates the token `client_id` presented, in one transaction with the
    /// old row locked:
    ///
    /// - active → marked rotated, `next` inserted in the same family with
    ///   the same absolute expiry → [`RotateResult::Rotated`];
    /// - already rotated or revoked → every token of the family is revoked →
    ///   [`RotateResult::ReuseDetected`];
    /// - expired, unknown, or another client's → [`RotateResult::NotFound`].
    ///
    /// The caller re-checks the user, the session and the assessment before
    /// handing out the new token, and revokes the family if they fail.
    pub async fn rotate_refresh_token<'a>(
        &self,
        db: impl Acquire<'a, Database = Postgres>,
        issuer: Issuer,
        old_token_hash: &[u8],
        client_id: &str,
        next: &Rotation,
        now: OffsetDateTime,
    ) -> Result<RotateResult> {
        self.rotate_refresh_token_with_grace(
            db,
            issuer,
            old_token_hash,
            client_id,
            next,
            Duration::ZERO,
            now,
        )
        .await
    }

    /// [`Store::rotate_refresh_token`] with a reuse grace window: a token
    /// rotated less than `grace` ago (measured from its **first** rotation,
    /// so presenting it again never extends the window), not revoked, of a
    /// family none of whose tokens is revoked, and not expired, gets another
    /// successor ([`RotateResult::RotatedWithinGrace`]) instead of revoking
    /// the family: two tabs that refresh at the same moment must not sign
    /// the person out. Outside the window it is reuse, as always. A zero
    /// `grace` turns the window off.
    #[allow(
        clippy::too_many_arguments,
        reason = "one argument per part of the rotation; a struct would only rename them"
    )]
    pub async fn rotate_refresh_token_with_grace<'a>(
        &self,
        db: impl Acquire<'a, Database = Postgres>,
        issuer: Issuer,
        old_token_hash: &[u8],
        client_id: &str,
        next: &Rotation,
        grace: Duration,
        now: OffsetDateTime,
    ) -> Result<RotateResult> {
        let mut tx = db.begin().await?;
        let presented = sqlx::query_as::<_, Presented>(
            "select id, family_id, user_id, client_id, expires_at, idle_expires_at, rotated_at, revoked_at
             from refresh_tokens where token_hash = $1 and issuer = $2
             for update",
        )
        .bind(old_token_hash)
        .bind(issuer.as_str())
        .fetch_optional(&mut *tx)
        .await?;
        let Some(old) = presented else {
            return Ok(RotateResult::NotFound);
        };
        if old.client_id != client_id {
            return Ok(RotateResult::NotFound);
        }
        let in_grace_window = old.revoked_at.is_none()
            && grace > Duration::ZERO
            && old.rotated_at.is_some_and(|rotated| now - rotated < grace)
            && old.expires_at > now
            && old.idle_expires_at > now;
        if in_grace_window {
            let family_revoked: bool = sqlx::query_scalar(
                "select exists (select 1 from refresh_tokens
                     where family_id = $1 and issuer = $2 and revoked_at is not null)",
            )
            .bind(old.family_id.as_str())
            .bind(issuer.as_str())
            .fetch_one(&mut *tx)
            .await?;
            if !family_revoked {
                let token = insert_successor(&mut tx, issuer, &old.id, next, now).await?;
                tx.commit().await?;
                return Ok(RotateResult::RotatedWithinGrace(Box::new(token)));
            }
        }
        if old.rotated_at.is_some() || old.revoked_at.is_some() {
            sqlx::query(
                "update refresh_tokens set revoked_at = $3
                 where family_id = $1 and issuer = $2 and revoked_at is null",
            )
            .bind(old.family_id.as_str())
            .bind(issuer.as_str())
            .bind(now)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            return Ok(RotateResult::ReuseDetected {
                family_id: old.family_id,
                user_id: old.user_id,
                client_id: old.client_id,
            });
        }
        if old.expires_at <= now || old.idle_expires_at <= now {
            return Ok(RotateResult::NotFound);
        }

        sqlx::query("update refresh_tokens set rotated_at = $3 where id = $1 and issuer = $2")
            .bind(old.id.as_str())
            .bind(issuer.as_str())
            .bind(now)
            .execute(&mut *tx)
            .await?;
        let token = insert_successor(&mut tx, issuer, &old.id, next, now).await?;
        tx.commit().await?;
        Ok(RotateResult::Rotated(Box::new(token)))
    }

    /// The token behind a hash in any state (rotated, revoked, expired), if
    /// it exists: to read its client and scope before deciding anything.
    /// Never proof that the token is usable.
    pub async fn find_refresh_token(
        &self,
        issuer: Issuer,
        token_hash: &[u8],
    ) -> Result<Option<RefreshToken>> {
        let token = sqlx::query_as::<_, RefreshToken>(
            "select * from refresh_tokens where token_hash = $1 and issuer = $2",
        )
        .bind(token_hash)
        .bind(issuer.as_str())
        .fetch_optional(&self.pool)
        .await?;
        Ok(token)
    }

    /// The token behind a hash, if it is neither rotated nor revoked and
    /// `now` is before both expiries.
    pub async fn find_active_refresh_token(
        &self,
        issuer: Issuer,
        token_hash: &[u8],
        now: OffsetDateTime,
    ) -> Result<Option<RefreshToken>> {
        let token = sqlx::query_as::<_, RefreshToken>(
            "select * from refresh_tokens where token_hash = $1 and issuer = $2
                 and rotated_at is null and revoked_at is null and expires_at > $3 and idle_expires_at > $3",
        )
        .bind(token_hash)
        .bind(issuer.as_str())
        .bind(now)
        .fetch_optional(&self.pool)
        .await?;
        Ok(token)
    }

    /// Revokes one token of `client_id` (RFC 7009 checks the token belongs
    /// to the client that asks). Returns its family when the token exists,
    /// revoked now or before, so the caller can revoke the family too;
    /// `None` for an unknown token or another client's.
    pub async fn revoke_refresh_token<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        token_hash: &[u8],
        client_id: &str,
        now: OffsetDateTime,
    ) -> Result<Option<RefreshFamilyId>> {
        let family: Option<Text> = sqlx::query_scalar(
            "update refresh_tokens set revoked_at = coalesce(revoked_at, $4)
             where token_hash = $1 and issuer = $2 and client_id = $3
             returning family_id",
        )
        .bind(token_hash)
        .bind(issuer.as_str())
        .bind(client_id)
        .bind(now)
        .fetch_optional(ex)
        .await?;
        Ok(family.map(RefreshFamilyId::from))
    }

    /// Revokes every token of a family. Returns how many were still live.
    pub async fn revoke_refresh_family<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        family_id: &RefreshFamilyId,
        now: OffsetDateTime,
    ) -> Result<u64> {
        let done = sqlx::query(
            "update refresh_tokens set revoked_at = $3
             where family_id = $1 and issuer = $2 and revoked_at is null",
        )
        .bind(family_id.as_str())
        .bind(issuer.as_str())
        .bind(now)
        .execute(ex)
        .await?;
        Ok(done.rows_affected())
    }

    /// Revokes every token issued in a session.
    pub async fn revoke_refresh_tokens_for_session<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        session_id: &SessionId,
        now: OffsetDateTime,
    ) -> Result<u64> {
        let done = sqlx::query(
            "update refresh_tokens set revoked_at = $3
             where session_id = $1 and issuer = $2 and revoked_at is null",
        )
        .bind(session_id.as_str())
        .bind(issuer.as_str())
        .bind(now)
        .execute(ex)
        .await?;
        Ok(done.rows_affected())
    }

    /// Revokes every token of a user.
    pub async fn revoke_refresh_tokens_for_user<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        user_id: &UserId,
        now: OffsetDateTime,
    ) -> Result<u64> {
        let done = sqlx::query(
            "update refresh_tokens set revoked_at = $3
             where user_id = $1 and issuer = $2 and revoked_at is null",
        )
        .bind(user_id.as_str())
        .bind(issuer.as_str())
        .bind(now)
        .execute(ex)
        .await?;
        Ok(done.rows_affected())
    }

    /// Revokes every family an authorization code started: what to do when
    /// a code is presented a second time.
    pub async fn revoke_refresh_tokens_by_authorization_code<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        code_hash: &[u8],
        now: OffsetDateTime,
    ) -> Result<u64> {
        let done = sqlx::query(
            "update refresh_tokens set revoked_at = $3
             where issuer = $2 and revoked_at is null and family_id in (
                 select family_id from refresh_tokens where authorization_code_hash = $1 and issuer = $2)",
        )
        .bind(code_hash)
        .bind(issuer.as_str())
        .bind(now)
        .execute(ex)
        .await?;
        Ok(done.rows_affected())
    }
}
