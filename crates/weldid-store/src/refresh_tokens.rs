//! `refresh_tokens`: opaque refresh tokens, keyed by SHA-256, in families.
//! A family starts with one authorization code; every refresh rotates the
//! token (the old one is marked rotated, a new one joins the family with the
//! same absolute expiry). Presenting a rotated or revoked token again is
//! reuse: the whole family is revoked, except inside the [`RetryWindows`] of
//! [`Store::rotate_refresh_token_with_grace`] (two tabs refreshing at once,
//! and a retry after the reply to a refresh got lost).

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
    /// A retry after a lost reply replaced this token before anyone used
    /// it. Always with `revoked_at`: using it is reuse.
    pub superseded_at: Option<OffsetDateTime>,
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
            .field("superseded_at", &self.superseded_at)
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

/// How long after its **first** rotation a token may be presented again by
/// its client without that being reuse. Presenting it again never extends
/// either window; zero turns one off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryWindows {
    /// Two tabs that refresh at the same moment: the token gets one more
    /// successor, whether or not an earlier one was used, and they all work.
    pub grace: Duration,
    /// The reply to the refresh got lost: only while no successor was ever
    /// used. The token gets a new successor and the unused ones are
    /// superseded, so there is still one live token, and whoever holds a
    /// superseded one after all gives the family away as reused.
    pub lost_reply: Duration,
}

impl RetryWindows {
    /// Every repeat is reuse.
    pub const NONE: RetryWindows = RetryWindows {
        grace: Duration::ZERO,
        lost_reply: Duration::ZERO,
    };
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
    /// The token was rotated a while ago, and nobody ever used what it was
    /// replaced with: the reply got lost. This is its new successor; the
    /// unused ones are superseded. The caller audits it.
    RotatedAfterLostReply(Box<RefreshToken>),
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
             tenant_ref, predecessor_id)
         select $1, $2, family_id, issuer, client_id, user_id, session_id,
             authorization_code_hash, scope, auth_time, amr, acr, $5, expires_at, least($6, expires_at),
             tenant_ref, id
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

/// Whether a token of the family was revoked other than by a retry after a
/// lost reply: the sign-in was ended, so no window brings it back.
async fn family_ended(
    tx: &mut PgConnection,
    issuer: Issuer,
    family_id: &RefreshFamilyId,
) -> Result<bool> {
    let ended = sqlx::query_scalar(
        "select exists (select 1 from refresh_tokens
             where family_id = $1 and issuer = $2 and revoked_at is not null and superseded_at is null)",
    )
    .bind(family_id.as_str())
    .bind(issuer.as_str())
    .fetch_one(tx)
    .await?;
    Ok(ended)
}

/// Supersedes every token issued for `old`, if there is one and none of them
/// was ever used. Returns whether it did; otherwise nothing changed.
///
/// The successors are locked before they are judged: if another request is
/// rotating one right now, this waits for it and then sees it as used; one
/// superseded here is refused there.
async fn supersede_unused_successors(
    tx: &mut PgConnection,
    issuer: Issuer,
    old: &Presented,
    now: OffsetDateTime,
) -> Result<bool> {
    let used: Vec<bool> = sqlx::query_scalar(
        "select rotated_at is not null from refresh_tokens
         where family_id = $1 and issuer = $2 and predecessor_id = $3
         order by id
         for update",
    )
    .bind(old.family_id.as_str())
    .bind(issuer.as_str())
    .bind(old.id.as_str())
    .fetch_all(&mut *tx)
    .await?;
    if used.is_empty() || used.contains(&true) {
        return Ok(false);
    }
    sqlx::query(
        "update refresh_tokens set revoked_at = $4, superseded_at = $4
         where family_id = $1 and issuer = $2 and predecessor_id = $3 and revoked_at is null",
    )
    .bind(old.family_id.as_str())
    .bind(issuer.as_str())
    .bind(old.id.as_str())
    .bind(now)
    .execute(tx)
    .await?;
    Ok(true)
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

impl Presented {
    /// Rotated less than `window` ago, and otherwise still good.
    fn rotated_within(&self, window: Duration, now: OffsetDateTime) -> bool {
        self.revoked_at.is_none()
            && window > Duration::ZERO
            && self
                .rotated_at
                .is_some_and(|rotated| now - rotated < window)
            && self.expires_at > now
            && self.idle_expires_at > now
    }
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
            RetryWindows::NONE,
            now,
        )
        .await
    }

    /// [`Store::rotate_refresh_token`] with [`RetryWindows`]: a rotated
    /// token that is not revoked or expired, of a family nobody ended, gets
    /// another successor instead of revoking the family
    ///
    /// - less than `windows.grace` after its first rotation: two tabs that
    ///   refresh at the same moment must not sign the person out
    ///   ([`RotateResult::RotatedWithinGrace`]);
    /// - less than `windows.lost_reply` after it, while no successor was
    ///   ever used: a lost reply must not either
    ///   ([`RotateResult::RotatedAfterLostReply`]). The unused successors are
    ///   superseded.
    ///
    /// Anything else is reuse, as always.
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
        windows: RetryWindows,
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
        let in_grace = old.rotated_within(windows.grace, now);
        if (in_grace || old.rotated_within(windows.lost_reply, now))
            && !family_ended(&mut tx, issuer, &old.family_id).await?
        {
            if in_grace {
                let token = insert_successor(&mut tx, issuer, &old.id, next, now).await?;
                tx.commit().await?;
                return Ok(RotateResult::RotatedWithinGrace(Box::new(token)));
            }
            if supersede_unused_successors(&mut tx, issuer, &old, now).await? {
                let token = insert_successor(&mut tx, issuer, &old.id, next, now).await?;
                tx.commit().await?;
                return Ok(RotateResult::RotatedAfterLostReply(Box::new(token)));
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
