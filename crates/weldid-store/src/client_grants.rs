//! `client_grants`: what a person allowed a client that isn't first-party,
//! one row per user and client holding every scope allowed so far. See
//! `migrations/0005_registered_clients.sql` and ARCHITECTURE.md
//! ("Consent").
//!
//! Every query names the issuer and the user: a grant is only ever read or
//! changed for the signed-in person it belongs to (rule 13).

use sqlx::{Acquire, PgExecutor, Postgres};
use time::{Duration, OffsetDateTime};
use weldid_core::Issuer;
use weldid_core::ids::{GrantId, UserId};

use crate::row::Text;
use crate::{Result, Store};

/// How often a grant's last use is written at most.
pub const LAST_USE_INTERVAL: Duration = Duration::minutes(1);

#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct ClientGrant {
    #[sqlx(try_from = "Text")]
    pub id: GrantId,
    #[sqlx(try_from = "Text")]
    pub issuer: Issuer,
    #[sqlx(try_from = "Text")]
    pub user_id: UserId,
    pub client_id: String,
    pub client_name: String,
    pub redirect_host: String,
    /// Space-separated, sorted, each scope once.
    pub scope: String,
    /// First allowed.
    pub created_at: OffsetDateTime,
    /// Last allowed (a wider scope set, or `prompt=consent`).
    pub updated_at: OffsetDateTime,
    pub last_used_at: Option<OffsetDateTime>,
}

impl ClientGrant {
    /// The scopes allowed, each once.
    pub fn scopes(&self) -> impl Iterator<Item = &str> {
        self.scope.split(' ').filter(|scope| !scope.is_empty())
    }

    /// True when every scope of `requested` (space-separated) is allowed.
    pub fn covers(&self, requested: &str) -> bool {
        requested
            .split(' ')
            .filter(|scope| !scope.is_empty())
            .all(|scope| self.scopes().any(|allowed| allowed == scope))
    }
}

/// A consent: the scopes just allowed (merged into what was allowed
/// before), and the name and redirect host the person was shown.
#[derive(Debug, Clone)]
pub struct NewClientGrant {
    pub id: GrantId,
    pub user_id: UserId,
    pub client_id: String,
    pub client_name: String,
    pub redirect_host: String,
    /// Space-separated.
    pub scope: String,
}

#[allow(
    clippy::unused_self,
    reason = "writes run on the caller's executor; they are Store methods for one namespace"
)]
impl Store {
    pub async fn find_client_grant(
        &self,
        issuer: Issuer,
        user_id: &UserId,
        client_id: &str,
    ) -> Result<Option<ClientGrant>> {
        let grant = sqlx::query_as::<_, ClientGrant>(
            "select * from client_grants where issuer = $1 and user_id = $2 and client_id = $3",
        )
        .bind(issuer.as_str())
        .bind(user_id.as_str())
        .bind(client_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(grant)
    }

    /// Records a consent: a new grant, or the existing one of this user and
    /// client with the new scopes added (never removed), the name and host
    /// as shown now, and `updated_at`. Returns the grant as stored.
    pub async fn record_client_grant<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        new: &NewClientGrant,
        now: OffsetDateTime,
    ) -> Result<ClientGrant> {
        let grant = sqlx::query_as::<_, ClientGrant>(
            "insert into client_grants (id, issuer, user_id, client_id, client_name, redirect_host,
                 scope, created_at, updated_at)
             values ($1, $2, $3, $4, $5, $6,
                 (select coalesce(string_agg(s, ' ' order by s), '')
                  from (select distinct unnest(string_to_array($7, ' ')) as s) scopes where s <> ''),
                 $8, $8)
             on conflict (issuer, user_id, client_id) do update set
                 client_name = excluded.client_name,
                 redirect_host = excluded.redirect_host,
                 scope = (select coalesce(string_agg(s, ' ' order by s), '')
                          from (select distinct unnest(string_to_array(
                              client_grants.scope || ' ' || excluded.scope, ' ')) as s) scopes
                          where s <> ''),
                 updated_at = excluded.updated_at
             returning *",
        )
        .bind(new.id.as_str())
        .bind(issuer.as_str())
        .bind(new.user_id.as_str())
        .bind(&new.client_id)
        .bind(&new.client_name)
        .bind(&new.redirect_host)
        .bind(&new.scope)
        .bind(now)
        .fetch_one(ex)
        .await?;
        Ok(grant)
    }

    /// Records a use of the grant (a code issued, a refresh), at most once
    /// per [`LAST_USE_INTERVAL`]. True when it wrote.
    pub async fn touch_client_grant<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        user_id: &UserId,
        client_id: &str,
        now: OffsetDateTime,
    ) -> Result<bool> {
        let done = sqlx::query(
            "update client_grants set last_used_at = $4
             where issuer = $1 and user_id = $2 and client_id = $3
                 and (last_used_at is null or last_used_at <= $5)",
        )
        .bind(issuer.as_str())
        .bind(user_id.as_str())
        .bind(client_id)
        .bind(now)
        .bind(now - LAST_USE_INTERVAL)
        .execute(ex)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// The user's grants, most recently used first.
    pub async fn list_client_grants(
        &self,
        issuer: Issuer,
        user_id: &UserId,
    ) -> Result<Vec<ClientGrant>> {
        let grants = sqlx::query_as::<_, ClientGrant>(
            "select * from client_grants where issuer = $1 and user_id = $2
             order by coalesce(last_used_at, updated_at) desc, id",
        )
        .bind(issuer.as_str())
        .bind(user_id.as_str())
        .fetch_all(&self.pool)
        .await?;
        Ok(grants)
    }

    /// Deletes one of the user's grants and revokes that client's refresh
    /// tokens of the user, together (its own transaction, or a savepoint of
    /// the caller's). The deleted grant and how many tokens were revoked, or
    /// `None` when the user has no grant with this id.
    pub async fn revoke_client_grant<'a>(
        &self,
        db: impl Acquire<'a, Database = Postgres>,
        issuer: Issuer,
        id: &GrantId,
        user_id: &UserId,
        now: OffsetDateTime,
    ) -> Result<Option<(ClientGrant, u64)>> {
        let mut tx = db.begin().await?;
        let Some(grant) = sqlx::query_as::<_, ClientGrant>(
            "delete from client_grants where id = $1 and issuer = $2 and user_id = $3 returning *",
        )
        .bind(id.as_str())
        .bind(issuer.as_str())
        .bind(user_id.as_str())
        .fetch_optional(&mut *tx)
        .await?
        else {
            return Ok(None);
        };
        let revoked = sqlx::query(
            "update refresh_tokens set revoked_at = $4
             where issuer = $1 and user_id = $2 and client_id = $3 and revoked_at is null",
        )
        .bind(issuer.as_str())
        .bind(user_id.as_str())
        .bind(&grant.client_id)
        .bind(now)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        tx.commit().await?;
        Ok(Some((grant, revoked)))
    }

    /// Deletes every grant of a user (the user is being deleted).
    pub async fn delete_user_client_grants<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        user_id: &UserId,
    ) -> Result<u64> {
        let done = sqlx::query("delete from client_grants where issuer = $1 and user_id = $2")
            .bind(issuer.as_str())
            .bind(user_id.as_str())
            .execute(ex)
            .await?;
        Ok(done.rows_affected())
    }
}
