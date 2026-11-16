//! `registered_clients`: clients registered at runtime (RFC 7591), platform
//! issuer only (the table refuses any other). See
//! `migrations/0005_registered_clients.sql` and ARCHITECTURE.md
//! ("Registered clients").
//!
//! The server checks the metadata (`weldid_core::client_metadata`) before
//! it gets here; the store keeps it and tracks use, and the purge job
//! deletes clients nobody used for a while, with the grants people gave
//! them and their refresh tokens revoked.

use sqlx::PgExecutor;
use sqlx::types::Json;
use time::{Duration, OffsetDateTime};
use weldid_core::Issuer;
use weldid_core::ids::RegisteredClientId;

use crate::row::Text;
use crate::{Result, Store};

/// How often a client's last use is written at most: purging works in
/// days, so a write per token request would be waste.
pub const LAST_USE_INTERVAL: Duration = Duration::hours(1);

#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct RegisteredClient {
    #[sqlx(try_from = "Text")]
    pub id: RegisteredClientId,
    #[sqlx(try_from = "Text")]
    pub issuer: Issuer,
    pub client_name: String,
    #[sqlx(json)]
    pub redirect_uris: Vec<String>,
    /// `authorization_code`, maybe `refresh_token`.
    #[sqlx(json)]
    pub grant_types: Vec<String>,
    /// Space-separated.
    pub scope: String,
    /// `web` or `native`.
    pub application_type: String,
    /// `RS256` or `ES256`.
    pub id_token_alg: String,
    pub client_uri: Option<String>,
    pub logo_uri: Option<String>,
    pub policy_uri: Option<String>,
    pub tos_uri: Option<String>,
    pub software_id: Option<String>,
    pub software_version: Option<String>,
    pub created_at: OffsetDateTime,
    pub last_used_at: Option<OffsetDateTime>,
}

#[derive(Debug, Clone)]
pub struct NewRegisteredClient {
    pub id: RegisteredClientId,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub grant_types: Vec<String>,
    pub scope: String,
    pub application_type: String,
    pub id_token_alg: String,
    pub client_uri: Option<String>,
    pub logo_uri: Option<String>,
    pub policy_uri: Option<String>,
    pub tos_uri: Option<String>,
    pub software_id: Option<String>,
    pub software_version: Option<String>,
}

#[allow(
    clippy::unused_self,
    reason = "writes run on the caller's executor; they are Store methods for one namespace"
)]
impl Store {
    pub async fn create_registered_client<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        new: &NewRegisteredClient,
        now: OffsetDateTime,
    ) -> Result<RegisteredClient> {
        let client = sqlx::query_as::<_, RegisteredClient>(
            "insert into registered_clients (id, issuer, client_name, redirect_uris, grant_types,
                 scope, application_type, id_token_alg, client_uri, logo_uri, policy_uri, tos_uri,
                 software_id, software_version, created_at)
             values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
             returning *",
        )
        .bind(new.id.as_str())
        .bind(issuer.as_str())
        .bind(&new.client_name)
        .bind(Json(&new.redirect_uris))
        .bind(Json(&new.grant_types))
        .bind(&new.scope)
        .bind(&new.application_type)
        .bind(&new.id_token_alg)
        .bind(new.client_uri.as_deref())
        .bind(new.logo_uri.as_deref())
        .bind(new.policy_uri.as_deref())
        .bind(new.tos_uri.as_deref())
        .bind(new.software_id.as_deref())
        .bind(new.software_version.as_deref())
        .bind(now)
        .fetch_one(ex)
        .await?;
        Ok(client)
    }

    pub async fn find_registered_client(
        &self,
        issuer: Issuer,
        id: &RegisteredClientId,
    ) -> Result<Option<RegisteredClient>> {
        let client = sqlx::query_as::<_, RegisteredClient>(
            "select * from registered_clients where id = $1 and issuer = $2",
        )
        .bind(id.as_str())
        .bind(issuer.as_str())
        .fetch_optional(&self.pool)
        .await?;
        Ok(client)
    }

    /// Records that the client was used now (a code issued, a refresh),
    /// at most once per [`LAST_USE_INTERVAL`]. True when it wrote.
    pub async fn touch_registered_client<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        id: &RegisteredClientId,
        now: OffsetDateTime,
    ) -> Result<bool> {
        let done = sqlx::query(
            "update registered_clients set last_used_at = $3
             where id = $1 and issuer = $2 and (last_used_at is null or last_used_at <= $4)",
        )
        .bind(id.as_str())
        .bind(issuer.as_str())
        .bind(now)
        .bind(now - LAST_USE_INTERVAL)
        .execute(ex)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// Deletes the clients of `issuer` not used (nor registered) since
    /// `unused_before`, in one statement: their grants go with them and
    /// their live refresh tokens are revoked. Returns how many clients went.
    pub async fn purge_unused_registered_clients(
        &self,
        issuer: Issuer,
        unused_before: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<u64> {
        let deleted: i64 = sqlx::query_scalar(
            "with gone as (
                 delete from registered_clients
                 where issuer = $1 and coalesce(last_used_at, created_at) < $2
                 returning id
             ), grants as (
                 delete from client_grants
                 where issuer = $1 and client_id in (select id from gone)
             ), tokens as (
                 update refresh_tokens set revoked_at = $3
                 where issuer = $1 and revoked_at is null and client_id in (select id from gone)
             )
             select count(*) from gone",
        )
        .bind(issuer.as_str())
        .bind(unused_before)
        .bind(now)
        .fetch_one(&self.pool)
        .await?;
        Ok(u64::try_from(deleted).unwrap_or(0))
    }
}
