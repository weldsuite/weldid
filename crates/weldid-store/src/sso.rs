//! Enterprise SSO (phase 5): `sso_connections`, the identity providers of
//! workspaces, and `sso_domains`, the email domains each serves and their
//! DNS proof. Platform issuer only (the tables refuse any other). See
//! `migrations/0006_sso_connections.sql` and ARCHITECTURE.md ("Enterprise
//! SSO").
//!
//! Every read and write of a connection through the admin API names the
//! workspace (`tenant_ref`) as well as the id, so one workspace can never
//! reach another's connection ([`Store::find_sso_connection`]); the sign-in
//! side finds a connection by the verified domain of an address
//! ([`Store::find_sso_route`]) or by the id its state row names
//! ([`Store::find_sso_connection_by_id`]).
//!
//! A domain is verified for at most one connection at a time, across every
//! workspace: the partial unique index `sso_domains_verified` refuses a
//! second one ([`DOMAIN_VERIFIED_CONSTRAINT`]).

use sqlx::PgExecutor;
use time::OffsetDateTime;
use weldid_core::Issuer;
use weldid_core::ids::{SsoConnectionId, SsoDomainId};

use crate::row::{Text, UnknownValue};
use crate::{Result, Store};

/// The index that keeps a domain verified for one connection only
/// (`StoreError::Conflict`).
pub const DOMAIN_VERIFIED_CONSTRAINT: &str = "sso_domains_verified";
/// A connection lists a domain once (`StoreError::Conflict`).
pub const DOMAIN_OF_CONNECTION_CONSTRAINT: &str = "sso_domains_connection_domain";

/// A workspace's identity provider.
#[derive(Clone, sqlx::FromRow)]
pub struct SsoConnection {
    #[sqlx(try_from = "Text")]
    pub id: SsoConnectionId,
    #[sqlx(try_from = "Text")]
    pub issuer: Issuer,
    /// The workspace (WeldSuite's `workspaces.id`), opaque here.
    pub tenant_ref: String,
    /// `oidc` (SAML later).
    pub protocol: String,
    pub display_name: String,
    /// The IdP's issuer URL.
    pub oidc_issuer: Option<String>,
    /// WeldID's client id at the IdP.
    pub client_id: Option<String>,
    /// WeldID's client secret at the IdP, sealed with the master key (AAD
    /// `weldid:sso-client-secret:{id}`). Never returned by the admin API.
    pub client_secret_sealed: Option<Vec<u8>>,
    /// Extra scopes, space-separated (`openid email profile` are always
    /// asked for).
    pub scopes: String,
    pub trust_emails: bool,
    pub enabled: bool,
    pub enforce_sso: bool,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

impl SsoConnection {
    /// The extra scopes, in order.
    pub fn scope_list(&self) -> Vec<String> {
        self.scopes.split_whitespace().map(str::to_owned).collect()
    }
}

impl std::fmt::Debug for SsoConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SsoConnection")
            .field("id", &self.id)
            .field("tenant_ref", &self.tenant_ref)
            .field("protocol", &self.protocol)
            .field("display_name", &self.display_name)
            .field("oidc_issuer", &self.oidc_issuer)
            .field("client_id", &self.client_id)
            .field("has_client_secret", &self.client_secret_sealed.is_some())
            .field("enabled", &self.enabled)
            .field("enforce_sso", &self.enforce_sso)
            .finish_non_exhaustive()
    }
}

/// A connection being created (OpenID Connect).
pub struct NewSsoConnection {
    pub id: SsoConnectionId,
    pub tenant_ref: String,
    pub display_name: String,
    pub oidc_issuer: String,
    pub client_id: String,
    /// Sealed by the caller, with the AAD of `id`.
    pub client_secret_sealed: Option<Vec<u8>>,
    pub scopes: String,
    pub trust_emails: bool,
    pub enabled: bool,
    pub enforce_sso: bool,
}

/// A change to a connection: `None` leaves a field as it is.
#[allow(
    clippy::option_option,
    reason = "the secret is left, cleared or replaced: three different changes"
)]
#[derive(Default)]
pub struct SsoConnectionChange {
    pub display_name: Option<String>,
    pub oidc_issuer: Option<String>,
    pub client_id: Option<String>,
    /// `Some(None)` clears the secret (a public client with PKCE only).
    pub client_secret_sealed: Option<Option<Vec<u8>>>,
    pub scopes: Option<String>,
    pub trust_emails: Option<bool>,
    pub enabled: Option<bool>,
    pub enforce_sso: Option<bool>,
}

impl SsoConnectionChange {
    pub fn is_empty(&self) -> bool {
        self.display_name.is_none()
            && self.oidc_issuer.is_none()
            && self.client_id.is_none()
            && self.client_secret_sealed.is_none()
            && self.scopes.is_none()
            && self.trust_emails.is_none()
            && self.enabled.is_none()
            && self.enforce_sso.is_none()
    }
}

/// Where a domain's proof stands (see the migration).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainStatus {
    Pending,
    Verified,
    Suspended,
}

impl DomainStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            DomainStatus::Pending => "pending",
            DomainStatus::Verified => "verified",
            DomainStatus::Suspended => "suspended",
        }
    }
}

impl TryFrom<Text> for DomainStatus {
    type Error = UnknownValue;

    fn try_from(value: Text) -> Result<Self, Self::Error> {
        match value.as_str() {
            "pending" => Ok(DomainStatus::Pending),
            "verified" => Ok(DomainStatus::Verified),
            "suspended" => Ok(DomainStatus::Suspended),
            _ => Err(UnknownValue),
        }
    }
}

/// What one look at a domain's TXT record found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainCheck {
    /// A record with exactly this domain's value.
    Found,
    /// No TXT record at the name (NXDOMAIN or no data).
    Missing,
    /// TXT records, none with this domain's value.
    Mismatch,
    /// The resolver didn't answer (timeout, SERVFAIL): nothing is concluded.
    LookupFailed,
}

impl DomainCheck {
    pub fn as_str(self) -> &'static str {
        match self {
            DomainCheck::Found => "found",
            DomainCheck::Missing => "missing",
            DomainCheck::Mismatch => "mismatch",
            DomainCheck::LookupFailed => "lookup_failed",
        }
    }

    pub fn parse(value: &str) -> Option<DomainCheck> {
        match value {
            "found" => Some(DomainCheck::Found),
            "missing" => Some(DomainCheck::Missing),
            "mismatch" => Some(DomainCheck::Mismatch),
            "lookup_failed" => Some(DomainCheck::LookupFailed),
            _ => None,
        }
    }
}

/// An email domain of a connection.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SsoDomain {
    #[sqlx(try_from = "Text")]
    pub id: SsoDomainId,
    #[sqlx(try_from = "Text")]
    pub issuer: Issuer,
    #[sqlx(try_from = "Text")]
    pub connection_id: SsoConnectionId,
    /// Lowercase ASCII.
    pub domain: String,
    /// The value of the TXT record proves the domain with (not a secret).
    pub token: String,
    #[sqlx(try_from = "Text")]
    pub status: DomainStatus,
    last_check: Option<String>,
    pub checked_at: Option<OffsetDateTime>,
    pub verified_at: Option<OffsetDateTime>,
    pub failing_since: Option<OffsetDateTime>,
    pub next_check_at: OffsetDateTime,
    pub created_at: OffsetDateTime,
}

impl SsoDomain {
    /// The outcome of the last check, if there was one.
    pub fn last_check(&self) -> Option<DomainCheck> {
        self.last_check.as_deref().and_then(DomainCheck::parse)
    }
}

/// A domain's state after a check.
#[derive(Debug, Clone)]
pub struct DomainState {
    pub status: DomainStatus,
    pub last_check: DomainCheck,
    pub checked_at: OffsetDateTime,
    pub verified_at: Option<OffsetDateTime>,
    pub failing_since: Option<OffsetDateTime>,
    pub next_check_at: OffsetDateTime,
}

#[allow(
    clippy::unused_self,
    reason = "writes run on the caller's executor; they are Store methods for one namespace"
)]
impl Store {
    pub async fn create_sso_connection<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        new: &NewSsoConnection,
        now: OffsetDateTime,
    ) -> Result<SsoConnection> {
        let row = sqlx::query_as::<_, SsoConnection>(
            "insert into sso_connections (id, issuer, tenant_ref, protocol, display_name,
                 oidc_issuer, client_id, client_secret_sealed, scopes, trust_emails, enabled,
                 enforce_sso, created_at, updated_at)
             values ($1, $2, $3, 'oidc', $4, $5, $6, $7, $8, $9, $10, $11, $12, $12)
             returning *",
        )
        .bind(new.id.as_str())
        .bind(issuer.as_str())
        .bind(&new.tenant_ref)
        .bind(&new.display_name)
        .bind(&new.oidc_issuer)
        .bind(&new.client_id)
        .bind(new.client_secret_sealed.as_deref())
        .bind(&new.scopes)
        .bind(new.trust_emails)
        .bind(new.enabled)
        .bind(new.enforce_sso)
        .bind(now)
        .fetch_one(ex)
        .await?;
        Ok(row)
    }

    /// The connection `id` of the workspace `tenant_ref`; `None` for
    /// another workspace's.
    pub async fn find_sso_connection(
        &self,
        issuer: Issuer,
        tenant_ref: &str,
        id: &SsoConnectionId,
    ) -> Result<Option<SsoConnection>> {
        let row = sqlx::query_as::<_, SsoConnection>(
            "select * from sso_connections where id = $1 and issuer = $2 and tenant_ref = $3",
        )
        .bind(id.as_str())
        .bind(issuer.as_str())
        .bind(tenant_ref)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }

    /// The connection `id`, whoever's: for the sign-in side, which knows
    /// the id from its own state row (never from the request alone).
    pub async fn find_sso_connection_by_id(
        &self,
        issuer: Issuer,
        id: &SsoConnectionId,
    ) -> Result<Option<SsoConnection>> {
        let row = sqlx::query_as::<_, SsoConnection>(
            "select * from sso_connections where id = $1 and issuer = $2",
        )
        .bind(id.as_str())
        .bind(issuer.as_str())
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }

    /// The workspace's connections, oldest first.
    pub async fn list_sso_connections(
        &self,
        issuer: Issuer,
        tenant_ref: &str,
    ) -> Result<Vec<SsoConnection>> {
        let rows = sqlx::query_as::<_, SsoConnection>(
            "select * from sso_connections where issuer = $1 and tenant_ref = $2
             order by created_at, id",
        )
        .bind(issuer.as_str())
        .bind(tenant_ref)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    /// Changes a connection of the workspace; `None` when it isn't the
    /// workspace's (or is gone).
    pub async fn update_sso_connection<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        tenant_ref: &str,
        id: &SsoConnectionId,
        change: &SsoConnectionChange,
        now: OffsetDateTime,
    ) -> Result<Option<SsoConnection>> {
        let row = sqlx::query_as::<_, SsoConnection>(
            "update sso_connections set
                 display_name = coalesce($4, display_name),
                 oidc_issuer = coalesce($5, oidc_issuer),
                 client_id = coalesce($6, client_id),
                 client_secret_sealed = case when $7 then $8 else client_secret_sealed end,
                 scopes = coalesce($9, scopes),
                 trust_emails = coalesce($10, trust_emails),
                 enabled = coalesce($11, enabled),
                 enforce_sso = coalesce($12, enforce_sso),
                 updated_at = $13
             where id = $1 and issuer = $2 and tenant_ref = $3
             returning *",
        )
        .bind(id.as_str())
        .bind(issuer.as_str())
        .bind(tenant_ref)
        .bind(change.display_name.as_deref())
        .bind(change.oidc_issuer.as_deref())
        .bind(change.client_id.as_deref())
        .bind(change.client_secret_sealed.is_some())
        .bind(change.client_secret_sealed.clone().flatten())
        .bind(change.scopes.as_deref())
        .bind(change.trust_emails)
        .bind(change.enabled)
        .bind(change.enforce_sso)
        .bind(now)
        .fetch_optional(ex)
        .await?;
        Ok(row)
    }

    /// Deletes a connection of the workspace, its domains with it (the
    /// caller unlinks the identities it linked in the same transaction:
    /// [`Store::delete_linked_identities_of_provider`]).
    pub async fn delete_sso_connection<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        tenant_ref: &str,
        id: &SsoConnectionId,
    ) -> Result<bool> {
        let done = sqlx::query(
            "delete from sso_connections where id = $1 and issuer = $2 and tenant_ref = $3",
        )
        .bind(id.as_str())
        .bind(issuer.as_str())
        .bind(tenant_ref)
        .execute(ex)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// Adds a domain to a connection, pending. `StoreError::Conflict` with
    /// [`DOMAIN_OF_CONNECTION_CONSTRAINT`] when the connection lists it
    /// already.
    pub async fn create_sso_domain<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        connection_id: &SsoConnectionId,
        domain: &str,
        token: &str,
        now: OffsetDateTime,
    ) -> Result<SsoDomain> {
        let row = sqlx::query_as::<_, SsoDomain>(
            "insert into sso_domains (id, issuer, connection_id, domain, token, status,
                 next_check_at, created_at)
             values ($1, $2, $3, $4, $5, 'pending', $6, $6)
             returning *",
        )
        .bind(SsoDomainId::generate().as_str())
        .bind(issuer.as_str())
        .bind(connection_id.as_str())
        .bind(domain)
        .bind(token)
        .bind(now)
        .fetch_one(ex)
        .await?;
        Ok(row)
    }

    /// The domains of these connections, oldest first.
    pub async fn list_sso_domains(
        &self,
        issuer: Issuer,
        connections: &[SsoConnectionId],
    ) -> Result<Vec<SsoDomain>> {
        let ids: Vec<&str> = connections.iter().map(SsoConnectionId::as_str).collect();
        let rows = sqlx::query_as::<_, SsoDomain>(
            "select * from sso_domains where issuer = $1 and connection_id = any($2)
             order by created_at, id",
        )
        .bind(issuer.as_str())
        .bind(&ids)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    /// The domain `id` of the connection.
    pub async fn find_sso_domain(
        &self,
        issuer: Issuer,
        connection_id: &SsoConnectionId,
        id: &SsoDomainId,
    ) -> Result<Option<SsoDomain>> {
        let row = sqlx::query_as::<_, SsoDomain>(
            "select * from sso_domains where id = $1 and issuer = $2 and connection_id = $3",
        )
        .bind(id.as_str())
        .bind(issuer.as_str())
        .bind(connection_id.as_str())
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }

    /// Removes a domain from the connection.
    pub async fn delete_sso_domain<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        connection_id: &SsoConnectionId,
        id: &SsoDomainId,
    ) -> Result<bool> {
        let done = sqlx::query(
            "delete from sso_domains where id = $1 and issuer = $2 and connection_id = $3",
        )
        .bind(id.as_str())
        .bind(issuer.as_str())
        .bind(connection_id.as_str())
        .execute(ex)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// Writes the result of a check, if the domain is still in the status
    /// `from` it was read in (a request and the job checking at once: one
    /// wins, the other changes nothing). `StoreError::Conflict` with
    /// [`DOMAIN_VERIFIED_CONSTRAINT`] when it would become verified while
    /// another connection holds the domain verified.
    pub async fn set_sso_domain_state<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        id: &SsoDomainId,
        from: DomainStatus,
        state: &DomainState,
    ) -> Result<Option<SsoDomain>> {
        let row = sqlx::query_as::<_, SsoDomain>(
            "update sso_domains set status = $4, last_check = $5, checked_at = $6,
                 verified_at = $7, failing_since = $8, next_check_at = $9
             where id = $1 and issuer = $2 and status = $3
             returning *",
        )
        .bind(id.as_str())
        .bind(issuer.as_str())
        .bind(from.as_str())
        .bind(state.status.as_str())
        .bind(state.last_check.as_str())
        .bind(state.checked_at)
        .bind(state.verified_at)
        .bind(state.failing_since)
        .bind(state.next_check_at)
        .fetch_optional(ex)
        .await?;
        Ok(row)
    }

    /// Up to `limit` domains whose next check is due, most overdue first.
    pub async fn list_due_sso_domains(
        &self,
        issuer: Issuer,
        now: OffsetDateTime,
        limit: i64,
    ) -> Result<Vec<SsoDomain>> {
        let rows = sqlx::query_as::<_, SsoDomain>(
            "select * from sso_domains where issuer = $1 and next_check_at <= $2
             order by next_check_at, id limit $3",
        )
        .bind(issuer.as_str())
        .bind(now)
        .bind(limit.max(0))
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    /// The connection that holds `domain` verified, whatever its state.
    pub async fn verified_sso_domain_holder(
        &self,
        issuer: Issuer,
        domain: &str,
    ) -> Result<Option<SsoConnectionId>> {
        let id: Option<String> = sqlx::query_scalar(
            "select connection_id from sso_domains
             where issuer = $1 and domain = $2 and status = 'verified'",
        )
        .bind(issuer.as_str())
        .bind(domain)
        .fetch_optional(&self.pool)
        .await?;
        Ok(id.map(SsoConnectionId::from_db))
    }

    /// Where an address of `domain` signs in: the enabled connection that
    /// holds the domain verified. `None` for every other domain, so a
    /// disabled connection, a pending or suspended domain routes nowhere.
    pub async fn find_sso_route(
        &self,
        issuer: Issuer,
        domain: &str,
    ) -> Result<Option<SsoConnection>> {
        let row = sqlx::query_as::<_, SsoConnection>(
            "select c.* from sso_domains d
             join sso_connections c on c.id = d.connection_id and c.issuer = d.issuer
             where d.issuer = $1 and d.domain = $2 and d.status = 'verified' and c.enabled",
        )
        .bind(issuer.as_str())
        .bind(domain)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }

    /// Whether `domain` is a verified domain of this connection (the
    /// callback's domain rule).
    pub async fn is_verified_sso_domain_of(
        &self,
        issuer: Issuer,
        connection_id: &SsoConnectionId,
        domain: &str,
    ) -> Result<bool> {
        let found: Option<i32> = sqlx::query_scalar(
            "select 1 from sso_domains
             where issuer = $1 and connection_id = $2 and domain = $3 and status = 'verified'",
        )
        .bind(issuer.as_str())
        .bind(connection_id.as_str())
        .bind(domain)
        .fetch_optional(&self.pool)
        .await?;
        Ok(found.is_some())
    }
}
