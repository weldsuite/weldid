//! Enterprise SSO (phase 5): `sso_connections`, the identity providers of
//! workspaces (OpenID Connect or SAML 2.0), `sso_domains`, the email domains
//! each serves and their DNS proof, and `saml_assertion_uses`, the SAML
//! replay cache. Platform issuer only (the tables refuse any other). See
//! `migrations/0006_sso_connections.sql`, `migrations/0007_sso_saml.sql`
//! and ARCHITECTURE.md ("Enterprise SSO").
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

/// The protocol of an OpenID Connect connection.
pub const PROTOCOL_OIDC: &str = "oidc";
/// The protocol of a SAML 2.0 connection.
pub const PROTOCOL_SAML: &str = "saml";

/// A workspace's identity provider.
#[derive(Clone, sqlx::FromRow)]
pub struct SsoConnection {
    #[sqlx(try_from = "Text")]
    pub id: SsoConnectionId,
    #[sqlx(try_from = "Text")]
    pub issuer: Issuer,
    /// The workspace (WeldSuite's `workspaces.id`), opaque here.
    pub tenant_ref: String,
    /// `oidc` or `saml`.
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
    /// SAML: the IdP's entity id, the exact issuer of its assertions.
    pub saml_idp_entity_id: Option<String>,
    /// SAML: the IdP's single sign-on URL (HTTP-Redirect binding).
    pub saml_sso_url: Option<String>,
    /// SAML: the certificates (DER) whose keys may sign the IdP's
    /// assertions (1 to 5, for rollover).
    pub saml_certificates: Option<Vec<Vec<u8>>>,
    /// SAML: where the IdP's metadata was fetched from, when it was a URL.
    pub saml_metadata_url: Option<String>,
}

impl SsoConnection {
    /// The extra scopes, in order.
    pub fn scope_list(&self) -> Vec<String> {
        self.scopes.split_whitespace().map(str::to_owned).collect()
    }

    /// Whether this is a SAML connection (else OpenID Connect).
    pub fn is_saml(&self) -> bool {
        self.protocol == PROTOCOL_SAML
    }

    /// The SAML signing certificates (none for OpenID Connect).
    pub fn saml_certificates(&self) -> &[Vec<u8>] {
        self.saml_certificates.as_deref().unwrap_or_default()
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
            .field("saml_idp_entity_id", &self.saml_idp_entity_id)
            .field("saml_sso_url", &self.saml_sso_url)
            .field("saml_certificates", &self.saml_certificates().len())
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

/// A SAML connection being created, from its IdP's metadata.
pub struct NewSamlConnection {
    pub id: SsoConnectionId,
    pub tenant_ref: String,
    pub display_name: String,
    pub idp_entity_id: String,
    pub sso_url: String,
    /// DER, 1 to 5.
    pub certificates: Vec<Vec<u8>>,
    pub metadata_url: Option<String>,
    pub trust_emails: bool,
    pub enabled: bool,
    pub enforce_sso: bool,
}

/// A change to a connection: `None` leaves a field as it is. The OpenID
/// Connect fields apply to an OpenID Connect connection, the SAML fields to
/// a SAML one (the table refuses a mix).
#[allow(
    clippy::option_option,
    reason = "the secret and the metadata URL are left, cleared or replaced: three different changes"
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
    pub saml_idp_entity_id: Option<String>,
    pub saml_sso_url: Option<String>,
    pub saml_certificates: Option<Vec<Vec<u8>>>,
    /// `Some(None)`: the metadata now comes from an upload, not a URL.
    pub saml_metadata_url: Option<Option<String>>,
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
            && self.saml_idp_entity_id.is_none()
            && self.saml_sso_url.is_none()
            && self.saml_certificates.is_none()
            && self.saml_metadata_url.is_none()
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

    /// Creates a SAML connection.
    pub async fn create_saml_connection<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        new: &NewSamlConnection,
        now: OffsetDateTime,
    ) -> Result<SsoConnection> {
        let row = sqlx::query_as::<_, SsoConnection>(
            "insert into sso_connections (id, issuer, tenant_ref, protocol, display_name,
                 saml_idp_entity_id, saml_sso_url, saml_certificates, saml_metadata_url,
                 trust_emails, enabled, enforce_sso, created_at, updated_at)
             values ($1, $2, $3, 'saml', $4, $5, $6, $7, $8, $9, $10, $11, $12, $12)
             returning *",
        )
        .bind(new.id.as_str())
        .bind(issuer.as_str())
        .bind(&new.tenant_ref)
        .bind(&new.display_name)
        .bind(&new.idp_entity_id)
        .bind(&new.sso_url)
        .bind(&new.certificates)
        .bind(new.metadata_url.as_deref())
        .bind(new.trust_emails)
        .bind(new.enabled)
        .bind(new.enforce_sso)
        .bind(now)
        .fetch_one(ex)
        .await?;
        Ok(row)
    }

    /// Records the use of a SAML assertion at a connection: `false` when
    /// that connection saw the assertion's ID already (a replay). The
    /// insert is the check, so of two concurrent uses exactly one gets
    /// `true`. Kept until `expires_at`.
    pub async fn use_saml_assertion<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        connection_id: &SsoConnectionId,
        assertion_id: &str,
        now: OffsetDateTime,
        expires_at: OffsetDateTime,
    ) -> Result<bool> {
        let done = sqlx::query(
            "insert into saml_assertion_uses (issuer, connection_id, assertion_id, used_at, expires_at)
             values ($1, $2, $3, $4, $5)
             on conflict do nothing",
        )
        .bind(issuer.as_str())
        .bind(connection_id.as_str())
        .bind(assertion_id)
        .bind(now)
        .bind(expires_at)
        .execute(ex)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// Deletes the replay cache's entries that have expired.
    pub async fn purge_saml_assertion_uses(
        &self,
        issuer: Issuer,
        now: OffsetDateTime,
    ) -> Result<u64> {
        let done =
            sqlx::query("delete from saml_assertion_uses where issuer = $1 and expires_at <= $2")
                .bind(issuer.as_str())
                .bind(now)
                .execute(&self.pool)
                .await?;
        Ok(done.rows_affected())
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
                 updated_at = $13,
                 saml_idp_entity_id = coalesce($14, saml_idp_entity_id),
                 saml_sso_url = coalesce($15, saml_sso_url),
                 saml_certificates = coalesce($16, saml_certificates),
                 saml_metadata_url = case when $17 then $18 else saml_metadata_url end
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
        .bind(change.saml_idp_entity_id.as_deref())
        .bind(change.saml_sso_url.as_deref())
        .bind(change.saml_certificates.as_ref())
        .bind(change.saml_metadata_url.is_some())
        .bind(change.saml_metadata_url.clone().flatten())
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

    /// Puts a domain of the connection back to pending with a new `token`,
    /// as if just added: the identity provider behind the connection
    /// changed, and the proof was for the one before.
    pub async fn reset_sso_domain<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        connection_id: &SsoConnectionId,
        id: &SsoDomainId,
        token: &str,
        now: OffsetDateTime,
    ) -> Result<Option<SsoDomain>> {
        let row = sqlx::query_as::<_, SsoDomain>(
            "update sso_domains set status = 'pending', token = $4, last_check = null,
                 checked_at = null, verified_at = null, failing_since = null,
                 next_check_at = $5
             where id = $1 and issuer = $2 and connection_id = $3
             returning *",
        )
        .bind(id.as_str())
        .bind(issuer.as_str())
        .bind(connection_id.as_str())
        .bind(token)
        .bind(now)
        .fetch_optional(ex)
        .await?;
        Ok(row)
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
