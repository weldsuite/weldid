//! `/admin/v1/tenants/{tenantRef}/sso/…`: a workspace's enterprise SSO
//! connections and their email domains (scope `weldid:sso`). The WeldSuite
//! backend calls it for the workspace whose admin is at work; WeldID never
//! interprets `tenantRef` (WeldSuite's `workspaces.id`) but scopes every
//! read and write by it, so a request that names one workspace never sees
//! or changes another's connection (rule 13): another workspace's
//! connection id answers 404 as an unknown one does.
//!
//! | Method | Path | |
//! |---|---|---|
//! | GET | `…/connections` | the workspace's connections, with their domains |
//! | POST | `…/connections` | create (201) |
//! | GET, PATCH, DELETE | `…/connections/{id}` | read, change, delete (204; its domains and linked sign-ins go with it) |
//! | POST | `…/connections/{id}/domains` | add a domain, pending (201): the record to publish |
//! | DELETE | `…/connections/{id}/domains/{domainId}` | remove a domain (204) |
//! | POST | `…/connections/{id}/domains/{domainId}/verify` | check its DNS record now (200 with the domain; 409 `domain_in_use`) |
//!
//! The client secret is write-only: a connection says `hasClientSecret`,
//! never the secret. Every change appends an audit event (the client, the
//! workspace, the connection, the names of the fields changed; never a
//! value of the secret) in its transaction.

use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};
use weldid_core::config::is_scope_token;
use weldid_core::ids::{SsoConnectionId, SsoDomainId};
use weldid_core::sso::{
    DomainProblem, clean_display_name, is_valid_tenant_ref, new_token, normalize_domain,
    record_name, record_value,
};
use weldid_federation::{ProviderConfig, ProviderKind, Secret};
use weldid_store::StoreError;
use weldid_store::sso::{
    DOMAIN_OF_CONNECTION_CONSTRAINT, DomainCheck, NewSsoConnection, SsoConnection,
    SsoConnectionChange, SsoDomain,
};

use super::users::present;
use super::{
    ADMIN_ISSUER, AdminAuth, AdminJson, bad_request, data, error_response, list, not_found, scope,
    timestamp,
};
use crate::error::{AdminError, AppError};
use crate::sso::domains::{CheckOutcome, check_domain};
use crate::sso::{BASE_SCOPES, callback_uri, secret_aad};
use crate::state::AppState;

/// The most extra scopes a connection asks for.
pub const MAX_SCOPES: usize = 20;
/// The most domains one connection serves.
pub const MAX_DOMAINS: usize = 50;

/// `POST …/connections`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CreateConnection {
    /// `oidc` (the default; SAML comes later).
    #[serde(default)]
    pub protocol: Option<String>,
    pub display_name: String,
    /// The IdP's issuer URL (https), exactly as it writes `iss`.
    pub issuer: String,
    pub client_id: String,
    /// Without one, WeldID is a public client at the IdP (PKCE only).
    #[serde(default)]
    pub client_secret: Option<String>,
    /// Extra scopes (`openid email profile` are always asked for).
    #[serde(default)]
    pub scopes: Option<Vec<String>>,
    #[serde(default)]
    pub trust_emails: Option<bool>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub enforce_sso: Option<bool>,
}

/// `PATCH …/connections/{id}`: absent leaves a field; `clientSecret: null`
/// removes the secret.
#[allow(
    clippy::option_option,
    reason = "the secret is left (absent), removed (null) or replaced"
)]
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct UpdateConnection {
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default, deserialize_with = "present")]
    pub client_secret: Option<Option<String>>,
    #[serde(default)]
    pub scopes: Option<Vec<String>>,
    #[serde(default)]
    pub trust_emails: Option<bool>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub enforce_sso: Option<bool>,
}

/// `POST …/connections/{id}/domains`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AddDomain {
    pub domain: String,
}

fn invalid(message: &'static str) -> AdminError {
    bad_request("invalid_request", message)
}

/// The workspace reference of the path: opaque, but bounded. A malformed
/// one names nothing (404).
fn tenant(raw: &str) -> Result<&str, AdminError> {
    if is_valid_tenant_ref(raw) {
        Ok(raw)
    } else {
        Err(not_found())
    }
}

fn display_name_field(raw: &str) -> Result<String, AdminError> {
    clean_display_name(raw)
        .ok_or_else(|| invalid("displayName must be 1 to 64 visible characters on one line."))
}

fn client_id_field(raw: &str) -> Result<String, AdminError> {
    let ok = !raw.is_empty() && raw.len() <= 512 && raw.bytes().all(|b| b.is_ascii_graphic());
    if ok {
        Ok(raw.to_owned())
    } else {
        Err(invalid(
            "clientId must be 1 to 512 visible ASCII characters.",
        ))
    }
}

fn secret_field(raw: &str) -> Result<String, AdminError> {
    if raw.is_empty() || raw.len() > 1024 {
        Err(invalid("clientSecret must be 1 to 1024 bytes."))
    } else {
        Ok(raw.to_owned())
    }
}

/// The issuer must be an https URL without credentials, query or fragment:
/// the rules of the federation crate's generic provider. (http is accepted
/// on a loopback host for development; the production outbound client
/// refuses loopback addresses anyway, rule 11.)
fn issuer_field(raw: &str) -> Result<String, AdminError> {
    let issuer = raw.trim().to_owned();
    let probe = ProviderConfig {
        id: "probe".to_owned(),
        kind: ProviderKind::GenericOidc {
            issuer: issuer.clone(),
        },
        client_id: "probe".to_owned(),
        client_secret: None,
        scopes: Vec::new(),
    };
    if issuer.len() <= 2048 && probe.validate().is_ok() {
        Ok(issuer)
    } else {
        Err(invalid(
            "issuer must be an https URL without credentials, query or fragment.",
        ))
    }
}

/// Extra scopes, space-joined: scope tokens, at most [`MAX_SCOPES`], the
/// base scopes and repeats dropped.
fn scopes_field(raw: &[String]) -> Result<String, AdminError> {
    let mut scopes: Vec<&str> = Vec::new();
    for scope in raw {
        let scope = scope.trim();
        if !is_scope_token(scope) || scope.len() > 128 {
            return Err(invalid("scopes must be OAuth scope tokens."));
        }
        if !BASE_SCOPES.contains(&scope) && !scopes.contains(&scope) {
            scopes.push(scope);
        }
    }
    if scopes.len() > MAX_SCOPES {
        return Err(invalid("At most 20 extra scopes."));
    }
    Ok(scopes.join(" "))
}

fn seal_secret(
    state: &AppState,
    id: &SsoConnectionId,
    secret: &str,
) -> Result<Vec<u8>, AdminError> {
    // Wiped from memory when it goes out of scope.
    let secret = Secret::new(secret.to_owned());
    Ok(state
        .sealer
        .seal(secret.expose().as_bytes(), &secret_aad(id))
        .map_err(AppError::from)?)
}

/// A domain as the admin API shows it, with the record to publish.
pub fn domain_json(domain: &SsoDomain) -> Value {
    json!({
        "id": domain.id.as_str(),
        "domain": domain.domain,
        "status": domain.status.as_str(),
        "recordName": record_name(&domain.domain),
        "recordValue": record_value(&domain.token),
        "lastCheck": domain.last_check().map(DomainCheck::as_str),
        "checkedAt": domain.checked_at.map_or(Value::Null, timestamp),
        "verifiedAt": domain.verified_at.map_or(Value::Null, timestamp),
        "failingSince": domain.failing_since.map_or(Value::Null, timestamp),
        "createdAt": timestamp(domain.created_at),
    })
}

/// A connection as the admin API shows it: never its secret.
pub fn connection_json(
    state: &AppState,
    connection: &SsoConnection,
    domains: &[SsoDomain],
) -> Value {
    json!({
        "id": connection.id.as_str(),
        "tenantRef": connection.tenant_ref,
        "protocol": connection.protocol,
        "displayName": connection.display_name,
        "issuer": connection.oidc_issuer,
        "clientId": connection.client_id,
        "hasClientSecret": connection.client_secret_sealed.is_some(),
        "scopes": connection.scope_list(),
        "trustEmails": connection.trust_emails,
        "enabled": connection.enabled,
        "enforceSso": connection.enforce_sso,
        "redirectUri": callback_uri(state, &connection.id),
        "domains": domains
            .iter()
            .filter(|domain| domain.connection_id == connection.id)
            .map(domain_json)
            .collect::<Vec<_>>(),
        "createdAt": timestamp(connection.created_at),
        "updatedAt": timestamp(connection.updated_at),
    })
}

async fn find(state: &AppState, tenant_ref: &str, id: &str) -> Result<SsoConnection, AdminError> {
    let id = SsoConnectionId::parse(id).ok_or_else(not_found)?;
    state
        .store
        .find_sso_connection(ADMIN_ISSUER, tenant_ref, &id)
        .await
        .map_err(AppError::from)?
        .ok_or_else(not_found)
}

async fn domains_of(
    state: &AppState,
    connections: &[&SsoConnection],
) -> Result<Vec<SsoDomain>, AdminError> {
    let ids: Vec<SsoConnectionId> = connections
        .iter()
        .map(|connection| connection.id.clone())
        .collect();
    Ok(state
        .store
        .list_sso_domains(ADMIN_ISSUER, &ids)
        .await
        .map_err(AppError::from)?)
}

/// An audit event of this caller about `connection`.
fn audit(
    auth: &AdminAuth,
    kind: &str,
    connection: &SsoConnection,
    extra: Value,
    now: time::OffsetDateTime,
) -> weldid_store::audit::NewAuditEvent {
    let mut event = auth.audit(kind, now);
    let mut data = json!({
        "via": "admin_api",
        "tenantRef": connection.tenant_ref,
        "connectionId": connection.id.as_str(),
    });
    if let (Some(data), Value::Object(extra)) = (data.as_object_mut(), extra) {
        data.extend(extra);
    }
    event.data = data;
    event
}

/// `GET …/connections`.
pub async fn list_connections(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path(tenant_ref): Path<String>,
) -> Result<Response, AdminError> {
    auth.require(&state, scope::SSO)?;
    let tenant_ref = tenant(&tenant_ref)?;
    let connections = state
        .store
        .list_sso_connections(ADMIN_ISSUER, tenant_ref)
        .await
        .map_err(AppError::from)?;
    let domains = domains_of(&state, &connections.iter().collect::<Vec<_>>()).await?;
    let items: Vec<Value> = connections
        .iter()
        .map(|connection| connection_json(&state, connection, &domains))
        .collect();
    Ok(list(&items, false, None))
}

/// `GET …/connections/{id}`.
pub async fn get_connection(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path((tenant_ref, id)): Path<(String, String)>,
) -> Result<Response, AdminError> {
    auth.require(&state, scope::SSO)?;
    let connection = find(&state, tenant(&tenant_ref)?, &id).await?;
    let domains = domains_of(&state, &[&connection]).await?;
    Ok(data(&connection_json(&state, &connection, &domains)))
}

/// `POST …/connections`: 201 with the connection (disabled unless the
/// body says otherwise, and without domains).
pub async fn create_connection(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path(tenant_ref): Path<String>,
    AdminJson(body): AdminJson<CreateConnection>,
) -> Result<Response, AdminError> {
    auth.require(&state, scope::SSO)?;
    let tenant_ref = tenant(&tenant_ref)?;
    if body
        .protocol
        .as_deref()
        .is_some_and(|protocol| protocol != "oidc")
    {
        return Err(bad_request(
            "unsupported_protocol",
            "Only oidc connections are supported.",
        ));
    }
    let id = SsoConnectionId::generate();
    let new = NewSsoConnection {
        id: id.clone(),
        tenant_ref: tenant_ref.to_owned(),
        display_name: display_name_field(&body.display_name)?,
        oidc_issuer: issuer_field(&body.issuer)?,
        client_id: client_id_field(&body.client_id)?,
        client_secret_sealed: match body.client_secret.as_deref() {
            Some(secret) => Some(seal_secret(&state, &id, &secret_field(secret)?)?),
            None => None,
        },
        scopes: scopes_field(body.scopes.as_deref().unwrap_or_default())?,
        trust_emails: body.trust_emails.unwrap_or(false),
        enabled: body.enabled.unwrap_or(false),
        enforce_sso: body.enforce_sso.unwrap_or(false),
    };
    let now = state.now();
    let store = &state.store;
    let mut tx = store.begin().await.map_err(AppError::from)?;
    let connection = store
        .create_sso_connection(&mut *tx, ADMIN_ISSUER, &new, now)
        .await
        .map_err(AppError::from)?;
    store
        .append_audit_event(
            &mut *tx,
            ADMIN_ISSUER,
            &audit(&auth, "sso_connection_created", &connection, json!({}), now),
        )
        .await
        .map_err(AppError::from)?;
    tx.commit()
        .await
        .map_err(|error| AppError::from(StoreError::from(error)))?;
    let mut response = data(&connection_json(&state, &connection, &[]));
    *response.status_mut() = StatusCode::CREATED;
    Ok(response)
}

/// `PATCH …/connections/{id}`: also how SSO is switched on and off
/// (`enabled`) and enforced (`enforceSso`); turning `enforceSso` off (or
/// `enabled`) is the recovery when the IdP is broken.
pub async fn update_connection(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path((tenant_ref, id)): Path<(String, String)>,
    AdminJson(body): AdminJson<UpdateConnection>,
) -> Result<Response, AdminError> {
    auth.require(&state, scope::SSO)?;
    let tenant_ref = tenant(&tenant_ref)?;
    let connection = find(&state, tenant_ref, &id).await?;
    let change = SsoConnectionChange {
        display_name: body
            .display_name
            .as_deref()
            .map(display_name_field)
            .transpose()?,
        oidc_issuer: body.issuer.as_deref().map(issuer_field).transpose()?,
        client_id: body.client_id.as_deref().map(client_id_field).transpose()?,
        client_secret_sealed: match &body.client_secret {
            None => None,
            Some(None) => Some(None),
            Some(Some(secret)) => Some(Some(seal_secret(
                &state,
                &connection.id,
                &secret_field(secret)?,
            )?)),
        },
        scopes: body.scopes.as_deref().map(scopes_field).transpose()?,
        trust_emails: body.trust_emails,
        enabled: body.enabled,
        enforce_sso: body.enforce_sso,
    };
    let domains = domains_of(&state, &[&connection]).await?;
    if change.is_empty() {
        return Ok(data(&connection_json(&state, &connection, &domains)));
    }
    let changed: Vec<&str> = [
        ("displayName", change.display_name.is_some()),
        ("issuer", change.oidc_issuer.is_some()),
        ("clientId", change.client_id.is_some()),
        ("clientSecret", change.client_secret_sealed.is_some()),
        ("scopes", change.scopes.is_some()),
        ("trustEmails", change.trust_emails.is_some()),
        ("enabled", change.enabled.is_some()),
        ("enforceSso", change.enforce_sso.is_some()),
    ]
    .into_iter()
    .filter_map(|(name, set)| set.then_some(name))
    .collect();
    let now = state.now();
    let store = &state.store;
    let mut tx = store.begin().await.map_err(AppError::from)?;
    let updated = store
        .update_sso_connection(
            &mut *tx,
            ADMIN_ISSUER,
            tenant_ref,
            &connection.id,
            &change,
            now,
        )
        .await
        .map_err(AppError::from)?
        .ok_or_else(not_found)?;
    store
        .append_audit_event(
            &mut *tx,
            ADMIN_ISSUER,
            &audit(
                &auth,
                "sso_connection_updated",
                &updated,
                json!({
                    "changed": changed,
                    "enabled": updated.enabled,
                    "enforceSso": updated.enforce_sso,
                }),
                now,
            ),
        )
        .await
        .map_err(AppError::from)?;
    tx.commit()
        .await
        .map_err(|error| AppError::from(StoreError::from(error)))?;
    Ok(data(&connection_json(&state, &updated, &domains)))
}

/// `DELETE …/connections/{id}`: 204. Its domains go with it, and so do the
/// sign-ins linked through it (their accounts stay).
pub async fn delete_connection(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path((tenant_ref, id)): Path<(String, String)>,
) -> Result<Response, AdminError> {
    auth.require(&state, scope::SSO)?;
    let tenant_ref = tenant(&tenant_ref)?;
    let connection = find(&state, tenant_ref, &id).await?;
    let now = state.now();
    let store = &state.store;
    let mut tx = store.begin().await.map_err(AppError::from)?;
    let unlinked = store
        .delete_linked_identities_of_provider(&mut *tx, ADMIN_ISSUER, connection.id.as_str())
        .await
        .map_err(AppError::from)?;
    if !store
        .delete_sso_connection(&mut *tx, ADMIN_ISSUER, tenant_ref, &connection.id)
        .await
        .map_err(AppError::from)?
    {
        return Err(not_found());
    }
    store
        .append_audit_event(
            &mut *tx,
            ADMIN_ISSUER,
            &audit(
                &auth,
                "sso_connection_deleted",
                &connection,
                json!({ "identitiesUnlinked": unlinked }),
                now,
            ),
        )
        .await
        .map_err(AppError::from)?;
    tx.commit()
        .await
        .map_err(|error| AppError::from(StoreError::from(error)))?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// `POST …/connections/{id}/domains`: 201 with the domain, pending, and the
/// record to publish. Refused: an invalid name (`invalid_domain`), a public
/// mailbox provider's domain (`public_mailbox_domain`), a public suffix
/// (`public_suffix`), a domain the connection lists already (409
/// `domain_exists`). A domain another workspace holds verified may be
/// added (its new owner needs the record), but it verifies only once that
/// one's record is gone and the domain suspended there.
pub async fn add_domain(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path((tenant_ref, id)): Path<(String, String)>,
    AdminJson(body): AdminJson<AddDomain>,
) -> Result<Response, AdminError> {
    auth.require(&state, scope::SSO)?;
    let tenant_ref = tenant(&tenant_ref)?;
    let connection = find(&state, tenant_ref, &id).await?;
    let domain = normalize_domain(&body.domain).map_err(|problem| match problem {
        DomainProblem::Invalid => {
            bad_request("invalid_domain", "domain is not a valid domain name.")
        }
        DomainProblem::PublicMailbox => bad_request(
            "public_mailbox_domain",
            "A public mailbox provider's domain can't be claimed.",
        ),
        DomainProblem::PublicSuffix => {
            bad_request("public_suffix", "A public suffix can't be claimed.")
        }
    })?;
    if domains_of(&state, &[&connection]).await?.len() >= MAX_DOMAINS {
        return Err(invalid("A connection serves at most 50 domains."));
    }
    let now = state.now();
    let store = &state.store;
    let mut tx = store.begin().await.map_err(AppError::from)?;
    let added = match store
        .create_sso_domain(
            &mut *tx,
            ADMIN_ISSUER,
            &connection.id,
            &domain,
            &new_token(),
            now,
        )
        .await
    {
        Ok(added) => added,
        Err(StoreError::Conflict { constraint })
            if constraint == DOMAIN_OF_CONNECTION_CONSTRAINT =>
        {
            return Ok(error_response(
                StatusCode::CONFLICT,
                "domain_exists",
                "The connection lists this domain already.",
            ));
        }
        Err(error) => return Err(AppError::from(error).into()),
    };
    store
        .append_audit_event(
            &mut *tx,
            ADMIN_ISSUER,
            &audit(
                &auth,
                "sso_domain_added",
                &connection,
                json!({ "domain": added.domain }),
                now,
            ),
        )
        .await
        .map_err(AppError::from)?;
    tx.commit()
        .await
        .map_err(|error| AppError::from(StoreError::from(error)))?;
    let mut response = data(&domain_json(&added));
    *response.status_mut() = StatusCode::CREATED;
    Ok(response)
}

async fn find_domain(
    state: &AppState,
    connection: &SsoConnection,
    id: &str,
) -> Result<SsoDomain, AdminError> {
    let id = SsoDomainId::parse(id).ok_or_else(not_found)?;
    state
        .store
        .find_sso_domain(ADMIN_ISSUER, &connection.id, &id)
        .await
        .map_err(AppError::from)?
        .ok_or_else(not_found)
}

/// `DELETE …/connections/{id}/domains/{domainId}`: 204. Addresses of the
/// domain stop routing to the connection at once.
pub async fn remove_domain(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path((tenant_ref, id, domain_id)): Path<(String, String, String)>,
) -> Result<Response, AdminError> {
    auth.require(&state, scope::SSO)?;
    let tenant_ref = tenant(&tenant_ref)?;
    let connection = find(&state, tenant_ref, &id).await?;
    let domain = find_domain(&state, &connection, &domain_id).await?;
    let now = state.now();
    let store = &state.store;
    let mut tx = store.begin().await.map_err(AppError::from)?;
    if !store
        .delete_sso_domain(&mut *tx, ADMIN_ISSUER, &connection.id, &domain.id)
        .await
        .map_err(AppError::from)?
    {
        return Err(not_found());
    }
    store
        .append_audit_event(
            &mut *tx,
            ADMIN_ISSUER,
            &audit(
                &auth,
                "sso_domain_removed",
                &connection,
                json!({ "domain": domain.domain }),
                now,
            ),
        )
        .await
        .map_err(AppError::from)?;
    tx.commit()
        .await
        .map_err(|error| AppError::from(StoreError::from(error)))?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// `POST …/connections/{id}/domains/{domainId}/verify`: looks the record
/// up now. 200 with the domain as it is after the check (`status`,
/// `lastCheck`: `found`, `missing`, `mismatch` or `lookup_failed`); 409
/// `domain_in_use` when the record is there but another connection holds
/// the domain verified.
pub async fn verify_domain(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path((tenant_ref, id, domain_id)): Path<(String, String, String)>,
) -> Result<Response, AdminError> {
    auth.require(&state, scope::SSO)?;
    let tenant_ref = tenant(&tenant_ref)?;
    let connection = find(&state, tenant_ref, &id).await?;
    let domain = find_domain(&state, &connection, &domain_id).await?;
    match check_domain(&state, &domain, tenant_ref, Some(&auth.claims.client_id)).await? {
        CheckOutcome::Checked(domain) => Ok(data(&domain_json(&domain))),
        CheckOutcome::InUse(_) => Ok(error_response(
            StatusCode::CONFLICT,
            "domain_in_use",
            "Another connection has this domain verified.",
        )),
        CheckOutcome::Changed => Ok(error_response(
            StatusCode::CONFLICT,
            "changed_meanwhile",
            "The domain changed while it was checked. Try again.",
        )),
    }
}
