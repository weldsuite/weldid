//! `/admin/v1/tenant-selections/{challenge}` (scope `weldid:tenants`): the
//! relying party's side of the tenant selection step. See ARCHITECTURE.md
//! ("Tenant selection").
//!
//! An authorization request for a resource waits, after its consent check,
//! for the tenant (WeldSuite: the workspace) its grant is for. WeldID sends
//! the browser to `registration.platform.tenant_selection_url` with a
//! one-time challenge; the relying party's page reads the request with it
//! and records the person's choice, and WeldID puts that tenant in the
//! grant's access tokens (`tenant`). WeldID never learns what a tenant is:
//! `tenantRef` is opaque, as on SSO connections.
//!
//! | Method | Answer |
//! |---|---|
//! | GET | `{userId, clientId, clientName, redirectHost, resource, expiresAt}` |
//! | POST `{"decision":"allow","tenantRef"}` or `{"decision":"deny"}` | `{redirectTo}`: `P/tenant?ar=` on `public_url`, where the browser goes next |
//!
//! Both answer 404 alike for a challenge that is unknown, expired or
//! already decided, whose auth request is completed or expired, or whose
//! sign-in ended (the session revoked or now another user's). A decision
//! is recorded once: the challenge is cleared in the same statement, and
//! the decision is audited (`tenant_selected`, `tenant_selection_denied`) in
//! that transaction. Neither goes to the outbox: like consent, it isn't
//! part of the user WeldSuite mirrors.

use axum::extract::{Path, State};
use axum::response::Response;
use serde::Deserialize;
use serde_json::json;
use weldid_core::sso::is_valid_tenant_ref;
use weldid_store::StoreError;
use weldid_store::auth_requests::{AuthRequest, TenantDecision};

use super::{ADMIN_ISSUER, AdminAuth, AdminJson, bad_request, not_found, plain, scope, timestamp};
use crate::audit::Audit;
use crate::error::{AdminError, AppError};
use crate::signin::consent::{client_display_name, redirect_host};
use crate::signin::step_path;
use crate::signin::tenant::TENANT_PATH;
use crate::state::AppState;
use crate::tokens::{TENANT_CHALLENGE_PREFIX, hash_opaque};

/// The longest challenge looked up (WeldID's are 47 characters).
const MAX_CHALLENGE_LEN: usize = 128;

/// `POST …/{challenge}`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Decide {
    /// `allow` or `deny`.
    pub decision: String,
    /// With `allow`: the tenant, 1 to 64 of `[A-Za-z0-9_-]`.
    #[serde(default)]
    pub tenant_ref: Option<String>,
}

/// The lookup hash of a challenge from the path. Something that can't be
/// one of WeldID's names nothing (404).
fn challenge_hash(raw: &str) -> Result<Vec<u8>, AdminError> {
    let plausible = raw.starts_with(TENANT_CHALLENGE_PREFIX)
        && raw.len() <= MAX_CHALLENGE_LEN
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if plausible {
        Ok(hash_opaque(raw))
    } else {
        Err(not_found())
    }
}

/// The name the consent page shows for the request's client (its own
/// `client_name` for a registered or metadata-document client, the
/// configured name for a config client), else its id.
async fn client_name(state: &AppState, client_id: &str) -> String {
    match crate::registration::resolve_client(state, ADMIN_ISSUER, client_id, None).await {
        Ok(Some(client)) => client_display_name(&client),
        Ok(None) | Err(_) => client_id.to_owned(),
    }
}

/// `GET …/{challenge}`: who is choosing, for which client and resource.
pub async fn get(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path(challenge): Path<String>,
) -> Result<Response, AdminError> {
    auth.require(&state, scope::TENANTS)?;
    let hash = challenge_hash(&challenge)?;
    let auth_request = state
        .store
        .find_auth_request_by_tenant_challenge(ADMIN_ISSUER, &hash, state.now())
        .await?
        .ok_or_else(not_found)?;
    let (Some(user_id), Some(expires_at)) = (
        auth_request.tenant_user_id.as_ref(),
        auth_request.tenant_challenge_expires_at,
    ) else {
        return Err(not_found());
    };
    Ok(plain(&json!({
        "userId": user_id.as_str(),
        "clientId": auth_request.client_id,
        "clientName": client_name(&state, &auth_request.client_id).await,
        "redirectHost": redirect_host(&auth_request.redirect_uri),
        "resource": auth_request.resource,
        "expiresAt": timestamp(expires_at),
    })))
}

/// The decision a body asks for.
fn decision_of(body: Decide) -> Result<TenantDecision, AdminError> {
    match (body.decision.as_str(), body.tenant_ref) {
        ("allow", Some(tenant_ref)) if is_valid_tenant_ref(&tenant_ref) => {
            Ok(TenantDecision::Allow(tenant_ref))
        }
        ("allow", _) => Err(bad_request(
            "invalid_tenant_ref",
            "tenantRef must be 1 to 64 of A-Z a-z 0-9 _ -.",
        )),
        ("deny", None) => Ok(TenantDecision::Deny),
        ("deny", Some(_)) => Err(bad_request(
            "invalid_request",
            "A denial names no tenantRef.",
        )),
        _ => Err(bad_request(
            "invalid_request",
            "decision must be allow or deny.",
        )),
    }
}

/// The audit event of a decision: the person (the user the challenge was
/// made for), their session, the client asking, and the caller's IP.
fn audit_of(
    auth: &AdminAuth,
    auth_request: &AuthRequest,
    decision: &TenantDecision,
    now: time::OffsetDateTime,
) -> weldid_store::audit::NewAuditEvent {
    let (kind, data) = match decision {
        TenantDecision::Allow(tenant_ref) => (
            "tenant_selected",
            json!({ "auth_request": auth_request.id.as_str(), "tenant_ref": tenant_ref }),
        ),
        TenantDecision::Deny => (
            "tenant_selection_denied",
            json!({ "auth_request": auth_request.id.as_str() }),
        ),
    };
    let mut audit = Audit::new(kind, now, None)
        .session(&auth_request.session_id)
        .client(&auth_request.client_id)
        .data(data);
    if let Some(user_id) = &auth_request.tenant_user_id {
        audit = audit.user(user_id);
    }
    let mut event = audit.into_event();
    event.ip = auth.ip.map(|ip| ip.to_string());
    event
}

/// `POST …/{challenge}`: records the decision once and says where the
/// browser goes next.
pub async fn decide(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path(challenge): Path<String>,
    AdminJson(body): AdminJson<Decide>,
) -> Result<Response, AdminError> {
    auth.require(&state, scope::TENANTS)?;
    let decision = decision_of(body)?;
    let hash = challenge_hash(&challenge)?;
    let now = state.now();
    let store = &state.store;
    let mut tx = store.begin().await?;
    let auth_request = store
        .decide_tenant_challenge(&mut *tx, ADMIN_ISSUER, &hash, &decision, now)
        .await?
        .ok_or_else(not_found)?;
    store
        .append_audit_event(
            &mut *tx,
            ADMIN_ISSUER,
            &audit_of(&auth, &auth_request, &decision, now),
        )
        .await?;
    tx.commit()
        .await
        .map_err(|error| AppError::from(StoreError::from(error)))?;
    let redirect_to = format!(
        "{}{}",
        state.config.public_url,
        step_path(ADMIN_ISSUER, TENANT_PATH, Some(&auth_request.id))
    );
    Ok(plain(&json!({ "redirectTo": redirect_to })))
}
