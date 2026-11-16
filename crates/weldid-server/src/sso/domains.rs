//! The DNS proof of an SSO domain: one check ([`check_domain`]), run when
//! the admin API asks (`…/domains/{id}/verify`) and again by the jobs loop
//! ([`recheck_due`]) for every domain whose next check is due.
//!
//! What a check does to a domain ([`next_state`]):
//!
//! | Before | Found | Missing or another value | Lookup failed |
//! |---|---|---|---|
//! | pending | verified (unless another connection holds it) | pending | pending |
//! | verified | verified | verified, failing since the first miss; suspended once that is [`GRACE_PERIOD`] ago | verified |
//! | suspended | verified (unless another connection holds it) | suspended | suspended |
//!
//! A failed lookup (timeout, SERVFAIL) never counts against a domain: only
//! an answer does. Verified and suspended domains are checked every
//! [`RECHECK_INTERVAL`], pending ones too during their first
//! [`PENDING_ACTIVE_PERIOD`] (so a record an admin adds verifies without a
//! click) and daily after that, a failed lookup again after
//! [`RETRY_AFTER_FAILURE`].

use serde_json::json;
use time::{Duration, OffsetDateTime};
use weldid_core::Issuer;
use weldid_core::sso::{record_lookup_name, records_prove};
use weldid_store::StoreError;
use weldid_store::sso::{
    DOMAIN_VERIFIED_CONSTRAINT, DomainCheck, DomainState, DomainStatus, SsoDomain,
};

use super::dns::TxtAnswer;
use crate::audit::Audit;
use crate::error::AppError;
use crate::state::AppState;

/// How long a verified domain's record may be missing before the domain is
/// suspended: long enough to ride out a DNS migration or a zone mistake
/// fixed the next working day, short enough that a domain that changed
/// hands stops routing to the old owner's IdP within days.
pub const GRACE_PERIOD: Duration = Duration::hours(72);
/// How often a verified (or suspended) domain is checked again.
pub const RECHECK_INTERVAL: Duration = Duration::hours(1);
/// How long a new domain is checked hourly while it waits for its record.
pub const PENDING_ACTIVE_PERIOD: Duration = Duration::days(7);
/// How often a pending domain older than that is checked.
pub const PENDING_IDLE_INTERVAL: Duration = Duration::days(1);
/// When a check whose lookup failed is tried again.
pub const RETRY_AFTER_FAILURE: Duration = Duration::minutes(15);
/// Domains one run of the job checks at most.
pub const RECHECK_BATCH: i64 = 100;

/// What a check concluded.
#[derive(Debug, Clone)]
pub enum CheckOutcome {
    /// The domain as it is now.
    Checked(SsoDomain),
    /// The record is there, but another connection holds the domain
    /// verified: it stays as it was (the domain as it is now).
    InUse(SsoDomain),
    /// The domain changed meanwhile (another check, a deletion).
    Changed,
}

/// The domain's state after a check found `check` at `now`.
pub fn next_state(domain: &SsoDomain, check: DomainCheck, now: OffsetDateTime) -> DomainState {
    let next_pending = if now - domain.created_at < PENDING_ACTIVE_PERIOD {
        RECHECK_INTERVAL
    } else {
        PENDING_IDLE_INTERVAL
    };
    let mut state = DomainState {
        status: domain.status,
        last_check: check,
        checked_at: now,
        verified_at: domain.verified_at,
        failing_since: domain.failing_since,
        next_check_at: now + RECHECK_INTERVAL,
    };
    match (domain.status, check) {
        (_, DomainCheck::LookupFailed) => {
            state.next_check_at = now + RETRY_AFTER_FAILURE;
        }
        (_, DomainCheck::Found) => {
            if domain.status != DomainStatus::Verified {
                state.verified_at = Some(now);
            }
            state.status = DomainStatus::Verified;
            state.failing_since = None;
        }
        (DomainStatus::Pending, DomainCheck::Missing | DomainCheck::Mismatch) => {
            state.next_check_at = now + next_pending;
        }
        (DomainStatus::Verified, DomainCheck::Missing | DomainCheck::Mismatch) => {
            let since = domain.failing_since.unwrap_or(now);
            state.failing_since = Some(since);
            if now - since >= GRACE_PERIOD {
                state.status = DomainStatus::Suspended;
            }
        }
        (DomainStatus::Suspended, DomainCheck::Missing | DomainCheck::Mismatch) => {}
    }
    state
}

/// Looks up the domain's record and classifies the answer.
pub async fn look_up(state: &AppState, domain: &SsoDomain) -> DomainCheck {
    match state
        .sso
        .dns()
        .txt(&record_lookup_name(&domain.domain))
        .await
    {
        TxtAnswer::Records(records) if records_prove(&records, &domain.token) => DomainCheck::Found,
        TxtAnswer::Records(_) => DomainCheck::Mismatch,
        TxtAnswer::NotFound => DomainCheck::Missing,
        TxtAnswer::Failed => DomainCheck::LookupFailed,
    }
}

/// Checks `domain` now and records the result (with an audit event when
/// its status changes). `client_id` names the admin client that asked, if
/// one did.
pub async fn check_domain(
    state: &AppState,
    domain: &SsoDomain,
    tenant_ref: &str,
    client_id: Option<&str>,
) -> Result<CheckOutcome, AppError> {
    let issuer = domain.issuer;
    let check = look_up(state, domain).await;
    let now = state.now();
    let next = next_state(domain, check, now);
    let store = &state.store;
    let written = match store
        .set_sso_domain_state(store.pool(), issuer, &domain.id, domain.status, &next)
        .await
    {
        Ok(written) => written,
        Err(StoreError::Conflict { constraint }) if constraint == DOMAIN_VERIFIED_CONSTRAINT => {
            // Another connection holds it: record the check, keep the status.
            let kept = DomainState {
                status: domain.status,
                verified_at: domain.verified_at,
                failing_since: domain.failing_since,
                ..next
            };
            return Ok(
                match store
                    .set_sso_domain_state(store.pool(), issuer, &domain.id, domain.status, &kept)
                    .await?
                {
                    Some(domain) => CheckOutcome::InUse(domain),
                    None => CheckOutcome::Changed,
                },
            );
        }
        Err(error) => return Err(error.into()),
    };
    let Some(updated) = written else {
        return Ok(CheckOutcome::Changed);
    };
    let kind = match (domain.status, updated.status) {
        (before, DomainStatus::Verified) if before != DomainStatus::Verified => {
            Some("sso_domain_verified")
        }
        (DomainStatus::Verified, DomainStatus::Suspended) => Some("sso_domain_suspended"),
        (DomainStatus::Verified, DomainStatus::Verified)
            if domain.failing_since.is_none() && updated.failing_since.is_some() =>
        {
            Some("sso_domain_failing")
        }
        _ => None,
    };
    if let Some(kind) = kind {
        let mut audit = Audit::new(kind, now, None).data(json!({
            "connectionId": updated.connection_id.as_str(),
            "tenantRef": tenant_ref,
            "domain": updated.domain,
            "check": check.as_str(),
        }));
        if let Some(client_id) = client_id {
            audit = audit.client(client_id);
        }
        audit.record(state, issuer).await?;
    }
    Ok(CheckOutcome::Checked(updated))
}

/// Checks every domain whose next check is due (at most [`RECHECK_BATCH`]
/// per run). Several replicas running it at once is harmless: a check
/// writes only if the domain is still in the status it was read in.
pub async fn recheck_due(state: &AppState) {
    let issuer = Issuer::Platform;
    let due = match state
        .store
        .list_due_sso_domains(issuer, state.now(), RECHECK_BATCH)
        .await
    {
        Ok(due) => due,
        Err(error) => {
            tracing::error!(error = %error, "SSO domain check: listing failed");
            return;
        }
    };
    for domain in due {
        let tenant = match state
            .store
            .find_sso_connection_by_id(issuer, &domain.connection_id)
            .await
        {
            Ok(Some(connection)) => connection.tenant_ref,
            Ok(None) => continue,
            Err(error) => {
                tracing::error!(error = %error, "SSO domain check: connection lookup failed");
                continue;
            }
        };
        match check_domain(state, &domain, &tenant, None).await {
            Ok(CheckOutcome::Checked(after)) if after.status != domain.status => {
                tracing::info!(
                    domain = %after.domain,
                    from = domain.status.as_str(),
                    to = after.status.as_str(),
                    "SSO domain status changed"
                );
            }
            Ok(_) => {}
            Err(error) => {
                tracing::error!(domain = %domain.domain, error = %error.code(), "SSO domain check failed");
            }
        }
    }
}
