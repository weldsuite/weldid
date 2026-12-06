//! Background jobs of every replica, each on its own timer with jitter (so
//! replicas don't all hit the database at once):
//!
//! - every hour: signing keys up to the schedule ([`KeyManager::ensure_keys`](crate::keys::KeyManager::ensure_keys));
//! - every 10 minutes: purge what can no longer be used
//!   (`Store::purge_expired`), and registered clients unused for
//!   `registration.platform.unused_days`;
//! - every 6 hours: audit retention ([`AUDIT_RETENTION`]) and outbox
//!   retention ([`OUTBOX_RETENTION`]);
//! - every 5 minutes: the DNS proof of every SSO domain whose next check is
//!   due ([`crate::sso::domains::recheck_due`]: verified domains hourly, a
//!   missing record suspends one after the grace period).
//!
//! Every job is idempotent, so several replicas running it is harmless.

use std::future::Future;
use std::time::Duration;

use tokio::sync::watch;
use tokio::task::JoinHandle;
use weldid_core::Issuer;
use weldid_store::maintenance::{AUDIT_RETENTION, OUTBOX_RETENTION};

use crate::state::AppState;

pub const KEY_CHECK_INTERVAL: Duration = Duration::from_hours(1);
pub const PURGE_INTERVAL: Duration = Duration::from_mins(10);
pub const RETENTION_INTERVAL: Duration = Duration::from_hours(6);
pub const SSO_DOMAIN_INTERVAL: Duration = Duration::from_mins(5);

/// Up to a tenth of `interval`, at random.
fn jitter(interval: Duration) -> Duration {
    let random = u64::from_be_bytes(weldid_core::crypto::random_bytes::<8>());
    let tenth_ms = u64::try_from(interval.as_millis() / 10)
        .unwrap_or(u64::MAX)
        .max(1);
    Duration::from_millis(random % tenth_ms)
}

/// Runs `job` every `interval` (plus jitter) until `shutdown` turns true.
fn every<F, Fut>(
    name: &'static str,
    interval: Duration,
    mut shutdown: watch::Receiver<bool>,
    job: F,
) -> JoinHandle<()>
where
    F: Fn() -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send,
{
    tokio::spawn(async move {
        loop {
            let wait = interval + jitter(interval);
            tokio::select! {
                () = tokio::time::sleep(wait) => job().await,
                _ = shutdown.changed() => {
                    tracing::debug!(job = name, "job stopped");
                    return;
                }
            }
            if *shutdown.borrow() {
                return;
            }
        }
    })
}

/// Checks and rotates signing keys.
pub async fn check_keys(state: &AppState) {
    match state.keys.ensure_keys(state.now()).await {
        Ok(0) => {}
        Ok(created) => tracing::info!(created, "signing keys created"),
        Err(error) => tracing::error!(error = %error, "signing key check failed"),
    }
}

/// Deletes expired auth requests, flows, codes, assertions (client
/// assertions and the SAML replay cache), and dead sessions and refresh
/// tokens (a session a native app's refresh token still needs is not dead).
pub async fn purge(state: &AppState) {
    for issuer in Issuer::ALL {
        let kept_by = state.config.session_keeping_clients(issuer);
        match state
            .store
            .purge_expired(issuer, state.now(), &kept_by)
            .await
        {
            Ok(report) => tracing::debug!(%issuer, ?report, "purged"),
            Err(error) => tracing::error!(%issuer, error = %error, "purge failed"),
        }
        // Started social sign-ins and the identities they stored.
        match state
            .store
            .purge_federation_states(issuer, state.now())
            .await
        {
            Ok(deleted) => tracing::debug!(%issuer, deleted, "federation states purged"),
            Err(error) => tracing::error!(%issuer, error = %error, "federation purge failed"),
        }
        // Expired passkey ceremonies and authenticator-app setups.
        match state
            .store
            .purge_second_factor_leftovers(issuer, state.now())
            .await
        {
            Ok(deleted) => tracing::debug!(%issuer, deleted, "second-factor leftovers purged"),
            Err(error) => tracing::error!(%issuer, error = %error, "second-factor purge failed"),
        }
    }
    // The SAML replay cache (platform only): assertion ids past the time
    // their assertion could still pass.
    match state
        .store
        .purge_saml_assertion_uses(Issuer::Platform, state.now())
        .await
    {
        Ok(deleted) => tracing::debug!(deleted, "SAML assertion ids purged"),
        Err(error) => tracing::error!(error = %error, "SAML replay cache purge failed"),
    }
    purge_unused_registered_clients(state).await;
}

/// Deletes registered clients nobody used for
/// `registration.platform.unused_days`, with their grants (their refresh
/// tokens are revoked). Only while registration is on: turning it off
/// already refuses every registered client, and leaves the rows for when it
/// comes back.
pub async fn purge_unused_registered_clients(state: &AppState) {
    let Some(registration) = state
        .config
        .registration_of(Issuer::Platform)
        .filter(|registration| registration.dynamic)
    else {
        return;
    };
    let now = state.now();
    match state
        .store
        .purge_unused_registered_clients(Issuer::Platform, now - registration.unused(), now)
        .await
    {
        Ok(0) => {}
        Ok(deleted) => tracing::info!(deleted, "unused registered clients purged"),
        Err(error) => tracing::error!(error = %error, "registered client purge failed"),
    }
}

/// Deletes audit events and outbox events past retention.
pub async fn retention(state: &AppState) {
    let now = state.now();
    for issuer in Issuer::ALL {
        match state
            .store
            .purge_audit_events(issuer, now - AUDIT_RETENTION)
            .await
        {
            Ok(deleted) => tracing::debug!(%issuer, deleted, "audit retention"),
            Err(error) => tracing::error!(%issuer, error = %error, "audit retention failed"),
        }
        match state
            .store
            .purge_outbox_events(issuer, now - OUTBOX_RETENTION)
            .await
        {
            Ok(deleted) => tracing::debug!(%issuer, deleted, "outbox retention"),
            Err(error) => tracing::error!(%issuer, error = %error, "outbox retention failed"),
        }
    }
}

/// Starts every job; they stop when `shutdown` turns true.
pub fn spawn(state: &AppState, shutdown: &watch::Receiver<bool>) -> Vec<JoinHandle<()>> {
    let keys = state.clone();
    let purger = state.clone();
    let retainer = state.clone();
    let checker = state.clone();
    vec![
        every("keys", KEY_CHECK_INTERVAL, shutdown.clone(), move || {
            let state = keys.clone();
            async move { check_keys(&state).await }
        }),
        every("purge", PURGE_INTERVAL, shutdown.clone(), move || {
            let state = purger.clone();
            async move { purge(&state).await }
        }),
        every(
            "retention",
            RETENTION_INTERVAL,
            shutdown.clone(),
            move || {
                let state = retainer.clone();
                async move { retention(&state).await }
            },
        ),
        every(
            "sso-domains",
            SSO_DOMAIN_INTERVAL,
            shutdown.clone(),
            move || {
                let state = checker.clone();
                async move { crate::sso::domains::recheck_due(&state).await }
            },
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jitter_stays_within_a_tenth() {
        for _ in 0..100 {
            assert!(jitter(PURGE_INTERVAL) < PURGE_INTERVAL / 10);
        }
        assert_eq!(jitter(Duration::ZERO), Duration::ZERO);
    }
}
