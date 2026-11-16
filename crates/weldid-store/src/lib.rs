//! The identity provider's Postgres store: the schema (`migrations/`), typed
//! repositories and the test database harness. See ARCHITECTURE.md ("Data
//! model").
//!
//! Every repository method is a method of [`Store`], grouped by table in the
//! modules below, and every one takes the [`Issuer`] and filters on it: a
//! row of one issuer is invisible to the other.
//!
//! **Reads** run on the store's pool. **Writes** take the executor to run
//! on, so a caller can combine several writes (a user change, its outbox
//! event and its audit event) in one transaction:
//!
//! ```ignore
//! let mut tx = store.begin().await?;
//! store.set_user_password(&mut *tx, issuer, &user_id, Some(&hash), now).await?;
//! store.append_audit_event(&mut *tx, issuer, &audit).await?;
//! store.append_outbox_event(&mut *tx, issuer, &outbox).await?; // last: see `outbox`
//! tx.commit().await?;
//! ```
//!
//! Outside a transaction, pass `store.pool()`. A write that runs several
//! statements (checking a code, rotating a refresh token, revoking a user's
//! sessions) takes an `impl Acquire` instead (`store.pool()` or `&mut tx`)
//! and runs in its own transaction, or in a savepoint of the caller's.
//! Maintenance (`purge_*`) runs on the pool.
//!
//! Every method that takes `now` uses it for every time it writes or
//! compares, so callers decide the clock (and tests can fix it).
//!
//! Secrets are never stored: callers pass SHA-256 hashes of tokens and codes
//! (and Argon2id hashes of passwords), and the store compares or looks up
//! those.

pub mod audit;
pub mod auth_requests;
pub mod authorization_codes;
pub mod client_assertions;
pub mod client_grants;
pub mod codes;
mod error;
pub mod federation;
pub mod flows;
pub mod instance_settings;
pub mod maintenance;
pub mod outbox;
pub mod passkey_ceremonies;
pub mod recovery_codes;
pub mod refresh_tokens;
pub mod registered_clients;
mod row;
pub mod second_factors;
pub mod sessions;
pub mod signing_keys;
pub mod sso;
#[cfg(feature = "testing")]
pub mod testing;
pub mod totp_credentials;
pub mod users;
pub mod webauthn_credentials;

use std::time::Duration;

use sqlx::postgres::{PgPool, PgPoolOptions};
use sqlx::{Postgres, Transaction};

pub use error::{Result, StoreError};
/// The connection of a transaction ([`Store::begin`]), for server code that
/// passes one transaction through several repository calls.
pub use sqlx::PgConnection;
pub use weldid_core::Issuer;

/// The embedded migrations (`crates/weldid-store/migrations`).
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// Handle to the database. Cheap to clone (it wraps the pool).
#[derive(Clone, Debug)]
pub struct Store {
    pool: PgPool,
}

impl Store {
    /// Opens a pool of at most `max_connections` connections to `url`.
    pub async fn connect(url: &str, max_connections: u32) -> Result<Store> {
        let pool = PgPoolOptions::new()
            .max_connections(max_connections)
            .acquire_timeout(Duration::from_secs(10))
            .connect(url)
            .await?;
        Ok(Store { pool })
    }

    pub fn from_pool(pool: PgPool) -> Store {
        Store { pool }
    }

    /// Applies the pending migrations.
    pub async fn migrate(&self) -> Result<()> {
        MIGRATOR.run(&self.pool).await?;
        Ok(())
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Starts a transaction for writes that must happen together.
    pub async fn begin(&self) -> Result<Transaction<'static, Postgres>> {
        Ok(self.pool.begin().await?)
    }

    /// Runs `select 1`: the database answers (readiness checks).
    pub async fn ping(&self) -> Result<()> {
        sqlx::query("select 1").execute(&self.pool).await?;
        Ok(())
    }
}
