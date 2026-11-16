//! `instance_settings`: values the server records about the install itself,
//! such as the passkey RP ID it first started with. Install-wide, so the one
//! table without `issuer`.

use sqlx::PgExecutor;
use time::OffsetDateTime;

use crate::{Result, Store};

/// The key under which the passkey RP ID is recorded.
pub const PASSKEYS_RP_ID: &str = "passkeys.rp_id";

#[allow(
    clippy::unused_self,
    reason = "writes run on the caller's executor; they are Store methods for one namespace"
)]
impl Store {
    /// The recorded value of `key`, if any.
    pub async fn instance_setting(&self, key: &str) -> Result<Option<String>> {
        let value = sqlx::query_scalar("select value from instance_settings where key = $1")
            .bind(key)
            .fetch_optional(&self.pool)
            .await?;
        Ok(value)
    }

    /// Records `value` under `key` unless the key is already set. True when
    /// this call recorded it; of two concurrent calls exactly one does.
    pub async fn insert_instance_setting<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        key: &str,
        value: &str,
        now: OffsetDateTime,
    ) -> Result<bool> {
        let done = sqlx::query(
            "insert into instance_settings (key, value, created_at) values ($1, $2, $3)
             on conflict (key) do nothing",
        )
        .bind(key)
        .bind(value)
        .bind(now)
        .execute(ex)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// Sets `key` to `value`, replacing what was recorded. Only for an
    /// operator's explicit override (such as `WELDID_ALLOW_RP_ID_CHANGE`).
    pub async fn replace_instance_setting<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        key: &str,
        value: &str,
        now: OffsetDateTime,
    ) -> Result<()> {
        sqlx::query(
            "insert into instance_settings (key, value, created_at) values ($1, $2, $3)
             on conflict (key) do update set value = excluded.value, created_at = excluded.created_at",
        )
        .bind(key)
        .bind(value)
        .bind(now)
        .execute(ex)
        .await?;
        Ok(())
    }
}
