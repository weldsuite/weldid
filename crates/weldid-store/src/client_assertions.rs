//! `client_assertions`: the `jti` of every `private_key_jwt` client
//! assertion seen, until it expires, so a replayed assertion is refused.

use sqlx::PgExecutor;
use time::OffsetDateTime;
use weldid_core::Issuer;

use crate::{Result, Store};

#[allow(
    clippy::unused_self,
    reason = "writes run on the caller's executor; they are Store methods for one namespace"
)]
impl Store {
    /// Records an assertion id. False when the client already used this
    /// `jti` (a replay); the insert is the check, so of two concurrent uses
    /// exactly one gets `true`.
    pub async fn record_client_assertion<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        client_id: &str,
        jti: &str,
        expires_at: OffsetDateTime,
    ) -> Result<bool> {
        let done = sqlx::query(
            "insert into client_assertions (issuer, client_id, jti, expires_at) values ($1, $2, $3, $4)
             on conflict do nothing",
        )
        .bind(issuer.as_str())
        .bind(client_id)
        .bind(jti)
        .bind(expires_at)
        .execute(ex)
        .await?;
        Ok(done.rows_affected() == 1)
    }
}
