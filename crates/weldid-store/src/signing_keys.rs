//! `signing_keys`: the issuer's ES256 keys. See ARCHITECTURE.md ("Signing
//! keys"). A key is published in JWKS from `created_at` until `expires_at`,
//! and signs from `activates_at` until `retires_at`.

use serde_json::Value;
use sqlx::PgExecutor;
use time::OffsetDateTime;
use weldid_core::Issuer;
use weldid_core::ids::KeyId;

use crate::row::Text;
use crate::{Result, Store};

#[derive(Clone, sqlx::FromRow)]
pub struct SigningKey {
    #[sqlx(try_from = "Text")]
    pub kid: KeyId,
    #[sqlx(try_from = "Text")]
    pub issuer: Issuer,
    pub alg: String,
    pub public_jwk: Value,
    /// The private key, sealed with `WELDID_MASTER_KEY`.
    pub private_sealed: Vec<u8>,
    pub created_at: OffsetDateTime,
    pub activates_at: OffsetDateTime,
    pub retires_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKey")
            .field("kid", &self.kid)
            .field("issuer", &self.issuer)
            .field("alg", &self.alg)
            .field("created_at", &self.created_at)
            .field("activates_at", &self.activates_at)
            .field("retires_at", &self.retires_at)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

pub struct NewSigningKey {
    pub kid: KeyId,
    pub alg: String,
    pub public_jwk: Value,
    pub private_sealed: Vec<u8>,
    pub activates_at: OffsetDateTime,
    pub retires_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}

#[allow(
    clippy::unused_self,
    reason = "writes run on the caller's executor; they are Store methods for one namespace"
)]
impl Store {
    /// Stores a key; `now` is its `created_at`, when it starts being
    /// published.
    pub async fn insert_signing_key<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        new: &NewSigningKey,
        now: OffsetDateTime,
    ) -> Result<SigningKey> {
        let key = sqlx::query_as::<_, SigningKey>(
            "insert into signing_keys (kid, issuer, alg, public_jwk, private_sealed, created_at,
                 activates_at, retires_at, expires_at)
             values ($1, $2, $3, $4, $5, $6, $7, $8, $9)
             returning *",
        )
        .bind(new.kid.as_str())
        .bind(issuer.as_str())
        .bind(&new.alg)
        .bind(&new.public_jwk)
        .bind(&new.private_sealed)
        .bind(now)
        .bind(new.activates_at)
        .bind(new.retires_at)
        .bind(new.expires_at)
        .fetch_one(ex)
        .await?;
        Ok(key)
    }

    /// The keys JWKS publishes: `created_at <= now < expires_at`, newest
    /// first.
    pub async fn list_published_signing_keys(
        &self,
        issuer: Issuer,
        now: OffsetDateTime,
    ) -> Result<Vec<SigningKey>> {
        let keys = sqlx::query_as::<_, SigningKey>(
            "select * from signing_keys where issuer = $1 and created_at <= $2 and expires_at > $2
             order by activates_at desc, kid",
        )
        .bind(issuer.as_str())
        .bind(now)
        .fetch_all(&self.pool)
        .await?;
        Ok(keys)
    }

    /// The key to sign with: `activates_at <= now < retires_at`, the one
    /// activated last.
    pub async fn active_signing_key(
        &self,
        issuer: Issuer,
        now: OffsetDateTime,
    ) -> Result<Option<SigningKey>> {
        let key = sqlx::query_as::<_, SigningKey>(
            "select * from signing_keys where issuer = $1 and activates_at <= $2 and retires_at > $2
             order by activates_at desc, kid desc
             limit 1",
        )
        .bind(issuer.as_str())
        .bind(now)
        .fetch_optional(&self.pool)
        .await?;
        Ok(key)
    }

    /// The key that activates last, whatever its state: what rotation
    /// decides from.
    pub async fn latest_signing_key(&self, issuer: Issuer) -> Result<Option<SigningKey>> {
        let key = sqlx::query_as::<_, SigningKey>(
            "select * from signing_keys where issuer = $1 order by activates_at desc, kid desc limit 1",
        )
        .bind(issuer.as_str())
        .fetch_optional(&self.pool)
        .await?;
        Ok(key)
    }
}
