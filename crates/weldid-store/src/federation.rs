//! Federation (social sign-in): `federated_identities`, the outside
//! identities linked to users, and `federation_states`, one row per started
//! outside sign-in. See `migrations/0004_federation.sql`, ARCHITECTURE.md
//! ("Federation") and the server's contract in `weldid_federation`.
//!
//! A state row works once: [`Store::consume_federation_state`] is a single
//! conditional `UPDATE`, so of two callbacks with the same state exactly one
//! gets `true`. The same holds for using a stored identity
//! ([`Store::use_federation_state`]).

use sqlx::PgExecutor;
use time::OffsetDateTime;
use weldid_core::Issuer;
use weldid_core::ids::{AuthRequestId, SessionId, UserId};

use crate::row::{OptText, Text, UnknownValue};
use crate::{Result, Store};

/// Why a sign-in with a provider was started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FederationPurpose {
    /// Signing in (for an auth request, or to the account pages).
    SignIn,
    /// Linking the provider to the signed-in user (from the account page).
    Link,
}

impl FederationPurpose {
    pub fn as_str(self) -> &'static str {
        match self {
            FederationPurpose::SignIn => "sign_in",
            FederationPurpose::Link => "link",
        }
    }
}

impl TryFrom<Text> for FederationPurpose {
    type Error = UnknownValue;

    fn try_from(value: Text) -> Result<Self, Self::Error> {
        match value.as_str() {
            "sign_in" => Ok(FederationPurpose::SignIn),
            "link" => Ok(FederationPurpose::Link),
            _ => Err(UnknownValue),
        }
    }
}

/// What a stored identity waits for (see the migration).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Awaiting {
    /// Apple's `form_post` callback stored it; the same-site GET finishes.
    Finish,
    /// The person signs in to the existing account, then it is linked.
    Link,
    /// The code emailed to the unverified address creates the account.
    Verify,
}

impl Awaiting {
    pub fn as_str(self) -> &'static str {
        match self {
            Awaiting::Finish => "finish",
            Awaiting::Link => "link",
            Awaiting::Verify => "verify",
        }
    }

    fn parse(value: &str) -> Option<Awaiting> {
        match value {
            "finish" => Some(Awaiting::Finish),
            "link" => Some(Awaiting::Link),
            "verify" => Some(Awaiting::Verify),
            _ => None,
        }
    }
}

/// A started outside sign-in.
#[derive(Clone, sqlx::FromRow)]
pub struct FederationState {
    /// `fst_…`.
    pub id: String,
    #[sqlx(try_from = "Text")]
    pub issuer: Issuer,
    /// SHA-256 of the `state` (the state itself is never stored).
    pub state_hash: Vec<u8>,
    #[sqlx(try_from = "Text")]
    pub session_id: SessionId,
    /// SHA-256 of the binding cookie.
    pub binding_hash: Vec<u8>,
    pub provider_id: String,
    #[sqlx(try_from = "Text")]
    pub purpose: FederationPurpose,
    #[sqlx(try_from = "OptText")]
    pub auth_request_id: Option<AuthRequestId>,
    #[sqlx(try_from = "OptText")]
    pub link_user_id: Option<UserId>,
    /// The pending authorization (nonce, PKCE verifier), sealed.
    pub pending_sealed: Vec<u8>,
    /// The verified identity, sealed, once the callback stored it.
    pub identity_sealed: Option<Vec<u8>>,
    awaiting: Option<String>,
    pub created_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
    pub consumed_at: Option<OffsetDateTime>,
    pub completed_at: Option<OffsetDateTime>,
    pub used_at: Option<OffsetDateTime>,
}

impl FederationState {
    /// What the stored identity waits for; `None` before the callback.
    pub fn awaiting(&self) -> Option<Awaiting> {
        self.awaiting.as_deref().and_then(Awaiting::parse)
    }
}

impl std::fmt::Debug for FederationState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FederationState")
            .field("id", &self.id)
            .field("issuer", &self.issuer)
            .field("session_id", &self.session_id)
            .field("provider_id", &self.provider_id)
            .field("purpose", &self.purpose)
            .field("auth_request_id", &self.auth_request_id)
            .field("link_user_id", &self.link_user_id)
            .field("awaiting", &self.awaiting)
            .field("expires_at", &self.expires_at)
            .field("consumed_at", &self.consumed_at)
            .field("completed_at", &self.completed_at)
            .field("used_at", &self.used_at)
            .finish_non_exhaustive()
    }
}

/// A sign-in being started.
pub struct NewFederationState {
    /// `fst_…` (`weldid_core::ids::generate("fst")`).
    pub id: String,
    pub state_hash: Vec<u8>,
    pub session_id: SessionId,
    pub binding_hash: Vec<u8>,
    pub provider_id: String,
    pub purpose: FederationPurpose,
    pub auth_request_id: Option<AuthRequestId>,
    /// Required for [`FederationPurpose::Link`].
    pub link_user_id: Option<UserId>,
    pub pending_sealed: Vec<u8>,
    pub expires_at: OffsetDateTime,
}

/// The identity a callback verified, stored for a later request.
pub struct FederationCompletion {
    pub identity_sealed: Vec<u8>,
    pub awaiting: Awaiting,
    /// The account the identity will be linked to ([`Awaiting::Link`]);
    /// `None` keeps the row's.
    pub link_user_id: Option<UserId>,
    /// How long the stored identity can be used.
    pub expires_at: OffsetDateTime,
}

/// An outside identity linked to a user.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct LinkedIdentity {
    /// `fid_…`.
    pub id: String,
    #[sqlx(try_from = "Text")]
    pub issuer: Issuer,
    #[sqlx(try_from = "Text")]
    pub user_id: UserId,
    pub provider_id: String,
    pub provider_issuer: String,
    pub subject: String,
    /// The email the provider gave last (shown, never matched on).
    pub email: Option<String>,
    pub created_at: OffsetDateTime,
    pub last_used_at: Option<OffsetDateTime>,
}

#[derive(Debug, Clone)]
pub struct NewLinkedIdentity {
    /// `fid_…` (`weldid_core::ids::generate("fid")`).
    pub id: String,
    pub user_id: UserId,
    pub provider_id: String,
    pub provider_issuer: String,
    pub subject: String,
    pub email: Option<String>,
}

/// The unique index a second link of one outside identity runs into
/// (`StoreError::Conflict`).
pub const LINKED_IDENTITY_CONSTRAINT: &str = "federated_identities_subject";

#[allow(
    clippy::unused_self,
    reason = "writes run on the caller's executor; they are Store methods for one namespace"
)]
impl Store {
    pub async fn create_federation_state<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        new: &NewFederationState,
        now: OffsetDateTime,
    ) -> Result<FederationState> {
        let row = sqlx::query_as::<_, FederationState>(
            "insert into federation_states (id, issuer, state_hash, session_id, binding_hash,
                 provider_id, purpose, auth_request_id, link_user_id, pending_sealed, created_at,
                 expires_at)
             values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
             returning *",
        )
        .bind(&new.id)
        .bind(issuer.as_str())
        .bind(&new.state_hash)
        .bind(new.session_id.as_str())
        .bind(&new.binding_hash)
        .bind(&new.provider_id)
        .bind(new.purpose.as_str())
        .bind(new.auth_request_id.as_ref().map(AuthRequestId::as_str))
        .bind(new.link_user_id.as_ref().map(UserId::as_str))
        .bind(&new.pending_sealed)
        .bind(now)
        .bind(new.expires_at)
        .fetch_one(ex)
        .await?;
        Ok(row)
    }

    /// The row of a `state`, by its SHA-256, whatever its stage: the caller
    /// consumes it next, and that decides.
    pub async fn find_federation_state_by_state_hash(
        &self,
        issuer: Issuer,
        state_hash: &[u8],
    ) -> Result<Option<FederationState>> {
        let row = sqlx::query_as::<_, FederationState>(
            "select * from federation_states where issuer = $1 and state_hash = $2",
        )
        .bind(issuer.as_str())
        .bind(state_hash)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }

    pub async fn find_federation_state(
        &self,
        issuer: Issuer,
        id: &str,
    ) -> Result<Option<FederationState>> {
        let row = sqlx::query_as::<_, FederationState>(
            "select * from federation_states where id = $1 and issuer = $2",
        )
        .bind(id)
        .bind(issuer.as_str())
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }

    /// Marks the state used by its callback, once, if it hasn't expired:
    /// of two concurrent calls exactly one gets `true`.
    pub async fn consume_federation_state<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        id: &str,
        now: OffsetDateTime,
    ) -> Result<bool> {
        let done = sqlx::query(
            "update federation_states set consumed_at = $3
             where id = $1 and issuer = $2 and consumed_at is null and expires_at > $3",
        )
        .bind(id)
        .bind(issuer.as_str())
        .bind(now)
        .execute(ex)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// Stores the identity a consumed state's callback verified, once
    /// (`from` `None`). With `from` `Some(stage)`, moves a row whose identity
    /// that stage just used on to the next wait instead (Apple's finish step
    /// handing over to `Link` or `Verify`), once.
    pub async fn complete_federation_state<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        id: &str,
        completion: &FederationCompletion,
        from: Option<Awaiting>,
        now: OffsetDateTime,
    ) -> Result<bool> {
        let done = sqlx::query(
            "update federation_states set identity_sealed = $3, awaiting = $4,
                 link_user_id = coalesce($5, link_user_id), completed_at = $6, expires_at = $7,
                 used_at = null
             where id = $1 and issuer = $2 and consumed_at is not null
                 and ((completed_at is null and $8::text is null)
                      or (awaiting = $8 and used_at is not null))",
        )
        .bind(id)
        .bind(issuer.as_str())
        .bind(&completion.identity_sealed)
        .bind(completion.awaiting.as_str())
        .bind(completion.link_user_id.as_ref().map(UserId::as_str))
        .bind(now)
        .bind(completion.expires_at)
        .bind(from.map(Awaiting::as_str))
        .execute(ex)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// Takes the stored identity of a completed row of `session_id` that
    /// waits for `awaiting`, once, before it expires; `None` otherwise
    /// (another session's, used, expired, waiting for something else).
    pub async fn use_federation_state<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        id: &str,
        session_id: &SessionId,
        awaiting: Awaiting,
        now: OffsetDateTime,
    ) -> Result<Option<FederationState>> {
        let row = sqlx::query_as::<_, FederationState>(
            "update federation_states set used_at = $5
             where id = $1 and issuer = $2 and session_id = $3 and awaiting = $4
                 and completed_at is not null and used_at is null and expires_at > $5
             returning *",
        )
        .bind(id)
        .bind(issuer.as_str())
        .bind(session_id.as_str())
        .bind(awaiting.as_str())
        .bind(now)
        .fetch_optional(ex)
        .await?;
        Ok(row)
    }

    /// The newest identity of `session_id` waiting to be linked to
    /// `user_id` once that user has signed in.
    pub async fn find_pending_federation_link(
        &self,
        issuer: Issuer,
        session_id: &SessionId,
        user_id: &UserId,
        now: OffsetDateTime,
    ) -> Result<Option<FederationState>> {
        let row = sqlx::query_as::<_, FederationState>(
            "select * from federation_states
             where issuer = $1 and session_id = $2 and link_user_id = $3 and awaiting = 'link'
                 and used_at is null and expires_at > $4
             order by completed_at desc, id desc
             limit 1",
        )
        .bind(issuer.as_str())
        .bind(session_id.as_str())
        .bind(user_id.as_str())
        .bind(now)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }

    /// Moves the identities waiting to be linked ([`Awaiting::Link`]) of a
    /// session that another user's sign-in replaced to its replacement, as
    /// pending auth requests move: the person on the "connect your account"
    /// page who was signed in to another account still gets the link once
    /// they prove the account it waits for.
    pub async fn move_pending_federation_links<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        from: &SessionId,
        to: &SessionId,
        now: OffsetDateTime,
    ) -> Result<u64> {
        let done = sqlx::query(
            "update federation_states set session_id = $3
             where issuer = $1 and session_id = $2 and awaiting = 'link'
                 and used_at is null and expires_at > $4",
        )
        .bind(issuer.as_str())
        .bind(from.as_str())
        .bind(to.as_str())
        .bind(now)
        .execute(ex)
        .await?;
        Ok(done.rows_affected())
    }

    /// Deletes the issuer's expired state rows (a background job).
    pub async fn purge_federation_states(
        &self,
        issuer: Issuer,
        now: OffsetDateTime,
    ) -> Result<u64> {
        Ok(
            sqlx::query("delete from federation_states where issuer = $1 and expires_at <= $2")
                .bind(issuer.as_str())
                .bind(now)
                .execute(&self.pool)
                .await?
                .rows_affected(),
        )
    }

    /// Links an outside identity. `StoreError::Conflict` with
    /// [`LINKED_IDENTITY_CONSTRAINT`] when it is linked already (to anyone).
    pub async fn create_linked_identity<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        new: &NewLinkedIdentity,
        now: OffsetDateTime,
    ) -> Result<LinkedIdentity> {
        let row = sqlx::query_as::<_, LinkedIdentity>(
            "insert into federated_identities (id, issuer, user_id, provider_id, provider_issuer,
                 subject, email, created_at, last_used_at)
             values ($1, $2, $3, $4, $5, $6, $7, $8, $8)
             returning *",
        )
        .bind(&new.id)
        .bind(issuer.as_str())
        .bind(new.user_id.as_str())
        .bind(&new.provider_id)
        .bind(&new.provider_issuer)
        .bind(&new.subject)
        .bind(new.email.as_deref())
        .bind(now)
        .fetch_one(ex)
        .await?;
        Ok(row)
    }

    /// The link of an outside identity, by the provider's own id of the
    /// person: never by email (rule 6).
    pub async fn find_linked_identity(
        &self,
        issuer: Issuer,
        provider_id: &str,
        provider_issuer: &str,
        subject: &str,
    ) -> Result<Option<LinkedIdentity>> {
        let row = sqlx::query_as::<_, LinkedIdentity>(
            "select * from federated_identities
             where issuer = $1 and provider_id = $2 and provider_issuer = $3 and subject = $4",
        )
        .bind(issuer.as_str())
        .bind(provider_id)
        .bind(provider_issuer)
        .bind(subject)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }

    /// Records a sign-in with the identity, and the email the provider
    /// gave this time.
    pub async fn touch_linked_identity<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        id: &str,
        email: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<bool> {
        let done = sqlx::query(
            "update federated_identities set last_used_at = $3, email = $4
             where id = $1 and issuer = $2",
        )
        .bind(id)
        .bind(issuer.as_str())
        .bind(now)
        .bind(email)
        .execute(ex)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// The user's linked identities, oldest first.
    pub async fn list_linked_identities(
        &self,
        issuer: Issuer,
        user_id: &UserId,
    ) -> Result<Vec<LinkedIdentity>> {
        let rows = sqlx::query_as::<_, LinkedIdentity>(
            "select * from federated_identities where issuer = $1 and user_id = $2
             order by created_at, id",
        )
        .bind(issuer.as_str())
        .bind(user_id.as_str())
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    /// Unlinks one identity of `user_id`. False when it isn't theirs (or is
    /// gone).
    pub async fn delete_linked_identity<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        id: &str,
        user_id: &UserId,
    ) -> Result<bool> {
        let done = sqlx::query(
            "delete from federated_identities where id = $1 and issuer = $2 and user_id = $3",
        )
        .bind(id)
        .bind(issuer.as_str())
        .bind(user_id.as_str())
        .execute(ex)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// Unlinks every identity of one provider (an SSO connection being
    /// deleted: its id is the provider id of its identities).
    pub async fn delete_linked_identities_of_provider<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        provider_id: &str,
    ) -> Result<u64> {
        let done =
            sqlx::query("delete from federated_identities where issuer = $1 and provider_id = $2")
                .bind(issuer.as_str())
                .bind(provider_id)
                .execute(ex)
                .await?;
        Ok(done.rows_affected())
    }

    /// Unlinks every identity of a user (a deleted user, or a stale link to
    /// one).
    pub async fn delete_user_linked_identities<'e>(
        &self,
        ex: impl PgExecutor<'e>,
        issuer: Issuer,
        user_id: &UserId,
    ) -> Result<u64> {
        let done =
            sqlx::query("delete from federated_identities where issuer = $1 and user_id = $2")
                .bind(issuer.as_str())
                .bind(user_id.as_str())
                .execute(ex)
                .await?;
        Ok(done.rows_affected())
    }
}
