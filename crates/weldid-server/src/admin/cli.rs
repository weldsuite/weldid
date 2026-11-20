//! What the `weldid` command line does besides serving: the `admin …`
//! commands (on the store directly, with the same audit and outbox events
//! as the admin API) and `check-config`. The binary parses arguments and
//! calls these.

use serde::Deserialize;
use serde_json::{Value, json};
use time::OffsetDateTime;
use weldid_core::Issuer;
use weldid_core::config::Config;
use weldid_core::crypto::Sealer;
use weldid_core::email::NormalizedEmail;
use weldid_core::ids::{SessionId, TotpCredentialId, UserId};
use weldid_core::locale::Locale;
use weldid_core::password::{PasswordHasher, PasswordParams, is_importable_hash};
use weldid_core::totp::TotpSecret;
pub use weldid_federation::WellKnownOrigins;
use weldid_store::audit::NewAuditEvent;
use weldid_store::federation::{LINKED_IDENTITY_CONSTRAINT, NewLinkedIdentity};
use weldid_store::outbox::NewOutboxEvent;
use weldid_store::totp_credentials::totp_secret_aad;
use weldid_store::users::{NewUser, User, UserStatus};
use weldid_store::{Store, StoreError};

use crate::account::{session_revoked_event, user_event};
use crate::clients::ClientRegistry;
use crate::signin::clean_name;

/// Why a command failed. Messages name the problem, never a secret.
#[derive(Debug, thiserror::Error)]
pub enum CliError {
    #[error("no user with that email address or id")]
    NotFound,
    #[error("a user with that email address exists")]
    EmailTaken,
    #[error("a user with that id exists with another email address, or was deleted")]
    IdTaken,
    #[error("an outside identity of the account is linked to another user")]
    LinkTaken,
    #[error("{0}")]
    Invalid(&'static str),
    #[error("database: {0}")]
    Store(#[from] StoreError),
}

/// Which user a command is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserRef {
    Email(String),
    Id(String),
}

/// A user to create.
#[derive(Debug, Clone, Default)]
pub struct NewAccount {
    pub email: String,
    /// The full name; the first word becomes the given name, the rest the
    /// family name.
    pub name: String,
    /// Staff roles (`metadata.roles`); empty for none.
    pub roles: Vec<String>,
}

/// The audit event of a command.
fn audit(kind: &str, user_id: &UserId, now: OffsetDateTime, data: Value) -> NewAuditEvent {
    NewAuditEvent {
        at: now,
        kind: kind.to_owned(),
        user_id: Some(user_id.clone()),
        session_id: None,
        client_id: None,
        ip: None,
        user_agent: None,
        data,
    }
}

/// A role name: 1 to 64 of `a-z 0-9 _ . : -`, starting with a letter or
/// digit.
pub fn is_valid_role(role: &str) -> bool {
    let mut chars = role.chars();
    role.len() <= 64
        && chars
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && chars.all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '.' | ':' | '-')
        })
}

/// Creates a user without a password and with an unverified address (the
/// person sets a password with "forgot password", which proves the
/// address). `user.created` in the outbox, its `picture` on `public_url`.
pub async fn create_user(
    store: &Store,
    issuer: Issuer,
    public_url: &str,
    account: &NewAccount,
    now: OffsetDateTime,
) -> Result<User, CliError> {
    let email = NormalizedEmail::parse(&account.email)
        .map_err(|_| CliError::Invalid("--email is not a valid email address"))?;
    let name = clean_name(&account.name, false)
        .map_err(|_| CliError::Invalid("--name must be 1 to 100 printable characters"))?
        .ok_or(CliError::Invalid("--name must not be empty"))?;
    if let Some(role) = account.roles.iter().find(|role| !is_valid_role(role)) {
        tracing::error!(role = %role, "invalid role");
        return Err(CliError::Invalid(
            "a role must be 1 to 64 of a-z, 0-9, _ . : - (starting with a letter or digit)",
        ));
    }
    let (given, family) = match name.split_once(' ') {
        Some((given, family)) => (Some(given.to_owned()), Some(family.to_owned())),
        None => (Some(name.clone()), None),
    };
    let metadata = if account.roles.is_empty() {
        json!({})
    } else {
        json!({ "roles": account.roles })
    };
    let new = NewUser {
        id: UserId::generate(),
        email: email.display,
        email_normalized: email.normalized,
        email_verified_at: None,
        name,
        given_name: given,
        family_name: family,
        picture_url: None,
        locale: None,
        password_hash: None,
        metadata,
    };
    insert_user(
        store,
        issuer,
        public_url,
        &new,
        "account_created",
        json!({ "via": "cli" }),
        &Extras::default(),
        now,
    )
    .await
}

/// What an import writes next to the user row, in the same transaction.
#[derive(Default)]
struct Extras {
    disabled: bool,
    /// The authenticator's id and its secret, sealed for that id.
    totp: Option<(TotpCredentialId, Vec<u8>)>,
    links: Vec<NewLinkedIdentity>,
}

/// Inserts `new` in one transaction with `extras`, its audit event
/// (`audit_kind`, `audit_data`) and `user.created` in the outbox. A taken
/// address is [`CliError::EmailTaken`]; a taken id (a deleted user's, or the
/// other issuer's) [`CliError::IdTaken`]; an outside identity linked to
/// someone else [`CliError::LinkTaken`].
#[allow(
    clippy::too_many_arguments,
    reason = "one insert for create and import, spelled out"
)]
async fn insert_user(
    store: &Store,
    issuer: Issuer,
    public_url: &str,
    new: &NewUser,
    audit_kind: &str,
    audit_data: Value,
    extras: &Extras,
    now: OffsetDateTime,
) -> Result<User, CliError> {
    let mut tx = store.begin().await?;
    let mut user = match store.create_user(&mut *tx, issuer, new, now).await {
        Ok(user) => user,
        Err(StoreError::EmailTaken) => return Err(CliError::EmailTaken),
        Err(StoreError::Conflict { .. }) => return Err(CliError::IdTaken),
        Err(error) => return Err(error.into()),
    };
    if extras.disabled {
        store
            .set_user_status(&mut *tx, issuer, &user.id, UserStatus::Disabled, now)
            .await?;
        user.status = UserStatus::Disabled;
    }
    if let Some((id, sealed)) = &extras.totp {
        store
            .create_imported_totp_credential(&mut *tx, issuer, id, &user.id, sealed, now)
            .await?;
    }
    for link in &extras.links {
        match store
            .create_linked_identity(&mut *tx, issuer, link, now)
            .await
        {
            Ok(_) => {}
            Err(StoreError::Conflict { constraint })
                if constraint == LINKED_IDENTITY_CONSTRAINT =>
            {
                return Err(CliError::LinkTaken);
            }
            Err(error) => return Err(error.into()),
        }
    }
    store
        .append_audit_event(
            &mut *tx,
            issuer,
            &audit(audit_kind, &user.id, now, audit_data),
        )
        .await?;
    store
        .append_outbox_event(
            &mut *tx,
            issuer,
            &user_event("user.created", &user, public_url, now),
        )
        .await?;
    tx.commit().await.map_err(StoreError::from)?;
    Ok(user)
}

/// One account to import (`weldid admin user import`: one JSON object per
/// line), from an earlier provider. `id` is its id there, which WeldID
/// keeps as the user's id and so as the subject of its tokens: Zitadel's
/// decimal ids or Clerk's `user_…` ids ([`weldid_core::ids::is_imported_user_id`]),
/// or a `usr_` id.
/// `name` is the full name; without it, the given and family names make it.
/// `picture` is kept when it is an https URL, so the applications' copy of
/// it (which WeldID's `user.created` event refreshes) stays the same.
///
/// The rest is what the earlier provider knew about signing in, all
/// optional: whether it had proven the address, the password's bcrypt
/// digest, the authenticator app's key, and the Google, Microsoft and Apple
/// accounts linked there. A password, an authenticator or a link needs a
/// proven address (`emailVerified`): WeldID gives an account with an
/// unproven address to whoever proves it (rule 6), and anything the account
/// brought would go to them with it. Passkeys and recovery codes can't be
/// moved; the person sets them up again.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ImportedAccount {
    pub id: String,
    pub email: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub given_name: Option<String>,
    #[serde(default)]
    pub family_name: Option<String>,
    /// A language tag (`nl`, `en-GB`); one WeldID doesn't speak is dropped.
    #[serde(default)]
    pub locale: Option<String>,
    /// An https URL; anything else is dropped.
    #[serde(default)]
    pub picture: Option<String>,
    /// The earlier provider had proven the address.
    #[serde(default)]
    pub email_verified: bool,
    /// The password's bcrypt digest there (`$2a$`, `$2b$` or `$2y$`, cost 4
    /// to 14). The first sign-in with it replaces it with Argon2id.
    #[serde(default)]
    pub password_hash: Option<String>,
    /// The authenticator app's key there, in base32: 128 to 512 bits.
    #[serde(default)]
    pub totp_secret: Option<String>,
    /// Accounts at Google, Microsoft and Apple the person signed in with
    /// there, by the provider's id of the person.
    #[serde(default)]
    pub links: Vec<ImportedLink>,
    /// Banned or locked there: imported disabled.
    #[serde(default)]
    pub disabled: bool,
}

impl std::fmt::Debug for ImportedAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportedAccount")
            .field("id", &self.id)
            .field("email_verified", &self.email_verified)
            .field(
                "password_hash",
                &self.password_hash.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "totp_secret",
                &self.totp_secret.as_ref().map(|_| "<redacted>"),
            )
            .field("links", &self.links.len())
            .field("disabled", &self.disabled)
            .finish_non_exhaustive()
    }
}

/// An account at Google, Microsoft or Apple linked to an imported account.
/// It must be the identity WeldID's own sign-in with that provider sees:
/// the `sub` of the provider's ID token for WeldID's client, which for
/// Google is the same for every client, for Apple the same for every client
/// of one developer team, and for Microsoft different for every client.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ImportedLink {
    /// `google`, `microsoft` or `apple`.
    pub provider: String,
    /// The provider's `sub` of the person.
    pub subject: String,
    /// Microsoft only: the person's tenant (`tid`), which names Microsoft's
    /// issuer.
    #[serde(default)]
    pub tenant: Option<String>,
    /// The address the provider gave last, shown on the account page and
    /// never matched on.
    #[serde(default)]
    pub email: Option<String>,
}

/// Where an import writes, and what it needs besides the store.
pub struct ImportTarget<'a> {
    pub store: &'a Store,
    pub issuer: Issuer,
    pub public_url: &'a str,
    /// Seals imported authenticator keys: the install's master key.
    pub sealer: &'a Sealer,
    /// Where Google, Microsoft and Apple are, which names the issuer of an
    /// imported link ([`WellKnownOrigins::default`] but in tests).
    pub origins: &'a WellKnownOrigins,
}

/// What importing one account did.
#[derive(Debug)]
pub enum ImportOutcome {
    /// Created (or, in a dry run, would be).
    Imported,
    /// A live user with this id and email is there already (an earlier run).
    /// It is left as it is.
    AlreadyThere,
}

/// The longest outside subject an import takes.
const MAX_LINK_SUBJECT_CHARS: usize = 255;

/// A Microsoft tenant id: a GUID.
fn is_tenant_id(text: &str) -> bool {
    let groups: Vec<&str> = text.split('-').collect();
    groups.len() == 5
        && groups
            .iter()
            .zip([8, 4, 4, 4, 12])
            .all(|(group, len)| group.len() == len && group.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// The links of `account`, checked, with the issuer each one's sign-ins
/// will carry. The same identity twice counts once.
fn imported_links(
    account: &ImportedAccount,
    user_id: &UserId,
    origins: &WellKnownOrigins,
) -> Result<Vec<NewLinkedIdentity>, CliError> {
    let mut links: Vec<NewLinkedIdentity> = Vec::new();
    for link in &account.links {
        let provider_issuer = match (link.provider.as_str(), link.tenant.as_deref()) {
            ("google", None) => origins.google.clone(),
            ("apple", None) => origins.apple.clone(),
            ("microsoft", Some(tenant)) if is_tenant_id(tenant) => format!(
                "{}/{}/v2.0",
                origins.microsoft.trim_end_matches('/'),
                tenant.to_ascii_lowercase()
            ),
            ("microsoft", _) => {
                return Err(CliError::Invalid(
                    "a Microsoft link needs its tenant: the person's tid, a GUID",
                ));
            }
            ("google" | "apple", Some(_)) => {
                return Err(CliError::Invalid("only a Microsoft link has a tenant"));
            }
            _ => {
                return Err(CliError::Invalid(
                    "a link's provider is google, microsoft or apple",
                ));
            }
        };
        let subject = link.subject.trim();
        if subject.is_empty()
            || subject.chars().count() > MAX_LINK_SUBJECT_CHARS
            || !subject.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(CliError::Invalid(
                "a link's subject must be 1 to 255 visible ASCII characters",
            ));
        }
        let email = match link.email.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(email) if email.len() <= 320 && !email.chars().any(char::is_control) => {
                Some(email.to_owned())
            }
            Some(_) => {
                return Err(CliError::Invalid(
                    "a link's email must be at most 320 characters, without control characters",
                ));
            }
        };
        let duplicate = links.iter().any(|seen| {
            seen.provider_id == link.provider
                && seen.provider_issuer == provider_issuer
                && seen.subject == subject
        });
        if !duplicate {
            links.push(NewLinkedIdentity {
                id: weldid_core::ids::generate("fid"),
                user_id: user_id.clone(),
                provider_id: link.provider.clone(),
                provider_issuer,
                subject: subject.to_owned(),
                email,
            });
        }
    }
    Ok(links)
}

/// What an imported account signs in with, checked.
struct Credentials {
    password_hash: Option<String>,
    totp: Option<TotpSecret>,
    links: Vec<NewLinkedIdentity>,
}

/// The password digest, authenticator key and links of `account`, each
/// checked, and only on a proven address.
fn credentials(
    account: &ImportedAccount,
    id: &UserId,
    origins: &WellKnownOrigins,
) -> Result<Credentials, CliError> {
    let password_hash = match account.password_hash.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(hash) if is_importable_hash(hash) => Some(hash.to_owned()),
        Some(_) => {
            return Err(CliError::Invalid(
                "passwordHash is not a bcrypt hash WeldID takes ($2a$, $2b$ or $2y$, cost 4 to 14)",
            ));
        }
    };
    let totp = match account.totp_secret.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(key) => Some(
            TotpSecret::from_imported_base32(key).ok_or(CliError::Invalid(
                "totpSecret is not a base32 key of 128 to 512 bits",
            ))?,
        ),
    };
    let links = imported_links(account, id, origins)?;
    if !account.email_verified && (password_hash.is_some() || totp.is_some() || !links.is_empty()) {
        return Err(CliError::Invalid(
            "passwordHash, totpSecret and links need emailVerified: whoever proves an unverified address gets the account",
        ));
    }
    Ok(Credentials {
        password_hash,
        totp,
        links,
    })
}

/// `Some(AlreadyThere)` when an earlier run imported this account; an error
/// when its id, address or a link belongs to someone else; `None` when it
/// can be imported.
async fn already_there(
    target: &ImportTarget<'_>,
    id: &UserId,
    email_normalized: &str,
    links: &[NewLinkedIdentity],
) -> Result<Option<ImportOutcome>, CliError> {
    let (store, issuer) = (target.store, target.issuer);
    if let Some(existing) = store.find_user_by_id(issuer, id).await? {
        return if existing.email_normalized == email_normalized {
            Ok(Some(ImportOutcome::AlreadyThere))
        } else {
            Err(CliError::IdTaken)
        };
    }
    if store
        .find_user_by_email(issuer, email_normalized)
        .await?
        .is_some()
    {
        return Err(CliError::EmailTaken);
    }
    for link in links {
        if store
            .find_linked_identity(
                issuer,
                &link.provider_id,
                &link.provider_issuer,
                &link.subject,
            )
            .await?
            .is_some()
        {
            return Err(CliError::LinkTaken);
        }
    }
    Ok(None)
}

/// Imports one account under its own id, with what it brings (see
/// [`ImportedAccount`]). Without a password the person signs in with an
/// email code or sets one with "forgot password"; an unproven address is
/// proven by either. `account_imported` in the audit log (what came with
/// it, never a value), `user.created` in the outbox, and no email. Running
/// it again for the same account changes nothing. A dry run checks the same
/// and writes nothing.
pub async fn import_user(
    target: &ImportTarget<'_>,
    account: &ImportedAccount,
    dry_run: bool,
    now: OffsetDateTime,
) -> Result<ImportOutcome, CliError> {
    let ImportTarget {
        store,
        issuer,
        public_url,
        sealer,
        origins,
    } = *target;
    let id = UserId::parse(account.id.trim()).ok_or(CliError::Invalid(
        "id is neither a user id (usr_…) nor an imported provider's (6 to 32 digits, or user_…)",
    ))?;
    let email = NormalizedEmail::parse(&account.email)
        .map_err(|_| CliError::Invalid("email is not a valid email address"))?;
    let clean = |raw: Option<&str>| {
        clean_name(raw.unwrap_or(""), false)
            .map_err(|_| CliError::Invalid("a name must be at most 100 printable characters"))
    };
    let given = clean(account.given_name.as_deref())?;
    let family = clean(account.family_name.as_deref())?;
    let name = match clean(account.name.as_deref())? {
        Some(name) => name,
        None => crate::signin::full_name(given.as_deref(), family.as_deref()),
    };
    let locale = account.locale.as_deref().and_then(Locale::parse_tag);
    let picture = account
        .picture
        .as_deref()
        .map(str::trim)
        .filter(|picture| super::users::is_usable_picture(picture))
        .map(str::to_owned);
    let Credentials {
        password_hash,
        totp,
        links,
    } = credentials(account, &id, origins)?;
    if let Some(there) = already_there(target, &id, &email.normalized, &links).await? {
        return Ok(there);
    }
    if dry_run {
        return Ok(ImportOutcome::Imported);
    }

    let totp = match totp {
        Some(secret) => {
            let credential = TotpCredentialId::generate();
            let sealed = sealer
                .seal(
                    secret.as_bytes(),
                    &totp_secret_aad(issuer, &id, &credential),
                )
                .map_err(|_| {
                    CliError::Invalid("the master key can't seal the authenticator key")
                })?;
            Some((credential, sealed))
        }
        None => None,
    };
    let audit_data = json!({
        "via": "cli",
        "emailVerified": account.email_verified,
        "password": password_hash.is_some(),
        "totp": totp.is_some(),
        "links": links.iter().map(|link| link.provider_id.as_str()).collect::<Vec<_>>(),
        "disabled": account.disabled,
    });
    let extras = Extras {
        disabled: account.disabled,
        totp,
        links,
    };
    let new = NewUser {
        id,
        email: email.display,
        email_normalized: email.normalized,
        email_verified_at: account.email_verified.then_some(now),
        name,
        given_name: given,
        family_name: family,
        picture_url: picture,
        locale,
        password_hash,
        metadata: json!({}),
    };
    insert_user(
        store,
        issuer,
        public_url,
        &new,
        "account_imported",
        audit_data,
        &extras,
        now,
    )
    .await?;
    Ok(ImportOutcome::Imported)
}

/// The live user `user` names.
pub async fn find_user(store: &Store, issuer: Issuer, user: &UserRef) -> Result<User, CliError> {
    let found = match user {
        UserRef::Email(email) => {
            let email = NormalizedEmail::parse(email)
                .map_err(|_| CliError::Invalid("--email is not a valid email address"))?;
            store.find_user_by_email(issuer, &email.normalized).await?
        }
        UserRef::Id(id) => {
            let id = UserId::parse(id).ok_or(CliError::Invalid(
                "--id is not a user id (usr_…, or an imported provider's digits or user_…)",
            ))?;
            store.find_user_by_id(issuer, &id).await?
        }
    };
    found.ok_or(CliError::NotFound)
}

/// Enables or disables a user. Disabling also revokes every session and
/// refresh token. `user.updated` (and `session.revoked` for each revoked
/// session) in the outbox.
pub async fn set_active(
    store: &Store,
    issuer: Issuer,
    public_url: &str,
    user: &UserRef,
    active: bool,
    now: OffsetDateTime,
) -> Result<User, CliError> {
    let user = find_user(store, issuer, user).await?;
    let status = if active {
        UserStatus::Active
    } else {
        UserStatus::Disabled
    };
    let mut tx = store.begin().await?;
    store
        .set_user_status(&mut *tx, issuer, &user.id, status, now)
        .await?;
    let revoked = if active {
        Vec::new()
    } else {
        store
            .revoke_user_sessions(&mut *tx, issuer, &user.id, None, now)
            .await?
    };
    store
        .append_audit_event(
            &mut *tx,
            issuer,
            &audit(
                if active {
                    "account_enabled"
                } else {
                    "account_disabled"
                },
                &user.id,
                now,
                json!({ "via": "cli", "sessionsRevoked": revoked.len() }),
            ),
        )
        .await?;
    let mut updated = user.clone();
    updated.status = status;
    updated.updated_at = now;
    store
        .append_outbox_event(
            &mut *tx,
            issuer,
            &user_event("user.updated", &updated, public_url, now),
        )
        .await?;
    for id in &revoked {
        store
            .append_outbox_event(
                &mut *tx,
                issuer,
                &session_revoked_event(&user.id, id, "disabled", now),
            )
            .await?;
    }
    tx.commit().await.map_err(StoreError::from)?;
    Ok(updated)
}

/// Revokes every session and refresh token of a user; returns the revoked
/// sessions.
pub async fn revoke_sessions(
    store: &Store,
    issuer: Issuer,
    user: &UserRef,
    now: OffsetDateTime,
) -> Result<Vec<SessionId>, CliError> {
    let user = find_user(store, issuer, user).await?;
    let mut tx = store.begin().await?;
    let revoked = store
        .revoke_user_sessions(&mut *tx, issuer, &user.id, None, now)
        .await?;
    store
        .append_audit_event(
            &mut *tx,
            issuer,
            &audit(
                "sessions_revoked",
                &user.id,
                now,
                json!({ "via": "cli", "count": revoked.len() }),
            ),
        )
        .await?;
    let events: Vec<NewOutboxEvent> = revoked
        .iter()
        .map(|id| session_revoked_event(&user.id, id, "cli", now))
        .collect();
    for event in &events {
        store.append_outbox_event(&mut *tx, issuer, event).await?;
    }
    tx.commit().await.map_err(StoreError::from)?;
    Ok(revoked)
}

/// Every problem with `weldid.toml` (`text`) and the secrets in `env`: the
/// config's own validation (all problems at once), then what the server
/// checks when it starts without a database: the logo and accent, and the
/// client secrets.
pub fn config_problems(
    text: &str,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Config, Vec<String>> {
    let config = Config::from_toml_str(text, env).map_err(|error| match error {
        weldid_core::Error::Config(problems) => problems
            .split("; ")
            .map(str::to_owned)
            .filter(|problem| !problem.is_empty())
            .collect(),
        other => vec![other.to_string()],
    })?;
    let mut problems = Vec::new();
    let logo_svg = match &config.branding.logo_path {
        Some(path) => match std::fs::read_to_string(path) {
            Ok(svg) => Some(svg),
            Err(error) => {
                problems.push(format!("branding.logo_path {path}: {error}"));
                None
            }
        },
        None => None,
    };
    if let Err(error) = weldid_ui::Ui::new(weldid_ui::Branding {
        product_name: config.branding.product_name.clone(),
        accent: config.branding.accent.clone().map(|accent| {
            if accent.len() == 4 {
                accent
                    .chars()
                    .flat_map(|c| if c == '#' { vec![c] } else { vec![c, c] })
                    .collect()
            } else {
                accent
            }
        }),
        logo_svg,
    }) {
        problems.push(format!("branding: {error}"));
    }
    match PasswordHasher::new(PasswordParams::OWASP) {
        Ok(hasher) => {
            if let Err(error) = ClientRegistry::from_config(&config, &hasher) {
                problems.push(error.to_string());
            }
        }
        Err(error) => problems.push(error.to_string()),
    }
    // Social providers as the federation client sees them (an Apple key
    // that doesn't parse).
    problems.extend(crate::signin::federation::config_problems(&config));
    if problems.is_empty() {
        Ok(config)
    } else {
        Err(problems)
    }
}
