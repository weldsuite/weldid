//! What the `weldid` command line does besides serving: the `admin …`
//! commands (on the store directly, with the same audit and outbox events
//! as the admin API) and `check-config`. The binary parses arguments and
//! calls these.

use serde_json::{Value, json};
use time::OffsetDateTime;
use weldid_core::Issuer;
use weldid_core::config::Config;
use weldid_core::email::NormalizedEmail;
use weldid_core::ids::{SessionId, UserId};
use weldid_core::password::{PasswordHasher, PasswordParams};
use weldid_store::audit::NewAuditEvent;
use weldid_store::outbox::NewOutboxEvent;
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
    let mut tx = store.begin().await?;
    let user = match store.create_user(&mut *tx, issuer, &new, now).await {
        Ok(user) => user,
        Err(StoreError::EmailTaken) => return Err(CliError::EmailTaken),
        Err(error) => return Err(error.into()),
    };
    store
        .append_audit_event(
            &mut *tx,
            issuer,
            &audit("account_created", &user.id, now, json!({ "via": "cli" })),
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

/// The live user `user` names.
pub async fn find_user(store: &Store, issuer: Issuer, user: &UserRef) -> Result<User, CliError> {
    let found = match user {
        UserRef::Email(email) => {
            let email = NormalizedEmail::parse(email)
                .map_err(|_| CliError::Invalid("--email is not a valid email address"))?;
            store.find_user_by_email(issuer, &email.normalized).await?
        }
        UserRef::Id(id) => {
            let id = UserId::parse(id).ok_or(CliError::Invalid("--id is not a user id (usr_…)"))?;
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
