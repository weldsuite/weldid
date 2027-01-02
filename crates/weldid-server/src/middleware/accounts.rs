//! Several accounts in one browser (platform issuer). See ARCHITECTURE.md
//! ("Several accounts in one browser") and rule 5.
//!
//! Every account has a session of its own, with its own factors, expiry and
//! refresh tokens; only which one the browser uses changes. The session
//! cookie holds the token of the one in use, the accounts cookie the tokens
//! of the others. Nothing here trusts an id from a form or a URL: a session
//! can be used only when the browser sent its token.
//!
//! - [`others`] and [`list`]: the browser's sessions that are still signed
//!   in, read now.
//! - [`keeps_account`]: whether signing in as someone else sets the session
//!   in use aside (the browser is choosing an account) or revokes it.
//! - [`switch_to`]: use another of them.
//! - [`use_named`] and [`open_named`]: use the one a request names.
//! - [`sign_out`]: sign out of one of them; [`end`]: revoke a session.

use http::request::Parts;
use serde_json::json;
use time::OffsetDateTime;
use weldid_core::crypto::{hash_token, new_token};
use weldid_core::email::NormalizedEmail;
use weldid_core::ids::{SessionId, UserId};
use weldid_core::issuer::Issuer;
use weldid_store::audit::NewAuditEvent;
use weldid_store::outbox::NewOutboxEvent;
use weldid_store::sessions::{NewSession, Session};
use weldid_store::users::{User, UserStatus};
use weldid_store::{PgConnection, Store, StoreError};

use crate::error::AppError;
use crate::middleware::session::{
    ANONYMOUS_SESSION_LIFETIME, BrowserSession, issuer_of, other_tokens, response_cookies,
};
use crate::render::RequestCtx;
use crate::state::AppState;

/// A signed-in session of this browser that isn't the one in use.
pub struct OtherSession {
    pub row: Session,
    /// Its cookie token.
    pub(super) token: String,
}

impl OtherSession {
    /// Its cookie token, to keep it in the accounts cookie.
    pub(crate) fn token(&self) -> &str {
        &self.token
    }
}

impl std::fmt::Debug for OtherSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OtherSession")
            .field("row", &self.row)
            .finish_non_exhaustive()
    }
}

/// An account this browser is signed in to.
#[derive(Debug, Clone)]
pub struct Account {
    pub session_id: SessionId,
    pub user: User,
    /// The one in use.
    pub current: bool,
}

/// The browser's other sessions that are active and signed in, oldest
/// first, one per user and none of the session in use's user.
pub async fn others(
    state: &AppState,
    session: &BrowserSession,
) -> Result<Vec<OtherSession>, AppError> {
    signed_in(state, session.issuer, &session.others, session.user_id()).await
}

/// The sessions behind `tokens` that are active and signed in, one per user
/// and none of `in_use`.
async fn signed_in(
    state: &AppState,
    issuer: Issuer,
    tokens: &[String],
    in_use: Option<&UserId>,
) -> Result<Vec<OtherSession>, AppError> {
    let now = state.now();
    let mut found: Vec<OtherSession> = Vec::new();
    for token in tokens {
        let Some(row) = state
            .store
            .find_active_session_by_token_hash(issuer, &hash_token(token), now)
            .await?
        else {
            continue;
        };
        let known = row.user_id.is_none()
            || row.user_id.as_ref() == in_use
            || found.iter().any(|other| other.row.user_id == row.user_id);
        if !known {
            found.push(OtherSession {
                row,
                token: token.clone(),
            });
        }
    }
    Ok(found)
}

/// Every account this browser is signed in to, the one in use first.
/// Deleted and disabled accounts are left out.
pub async fn list(state: &AppState, session: &BrowserSession) -> Result<Vec<Account>, AppError> {
    let mut accounts = Vec::new();
    let others = others(state, session).await?;
    let sessions = std::iter::once(&session.row).chain(others.iter().map(|other| &other.row));
    for row in sessions {
        let Some(user_id) = &row.user_id else {
            continue;
        };
        if let Some(user) = state
            .store
            .find_user_by_id(session.issuer, user_id)
            .await?
            .filter(|user| user.status == UserStatus::Active)
        {
            accounts.push(Account {
                session_id: row.id.clone(),
                user,
                current: row.id == *session.id(),
            });
        }
    }
    Ok(accounts)
}

/// Whether `user_id` signing in sets the session in use aside instead of
/// revoking it: it is another user's, and the browser is in the middle of a
/// request that asks to choose an account (`prompt=select_account`). Any
/// other sign-in as someone else still signs the first person out, so on a
/// shared computer nobody stays signed in behind the next person's back
/// unless an app asked for it.
pub async fn keeps_account(
    state: &AppState,
    session: &BrowserSession,
    user_id: &UserId,
) -> Result<bool, AppError> {
    if session.issuer.accounts_cookie().is_none()
        || session.user_id().is_none_or(|current| current == user_id)
    {
        return Ok(false);
    }
    Ok(state
        .store
        .is_choosing_account(session.issuer, session.id(), state.now())
        .await?)
}

/// Makes the browser's other session `target` the one in use: the session
/// in use is set aside when it is signed in, and its pending auth requests
/// move along. `None` when the browser doesn't hold that session (any more).
/// Proves nothing: the caller judges the session as it is (`finish`).
pub async fn switch_to(
    state: &AppState,
    session: &BrowserSession,
    target: &SessionId,
) -> Result<Option<BrowserSession>, AppError> {
    if target == session.id() {
        return Ok(session.is_signed_in().then(|| session.clone()));
    }
    let now = state.now();
    let (chosen, others): (Vec<_>, Vec<_>) = others(state, session)
        .await?
        .into_iter()
        .partition(|other| other.row.id == *target);
    let Some(chosen) = chosen.into_iter().next() else {
        return Ok(None);
    };
    state
        .store
        .move_pending_auth_requests(
            state.store.pool(),
            session.issuer,
            session.id(),
            &chosen.row.id,
            now,
        )
        .await?;
    let mut tokens: Vec<String> = others.into_iter().map(|other| other.token).collect();
    if session.is_signed_in() {
        tokens.push(session.token.clone());
    }
    let max_age = chosen.row.absolute_expires_at - now;
    let switched = BrowserSession {
        issuer: session.issuer,
        row: chosen.row,
        token: chosen.token,
        others: tokens,
        cookies: session.cookies.clone(),
    };
    switched.set_cookie(&switched.token, Some(max_age));
    switched.set_others_cookie(state.config.sessions.absolute());
    Ok(Some(switched))
}

/// Whom a request names, when it names someone.
#[derive(Debug, Clone, Copy, Default)]
pub struct Named<'a> {
    /// A user id (`sub`).
    pub user_id: Option<&'a str>,
    /// An address (`login_hint`).
    pub email: Option<&'a str>,
}

impl Named<'_> {
    /// Whether `user` is the one it names. An id wins over an address.
    fn is(&self, user: &User) -> bool {
        match (self.user_id, self.email) {
            (Some(id), _) => user.id.as_str() == id,
            (None, Some(email)) => NormalizedEmail::parse(email)
                .is_ok_and(|email| email.normalized == user.email_normalized),
            (None, None) => false,
        }
    }
}

/// The session of the account a request names, in use from now on, when
/// this browser is signed in to it; else `session` as it is.
pub async fn use_named(
    state: &AppState,
    session: BrowserSession,
    named: Named<'_>,
) -> Result<BrowserSession, AppError> {
    if !session.has_others() {
        return Ok(session);
    }
    let found = list(state, &session)
        .await?
        .into_iter()
        .find(|account| named.is(&account.user));
    match found {
        Some(account) if !account.current => Ok(switch_to(state, &session, &account.session_id)
            .await?
            .unwrap_or(session)),
        _ => Ok(session),
    }
}

/// [`use_named`] for a browser without a session in use (it signed out of
/// that account), which may still be signed in to the named one. Never makes
/// a session: `None` when it isn't.
pub async fn open_named(
    state: &AppState,
    parts: &Parts,
    named: Named<'_>,
) -> Result<Option<BrowserSession>, AppError> {
    let issuer = issuer_of(parts)?;
    let mut others = signed_in(state, issuer, &other_tokens(issuer, &parts.headers), None).await?;
    let mut position = None;
    for (index, other) in others.iter().enumerate() {
        let Some(user_id) = &other.row.user_id else {
            continue;
        };
        let user = state.store.find_user_by_id(issuer, user_id).await?;
        if user.is_some_and(|user| user.status == UserStatus::Active && named.is(&user)) {
            position = Some(index);
            break;
        }
    }
    let Some(position) = position else {
        return Ok(None);
    };
    let chosen = others.remove(position);
    let max_age = chosen.row.absolute_expires_at - state.now();
    let session = BrowserSession {
        issuer,
        row: chosen.row,
        token: chosen.token,
        others: others.into_iter().map(|other| other.token).collect(),
        cookies: response_cookies(parts)?,
    };
    session.set_cookie(&session.token, Some(max_age));
    session.set_others_cookie(state.config.sessions.absolute());
    Ok(Some(session))
}

/// Signs this browser out of its account `target`. The session in use from
/// now on: the same one, or after signing out of it a new anonymous one that
/// its pending auth requests move to. `None` when the browser doesn't hold
/// that session (any more).
pub async fn sign_out(
    state: &AppState,
    ctx: &RequestCtx,
    session: &BrowserSession,
    target: &SessionId,
) -> Result<Option<BrowserSession>, AppError> {
    let others = others(state, session).await?;
    let now = state.now();
    let store = &state.store;
    let row = if session.is_signed_in() && target == session.id() {
        &session.row
    } else {
        match others.iter().find(|other| other.row.id == *target) {
            Some(other) => &other.row,
            None => return Ok(None),
        }
    };
    let mut next = session.clone();
    next.others = others
        .iter()
        .filter(|other| other.row.id != *target)
        .map(|other| other.token.clone())
        .collect();
    let mut tx = store.begin().await?;
    if target == session.id() {
        let token = new_token();
        next.row = store
            .create_session(
                &mut *tx,
                session.issuer,
                &NewSession {
                    id: SessionId::generate(),
                    token_hash: hash_token(&token),
                    csrf_token: new_token(),
                    idle_expires_at: now + ANONYMOUS_SESSION_LIFETIME,
                    absolute_expires_at: now + ANONYMOUS_SESSION_LIFETIME,
                    ip: session.row.ip.clone(),
                    user_agent: session.row.user_agent.clone(),
                },
                now,
            )
            .await?;
        next.token = token;
        store
            .move_pending_auth_requests(&mut *tx, session.issuer, session.id(), &next.row.id, now)
            .await?;
    }
    end(store, &mut tx, row, &Ending::sign_out(ctx), now).await?;
    tx.commit().await.map_err(StoreError::from)?;
    if target == session.id() {
        next.set_cookie(&next.token, None);
    }
    next.set_others_cookie(state.config.sessions.absolute());
    Ok(Some(next))
}

/// Why and how a session ends.
#[derive(Debug, Clone)]
pub struct Ending {
    /// The audit event.
    pub kind: &'static str,
    /// Its data, and the outbox event's `reason`.
    pub reason: &'static str,
    /// The client that asked for it.
    pub client_id: Option<String>,
    /// The address and user agent of the browser it happens in.
    pub ip: Option<String>,
    pub user_agent: Option<String>,
}

impl Ending {
    /// The person signed out, with the request `ctx`.
    pub fn sign_out(ctx: &RequestCtx) -> Ending {
        Ending {
            kind: "sign_out",
            reason: "sign_out",
            client_id: None,
            ip: ctx.ip.map(|ip| ip.to_string()),
            user_agent: ctx.user_agent.clone(),
        }
    }

    /// WeldID ended it, in the browser of the session `at`.
    pub fn revoked(reason: &'static str, at: &Session) -> Ending {
        Ending {
            kind: "session_revoked",
            reason,
            client_id: None,
            ip: at.ip.clone(),
            user_agent: at.user_agent.clone(),
        }
    }
}

/// Revokes `row` and its refresh tokens, with the audit and outbox events.
/// Nothing when it had ended already.
pub async fn end(
    store: &Store,
    tx: &mut PgConnection,
    row: &Session,
    ending: &Ending,
    now: OffsetDateTime,
) -> Result<(), StoreError> {
    let issuer = row.issuer;
    if !store.revoke_session(&mut *tx, issuer, &row.id, now).await? || row.user_id.is_none() {
        return Ok(());
    }
    store
        .append_audit_event(
            &mut *tx,
            issuer,
            &NewAuditEvent {
                at: now,
                kind: ending.kind.to_owned(),
                user_id: row.user_id.clone(),
                session_id: Some(row.id.clone()),
                client_id: ending.client_id.clone(),
                ip: ending.ip.clone(),
                user_agent: ending.user_agent.clone(),
                data: if ending.client_id.is_some() {
                    json!({ "initiated_by": "client" })
                } else {
                    json!({ "reason": ending.reason })
                },
            },
        )
        .await?;
    store
        .append_outbox_event(
            &mut *tx,
            issuer,
            &NewOutboxEvent {
                at: now,
                kind: "session.revoked".to_owned(),
                user_id: row.user_id.clone(),
                data: json!({ "sessionId": row.id.as_str(), "reason": ending.reason }),
            },
        )
        .await?;
    Ok(())
}
