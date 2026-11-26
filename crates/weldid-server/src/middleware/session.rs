//! Browser sessions. See ARCHITECTURE.md ("Sessions and the assessment") and
//! rules 2, 3 and 5.
//!
//! - [`BrowserSession`]: the issuer's session of this browser, loaded from
//!   its `__Host-` cookie, or created anonymous (1 hour, rate-limited per
//!   IP) when there is none. Extracting it twice in one request gives the
//!   same session.
//! - [`OptionalBrowserSession`]: the session if the browser has one; never
//!   creates one.
//! - [`SignedIn`]: a session whose user passes the assessment; otherwise
//!   the browser is redirected to the step it needs (`P/login`, `P/verify`,
//!   `P/mfa`).
//! - [`bind_user`]: a first factor was proven: bind the session to the user,
//!   rotating the cookie token and CSRF token. [`add_factor`]: a further
//!   factor of the same user.
//!
//! The issuer comes from the route: each issuer's routes carry an
//! `Extension<Issuer>` ([`CurrentIssuer`]), never a path check.

use std::sync::{Arc, Mutex, PoisonError};

use axum::extract::{FromRequestParts, OptionalFromRequestParts};
use axum::response::{IntoResponse, Response};
use http::HeaderMap;
use http::header::{HeaderValue, SET_COOKIE, USER_AGENT};
use http::request::Parts;
use serde_json::json;
use time::{Duration, OffsetDateTime};
use weldid_core::Issuer;
use weldid_core::assessment::{Assessment, Requirement, assess};
use weldid_core::crypto::{hash_token, new_token};
use weldid_core::factor::{FactorKind, ProvenFactor};
use weldid_core::ids::{SessionId, UserId};
use weldid_store::StoreError;
use weldid_store::audit::NewAuditEvent;
use weldid_store::outbox::NewOutboxEvent;
use weldid_store::sessions::{NewSession, Session, SessionBinding};
use weldid_store::users::User;

use crate::error::AppError;
use crate::middleware::client_ip::ClientIp;
use crate::middleware::locale::cookie;
use crate::ratelimit::Rule;
use crate::state::AppState;

/// How long an anonymous session lives.
pub const ANONYMOUS_SESSION_LIFETIME: Duration = Duration::hours(1);
/// Activity is recorded (and the idle expiry slid) at most this often.
pub const TOUCH_INTERVAL: Duration = Duration::minutes(1);
/// The longest user agent stored.
const MAX_USER_AGENT_CHARS: usize = 512;

/// The issuer of the route (each issuer's router carries it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CurrentIssuer(pub Issuer);

impl<S: Send + Sync> FromRequestParts<S> for CurrentIssuer {
    type Rejection = AppError;

    fn from_request_parts(
        parts: &mut Parts,
        _: &S,
    ) -> impl Future<Output = Result<Self, AppError>> + Send {
        std::future::ready(issuer_of(parts).map(CurrentIssuer))
    }
}

pub(crate) fn issuer_of(parts: &Parts) -> Result<Issuer, AppError> {
    parts
        .extensions
        .get::<Issuer>()
        .copied()
        .ok_or_else(|| AppError::internal(&"route without an issuer"))
}

/// `Set-Cookie` values for this response, collected while the request is
/// handled (a session created by an extractor, a token rotated by a
/// handler) and added by [`apply_response_cookies`].
#[derive(Debug, Clone, Default)]
pub struct ResponseCookies(Arc<Mutex<Vec<HeaderValue>>>);

impl ResponseCookies {
    pub fn push(&self, cookie: HeaderValue) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(cookie);
    }

    fn take(&self) -> Vec<HeaderValue> {
        std::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

/// Middleware: gives the request a [`ResponseCookies`] slot and adds what
/// was put in it to the response.
pub async fn apply_response_cookies(
    mut request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let cookies = ResponseCookies::default();
    request.extensions_mut().insert(cookies.clone());
    let mut response = next.run(request).await;
    for cookie in cookies.take() {
        response.headers_mut().append(SET_COOKIE, cookie);
    }
    response
}

/// The `Set-Cookie` value of a session cookie: `__Host-` prefixed, so only
/// this host can set it, `Path=/`, `Secure`, `HttpOnly`, `SameSite=Lax`.
/// A signed-in session's cookie lasts until its absolute expiry; an
/// anonymous one until the browser closes.
pub fn session_cookie(issuer: Issuer, token: &str, max_age: Option<Duration>) -> HeaderValue {
    let mut value = format!(
        "{}={token}; Path=/; Secure; HttpOnly; SameSite=Lax",
        issuer.session_cookie()
    );
    if let Some(max_age) = max_age {
        use std::fmt::Write as _;
        let _ = write!(value, "; Max-Age={}", max_age.whole_seconds().max(0));
    }
    // The token is base64url and the name is fixed: always a valid value.
    HeaderValue::from_str(&value).unwrap_or_else(|_| HeaderValue::from_static(""))
}

/// The issuer's session of this browser.
#[derive(Clone)]
pub struct BrowserSession {
    pub issuer: Issuer,
    /// The row as loaded (or as this request changed it).
    pub row: Session,
    cookies: ResponseCookies,
}

impl std::fmt::Debug for BrowserSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrowserSession")
            .field("issuer", &self.issuer)
            .field("row", &self.row)
            .finish_non_exhaustive()
    }
}

impl BrowserSession {
    pub fn id(&self) -> &SessionId {
        &self.row.id
    }

    /// The token every form of this session posts back as `csrf`.
    pub fn csrf_token(&self) -> &str {
        &self.row.csrf_token
    }

    pub fn user_id(&self) -> Option<&UserId> {
        self.row.user_id.as_ref()
    }

    pub fn factors(&self) -> &[ProvenFactor] {
        &self.row.factors
    }

    /// True once a first factor bound a user.
    pub fn is_signed_in(&self) -> bool {
        self.row.user_id.is_some()
    }

    /// Sets the issuer's session cookie on this response.
    fn set_cookie(&self, token: &str, max_age: Option<Duration>) {
        self.cookies
            .push(session_cookie(self.issuer, token, max_age));
    }
}

fn user_agent(headers: &HeaderMap) -> Option<String> {
    headers
        .get(USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.chars().take(MAX_USER_AGENT_CHARS).collect())
}

/// Loads the active session behind the issuer's cookie and records activity
/// (at most once a [`TOUCH_INTERVAL`]).
async fn load(
    state: &AppState,
    issuer: Issuer,
    headers: &HeaderMap,
    now: OffsetDateTime,
) -> Result<Option<Session>, AppError> {
    let Some(token) = cookie(headers, issuer.session_cookie()).filter(|t| !t.is_empty()) else {
        return Ok(None);
    };
    let Some(mut session) = state
        .store
        .find_active_session_by_token_hash(issuer, &hash_token(&token), now)
        .await?
    else {
        return Ok(None);
    };
    if now - session.last_seen_at >= TOUCH_INTERVAL {
        let idle = if session.user_id.is_some() {
            state.config.sessions.idle()
        } else {
            ANONYMOUS_SESSION_LIFETIME
        };
        let idle_expires_at = now + idle;
        let touched = state
            .store
            .touch_session(
                state.store.pool(),
                issuer,
                &session.id,
                now,
                idle_expires_at,
            )
            .await?;
        if !touched {
            return Ok(None);
        }
        session.last_seen_at = now;
        session.idle_expires_at = idle_expires_at.min(session.absolute_expires_at);
    }
    Ok(Some(session))
}

/// A new anonymous session, rate-limited per client IP.
async fn create_anonymous(
    state: &AppState,
    issuer: Issuer,
    parts: &Parts,
    now: OffsetDateTime,
) -> Result<(Session, String), AppError> {
    let ip = parts
        .extensions
        .get::<ClientIp>()
        .copied()
        .unwrap_or(ClientIp(None));
    state
        .rate_limit(Rule::AnonymousSessionPerIp, issuer, &ip.key())
        .await?;
    let token = new_token();
    let session = state
        .store
        .create_session(
            state.store.pool(),
            issuer,
            &NewSession {
                id: SessionId::generate(),
                token_hash: hash_token(&token),
                csrf_token: new_token(),
                idle_expires_at: now + ANONYMOUS_SESSION_LIFETIME,
                absolute_expires_at: now + ANONYMOUS_SESSION_LIFETIME,
                ip: ip.0.map(|ip| ip.to_string()),
                user_agent: user_agent(&parts.headers),
            },
            now,
        )
        .await?;
    Ok((session, token))
}

fn response_cookies(parts: &Parts) -> Result<ResponseCookies, AppError> {
    parts
        .extensions
        .get::<ResponseCookies>()
        .cloned()
        .ok_or_else(|| AppError::internal(&"route without the response cookie slot"))
}

impl FromRequestParts<AppState> for BrowserSession {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, AppError> {
        if let Some(session) = parts.extensions.get::<BrowserSession>() {
            return Ok(session.clone());
        }
        let issuer = issuer_of(parts)?;
        let cookies = response_cookies(parts)?;
        let now = state.now();
        let session = if let Some(row) = load(state, issuer, &parts.headers, now).await? {
            BrowserSession {
                issuer,
                row,
                cookies,
            }
        } else {
            let (row, token) = create_anonymous(state, issuer, parts, now).await?;
            let session = BrowserSession {
                issuer,
                row,
                cookies,
            };
            session.set_cookie(&token, None);
            session
        };
        parts.extensions.insert(session.clone());
        Ok(session)
    }
}

/// The issuer's session of this browser if it has one; never creates one.
#[derive(Debug, Clone)]
pub struct OptionalBrowserSession(pub Option<BrowserSession>);

impl FromRequestParts<AppState> for OptionalBrowserSession {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, AppError> {
        if let Some(session) = parts.extensions.get::<BrowserSession>() {
            return Ok(OptionalBrowserSession(Some(session.clone())));
        }
        let issuer = issuer_of(parts)?;
        let cookies = response_cookies(parts)?;
        let found = load(state, issuer, &parts.headers, state.now()).await?;
        let session = found.map(|row| BrowserSession {
            issuer,
            row,
            cookies,
        });
        if let Some(session) = &session {
            parts.extensions.insert(session.clone());
        }
        Ok(OptionalBrowserSession(session))
    }
}

impl OptionalFromRequestParts<AppState> for BrowserSession {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Option<Self>, AppError> {
        let OptionalBrowserSession(session) = <OptionalBrowserSession as FromRequestParts<
            AppState,
        >>::from_request_parts(parts, state)
        .await?;
        Ok(session)
    }
}

/// Binds `session` to `user`, who just proved the first factor `factor`
/// (rules 3 and 5):
///
/// - a session of another user is revoked and replaced by a new one (its
///   pending auth requests move along; factors never carry over);
/// - the session's factors become `[factor]` (a fresh sign-in), `auth_time`
///   is now, and the expiries become those of a signed-in session;
/// - the cookie token and the CSRF token always rotate, and the new cookie
///   is set on this response.
///
/// Consume the flow that proved the factor **before** calling this: the
/// session id may change. Returns the session as it now is; pages rendered
/// after this must use its CSRF token.
#[allow(
    clippy::too_many_lines,
    reason = "the binding's checks and writes, in order, in one transaction"
)]
pub async fn bind_user(
    state: &AppState,
    session: &BrowserSession,
    user: &User,
    factor: FactorKind,
) -> Result<BrowserSession, AppError> {
    let issuer = session.issuer;
    if user.issuer != issuer {
        return Err(AppError::internal(&"bind_user: user of another issuer"));
    }
    if !factor.is_first_factor() {
        return Err(AppError::internal(&"bind_user: not a first factor"));
    }
    // Enforced SSO (rule 2, checked where the work is done): an address
    // whose connection enforces SSO is bound by an SSO sign-in only,
    // whichever page proved the other factor (a passkey, a social account,
    // a code started before enforcement was turned on).
    if factor != FactorKind::Sso
        && crate::sso::is_enforced(state, issuer, &user.email_normalized).await?
    {
        return Err(AppError::sso_required(issuer));
    }
    let now = state.now();
    let token = new_token();
    let binding = SessionBinding {
        user_id: user.id.clone(),
        new_token_hash: hash_token(&token),
        new_csrf_token: new_token(),
        factor: ProvenFactor {
            kind: factor,
            at: now,
        },
        idle_expires_at: now + state.config.sessions.idle(),
        absolute_expires_at: now + state.config.sessions.absolute(),
    };
    let store = &state.store;
    let mut tx = store.begin().await?;
    // A password check read the account before this transaction: bind only
    // while the password is still the one it verified, the row locked, so a
    // reset, change or claim made meanwhile isn't passed by a check that
    // started before it (rule 4).
    if factor == FactorKind::Password
        && !store
            .lock_user_if_password_is(&mut *tx, issuer, &user.id, user.password_hash.as_deref())
            .await?
    {
        return Err(AppError::expired());
    }
    let target = match &session.row.user_id {
        Some(other) if *other != user.id => {
            store
                .revoke_session(&mut *tx, issuer, session.id(), now)
                .await?;
            let replacement = store
                .create_session(
                    &mut *tx,
                    issuer,
                    &NewSession {
                        id: SessionId::generate(),
                        // Replaced by the binding below, in this transaction.
                        token_hash: hash_token(&new_token()),
                        csrf_token: new_token(),
                        idle_expires_at: now + ANONYMOUS_SESSION_LIFETIME,
                        absolute_expires_at: now + ANONYMOUS_SESSION_LIFETIME,
                        ip: session.row.ip.clone(),
                        user_agent: session.row.user_agent.clone(),
                    },
                    now,
                )
                .await?;
            store
                .move_pending_auth_requests(&mut *tx, issuer, session.id(), &replacement.id, now)
                .await?;
            // An outside identity waiting for this sign-in ("connect your
            // account") moves along too.
            store
                .move_pending_federation_links(&mut *tx, issuer, session.id(), &replacement.id, now)
                .await?;
            store
                .append_audit_event(
                    &mut *tx,
                    issuer,
                    &NewAuditEvent {
                        at: now,
                        kind: "session_revoked".to_owned(),
                        user_id: Some(other.clone()),
                        session_id: Some(session.id().clone()),
                        client_id: None,
                        ip: session.row.ip.clone(),
                        user_agent: session.row.user_agent.clone(),
                        data: json!({ "reason": "another_user_signed_in" }),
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
                        user_id: Some(other.clone()),
                        data: json!({ "sessionId": session.id().as_str() }),
                    },
                )
                .await?;
            replacement.id
        }
        _ => session.id().clone(),
    };
    let bound = store
        .bind_session_user_and_rotate(&mut *tx, issuer, &target, &binding, now)
        .await?
        .ok_or_else(AppError::expired)?;
    tx.commit().await.map_err(StoreError::from)?;
    let bound = BrowserSession {
        issuer,
        row: bound,
        cookies: session.cookies.clone(),
    };
    bound.set_cookie(&token, Some(bound.row.absolute_expires_at - now));
    Ok(bound)
}

/// Records a further factor (a second factor, or a re-proof) on a signed-in
/// session; the cookie stays. Refused for an anonymous session: a factor
/// never attaches to a session without a user (rule 3).
pub async fn add_factor(
    state: &AppState,
    session: &BrowserSession,
    factor: FactorKind,
) -> Result<BrowserSession, AppError> {
    let user_id = session.user_id().ok_or_else(AppError::expired)?;
    let now = state.now();
    let proven = ProvenFactor {
        kind: factor,
        at: now,
    };
    let added = state
        .store
        .add_session_factor(
            state.store.pool(),
            session.issuer,
            session.id(),
            user_id,
            &proven,
            now,
        )
        .await?;
    if !added {
        return Err(AppError::expired());
    }
    let mut updated = session.clone();
    updated.row.factors.push(proven);
    updated.row.last_seen_at = now;
    Ok(updated)
}

/// Runs the assessment for `user` on `session` with `requirement`, reading
/// the user's enrolled factors now (never cached, rule 2).
pub async fn assess_session(
    state: &AppState,
    issuer: Issuer,
    session: &Session,
    user: &User,
    requirement: &Requirement,
) -> Result<Assessment, AppError> {
    let user_state = state.user_state(issuer, user).await?;
    let policy = state.policy(issuer).assessment_policy();
    Ok(assess(
        &user_state,
        &session.factors,
        &policy,
        requirement,
        state.now(),
    ))
}

/// A signed-in browser whose session passes the assessment with the
/// default requirement. For any other requirement (a sensitive action) call
/// [`SignedIn::assess`].
#[derive(Debug, Clone)]
pub struct SignedIn {
    pub session: BrowserSession,
    pub user: User,
    pub amr: Vec<String>,
    pub acr: String,
    pub auth_time: OffsetDateTime,
}

impl SignedIn {
    /// The assessment of this session for `requirement`, read now.
    pub async fn assess(
        &self,
        state: &AppState,
        requirement: &Requirement,
    ) -> Result<Assessment, AppError> {
        assess_session(
            state,
            self.session.issuer,
            &self.session.row,
            &self.user,
            requirement,
        )
        .await
    }
}

impl FromRequestParts<AppState> for SignedIn {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Response> {
        let session =
            <BrowserSession as FromRequestParts<AppState>>::from_request_parts(parts, state)
                .await
                .map_err(IntoResponse::into_response)?;
        let issuer = session.issuer;
        let login = || crate::signin::complete::redirect_to_step(issuer, "/login", None);
        let Some(user_id) = session.user_id() else {
            return Err(login());
        };
        let user = state
            .store
            .find_user_by_id(issuer, user_id)
            .await
            .map_err(|error| AppError::from(error).into_response())?;
        let Some(user) = user else {
            return Err(login());
        };
        let assessment =
            assess_session(state, issuer, &session.row, &user, &Requirement::default())
                .await
                .map_err(IntoResponse::into_response)?;
        match assessment {
            Assessment::Satisfied {
                amr,
                acr,
                auth_time,
            } => Ok(SignedIn {
                session,
                user,
                amr,
                acr,
                auth_time,
            }),
            other => Err(crate::signin::complete::next_step(issuer, &other, None)),
        }
    }
}
