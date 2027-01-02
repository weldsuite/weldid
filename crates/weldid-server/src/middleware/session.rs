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
//! On the platform issuer a browser can be signed in to several accounts
//! (`middleware::accounts`): the session cookie names the one in use, and
//! the accounts cookie holds the tokens of the others
//! ([`BrowserSession::others`]).
//!
//! The issuer comes from the route: each issuer's routes carry an
//! `Extension<Issuer>` ([`CurrentIssuer`]), never a path check.

use std::sync::{Arc, Mutex, PoisonError};

use axum::extract::{FromRequestParts, OptionalFromRequestParts};
use axum::response::{IntoResponse, Response};
use http::HeaderMap;
use http::header::{HeaderValue, SET_COOKIE, USER_AGENT};
use http::request::Parts;
use time::{Duration, OffsetDateTime};
use weldid_core::Issuer;
use weldid_core::assessment::{Assessment, Requirement, assess};
use weldid_core::crypto::{hash_token, new_token};
use weldid_core::factor::{FactorKind, ProvenFactor};
use weldid_core::ids::{SessionId, UserId};
use weldid_store::StoreError;
use weldid_store::sessions::{NewSession, Session, SessionBinding};
use weldid_store::users::User;

use crate::error::AppError;
use crate::middleware::accounts::{self, Ending, OtherSession};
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
/// The most accounts one browser stays signed in to, the one in use
/// included. Signing in to one more signs out the one added first.
pub const MAX_ACCOUNTS: usize = 5;
/// The length of a session token (256 bits, base64url).
const TOKEN_CHARS: usize = 43;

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
    host_cookie(issuer.session_cookie(), token, max_age)
}

/// A `__Host-` cookie with the attributes of [`session_cookie`].
fn host_cookie(name: &str, value: &str, max_age: Option<Duration>) -> HeaderValue {
    let mut value = format!("{name}={value}; Path=/; Secure; HttpOnly; SameSite=Lax");
    if let Some(max_age) = max_age {
        use std::fmt::Write as _;
        let _ = write!(value, "; Max-Age={}", max_age.whole_seconds().max(0));
    }
    // Tokens are base64url and the name is fixed: always a valid value.
    HeaderValue::from_str(&value).unwrap_or_else(|_| HeaderValue::from_static(""))
}

/// The `Set-Cookie` value of the issuer's accounts cookie for these tokens;
/// it clears the cookie when there are none. `None` on an issuer without one.
pub fn accounts_cookie(
    issuer: Issuer,
    tokens: &[String],
    max_age: Duration,
) -> Option<HeaderValue> {
    let max_age = if tokens.is_empty() {
        Duration::ZERO
    } else {
        max_age
    };
    issuer
        .accounts_cookie()
        .map(|name| host_cookie(name, &tokens.join("."), Some(max_age)))
}

/// Whether the browser sent tokens of other sessions of the issuer.
pub fn has_other_tokens(issuer: Issuer, headers: &HeaderMap) -> bool {
    !other_tokens(issuer, headers).is_empty()
}

/// The issuer's session of this browser.
#[derive(Clone)]
pub struct BrowserSession {
    pub issuer: Issuer,
    /// The row as loaded (or as this request changed it).
    pub row: Session,
    /// The cookie token of `row`, kept so the session can be set aside when
    /// another account signs in. Never logged.
    pub(super) token: String,
    /// The cookie tokens of the browser's other sessions, oldest first, as
    /// the browser sent them: not checked yet (`middleware::accounts`).
    pub(super) others: Vec<String>,
    pub(super) cookies: ResponseCookies,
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

    /// This browser with `row`, a new anonymous session, in the place of the
    /// one it had; that one is set aside when `keep` (it is then still
    /// signed in, and never this one's user's).
    #[must_use]
    pub fn replaced_by(&self, row: Session, keep: bool) -> BrowserSession {
        let mut replaced = self.clone();
        if keep {
            replaced.others.push(self.token.clone());
        }
        // `row` has no cookie yet: `bind_user` gives it one.
        replaced.token = String::new();
        replaced.row = row;
        replaced
    }

    /// Whether the browser holds other sessions of this issuer. They may
    /// have ended since (`middleware::accounts::list` checks).
    pub fn has_others(&self) -> bool {
        !self.others.is_empty()
    }

    /// Sets the issuer's accounts cookie to `self.others` on this response,
    /// or clears it when there are none.
    pub(super) fn set_others_cookie(&self, max_age: Duration) {
        if let Some(cookie) = accounts_cookie(self.issuer, &self.others, max_age) {
            self.cookies.push(cookie);
        }
    }

    /// Sets the issuer's session cookie on this response.
    pub(super) fn set_cookie(&self, token: &str, max_age: Option<Duration>) {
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

/// The tokens in the issuer's accounts cookie: at most [`MAX_ACCOUNTS`] - 1
/// well-formed ones, without the session in use.
fn other_tokens(issuer: Issuer, headers: &HeaderMap) -> Vec<String> {
    let Some(value) = issuer
        .accounts_cookie()
        .and_then(|name| cookie(headers, name))
    else {
        return Vec::new();
    };
    let in_use = cookie(headers, issuer.session_cookie()).unwrap_or_default();
    let mut tokens: Vec<String> = Vec::new();
    for token in value.split('.') {
        let well_formed = token.len() == TOKEN_CHARS
            && token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if well_formed && token != in_use && !tokens.iter().any(|known| known == token) {
            tokens.push(token.to_owned());
        }
        if tokens.len() == MAX_ACCOUNTS - 1 {
            break;
        }
    }
    tokens
}

/// Loads the active session behind the issuer's cookie and records activity
/// (at most once a [`TOUCH_INTERVAL`]).
async fn load(
    state: &AppState,
    issuer: Issuer,
    headers: &HeaderMap,
    now: OffsetDateTime,
) -> Result<Option<(Session, String)>, AppError> {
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
    Ok(Some((session, token)))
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
        let others = other_tokens(issuer, &parts.headers);
        let session = if let Some((row, token)) = load(state, issuer, &parts.headers, now).await? {
            BrowserSession {
                issuer,
                row,
                token,
                others,
                cookies,
            }
        } else {
            let (row, token) = create_anonymous(state, issuer, parts, now).await?;
            let session = BrowserSession {
                issuer,
                row,
                token,
                others,
                cookies,
            };
            session.set_cookie(&session.token, None);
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
        let session = found.map(|(row, token)| BrowserSession {
            issuer,
            row,
            token,
            others: other_tokens(issuer, &parts.headers),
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
/// - a session of another user never becomes this user's: it is revoked, or
///   set aside when the browser is choosing an account
///   (`accounts::keeps_account`), and the sign-in goes on in the user's own
///   session in this browser when there is one, else in a new one (the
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
    let same_user = session.user_id() == Some(&user.id);
    let replaced = session.user_id().filter(|other| **other != user.id);
    let keeps = accounts::keeps_account(state, session, &user.id).await?;
    // The browser's other sessions that are still signed in, and among them
    // the user's own, which this sign-in renews.
    let (own, mut others): (Vec<_>, Vec<_>) = accounts::others(state, session)
        .await?
        .into_iter()
        .partition(|other| other.row.user_id.as_ref() == Some(&user.id));
    let own = own.into_iter().next();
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
    let target = if same_user || (replaced.is_none() && own.is_none()) {
        session.id().clone()
    } else {
        if replaced.is_some() {
            if keeps {
                others.push(OtherSession {
                    row: session.row.clone(),
                    token: session.token.clone(),
                });
            } else {
                accounts::end(
                    store,
                    &mut tx,
                    &session.row,
                    &session.row,
                    &Ending::revoked("another_user_signed_in"),
                    now,
                )
                .await?;
            }
        }
        let target = match own {
            Some(own) => own.row.id,
            None => {
                store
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
                    .await?
                    .id
            }
        };
        store
            .move_pending_auth_requests(&mut *tx, issuer, session.id(), &target, now)
            .await?;
        // An outside identity waiting for this sign-in ("connect your
        // account") moves along too.
        store
            .move_pending_federation_links(&mut *tx, issuer, session.id(), &target, now)
            .await?;
        target
    };
    while others.len() >= MAX_ACCOUNTS {
        let oldest = others.remove(0);
        accounts::end(
            store,
            &mut tx,
            &oldest.row,
            &session.row,
            &Ending::revoked("too_many_accounts"),
            now,
        )
        .await?;
    }
    let bound = store
        .bind_session_user_and_rotate(&mut *tx, issuer, &target, &binding, now)
        .await?
        .ok_or_else(AppError::expired)?;
    tx.commit().await.map_err(StoreError::from)?;
    let max_age = bound.absolute_expires_at - now;
    let bound = BrowserSession {
        issuer,
        row: bound,
        token,
        others: others.into_iter().map(|other| other.token).collect(),
        cookies: session.cookies.clone(),
    };
    bound.set_cookie(&bound.token, Some(max_age));
    if bound.has_others() || session.has_others() {
        bound.set_others_cookie(state.config.sessions.absolute());
    }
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
        // Signed out of the account in use, but not of the others: choose one.
        let path = if session.has_others() && !session.is_signed_in() {
            crate::signin::accounts::ACCOUNTS_PATH
        } else {
            "/login"
        };
        let login = || crate::signin::complete::redirect_to_step(issuer, path, None);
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
