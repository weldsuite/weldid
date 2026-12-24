//! `P/oauth/token`. See ARCHITECTURE.md ("OIDC") and rules 2, 8, 16 and 17.
//!
//! Every request authenticates its client first ([`authenticate_client`]:
//! the client's rate limit, then `client_secret_basic`, `private_key_jwt`,
//! or a public client's `client_id`), then names a grant the client may
//! use:
//!
//! - `authorization_code`: the code is consumed atomically; a second use
//!   revokes every refresh token the code started, marks the code (userinfo
//!   then refuses the access tokens its client got in that session up to
//!   the second use) and is audited. The code
//!   must be the client's, `redirect_uri` exactly the one it was issued
//!   for, the PKCE verifier must match. The user, the session and the
//!   assessment are checked again (rules 2 and 16). Access token (ES256,
//!   `at+jwt`), ID token with scope `openid` (the client's algorithm), and
//!   a refresh token with `offline_access` when the client has the
//!   `refresh_token` grant.
//! - `refresh_token`: the token is the client's; the requested scope may
//!   narrow, never widen. Rotation; reuse of a rotated token revokes the
//!   family, except within the reuse grace window
//!   (`tokens.refresh_reuse_grace_seconds`), where the same client gets
//!   another rotation (audited `refresh.reuse_within_grace`), and except
//!   after a lost reply: within `tokens.refresh_lost_reply_minutes`, while
//!   nobody ever used a token issued for it, the same client gets a new one
//!   and the unused ones are superseded (audited
//!   `refresh.lost_reply_retry`). The user must
//!   still be active, the session still active, and the assessment must
//!   still pass on the user's current state; otherwise the family is
//!   revoked. A refresh counts as activity of the session. A native app
//!   with its own refresh lifetimes (`refresh_idle_days`,
//!   `refresh_absolute_days` on its client) gets refresh tokens of those
//!   lifetimes, and its session need only not be revoked: the expiry of the
//!   browser session the app signed in through doesn't end the app's
//!   sign-in, signing that session out does.
//! - `client_credentials`: confidential clients only; the scopes asked for
//!   that the client may have (all of them when none is asked for); `sub`
//!   is the client id; no refresh token, no ID token.
//!
//! Any other grant is `unsupported_grant_type`. Responses carry
//! `Cache-Control: no-store` and `Pragma: no-cache`.
//!
//! Before any grant runs, `resource` (RFC 8707) is checked
//! (`oidc::resource`): `invalid_target` changes nothing, an allowed one
//! narrows the access token's `aud` to the MCP audience. A client that isn't
//! first-party needs the person's grant (consent) for the scopes when it
//! redeems a code and at every refresh (else the family is revoked); its
//! grant's and a registered client's last use are recorded.
//!
//! A code issued after the tenant selection step carries its tenant: the
//! access token gets a `tenant` claim, and so does every access token of
//! the refresh family it starts (the tenant is copied at every rotation).

use axum::Json;
use axum::extract::{FromRequestParts as _, Request, State};
use axum::response::{IntoResponse, Response};
use http::header::{CACHE_CONTROL, HeaderValue, PRAGMA};
use serde::Serialize;
use serde_json::json;
use weldid_core::Issuer;
use weldid_core::assessment::{Assessment, Requirement};
use weldid_core::config::{ClientConfig, GrantType};
use weldid_core::crypto::verify_pkce_s256;
use weldid_core::ids::{RefreshFamilyId, RefreshTokenId, RegisteredClientId};
use weldid_store::StoreError;
use weldid_store::authorization_codes::{AuthorizationCode, ConsumeResult};
use weldid_store::refresh_tokens::{
    NewRefreshToken, RefreshToken, RetryWindows, RotateResult, Rotation,
};
use weldid_store::sessions::Session;
use weldid_store::users::User;

use crate::audit::Audit;
use crate::clients::{
    AuthMethodUsed, Client, ClientCredentials, ClientSource, authenticate_client,
};
use crate::error::{AppError, OAuthCode, OAuthError};
use crate::middleware::client_ip::ClientIp;
use crate::middleware::session::{CurrentIssuer, TOUCH_INTERVAL, assess_session};
use crate::oidc::TOKEN_PATH;
use crate::oidc::params::{Params, read_form};
use crate::oidc::resource::token_config;
use crate::render::RequestCtx;
use crate::state::AppState;
use crate::tokens::{
    AccessTokenRequest, IdTokenRequest, hash_opaque, mint_access_token_with_roles, mint_id_token,
    new_refresh_token, scope_has, staff_roles,
};

/// The token response (RFC 6749 section 5.1, OIDC Core 3.1.3.3).
#[derive(Debug, Serialize)]
struct TokenResponse {
    access_token: String,
    token_type: &'static str,
    expires_in: i64,
    scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    id_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    refresh_token: Option<String>,
}

impl IntoResponse for TokenResponse {
    fn into_response(self) -> Response {
        let mut response = Json(self).into_response();
        let headers = response.headers_mut();
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
        response
    }
}

fn invalid_grant(description: &'static str) -> AppError {
    AppError::oauth(OAuthCode::InvalidGrant, description)
}

fn invalid_request(description: &'static str) -> AppError {
    AppError::oauth(OAuthCode::InvalidRequest, description)
}

/// `POST P/oauth/token`.
pub async fn token(
    State(state): State<AppState>,
    CurrentIssuer(issuer): CurrentIssuer,
    request: Request,
) -> Result<Response, OAuthError> {
    let (mut parts, body) = request.into_parts();
    let ctx = RequestCtx::from_request_parts(&mut parts, &state).await?;
    let params = read_form(&state, &parts.headers, body).await?;
    if !params.duplicated().is_empty() {
        return Err(invalid_request("A parameter was sent more than once.").into());
    }
    let credentials = ClientCredentials::new(
        &parts.headers,
        params.get("client_id"),
        params.get("client_secret"),
        params.get("client_assertion_type"),
        params.get("client_assertion"),
    );
    let endpoint = format!("{}{TOKEN_PATH}", state.issuer_url(issuer));
    let ip = ClientIp(ctx.ip).key();
    let authenticated = authenticate_client(&state, issuer, &credentials, &endpoint, &ip).await?;
    let client = &authenticated.client;

    let grant = match params.get("grant_type") {
        None => return Err(invalid_request("grant_type is required.").into()),
        Some("authorization_code") => GrantType::AuthorizationCode,
        Some("refresh_token") => GrantType::RefreshToken,
        Some("client_credentials") => GrantType::ClientCredentials,
        Some(_) => {
            return Err(AppError::oauth(
                OAuthCode::UnsupportedGrantType,
                "This grant type is not supported.",
            )
            .into());
        }
    };
    if !client.config.allows_grant(grant) {
        return Err(AppError::oauth(
            OAuthCode::UnauthorizedClient,
            "This client may not use this grant type.",
        )
        .into());
    }
    // RFC 8707, before anything is used: an unknown resource changes nothing.
    let audience = resource_audience(&state, issuer, client, &params)?;
    let response = match grant {
        GrantType::AuthorizationCode => {
            redeem_code(&state, issuer, client, &params, audience, &ctx).await?
        }
        GrantType::RefreshToken => refresh(&state, issuer, client, &params, audience, &ctx).await?,
        GrantType::ClientCredentials => {
            if client.config.is_public() || authenticated.method == AuthMethodUsed::None {
                return Err(AppError::oauth(
                    OAuthCode::UnauthorizedClient,
                    "client_credentials is for confidential clients.",
                )
                .into());
            }
            client_credentials(&state, issuer, client, &params, audience, &ctx).await?
        }
    };
    Ok(response.into_response())
}

/// The scopes of `granted` (space-separated) the client may still have:
/// a client's configured scopes can shrink after a grant.
fn still_allowed(client: &Client, granted: &str) -> Vec<String> {
    let mut scopes: Vec<String> = Vec::new();
    for scope in granted.split(' ') {
        if !scope.is_empty()
            && client.config.allows_scope(scope)
            && !scopes.iter().any(|s| s == scope)
        {
            scopes.push(scope.to_owned());
        }
    }
    scopes
}

/// What a grant needs of the session it comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionNeed {
    /// Not revoked and before both its expiries.
    Active,
    /// Not revoked; its expiries don't matter. The refresh of a client
    /// whose tokens outlive their session's expiry
    /// ([`ClientConfig::refresh_outlives_session`]): a native app's sign-in
    /// lasts while the browser's goes idle, and ends when the session is
    /// signed out.
    NotRevoked,
}

impl SessionNeed {
    fn for_refresh(client: &Client) -> SessionNeed {
        if client.config.refresh_outlives_session() {
            SessionNeed::NotRevoked
        } else {
            SessionNeed::Active
        }
    }
}

/// What the user, the session and the assessment say now (rules 2 and 16):
/// the user is active, the session is still the user's and as `need` says,
/// and the assessment passes with `require_mfa` when the grant had
/// `acr=mfa`.
async fn recheck(
    state: &AppState,
    issuer: Issuer,
    user_id: &weldid_core::ids::UserId,
    session_id: Option<&weldid_core::ids::SessionId>,
    acr: Option<&str>,
    need: SessionNeed,
) -> Result<Option<(User, Session)>, AppError> {
    let now = state.now();
    let Some(user) = state.store.find_user_by_id(issuer, user_id).await? else {
        return Ok(None);
    };
    let Some(session_id) = session_id else {
        return Ok(None);
    };
    let session = match need {
        SessionNeed::Active => {
            state
                .store
                .find_active_session(issuer, session_id, now)
                .await?
        }
        SessionNeed::NotRevoked => state
            .store
            .find_session(issuer, session_id)
            .await?
            .filter(|session| session.revoked_at.is_none()),
    };
    let Some(session) = session.filter(|session| session.user_id.as_ref() == Some(&user.id)) else {
        return Ok(None);
    };
    let requirement = Requirement {
        require_mfa: acr == Some("mfa"),
        ..Requirement::default()
    };
    let assessment = assess_session(state, issuer, &session, &user, &requirement).await?;
    Ok(matches!(assessment, Assessment::Satisfied { .. }).then_some((user, session)))
}

/// The access token, and the ID token when `openid` was granted.
struct Minted {
    access_token: String,
    expires_in: i64,
    id_token: Option<String>,
}

async fn mint_user_tokens(
    state: &AppState,
    issuer: Issuer,
    client: &ClientConfig,
    user: &User,
    session: &Session,
    scope: &str,
    grant: &GrantFacts<'_>,
) -> Result<Minted, AppError> {
    let access = mint_access_token_with_roles(
        state,
        &AccessTokenRequest {
            issuer,
            client,
            subject: user.id.as_str(),
            scope,
            session_id: Some(&session.id),
            auth_time: Some(grant.auth_time),
            amr: Some(grant.amr),
            acr: Some(grant.acr),
            tenant: grant.tenant,
        },
        staff_roles(issuer, user, scope),
    )
    .await?;
    let id_token = if scope_has(scope, "openid") {
        Some(
            mint_id_token(
                state,
                &IdTokenRequest {
                    issuer,
                    client,
                    user,
                    scope,
                    nonce: grant.nonce,
                    session_id: Some(&session.id),
                    auth_time: grant.auth_time,
                    amr: grant.amr,
                    acr: grant.acr,
                    access_token: Some(&access.token),
                },
            )
            .await?,
        )
    } else {
        None
    };
    Ok(Minted {
        access_token: access.token,
        expires_in: access.expires_in,
        id_token,
    })
}

/// The access token audience a `resource` parameter maps to (RFC 8707),
/// checked: `None` without one, `invalid_target` for one WeldID doesn't
/// issue tokens for (see `oidc::resource`).
fn resource_audience<'s>(
    state: &'s AppState,
    issuer: Issuer,
    client: &Client,
    params: &Params,
) -> Result<Option<&'s [String]>, AppError> {
    match params.get("resource") {
        None => Ok(None),
        Some(resource) => crate::oidc::resource::check(state, issuer, client, resource)
            .map(Some)
            .map_err(|description| AppError::oauth(OAuthCode::InvalidTarget, description)),
    }
}

/// A client that isn't first-party still has the person's grant for
/// `scope` (revoking it on the account page stops codes and refreshes).
async fn grant_allows(
    state: &AppState,
    issuer: Issuer,
    client: &Client,
    user_id: &weldid_core::ids::UserId,
    scope: &str,
) -> Result<bool, AppError> {
    if client.config.first_party {
        return Ok(true);
    }
    Ok(state
        .store
        .find_client_grant(issuer, user_id, client.id())
        .await?
        .is_some_and(|grant| grant.covers(scope)))
}

/// Records a use of the grant and of a registered client (for the
/// connected-apps page and the expiry of unused registrations).
async fn record_use(
    state: &AppState,
    issuer: Issuer,
    client: &Client,
    user_id: &weldid_core::ids::UserId,
) -> Result<(), AppError> {
    let now = state.now();
    let store = &state.store;
    if !client.config.first_party {
        store
            .touch_client_grant(store.pool(), issuer, user_id, client.id(), now)
            .await?;
    }
    if client.source == ClientSource::Registered
        && let Some(id) = RegisteredClientId::parse(client.id())
    {
        store
            .touch_registered_client(store.pool(), issuer, &id, now)
            .await?;
    }
    Ok(())
}

/// What a grant records about the sign-in it came from.
struct GrantFacts<'a> {
    auth_time: time::OffsetDateTime,
    amr: &'a [String],
    acr: &'a str,
    nonce: Option<&'a str>,
    /// The tenant chosen in the tenant selection step (the `tenant` claim).
    tenant: Option<&'a str>,
}

async fn redeem_code(
    state: &AppState,
    issuer: Issuer,
    client: &Client,
    params: &Params,
    audience: Option<&[String]>,
    ctx: &RequestCtx,
) -> Result<TokenResponse, AppError> {
    let code = params
        .get("code")
        .ok_or_else(|| invalid_request("code is required."))?;
    let redirect_uri = params
        .get("redirect_uri")
        .ok_or_else(|| invalid_request("redirect_uri is required."))?;
    let code_hash = hash_opaque(code);
    let row = consume_code(state, issuer, client, &code_hash, ctx).await?;
    check_code(
        state,
        issuer,
        client,
        &row,
        redirect_uri,
        params.get("code_verifier"),
        ctx,
    )
    .await?;

    let Some((user, session)) = recheck(
        state,
        issuer,
        &row.user_id,
        Some(&row.session_id),
        row.acr.as_deref(),
        SessionNeed::Active,
    )
    .await?
    else {
        return Err(invalid_grant(
            "The sign-in behind this code is no longer valid.",
        ));
    };
    let scopes = still_allowed(client, &row.scope);
    if scopes.is_empty() {
        return Err(AppError::oauth(
            OAuthCode::InvalidScope,
            "None of the granted scopes is allowed any more.",
        ));
    }
    let scope = scopes.join(" ");
    if !grant_allows(state, issuer, client, &user.id, &scope).await? {
        return Err(invalid_grant("The user no longer allows this application."));
    }
    let acr = row.acr.clone().unwrap_or_else(|| "1".to_owned());
    let minted = mint_user_tokens(
        state,
        issuer,
        &token_config(client, audience),
        &user,
        &session,
        &scope,
        &GrantFacts {
            auth_time: row.auth_time,
            amr: &row.amr,
            acr: &acr,
            nonce: row.nonce.as_deref(),
            tenant: row.tenant_ref.as_deref(),
        },
    )
    .await?;
    let refresh_token = store_code_grant(
        state, issuer, client, &row, &user, &session, &scope, &acr, ctx,
    )
    .await?;
    record_use(state, issuer, client, &user.id).await?;
    Ok(TokenResponse {
        access_token: minted.access_token,
        token_type: "Bearer",
        expires_in: minted.expires_in,
        scope,
        id_token: minted.id_token,
        refresh_token,
    })
}

/// Consumes the code (once, atomically). A second use revokes every
/// refresh token the first one started (RFC 6749 4.1.2) and is audited.
async fn consume_code(
    state: &AppState,
    issuer: Issuer,
    client: &Client,
    code_hash: &[u8],
    ctx: &RequestCtx,
) -> Result<AuthorizationCode, AppError> {
    let now = state.now();
    let store = &state.store;
    match store
        .consume_authorization_code(store.pool(), issuer, code_hash, now)
        .await?
    {
        ConsumeResult::Consumed(row) => Ok(row),
        ConsumeResult::AlreadyConsumed(row) => {
            let mut tx = store.begin().await?;
            let revoked = store
                .revoke_refresh_tokens_by_authorization_code(&mut *tx, issuer, code_hash, now)
                .await?;
            // Userinfo stops honouring the access tokens its client got in
            // that session up to now (RFC 6749 4.1.2).
            store
                .mark_authorization_code_reused(&mut *tx, issuer, code_hash, now)
                .await?;
            let audit = Audit::new("code_reused", now, Some(ctx))
                .user(&row.user_id)
                .session(&row.session_id)
                .client(client.id())
                .data(json!({ "issued_to": row.client_id, "revoked_refresh_tokens": revoked }))
                .into_event();
            store.append_audit_event(&mut *tx, issuer, &audit).await?;
            tx.commit().await.map_err(StoreError::from)?;
            tracing::warn!(%issuer, client = client.id(), "authorization code used twice");
            Err(invalid_grant("The authorization code was already used."))
        }
        ConsumeResult::NotFound => Err(invalid_grant(
            "The authorization code is invalid or expired.",
        )),
    }
}

/// The consumed code is the client's, for this exact `redirect_uri`, and the
/// PKCE verifier matches its challenge.
async fn check_code(
    state: &AppState,
    issuer: Issuer,
    client: &Client,
    row: &AuthorizationCode,
    redirect_uri: &str,
    verifier: Option<&str>,
    ctx: &RequestCtx,
) -> Result<(), AppError> {
    if row.client_id != client.id() {
        Audit::new("code_refused", state.now(), Some(ctx))
            .user(&row.user_id)
            .client(client.id())
            .data(json!({ "reason": "another_client", "issued_to": row.client_id }))
            .record(state, issuer)
            .await?;
        return Err(invalid_grant(
            "The authorization code was issued to another client.",
        ));
    }
    if row.redirect_uri != redirect_uri {
        return Err(invalid_grant(
            "redirect_uri is not the one the code was issued for.",
        ));
    }
    let pkce_ok = if row.code_challenge.is_empty() {
        // Issued without PKCE (only clients with `require_pkce = false`);
        // a verifier now would be a downgrade attempt.
        !client.config.is_public() && !client.config.require_pkce && verifier.is_none()
    } else {
        verifier.is_some_and(|verifier| verify_pkce_s256(verifier, &row.code_challenge))
    };
    if pkce_ok {
        Ok(())
    } else {
        Err(invalid_grant("The PKCE code_verifier is missing or wrong."))
    }
}

/// Stores the refresh token of a code grant (with `offline_access`, for a
/// client with the `refresh_token` grant) and the audit event, together.
#[allow(
    clippy::too_many_arguments,
    reason = "everything the grant is recorded with"
)]
async fn store_code_grant(
    state: &AppState,
    issuer: Issuer,
    client: &Client,
    row: &AuthorizationCode,
    user: &User,
    session: &Session,
    scope: &str,
    acr: &str,
    ctx: &RequestCtx,
) -> Result<Option<String>, AppError> {
    let now = state.now();
    let store = &state.store;
    let refresh =
        scope_has(scope, "offline_access") && client.config.allows_grant(GrantType::RefreshToken);
    let lifetimes = state.config.tokens.refresh_for(&client.config);
    let mut tx = store.begin().await?;
    let refresh_token = if refresh {
        let token = new_refresh_token();
        store
            .create_refresh_token(
                &mut *tx,
                issuer,
                &NewRefreshToken {
                    id: RefreshTokenId::generate(),
                    token_hash: token.hash.clone(),
                    family_id: RefreshFamilyId::generate(),
                    client_id: client.id().to_owned(),
                    user_id: user.id.clone(),
                    session_id: Some(session.id.clone()),
                    authorization_code_hash: Some(row.code_hash.clone()),
                    scope: scope.to_owned(),
                    auth_time: row.auth_time,
                    amr: row.amr.clone(),
                    acr: Some(acr.to_owned()),
                    expires_at: now + lifetimes.absolute(),
                    idle_expires_at: now + lifetimes.idle(),
                    tenant_ref: row.tenant_ref.clone(),
                },
                now,
            )
            .await?;
        crate::ops::count_token_issued(issuer, "refresh_token");
        Some(token.value)
    } else {
        None
    };
    let audit = Audit::new("tokens_issued", now, Some(ctx))
        .user(&user.id)
        .session(&session.id)
        .client(client.id())
        .data(json!({
            "grant": "authorization_code",
            "scope": scope,
            "refresh_token": refresh_token.is_some(),
        }))
        .into_event();
    store.append_audit_event(&mut *tx, issuer, &audit).await?;
    tx.commit().await.map_err(StoreError::from)?;
    Ok(refresh_token)
}

/// The scope of a refresh: the token's (still allowed) scope, or the part of
/// it the client asked for. Asking for anything more is `invalid_scope`.
fn refresh_scope(
    client: &Client,
    token: &RefreshToken,
    requested: Option<&str>,
) -> Result<String, AppError> {
    let allowed = still_allowed(client, &token.scope);
    let scopes = match requested {
        None => allowed,
        Some(requested) => {
            let mut narrowed: Vec<String> = Vec::new();
            for scope in requested.split(' ').filter(|scope| !scope.is_empty()) {
                if !allowed.iter().any(|ok| ok == scope) {
                    return Err(AppError::oauth(
                        OAuthCode::InvalidScope,
                        "A refresh can't add scopes.",
                    ));
                }
                if !narrowed.iter().any(|kept| kept == scope) {
                    narrowed.push(scope.to_owned());
                }
            }
            narrowed
        }
    };
    if scopes.is_empty() {
        return Err(AppError::oauth(
            OAuthCode::InvalidScope,
            "No scope is left to grant.",
        ));
    }
    Ok(scopes.join(" "))
}

/// Rotates the presented refresh token (with the reuse grace window and the
/// retry after a lost reply). Any other reuse revoked the family in the
/// store; it is audited here, and so are the two exceptions.
async fn rotate(
    state: &AppState,
    issuer: Issuer,
    client: &Client,
    presented_hash: &[u8],
    next: &Rotation,
    ctx: &RequestCtx,
) -> Result<Box<RefreshToken>, AppError> {
    let store = &state.store;
    let now = state.now();
    let windows = RetryWindows {
        grace: state.config.tokens.refresh_reuse_grace(),
        lost_reply: state.config.tokens.refresh_lost_reply(),
    };
    match store
        .rotate_refresh_token_with_grace(
            store.pool(),
            issuer,
            presented_hash,
            client.id(),
            next,
            windows,
            now,
        )
        .await?
    {
        RotateResult::Rotated(token) => Ok(token),
        RotateResult::RotatedWithinGrace(token) => {
            Audit::new("refresh.reuse_within_grace", now, Some(ctx))
                .user(&token.user_id)
                .client(client.id())
                .data(json!({ "family": token.family_id.as_str() }))
                .record(state, issuer)
                .await?;
            Ok(token)
        }
        RotateResult::RotatedAfterLostReply(token) => {
            Audit::new("refresh.lost_reply_retry", now, Some(ctx))
                .user(&token.user_id)
                .client(client.id())
                .data(json!({ "family": token.family_id.as_str() }))
                .record(state, issuer)
                .await?;
            Ok(token)
        }
        RotateResult::ReuseDetected {
            family_id,
            user_id,
            client_id,
        } => {
            Audit::new("refresh_reused", now, Some(ctx))
                .user(&user_id)
                .client(&client_id)
                .data(json!({ "family": family_id.as_str() }))
                .record(state, issuer)
                .await?;
            tracing::warn!(%issuer, client = %client_id, "refresh token reused: family revoked");
            Err(invalid_grant("The refresh token is invalid or expired."))
        }
        RotateResult::NotFound => Err(invalid_grant("The refresh token is invalid or expired.")),
    }
}

/// The sign-in behind a refresh token no longer holds: revokes its family,
/// audits, and returns the error to answer with.
async fn refuse_family(
    state: &AppState,
    issuer: Issuer,
    client: &Client,
    token: &RefreshToken,
    ctx: &RequestCtx,
) -> AppError {
    let refused = invalid_grant("The sign-in behind this refresh token is no longer valid.");
    let now = state.now();
    let store = &state.store;
    let result: Result<(), AppError> = async {
        let mut tx = store.begin().await?;
        store
            .revoke_refresh_family(&mut *tx, issuer, &token.family_id, now)
            .await?;
        let audit = Audit::new("refresh_refused", now, Some(ctx))
            .user(&token.user_id)
            .client(client.id())
            .data(
                json!({ "family": token.family_id.as_str(), "reason": "sign_in_no_longer_valid" }),
            )
            .into_event();
        store.append_audit_event(&mut *tx, issuer, &audit).await?;
        tx.commit().await.map_err(StoreError::from)?;
        Ok(())
    }
    .await;
    result.err().unwrap_or(refused)
}

async fn refresh(
    state: &AppState,
    issuer: Issuer,
    client: &Client,
    params: &Params,
    audience: Option<&[String]>,
    ctx: &RequestCtx,
) -> Result<TokenResponse, AppError> {
    let presented = params
        .get("refresh_token")
        .ok_or_else(|| invalid_request("refresh_token is required."))?;
    let presented_hash = hash_opaque(presented);
    let store = &state.store;
    let now = state.now();

    // Scope first, so a bad scope changes nothing.
    let known = store
        .find_refresh_token(issuer, &presented_hash)
        .await?
        .filter(|token| token.client_id == client.id())
        .ok_or_else(|| invalid_grant("The refresh token is invalid or expired."))?;
    let scope = refresh_scope(client, &known, params.get("scope"))?;

    let next_token = new_refresh_token();
    let next = Rotation {
        id: RefreshTokenId::generate(),
        token_hash: next_token.hash.clone(),
        idle_expires_at: now + state.config.tokens.refresh_for(&client.config).idle(),
    };
    let token = rotate(state, issuer, client, &presented_hash, &next, ctx).await?;

    // Rules 2 and 16: the user, the session and the assessment, now.
    let Some((user, session)) = recheck(
        state,
        issuer,
        &token.user_id,
        token.session_id.as_ref(),
        token.acr.as_deref(),
        SessionNeed::for_refresh(client),
    )
    .await?
    else {
        return Err(refuse_family(state, issuer, client, &token, ctx).await);
    };
    // A client that isn't first-party needs the person's grant still: one
    // revoked on the account page ends its refresh tokens.
    if !grant_allows(state, issuer, client, &user.id, &token.scope).await? {
        return Err(refuse_family(state, issuer, client, &token, ctx).await);
    }
    // A refresh is activity of its session (written at most once a minute).
    // An expired session stays expired: a native app's refresh only records
    // when it was last used, for the account page.
    if now - session.last_seen_at >= TOUCH_INTERVAL {
        let touched = store
            .touch_session(
                store.pool(),
                issuer,
                &session.id,
                now,
                now + state.config.sessions.idle(),
            )
            .await?;
        if !touched && client.config.refresh_outlives_session() {
            store
                .mark_session_seen(store.pool(), issuer, &session.id, now)
                .await?;
        }
    }

    let acr = token.acr.clone().unwrap_or_else(|| "1".to_owned());
    // OIDC Core 12.2: same sign-in (`auth_time`, `amr`, `acr`), no nonce.
    let minted = mint_user_tokens(
        state,
        issuer,
        &token_config(client, audience),
        &user,
        &session,
        &scope,
        &GrantFacts {
            auth_time: token.auth_time,
            amr: &token.amr,
            acr: &acr,
            nonce: None,
            tenant: token.tenant_ref.as_deref(),
        },
    )
    .await?;
    crate::ops::count_token_issued(issuer, "refresh_token");
    record_use(state, issuer, client, &user.id).await?;
    Audit::new("tokens_refreshed", now, Some(ctx))
        .user(&user.id)
        .session(&session.id)
        .client(client.id())
        .data(json!({ "family": token.family_id.as_str(), "scope": scope }))
        .record(state, issuer)
        .await?;
    Ok(TokenResponse {
        access_token: minted.access_token,
        token_type: "Bearer",
        expires_in: minted.expires_in,
        scope,
        id_token: minted.id_token,
        refresh_token: Some(next_token.value),
    })
}

async fn client_credentials(
    state: &AppState,
    issuer: Issuer,
    client: &Client,
    params: &Params,
    audience: Option<&[String]>,
    ctx: &RequestCtx,
) -> Result<TokenResponse, AppError> {
    let scopes: Vec<String> = match params.get("scope") {
        None => client.config.scopes.clone(),
        Some(requested) => still_allowed(client, requested),
    };
    if scopes.is_empty() {
        return Err(AppError::oauth(
            OAuthCode::InvalidScope,
            "None of the requested scopes is allowed.",
        ));
    }
    let scope = scopes.join(" ");
    let access = mint_access_token_with_roles(
        state,
        &AccessTokenRequest {
            issuer,
            client: &token_config(client, audience),
            subject: client.id(),
            scope: &scope,
            session_id: None,
            auth_time: None,
            amr: None,
            acr: None,
            tenant: None,
        },
        None,
    )
    .await?;
    Audit::new("client_token_issued", state.now(), Some(ctx))
        .client(client.id())
        .data(json!({ "grant": "client_credentials", "scope": scope }))
        .record(state, issuer)
        .await?;
    Ok(TokenResponse {
        access_token: access.token,
        token_type: "Bearer",
        expires_in: access.expires_in,
        scope,
        id_token: None,
        refresh_token: None,
    })
}
