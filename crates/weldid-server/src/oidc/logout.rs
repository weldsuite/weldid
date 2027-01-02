//! `P/oauth/logout`: OpenID Connect RP-Initiated Logout 1.0 (GET and POST).
//! See ARCHITECTURE.md ("OIDC") and rule 9.
//!
//! - `id_token_hint`, when sent, must be an ID token this issuer signed for
//!   one of its clients ([`verify_id_token_hint`]; an expired one is fine).
//!   A bad hint gets the error page.
//! - The client is the hint's, or `client_id` (both must agree).
//!   `post_logout_redirect_uri` must be one that client registered, exactly
//!   (rule 9); without a client, or with an unregistered URI, the error page,
//!   never a redirect. `state` goes back with the redirect.
//! - `logout_hint` names the account to sign out by its `sid` or `sub`, for
//!   a client that doesn't send its ID token; the sign-out is then confirmed.
//!   `all_accounts=1` from a first-party client signs out of every account of
//!   this browser.
//! - When the hint's `sid` is one of this browser's sessions, or the browser isn't
//!   signed in, the sign-out happens now: the session and its refresh tokens
//!   are revoked, the cookie cleared, `sign_out` audited and
//!   `session.revoked` written to the outbox. Then a 303 to
//!   `post_logout_redirect_uri` (with `state`), or to `P/login`.
//! - Otherwise the browser gets the sign-out confirmation, whose form posts
//!   back here with `confirm`, the CSRF token and the request; that POST
//!   checks the token (and `Origin`), validates the request again and signs
//!   out.

use std::sync::Arc;

use axum::extract::{FromRequestParts as _, Request, State};
use axum::response::{IntoResponse, Response};
use http::header::SET_COOKIE;
use http::request::Parts;
use time::Duration;
use weldid_core::Issuer;
use weldid_store::StoreError;
use weldid_store::sessions::Session;
use weldid_ui::{HiddenField, LogoutConfirm, Page};

use crate::clients::Client;
use crate::error::AppError;
use crate::middleware::accounts::{self, Ending};
use crate::middleware::client_ip::ClientIp;
use crate::middleware::csrf::{check_origin, check_token};
use crate::middleware::headers::{FormActionSources, form_action_source};
use crate::middleware::session::{
    BrowserSession, OptionalBrowserSession, accounts_cookie, has_other_tokens, issuer_of,
    session_cookie,
};
use crate::oidc::LOGOUT_PATH;
use crate::oidc::complete::{redirect_with, see_other};
use crate::oidc::params::{Params, read_form};
use crate::render::{PageCtx, RequestCtx, render_page};
use crate::signin::complete::LOGIN_PATH;
use crate::state::AppState;
use crate::tokens::{TokenError, verify_id_token_hint};

/// Longest `state` passed through.
const MAX_STATE_LEN: usize = 2048;

/// A validated logout request.
struct LogoutRequest {
    client: Option<Arc<Client>>,
    post_logout_redirect_uri: Option<String>,
    state: Option<String>,
    /// The session the hint's ID token was issued in.
    hint_sid: Option<String>,
    /// `logout_hint`: the account to sign out, by its `sid` or `sub`.
    account: Option<String>,
    /// Sign out of every account of this browser (`all_accounts=1`, a
    /// first-party client only).
    all_accounts: bool,
}

/// What a sign-out ends.
struct Ends<'a> {
    rows: Vec<&'a Session>,
    /// The cookie tokens of the accounts that stay signed in.
    stay: Vec<String>,
}

impl LogoutRequest {
    /// Where the browser goes after signing out.
    fn destination(&self, issuer: Issuer) -> String {
        match &self.post_logout_redirect_uri {
            Some(uri) => match &self.state {
                Some(client_state) => redirect_with(uri, &[("state", client_state)]),
                None => uri.clone(),
            },
            None => format!("{}{LOGIN_PATH}", issuer.path_prefix()),
        }
    }
}

fn bad_request(message: &'static str) -> AppError {
    AppError::bad_request("invalid_request", message)
}

/// `ip` is the caller's rate-limit key: a client id that names a metadata
/// document not cached yet is fetched, and the fetch counts against it.
async fn validate(
    state: &AppState,
    issuer: Issuer,
    params: &Params,
    ip: &str,
) -> Result<LogoutRequest, AppError> {
    if !params.duplicated().is_empty() {
        return Err(bad_request("A parameter was sent more than once."));
    }
    let hint = match params.get("id_token_hint") {
        None => None,
        Some(token) => match verify_id_token_hint(state, issuer, token).await {
            Ok(hint) => Some(hint),
            Err(TokenError::Invalid(_)) => {
                return Err(bad_request("The id_token_hint is not valid."));
            }
            Err(TokenError::Internal(error)) => return Err(AppError::from(error)),
        },
    };
    let client_id = match (params.get("client_id"), &hint) {
        (Some(id), Some(hint)) if id != hint.client_id => {
            return Err(bad_request("client_id and id_token_hint disagree."));
        }
        (Some(id), _) => Some(id),
        (None, Some(hint)) => Some(hint.client_id.as_str()),
        (None, None) => None,
    };
    let client = match client_id {
        Some(id) => Some(
            crate::registration::resolve_client(state, issuer, id, Some(ip))
                .await?
                .ok_or_else(AppError::invalid_client_page)?,
        ),
        None => None,
    };
    let post_logout_redirect_uri = match params.get("post_logout_redirect_uri") {
        None => None,
        Some(uri) => match &client {
            Some(client) if client.post_logout_redirect_uri_matches(uri) => Some(uri.to_owned()),
            _ => return Err(AppError::invalid_client_page()),
        },
    };
    let client_state = match params.get("state") {
        Some(value) if value.len() > MAX_STATE_LEN => {
            return Err(bad_request("state is too long."));
        }
        value => value.map(str::to_owned),
    };
    let all_accounts = params.get("all_accounts") == Some("1")
        && client
            .as_ref()
            .is_some_and(|client| client.config.first_party);
    Ok(LogoutRequest {
        account: params.get("logout_hint").map(str::to_owned),
        all_accounts,
        client,
        post_logout_redirect_uri,
        state: client_state,
        hint_sid: hint.and_then(|hint| hint.sid),
    })
}

/// `GET P/oauth/logout`.
pub async fn logout_get(State(state): State<AppState>, request: Request) -> Response {
    let (parts, _) = request.into_parts();
    let params = Params::parse(parts.uri.query().unwrap_or_default().as_bytes());
    respond(run(&state, parts, &params, false).await)
}

/// `POST P/oauth/logout`: a relying party's form post, or the confirmation
/// (`confirm` with the CSRF token).
pub async fn logout_post(State(state): State<AppState>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    // Not a form (or too large): the HTML error page.
    let params = match read_form(&state, &parts.headers, body).await {
        Ok(params) => params,
        Err(error) => return error.into_response(),
    };
    let confirm = params.has("confirm");
    respond(run(&state, parts, &params, confirm).await)
}

fn respond(result: Result<Response, AppError>) -> Response {
    result.unwrap_or_else(IntoResponse::into_response)
}

async fn run(
    state: &AppState,
    mut parts: Parts,
    params: &Params,
    confirm: bool,
) -> Result<Response, AppError> {
    let issuer = issuer_of(&parts)?;
    let ctx = RequestCtx::from_request_parts(&mut parts, state).await?;
    let request = validate(state, issuer, params, &ClientIp(ctx.ip).key()).await?;
    let OptionalBrowserSession(session) =
        OptionalBrowserSession::from_request_parts(&mut parts, state).await?;
    // Signed out of the account in use, the browser may still hold others.
    let session = match session {
        None if has_other_tokens(issuer, &parts.headers) => {
            Some(BrowserSession::from_request_parts(&mut parts, state).await?)
        }
        session => session,
    };
    let Some(session) = session else {
        // Not signed in: nothing to end.
        return Ok(see_other(&request.destination(issuer)));
    };
    let others = accounts::others(state, &session).await?;
    let current = session.is_signed_in().then_some(&session.row);
    let mut rows: Vec<&Session> = current
        .into_iter()
        .chain(others.iter().map(|other| &other.row))
        .collect();
    let of_hint = request
        .hint_sid
        .as_deref()
        .and_then(|sid| rows.iter().copied().find(|row| row.id.as_str() == sid));
    let named = request.account.as_deref().and_then(|named| {
        rows.iter().copied().find(|row| {
            row.id.as_str() == named || row.user_id.as_ref().is_some_and(|id| id.as_str() == named)
        })
    });
    let Some(target) = of_hint.or(named).or(current) else {
        return Ok(see_other(&request.destination(issuer)));
    };
    if confirm {
        check_origin(state, &parts.headers)?;
        check_token(&session, params.get("csrf"))?;
    } else if of_hint.is_none() {
        let count = if request.all_accounts { rows.len() } else { 1 };
        return confirmation_page(state, &ctx, &session, &request, target, count).await;
    }
    if !request.all_accounts {
        rows = vec![target];
    }
    let stay = others
        .iter()
        .filter(|other| rows.iter().all(|row| row.id != other.row.id))
        .map(|other| other.token().to_owned())
        .collect();
    end_sessions(state, &ctx, &session, &request, Ends { rows, stay }).await
}

/// Revokes the sessions and their refresh tokens, audits, writes the outbox
/// events, takes them out of the cookies and redirects.
async fn end_sessions(
    state: &AppState,
    ctx: &RequestCtx,
    session: &BrowserSession,
    request: &LogoutRequest,
    ends: Ends<'_>,
) -> Result<Response, AppError> {
    let issuer = session.issuer;
    let now = state.now();
    let ending = Ending {
        client_id: request.client.as_ref().map(|client| client.id().to_owned()),
        ..Ending::sign_out(ctx)
    };
    let mut tx = state.store.begin().await?;
    for row in &ends.rows {
        accounts::end(&state.store, &mut tx, row, &ending, now).await?;
    }
    tx.commit().await.map_err(StoreError::from)?;
    let mut response = see_other(&request.destination(issuer));
    if ends.rows.iter().any(|row| row.id == *session.id()) {
        response
            .headers_mut()
            .append(SET_COOKIE, session_cookie(issuer, "", Some(Duration::ZERO)));
    }
    if session.has_others()
        && let Some(cookie) = accounts_cookie(issuer, &ends.stay, state.config.sessions.absolute())
    {
        response.headers_mut().append(SET_COOKIE, cookie);
    }
    Ok(response)
}

/// "Sign out?", posting back here with the request.
async fn confirmation_page(
    state: &AppState,
    ctx: &RequestCtx,
    session: &BrowserSession,
    request: &LogoutRequest,
    target: &Session,
    count: usize,
) -> Result<Response, AppError> {
    let email = match &target.user_id {
        Some(user_id) => state
            .store
            .find_user_by_id(session.issuer, user_id)
            .await?
            .map(|user| user.email),
        None => None,
    };
    let field = |name: &str, value: &str| HiddenField {
        name: name.to_owned(),
        value: value.to_owned(),
    };
    let mut hidden = vec![
        field("confirm", "1"),
        field("logout_hint", target.id.as_str()),
    ];
    if request.all_accounts {
        hidden.push(field("all_accounts", "1"));
    }
    if let Some(client) = &request.client {
        hidden.push(field("client_id", client.id()));
    }
    if let Some(uri) = &request.post_logout_redirect_uri {
        hidden.push(field("post_logout_redirect_uri", uri));
    }
    if let Some(client_state) = &request.state {
        hidden.push(field("state", client_state));
    }
    let client_name = request
        .client
        .as_ref()
        .and_then(|client| client.config.name.clone());
    let mut page_ctx = PageCtx::new(ctx).session(session);
    if let Some(name) = &client_name {
        page_ctx = page_ctx.client_name(name);
    }
    let mut response = render_page(
        state,
        page_ctx,
        Page::LogoutConfirm(LogoutConfirm {
            email,
            accounts: count,
            hidden,
            cancel_href: None,
            post_path: Some(LOGOUT_PATH.to_owned()),
        }),
    );
    // The confirmation ends in a redirect to the client: allow it in
    // `form-action` (browsers apply it to the redirect after a POST).
    if let Some(source) = request
        .post_logout_redirect_uri
        .as_deref()
        .and_then(form_action_source)
    {
        response
            .extensions_mut()
            .insert(FormActionSources(vec![source]));
    }
    Ok(response)
}
