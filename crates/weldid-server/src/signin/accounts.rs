//! `P/accounts`: the accounts this browser is signed in to (platform
//! issuer). See ARCHITECTURE.md ("Several accounts in one browser").
//!
//! A sign-in that asks to choose an account (`prompt=select_account`) stops
//! here with its auth request: use one of the accounts, or sign in to
//! another. Without an auth request the page manages them: open one's
//! account page, or sign out of one.

use axum::extract::{RawQuery, State};
use axum::response::Response;
use http::StatusCode;
use serde::Deserialize;
use weldid_core::avatar::Avatar;
use weldid_core::ids::SessionId;
use weldid_ui::{AccountItem, Accounts, Errors, Page};

use super::complete::{ACCOUNT_PATH, LOGIN_PATH, finish};
use super::{load_auth_request, reload_auth_request, show, step_path};
use crate::error::AppError;
use crate::middleware::accounts::{self, Account, Named};
use crate::middleware::csrf::CsrfForm;
use crate::middleware::locale::query_param;
use crate::middleware::session::BrowserSession;
use crate::oidc::complete::see_other;
use crate::render::RequestCtx;
use crate::state::AppState;

/// The page, under the issuer's prefix.
pub const ACCOUNTS_PATH: &str = "/accounts";

/// Use an account, or sign out of it (`action=sign_out`).
#[derive(Debug, Deserialize)]
pub struct AccountForm {
    /// The session's id, as listed.
    #[serde(default)]
    pub account: String,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub ar: Option<String>,
}

fn item(account: Account) -> AccountItem {
    let user = account.user;
    AccountItem {
        id: account.session_id.into_string(),
        avatar: Avatar::of(
            user.id.as_str(),
            user.given_name.as_deref(),
            &user.name,
            &user.email,
        )
        .map(|avatar| avatar.path()),
        name: user.name,
        email: user.email,
        current: account.current,
    }
}

/// `GET P/accounts`: the list. `?user=usr_…` opens the account page of that
/// account, when this browser is signed in to it. Without any account:
/// `P/login`.
pub async fn page(
    State(state): State<AppState>,
    ctx: RequestCtx,
    session: BrowserSession,
    RawQuery(query): RawQuery,
) -> Result<Response, AppError> {
    let query = query.as_deref();
    let ar = load_auth_request(&state, &session, query_param(query, "ar").as_deref()).await?;
    if ar.is_none()
        && let Some(user) = query_param(query, "user")
    {
        let named = Named {
            user_id: Some(&user),
            email: None,
        };
        let session = accounts::use_named(&state, session.clone(), named).await?;
        if session.user_id().is_some_and(|id| id.as_str() == user) {
            return Ok(see_other(&step_path(session.issuer, ACCOUNT_PATH, None)));
        }
    }
    let ar_id = ar.as_ref().map(|ar| &ar.id);
    let found = accounts::list(&state, &session).await?;
    if found.is_empty() {
        return Ok(see_other(&step_path(session.issuer, LOGIN_PATH, ar_id)));
    }
    Ok(show(
        &state,
        &ctx,
        &session,
        ar.as_ref(),
        StatusCode::OK,
        Page::Accounts(Accounts {
            accounts: found.into_iter().map(item).collect(),
            errors: Errors::none(),
        }),
    ))
}

/// `POST P/accounts`: uses the account (then the auth request goes on, or
/// its account page opens), or signs out of it. An account this browser
/// isn't signed in to (any more) shows the list again.
pub async fn submit(
    State(state): State<AppState>,
    ctx: RequestCtx,
    session: BrowserSession,
    CsrfForm(form): CsrfForm<AccountForm>,
) -> Result<Response, AppError> {
    let issuer = session.issuer;
    let ar = load_auth_request(&state, &session, form.ar.as_deref()).await?;
    let ar_id = ar.as_ref().map(|ar| &ar.id);
    let back = || see_other(&step_path(issuer, ACCOUNTS_PATH, ar_id));
    let Some(target) = SessionId::parse(form.account.trim()) else {
        return Ok(back());
    };
    if form.action.as_deref() == Some("sign_out") {
        accounts::sign_out(&state, &ctx, &session, &target).await?;
        return Ok(back());
    }
    let Some(chosen) = accounts::switch_to(&state, &session, &target).await? else {
        return Ok(back());
    };
    // Moved along with the session: read it again for the chosen one.
    let ar = match ar_id {
        Some(id) => Some(reload_auth_request(&state, &chosen, id).await?),
        None => None,
    };
    Ok(finish(&state, issuer, &chosen, ar.as_ref()).await)
}
