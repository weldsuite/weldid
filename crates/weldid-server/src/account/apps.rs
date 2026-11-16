//! `P/account/apps`: "Connected apps", the apps the person allowed to use
//! their account (grants given on the consent page), and disconnecting one.
//! See ARCHITECTURE.md ("Consent") and rules 3 and 13.
//!
//! Only the signed-in user's grants are listed or revoked (every query
//! names the user). Disconnecting deletes the grant and revokes that app's
//! refresh tokens of this user in one transaction (`app_disconnected`); the
//! app's access tokens run out within `tokens.access_token_minutes`, and
//! its next sign-in asks for consent again. It only takes access away, so it
//! needs no recent factor (unlike signing out other sessions, nothing is
//! lost that the person can't give again). No outbox event: grants aren't
//! part of the user WeldSuite mirrors.

use axum::extract::{RawQuery, State};
use axum::response::Response;
use http::StatusCode;
use serde::Deserialize;
use serde_json::json;
use weldid_core::ids::GrantId;
use weldid_store::StoreError;
use weldid_ui::{AccountApps, ConnectedApp, Errors, Page};

use super::show;
use crate::audit::Audit;
use crate::clients::ClientSource;
use crate::error::AppError;
use crate::middleware::csrf::CsrfForm;
use crate::middleware::locale::query_param;
use crate::middleware::session::SignedIn;
use crate::render::RequestCtx;
use crate::state::AppState;

/// The disconnect form.
#[derive(Debug, Deserialize)]
pub struct RevokeForm {
    #[serde(default)]
    pub grant: String,
}

/// Whether a client id names a client that described itself (registered,
/// or a metadata document) rather than one of the install's config.
fn self_described(state: &AppState, issuer: weldid_core::Issuer, client_id: &str) -> bool {
    match state.clients.get(issuer, client_id) {
        Some(client) => client.source != ClientSource::Config,
        None => true,
    }
}

async fn apps_page(
    state: &AppState,
    ctx: &RequestCtx,
    signed_in: &SignedIn,
    status: StatusCode,
    notice: Option<&str>,
    errors: Errors,
) -> Result<Response, AppError> {
    let issuer = signed_in.session.issuer;
    let grants = state
        .store
        .list_client_grants(issuer, &signed_in.user.id)
        .await?;
    let apps = grants
        .iter()
        .map(|grant| ConnectedApp {
            id: grant.id.as_str().to_owned(),
            name: grant.client_name.clone(),
            redirect_host: grant.redirect_host.clone(),
            scopes: grant.scopes().map(str::to_owned).collect(),
            self_described: self_described(state, issuer, &grant.client_id),
            allowed_at: grant.created_at.unix_timestamp(),
            last_used_at: grant.last_used_at.map(time::OffsetDateTime::unix_timestamp),
        })
        .collect();
    Ok(show(
        state,
        ctx,
        signed_in,
        status,
        Page::AccountApps(AccountApps {
            now: state.now().unix_timestamp(),
            apps,
            notice: notice.map(str::to_owned),
            errors,
        }),
    ))
}

/// `GET P/account/apps` (`?done=disconnected` after a disconnect).
pub async fn page(
    State(state): State<AppState>,
    ctx: RequestCtx,
    signed_in: SignedIn,
    RawQuery(query): RawQuery,
) -> Result<Response, AppError> {
    let notice = match query_param(query.as_deref(), "done").as_deref() {
        Some("disconnected") => Some("notice.app_disconnected"),
        _ => None,
    };
    apps_page(
        &state,
        &ctx,
        &signed_in,
        StatusCode::OK,
        notice,
        Errors::none(),
    )
    .await
}

/// `POST P/account/apps/revoke`: deletes one of the user's own grants and
/// revokes that app's refresh tokens of the user.
pub async fn revoke(
    State(state): State<AppState>,
    ctx: RequestCtx,
    signed_in: SignedIn,
    CsrfForm(form): CsrfForm<RevokeForm>,
) -> Result<Response, AppError> {
    let issuer = signed_in.session.issuer;
    let user = &signed_in.user;
    let Some(id) = GrantId::parse(form.grant.trim()) else {
        return apps_page(
            &state,
            &ctx,
            &signed_in,
            StatusCode::BAD_REQUEST,
            None,
            Errors::form("err.generic"),
        )
        .await;
    };
    let now = state.now();
    let store = &state.store;
    let mut tx = store.begin().await?;
    let Some((grant, revoked_tokens)) = store
        .revoke_client_grant(&mut *tx, issuer, &id, &user.id, now)
        .await?
    else {
        return apps_page(
            &state,
            &ctx,
            &signed_in,
            StatusCode::BAD_REQUEST,
            None,
            Errors::form("err.generic"),
        )
        .await;
    };
    store
        .append_audit_event(
            &mut *tx,
            issuer,
            &Audit::new("app_disconnected", now, Some(&ctx))
                .user(&user.id)
                .session(signed_in.session.id())
                .client(&grant.client_id)
                .data(json!({
                    "client_name": grant.client_name,
                    "revoked_refresh_tokens": revoked_tokens,
                }))
                .into_event(),
        )
        .await?;
    tx.commit().await.map_err(StoreError::from)?;
    Ok(crate::signin::complete::redirect_to_step(
        issuer,
        "/account/apps?done=disconnected",
        None,
    ))
}
