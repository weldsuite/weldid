//! `P/account/linked`: the outside accounts (Google, Microsoft, Apple) the
//! person signs in with. Connecting one starts a sign-in with the provider
//! (`P/federation/{provider}/start` with `purpose=link`, a recent factor);
//! disconnecting one is a sensitive action too, and is refused when it would
//! leave no way to sign in: no password, no passkey, no other linked
//! account. Email codes don't count: a mailbox is a recovery channel, and
//! an Apple relay address stops forwarding once Apple is gone. Rules 3, 6
//! and 13: only the signed-in user's identities are listed or removed.
//!
//! Sign-ins through a workspace's identity provider (enterprise SSO) are
//! listed too, under the connection's name. They are linked at sign-in
//! only (never from here), and one whose connection enforces SSO for the
//! user's address can't be disconnected: the organisation requires it.

use axum::Router;
use axum::extract::{RawQuery, State};
use axum::response::Response;
use axum::routing::{get, post};
use http::StatusCode;
use serde::Deserialize;
use serde_json::json;
use weldid_core::factor::FactorKind;
use weldid_core::ids::SsoConnectionId;
use weldid_core::social::SocialProvider;
use weldid_store::StoreError;
use weldid_ui::{AccountLinked, Errors, LinkedIdentityItem, Page, SocialOption};

use super::{require_recent, show, user_event};
use crate::audit::Audit;
use crate::error::AppError;
use crate::middleware::csrf::CsrfForm;
use crate::middleware::locale::query_param;
use crate::middleware::session::SignedIn;
use crate::render::RequestCtx;
use crate::state::AppState;

/// The linked-accounts routes of one issuer.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/account/linked", get(page))
        .route("/account/linked/unlink", post(unlink))
}

/// The unlink form.
#[derive(Debug, Deserialize)]
pub struct UnlinkForm {
    #[serde(default)]
    pub identity: String,
}

async fn linked_page(
    state: &AppState,
    ctx: &RequestCtx,
    signed_in: &SignedIn,
    status: StatusCode,
    notice: Option<&str>,
    errors: Errors,
) -> Result<Response, AppError> {
    let issuer = signed_in.session.issuer;
    let identities = state
        .store
        .list_linked_identities(issuer, &signed_in.user.id)
        .await?;
    let enabled = state.social.providers(issuer);
    let enforcing = enforcing_connection(state, signed_in).await?;
    let mut linked: Vec<LinkedIdentityItem> = Vec::new();
    for identity in &identities {
        let (provider, provider_name, sso) =
            if let Some(provider) = SocialProvider::parse(&identity.provider_id) {
                (
                    provider.as_str().to_owned(),
                    provider.display_name().to_owned(),
                    false,
                )
            } else if let Some(id) = SsoConnectionId::parse(&identity.provider_id) {
                match state.store.find_sso_connection_by_id(issuer, &id).await? {
                    Some(connection) => ("sso".to_owned(), connection.display_name, true),
                    None => continue,
                }
            } else {
                continue;
            };
        linked.push(LinkedIdentityItem {
            id: identity.id.clone(),
            provider,
            provider_name,
            sso,
            locked: enforcing.as_deref() == Some(identity.provider_id.as_str()),
            email: identity.email.clone(),
            linked_at: identity.created_at.unix_timestamp(),
            last_used_at: identity
                .last_used_at
                .map(time::OffsetDateTime::unix_timestamp),
        });
    }
    // With SSO enforced, a social account is no way in: none is offered.
    let available = enabled
        .into_iter()
        .filter(|_| enforcing.is_none())
        .filter(|provider| !linked.iter().any(|item| item.provider == provider.as_str()))
        .map(|provider| SocialOption {
            id: provider.as_str().to_owned(),
            name: provider.display_name().to_owned(),
        })
        .collect();
    Ok(show(
        state,
        ctx,
        signed_in,
        status,
        Page::AccountLinked(AccountLinked {
            now: state.now().unix_timestamp(),
            linked,
            available,
            notice: notice.map(str::to_owned),
            errors,
        }),
    ))
}

/// The id of the SSO connection that enforces SSO for the user's address,
/// if one does: its identities can't be disconnected.
async fn enforcing_connection(
    state: &AppState,
    signed_in: &SignedIn,
) -> Result<Option<String>, AppError> {
    Ok(crate::sso::route_for(
        state,
        signed_in.session.issuer,
        &signed_in.user.email_normalized,
    )
    .await?
    .filter(|connection| connection.enforce_sso)
    .map(|connection| connection.id.into_string()))
}

/// `GET P/account/linked` (`?done=linked|already|taken` after a link).
pub async fn page(
    State(state): State<AppState>,
    ctx: RequestCtx,
    signed_in: SignedIn,
    RawQuery(query): RawQuery,
) -> Result<Response, AppError> {
    let (notice, errors) = match query_param(query.as_deref(), "done").as_deref() {
        Some("linked") => (Some("notice.identity_linked"), Errors::none()),
        Some("already") => (Some("notice.identity_already_linked"), Errors::none()),
        Some("taken") => (None, Errors::form("err.identity_taken")),
        _ => (None, Errors::none()),
    };
    linked_page(&state, &ctx, &signed_in, StatusCode::OK, notice, errors).await
}

/// `POST P/account/linked/unlink`: removes one of the user's own linked
/// identities (recent factor), unless it is the last way to sign in.
pub async fn unlink(
    State(state): State<AppState>,
    ctx: RequestCtx,
    signed_in: SignedIn,
    CsrfForm(form): CsrfForm<UnlinkForm>,
) -> Result<Response, AppError> {
    if let Some(redirect) = require_recent(&state, &signed_in).await? {
        return Ok(redirect);
    }
    let issuer = signed_in.session.issuer;
    let user = &signed_in.user;
    let identities = state.store.list_linked_identities(issuer, &user.id).await?;
    let Some(target) = identities
        .iter()
        .find(|identity| identity.id == form.identity.trim())
    else {
        return linked_page(
            &state,
            &ctx,
            &signed_in,
            StatusCode::BAD_REQUEST,
            None,
            Errors::form("err.generic"),
        )
        .await;
    };
    if enforcing_connection(&state, &signed_in).await?.as_deref()
        == Some(target.provider_id.as_str())
    {
        return linked_page(
            &state,
            &ctx,
            &signed_in,
            StatusCode::BAD_REQUEST,
            None,
            Errors::form("err.unlink_sso_enforced"),
        )
        .await;
    }
    let has_passkey = state
        .user_state(issuer, user)
        .await?
        .enrolled_second_factors
        .contains(&FactorKind::Passkey);
    let other_ways = user.password_hash.is_some() || has_passkey || identities.len() > 1;
    if !other_ways {
        return linked_page(
            &state,
            &ctx,
            &signed_in,
            StatusCode::BAD_REQUEST,
            None,
            Errors::form("err.unlink_last_method"),
        )
        .await;
    }
    let now = state.now();
    let store = &state.store;
    let mut tx = store.begin().await?;
    if store
        .delete_linked_identity(&mut *tx, issuer, &target.id, &user.id)
        .await?
    {
        store
            .append_audit_event(
                &mut *tx,
                issuer,
                &Audit::new("identity_unlinked", now, Some(&ctx))
                    .user(&user.id)
                    .session(signed_in.session.id())
                    .data(json!({ "provider": target.provider_id }))
                    .into_event(),
            )
            .await?;
        store
            .append_outbox_event(
                &mut *tx,
                issuer,
                &user_event("user.updated", user, &state.config.public_url, now),
            )
            .await?;
    }
    tx.commit().await.map_err(StoreError::from)?;
    linked_page(
        &state,
        &ctx,
        &signed_in,
        StatusCode::OK,
        Some("notice.identity_unlinked"),
        Errors::none(),
    )
    .await
}
