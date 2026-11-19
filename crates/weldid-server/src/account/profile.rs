//! `P/account`: the profile (name), the email address and links to the
//! other account pages.

use axum::extract::State;
use axum::response::Response;
use http::StatusCode;
use serde::Deserialize;
use weldid_store::StoreError;
use weldid_store::users::{ProfileUpdate, User};
use weldid_ui::{AccountOverview, Errors, Page};

use super::{show, user_event};
use crate::audit::Audit;
use crate::error::AppError;
use crate::middleware::csrf::CsrfForm;
use crate::middleware::session::SignedIn;
use crate::render::RequestCtx;
use crate::signin::{clean_name, full_name};
use crate::state::AppState;

/// The name form.
#[derive(Debug, Deserialize)]
pub struct ProfileForm {
    #[serde(default)]
    pub given_name: String,
    #[serde(default)]
    pub family_name: String,
}

/// The overview page of `user` (the signed-in user, possibly as just
/// updated).
#[allow(clippy::too_many_arguments, reason = "one page, spelled out")]
pub fn overview_page(
    state: &AppState,
    ctx: &RequestCtx,
    signed_in: &SignedIn,
    user: &User,
    status: StatusCode,
    notice: Option<&str>,
    new_email: &str,
    errors: Errors,
) -> Response {
    let mut signed_in = signed_in.clone();
    signed_in.user = user.clone();
    show(
        state,
        ctx,
        &signed_in,
        status,
        Page::AccountOverview(AccountOverview {
            given_name: user.given_name.clone().unwrap_or_default(),
            family_name: user.family_name.clone().unwrap_or_default(),
            email: user.email.clone(),
            email_verified: user.email_verified_at.is_some(),
            new_email: new_email.chars().take(254).collect(),
            notice: notice.map(str::to_owned),
            errors,
        }),
    )
}

/// `GET P/account`.
pub async fn overview(
    State(state): State<AppState>,
    ctx: RequestCtx,
    signed_in: SignedIn,
) -> Response {
    overview_page(
        &state,
        &ctx,
        &signed_in,
        &signed_in.user,
        StatusCode::OK,
        None,
        "",
        Errors::none(),
    )
}

/// `POST P/account/profile`: the name. Audited, and `user.updated` in the
/// outbox, in one transaction.
pub async fn update(
    State(state): State<AppState>,
    ctx: RequestCtx,
    signed_in: SignedIn,
    CsrfForm(form): CsrfForm<ProfileForm>,
) -> Result<Response, AppError> {
    let issuer = signed_in.session.issuer;
    let mut errors = Errors::none();
    let given = clean_name(&form.given_name, true).unwrap_or_else(|key| {
        errors = std::mem::take(&mut errors).and_field("given_name", key);
        None
    });
    let family = clean_name(&form.family_name, false).unwrap_or_else(|key| {
        errors = std::mem::take(&mut errors).and_field("family_name", key);
        None
    });
    if !errors.is_empty() {
        let mut shown = signed_in.user.clone();
        shown.given_name = Some(form.given_name.trim().chars().take(200).collect());
        shown.family_name = Some(form.family_name.trim().chars().take(200).collect());
        return Ok(overview_page(
            &state,
            &ctx,
            &signed_in,
            &shown,
            StatusCode::BAD_REQUEST,
            None,
            "",
            errors,
        ));
    }
    let now = state.now();
    let store = &state.store;
    let mut tx = store.begin().await?;
    let updated = store
        .update_user_profile(
            &mut *tx,
            issuer,
            &signed_in.user.id,
            &ProfileUpdate {
                name: Some(full_name(given.as_deref(), family.as_deref())),
                given_name: Some(given),
                family_name: Some(family),
                ..ProfileUpdate::default()
            },
            now,
        )
        .await?
        .ok_or_else(|| crate::signin::expired(issuer))?;
    store
        .append_audit_event(
            &mut *tx,
            issuer,
            &Audit::new("profile_updated", now, Some(&ctx))
                .user(&updated.id)
                .session(signed_in.session.id())
                .into_event(),
        )
        .await?;
    store
        .append_outbox_event(
            &mut *tx,
            issuer,
            &user_event("user.updated", &updated, &state.config.public_url, now),
        )
        .await?;
    tx.commit().await.map_err(StoreError::from)?;
    Ok(overview_page(
        &state,
        &ctx,
        &signed_in,
        &updated,
        StatusCode::OK,
        Some("notice.profile_saved"),
        "",
        Errors::none(),
    ))
}
