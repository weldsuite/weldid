//! `/admin/v1/users`: read, create, update and delete platform users.
//!
//! - `POST` creates a user from `email` and names (and optionally `locale`,
//!   `picture`, `metadata`): unverified, without a password (no password
//!   ever passes through the API; the person sets one with "forgot
//!   password").
//! - `PATCH` changes `name`, `givenName`, `familyName`, `picture`, `locale`
//!   and `metadata` only (rule 14: never `email` or `emailVerified`; an
//!   unknown field is a 400). `null` clears a field. `metadata` is replaced
//!   **as a whole object** (send the full object; `{}` clears it). Without
//!   `name`, a change of `givenName` or `familyName` sets `name` to both
//!   joined.
//! - `DELETE` anonymises the user and revokes every session and refresh
//!   token, then answers 204; `user.deleted` in the outbox (its sessions go
//!   with it, without a `session.revoked` each).

use axum::extract::{Path, RawQuery, State};
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};
use weldid_core::email::NormalizedEmail;
use weldid_core::ids::UserId;
use weldid_core::locale::Locale;
use weldid_store::StoreError;
use weldid_store::outbox::NewOutboxEvent;
use weldid_store::users::{NewUser, ProfileUpdate, User};

use super::{
    ADMIN_ISSUER, AdminAuth, AdminJson, bad_request, data, error_response, list, not_found, scope,
    user_json,
};
use crate::account::user_event;
use crate::error::{AdminError, AppError};
use crate::middleware::locale::query_param;
use crate::signin::{clean_name, full_name};
use crate::state::AppState;

/// The longest `picture` URL.
pub const MAX_PICTURE_CHARS: usize = 2048;
/// The largest `metadata` object, serialised.
pub const MAX_METADATA_BYTES: usize = 16 * 1024;

/// `POST /admin/v1/users`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CreateUser {
    pub email: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub given_name: Option<String>,
    #[serde(default)]
    pub family_name: Option<String>,
    #[serde(default)]
    pub locale: Option<String>,
    #[serde(default)]
    pub picture: Option<String>,
    #[serde(default)]
    pub metadata: Option<Value>,
}

/// `PATCH /admin/v1/users/{id}`: absent leaves a field, `null` clears it.
#[allow(
    clippy::option_option,
    reason = "absent (leave), null (clear) and a value are three different requests"
)]
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct UpdateUser {
    #[serde(default, deserialize_with = "present")]
    pub name: Option<Option<String>>,
    #[serde(default, deserialize_with = "present")]
    pub given_name: Option<Option<String>>,
    #[serde(default, deserialize_with = "present")]
    pub family_name: Option<Option<String>>,
    #[serde(default, deserialize_with = "present")]
    pub picture: Option<Option<String>>,
    #[serde(default, deserialize_with = "present")]
    pub locale: Option<Option<String>>,
    #[serde(default, deserialize_with = "present")]
    pub metadata: Option<Option<Value>>,
}

/// A field that was sent (`Some`), possibly as `null` (`Some(None)`).
#[allow(clippy::option_option, reason = "see UpdateUser")]
pub(crate) fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<Option<T>>, D::Error> {
    Option::<T>::deserialize(deserializer).map(Some)
}

fn invalid(message: &'static str) -> AdminError {
    bad_request("invalid_request", message)
}

fn name_field(raw: Option<&str>) -> Result<Option<String>, AdminError> {
    match raw {
        None => Ok(None),
        Some(raw) => clean_name(raw, false).map_err(|_| invalid("A name is not valid.")),
    }
}

fn locale_field(raw: Option<&str>) -> Result<Option<Locale>, AdminError> {
    match raw {
        None => Ok(None),
        Some(raw) => Locale::parse_tag(raw)
            .map(Some)
            .ok_or_else(|| invalid("locale must be en or nl.")),
    }
}

/// True when `raw` can be a user's picture: an https URL with a host and
/// no credentials, at most [`MAX_PICTURE_CHARS`].
pub(crate) fn is_usable_picture(raw: &str) -> bool {
    raw.len() <= MAX_PICTURE_CHARS
        && url::Url::parse(raw).is_ok_and(|url| {
            url.scheme() == "https"
                && url.host_str().is_some()
                && url.username().is_empty()
                && url.password().is_none()
        })
}

fn picture_field(raw: Option<&str>) -> Result<Option<String>, AdminError> {
    let Some(raw) = raw.map(str::trim).filter(|raw| !raw.is_empty()) else {
        return Ok(None);
    };
    if is_usable_picture(raw) {
        Ok(Some(raw.to_owned()))
    } else {
        Err(invalid("picture must be an https URL."))
    }
}

fn metadata_field(raw: Option<Value>) -> Result<Value, AdminError> {
    match raw {
        None => Ok(json!({})),
        Some(value @ Value::Object(_)) => {
            if serde_json::to_vec(&value).map_or(usize::MAX, |bytes| bytes.len())
                > MAX_METADATA_BYTES
            {
                Err(invalid("metadata is too large."))
            } else {
                Ok(value)
            }
        }
        Some(_) => Err(invalid("metadata must be an object.")),
    }
}

async fn find(state: &AppState, id: &str) -> Result<User, AdminError> {
    let id = UserId::parse(id).ok_or_else(not_found)?;
    state
        .store
        .find_user_by_id(ADMIN_ISSUER, &id)
        .await
        .map_err(AppError::from)?
        .ok_or_else(not_found)
}

/// `GET /admin/v1/users/{id}`.
pub async fn get(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path(id): Path<String>,
) -> Result<Response, AdminError> {
    auth.require(&state, scope::USERS_READ)?;
    let user = find(&state, &id).await?;
    Ok(data(&user_json(&user, &state.config.public_url)))
}

/// `GET /admin/v1/users?email=`: the user with this address (normalised as
/// at sign-in), as a list of zero or one.
pub async fn find_by_email(
    State(state): State<AppState>,
    auth: AdminAuth,
    RawQuery(query): RawQuery,
) -> Result<Response, AdminError> {
    auth.require(&state, scope::USERS_READ)?;
    let email = query_param(query.as_deref(), "email")
        .ok_or_else(|| invalid("The email parameter is required."))?;
    let users: Vec<Value> = match NormalizedEmail::parse(&email) {
        Ok(email) => state
            .store
            .find_user_by_email(ADMIN_ISSUER, &email.normalized)
            .await
            .map_err(AppError::from)?
            .into_iter()
            .map(|user| user_json(&user, &state.config.public_url))
            .collect(),
        Err(_) => Vec::new(),
    };
    Ok(list(&users, false, None))
}

/// `POST /admin/v1/users`: 201 with the user; 409 when the address has an
/// account.
pub async fn create(
    State(state): State<AppState>,
    auth: AdminAuth,
    AdminJson(body): AdminJson<CreateUser>,
) -> Result<Response, AdminError> {
    auth.require(&state, scope::USERS_WRITE)?;
    let email = NormalizedEmail::parse(&body.email)
        .map_err(|_| invalid("email is not a valid address."))?;
    let given = name_field(body.given_name.as_deref())?;
    let family = name_field(body.family_name.as_deref())?;
    let name = match name_field(body.name.as_deref())? {
        Some(name) => name,
        None => full_name(given.as_deref(), family.as_deref()),
    };
    let new = NewUser {
        id: UserId::generate(),
        email: email.display,
        email_normalized: email.normalized,
        email_verified_at: None,
        name,
        given_name: given,
        family_name: family,
        picture_url: picture_field(body.picture.as_deref())?,
        locale: locale_field(body.locale.as_deref())?,
        password_hash: None,
        metadata: metadata_field(body.metadata)?,
    };
    let now = state.now();
    let store = &state.store;
    let mut tx = store.begin().await.map_err(AppError::from)?;
    let user = match store.create_user(&mut *tx, ADMIN_ISSUER, &new, now).await {
        Ok(user) => user,
        Err(StoreError::EmailTaken) => {
            return Ok(error_response(
                StatusCode::CONFLICT,
                "email_taken",
                "A user with this email address exists.",
            ));
        }
        Err(error) => return Err(AppError::from(error).into()),
    };
    let mut audit = auth.audit("account_created", now);
    audit.user_id = Some(user.id.clone());
    store
        .append_audit_event(&mut *tx, ADMIN_ISSUER, &audit)
        .await
        .map_err(AppError::from)?;
    store
        .append_outbox_event(
            &mut *tx,
            ADMIN_ISSUER,
            &user_event("user.created", &user, &state.config.public_url, now),
        )
        .await
        .map_err(AppError::from)?;
    tx.commit()
        .await
        .map_err(|error| AppError::from(StoreError::from(error)))?;
    let mut response = data(&user_json(&user, &state.config.public_url));
    *response.status_mut() = StatusCode::CREATED;
    Ok(response)
}

/// `PATCH /admin/v1/users/{id}`.
pub async fn update(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path(id): Path<String>,
    AdminJson(body): AdminJson<UpdateUser>,
) -> Result<Response, AdminError> {
    auth.require(&state, scope::USERS_WRITE)?;
    let user = find(&state, &id).await?;
    let given = body
        .given_name
        .map(|given| name_field(given.as_deref()))
        .transpose()?;
    let family = body
        .family_name
        .map(|family| name_field(family.as_deref()))
        .transpose()?;
    let name = match body.name {
        Some(name) => Some(name_field(name.as_deref())?.unwrap_or_default()),
        None if given.is_some() || family.is_some() => {
            let given = given.clone().unwrap_or_else(|| user.given_name.clone());
            let family = family.clone().unwrap_or_else(|| user.family_name.clone());
            Some(full_name(given.as_deref(), family.as_deref()))
        }
        None => None,
    };
    let update = ProfileUpdate {
        name,
        given_name: given,
        family_name: family,
        picture_url: body
            .picture
            .map(|picture| picture_field(picture.as_deref()))
            .transpose()?,
        locale: body
            .locale
            .map(|locale| locale_field(locale.as_deref()))
            .transpose()?,
        metadata: body.metadata.map(metadata_field).transpose()?,
    };
    let unchanged = update.name.is_none()
        && update.given_name.is_none()
        && update.family_name.is_none()
        && update.picture_url.is_none()
        && update.locale.is_none()
        && update.metadata.is_none();
    if unchanged {
        return Ok(data(&user_json(&user, &state.config.public_url)));
    }
    let now = state.now();
    let store = &state.store;
    let mut tx = store.begin().await.map_err(AppError::from)?;
    let updated = store
        .update_user_profile(&mut *tx, ADMIN_ISSUER, &user.id, &update, now)
        .await
        .map_err(AppError::from)?
        .ok_or_else(not_found)?;
    let mut audit = auth.audit("profile_updated", now);
    audit.user_id = Some(updated.id.clone());
    store
        .append_audit_event(&mut *tx, ADMIN_ISSUER, &audit)
        .await
        .map_err(AppError::from)?;
    store
        .append_outbox_event(
            &mut *tx,
            ADMIN_ISSUER,
            &user_event("user.updated", &updated, &state.config.public_url, now),
        )
        .await
        .map_err(AppError::from)?;
    tx.commit()
        .await
        .map_err(|error| AppError::from(StoreError::from(error)))?;
    Ok(data(&user_json(&updated, &state.config.public_url)))
}

/// `DELETE /admin/v1/users/{id}`: 204.
pub async fn delete(
    State(state): State<AppState>,
    auth: AdminAuth,
    Path(id): Path<String>,
) -> Result<Response, AdminError> {
    auth.require(&state, scope::USERS_WRITE)?;
    let user = find(&state, &id).await?;
    let now = state.now();
    let store = &state.store;
    let mut tx = store.begin().await.map_err(AppError::from)?;
    let deleted = store
        .soft_delete_user(&mut *tx, ADMIN_ISSUER, &user.id, now)
        .await
        .map_err(AppError::from)?;
    if !deleted {
        return Err(not_found());
    }
    let mut audit = auth.audit("account_deleted", now);
    audit.user_id = Some(user.id.clone());
    store
        .append_audit_event(&mut *tx, ADMIN_ISSUER, &audit)
        .await
        .map_err(AppError::from)?;
    store
        .append_outbox_event(
            &mut *tx,
            ADMIN_ISSUER,
            &NewOutboxEvent {
                at: now,
                kind: "user.deleted".to_owned(),
                user_id: Some(user.id.clone()),
                data: json!({ "id": user.id.as_str() }),
            },
        )
        .await
        .map_err(AppError::from)?;
    tx.commit()
        .await
        .map_err(|error| AppError::from(StoreError::from(error)))?;
    Ok(StatusCode::NO_CONTENT.into_response())
}
