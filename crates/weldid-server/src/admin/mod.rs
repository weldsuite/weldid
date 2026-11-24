//! The admin API, `/admin/v1/*` (platform issuer only). See ARCHITECTURE.md
//! ("Admin API") and rules 12, 13 and 14.
//!
//! Every route takes [`AdminAuth`]: a bearer access token of the platform
//! issuer (its own keys: a staff token fails the signature), from
//! `client_credentials` (no user tokens), whose `aud` contains
//! [`ADMIN_AUDIENCE`], of a client that is still registered; rate-limited
//! per client. Each route then names its scope ([`AdminAuth::require`]),
//! which the client must still be allowed. Unknown paths under the prefix
//! also need a token, then answer 404. Errors are WeldSuite JSON
//! (`{"error":{"code","message"}}`), bodies are JSON in camelCase, and every
//! write appends its audit and outbox events in the same transaction.
//!
//! | Method | Path | Scope | Module |
//! |---|---|---|---|
//! | GET | `/admin/v1/users/{id}`, `/admin/v1/users?email=` | `weldid:users.read` | [`users`] |
//! | POST | `/admin/v1/users` | `weldid:users.write` | [`users`] |
//! | PATCH, DELETE | `/admin/v1/users/{id}` | `weldid:users.write` | [`users`] |
//! | GET | `/admin/v1/users/{id}/sessions` | `weldid:sessions` | [`sessions`] |
//! | GET, DELETE | `/admin/v1/sessions/{id}` | `weldid:sessions` | [`sessions`] |
//! | GET | `/admin/v1/events?after=&limit=` | `weldid:events.read` | [`events`] |
//! | GET, POST | `/admin/v1/tenants/{tenantRef}/sso/connections` | `weldid:sso` | [`sso`] |
//! | GET, PATCH, DELETE | `/admin/v1/tenants/{tenantRef}/sso/connections/{id}` | `weldid:sso` | [`sso`] |
//! | POST | `/admin/v1/tenants/{tenantRef}/sso/connections/{id}/domains` | `weldid:sso` | [`sso`] |
//! | DELETE | `/admin/v1/tenants/{tenantRef}/sso/connections/{id}/domains/{domainId}` | `weldid:sso` | [`sso`] |
//! | POST | `/admin/v1/tenants/{tenantRef}/sso/connections/{id}/domains/{domainId}/verify` | `weldid:sso` | [`sso`] |
//! | GET, POST | `/admin/v1/tenant-selections/{challenge}` | `weldid:tenants` | [`tenant_selections`] |
//!
//! [`cli`] holds what the `weldid admin …` commands do, on the store
//! directly.

pub mod cli;
pub mod events;
pub mod sessions;
pub mod sso;
pub mod tenant_selections;
pub mod users;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{FromRequest, FromRequestParts, Request};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, delete, get, post};
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::request::Parts;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use weldid_core::Issuer;
use weldid_core::locale::Locale;
use weldid_store::audit::NewAuditEvent;
use weldid_store::sessions::Session;
use weldid_store::users::User;

use crate::audit::Audit;
use crate::error::{AdminError, AppError};
use crate::middleware::client_ip::ClientIp;
use crate::ratelimit::Rule;
use crate::state::AppState;
use crate::tokens::{AccessClaims, TokenError, verify_access_token};

/// The audience admin API tokens must carry.
pub const ADMIN_AUDIENCE: &str = "weldid-admin";
/// Where the admin API is mounted.
pub const ADMIN_PREFIX: &str = "/admin/v1";
/// The issuer whose users the admin API manages.
pub const ADMIN_ISSUER: Issuer = Issuer::Platform;

/// Scopes of the admin API.
pub mod scope {
    pub const USERS_READ: &str = "weldid:users.read";
    pub const USERS_WRITE: &str = "weldid:users.write";
    pub const SESSIONS: &str = "weldid:sessions";
    pub const EVENTS_READ: &str = "weldid:events.read";
    /// A workspace's enterprise SSO connections and domains.
    pub const SSO: &str = "weldid:sso";
    /// The tenant selection step: read a waiting authorization request by
    /// its challenge, record the tenant chosen.
    pub const TENANTS: &str = "weldid:tenants";
}

/// The admin routes, with their full paths.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/admin/v1/users",
            get(users::find_by_email).post(users::create),
        )
        .route(
            "/admin/v1/users/{id}",
            get(users::get).patch(users::update).delete(users::delete),
        )
        .route(
            "/admin/v1/users/{id}/sessions",
            get(sessions::list_for_user),
        )
        .route(
            "/admin/v1/sessions/{id}",
            get(sessions::get).delete(sessions::revoke),
        )
        .route("/admin/v1/events", get(events::feed))
        .route(
            "/admin/v1/tenants/{tenant}/sso/connections",
            get(sso::list_connections).post(sso::create_connection),
        )
        .route(
            "/admin/v1/tenants/{tenant}/sso/connections/{id}",
            get(sso::get_connection)
                .patch(sso::update_connection)
                .delete(sso::delete_connection),
        )
        .route(
            "/admin/v1/tenants/{tenant}/sso/connections/{id}/domains",
            post(sso::add_domain),
        )
        .route(
            "/admin/v1/tenants/{tenant}/sso/connections/{id}/domains/{domain}",
            delete(sso::remove_domain),
        )
        .route(
            "/admin/v1/tenants/{tenant}/sso/connections/{id}/domains/{domain}/verify",
            post(sso::verify_domain),
        )
        .route(
            "/admin/v1/tenant-selections/{challenge}",
            get(tenant_selections::get).post(tenant_selections::decide),
        )
        .route(ADMIN_PREFIX, any(unknown))
        .route("/admin/v1/{*rest}", any(unknown))
        .method_not_allowed_fallback(method_not_allowed)
}

/// Any other path under the prefix: a token first, then 404.
async fn unknown(_: AdminAuth) -> AdminError {
    AdminError(AppError::not_found())
}

async fn method_not_allowed() -> Response {
    error_response(
        http::StatusCode::METHOD_NOT_ALLOWED,
        "method_not_allowed",
        "This method is not allowed here.",
    )
}

/// An admin API error with a status `AppError` has no constructor for
/// (405, 409), in the same shape.
pub fn error_response(
    status: http::StatusCode,
    code: &'static str,
    message: &'static str,
) -> Response {
    no_store(
        (
            status,
            axum::Json(json!({ "error": { "code": code, "message": message } })),
        )
            .into_response(),
    )
}

/// A verified admin caller: a `client_credentials` access token of the
/// platform issuer for [`ADMIN_AUDIENCE`].
#[derive(Debug, Clone)]
pub struct AdminAuth {
    pub claims: AccessClaims,
    /// The caller's IP, for the audit trail.
    pub ip: Option<std::net::IpAddr>,
}

impl AdminAuth {
    /// Refuses (403) a token without `scope`, or of a client no longer
    /// allowed it.
    pub fn require(&self, state: &AppState, scope: &str) -> Result<(), AdminError> {
        let allowed = self.claims.has_scope(scope)
            && state
                .clients
                .get(ADMIN_ISSUER, &self.claims.client_id)
                .is_some_and(|client| client.config.allows_scope(scope));
        if allowed {
            Ok(())
        } else {
            Err(AdminError(AppError::forbidden(
                "insufficient_scope",
                "The access token lacks the scope this route needs.",
            )))
        }
    }

    /// An audit event of this caller (its client and IP).
    pub fn audit(&self, kind: &str, now: OffsetDateTime) -> NewAuditEvent {
        let mut event = Audit::new(kind, now, None)
            .client(&self.claims.client_id)
            .data(json!({ "via": "admin_api" }))
            .into_event();
        event.ip = self.ip.map(|ip| ip.to_string());
        event
    }
}

/// The token of `Authorization: Bearer …` (exactly one header).
fn bearer_token(parts: &Parts) -> Option<&str> {
    let mut values = parts.headers.get_all(AUTHORIZATION).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return None;
    };
    let value = value.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    let token = token.trim();
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then_some(token)
}

fn invalid_token(message: &'static str) -> AdminError {
    AdminError(AppError::unauthorized("invalid_token", message))
}

impl FromRequestParts<AppState> for AdminAuth {
    type Rejection = AdminError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, AdminError> {
        let token = bearer_token(parts).ok_or_else(|| {
            AdminError(AppError::unauthorized(
                "missing_token",
                "A bearer token is required.",
            ))
        })?;
        let claims = verify_access_token(state, ADMIN_ISSUER, token)
            .await
            .map_err(|error| match error {
                TokenError::Invalid(reason) => {
                    tracing::debug!(reason, "admin token refused");
                    invalid_token("The access token is invalid or expired.")
                }
                TokenError::Internal(error) => AdminError(AppError::internal(&error)),
            })?;
        if !claims.aud.contains(ADMIN_AUDIENCE) {
            return Err(invalid_token("The access token is not for the admin API."));
        }
        if !claims.is_client_token() {
            return Err(AdminError(AppError::forbidden(
                "client_token_required",
                "The admin API takes client credentials tokens only.",
            )));
        }
        if state.clients.get(ADMIN_ISSUER, &claims.client_id).is_none() {
            return Err(invalid_token("The client of this token is not registered."));
        }
        state
            .rate_limit(
                Rule::TokenPerClient,
                ADMIN_ISSUER,
                &format!("admin:{}", claims.client_id),
            )
            .await
            .map_err(AdminError)?;
        let ip = parts.extensions.get::<ClientIp>().and_then(|ip| ip.0);
        Ok(AdminAuth { claims, ip })
    }
}

/// A JSON request body (`Content-Type: application/json`), refused as
/// WeldSuite JSON.
#[derive(Debug, Clone)]
pub struct AdminJson<T>(pub T);

impl<T: DeserializeOwned> FromRequest<AppState> for AdminJson<T> {
    type Rejection = AdminError;

    async fn from_request(request: Request, state: &AppState) -> Result<Self, AdminError> {
        let is_json = request
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("application/json"));
        if !is_json {
            return Err(bad_request("invalid_request", "Expected a JSON body."));
        }
        let bytes = Bytes::from_request(request, state)
            .await
            .map_err(|rejection| {
                if rejection.status() == http::StatusCode::PAYLOAD_TOO_LARGE {
                    AdminError(AppError::payload_too_large())
                } else {
                    bad_request("invalid_request", "The body could not be read.")
                }
            })?;
        serde_json::from_slice(&bytes)
            .map(AdminJson)
            .map_err(|_| bad_request("invalid_request", "The body is not valid for this route."))
    }
}

/// A 400 of the admin API.
pub fn bad_request(code: &'static str, message: &'static str) -> AdminError {
    AdminError(AppError::bad_request(code, message))
}

/// A 404 of the admin API.
pub fn not_found() -> AdminError {
    AdminError(AppError::not_found())
}

/// RFC 3339.
pub fn timestamp(at: OffsetDateTime) -> Value {
    at.format(&Rfc3339).map_or(Value::Null, Value::from)
}

/// A user as the admin API (and the outbox) shows it. `picture` is the
/// user's own, else their letter avatar on `public_url`.
pub fn user_json(user: &User, public_url: &str) -> Value {
    json!({
        "id": user.id.as_str(),
        "email": user.email,
        "emailVerified": user.email_verified_at.is_some(),
        "name": user.name,
        "givenName": user.given_name,
        "familyName": user.family_name,
        "picture": crate::avatar::picture(user, public_url),
        "locale": user.locale.map(Locale::as_str),
        "status": user.status.as_str(),
        "metadata": user.metadata,
        "createdAt": timestamp(user.created_at),
        "updatedAt": timestamp(user.updated_at),
        "deletedAt": user.deleted_at.map_or(Value::Null, timestamp),
    })
}

/// A session as the admin API shows it (never its token or CSRF token).
pub fn session_json(session: &Session, now: OffsetDateTime) -> Value {
    let active = session.revoked_at.is_none()
        && session.idle_expires_at > now
        && session.absolute_expires_at > now;
    json!({
        "id": session.id.as_str(),
        "userId": session.user_id.as_ref().map(weldid_core::ids::UserId::as_str),
        "active": active,
        "factors": session.factors.iter().map(|factor| crate::signin::factor_name(factor.kind)).collect::<Vec<_>>(),
        "authTime": session.auth_time.map_or(Value::Null, timestamp),
        "createdAt": timestamp(session.created_at),
        "lastSeenAt": timestamp(session.last_seen_at),
        "idleExpiresAt": timestamp(session.idle_expires_at),
        "absoluteExpiresAt": timestamp(session.absolute_expires_at),
        "revokedAt": session.revoked_at.map_or(Value::Null, timestamp),
        "ip": session.ip,
        "userAgent": session.user_agent,
    })
}

/// `{ "data": … }`.
pub fn data(value: &Value) -> Response {
    no_store(axum::Json(json!({ "data": value })).into_response())
}

/// `value` itself as the body (the tenant selection routes, whose answer
/// is the object the relying party was built against, not a `data`
/// envelope).
pub fn plain(value: &Value) -> Response {
    no_store(axum::Json(value).into_response())
}

/// `{ "data": [...], "pagination": { "hasMore", "cursor" } }`.
pub fn list(items: &[Value], has_more: bool, cursor: Option<&str>) -> Response {
    no_store(
        axum::Json(json!({
            "data": items,
            "pagination": { "hasMore": has_more, "cursor": cursor },
        }))
        .into_response(),
    )
}

fn no_store(mut response: Response) -> Response {
    response.headers_mut().insert(
        http::header::CACHE_CONTROL,
        http::HeaderValue::from_static("no-store"),
    );
    response
}
