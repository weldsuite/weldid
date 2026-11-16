//! `POST P/register`: RFC 7591 dynamic client registration, for MCP clients
//! that can't use a client ID metadata document. See ARCHITECTURE.md
//! ("Registered clients").
//!
//! Only where `[registration.platform] dynamic = true` (else `404`); never
//! on the staff issuer. Rate-limited per IP (`Rule::RegisterPerIp`, before
//! anything is read). The body is JSON of at most 8 KiB, checked by
//! `weldid_core::client_metadata` (public clients, the code flow, https or
//! loopback redirect URIs, the scope allow-list). The answer is `201` with
//! the registered metadata: a random `dcr_…` `client_id`, no secret, and
//! `token_endpoint_auth_method` `none`.
//!
//! RFC 7592 (reading, changing or deleting a registration) is not offered:
//! there is no registration access token. A client that needs other
//! metadata registers again; registrations nobody uses expire.

use axum::Json;
use axum::extract::{FromRequestParts as _, Request, State};
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use http::header::{CACHE_CONTROL, CONTENT_TYPE, HeaderValue, PRAGMA};
use serde_json::{Map, Value, json};
use weldid_core::client_metadata::{MAX_METADATA_BYTES, MetadataError, Source, parse};
use weldid_core::config::GrantType;
use weldid_core::ids::RegisteredClientId;
use weldid_store::StoreError;
use weldid_store::registered_clients::{NewRegisteredClient, RegisteredClient};

use crate::audit::Audit;
use crate::error::{AppError, OAuthCode, OAuthError};
use crate::middleware::session::CurrentIssuer;
use crate::ratelimit::Rule;
use crate::render::RequestCtx;
use crate::signin::ip_key;
use crate::state::AppState;

fn metadata_error(error: MetadataError) -> AppError {
    let code = match error {
        MetadataError::InvalidRedirectUri(_) => OAuthCode::InvalidRedirectUri,
        MetadataError::InvalidClientMetadata(_) => OAuthCode::InvalidClientMetadata,
        MetadataError::InvalidSoftwareStatement => OAuthCode::InvalidSoftwareStatement,
    };
    AppError::oauth(code, error.description())
}

fn grant_name(grant: GrantType) -> &'static str {
    match grant {
        GrantType::AuthorizationCode => "authorization_code",
        GrantType::RefreshToken => "refresh_token",
        GrantType::ClientCredentials => "client_credentials",
    }
}

/// The registration response (RFC 7591 section 3.2.1): what was registered.
pub fn response_body(client: &RegisteredClient) -> Value {
    let mut body = Map::new();
    body.insert("client_id".into(), json!(client.id.as_str()));
    body.insert(
        "client_id_issued_at".into(),
        json!(client.created_at.unix_timestamp()),
    );
    body.insert("client_name".into(), json!(client.client_name));
    body.insert("redirect_uris".into(), json!(client.redirect_uris));
    body.insert("grant_types".into(), json!(client.grant_types));
    body.insert("response_types".into(), json!(["code"]));
    body.insert("token_endpoint_auth_method".into(), json!("none"));
    body.insert("scope".into(), json!(client.scope));
    body.insert("application_type".into(), json!(client.application_type));
    body.insert(
        "id_token_signed_response_alg".into(),
        json!(client.id_token_alg),
    );
    for (name, value) in [
        ("client_uri", &client.client_uri),
        ("logo_uri", &client.logo_uri),
        ("policy_uri", &client.policy_uri),
        ("tos_uri", &client.tos_uri),
        ("software_id", &client.software_id),
        ("software_version", &client.software_version),
    ] {
        if let Some(value) = value {
            body.insert(name.into(), json!(value));
        }
    }
    Value::Object(body)
}

/// `POST P/register`.
pub async fn register(
    State(state): State<AppState>,
    CurrentIssuer(issuer): CurrentIssuer,
    request: Request,
) -> Result<Response, OAuthError> {
    let Some(registration) = state
        .config
        .registration_of(issuer)
        .filter(|registration| registration.dynamic)
    else {
        return Err(AppError::not_found()
            .with_oauth(OAuthCode::InvalidRequest)
            .into());
    };
    let (mut parts, body) = request.into_parts();
    let ctx = RequestCtx::from_request_parts(&mut parts, &state).await?;
    state
        .rate_limit(Rule::RegisterPerIp, issuer, &ip_key(&ctx))
        .await?;

    let json = parts
        .headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|essence| essence.trim().eq_ignore_ascii_case("application/json"));
    if !json {
        return Err(AppError::oauth(
            OAuthCode::InvalidClientMetadata,
            "The body must be application/json.",
        )
        .into());
    }
    let Ok(bytes) = axum::body::to_bytes(body, MAX_METADATA_BYTES).await else {
        return Err(AppError::oauth(
            OAuthCode::InvalidClientMetadata,
            "The metadata is larger than 8 KiB.",
        )
        .into());
    };
    let metadata = parse(
        &bytes,
        Source::Registration,
        &registration.scopes,
        Some(super::own_origin(&state)),
    )
    .map_err(metadata_error)?;

    let now = state.now();
    let new = NewRegisteredClient {
        id: RegisteredClientId::generate(),
        client_name: metadata.client_name.clone(),
        redirect_uris: metadata.redirect_uris.clone(),
        grant_types: metadata
            .grant_types
            .iter()
            .map(|grant| grant_name(*grant).to_owned())
            .collect(),
        scope: metadata.scopes.join(" "),
        application_type: metadata.application_type.as_str().to_owned(),
        id_token_alg: metadata.id_token_alg.as_str().to_owned(),
        client_uri: metadata.client_uri.clone(),
        logo_uri: metadata.logo_uri.clone(),
        policy_uri: metadata.policy_uri.clone(),
        tos_uri: metadata.tos_uri.clone(),
        software_id: metadata.software_id.clone(),
        software_version: metadata.software_version.clone(),
    };
    let store = &state.store;
    let mut tx = store.begin().await?;
    let client = store
        .create_registered_client(&mut *tx, issuer, &new, now)
        .await?;
    let hosts: Vec<String> = metadata
        .redirect_uris
        .iter()
        .filter_map(|uri| url::Url::parse(uri).ok()?.host_str().map(str::to_owned))
        .collect();
    let audit = Audit::new("client_registered", now, Some(&ctx))
        .client(client.id.as_str())
        .data(json!({
            "client_name": client.client_name,
            "redirect_hosts": hosts,
            "software_id": client.software_id,
        }))
        .into_event();
    store.append_audit_event(&mut *tx, issuer, &audit).await?;
    tx.commit().await.map_err(StoreError::from)?;

    let mut response = (StatusCode::CREATED, Json(response_body(&client))).into_response();
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
    Ok(response)
}
