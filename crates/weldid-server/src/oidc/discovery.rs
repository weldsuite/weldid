//! `P/.well-known/openid-configuration` (and the same document at
//! `P/.well-known/oauth-authorization-server`, RFC 8414). Every URL comes
//! from `public_url` (rule 1); only what WeldID supports is listed
//! (rule 17): `registration_endpoint` and
//! `client_id_metadata_document_supported` only where
//! `[registration.platform]` turns them on.

use axum::Json;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use http::header::{ACCESS_CONTROL_ALLOW_ORIGIN, CACHE_CONTROL};
use serde_json::{Value, json};
use weldid_core::Issuer;

use crate::middleware::session::CurrentIssuer;
use crate::oidc::{AUTHORIZE_PATH, JWKS_PATH, LOGOUT_PATH, REVOKE_PATH, TOKEN_PATH, USERINFO_PATH};
use crate::registration::REGISTER_PATH;
use crate::state::AppState;
use crate::tokens::ROLES_SCOPE;

/// The scopes an issuer understands: the OIDC ones, and on the staff
/// issuer `roles`.
pub fn scopes_supported(issuer: Issuer) -> Vec<&'static str> {
    let mut scopes = vec!["openid", "profile", "email", "offline_access"];
    if issuer == Issuer::Staff {
        scopes.push(ROLES_SCOPE);
    }
    scopes
}

/// The discovery document of `issuer`.
pub fn document(state: &AppState, issuer: Issuer) -> Value {
    let iss = state.issuer_url(issuer);
    let auth_methods = [
        "client_secret_basic",
        "client_secret_post",
        "private_key_jwt",
        "none",
    ];
    let auth_algs = ["ES256", "RS256", "EdDSA"];
    let mut claims = vec![
        "iss",
        "sub",
        "aud",
        "exp",
        "iat",
        "auth_time",
        "nonce",
        "sid",
        "amr",
        "acr",
        "azp",
        "at_hash",
        "email",
        "email_verified",
        "name",
        "given_name",
        "family_name",
        "picture",
        "locale",
    ];
    if issuer == Issuer::Staff {
        claims.push("roles");
    }
    let mut document = json!({
        "issuer": iss,
        "authorization_endpoint": format!("{iss}{AUTHORIZE_PATH}"),
        "token_endpoint": format!("{iss}{TOKEN_PATH}"),
        "userinfo_endpoint": format!("{iss}{USERINFO_PATH}"),
        "jwks_uri": format!("{iss}{JWKS_PATH}"),
        "revocation_endpoint": format!("{iss}{REVOKE_PATH}"),
        "end_session_endpoint": format!("{iss}{LOGOUT_PATH}"),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token", "client_credentials"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256", "ES256"],
        "token_endpoint_auth_methods_supported": auth_methods,
        "token_endpoint_auth_signing_alg_values_supported": auth_algs,
        "revocation_endpoint_auth_methods_supported": auth_methods,
        "revocation_endpoint_auth_signing_alg_values_supported": auth_algs,
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": scopes_supported(issuer),
        "claims_supported": claims,
        "claim_types_supported": ["normal"],
        "acr_values_supported": ["1", "mfa"],
        "prompt_values_supported": ["none", "login", "select_account", "create", "consent"],
        "display_values_supported": ["page"],
        "ui_locales_supported": ["en", "nl"],
        "claims_parameter_supported": false,
        "request_parameter_supported": false,
        "request_uri_parameter_supported": false,
        "require_request_uri_registration": false,
        "authorization_response_iss_parameter_supported": true,
        "backchannel_logout_supported": false,
        "frontchannel_logout_supported": false,
    });
    // Clients WeldID learns at runtime (MCP): only where enabled, never on
    // the staff issuer.
    if let Some(registration) = state.config.registration_of(issuer)
        && let Some(map) = document.as_object_mut()
    {
        if registration.dynamic {
            map.insert(
                "registration_endpoint".to_owned(),
                json!(format!("{iss}{REGISTER_PATH}")),
            );
        }
        if registration.metadata_documents {
            map.insert(
                "client_id_metadata_document_supported".to_owned(),
                json!(true),
            );
        }
    }
    document
}

/// Public and fetched by browser apps: any origin may read it, and it may be
/// cached for five minutes.
pub(crate) fn public_json(value: Value) -> Response {
    (
        [
            (ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
            (CACHE_CONTROL, "public, max-age=300"),
        ],
        Json(value),
    )
        .into_response()
}

pub async fn openid_configuration(
    State(state): State<AppState>,
    CurrentIssuer(issuer): CurrentIssuer,
) -> Response {
    public_json(document(&state, issuer))
}
