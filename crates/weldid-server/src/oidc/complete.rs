//! [`issue_authorization_code`]: the one place an authorization code is
//! made, for a session the assessment just found good enough. Called by
//! `signin::complete::finish` (after a sign-in step) and by the authorize
//! endpoint (a session that is already satisfied). Rules 2, 8 and 9.
//!
//! Two steps can stand between a satisfied session and its code: consent
//! (a client that isn't first-party, `signin::consent`) and then the tenant
//! selection step (ARCHITECTURE.md, "Tenant selection"): with
//! `registration.platform.tenant_selection_url` set, an auth request for a
//! resource waits until the relying party has recorded which tenant the
//! grant is for. The browser goes to that page with a one-time challenge;
//! the relying party records the decision through the admin API
//! (`admin::tenant_selections`) and sends the browser to `P/tenant?ar=`
//! (`signin::tenant`), which comes back here.

use axum::response::{IntoResponse, Response};
use serde_json::json;
use time::{Duration, OffsetDateTime};
use weldid_core::Issuer;
use weldid_core::config::GrantType;
use weldid_core::ids::{RegisteredClientId, UserId};
use weldid_store::StoreError;
use weldid_store::auth_requests::{AuthRequest, NewTenantChallenge};
use weldid_store::authorization_codes::NewAuthorizationCode;

use crate::audit::Audit;
use crate::clients::ClientSource;
use crate::error::{AppError, OAuthCode};
use crate::middleware::session::BrowserSession;
use crate::state::AppState;
use crate::tokens::{new_authorization_code, new_tenant_challenge};

/// How long an authorization code can be redeemed.
pub const AUTHORIZATION_CODE_LIFETIME: Duration = Duration::seconds(60);
/// How long a tenant challenge works (never past its auth request).
pub const TENANT_CHALLENGE_LIFETIME: Duration = Duration::minutes(10);
/// `consent_required`'s description.
const CONSENT_REQUIRED: &str =
    "The user must allow this application, which can't be done without interaction.";

/// What the assessment found: `Assessment::Satisfied` of the session's
/// user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SatisfiedInfo {
    pub user_id: UserId,
    pub auth_time: OffsetDateTime,
    pub amr: Vec<String>,
    pub acr: String,
}

/// `redirect_uri` with `params` appended to its query, as given: the
/// registered string is kept exactly (no URL normalisation).
pub fn redirect_with(redirect_uri: &str, params: &[(&str, &str)]) -> String {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    for (name, value) in params {
        query.append_pair(name, value);
    }
    let query = query.finish();
    let separator = if redirect_uri.contains('?') {
        if redirect_uri.ends_with('?') || redirect_uri.ends_with('&') {
            ""
        } else {
            "&"
        }
    } else {
        "?"
    };
    format!("{redirect_uri}{separator}{query}")
}

/// A `303 See Other` to `location`.
pub fn see_other(location: &str) -> Response {
    match http::HeaderValue::from_str(location) {
        Ok(value) => (
            http::StatusCode::SEE_OTHER,
            [(http::header::LOCATION, value)],
        )
            .into_response(),
        Err(_) => {
            AppError::internal(&"redirect target is not a valid header value").into_response()
        }
    }
}

/// The redirect URI with an OAuth error, `state` and `iss` (RFC 9207): where
/// an authorization request the client can be told about ends.
pub fn error_location(
    state: &AppState,
    issuer: Issuer,
    redirect_uri: &str,
    code: OAuthCode,
    description: &str,
    client_state: Option<&str>,
) -> String {
    let iss = state.issuer_url(issuer);
    let mut params: Vec<(&str, &str)> =
        vec![("error", code.as_str()), ("error_description", description)];
    if let Some(client_state) = client_state {
        params.push(("state", client_state));
    }
    params.push(("iss", &iss));
    redirect_with(redirect_uri, &params)
}

/// Whether the person was just asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Consent {
    /// Check the grants (`signin::consent::needs_consent`).
    Check,
    /// The consent page's POST allowed this very auth request a moment ago.
    JustGiven,
}

/// Issues the authorization code of `auth_request` for `session` and
/// redirects the browser (303) to the client's `redirect_uri` with `code`,
/// `state` and `iss` (RFC 9207).
///
/// Checked here, whoever calls: the auth request is this session's and of
/// its issuer, the client still exists, still allows the code flow and
/// still has this redirect URI (rule 16), and `satisfied` is about the
/// session's own user. A client that isn't first-party needs the person's
/// consent for the request's scopes: without it the browser goes to
/// `P/consent` (`prompt=none`: `consent_required` at the redirect URI, or
/// on the error page for a registered or metadata-document client the
/// person never allowed for that redirect host).
/// Then, for a request that needs it, the tenant selection step: a tenant
/// chosen for this user goes into the code; without one the browser goes to
/// the selection page with a new challenge (`prompt=none`:
/// `interaction_required`); a denial ends the request with `access_denied`.
/// In one transaction the auth request is completed (once: a second call
/// gets the expired page) and the code row is stored: 60 seconds, bound to
/// client, redirect URI, PKCE challenge, nonce, session, user, `auth_time`,
/// `amr`, `acr` and the tenant; the grant's and a registered client's last
/// use are recorded. Errors are HTML pages, never a redirect.
pub async fn issue_authorization_code(
    state: &AppState,
    session: &BrowserSession,
    auth_request: &AuthRequest,
    satisfied: SatisfiedInfo,
) -> Response {
    match issue(state, session, auth_request, satisfied, Consent::Check).await {
        Ok(location) => see_other(&location),
        Err(error) => error.into_response(),
    }
}

/// As [`issue_authorization_code`], right after the consent page allowed
/// this auth request (so `prompt=consent` doesn't ask again).
pub async fn issue_authorization_code_after_consent(
    state: &AppState,
    session: &BrowserSession,
    auth_request: &AuthRequest,
    satisfied: SatisfiedInfo,
) -> Response {
    match issue(state, session, auth_request, satisfied, Consent::JustGiven).await {
        Ok(location) => see_other(&location),
        Err(error) => error.into_response(),
    }
}

/// Where the browser goes instead of the client when `client` needs the
/// person's consent for `auth_request` first: the consent page, or with
/// `prompt=none` `consent_required` at the redirect URI. `None` when no
/// consent is needed.
async fn ask_consent(
    state: &AppState,
    session: &BrowserSession,
    client: &crate::clients::Client,
    satisfied: &SatisfiedInfo,
    auth_request: &AuthRequest,
) -> Result<Option<String>, AppError> {
    let issuer = auth_request.issuer;
    if !crate::signin::consent::needs_consent(
        state,
        issuer,
        session,
        client,
        &satisfied.user_id,
        auth_request,
    )
    .await?
    {
        return Ok(None);
    }
    if has_prompt(auth_request, "none") {
        // A self-described client's redirect URI gets the error only once
        // the person consented to it for that host (`oidc::authorize`).
        if client.source.is_self_described()
            && !crate::signin::consent::consented_to_redirect(
                state,
                issuer,
                client,
                &satisfied.user_id,
                &auth_request.redirect_uri,
            )
            .await?
        {
            return Err(AppError::oauth(
                OAuthCode::ConsentRequired,
                CONSENT_REQUIRED,
            ));
        }
        return Ok(Some(error_location(
            state,
            issuer,
            &auth_request.redirect_uri,
            OAuthCode::ConsentRequired,
            CONSENT_REQUIRED,
            auth_request.state.as_deref(),
        )));
    }
    Ok(Some(crate::signin::step_path(
        issuer,
        crate::signin::consent::CONSENT_PATH,
        Some(&auth_request.id),
    )))
}

/// The tenant selection page `auth_request` has to go through, when it has
/// to: the platform issuer, `registration.platform.tenant_selection_url`
/// set, and a resource on the request.
pub fn tenant_selection_url<'s>(
    state: &'s AppState,
    auth_request: &AuthRequest,
) -> Option<&'s str> {
    if auth_request.issuer != Issuer::Platform || auth_request.resource.is_none() {
        return None;
    }
    state.config.registration.tenant_selection_url.as_deref()
}

fn has_prompt(auth_request: &AuthRequest, value: &str) -> bool {
    auth_request
        .prompt
        .as_deref()
        .is_some_and(|prompt| prompt.split(' ').any(|item| item == value))
}

/// Where the tenant selection step stands for a request.
#[derive(Debug, Clone, PartialEq, Eq)]
enum TenantStep {
    /// No step for this request (off, no resource, the staff issuer).
    NotNeeded,
    /// The relying party recorded this tenant for the session's user.
    Chosen(String),
    /// The browser goes here first: the selection page with a new
    /// challenge, or `interaction_required` at the redirect URI.
    Elsewhere(String),
}

/// The tenant of `auth_request` for `satisfied`'s user, or where the
/// browser goes to get one. Without a decision for this user, a new
/// challenge (256 random bits, `wtc_…`; only its SHA-256 stored, for the
/// user, until [`TENANT_CHALLENGE_LIFETIME`] from now or the request's own
/// expiry) replaces any earlier one, and the browser goes to the selection
/// page with `challenge=` added to its query. `prompt=none` can't show a
/// page: `interaction_required` at the redirect URI instead.
async fn ask_tenant(
    state: &AppState,
    session: &BrowserSession,
    auth_request: &AuthRequest,
    satisfied: &SatisfiedInfo,
) -> Result<TenantStep, AppError> {
    let Some(url) = tenant_selection_url(state, auth_request) else {
        return Ok(TenantStep::NotNeeded);
    };
    if let Some(tenant_ref) = auth_request.tenant_chosen_by(&satisfied.user_id) {
        return Ok(TenantStep::Chosen(tenant_ref.to_owned()));
    }
    let issuer = auth_request.issuer;
    if has_prompt(auth_request, "none") {
        return Ok(TenantStep::Elsewhere(error_location(
            state,
            issuer,
            &auth_request.redirect_uri,
            OAuthCode::InteractionRequired,
            "The user must choose a workspace, which can't be done without interaction.",
            auth_request.state.as_deref(),
        )));
    }
    let now = state.now();
    let challenge = new_tenant_challenge();
    let set = state
        .store
        .set_tenant_challenge(
            state.store.pool(),
            issuer,
            &auth_request.id,
            session.id(),
            NewTenantChallenge {
                hash: &challenge.hash,
                user_id: &satisfied.user_id,
                expires_at: now + TENANT_CHALLENGE_LIFETIME,
            },
            now,
        )
        .await?;
    if !set {
        return Err(AppError::expired());
    }
    Ok(TenantStep::Elsewhere(redirect_with(
        url,
        &[("challenge", &challenge.value)],
    )))
}

/// Ends `auth_request` of `session` because the relying party recorded
/// that no tenant was chosen: the request is completed and the browser
/// goes to the redirect URI with `access_denied`, `state` and `iss`. A
/// request that is no longer pending gets the expired page.
pub async fn end_without_tenant(
    state: &AppState,
    session: &BrowserSession,
    auth_request: &AuthRequest,
) -> Result<String, AppError> {
    let issuer = auth_request.issuer;
    if issuer != session.issuer || auth_request.session_id != *session.id() {
        return Err(AppError::expired());
    }
    let completed = state
        .store
        .mark_auth_request_completed(
            state.store.pool(),
            issuer,
            &auth_request.id,
            session.id(),
            state.now(),
        )
        .await?;
    if !completed {
        return Err(AppError::expired());
    }
    Ok(error_location(
        state,
        issuer,
        &auth_request.redirect_uri,
        OAuthCode::AccessDenied,
        "The user didn't choose a workspace.",
        auth_request.state.as_deref(),
    ))
}

async fn issue(
    state: &AppState,
    session: &BrowserSession,
    auth_request: &AuthRequest,
    satisfied: SatisfiedInfo,
    consent: Consent,
) -> Result<String, AppError> {
    let issuer = session.issuer;
    if auth_request.issuer != issuer || auth_request.session_id != *session.id() {
        return Err(AppError::expired());
    }
    if session.user_id() != Some(&satisfied.user_id) {
        return Err(AppError::internal(
            &"authorization code for a user the session doesn't hold",
        ));
    }
    let client = crate::registration::resolve_client(state, issuer, &auth_request.client_id, None)
        .await?
        .filter(|client| client.config.allows_grant(GrantType::AuthorizationCode))
        .filter(|client| client.redirect_uri_matches(&auth_request.redirect_uri))
        .ok_or_else(AppError::invalid_client_page)?;
    // The relying party said no tenant: nothing to ask, the request ends.
    if auth_request.tenant_denied() {
        return end_without_tenant(state, session, auth_request).await;
    }
    // A tenant chosen for this request is proof that its consent check
    // passed (the step comes after it), so `needs_consent` doesn't repeat
    // `prompt=consent` for it; the grant must still cover the scopes.
    if consent == Consent::Check
        && let Some(location) =
            ask_consent(state, session, &client, &satisfied, auth_request).await?
    {
        return Ok(location);
    }
    let tenant_ref = match ask_tenant(state, session, auth_request, &satisfied).await? {
        TenantStep::NotNeeded => None,
        TenantStep::Chosen(tenant_ref) => Some(tenant_ref),
        TenantStep::Elsewhere(location) => return Ok(location),
    };

    let now = state.now();
    let code = new_authorization_code();
    let store = &state.store;
    let mut tx = store.begin().await?;
    let Some(completed) = store
        .complete_auth_request(&mut *tx, issuer, &auth_request.id, session.id(), now)
        .await?
    else {
        return Err(AppError::expired());
    };
    // The tenant the code gets is the one the request holds as it is
    // completed (another tab may have started the step again meanwhile).
    if tenant_ref.is_some()
        && completed.tenant_chosen_by(&satisfied.user_id) != tenant_ref.as_deref()
    {
        return Err(AppError::expired());
    }
    store
        .create_authorization_code(
            &mut *tx,
            issuer,
            &NewAuthorizationCode {
                code_hash: code.hash.clone(),
                client_id: client.id().to_owned(),
                redirect_uri: auth_request.redirect_uri.clone(),
                user_id: satisfied.user_id.clone(),
                session_id: session.id().clone(),
                scope: auth_request.scope.clone(),
                nonce: auth_request.nonce.clone(),
                code_challenge: auth_request.code_challenge.clone(),
                auth_time: satisfied.auth_time,
                amr: satisfied.amr.clone(),
                acr: Some(satisfied.acr.clone()),
                expires_at: now + AUTHORIZATION_CODE_LIFETIME,
                tenant_ref: tenant_ref.clone(),
            },
            now,
        )
        .await?;
    let mut data = json!({ "auth_request": auth_request.id.as_str(), "acr": satisfied.acr });
    if let (Some(tenant_ref), Some(data)) = (&tenant_ref, data.as_object_mut()) {
        data.insert("tenant_ref".to_owned(), json!(tenant_ref));
    }
    let audit = Audit::new("code_issued", now, None)
        .user(&satisfied.user_id)
        .session(session.id())
        .client(client.id())
        .data(data)
        .into_event();
    store.append_audit_event(&mut *tx, issuer, &audit).await?;
    if !client.config.first_party {
        store
            .touch_client_grant(&mut *tx, issuer, &satisfied.user_id, client.id(), now)
            .await?;
    }
    if client.source == ClientSource::Registered
        && let Some(id) = RegisteredClientId::parse(client.id())
    {
        store
            .touch_registered_client(&mut *tx, issuer, &id, now)
            .await?;
    }
    tx.commit().await.map_err(StoreError::from)?;
    crate::ops::count_token_issued(issuer, "authorization_code");

    let iss = state.issuer_url(issuer);
    let mut params: Vec<(&str, &str)> = vec![("code", &code.value)];
    if let Some(client_state) = &auth_request.state {
        params.push(("state", client_state));
    }
    params.push(("iss", &iss));
    Ok(redirect_with(&auth_request.redirect_uri, &params))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parameters_are_appended_without_touching_the_uri() {
        assert_eq!(
            redirect_with(
                "https://app.example.com",
                &[("code", "a b"), ("state", "x&y")]
            ),
            "https://app.example.com?code=a+b&state=x%26y"
        );
        assert_eq!(
            redirect_with("https://app.example.com/cb?tenant=1", &[("code", "c")]),
            "https://app.example.com/cb?tenant=1&code=c"
        );
        assert_eq!(
            redirect_with(
                "weldmail://sso-callback",
                &[("code", "c"), ("iss", "https://auth.example.com/staff")]
            ),
            "weldmail://sso-callback?code=c&iss=https%3A%2F%2Fauth.example.com%2Fstaff"
        );
        assert_eq!(
            redirect_with("https://a.example/cb?", &[("code", "c")]),
            "https://a.example/cb?code=c"
        );
    }
}
