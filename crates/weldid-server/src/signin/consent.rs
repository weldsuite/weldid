//! Consent: `P/consent` (GET, POST). See ARCHITECTURE.md ("Consent") and
//! rules 3, 9 and 12.
//!
//! Every client that isn't `first_party` (a registered client, a client ID
//! metadata document, or a config client with `first_party = false`) gets
//! an authorization code only for scopes the signed-in person allowed it.
//! [`needs_consent`] decides, in `oidc::complete::issue_authorization_code`
//! (the one place a code is made): no grant, a grant that doesn't cover the
//! request's scopes, or `prompt=consent` → this page (`prompt=none` gets
//! `consent_required` at the redirect URI instead).
//!
//! The page names the client, shows where it sends the person back to (the
//! redirect URI's host, prominently; "an app on this device" for a loopback
//! one), says when the client described itself (its name is not the
//! install's word), and lists what it gets in plain words. The form posts
//! the auth request and a consent token: an HMAC under a key derived from
//! the master key over the issuer, the session, its CSRF token, the auth
//! request, its client, redirect URI and scopes ([`ConsentKey`]). A page
//! shown for one auth request can't approve another, nor one of another
//! session (no consent fixation). Allowing records the grant (scopes added
//! to any earlier ones, `consent_given`) and issues the code; denying
//! completes the auth request and sends `access_denied` to the redirect URI
//! (`consent_denied`).

use axum::extract::{RawQuery, State};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::StatusCode;
use serde::Deserialize;
use serde_json::json;
use weldid_core::Issuer;
use weldid_core::assessment::Assessment;
use weldid_core::crypto::{MasterKey, constant_time_eq, hmac_sha256};
use weldid_core::ids::{GrantId, UserId};
use weldid_store::StoreError;
use weldid_store::auth_requests::AuthRequest;
use weldid_store::client_grants::NewClientGrant;
use weldid_store::users::User;
use weldid_ui::{Consent, ConsentScope, Page};
use zeroize::Zeroizing;

use super::complete::finish;
use super::{expired, load_auth_request, show};
use crate::audit::Audit;
use crate::clients::Client;
use crate::error::{AppError, OAuthCode};
use crate::middleware::csrf::CsrfForm;
use crate::middleware::locale::query_param;
use crate::middleware::session::{BrowserSession, assess_session};
use crate::oidc::complete::{
    SatisfiedInfo, error_location, issue_authorization_code_after_consent, see_other,
};
use crate::render::RequestCtx;
use crate::signin::complete::requirement_for;
use crate::state::AppState;

/// The consent page, under the issuer prefix.
pub const CONSENT_PATH: &str = "/consent";

/// The key of consent tokens, derived from the master key.
pub struct ConsentKey(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for ConsentKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ConsentKey(<redacted>)")
    }
}

impl ConsentKey {
    pub const LABEL: &'static str = "weldid:consent:v1";

    pub fn new(master_key: &MasterKey) -> ConsentKey {
        ConsentKey(master_key.derive(ConsentKey::LABEL))
    }

    /// The token the consent page of `auth_request` posts back: bound to
    /// the issuer, the session and its CSRF token, the auth request, its
    /// client, redirect URI and scopes.
    pub fn token(&self, session: &BrowserSession, auth_request: &AuthRequest) -> String {
        let mut data = Vec::new();
        for part in [
            session.issuer.as_str(),
            session.id().as_str(),
            session.csrf_token(),
            auth_request.id.as_str(),
            &auth_request.client_id,
            &auth_request.redirect_uri,
            &auth_request.scope,
        ] {
            data.extend_from_slice(part.as_bytes());
            data.push(0);
        }
        URL_SAFE_NO_PAD.encode(hmac_sha256(self.0.as_slice(), &data))
    }

    /// `presented` is the token of `auth_request`'s page in `session`.
    pub fn verify(
        &self,
        session: &BrowserSession,
        auth_request: &AuthRequest,
        presented: &str,
    ) -> bool {
        constant_time_eq(
            self.token(session, auth_request).as_bytes(),
            presented.as_bytes(),
        )
    }
}

fn has_prompt(auth_request: &AuthRequest, value: &str) -> bool {
    auth_request
        .prompt
        .as_deref()
        .is_some_and(|prompt| prompt.split(' ').any(|item| item == value))
}

/// Whether issuing a code for `auth_request` to `client` needs the person's
/// consent first: never for a first-party client; with `prompt=consent`,
/// unless a tenant was already chosen for this request and user (the tenant
/// selection step only follows a passed consent check of this same
/// request, so the person was asked); otherwise when no grant of `user_id`
/// covers the request's scopes for the redirect host the person was shown.
///
/// The host is part of what was consented to: a registered or
/// metadata-document client chooses its own redirect URIs, on any origins,
/// so consent shown for `claude.ai` must not let the same client take a
/// code to another host without asking.
///
/// An app's own URI scheme (a mobile app's `weldhr://`) can be claimed by
/// any app on the device (RFC 8252 section 8.6), so a code goes there only
/// after the person did something in this very request (signed in, or
/// allowed it on the page), never silently from a browser that was signed
/// in before: even for a first-party client, whatever was allowed before.
/// A tenant chosen for this request counts, as for `prompt=consent`: that
/// step only follows the page.
pub async fn needs_consent(
    state: &AppState,
    issuer: Issuer,
    session: &BrowserSession,
    client: &Client,
    user_id: &UserId,
    auth_request: &AuthRequest,
) -> Result<bool, AppError> {
    if is_private_use_scheme(&auth_request.redirect_uri)
        && auth_request.tenant_chosen_by(user_id).is_none()
        && !session
            .row
            .factors
            .iter()
            .any(|factor| factor.at >= auth_request.created_at)
    {
        return Ok(true);
    }
    if client.config.first_party {
        return Ok(false);
    }
    if has_prompt(auth_request, "consent") && auth_request.tenant_chosen_by(user_id).is_none() {
        return Ok(true);
    }
    let grant = state
        .store
        .find_client_grant(issuer, user_id, client.id())
        .await?;
    let host = redirect_host(&auth_request.redirect_uri);
    Ok(
        !grant
            .is_some_and(|grant| grant.covers(&auth_request.scope) && grant.redirect_host == host),
    )
}

/// Whether `user_id` consented to `client` for `redirect_uri`'s host,
/// whatever the scopes: an OAuth error may then go back there without a
/// page first. A registered or metadata-document client's redirect URIs are
/// anyone's, so before that consent its errors stay on WeldID's error page
/// (RFC 9700 section 4.11.2).
pub async fn consented_to_redirect(
    state: &AppState,
    issuer: Issuer,
    client: &Client,
    user_id: &UserId,
    redirect_uri: &str,
) -> Result<bool, AppError> {
    let grant = state
        .store
        .find_client_grant(issuer, user_id, client.id())
        .await?;
    let host = redirect_host(redirect_uri);
    Ok(grant.is_some_and(|grant| grant.redirect_host == host))
}

/// The name the consent page shows for `client`: a config client's
/// configured name, a registered or metadata-document client's own
/// `client_name`; its id when it has none.
pub fn client_display_name(client: &Client) -> String {
    client
        .config
        .name
        .clone()
        .unwrap_or_else(|| client.id().to_owned())
}

/// Where a redirect URI goes, as the page shows it and a grant keeps it: a
/// web redirect's host (`[::1]` for IPv6); for an app's own scheme the
/// scheme and any host (`weldhr://sso-callback`, `com.example.app:`),
/// which is all that names the app.
pub fn redirect_host(redirect_uri: &str) -> String {
    let Ok(url) = url::Url::parse(redirect_uri) else {
        return String::new();
    };
    match (url.scheme(), url.host_str()) {
        ("http" | "https", _) => url.host().map(|host| host.to_string()).unwrap_or_default(),
        (scheme, Some(host)) => format!("{scheme}://{host}"),
        (scheme, None) => format!("{scheme}:"),
    }
}

/// A redirect to an app's own URI scheme, not to a web origin or a
/// loopback port: any app on the device can claim the scheme.
pub fn is_private_use_scheme(redirect_uri: &str) -> bool {
    url::Url::parse(redirect_uri).is_ok_and(|url| !matches!(url.scheme(), "http" | "https"))
}

/// A redirect to an app on the person's own device (a loopback port or
/// an app's own scheme), which any app there can pretend to be.
fn on_this_device(redirect_uri: &str) -> bool {
    is_private_use_scheme(redirect_uri)
        || matches!(
            redirect_host(redirect_uri).as_str(),
            "127.0.0.1" | "[::1]" | "localhost"
        )
}

/// Who decides, about what.
struct Asked {
    client: std::sync::Arc<Client>,
    user: User,
    satisfied: SatisfiedInfo,
}

/// Where the consent page is, or why it isn't shown.
enum Prepared {
    /// The person must decide: the client, the user and what the
    /// assessment found.
    Ask(Box<Asked>),
    /// Not signed in well enough, or no consent needed: `finish` decides.
    Elsewhere,
}

async fn prepare(
    state: &AppState,
    session: &BrowserSession,
    auth_request: &AuthRequest,
    force: bool,
) -> Result<Prepared, AppError> {
    let issuer = session.issuer;
    let Some(user_id) = session.user_id() else {
        return Ok(Prepared::Elsewhere);
    };
    let Some(user) = state.store.find_user_by_id(issuer, user_id).await? else {
        return Ok(Prepared::Elsewhere);
    };
    let assessment = assess_session(
        state,
        issuer,
        &session.row,
        &user,
        &requirement_for(auth_request),
    )
    .await?;
    let Assessment::Satisfied {
        amr,
        acr,
        auth_time,
    } = assessment
    else {
        return Ok(Prepared::Elsewhere);
    };
    let client = crate::registration::resolve_client(state, issuer, &auth_request.client_id, None)
        .await?
        .filter(|client| client.redirect_uri_matches(&auth_request.redirect_uri))
        .ok_or_else(AppError::invalid_client_page)?;
    if !force && !needs_consent(state, issuer, session, &client, &user.id, auth_request).await? {
        return Ok(Prepared::Elsewhere);
    }
    let satisfied = SatisfiedInfo {
        user_id: user.id.clone(),
        auth_time,
        amr,
        acr,
    };
    Ok(Prepared::Ask(Box::new(Asked {
        client,
        user,
        satisfied,
    })))
}

/// The scope ids the page has words for; anything else shows its name.
const KNOWN_SCOPES: [&str; 5] = ["openid", "profile", "email", "offline_access", "roles"];

async fn page_of(
    state: &AppState,
    session: &BrowserSession,
    auth_request: &AuthRequest,
    client: &Client,
    user: &User,
) -> Result<Consent, AppError> {
    let previous = state
        .store
        .find_client_grant(session.issuer, &user.id, client.id())
        .await?;
    let host = redirect_host(&auth_request.redirect_uri);
    let scopes = auth_request
        .scope
        .split(' ')
        .filter(|scope| !scope.is_empty())
        .map(|scope| ConsentScope {
            id: if KNOWN_SCOPES.contains(&scope) {
                scope.to_owned()
            } else {
                "other".to_owned()
            },
            name: scope.to_owned(),
            new: previous
                .as_ref()
                .is_some_and(|grant| !grant.scopes().any(|allowed| allowed == scope)),
        })
        .collect();
    Ok(Consent {
        client_name: client_display_name(client),
        on_this_device: on_this_device(&auth_request.redirect_uri),
        redirect_host: host,
        self_described: client.source.is_self_described(),
        api_access: !client.config.audience.is_empty(),
        more: previous.is_some(),
        scopes,
        email: user.email.clone(),
        consent: state.consent_key.token(session, auth_request),
    })
}

/// `GET P/consent?ar=`: the page, or wherever the sign-in goes instead.
pub async fn page(
    State(state): State<AppState>,
    ctx: RequestCtx,
    session: BrowserSession,
    RawQuery(query): RawQuery,
) -> Result<Response, AppError> {
    let ar = query_param(query.as_deref(), "ar");
    let Some(auth_request) = load_auth_request(&state, &session, ar.as_deref()).await? else {
        return Err(expired(session.issuer));
    };
    match prepare(&state, &session, &auth_request, false).await? {
        Prepared::Ask(asked) => {
            let page = page_of(&state, &session, &auth_request, &asked.client, &asked.user).await?;
            Ok(show(
                &state,
                &ctx,
                &session,
                Some(&auth_request),
                StatusCode::OK,
                Page::Consent(page),
            ))
        }
        Prepared::Elsewhere => {
            Ok(finish(&state, session.issuer, &session, Some(&auth_request)).await)
        }
    }
}

/// The consent form.
#[derive(Debug, Deserialize)]
pub struct ConsentForm {
    #[serde(default)]
    pub ar: Option<String>,
    #[serde(default)]
    pub consent: String,
    #[serde(default)]
    pub decision: String,
}

/// `POST P/consent`: allow (record the grant, issue the code) or deny
/// (`access_denied` at the redirect URI).
pub async fn decide(
    State(state): State<AppState>,
    ctx: RequestCtx,
    session: BrowserSession,
    CsrfForm(form): CsrfForm<ConsentForm>,
) -> Result<Response, AppError> {
    let issuer = session.issuer;
    let Some(auth_request) = load_auth_request(&state, &session, form.ar.as_deref()).await? else {
        return Err(expired(issuer));
    };
    if !state
        .consent_key
        .verify(&session, &auth_request, form.consent.trim())
    {
        tracing::warn!(%issuer, "consent token does not match its auth request");
        return Err(expired(issuer));
    }
    let allow = match form.decision.as_str() {
        "allow" => true,
        "deny" => false,
        _ => {
            return Err(AppError::bad_request(
                "invalid_request",
                "decision must be allow or deny.",
            ));
        }
    };
    // Who decides, now: signed in well enough for this request, and the
    // client still there with this redirect URI.
    let Prepared::Ask(asked) = prepare(&state, &session, &auth_request, true).await? else {
        return Ok(finish(&state, issuer, &session, Some(&auth_request)).await);
    };
    let Asked {
        client,
        user,
        satisfied,
    } = *asked;
    let now = state.now();
    let store = &state.store;
    if !allow {
        let mut tx = store.begin().await?;
        let completed = store
            .mark_auth_request_completed(&mut *tx, issuer, &auth_request.id, session.id(), now)
            .await?;
        if !completed {
            return Err(expired(issuer));
        }
        let audit = Audit::new("consent_denied", now, Some(&ctx))
            .user(&user.id)
            .session(session.id())
            .client(client.id())
            .data(json!({ "scope": auth_request.scope }))
            .into_event();
        store.append_audit_event(&mut *tx, issuer, &audit).await?;
        tx.commit().await.map_err(StoreError::from)?;
        return Ok(see_other(&error_location(
            &state,
            issuer,
            &auth_request.redirect_uri,
            OAuthCode::AccessDenied,
            "The user did not allow access.",
            auth_request.state.as_deref(),
        )));
    }
    let mut tx = store.begin().await?;
    store
        .record_client_grant(
            &mut *tx,
            issuer,
            &NewClientGrant {
                id: GrantId::generate(),
                user_id: user.id.clone(),
                client_id: client.id().to_owned(),
                client_name: client_display_name(&client),
                redirect_host: redirect_host(&auth_request.redirect_uri),
                scope: auth_request.scope.clone(),
            },
            now,
        )
        .await?;
    let audit = Audit::new("consent_given", now, Some(&ctx))
        .user(&user.id)
        .session(session.id())
        .client(client.id())
        .data(json!({
            "scope": auth_request.scope,
            "redirect_host": redirect_host(&auth_request.redirect_uri),
        }))
        .into_event();
    store.append_audit_event(&mut *tx, issuer, &audit).await?;
    tx.commit().await.map_err(StoreError::from)?;
    Ok(
        issue_authorization_code_after_consent(&state, &session, &auth_request, satisfied)
            .await
            .into_response(),
    )
}
