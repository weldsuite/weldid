//! `P/oauth/authorize` (GET, and POST per OIDC Core 3.1.2.1). See
//! ARCHITECTURE.md ("OIDC") and rules 2, 8 and 9.
//!
//! Validation order:
//!
//! 1. the client is known for this issuer and allows the code flow, and the
//!    `redirect_uri` is one it registered (an exact match, a loopback port
//!    aside): otherwise the error **page**, never a redirect (rule 9);
//! 2. everything else is answered at the client's `redirect_uri` with
//!    `error`, `error_description`, `state` and `iss` (RFC 9207), but for a
//!    registered or metadata-document client only once the signed-in
//!    person consented to it for that redirect host, and on the error page
//!    before (RFC 9700 section 4.11.2: anyone owns those URIs): only
//!    `response_type=code` and `response_mode=query`; `request`,
//!    `request_uri` and `registration` aren't supported; PKCE S256 (required
//!    of public clients always and of confidential clients unless
//!    `require_pkce = false`); scopes are those asked for that the client may
//!    have (unknown ones dropped, none left is `invalid_scope`; without
//!    `openid` it is plain OAuth, without an ID token); `prompt`, `max_age`,
//!    `login_hint`, `ui_locales`, `acr_values` and `id_token_hint`.
//!
//! Then the request is stored, bound to the browser's session, and judged
//! with the same requirement as `signin::complete::finish`
//! ([`requirement_for`]): a satisfied session gets its code at once
//! ([`issue_authorization_code`]); `prompt=none` that isn't satisfied gets
//! `login_required` or `interaction_required`; everyone else goes to the
//! sign-in UI (`P/login?ar=`, or `P/signup?ar=` for `prompt=create`).
//!
//! The client is looked up with `registration::resolve_client`: config
//! clients, and on the platform issuer when enabled, registered and
//! metadata-document clients. A client that isn't first-party gets its code
//! only with the person's consent, which `issue_authorization_code` checks
//! (the consent page, or `consent_required` for `prompt=none`).
//!
//! `resource` (RFC 8707, sent by MCP clients): one absolute URI without a
//! fragment, allowed on the platform issuer by `registration.platform.resources`
//! (exact, or under a prefix ending in `/`), for a client whose audience
//! covers the MCP audience; anything else is `invalid_target`, and the staff
//! issuer takes none. The token endpoint checks it again and narrows the
//! access token's `aud` to the MCP audience. The accepted resource is
//! stored with the request: with `registration.platform.tenant_selection_url`
//! set, it makes the code wait for the tenant selection step
//! (`oidc::complete`).

use axum::extract::{FromRequestParts as _, Request, State};
use axum::response::{IntoResponse, Response};
use http::request::Parts;
use time::Duration;
use weldid_core::Issuer;
use weldid_core::assessment::Assessment;
use weldid_core::config::GrantType;
use weldid_core::crypto::is_valid_pkce_challenge;
use weldid_core::ids::AuthRequestId;
use weldid_store::auth_requests::{AuthRequest, NewAuthRequest};

use crate::clients::Client;
use crate::error::{AppError, OAuthCode};
use crate::middleware::accounts::{self, Named};
use crate::middleware::client_ip::ClientIp;
use crate::middleware::session::{
    BrowserSession, OptionalBrowserSession, assess_session, issuer_of,
};
use crate::oidc::complete::{SatisfiedInfo, error_location, issue_authorization_code, see_other};
use crate::oidc::params::{Params, is_form};
use crate::ratelimit::Rule;
use crate::signin::accounts::ACCOUNTS_PATH;
use crate::signin::complete::{LOGIN_PATH, next_step, redirect_to_step, requirement_for};
use crate::state::AppState;
use crate::tokens::verify_id_token_hint;

/// How long a stored authorization request waits for the sign-in.
pub const AUTH_REQUEST_LIFETIME: Duration = Duration::minutes(30);
/// Sign-up page (for `prompt=create`).
pub const SIGNUP_PATH: &str = "/signup";

/// Longest `state` accepted (it is echoed to the client).
const MAX_STATE_LEN: usize = 2048;
/// Longest `nonce` accepted (it is copied into the ID token).
const MAX_NONCE_LEN: usize = 512;
/// Longest `scope`, `login_hint`, `ui_locales`, `acr_values`.
const MAX_SHORT_PARAM_LEN: usize = 1024;

/// `prompt`, parsed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "four independent flags of one space-separated parameter"
)]
struct Prompt {
    none: bool,
    login: bool,
    create: bool,
    consent: bool,
    select_account: bool,
}

impl Prompt {
    /// Space-separated values. Unknown values, and `none` with anything else, are refused.
    fn parse(value: Option<&str>) -> Option<Prompt> {
        let mut prompt = Prompt::default();
        let Some(value) = value else {
            return Some(prompt);
        };
        for item in value.split(' ').filter(|item| !item.is_empty()) {
            match item {
                "none" => prompt.none = true,
                "login" => prompt.login = true,
                "select_account" => prompt.select_account = true,
                "create" => prompt.create = true,
                "consent" => prompt.consent = true,
                _ => return None,
            }
        }
        if prompt.none && (prompt.login || prompt.create || prompt.consent || prompt.select_account)
        {
            return None;
        }
        Some(prompt)
    }

    /// As stored on the auth request (what `requirement_for` reads).
    fn stored(self) -> Option<String> {
        let values: Vec<&str> = [
            (self.none, "none"),
            (self.login, "login"),
            (self.create, "create"),
            (self.consent, "consent"),
            (self.select_account, "select_account"),
        ]
        .into_iter()
        .filter_map(|(on, name)| on.then_some(name))
        .collect();
        (!values.is_empty()).then(|| values.join(" "))
    }
}

/// Why a request is refused.
enum Refusal {
    /// The error page: the client or its redirect URI can't be trusted.
    Page(AppError),
    /// An OAuth error at the client's redirect URI.
    Redirect(OAuthCode, &'static str),
}

impl From<AppError> for Refusal {
    fn from(error: AppError) -> Refusal {
        Refusal::Page(error)
    }
}

/// `GET P/oauth/authorize`.
pub async fn authorize_get(State(state): State<AppState>, request: Request) -> Response {
    let (parts, _) = request.into_parts();
    let params = Params::parse(parts.uri.query().unwrap_or_default().as_bytes());
    authorize(&state, parts, &params).await
}

/// `POST P/oauth/authorize`: the same parameters as a form body.
pub async fn authorize_post(State(state): State<AppState>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    if !is_form(&parts.headers) {
        return AppError::bad_request(
            "invalid_request",
            "The body must be application/x-www-form-urlencoded.",
        )
        .into_response();
    }
    let params = match crate::oidc::params::read_form(&state, &parts.headers, body).await {
        Ok(params) => params,
        Err(error) => return error.into_response(),
    };
    authorize(&state, parts, &params).await
}

async fn authorize(state: &AppState, mut parts: Parts, params: &Params) -> Response {
    let issuer = match issuer_of(&parts) {
        Ok(issuer) => issuer,
        Err(error) => return error.into_response(),
    };
    let ip = parts
        .extensions
        .get::<ClientIp>()
        .copied()
        .unwrap_or(ClientIp(None));
    if let Err(error) = state
        .rate_limit(Rule::AuthorizePerIp, issuer, &ip.key())
        .await
    {
        return error.into_response();
    }

    // 1. Client and redirect URI: an error page when either is wrong.
    let client = match params.get("client_id") {
        Some(id) => {
            match crate::registration::resolve_client(state, issuer, id, Some(&ip.key())).await {
                Ok(client) => client,
                Err(error) => return error.into_response(),
            }
        }
        None => None,
    }
    .filter(|client| client.config.allows_grant(GrantType::AuthorizationCode));
    let Some(client) = client else {
        return AppError::invalid_client_page().into_response();
    };
    let Some(redirect_uri) = params
        .get("redirect_uri")
        .filter(|uri| client.redirect_uri_matches(uri))
    else {
        return AppError::invalid_client_page().into_response();
    };

    // 2. From here on, errors go back to the client, when its redirect URI
    // can be trusted with them.
    let client_state = params
        .get("state")
        .filter(|value| value.len() <= MAX_STATE_LEN);
    match handle(state, issuer, &mut parts, params, &client, redirect_uri).await {
        Ok(response) => response,
        Err(Refusal::Page(error)) => error.into_response(),
        Err(Refusal::Redirect(code, description)) => {
            match may_send_errors_to(state, issuer, &mut parts, &client, redirect_uri).await {
                Ok(true) => {
                    error_redirect(state, issuer, redirect_uri, code, description, client_state)
                }
                Ok(false) => AppError::oauth(code, description).into_response(),
                Err(error) => error.into_response(),
            }
        }
    }
}

/// Whether an OAuth error may be sent to `redirect_uri` without the person
/// having seen anything (RFC 9700 section 4.11.2): always for the
/// operator's clients. A registered or metadata-document client's redirect
/// URIs are anyone's, so only once the session's user consented to that
/// client for that redirect host; otherwise the error page, or
/// `/oauth/authorize` would send anyone's visitors anywhere from WeldID's
/// own origin.
async fn may_send_errors_to(
    state: &AppState,
    issuer: Issuer,
    parts: &mut Parts,
    client: &Client,
    redirect_uri: &str,
) -> Result<bool, AppError> {
    if !client.source.is_self_described() {
        return Ok(true);
    }
    let OptionalBrowserSession(session) =
        OptionalBrowserSession::from_request_parts(parts, state).await?;
    let session = session.filter(BrowserSession::is_signed_in);
    let Some(user_id) = session.as_ref().and_then(BrowserSession::user_id) else {
        return Ok(false);
    };
    crate::signin::consent::consented_to_redirect(state, issuer, client, user_id, redirect_uri)
        .await
}

/// A 303 to the client's redirect URI with an OAuth error.
fn error_redirect(
    state: &AppState,
    issuer: Issuer,
    redirect_uri: &str,
    code: OAuthCode,
    description: &str,
    client_state: Option<&str>,
) -> Response {
    see_other(&error_location(
        state,
        issuer,
        redirect_uri,
        code,
        description,
        client_state,
    ))
}

/// A parameter of at most `max` bytes (a longer one is refused).
fn bounded<'p>(params: &'p Params, name: &str, max: usize) -> Result<Option<&'p str>, Refusal> {
    match params.get(name) {
        Some(value) if value.len() > max => Err(Refusal::Redirect(
            OAuthCode::InvalidRequest,
            "A parameter is too long.",
        )),
        value => Ok(value),
    }
}

/// The validated request, ready to be stored.
struct Validated {
    scope: String,
    nonce: Option<String>,
    code_challenge: String,
    prompt: Prompt,
    max_age: Option<i32>,
    login_hint: Option<String>,
    ui_locales: Option<String>,
    acr_values: Option<String>,
    /// `sub` of a valid `id_token_hint`.
    hint_sub: Option<String>,
    /// RFC 8707, checked.
    resource: Option<String>,
}

/// The PKCE challenge: S256 only, well-formed; required of public clients
/// and of confidential ones unless `require_pkce = false` (then empty).
fn pkce_challenge(params: &Params, client: &Client) -> Result<String, Refusal> {
    let refuse = |description| Err(Refusal::Redirect(OAuthCode::InvalidRequest, description));
    match (
        params.get("code_challenge"),
        params.get("code_challenge_method"),
    ) {
        (Some(challenge), Some("S256")) if is_valid_pkce_challenge(challenge) => {
            Ok(challenge.to_owned())
        }
        (Some(_), Some("S256")) => refuse("code_challenge is not a valid S256 challenge."),
        (Some(_), _) | (None, Some(_)) => refuse("code_challenge_method must be S256."),
        (None, None) if client.config.is_public() || client.config.require_pkce => {
            refuse("PKCE (code_challenge, S256) is required.")
        }
        (None, None) => Ok(String::new()),
    }
}

async fn validate(
    state: &AppState,
    issuer: Issuer,
    params: &Params,
    client: &Client,
) -> Result<Validated, Refusal> {
    use OAuthCode::{
        InvalidRequest, InvalidScope, RegistrationNotSupported, RequestNotSupported,
        RequestUriNotSupported, UnsupportedResponseType,
    };
    let refuse = |code, description| Err(Refusal::Redirect(code, description));
    if !params.duplicated().is_empty() {
        return refuse(InvalidRequest, "A parameter was sent more than once.");
    }
    bounded(params, "state", MAX_STATE_LEN)?;
    if params.has("request") {
        return refuse(RequestNotSupported, "Request objects are not supported.");
    }
    if params.has("request_uri") {
        return refuse(RequestUriNotSupported, "request_uri is not supported.");
    }
    if params.has("registration") {
        return refuse(
            RegistrationNotSupported,
            "The registration parameter is not supported.",
        );
    }
    match params.get("response_type") {
        None => return refuse(InvalidRequest, "response_type is required."),
        Some("code") => {}
        Some(_) => {
            return refuse(
                UnsupportedResponseType,
                "Only response_type=code is supported.",
            );
        }
    }
    if params
        .get("response_mode")
        .is_some_and(|mode| mode != "query")
    {
        return refuse(InvalidRequest, "Only response_mode=query is supported.");
    }

    // Scopes: what was asked for and the client may have, in the order
    // asked, once each.
    let requested = bounded(params, "scope", MAX_SHORT_PARAM_LEN)?;
    let mut granted: Vec<&str> = Vec::new();
    for scope in requested.unwrap_or_default().split(' ') {
        if !scope.is_empty() && client.config.allows_scope(scope) && !granted.contains(&scope) {
            granted.push(scope);
        }
    }
    if granted.is_empty() {
        return refuse(InvalidScope, "None of the requested scopes is allowed.");
    }
    let code_challenge = pkce_challenge(params, client)?;
    let resource = params.get("resource");
    if let Some(resource) = resource {
        crate::oidc::resource::check(state, issuer, client, resource)
            .map_err(|description| Refusal::Redirect(OAuthCode::InvalidTarget, description))?;
    }

    let nonce = bounded(params, "nonce", MAX_NONCE_LEN)?.map(str::to_owned);
    let Some(prompt) = Prompt::parse(params.get("prompt")) else {
        return refuse(InvalidRequest, "prompt has an unsupported value.");
    };
    let max_age = match params.get("max_age") {
        None => None,
        Some(value) => match value
            .parse::<u32>()
            .ok()
            .and_then(|v| i32::try_from(v).ok())
        {
            Some(seconds) if value.bytes().all(|b| b.is_ascii_digit()) => Some(seconds),
            _ => return refuse(InvalidRequest, "max_age must be a number of seconds."),
        },
    };
    let login_hint = bounded(params, "login_hint", MAX_SHORT_PARAM_LEN)?.map(str::to_owned);
    let ui_locales = bounded(params, "ui_locales", MAX_SHORT_PARAM_LEN)?.map(str::to_owned);
    let acr_values = bounded(params, "acr_values", MAX_SHORT_PARAM_LEN)?.map(str::to_owned);
    let hint_sub = match params.get("id_token_hint") {
        None => None,
        Some(hint) => match verify_id_token_hint(state, issuer, hint).await {
            Ok(hint) => Some(hint.sub),
            Err(crate::tokens::TokenError::Internal(error)) => {
                return Err(Refusal::Page(AppError::from(error)));
            }
            Err(crate::tokens::TokenError::Invalid(_)) => {
                return refuse(InvalidRequest, "id_token_hint is not valid.");
            }
        },
    };
    Ok(Validated {
        scope: granted.join(" "),
        nonce,
        code_challenge,
        prompt,
        max_age,
        login_hint,
        ui_locales,
        acr_values,
        hint_sub,
        resource: resource.map(str::to_owned),
    })
}

async fn handle(
    state: &AppState,
    issuer: Issuer,
    parts: &mut Parts,
    params: &Params,
    client: &Client,
    redirect_uri: &str,
) -> Result<Response, Refusal> {
    let request = validate(state, issuer, params, client).await?;
    let mut prompt = request.prompt;
    // One account per browser on the staff issuer: choosing one means
    // signing in again.
    if prompt.select_account && issuer.accounts_cookie().is_none() {
        prompt.login = true;
    }

    // A request that names one of the accounts of this browser is for that
    // one, not for the one used last.
    let named = Named {
        user_id: request.hint_sub.as_deref(),
        email: request.login_hint.as_deref(),
    };
    let names_account = named.user_id.is_some() || named.email.is_some();

    // prompt=none never creates a session: a browser without one, and not
    // signed in to the account named, simply isn't signed in.
    let session = if prompt.none {
        let OptionalBrowserSession(session) =
            OptionalBrowserSession::from_request_parts(parts, state).await?;
        let session = match session {
            Some(session) => Some(accounts::use_named(state, session, named).await?),
            None => accounts::open_named(state, parts, named).await?,
        };
        let Some(session) = session.filter(BrowserSession::is_signed_in) else {
            return Err(Refusal::Redirect(
                OAuthCode::LoginRequired,
                "The user is not signed in.",
            ));
        };
        session
    } else {
        let session = BrowserSession::from_request_parts(parts, state).await?;
        accounts::use_named(state, session, named).await?
    };

    let now = state.now();
    let auth_request = state
        .store
        .create_auth_request(
            state.store.pool(),
            issuer,
            &NewAuthRequest {
                id: AuthRequestId::generate(),
                session_id: session.id().clone(),
                client_id: client.id().to_owned(),
                redirect_uri: redirect_uri.to_owned(),
                scope: request.scope,
                state: params.get("state").map(str::to_owned),
                nonce: request.nonce,
                code_challenge: request.code_challenge,
                prompt: prompt.stored(),
                max_age: request.max_age,
                login_hint: request.login_hint,
                ui_locales: request.ui_locales,
                acr_values: request.acr_values,
                resource: request.resource,
                expires_at: now + AUTH_REQUEST_LIFETIME,
            },
            now,
        )
        .await
        .map_err(AppError::from)?;

    // prompt=create: the sign-up page (sign-in when sign-up is closed).
    if prompt.create {
        let path = if state.policy(issuer).self_registration {
            SIGNUP_PATH
        } else {
            LOGIN_PATH
        };
        return Ok(redirect_to_step(issuer, path, Some(&auth_request.id)));
    }
    // Choose an account: asked for, or signed out of the one in use while
    // others are still signed in. `prompt=login` goes on to sign in.
    let choose = prompt.select_account || (!session.is_signed_in() && !names_account);
    if choose
        && !prompt.none
        && !prompt.login
        && (session.is_signed_in() || session.has_others())
        && !accounts::list(state, &session).await?.is_empty()
    {
        return Ok(redirect_to_step(
            issuer,
            ACCOUNTS_PATH,
            Some(&auth_request.id),
        ));
    }
    decide(
        state,
        issuer,
        &session,
        &auth_request,
        prompt,
        request.hint_sub.as_deref(),
    )
    .await
}

/// Judges the stored request with the same requirement as
/// `signin::complete::finish`: the code, a `prompt=none` error, or the next
/// sign-in step.
async fn decide(
    state: &AppState,
    issuer: Issuer,
    session: &BrowserSession,
    auth_request: &AuthRequest,
    prompt: Prompt,
    hint_sub: Option<&str>,
) -> Result<Response, Refusal> {
    // The session's user, as stored now, unless the hint names another one.
    let user = match session.user_id() {
        Some(user_id) => state
            .store
            .find_user_by_id(issuer, user_id)
            .await
            .map_err(AppError::from)?
            .filter(|user| hint_sub.is_none_or(|sub| sub == user.id.as_str())),
        None => None,
    };
    let assessment = match &user {
        Some(user) => Some(
            assess_session(
                state,
                issuer,
                &session.row,
                user,
                &requirement_for(auth_request),
            )
            .await?,
        ),
        None => None,
    };
    match (assessment, user) {
        (
            Some(Assessment::Satisfied {
                amr,
                acr,
                auth_time,
            }),
            Some(user),
        ) => {
            let satisfied = SatisfiedInfo {
                user_id: user.id,
                auth_time,
                amr,
                acr,
            };
            Ok(issue_authorization_code(state, session, auth_request, satisfied).await)
        }
        (assessment, _) if prompt.none => {
            let (code, description) = match assessment {
                Some(
                    Assessment::NeedEmailVerification
                    | Assessment::NeedSecondFactor { .. }
                    | Assessment::NeedEnrollment,
                ) => (
                    OAuthCode::InteractionRequired,
                    "The user must complete a sign-in step.",
                ),
                _ => (OAuthCode::LoginRequired, "The user must sign in."),
            };
            Err(Refusal::Redirect(code, description))
        }
        (
            Some(
                step @ (Assessment::NeedEmailVerification
                | Assessment::NeedSecondFactor { .. }
                | Assessment::NeedEnrollment),
            ),
            _,
        ) => Ok(next_step(issuer, &step, Some(&auth_request.id))),
        _ => Ok(redirect_to_step(issuer, LOGIN_PATH, Some(&auth_request.id))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompt_values() {
        assert_eq!(Prompt::parse(None), Some(Prompt::default()));
        let login = Prompt::parse(Some("login consent")).unwrap();
        assert!(login.login && login.consent && !login.none);
        assert_eq!(login.stored().as_deref(), Some("login consent"));
        let select = Prompt::parse(Some("select_account")).unwrap();
        assert!(select.select_account && !select.login);
        assert_eq!(select.stored().as_deref(), Some("select_account"));
        assert_eq!(Prompt::parse(Some("none select_account")), None);
        assert!(Prompt::parse(Some("none")).unwrap().none);
        assert_eq!(Prompt::parse(Some("none login")), None);
        assert_eq!(Prompt::parse(Some("none create")), None);
        assert_eq!(Prompt::parse(Some("login bogus")), None);
        assert_eq!(Prompt::default().stored(), None);
    }
}
