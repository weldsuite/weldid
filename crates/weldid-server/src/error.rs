//! [`AppError`]: every failure a handler returns, and its three renderings.
//! See ARCHITECTURE.md ("Server internals") and rule 19 in docs/rules.md.
//!
//! - **HTML** (browser routes): `AppError` implements `IntoResponse`. The
//!   response carries a [`PendingErrorPage`] extension, which the
//!   `render_error_pages` middleware turns into the error page in the
//!   request's language, with the request's CSP nonce.
//! - **OAuth JSON** (token, revoke): return [`OAuthError`]. `{ "error",
//!   "error_description" }` with the RFC 6749 status, `Cache-Control:
//!   no-store`, and `WWW-Authenticate: Basic` for a failed Basic login.
//! - **Bearer** (userinfo): return [`BearerError`]. RFC 6750: `401` with
//!   `WWW-Authenticate: Bearer error="invalid_token"`, `403` for
//!   `insufficient_scope`.
//! - **WeldSuite JSON** (admin API): return [`AdminError`]. `{ "error": {
//!   "code", "message" } }`.
//!
//! An error never carries the text of an underlying error (database, I/O,
//! parser): codes and messages are `&'static str`. Internal failures are
//! logged with an error id (`err_…`), and only the id is shown.

use std::fmt::Display;

use axum::Json;
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use http::header::{CACHE_CONTROL, HeaderValue, PRAGMA, RETRY_AFTER, WWW_AUTHENTICATE};
use serde_json::json;
use weldid_store::StoreError;
use weldid_ui::ErrorAction;

/// Which error page the browser gets (the `error.*` messages of the UI).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorPageKind {
    BadRequest,
    /// A flow, auth request or form token that is no longer valid.
    Expired,
    Forbidden,
    /// Unknown client or redirect URI at the authorize endpoint: an error
    /// page, never a redirect (rule 9).
    InvalidClient,
    NotFound,
    RateLimited,
    Server,
    SignupDisabled,
    /// An SSO callback that was refused (any reason: the page never says
    /// which).
    SsoFailed,
    /// The person stopped at their organisation's identity provider.
    SsoCancelled,
    /// The address must sign in through its organisation (enforced SSO).
    SsoRequired,
}

impl ErrorPageKind {
    /// `(title, message)` message keys.
    pub fn keys(self) -> (&'static str, &'static str) {
        match self {
            ErrorPageKind::BadRequest => ("error.bad_request.title", "error.bad_request.message"),
            ErrorPageKind::Expired => ("error.expired.title", "error.expired.message"),
            ErrorPageKind::Forbidden => ("error.forbidden.title", "error.forbidden.message"),
            ErrorPageKind::InvalidClient => {
                ("error.invalid_client.title", "error.invalid_client.message")
            }
            ErrorPageKind::NotFound => ("error.not_found.title", "error.not_found.message"),
            ErrorPageKind::RateLimited => {
                ("error.rate_limited.title", "error.rate_limited.message")
            }
            ErrorPageKind::Server => ("error.server.title", "error.server.message"),
            ErrorPageKind::SignupDisabled => (
                "error.signup_disabled.title",
                "error.signup_disabled.message",
            ),
            ErrorPageKind::SsoFailed => ("error.sso_failed.title", "error.sso_failed.message"),
            ErrorPageKind::SsoCancelled => {
                ("error.sso_cancelled.title", "error.sso_cancelled.message")
            }
            ErrorPageKind::SsoRequired => {
                ("error.sso_required.title", "error.sso_required.message")
            }
        }
    }
}

/// RFC 6749 / 6750 / 7009 error codes (and the OIDC ones the authorize
/// endpoint redirects with).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OAuthCode {
    InvalidRequest,
    InvalidClient,
    InvalidGrant,
    UnauthorizedClient,
    UnsupportedGrantType,
    UnsupportedResponseType,
    UnsupportedTokenType,
    InvalidScope,
    AccessDenied,
    InvalidToken,
    InsufficientScope,
    LoginRequired,
    InteractionRequired,
    ConsentRequired,
    /// OIDC Core 3.1.2.6: `request`, `request_uri` and `registration`
    /// aren't supported.
    RequestNotSupported,
    RequestUriNotSupported,
    RegistrationNotSupported,
    /// RFC 8707: `resource` names nothing this issuer issues tokens for.
    InvalidTarget,
    /// RFC 7591 section 3.2.2 (`P/register`).
    InvalidRedirectUri,
    InvalidClientMetadata,
    InvalidSoftwareStatement,
    ServerError,
    TemporarilyUnavailable,
}

impl OAuthCode {
    pub fn as_str(self) -> &'static str {
        match self {
            OAuthCode::InvalidRequest => "invalid_request",
            OAuthCode::InvalidClient => "invalid_client",
            OAuthCode::InvalidGrant => "invalid_grant",
            OAuthCode::UnauthorizedClient => "unauthorized_client",
            OAuthCode::UnsupportedGrantType => "unsupported_grant_type",
            OAuthCode::UnsupportedResponseType => "unsupported_response_type",
            OAuthCode::UnsupportedTokenType => "unsupported_token_type",
            OAuthCode::InvalidScope => "invalid_scope",
            OAuthCode::AccessDenied => "access_denied",
            OAuthCode::InvalidToken => "invalid_token",
            OAuthCode::InsufficientScope => "insufficient_scope",
            OAuthCode::LoginRequired => "login_required",
            OAuthCode::InteractionRequired => "interaction_required",
            OAuthCode::ConsentRequired => "consent_required",
            OAuthCode::RequestNotSupported => "request_not_supported",
            OAuthCode::RequestUriNotSupported => "request_uri_not_supported",
            OAuthCode::RegistrationNotSupported => "registration_not_supported",
            OAuthCode::InvalidTarget => "invalid_target",
            OAuthCode::InvalidRedirectUri => "invalid_redirect_uri",
            OAuthCode::InvalidClientMetadata => "invalid_client_metadata",
            OAuthCode::InvalidSoftwareStatement => "invalid_software_statement",
            OAuthCode::ServerError => "server_error",
            OAuthCode::TemporarilyUnavailable => "temporarily_unavailable",
        }
    }

    /// The status an OAuth JSON response uses for this code.
    fn status(self) -> StatusCode {
        match self {
            OAuthCode::InvalidClient | OAuthCode::InvalidToken => StatusCode::UNAUTHORIZED,
            OAuthCode::InsufficientScope | OAuthCode::AccessDenied => StatusCode::FORBIDDEN,
            OAuthCode::ServerError => StatusCode::INTERNAL_SERVER_ERROR,
            OAuthCode::TemporarilyUnavailable => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::BAD_REQUEST,
        }
    }
}

/// The error of a handler. Build it with the constructors; render it by
/// returning it (HTML) or wrapped in [`OAuthError`], [`BearerError`] or
/// [`AdminError`].
#[derive(Debug, Clone)]
pub struct AppError(Box<ErrorInner>);

#[derive(Debug, Clone)]
struct ErrorInner {
    status: StatusCode,
    /// Machine code: the admin API's `error.code`; the OAuth `error` unless
    /// [`AppError::oauth`] set one.
    code: &'static str,
    /// Fixed English text: the admin API's `message`, the OAuth
    /// `error_description`.
    message: &'static str,
    page: ErrorPageKind,
    action: Option<ErrorAction>,
    oauth: Option<OAuthCode>,
    retry_after_secs: Option<u64>,
    basic_challenge: bool,
    error_id: Option<String>,
}

impl AppError {
    fn new(
        status: StatusCode,
        code: &'static str,
        message: &'static str,
        page: ErrorPageKind,
    ) -> AppError {
        AppError(Box::new(ErrorInner {
            status,
            code,
            message,
            page,
            action: None,
            oauth: None,
            retry_after_secs: None,
            basic_challenge: false,
            error_id: None,
        }))
    }

    /// 400: a malformed request or one that names something unusable.
    pub fn bad_request(code: &'static str, message: &'static str) -> AppError {
        AppError::new(
            StatusCode::BAD_REQUEST,
            code,
            message,
            ErrorPageKind::BadRequest,
        )
    }

    /// 400 "This page has expired": a flow, auth request, session or form
    /// token that is no longer valid. Links back to sign-in.
    pub fn expired() -> AppError {
        AppError::new(
            StatusCode::BAD_REQUEST,
            "expired",
            "The request is no longer valid.",
            ErrorPageKind::Expired,
        )
    }

    /// 400 "This app can't sign you in": unknown client or a redirect URI
    /// it didn't register. Never a redirect.
    pub fn invalid_client_page() -> AppError {
        AppError::new(
            StatusCode::BAD_REQUEST,
            "invalid_client",
            "Unknown client or redirect URI.",
            ErrorPageKind::InvalidClient,
        )
        .with_oauth(OAuthCode::InvalidClient)
    }

    /// 401: no or bad credentials (admin bearer tokens).
    pub fn unauthorized(code: &'static str, message: &'static str) -> AppError {
        AppError::new(
            StatusCode::UNAUTHORIZED,
            code,
            message,
            ErrorPageKind::Forbidden,
        )
    }

    /// 401 for a bearer endpoint called without a token: the challenge
    /// carries no error code (RFC 6750 section 3.1).
    pub fn missing_bearer_token() -> AppError {
        AppError::new(
            StatusCode::UNAUTHORIZED,
            "missing_token",
            "A bearer token is required.",
            ErrorPageKind::Forbidden,
        )
        .with_oauth(OAuthCode::InvalidToken)
    }

    /// 403.
    pub fn forbidden(code: &'static str, message: &'static str) -> AppError {
        AppError::new(
            StatusCode::FORBIDDEN,
            code,
            message,
            ErrorPageKind::Forbidden,
        )
    }

    /// 403 for a form whose CSRF token or `Origin` is wrong: shown as an
    /// expired page (the usual cause is a page left open past its session).
    pub fn csrf() -> AppError {
        AppError::new(
            StatusCode::FORBIDDEN,
            "csrf",
            "The form token is missing or wrong.",
            ErrorPageKind::Expired,
        )
    }

    /// 403 "Sign-up is closed" (rule 2: checked by the handler that does the
    /// work).
    pub fn signup_disabled() -> AppError {
        AppError::new(
            StatusCode::FORBIDDEN,
            "signup_disabled",
            "Self-registration is off.",
            ErrorPageKind::SignupDisabled,
        )
    }

    /// 400 "Single sign-on didn't work": a refused SSO callback. The page
    /// never says why (the reason is in the audit trail); its button starts
    /// over at `P/login`.
    pub fn sso_failed(issuer: weldid_core::Issuer) -> AppError {
        AppError::new(
            StatusCode::BAD_REQUEST,
            "sso_failed",
            "The single sign-on could not be completed.",
            ErrorPageKind::SsoFailed,
        )
        .with_action(
            format!("{}/login", issuer.path_prefix()),
            "action.try_again",
        )
    }

    /// 400 "Single sign-on was cancelled": the IdP answered with an error.
    pub fn sso_cancelled(issuer: weldid_core::Issuer) -> AppError {
        AppError::new(
            StatusCode::BAD_REQUEST,
            "sso_cancelled",
            "The single sign-on was cancelled.",
            ErrorPageKind::SsoCancelled,
        )
        .with_action(
            format!("{}/login", issuer.path_prefix()),
            "action.try_again",
        )
    }

    /// 403 "Sign in through your organization": a first factor other than
    /// SSO for an address whose connection enforces SSO (rule 2: checked
    /// where the session is bound).
    pub fn sso_required(issuer: weldid_core::Issuer) -> AppError {
        AppError::new(
            StatusCode::FORBIDDEN,
            "sso_required",
            "This address signs in through its organization's identity provider.",
            ErrorPageKind::SsoRequired,
        )
        .with_action(
            format!("{}/login", issuer.path_prefix()),
            "action.go_to_sign_in",
        )
    }

    /// 404.
    pub fn not_found() -> AppError {
        AppError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "Not found.",
            ErrorPageKind::NotFound,
        )
    }

    /// 413: a body over the limit.
    pub fn payload_too_large() -> AppError {
        AppError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            "The request body is too large.",
            ErrorPageKind::BadRequest,
        )
        .with_oauth(OAuthCode::InvalidRequest)
    }

    /// 429 with `Retry-After` when known.
    pub fn rate_limited(retry_after_secs: Option<u64>) -> AppError {
        let mut error = AppError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Too many requests. Try again later.",
            ErrorPageKind::RateLimited,
        );
        error.0.retry_after_secs = retry_after_secs;
        error
    }

    /// 503: a service WeldID needs for this page can't answer now.
    pub fn unavailable() -> AppError {
        AppError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            "This can't be done right now. Try again in a moment.",
            ErrorPageKind::Server,
        )
    }

    /// 501: a route whose handler isn't built yet.
    pub fn not_implemented() -> AppError {
        AppError::new(
            StatusCode::NOT_IMPLEMENTED,
            "not_implemented",
            "Not implemented yet.",
            ErrorPageKind::Server,
        )
        .with_oauth(OAuthCode::ServerError)
    }

    /// An OAuth error with its RFC status. `description` is fixed text.
    pub fn oauth(code: OAuthCode, description: &'static str) -> AppError {
        let page = match code {
            OAuthCode::ServerError => ErrorPageKind::Server,
            OAuthCode::AccessDenied | OAuthCode::InsufficientScope => ErrorPageKind::Forbidden,
            OAuthCode::InvalidClient => ErrorPageKind::InvalidClient,
            _ => ErrorPageKind::BadRequest,
        };
        AppError::new(code.status(), code.as_str(), description, page).with_oauth(code)
    }

    /// An internal failure (status 500). Logs `source` with a fresh error
    /// id; the response shows only the id. `source` must not carry secrets
    /// (store, crypto, UI and mail errors never do).
    pub fn internal(source: &dyn Display) -> AppError {
        let error_id = weldid_core::ids::generate("err");
        tracing::error!(error_id = %error_id, error = %source, "internal error");
        let mut error = AppError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "Internal error.",
            ErrorPageKind::Server,
        )
        .with_oauth(OAuthCode::ServerError);
        error.0.error_id = Some(error_id);
        error
    }

    /// Sets the OAuth code the JSON renderings use.
    #[must_use]
    pub fn with_oauth(mut self, code: OAuthCode) -> AppError {
        self.0.oauth = Some(code);
        self
    }

    /// A link button on the error page: `href` must be a local path; the
    /// label a message key (`action.go_to_sign_in`, …).
    #[must_use]
    pub fn with_action(mut self, href: impl Into<String>, label: &'static str) -> AppError {
        self.0.action = Some(ErrorAction {
            href: href.into(),
            label: label.to_owned(),
        });
        self
    }

    /// Adds `WWW-Authenticate: Basic` to the OAuth rendering (a client that
    /// tried `client_secret_basic` and failed, RFC 6749 section 5.2).
    #[must_use]
    pub fn with_basic_challenge(mut self) -> AppError {
        self.0.basic_challenge = true;
        self
    }

    pub fn status(&self) -> StatusCode {
        self.0.status
    }

    pub fn code(&self) -> &'static str {
        self.0.code
    }

    pub fn message(&self) -> &'static str {
        self.0.message
    }

    pub fn page(&self) -> ErrorPageKind {
        self.0.page
    }

    /// The `err_…` id of an internal error, as logged.
    pub fn error_id(&self) -> Option<&str> {
        self.0.error_id.as_deref()
    }

    /// The OAuth code of this error: the one set explicitly, else one that
    /// fits its status.
    pub fn oauth_code(&self) -> OAuthCode {
        self.0.oauth.unwrap_or(match self.0.status {
            StatusCode::UNAUTHORIZED => OAuthCode::InvalidClient,
            StatusCode::FORBIDDEN => OAuthCode::AccessDenied,
            StatusCode::TOO_MANY_REQUESTS => OAuthCode::TemporarilyUnavailable,
            status if status.is_server_error() => OAuthCode::ServerError,
            _ => OAuthCode::InvalidRequest,
        })
    }

    fn retry_after(&self, response: &mut Response) {
        if let Some(seconds) = self.0.retry_after_secs {
            response
                .headers_mut()
                .insert(RETRY_AFTER, HeaderValue::from(seconds.max(1)));
        }
    }

    /// The OAuth JSON body (token, revoke): `{error, error_description}`.
    pub fn into_oauth_response(self) -> Response {
        let code = self.oauth_code();
        // The status the error was built with (429 and 501 keep theirs).
        let status = self.0.status;
        let description = match &self.0.error_id {
            Some(id) => format!("{} Reference: {id}", self.0.message),
            None => self.0.message.to_owned(),
        };
        let mut response = (
            status,
            Json(json!({ "error": code.as_str(), "error_description": description })),
        )
            .into_response();
        no_store(&mut response);
        self.retry_after(&mut response);
        if self.0.basic_challenge && status == StatusCode::UNAUTHORIZED {
            response.headers_mut().insert(
                WWW_AUTHENTICATE,
                HeaderValue::from_static("Basic realm=\"weldid\", charset=\"UTF-8\""),
            );
        }
        response
    }

    /// The bearer rendering (userinfo, RFC 6750 section 3): 401
    /// `invalid_token` (or no error attribute when no token was sent), 403
    /// `insufficient_scope`, else the OAuth JSON.
    pub fn into_bearer_response(self) -> Response {
        let code = self.oauth_code();
        let challenge = match (code, self.0.code) {
            (_, "missing_token") => Some("Bearer realm=\"weldid\"".to_owned()),
            (OAuthCode::InvalidToken | OAuthCode::InsufficientScope, _) => Some(format!(
                "Bearer realm=\"weldid\", error=\"{}\", error_description=\"{}\"",
                code.as_str(),
                self.0.message.replace(['"', '\\'], "")
            )),
            _ => None,
        };
        let mut response = self.into_oauth_response();
        if let Some(challenge) = challenge.and_then(|c| HeaderValue::from_str(&c).ok()) {
            response.headers_mut().insert(WWW_AUTHENTICATE, challenge);
        }
        response
    }

    /// The admin API body: `{ "error": { "code", "message" } }`.
    pub fn into_admin_response(self) -> Response {
        let message = match &self.0.error_id {
            Some(id) => format!("{} Reference: {id}", self.0.message),
            None => self.0.message.to_owned(),
        };
        let mut response = (
            self.0.status,
            Json(json!({ "error": { "code": self.0.code, "message": message } })),
        )
            .into_response();
        no_store(&mut response);
        self.retry_after(&mut response);
        if self.0.status == StatusCode::UNAUTHORIZED {
            response.headers_mut().insert(
                WWW_AUTHENTICATE,
                HeaderValue::from_static("Bearer realm=\"weldid-admin\""),
            );
        }
        response
    }
}

fn no_store(response: &mut Response) {
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(PRAGMA, HeaderValue::from_static("no-cache"));
}

/// What the `render_error_pages` middleware needs to render the HTML error
/// page of an [`AppError`]. Attached to the response as an extension.
#[derive(Debug, Clone)]
pub struct PendingErrorPage {
    pub kind: ErrorPageKind,
    pub action: Option<ErrorAction>,
    pub error_id: Option<String>,
}

impl IntoResponse for AppError {
    /// The HTML rendering. Without the `render_error_pages` middleware
    /// (only outside the public app) the body stays a short plain text.
    fn into_response(self) -> Response {
        let mut response = (
            self.0.status,
            [(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            self.0
                .status
                .canonical_reason()
                .unwrap_or("Error")
                .to_owned(),
        )
            .into_response();
        no_store(&mut response);
        self.retry_after(&mut response);
        response.extensions_mut().insert(PendingErrorPage {
            kind: self.0.page,
            action: self.0.action,
            error_id: self.0.error_id,
        });
        response
    }
}

impl From<StoreError> for AppError {
    fn from(error: StoreError) -> AppError {
        AppError::internal(&error)
    }
}

impl From<weldid_core::Error> for AppError {
    fn from(error: weldid_core::Error) -> AppError {
        AppError::internal(&error)
    }
}

impl From<weldid_ui::Error> for AppError {
    fn from(error: weldid_ui::Error) -> AppError {
        AppError::internal(&error)
    }
}

impl From<weldid_mail::Error> for AppError {
    fn from(error: weldid_mail::Error) -> AppError {
        AppError::internal(&error)
    }
}

impl From<crate::keys::KeyError> for AppError {
    fn from(error: crate::keys::KeyError) -> AppError {
        AppError::internal(&error)
    }
}

macro_rules! rendering {
    ($(#[$doc:meta])* $name:ident, $render:ident) => {
        $(#[$doc])*
        #[derive(Debug, Clone)]
        pub struct $name(pub AppError);

        impl IntoResponse for $name {
            fn into_response(self) -> Response {
                self.0.$render()
            }
        }

        impl From<AppError> for $name {
            fn from(error: AppError) -> $name {
                $name(error)
            }
        }

        rendering!(@from $name, StoreError, weldid_core::Error, weldid_ui::Error,
            weldid_mail::Error, crate::keys::KeyError);
    };
    (@from $name:ident, $($source:ty),*) => {$(
        impl From<$source> for $name {
            fn from(error: $source) -> $name {
                $name(AppError::from(error))
            }
        }
    )*};
}

rendering!(
    /// An [`AppError`] rendered as OAuth JSON (token and revoke endpoints).
    OAuthError,
    into_oauth_response
);
rendering!(
    /// An [`AppError`] rendered for a bearer-token endpoint (userinfo).
    BearerError,
    into_bearer_response
);
rendering!(
    /// An [`AppError`] rendered as WeldSuite JSON (admin API).
    AdminError,
    into_admin_response
);
