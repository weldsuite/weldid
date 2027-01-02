//! Rendering pages: [`RequestCtx`] (what every page needs from the request),
//! [`render_page`], the error-page middleware, the hashed static files and
//! the dev-only previews.

use std::net::IpAddr;

use axum::extract::{FromRequestParts, Path, Request, State};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Response};
use http::StatusCode;
use http::header::{CACHE_CONTROL, CONTENT_TYPE, HeaderValue};
use http::request::Parts;
use weldid_core::Issuer;
use weldid_core::locale::Locale;
use weldid_store::auth_requests::AuthRequest;
use weldid_ui::{Common, ErrorPage, Page};

use crate::error::{AppError, PendingErrorPage};
use crate::middleware::FullPath;
use crate::middleware::client_ip::ClientIp;
use crate::middleware::headers::{CspNonce, FormActionSources, form_action_source};
use crate::middleware::locale::{LocaleSource, RequestLocale};
use crate::middleware::session::{BrowserSession, issuer_of};
use crate::state::AppState;

/// What a page needs from the request: the issuer of the route, the CSP
/// nonce, the language, the path (language links), and who is asking (the
/// audit trail).
#[derive(Debug, Clone)]
pub struct RequestCtx {
    pub issuer: Issuer,
    pub nonce: String,
    pub locale: RequestLocale,
    /// Path and query as the browser sent them.
    pub path_and_query: String,
    pub ip: Option<IpAddr>,
    pub user_agent: Option<String>,
}

impl RequestCtx {
    /// The page language, taking an auth request's `ui_locales` when the
    /// person didn't choose one.
    #[must_use]
    pub fn with_auth_request_locale(mut self, auth_request: &AuthRequest) -> RequestCtx {
        if !self.locale.is_explicit()
            && let Some(locale) = auth_request
                .ui_locales
                .as_deref()
                .and_then(Locale::negotiate)
        {
            self.locale = RequestLocale {
                locale,
                source: LocaleSource::UiLocales,
            };
        }
        self
    }
}

fn nonce_of(parts: &Parts) -> String {
    parts
        .extensions
        .get::<CspNonce>()
        .map(|nonce| nonce.0.clone())
        .unwrap_or_default()
}

fn locale_of(parts: &Parts) -> RequestLocale {
    parts
        .extensions
        .get::<RequestLocale>()
        .copied()
        .unwrap_or(RequestLocale {
            locale: Locale::En,
            source: LocaleSource::Default,
        })
}

impl<S: Send + Sync> FromRequestParts<S> for RequestCtx {
    type Rejection = AppError;

    fn from_request_parts(
        parts: &mut Parts,
        _: &S,
    ) -> impl Future<Output = Result<Self, AppError>> + Send {
        std::future::ready(RequestCtx::from_parts(parts))
    }
}

impl RequestCtx {
    fn from_parts(parts: &Parts) -> Result<RequestCtx, AppError> {
        Ok(RequestCtx {
            issuer: issuer_of(parts)?,
            nonce: nonce_of(parts),
            locale: locale_of(parts),
            path_and_query: parts
                .extensions
                .get::<FullPath>()
                .map_or_else(|| parts.uri.path().to_owned(), |path| path.0.clone()),
            ip: parts.extensions.get::<ClientIp>().and_then(|ip| ip.0),
            user_agent: parts
                .headers
                .get(http::header::USER_AGENT)
                .and_then(|value| value.to_str().ok())
                .map(|value| value.chars().take(512).collect()),
        })
    }
}

/// How one page is rendered: the request, and optionally the session (its
/// CSRF token goes into every form), the auth request (kept on links, its
/// redirect target added to `form-action`), the signed-in email, the
/// client's display name and the status.
#[derive(Debug, Clone, Copy)]
pub struct PageCtx<'a> {
    pub request: &'a RequestCtx,
    pub session: Option<&'a BrowserSession>,
    pub auth_request: Option<&'a AuthRequest>,
    pub user_email: Option<&'a str>,
    pub user_name: Option<&'a str>,
    pub user_avatar: Option<&'a str>,
    pub client_name: Option<&'a str>,
    pub status: StatusCode,
    /// More `form-action` sources (where a form on the page ends up after
    /// a redirect: an SSO connection's authorization endpoint).
    pub form_action: &'a [String],
}

impl<'a> PageCtx<'a> {
    pub fn new(request: &'a RequestCtx) -> PageCtx<'a> {
        PageCtx {
            request,
            session: None,
            auth_request: None,
            user_email: None,
            user_name: None,
            user_avatar: None,
            client_name: None,
            status: StatusCode::OK,
            form_action: &[],
        }
    }

    #[must_use]
    pub fn session(mut self, session: &'a BrowserSession) -> PageCtx<'a> {
        self.session = Some(session);
        self
    }

    #[must_use]
    pub fn auth_request(mut self, auth_request: Option<&'a AuthRequest>) -> PageCtx<'a> {
        self.auth_request = auth_request;
        self
    }

    #[must_use]
    pub fn user_email(mut self, email: &'a str) -> PageCtx<'a> {
        self.user_email = Some(email);
        self
    }

    /// The name and letter avatar beside the email in the account menu.
    #[must_use]
    pub fn user_badge(mut self, name: &'a str, avatar: Option<&'a str>) -> PageCtx<'a> {
        self.user_name = Some(name);
        self.user_avatar = avatar;
        self
    }

    #[must_use]
    pub fn client_name(mut self, name: &'a str) -> PageCtx<'a> {
        self.client_name = Some(name);
        self
    }

    #[must_use]
    pub fn status(mut self, status: StatusCode) -> PageCtx<'a> {
        self.status = status;
        self
    }

    #[must_use]
    pub fn form_action(mut self, sources: &'a [String]) -> PageCtx<'a> {
        self.form_action = sources;
        self
    }
}

/// Renders `page` for the request: the nonce on the script, the session's
/// CSRF token in every form, the language, the issuer's asset paths, and
/// the auth request's redirect target (and its tenant selection page, when
/// it has that step) in `form-action`. Without an explicit
/// client name, a page of an auth request names the request's client by its
/// configured `name` (none when it has no name). A template failure becomes
/// the generic error page.
pub fn render_page(state: &AppState, ctx: PageCtx<'_>, page: Page) -> Response {
    let issuer = ctx.request.issuer;
    let auth_request_client = ctx
        .auth_request
        .and_then(|ar| state.clients.get(issuer, &ar.client_id));
    let common = Common {
        issuer_prefix: issuer.path_prefix(),
        csrf: ctx.session.map_or("", BrowserSession::csrf_token),
        nonce: &ctx.request.nonce,
        can_sign_up: state.policy(issuer).self_registration
            && auth_request_client
                .as_ref()
                .is_none_or(|client| client.config.sign_up_link),
        current_path_and_query: &ctx.request.path_and_query,
        auth_request: ctx.auth_request.map(|ar| ar.id.as_str()),
        client_name: ctx.client_name.or_else(|| {
            auth_request_client
                .as_ref()
                .and_then(|client| client.config.name.as_deref())
        }),
        user_email: ctx.user_email,
        user_name: ctx.user_name,
        user_avatar: ctx.user_avatar,
        other_accounts: ctx.session.is_some_and(BrowserSession::has_others),
    };
    // A form that starts a social sign-in ends in a redirect to the
    // provider, which `form-action` must allow. Only the Linked accounts
    // page has one: the sign-in and sign-up pages have no provider buttons.
    let starts_social = matches!(page, Page::AccountLinked(_));
    match state.ui.render(page, ctx.request.locale.locale, &common) {
        Ok(html) => {
            let mut response = (ctx.status, Html(html)).into_response();
            let mut sources: Vec<String> = ctx
                .auth_request
                .and_then(|ar| form_action_source(&ar.redirect_uri))
                .into_iter()
                .collect();
            // A request with the tenant selection step leaves for the
            // relying party's selection page before its redirect URI.
            if let Some(source) = ctx
                .auth_request
                .and_then(|ar| crate::oidc::complete::tenant_selection_url(state, ar))
                .and_then(form_action_source)
                .filter(|source| !sources.contains(source))
            {
                sources.push(source);
            }
            if starts_social {
                sources.extend(state.social.form_action_sources(issuer));
            }
            sources.extend(ctx.form_action.iter().cloned());
            if !sources.is_empty() {
                response.extensions_mut().insert(FormActionSources(sources));
            }
            response
        }
        Err(error) => AppError::from(error).into_response(),
    }
}

/// A last-resort page when even the error page fails to render: static,
/// no script, nothing from the request.
fn fallback_page(status: StatusCode) -> Response {
    (
        status,
        Html("<!doctype html><meta charset=utf-8><title>Error</title><p>Something went wrong. Please try again.</p>"),
    )
        .into_response()
}

/// Middleware: renders the HTML error page of every [`AppError`] a handler
/// or extractor returned ([`PendingErrorPage`]), in the request's language
/// with its nonce. Links on the page point into WeldID only.
pub async fn render_error_pages(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let (parts, body) = request.into_parts();
    let nonce = nonce_of(&parts);
    let locale = locale_of(&parts).locale;
    let path = parts
        .extensions
        .get::<FullPath>()
        .map_or_else(|| parts.uri.path().to_owned(), |path| path.0.clone());
    // For the page's asset and sign-in links only; no decision depends on it.
    let issuer = if path == "/staff" || path.starts_with("/staff/") || path.starts_with("/staff?") {
        Issuer::Staff
    } else {
        Issuer::Platform
    };
    let response = next.run(Request::from_parts(parts, body)).await;
    let Some(pending) = response.extensions().get::<PendingErrorPage>().cloned() else {
        return response;
    };
    let (title, message) = pending.kind.keys();
    let page = Page::Error(ErrorPage {
        title: title.to_owned(),
        message: message.to_owned(),
        action: pending.action,
        request_id: pending.error_id,
    });
    let common = Common {
        issuer_prefix: issuer.path_prefix(),
        csrf: "",
        nonce: &nonce,
        can_sign_up: false,
        current_path_and_query: &path,
        auth_request: None,
        client_name: None,
        user_email: None,
        user_name: None,
        user_avatar: None,
        other_accounts: false,
    };
    let status = response.status();
    let mut rendered = match state.ui.render(page, locale, &common) {
        Ok(html) => (status, Html(html)).into_response(),
        Err(error) => {
            tracing::error!(error = %error, "error page failed to render");
            fallback_page(status)
        }
    };
    for (name, value) in response.headers() {
        if name != CONTENT_TYPE && name != http::header::CONTENT_LENGTH {
            rendered.headers_mut().append(name.clone(), value.clone());
        }
    }
    rendered
}

/// `P/assets/{name}`: a hashed static file, cached for a year.
pub async fn asset(State(state): State<AppState>, Path(name): Path<String>) -> Response {
    let Some(asset) = state.asset(&name) else {
        return (StatusCode::NOT_FOUND, "Not Found").into_response();
    };
    let cache = if asset.immutable {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    (
        [
            (CONTENT_TYPE, HeaderValue::from_static(asset.content_type)),
            (CACHE_CONTROL, HeaderValue::from_static(cache)),
        ],
        asset.bytes.clone(),
    )
        .into_response()
}

/// `/dev/preview`: the list of every page in every state (only with
/// `WELDID_DEV_PREVIEW=1`).
pub async fn preview_index() -> Response {
    use std::fmt::Write as _;
    let mut html = String::from(
        "<!doctype html><meta charset=utf-8><title>WeldID previews</title><h1>WeldID previews</h1><ul>",
    );
    for sample in weldid_ui::preview::samples() {
        let name = escape(&sample.name);
        for locale in [Locale::En, Locale::Nl] {
            let _ = write!(
                html,
                "<li><a href=\"/dev/preview/{name}?lang={0}\">{name} ({0})</a></li>",
                locale.as_str()
            );
        }
    }
    html.push_str("</ul>");
    Html(html).into_response()
}

/// `/dev/preview/{name}`: one sample page, with this request's nonce.
pub async fn preview_page(
    State(state): State<AppState>,
    Path(name): Path<String>,
    request: Request,
) -> Response {
    let nonce = request
        .extensions()
        .get::<CspNonce>()
        .map(|n| n.0.clone())
        .unwrap_or_default();
    let locale = request
        .extensions()
        .get::<RequestLocale>()
        .map_or(Locale::En, |l| l.locale);
    let Some(sample) = weldid_ui::preview::samples()
        .into_iter()
        .find(|sample| sample.name == name)
    else {
        return AppError::not_found().into_response();
    };
    let common = Common {
        nonce: &nonce,
        ..sample.common
    };
    match state.ui.render(sample.page, locale, &common) {
        Ok(html) => Html(html).into_response(),
        Err(error) => AppError::from(error).into_response(),
    }
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
