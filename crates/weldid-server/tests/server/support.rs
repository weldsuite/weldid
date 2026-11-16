//! Test-only routes that exercise the extractors and helpers the real
//! handlers will use.

use axum::Json;
use axum::Router;
use axum::extract::{Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::Deserialize;
use serde_json::json;
use weldid_core::factor::FactorKind;
use weldid_core::ids::{AuthRequestId, UserId};
use weldid_server::AppState;
use weldid_server::error::{AppError, OAuthCode, OAuthError};
use weldid_server::middleware::csrf::CsrfForm;
use weldid_server::middleware::session::{
    BrowserSession, CurrentIssuer, OptionalBrowserSession, SignedIn, add_factor, bind_user,
};
use weldid_server::oidc::complete::{SatisfiedInfo, issue_authorization_code};
use weldid_server::render::{PageCtx, RequestCtx, render_page};
use weldid_server::signin::complete::finish;
use weldid_server::testing::{TestApp, TestClient};
use weldid_ui::{LoginEmail, Page};

fn session_json(session: &BrowserSession) -> Json<serde_json::Value> {
    Json(json!({
        "id": session.id().as_str(),
        "csrf": session.csrf_token(),
        "user": session.user_id().map(UserId::as_str),
        "factors": session.factors().iter().map(|f| format!("{:?}", f.kind)).collect::<Vec<_>>(),
    }))
}

async fn show_session(session: BrowserSession) -> Json<serde_json::Value> {
    session_json(&session)
}

async fn optional_session(
    OptionalBrowserSession(session): OptionalBrowserSession,
) -> Json<serde_json::Value> {
    Json(json!({ "present": session.is_some() }))
}

#[derive(Deserialize)]
struct Value {
    value: String,
}

async fn form(_: BrowserSession, CsrfForm(form): CsrfForm<Value>) -> String {
    form.value
}

#[derive(Deserialize)]
struct BindQuery {
    user: String,
    factor: Option<String>,
}

fn factor_of(name: Option<&str>) -> FactorKind {
    match name {
        Some("email") => FactorKind::EmailCode,
        Some("totp") => FactorKind::Totp,
        Some("recovery") => FactorKind::RecoveryCode,
        Some("passkey") => FactorKind::Passkey,
        _ => FactorKind::Password,
    }
}

async fn bind(
    State(state): State<AppState>,
    CurrentIssuer(issuer): CurrentIssuer,
    session: BrowserSession,
    Query(query): Query<BindQuery>,
) -> Result<Json<serde_json::Value>, AppError> {
    let user_id = UserId::parse(&query.user).ok_or_else(AppError::not_found)?;
    let user = state
        .store
        .find_user_by_id(issuer, &user_id)
        .await?
        .ok_or_else(AppError::not_found)?;
    let bound = bind_user(&state, &session, &user, factor_of(query.factor.as_deref())).await?;
    Ok(session_json(&bound))
}

#[derive(Deserialize)]
struct FactorQuery {
    factor: Option<String>,
}

async fn add(
    State(state): State<AppState>,
    session: BrowserSession,
    Query(query): Query<FactorQuery>,
) -> Result<Json<serde_json::Value>, AppError> {
    let updated = add_factor(&state, &session, factor_of(query.factor.as_deref())).await?;
    Ok(session_json(&updated))
}

async fn signed_in(signed_in: SignedIn) -> Json<serde_json::Value> {
    Json(json!({
        "user": signed_in.user.id.as_str(),
        "amr": signed_in.amr,
        "acr": signed_in.acr,
    }))
}

#[derive(Deserialize)]
struct ArQuery {
    ar: Option<String>,
}

async fn load_ar(
    state: &AppState,
    issuer: weldid_core::Issuer,
    ar: Option<&str>,
) -> Result<Option<weldid_store::auth_requests::AuthRequest>, AppError> {
    let Some(id) = ar.and_then(AuthRequestId::parse) else {
        return Ok(None);
    };
    Ok(state
        .store
        .find_auth_request(issuer, &id, state.now())
        .await?)
}

async fn run_finish(
    State(state): State<AppState>,
    CurrentIssuer(issuer): CurrentIssuer,
    session: BrowserSession,
    Query(query): Query<ArQuery>,
) -> Result<Response, AppError> {
    let ar = load_ar(&state, issuer, query.ar.as_deref()).await?;
    Ok(finish(&state, issuer, &session, ar.as_ref()).await)
}

/// Issues the code twice with the same auth request; answers with the
/// second response, and the first's `Location` in `x-first-location`.
async fn issue_twice(
    State(state): State<AppState>,
    CurrentIssuer(issuer): CurrentIssuer,
    session: BrowserSession,
    Query(query): Query<ArQuery>,
) -> Result<Response, AppError> {
    let ar = load_ar(&state, issuer, query.ar.as_deref())
        .await?
        .ok_or_else(AppError::expired)?;
    let satisfied = SatisfiedInfo {
        user_id: session.user_id().cloned().ok_or_else(AppError::expired)?,
        auth_time: state.now(),
        amr: vec!["pwd".to_owned()],
        acr: "1".to_owned(),
    };
    let first = issue_authorization_code(&state, &session, &ar, satisfied.clone()).await;
    let mut second = issue_authorization_code(&state, &session, &ar, satisfied).await;
    if let Some(location) = first.headers().get(http::header::LOCATION) {
        second
            .headers_mut()
            .insert("x-first-location", location.clone());
    }
    Ok(second)
}

/// Issues a code for a user other than the session's.
async fn issue_for_other(
    State(state): State<AppState>,
    CurrentIssuer(issuer): CurrentIssuer,
    session: BrowserSession,
    Query(query): Query<ArQuery>,
) -> Result<Response, AppError> {
    let ar = load_ar(&state, issuer, query.ar.as_deref())
        .await?
        .ok_or_else(AppError::expired)?;
    let satisfied = SatisfiedInfo {
        user_id: UserId::generate(),
        auth_time: state.now(),
        amr: vec!["pwd".to_owned()],
        acr: "1".to_owned(),
    };
    Ok(issue_authorization_code(&state, &session, &ar, satisfied).await)
}

async fn page(
    State(state): State<AppState>,
    ctx: RequestCtx,
    session: BrowserSession,
    Query(query): Query<ArQuery>,
) -> Result<Response, AppError> {
    let ar = load_ar(&state, ctx.issuer, query.ar.as_deref()).await?;
    let ctx = match &ar {
        Some(ar) => ctx.with_auth_request_locale(ar),
        None => ctx,
    };
    let page_ctx = PageCtx::new(&ctx)
        .session(&session)
        .auth_request(ar.as_ref());
    Ok(render_page(
        &state,
        page_ctx,
        Page::LoginEmail(LoginEmail::default()),
    ))
}

async fn internal() -> Result<Response, AppError> {
    Err(AppError::internal(
        &"database: password authentication failed for user weldid at db.internal:5432",
    ))
}

async fn oauth_error() -> Result<Response, OAuthError> {
    Err(OAuthError(AppError::oauth(
        OAuthCode::InvalidGrant,
        "The code is invalid.",
    )))
}

async fn rate_limited() -> Response {
    AppError::rate_limited(Some(42)).into_response()
}

/// The test routes, mounted for both issuers.
pub fn test_routes() -> Router<AppState> {
    Router::new()
        .route("/t/session", get(show_session))
        .route("/t/optional", get(optional_session))
        .route("/t/form", post(form))
        .route("/t/bind", post(bind))
        .route("/t/add-factor", post(add))
        .route("/t/signed-in", get(signed_in))
        .route("/t/finish", get(run_finish))
        .route("/t/issue-twice", get(issue_twice))
        .route("/t/issue-for-other", get(issue_for_other))
        .route("/t/page", get(page))
        .route("/t/internal", get(internal))
        .route("/t/oauth-error", get(oauth_error))
        .route("/t/rate-limited", get(rate_limited))
}

/// A browser on the app plus the test routes.
pub fn browser(app: &TestApp) -> TestClient {
    TestApp::client_for(app.router_with(test_routes()))
}
