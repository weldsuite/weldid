//! The continuation of the tenant selection step: `GET P/tenant?ar=`. See
//! ARCHITECTURE.md ("Tenant selection") and rules 2 and 14.
//!
//! The relying party's selection page records its decision through the
//! admin API (`admin::tenant_selections`), which answers with this URL, and
//! sends the browser here. For the session that owns the auth request:
//!
//! - a denial completes the request and sends `access_denied` to the
//!   redirect URI;
//! - otherwise `finish` decides, as after any sign-in step: it runs the
//!   assessment again, and `oidc::complete::issue_authorization_code` issues
//!   the code with the tenant chosen for the session's user, or makes a new
//!   challenge and sends the browser to the selection page again when there
//!   is none. A chosen tenant also stands for the consent this request
//!   already passed, so `prompt=consent` doesn't ask twice.
//!
//! An auth request of another session, an expired or a completed one gets
//! the expired page, never a redirect to the client.

use axum::extract::{RawQuery, State};
use axum::response::Response;

use super::complete::finish;
use super::{expired, load_auth_request};
use crate::error::AppError;
use crate::middleware::locale::query_param;
use crate::middleware::session::BrowserSession;
use crate::oidc::complete::{end_without_tenant, see_other};
use crate::state::AppState;

/// The continuation, under the issuer prefix.
pub const TENANT_PATH: &str = "/tenant";

/// `GET P/tenant?ar=`: back from the tenant selection page.
pub async fn continue_sign_in(
    State(state): State<AppState>,
    session: BrowserSession,
    RawQuery(query): RawQuery,
) -> Result<Response, AppError> {
    let ar = query_param(query.as_deref(), "ar");
    let Some(auth_request) = load_auth_request(&state, &session, ar.as_deref()).await? else {
        return Err(expired(session.issuer));
    };
    if auth_request.tenant_denied() {
        let location = end_without_tenant(&state, &session, &auth_request).await?;
        return Ok(see_other(&location));
    }
    Ok(finish(&state, session.issuer, &session, Some(&auth_request)).await)
}
