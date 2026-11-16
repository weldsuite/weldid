//! CSRF protection of browser forms (rules 3 and 12): every POST carries the
//! session's `csrf` token, compared in constant time, and when the browser
//! sends `Origin`, it must be `public_url`'s origin (`null` is refused).
//!
//! [`CsrfForm<T>`] does both and parses the form; a handler that takes it
//! can't forget either check. `T` must not deny unknown fields (the form
//! also has `csrf`).

use axum::body::Bytes;
use axum::extract::{FromRequest, FromRequestParts, Request};
use http::HeaderMap;
use http::header::{CONTENT_TYPE, ORIGIN};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use weldid_core::crypto::constant_time_eq;

use crate::error::AppError;
use crate::middleware::session::BrowserSession;
use crate::state::AppState;

/// The form field that carries the token.
pub const CSRF_FIELD: &str = "csrf";

/// Refuses a request whose `Origin` header is present and isn't
/// `public_url`'s origin. A missing header passes (older browsers, some
/// same-origin navigations); the token still has to match.
pub fn check_origin(state: &AppState, headers: &HeaderMap) -> Result<(), AppError> {
    let mut origins = headers.get_all(ORIGIN).iter();
    match (origins.next(), origins.next()) {
        (None, _) => Ok(()),
        (Some(origin), None)
            if origin
                .to_str()
                .is_ok_and(|origin| origin == state.config.public_url) =>
        {
            Ok(())
        }
        _ => Err(AppError::csrf()),
    }
}

/// Refuses a form token that isn't the session's.
pub fn check_token(session: &BrowserSession, token: Option<&str>) -> Result<(), AppError> {
    match token {
        Some(token)
            if !token.is_empty()
                && constant_time_eq(token.as_bytes(), session.csrf_token().as_bytes()) =>
        {
            Ok(())
        }
        _ => Err(AppError::csrf()),
    }
}

#[derive(Deserialize)]
struct TokenOnly {
    csrf: Option<String>,
}

/// A form POST that passed the CSRF checks, parsed into `T`. The session it
/// was checked against is the request's [`BrowserSession`] (extract it too;
/// it is the same one).
#[derive(Debug, Clone)]
pub struct CsrfForm<T>(pub T);

impl<T: DeserializeOwned + Send> FromRequest<AppState> for CsrfForm<T> {
    type Rejection = AppError;

    async fn from_request(request: Request, state: &AppState) -> Result<Self, AppError> {
        let (mut parts, body) = request.into_parts();
        check_origin(state, &parts.headers)?;
        let session =
            <BrowserSession as FromRequestParts<AppState>>::from_request_parts(&mut parts, state)
                .await?;
        let is_form = parts
            .headers
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| {
                value.split(';').next().is_some_and(|mime| {
                    mime.trim()
                        .eq_ignore_ascii_case("application/x-www-form-urlencoded")
                })
            });
        if !is_form {
            return Err(AppError::bad_request("invalid_request", "Expected a form."));
        }
        let request = Request::from_parts(parts, body);
        let bytes = Bytes::from_request(request, state)
            .await
            .map_err(|rejection| {
                if rejection.status() == http::StatusCode::PAYLOAD_TOO_LARGE {
                    AppError::payload_too_large()
                } else {
                    AppError::bad_request("invalid_request", "The form could not be read.")
                }
            })?;
        let token: TokenOnly = serde_urlencoded_from(&bytes)?;
        check_token(&session, token.csrf.as_deref())?;
        let form: T = serde_urlencoded_from(&bytes)?;
        Ok(CsrfForm(form))
    }
}

/// Parses a urlencoded body.
fn serde_urlencoded_from<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, AppError> {
    serde_urlencoded::from_bytes(bytes)
        .map_err(|_| AppError::bad_request("invalid_request", "The form is malformed."))
}
