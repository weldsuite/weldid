//! Letter avatars (`weldid_core::avatar`): the `picture` of an account that
//! has none of its own, and `GET /avatars/v1/{file}`, which draws it.
//!
//! The route reads no account: the file name says the colour and the letter,
//! so it answers the same for anyone, and a URL never changes what it shows
//! (cached for a year, like the hashed assets). One set on the origin for
//! both issuers. It is public on purpose: clients put `picture` in an
//! `<img>` on their own origin, so `Cross-Origin-Resource-Policy` allows
//! that, also on pages that require it (`Cross-Origin-Embedder-Policy`).

use axum::Router;
use axum::extract::Path;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use http::header::{CACHE_CONTROL, CONTENT_TYPE, HeaderName};
use http::{HeaderValue, StatusCode};
use weldid_core::Issuer;
use weldid_core::avatar::{Avatar, PATH_PREFIX};
use weldid_store::users::User;

use crate::state::AppState;

const CROSS_ORIGIN_RESOURCE_POLICY: HeaderName =
    HeaderName::from_static("cross-origin-resource-policy");

pub fn routes() -> Router<AppState> {
    // The issuer only satisfies the middleware that expects one: the
    // pictures are the origin's, not an issuer's.
    crate::for_issuer(
        Issuer::Platform,
        Router::new().route(&format!("{PATH_PREFIX}{{file}}"), get(avatar)),
    )
}

/// `GET /avatars/v1/{file}`: the picture a canonical file name describes,
/// else a 404.
async fn avatar(Path(file): Path<String>) -> Response {
    let Some(avatar) = Avatar::from_file_name(&file) else {
        return (StatusCode::NOT_FOUND, "Not Found").into_response();
    };
    (
        [
            (
                CONTENT_TYPE,
                HeaderValue::from_static("image/svg+xml; charset=utf-8"),
            ),
            (
                CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=31536000, immutable"),
            ),
            (
                CROSS_ORIGIN_RESOURCE_POLICY,
                HeaderValue::from_static("cross-origin"),
            ),
        ],
        avatar.svg(),
    )
        .into_response()
}

/// The `picture` of `user` as WeldID shows it: the picture of its own (from
/// the admin API or a social or SSO sign-in), else its letter avatar on
/// `public_url`.
pub fn picture(user: &User, public_url: &str) -> Option<String> {
    if let Some(own) = user.picture_url.as_ref().filter(|url| !url.is_empty()) {
        return Some(own.clone());
    }
    Avatar::of(
        user.id.as_str(),
        user.given_name.as_deref(),
        &user.name,
        &user.email,
    )
    .map(|avatar| avatar.url(public_url))
}
