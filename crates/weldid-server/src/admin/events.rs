//! `GET /admin/v1/events?after=<id>&limit=<n>`: the outbox feed, oldest
//! first. `after` (default 0) is the `cursor` of the previous page, `limit`
//! 1 to 500 (default 100). `pagination.cursor` is the last id of the page as
//! a string (`null` for an empty page: keep the `after` you have), and
//! `hasMore` says whether another page follows right away. Ids only grow,
//! and an event becomes visible only after every smaller id did (see the
//! migration), so a consumer that pages with `after` never skips one.

use axum::extract::{RawQuery, State};
use axum::response::Response;
use serde_json::{Value, json};

use super::{ADMIN_ISSUER, AdminAuth, bad_request, list, scope, timestamp};
use crate::error::AdminError;
use crate::middleware::locale::query_param;
use crate::state::AppState;

/// The largest page.
pub const MAX_LIMIT: i64 = 500;
/// The page size without `limit`.
pub const DEFAULT_LIMIT: i64 = 100;

/// `GET /admin/v1/events`.
pub async fn feed(
    State(state): State<AppState>,
    auth: AdminAuth,
    RawQuery(query): RawQuery,
) -> Result<Response, AdminError> {
    auth.require(&state, scope::EVENTS_READ)?;
    page(&state, query.as_deref()).await
}

async fn page(state: &AppState, query: Option<&str>) -> Result<Response, AdminError> {
    let after = match query_param(query, "after") {
        None => 0,
        Some(after) => after
            .trim()
            .parse::<i64>()
            .ok()
            .filter(|after| *after >= 0)
            .ok_or_else(|| bad_request("invalid_request", "after must be an event id."))?,
    };
    let limit = match query_param(query, "limit") {
        None => DEFAULT_LIMIT,
        Some(limit) => limit
            .trim()
            .parse::<i64>()
            .ok()
            .filter(|limit| (1..=MAX_LIMIT).contains(limit))
            .ok_or_else(|| bad_request("invalid_request", "limit must be 1 to 500."))?,
    };
    let mut events = state
        .store
        .list_outbox_events_after(ADMIN_ISSUER, after, limit + 1)
        .await?;
    let has_more = events.len() > usize::try_from(limit).unwrap_or(usize::MAX);
    events.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
    let cursor = events.last().map(|event| event.id.to_string());
    let items: Vec<Value> = events
        .into_iter()
        .map(|event| {
            json!({
                "id": event.id,
                "at": timestamp(event.at),
                "kind": event.kind,
                "userId": event.user_id.as_ref().map(weldid_core::ids::UserId::as_str),
                "data": event.data,
            })
        })
        .collect();
    Ok(list(&items, has_more, cursor.as_deref()))
}
