//! `/v1/apps`: the apps that install with one click (apps.md "Catalogue"). Everybody who is signed in
//! may read them: there is nothing of anybody in them.

use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use http::header::{CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, ETAG, IF_NONE_MATCH, X_CONTENT_TYPE_OPTIONS};
use http::{HeaderMap, StatusCode};
use serde::Deserialize;

use crate::apps::catalogue;
use crate::error::{AppError, AppResult};
use crate::http::extract::Auth;
use crate::state::AppState;

pub async fn list(State(state): State<AppState>, Auth(_): Auth, headers: HeaderMap) -> AppResult<Response> {
    let catalogue = catalogue::list(&state).await?;
    let head = [(ETAG, catalogue.etag.clone()), (CACHE_CONTROL, "private, no-cache".to_owned())];
    let mut known = headers.get_all(IF_NONE_MATCH).iter().filter_map(|tags| tags.to_str().ok());
    // A proxy that packs the answer may have made a weak one of the tag.
    if known.any(|tags| tags.split(',').any(|tag| tag.trim().trim_start_matches("W/") == catalogue.etag)) {
        return Ok((StatusCode::NOT_MODIFIED, head).into_response());
    }
    Ok((head, [(CONTENT_TYPE, "application/json")], catalogue.list.clone()).into_response())
}

pub async fn get(State(state): State<AppState>, Auth(_): Auth, Path(slug): Path<String>) -> AppResult<Response> {
    let app = catalogue::get(&state, &slug).await?.ok_or_else(AppError::not_found)?;
    Ok(([(CONTENT_TYPE, "application/json")], catalogue::page(&app)?).into_response())
}

#[derive(Deserialize)]
pub struct LogoQuery {
    v: Option<String>,
}

pub async fn logo(
    State(state): State<AppState>,
    Auth(_): Auth,
    Path(slug): Path<String>,
    Query(query): Query<LogoQuery>,
) -> AppResult<Response> {
    let app = catalogue::get(&state, &slug).await?.ok_or_else(AppError::not_found)?;
    // Kept for good only under its own address: another picture will have another one.
    let own = query.v.is_some_and(|v| v == app.logo.hash);
    let head = [
        (CONTENT_TYPE, app.logo.media_type),
        (CACHE_CONTROL, if own { "private, max-age=31536000, immutable" } else { "private, no-cache" }),
        // Strangers draw these files, and somebody may open one by itself: it runs nothing and loads nothing.
        (CONTENT_SECURITY_POLICY, "default-src 'none'; style-src 'unsafe-inline'; sandbox"),
        (X_CONTENT_TYPE_OPTIONS, "nosniff"),
    ];
    Ok((head, app.logo.bytes.clone()).into_response())
}
