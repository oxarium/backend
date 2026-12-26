//! Imports from Supabase and Vercel (migration.md).

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use http::StatusCode;

use crate::error::AppResult;
use crate::http::extract::{ApiJson, Auth, OptionalJson};
use crate::http::handlers::{PageQuery, path_id};
use crate::service::imports::{self, CutoverRequest, ImportRequest};
use crate::state::AppState;
use crate::validation::Validator;

pub async fn list(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
    Query(query): Query<PageQuery>,
) -> AppResult<impl IntoResponse> {
    let project_id = path_id(&project_id)?;
    let mut v = Validator::new();
    let page = query.parse(&mut v);
    v.finish()?;
    Ok(Json(imports::list(&state, &caller, project_id, page).await?))
}

pub async fn create(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
    ApiJson(req): ApiJson<ImportRequest>,
) -> AppResult<impl IntoResponse> {
    let project_id = path_id(&project_id)?;
    Ok((StatusCode::CREATED, Json(imports::create(&state, &caller, project_id, req).await?)))
}

pub async fn get(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(import_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(imports::get(&state, &caller, path_id(&import_id)?).await?))
}

pub async fn cancel(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(import_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(imports::cancel(&state, &caller, path_id(&import_id)?).await?))
}

/// Ends the looks at the source after a cutover (migration.md "Sessions").
pub async fn erase_source(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(import_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    imports::erase_source(&state, &caller, path_id(&import_id)?).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Always `202 Approval` (migration.md "Cutover").
pub async fn cutover(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(import_id): Path<String>,
    OptionalJson(req): OptionalJson<CutoverRequest>,
) -> AppResult<impl IntoResponse> {
    Ok((StatusCode::ACCEPTED, Json(imports::cutover(&state, &caller, path_id(&import_id)?, &req).await?)))
}
