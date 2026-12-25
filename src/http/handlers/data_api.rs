//! The Data API's setting (openapi.yaml tag `data-api`).

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;

use crate::error::AppResult;
use crate::http::extract::{ApiJson, Auth};
use crate::http::handlers::path_id;
use crate::service::data_api::{self as service, DataApiUpdate, ObjectsQuery};
use crate::service::data_api_metrics::{self, MetricsQuery};
use crate::state::AppState;

pub async fn get(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::get(&state, &caller, path_id(&project_id)?).await?))
}

pub async fn patch(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
    ApiJson(req): ApiJson<DataApiUpdate>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::patch(&state, &caller, path_id(&project_id)?, req).await?))
}

pub async fn objects(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
    Query(query): Query<ObjectsQuery>,
) -> AppResult<impl IntoResponse> {
    let body = service::objects(&state, &caller, path_id(&project_id)?, query).await?;
    // JSON already: the rows are the database's own text.
    Ok(([(http::header::CONTENT_TYPE, "application/json")], body))
}

pub async fn advice(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
    Query(query): Query<ObjectsQuery>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::advice(&state, &caller, path_id(&project_id)?, query).await?))
}

pub async fn metrics(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
    Query(query): Query<MetricsQuery>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(data_api_metrics::metrics(&state, &caller, path_id(&project_id)?, query).await?))
}
