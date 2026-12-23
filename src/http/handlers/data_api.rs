//! The Data API's setting (openapi.yaml tag `data-api`).

use axum::Json;
use axum::extract::{Path, State};
use axum::response::IntoResponse;

use crate::error::AppResult;
use crate::http::extract::{ApiJson, Auth};
use crate::http::handlers::path_id;
use crate::service::data_api::{self as service, DataApiUpdate};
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
