//! The status page (OB-03): the public document and page, and the
//! operators' incidents.

use axum::Json;
use axum::extract::{Path, State};
use axum::response::{Html, IntoResponse};
use http::{StatusCode, header};

use crate::error::AppResult;
use crate::http::extract::{ApiJson, OperatorAuth};
use crate::http::handlers::path_id;
use crate::state::AppState;
use crate::status::{self, incidents};

/// `GET /v1/status` and `/status.json`: no authentication.
pub async fn document(State(state): State<AppState>) -> AppResult<impl IntoResponse> {
    let body = status::current(&state).await?;
    Ok(([(header::CONTENT_TYPE, "application/json"), (header::CACHE_CONTROL, "max-age=10")], body))
}

/// `GET /status`: the page (self-hosted installations serve it here).
pub async fn page() -> impl IntoResponse {
    ([(header::CACHE_CONTROL, "max-age=300")], Html(status::PAGE))
}

pub async fn create_incident(
    State(state): State<AppState>,
    op: OperatorAuth,
    ApiJson(req): ApiJson<incidents::NewIncident>,
) -> AppResult<impl IntoResponse> {
    Ok((StatusCode::CREATED, Json(incidents::create(&state, &op.caller, req).await?)))
}

pub async fn add_update(
    State(state): State<AppState>,
    op: OperatorAuth,
    Path(incident_id): Path<String>,
    ApiJson(req): ApiJson<incidents::IncidentUpdate>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(incidents::add_update(&state, &op.caller, path_id(&incident_id)?, req).await?))
}
