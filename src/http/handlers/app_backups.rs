//! Backups of an app's disks (contract openapi.yaml, tag `apps`).

use axum::Json;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use http::StatusCode;

use crate::error::AppResult;
use crate::http::extract::{ApiJson, Auth};
use crate::http::handlers::path_id;
use crate::service::app_backups::{self, AppBackups, Change};
use crate::service::app_restores::{self, RestoreRequest};
use crate::service::variables::Outcome;
use crate::state::AppState;

pub async fn list(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<AppBackups>> {
    app_backups::list(&state, &caller, path_id(&id)?).await.map(Json)
}

pub async fn back_up(State(state): State<AppState>, Auth(caller): Auth, Path(id): Path<String>) -> AppResult<Response> {
    // `201` with the backup, or `202` with the approval that it waits for.
    Ok(match app_backups::back_up(&state, &caller, path_id(&id)?).await? {
        Outcome::Applied(made) => (StatusCode::CREATED, Json(made)).into_response(),
        Outcome::HeldForApproval(approval) => (StatusCode::ACCEPTED, Json(approval)).into_response(),
    })
}

pub async fn change(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(id): Path<String>,
    ApiJson(change): ApiJson<Change>,
) -> AppResult<Response> {
    Ok(match app_backups::change(&state, &caller, path_id(&id)?, change).await? {
        Outcome::Applied(page) => Json(page).into_response(),
        Outcome::HeldForApproval(approval) => (StatusCode::ACCEPTED, Json(approval)).into_response(),
    })
}

pub async fn restore(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(id): Path<String>,
    ApiJson(request): ApiJson<RestoreRequest>,
) -> AppResult<Response> {
    // `201` with the deployment that starts the app, or `202` with the approval that it waits for.
    Ok(match app_restores::restore(&state, &caller, path_id(&id)?, request).await? {
        Outcome::Applied(begun) => (StatusCode::CREATED, Json(begun)).into_response(),
        Outcome::HeldForApproval(approval) => (StatusCode::ACCEPTED, Json(approval)).into_response(),
    })
}

pub async fn undo(State(state): State<AppState>, Auth(caller): Auth, Path(id): Path<String>) -> AppResult<Response> {
    Ok(match app_restores::undo(&state, &caller, path_id(&id)?).await? {
        Outcome::Applied(begun) => (StatusCode::CREATED, Json(begun)).into_response(),
        Outcome::HeldForApproval(approval) => (StatusCode::ACCEPTED, Json(approval)).into_response(),
    })
}
