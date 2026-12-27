//! Backups of an app's disks (contract openapi.yaml, tag `apps`), and of an add-on's: each call serves both.

use axum::Json;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use serde::Deserialize;

use crate::error::{AppError, AppResult};
use crate::http::extract::{ApiJson, Auth};
use crate::http::handlers::path_id;
use crate::service::app_backups::{self, AppBackups, Change, Whose};
use crate::service::app_restores::{self, RestoreRequest};
use crate::service::variables::Outcome;
use crate::state::AppState;

/// `/v1/projects/{project_id}/app/…` or `/v1/addons/{addon_id}/…`.
#[derive(Deserialize)]
pub struct Of {
    project_id: Option<String>,
    addon_id: Option<String>,
}

impl Of {
    fn read(&self) -> AppResult<Whose> {
        match (&self.project_id, &self.addon_id) {
            (Some(id), _) => path_id(id).map(Whose::Project),
            (None, Some(id)) => path_id(id).map(Whose::Addon),
            (None, None) => Err(AppError::not_found()),
        }
    }
}

pub async fn list(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(of): Path<Of>,
) -> AppResult<Json<AppBackups>> {
    app_backups::list(&state, &caller, of.read()?).await.map(Json)
}

pub async fn back_up(State(state): State<AppState>, Auth(caller): Auth, Path(of): Path<Of>) -> AppResult<Response> {
    // `201` with the backup, or `202` with the approval that it waits for.
    Ok(match app_backups::back_up(&state, &caller, of.read()?).await? {
        Outcome::Applied(made) => (StatusCode::CREATED, Json(made)).into_response(),
        Outcome::HeldForApproval(approval) => (StatusCode::ACCEPTED, Json(approval)).into_response(),
    })
}

pub async fn change(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(of): Path<Of>,
    ApiJson(change): ApiJson<Change>,
) -> AppResult<Response> {
    Ok(match app_backups::change(&state, &caller, of.read()?, change).await? {
        Outcome::Applied(page) => Json(page).into_response(),
        Outcome::HeldForApproval(approval) => (StatusCode::ACCEPTED, Json(approval)).into_response(),
    })
}

pub async fn restore(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(of): Path<Of>,
    ApiJson(request): ApiJson<RestoreRequest>,
) -> AppResult<Response> {
    // `201` with the deployment that starts the app, or `202` with the approval that it waits for.
    Ok(match app_restores::restore(&state, &caller, of.read()?, request).await? {
        Outcome::Applied(begun) => (StatusCode::CREATED, Json(begun)).into_response(),
        Outcome::HeldForApproval(approval) => (StatusCode::ACCEPTED, Json(approval)).into_response(),
    })
}

pub async fn undo(State(state): State<AppState>, Auth(caller): Auth, Path(of): Path<Of>) -> AppResult<Response> {
    Ok(match app_restores::undo(&state, &caller, of.read()?).await? {
        Outcome::Applied(begun) => (StatusCode::CREATED, Json(begun)).into_response(),
        Outcome::HeldForApproval(approval) => (StatusCode::ACCEPTED, Json(approval)).into_response(),
    })
}
