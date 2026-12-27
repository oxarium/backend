//! Add-ons of a project (contract openapi.yaml, tag `addons`).

use axum::Json;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use http::header::{CACHE_CONTROL, PRAGMA};
use serde_json::{Value, json};

use crate::error::AppResult;
use crate::http::extract::{ApiJson, Auth, OptionalJson};
use crate::http::handlers::path_id;
use crate::models::DataList;
use crate::service::addons::{self, AddRequest, Addon, AddonCheck, ChangeRequest, UpdateRequest};
use crate::service::variables::Outcome;
use crate::service::workspaces::ConfirmNameRequest;
use crate::state::AppState;

/// With `status`, or `202` with the approval that it waits for.
fn done(outcome: Outcome<Addon>, status: StatusCode) -> Response {
    match outcome {
        Outcome::Applied(addon) => (status, Json(addon)).into_response(),
        Outcome::HeldForApproval(approval) => (StatusCode::ACCEPTED, Json(approval)).into_response(),
    }
}

pub async fn list(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(environment_id): Path<String>,
) -> AppResult<Json<DataList<Addon>>> {
    Ok(Json(DataList { data: addons::list(&state, &caller, path_id(&environment_id)?).await? }))
}

pub async fn check(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(environment_id): Path<String>,
    ApiJson(req): ApiJson<AddRequest>,
) -> AppResult<Json<AddonCheck>> {
    addons::check(&state, &caller, path_id(&environment_id)?, req).await.map(Json)
}

pub async fn add(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(environment_id): Path<String>,
    ApiJson(req): ApiJson<AddRequest>,
) -> AppResult<Response> {
    Ok(done(addons::add(&state, &caller, path_id(&environment_id)?, req).await?, StatusCode::CREATED))
}

pub async fn get(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(addon_id): Path<String>,
) -> AppResult<Json<Addon>> {
    addons::get(&state, &caller, path_id(&addon_id)?).await.map(Json)
}

pub async fn change(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(addon_id): Path<String>,
    ApiJson(req): ApiJson<ChangeRequest>,
) -> AppResult<Response> {
    Ok(done(addons::change(&state, &caller, path_id(&addon_id)?, req).await?, StatusCode::OK))
}

pub async fn update(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(addon_id): Path<String>,
    OptionalJson(req): OptionalJson<UpdateRequest>,
) -> AppResult<(StatusCode, Json<Value>)> {
    let id = addons::update(&state, &caller, path_id(&addon_id)?, req).await?;
    Ok((StatusCode::CREATED, Json(json!({ "deployment_id": id }))))
}

pub async fn remove(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(addon_id): Path<String>,
    ApiJson(req): ApiJson<ConfirmNameRequest>,
) -> AppResult<Response> {
    Ok(match addons::remove(&state, &caller, path_id(&addon_id)?, req).await? {
        Outcome::Applied(()) => StatusCode::NO_CONTENT.into_response(),
        Outcome::HeldForApproval(approval) => (StatusCode::ACCEPTED, Json(approval)).into_response(),
    })
}

pub async fn recover(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(addon_id): Path<String>,
) -> AppResult<Response> {
    Ok(done(addons::recover(&state, &caller, path_id(&addon_id)?).await?, StatusCode::CREATED))
}

pub async fn reveal(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(addon_id): Path<String>,
) -> AppResult<Response> {
    caller.recent(&state).await?;
    let data = addons::reveal(&state, &caller, path_id(&addon_id)?).await?;
    Ok(([(CACHE_CONTROL, "no-store"), (PRAGMA, "no-cache")], Json(DataList { data })).into_response())
}
