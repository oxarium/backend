//! `/v1/instance/settings` (self-host.md "Settings after install"): operators only, a
//! signed-in person with MFA (`OperatorAuth`: a token reads as 404).

use axum::Json;
use axum::extract::{Path, State};
use axum::response::IntoResponse;
use http::StatusCode;
use serde_json::{Value, json};

use crate::error::{AppError, AppResult};
use crate::http::extract::{ApiJson, OperatorAuth};
use crate::models::DataList;
use crate::service::instance_settings::{self, Group};
use crate::state::AppState;

fn group(raw: &str) -> AppResult<Group> {
    Group::parse(raw).ok_or_else(AppError::not_found)
}

pub async fn list(State(state): State<AppState>, _op: OperatorAuth) -> AppResult<impl IntoResponse> {
    Ok(Json(DataList { data: instance_settings::list(&state).await? }))
}

pub async fn get(
    State(state): State<AppState>,
    _op: OperatorAuth,
    Path(raw): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(instance_settings::get(&state, group(&raw)?).await?))
}

pub async fn put(
    State(state): State<AppState>,
    op: OperatorAuth,
    Path(raw): Path<String>,
    ApiJson(body): ApiJson<Value>,
) -> AppResult<impl IntoResponse> {
    op.caller.recent(&state).await?;
    let group = group(&raw)?;
    let view =
        instance_settings::put(&state, &op.caller, op.account.account_id, &op.account.email, group, &body).await?;
    Ok(Json(view))
}

pub async fn delete(
    State(state): State<AppState>,
    op: OperatorAuth,
    Path(raw): Path<String>,
) -> AppResult<impl IntoResponse> {
    op.caller.recent(&state).await?;
    instance_settings::delete(&state, &op.caller, group(&raw)?).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /v1/instance/release`: the release that runs, and whether a newer one is out (self-host.md).
pub async fn release(State(state): State<AppState>, _op: OperatorAuth) -> AppResult<impl IntoResponse> {
    Ok(Json(crate::releases::view(&state).await?))
}

/// `POST /v1/instance/release/upgrade`: after a recent sign-in.
pub async fn upgrade(
    State(state): State<AppState>,
    op: OperatorAuth,
    ApiJson(body): ApiJson<Value>,
) -> AppResult<impl IntoResponse> {
    op.caller.recent(&state).await?;
    Ok((StatusCode::ACCEPTED, Json(crate::releases::upgrade(&state, &op.caller, &body).await?)))
}

/// `GET /v1/instance/sign-in`: where end users cannot sign in, and since when (insights.md).
pub async fn sign_in(State(state): State<AppState>, _op: OperatorAuth) -> AppResult<impl IntoResponse> {
    Ok(Json(crate::reach::sign_ins(&state).await?))
}

/// `GET /v1/instance/backups`: the platform's own backup (self-host.md).
pub async fn backups(State(state): State<AppState>, _op: OperatorAuth) -> AppResult<impl IntoResponse> {
    Ok(Json(crate::platform_backup::console::view(&state).await?))
}

/// `POST /v1/instance/backups/recovery-key/confirm`: after a recent sign-in.
pub async fn confirm_recovery_key(
    State(state): State<AppState>,
    op: OperatorAuth,
    ApiJson(body): ApiJson<Value>,
) -> AppResult<impl IntoResponse> {
    op.caller.recent(&state).await?;
    crate::platform_backup::console::confirm(&state, &op.caller, op.account.account_id, &body).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn test(
    State(state): State<AppState>,
    op: OperatorAuth,
    Path(raw): Path<String>,
) -> AppResult<impl IntoResponse> {
    let detail = instance_settings::test(&state, &op.account.email, group(&raw)?).await?;
    Ok(Json(json!({ "ok": true, "detail": detail })))
}
