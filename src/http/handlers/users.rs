//! End users in the control-plane API (auth.md "Control-plane API"): lists,
//! detail, ban and unban, sign out everywhere, erase, export, attributes.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use http::StatusCode;
use serde_json::Value;

use crate::error::AppResult;
use crate::http::extract::{ApiJson, Auth};
use crate::http::handlers::path_id;
use crate::service::accounts;
use crate::service::users::{self as service, BanRequest, DetailQuery, EraseRequest, ListQuery, ResetRequest};
use crate::state::AppState;

pub async fn list_workspace(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(workspace_id): Path<String>,
    Query(q): Query<ListQuery>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::list_workspace(&state, &caller, path_id(&workspace_id)?, q).await?))
}

pub async fn list_project(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
    Query(q): Query<ListQuery>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(accounts::list(&state, &caller, path_id(&project_id)?, q).await?))
}

pub async fn create_account(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
    ApiJson(req): ApiJson<accounts::CreateRequest>,
) -> AppResult<impl IntoResponse> {
    let (status, body) = accounts::create(&state, &caller, path_id(&project_id)?, req).await?;
    Ok((status, Json(body)))
}

pub async fn delete_account(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((project_id, user_id)): Path<(String, String)>,
    ApiJson(req): ApiJson<accounts::DeleteRequest>,
) -> AppResult<impl IntoResponse> {
    caller.recent(&state).await?;
    accounts::delete(&state, &caller, path_id(&project_id)?, path_id(&user_id)?, req).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn reset_account_second_step(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((project_id, user_id)): Path<(String, String)>,
    ApiJson(req): ApiJson<ResetRequest>,
) -> AppResult<impl IntoResponse> {
    caller.recent(&state).await?;
    accounts::reset_second_step(&state, &caller, path_id(&project_id)?, path_id(&user_id)?, req).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn account(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((project_id, user_id)): Path<(String, String)>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(accounts::detail(&state, &caller, path_id(&project_id)?, path_id(&user_id)?).await?))
}

pub async fn detail(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((workspace_id, user_id)): Path<(String, String)>,
    Query(q): Query<DetailQuery>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::detail(&state, &caller, path_id(&workspace_id)?, path_id(&user_id)?, q).await?))
}

pub async fn erase(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((workspace_id, user_id)): Path<(String, String)>,
    ApiJson(req): ApiJson<EraseRequest>,
) -> AppResult<impl IntoResponse> {
    caller.recent(&state).await?;
    service::erase(&state, &caller, path_id(&workspace_id)?, path_id(&user_id)?, req).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn reset_second_step(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((workspace_id, user_id)): Path<(String, String)>,
    ApiJson(req): ApiJson<ResetRequest>,
) -> AppResult<impl IntoResponse> {
    caller.recent(&state).await?;
    service::reset_second_step(&state, &caller, path_id(&workspace_id)?, path_id(&user_id)?, req).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn ban(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((workspace_id, user_id)): Path<(String, String)>,
    ApiJson(req): ApiJson<BanRequest>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::ban(&state, &caller, path_id(&workspace_id)?, path_id(&user_id)?, req).await?))
}

pub async fn unban(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((workspace_id, user_id)): Path<(String, String)>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::unban(&state, &caller, path_id(&workspace_id)?, path_id(&user_id)?).await?))
}

pub async fn revoke_sessions(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((workspace_id, user_id)): Path<(String, String)>,
) -> AppResult<impl IntoResponse> {
    service::revoke_sessions(&state, &caller, path_id(&workspace_id)?, path_id(&user_id)?).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn export(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((workspace_id, user_id)): Path<(String, String)>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::export(&state, &caller, path_id(&workspace_id)?, path_id(&user_id)?).await?))
}

pub async fn write_attributes(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((workspace_id, user_id)): Path<(String, String)>,
    Query(q): Query<DetailQuery>,
    ApiJson(body): ApiJson<Value>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::write_attributes(&state, &caller, path_id(&workspace_id)?, path_id(&user_id)?, q, body).await?))
}

pub async fn ban_account(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((project_id, user_id)): Path<(String, String)>,
    ApiJson(req): ApiJson<accounts::BanRequest>,
) -> AppResult<impl IntoResponse> {
    let (status, body) = accounts::ban(&state, &caller, path_id(&project_id)?, path_id(&user_id)?, req).await?;
    Ok((status, Json(body)))
}

pub async fn unban_account(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((project_id, user_id)): Path<(String, String)>,
) -> AppResult<impl IntoResponse> {
    let (status, body) = accounts::unban(&state, &caller, path_id(&project_id)?, path_id(&user_id)?).await?;
    Ok((status, Json(body)))
}

pub async fn revoke_account_sessions(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((project_id, user_id)): Path<(String, String)>,
) -> AppResult<impl IntoResponse> {
    accounts::revoke_sessions(&state, &caller, path_id(&project_id)?, path_id(&user_id)?).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn end_account_session(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((project_id, user_id, session_id)): Path<(String, String, String)>,
) -> AppResult<impl IntoResponse> {
    let (project, user, session) = (path_id(&project_id)?, path_id(&user_id)?, path_id(&session_id)?);
    accounts::end_session(&state, &caller, project, user, session).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn account_password_link(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((project_id, user_id)): Path<(String, String)>,
) -> AppResult<impl IntoResponse> {
    accounts::password_link(&state, &caller, path_id(&project_id)?, path_id(&user_id)?).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn write_account_attributes(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((project_id, user_id)): Path<(String, String)>,
    ApiJson(body): ApiJson<Value>,
) -> AppResult<Json<Value>> {
    Ok(Json(accounts::write_attributes(&state, &caller, path_id(&project_id)?, path_id(&user_id)?, body).await?))
}

pub async fn export_account(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((project_id, user_id)): Path<(String, String)>,
) -> AppResult<Json<Value>> {
    Ok(Json(accounts::export(&state, &caller, path_id(&project_id)?, path_id(&user_id)?).await?))
}
