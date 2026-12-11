//! `/v1/admin/*`: operators and the fleet (operators only, cookie only).

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use http::StatusCode;
use serde::Deserialize;

use crate::error::AppResult;
use crate::http::extract::{ApiJson, OperatorAuth};
use crate::http::handlers::{PageQuery, path_id};
use crate::models::DataList;
use crate::service::admin::{
    self, CreateJoinTokenRequest, CreateWorkloadRequest, GrantOperatorRequest, NodeAction, NodeListQuery,
    UpdateWorkloadRequest,
};
use crate::service::workspaces::ConfirmNameRequest;
use crate::state::AppState;
use crate::validation::Validator;

pub async fn overview(State(state): State<AppState>, _op: OperatorAuth) -> AppResult<impl IntoResponse> {
    Ok(Json(admin::overview(&state).await?))
}

pub async fn list_nodes(
    State(state): State<AppState>,
    _op: OperatorAuth,
    Query(query): Query<NodeListQuery>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(DataList { data: admin::list_nodes(&state, query).await? }))
}

pub async fn get_node(
    State(state): State<AppState>,
    _op: OperatorAuth,
    Path(node_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(admin::get_node(&state, path_id(&node_id)?).await?))
}

pub async fn remove_node(
    State(state): State<AppState>,
    op: OperatorAuth,
    Path(node_id): Path<String>,
    ApiJson(req): ApiJson<ConfirmNameRequest>,
) -> AppResult<impl IntoResponse> {
    admin::remove_node(&state, &op.caller, path_id(&node_id)?, req).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn node_action(
    state: AppState,
    op: OperatorAuth,
    node_id: String,
    action: NodeAction,
) -> AppResult<impl IntoResponse> {
    Ok(Json(admin::change_node(&state, &op.caller, path_id(&node_id)?, action).await?))
}

pub async fn cordon(
    State(state): State<AppState>,
    op: OperatorAuth,
    Path(node_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    node_action(state, op, node_id, NodeAction::Cordon).await
}

pub async fn uncordon(
    State(state): State<AppState>,
    op: OperatorAuth,
    Path(node_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    node_action(state, op, node_id, NodeAction::Uncordon).await
}

pub async fn drain(
    State(state): State<AppState>,
    op: OperatorAuth,
    Path(node_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    node_action(state, op, node_id, NodeAction::Drain).await
}

pub async fn list_join_tokens(State(state): State<AppState>, _op: OperatorAuth) -> AppResult<impl IntoResponse> {
    Ok(Json(DataList { data: admin::list_join_tokens(&state).await? }))
}

pub async fn create_join_token(
    State(state): State<AppState>,
    op: OperatorAuth,
    ApiJson(req): ApiJson<CreateJoinTokenRequest>,
) -> AppResult<impl IntoResponse> {
    Ok((StatusCode::CREATED, Json(admin::create_join_token(&state, &op.caller, req).await?)))
}

pub async fn revoke_join_token(
    State(state): State<AppState>,
    op: OperatorAuth,
    Path(token_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    admin::revoke_join_token(&state, &op.caller, path_id(&token_id)?).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn list_workloads(State(state): State<AppState>, _op: OperatorAuth) -> AppResult<impl IntoResponse> {
    Ok(Json(DataList { data: admin::list_workloads(&state).await? }))
}

pub async fn create_workload(
    State(state): State<AppState>,
    op: OperatorAuth,
    ApiJson(req): ApiJson<CreateWorkloadRequest>,
) -> AppResult<impl IntoResponse> {
    Ok((StatusCode::CREATED, Json(admin::create_workload(&state, &op.caller, req).await?)))
}

pub async fn get_workload(
    State(state): State<AppState>,
    _op: OperatorAuth,
    Path(workload_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(admin::get_workload(&state, path_id(&workload_id)?).await?))
}

pub async fn update_workload(
    State(state): State<AppState>,
    op: OperatorAuth,
    Path(workload_id): Path<String>,
    ApiJson(req): ApiJson<UpdateWorkloadRequest>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(admin::update_workload(&state, &op.caller, path_id(&workload_id)?, req).await?))
}

pub async fn delete_workload(
    State(state): State<AppState>,
    op: OperatorAuth,
    Path(workload_id): Path<String>,
    ApiJson(req): ApiJson<ConfirmNameRequest>,
) -> AppResult<impl IntoResponse> {
    admin::delete_workload(&state, &op.caller, path_id(&workload_id)?, req).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn restart_instance(
    State(state): State<AppState>,
    op: OperatorAuth,
    Path(instance_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok((StatusCode::ACCEPTED, Json(admin::restart_instance(&state, &op.caller, path_id(&instance_id)?).await?)))
}

pub async fn list_operators(State(state): State<AppState>, _op: OperatorAuth) -> AppResult<impl IntoResponse> {
    Ok(Json(DataList { data: admin::list_operators(&state).await? }))
}

pub async fn grant_operator(
    State(state): State<AppState>,
    op: OperatorAuth,
    ApiJson(req): ApiJson<GrantOperatorRequest>,
) -> AppResult<impl IntoResponse> {
    Ok((StatusCode::CREATED, Json(admin::grant_operator(&state, &op.caller, req).await?)))
}

pub async fn revoke_operator(
    State(state): State<AppState>,
    op: OperatorAuth,
    Path(account_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    admin::revoke_operator(&state, &op.caller, path_id(&account_id)?).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Default, Deserialize)]
pub struct AdminAuditQuery {
    limit: Option<String>,
    cursor: Option<String>,
    action: Option<String>,
}

pub async fn audit(
    State(state): State<AppState>,
    _op: OperatorAuth,
    Query(query): Query<AdminAuditQuery>,
) -> AppResult<impl IntoResponse> {
    let mut v = Validator::new();
    let page = PageQuery { limit: query.limit, cursor: query.cursor }.parse(&mut v);
    let action = query.action.filter(|a| !a.is_empty());
    if action.as_ref().is_some_and(|a| a.chars().count() > 64) {
        v.error("action", "too_long");
    }
    v.finish()?;
    Ok(Json(admin::audit(&state, action.as_deref(), page).await?))
}
