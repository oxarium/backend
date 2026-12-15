//! `/v1/admin/{accounts,projects,workspaces,…}`: the cloud admin console (contract admin.md).
//! Operators only (`OperatorAuth`: 404 to anyone else), cookie only.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use http::StatusCode;

use crate::error::AppResult;
use crate::http::extract::{ApiJson, OperatorAuth};
use crate::http::handlers::path_id;
use crate::service::admin_console::{self, AccountListQuery, ConfirmReasonRequest, ReasonRequest};
use crate::state::AppState;

pub async fn list_accounts(
    State(state): State<AppState>,
    _op: OperatorAuth,
    Query(query): Query<AccountListQuery>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(admin_console::list_accounts(&state, query).await?))
}

pub async fn get_account(
    State(state): State<AppState>,
    op: OperatorAuth,
    Path(account_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(admin_console::get_account(&state, &op.caller, path_id(&account_id)?).await?))
}

pub async fn disable_account(
    State(state): State<AppState>,
    op: OperatorAuth,
    Path(account_id): Path<String>,
    ApiJson(req): ApiJson<ConfirmReasonRequest>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(admin_console::disable_account(&state, &op.caller, path_id(&account_id)?, req).await?))
}

pub async fn enable_account(
    State(state): State<AppState>,
    op: OperatorAuth,
    Path(account_id): Path<String>,
    ApiJson(req): ApiJson<ReasonRequest>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(admin_console::enable_account(&state, &op.caller, path_id(&account_id)?, req).await?))
}

pub async fn sign_out_account(
    State(state): State<AppState>,
    op: OperatorAuth,
    Path(account_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    admin_console::sign_out_account(&state, &op.caller, path_id(&account_id)?).await?;
    Ok(StatusCode::NO_CONTENT)
}
