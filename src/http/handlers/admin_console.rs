//! `/v1/admin/{accounts,projects,workspaces,…}`: the cloud admin console (contract admin.md).
//! Operators only (`OperatorAuth`: 404 to anyone else), cookie only.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use http::StatusCode;

use crate::error::AppResult;
use crate::http::extract::{ApiJson, OperatorAuth};
use crate::http::handlers::path_id;
use crate::service::admin_console::{
    self, AccountListQuery, ComputeListQuery, ConfirmReasonRequest, InvoiceListQuery, PaymentListQuery,
    ProjectListQuery, ReasonRequest, WorkspaceListQuery,
};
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

pub async fn list_projects(
    State(state): State<AppState>,
    _op: OperatorAuth,
    Query(query): Query<ProjectListQuery>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(admin_console::list_projects(&state, query).await?))
}

pub async fn get_project(
    State(state): State<AppState>,
    op: OperatorAuth,
    Path(project_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(admin_console::get_project(&state, &op.caller, path_id(&project_id)?).await?))
}

pub async fn suspend_project(
    State(state): State<AppState>,
    op: OperatorAuth,
    Path(project_id): Path<String>,
    ApiJson(req): ApiJson<ConfirmReasonRequest>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(admin_console::suspend_project(&state, &op.caller, path_id(&project_id)?, req).await?))
}

pub async fn resume_project(
    State(state): State<AppState>,
    op: OperatorAuth,
    Path(project_id): Path<String>,
    ApiJson(req): ApiJson<ReasonRequest>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(admin_console::resume_project(&state, &op.caller, path_id(&project_id)?, req).await?))
}

pub async fn list_compute(
    State(state): State<AppState>,
    _op: OperatorAuth,
    Query(query): Query<ComputeListQuery>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(admin_console::list_compute(&state, query).await?))
}

pub async fn list_workspaces(
    State(state): State<AppState>,
    _op: OperatorAuth,
    Query(query): Query<WorkspaceListQuery>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(admin_console::list_workspaces(&state, query).await?))
}

pub async fn get_workspace(
    State(state): State<AppState>,
    op: OperatorAuth,
    Path(workspace_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(admin_console::get_workspace(&state, &op.caller, path_id(&workspace_id)?).await?))
}

pub async fn list_invoices(
    State(state): State<AppState>,
    _op: OperatorAuth,
    Query(query): Query<InvoiceListQuery>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(admin_console::list_invoices(&state, query).await?))
}

pub async fn list_payments(
    State(state): State<AppState>,
    _op: OperatorAuth,
    Query(query): Query<PaymentListQuery>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(admin_console::list_payments(&state, query).await?))
}

pub async fn get_payment(
    State(state): State<AppState>,
    op: OperatorAuth,
    Path(payment_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(admin_console::get_payment(&state, &op.caller, path_id(&payment_id)?).await?))
}

/// The proof is the payer's upload: served as an attachment, never rendered as a page.
pub async fn payment_proof(
    State(state): State<AppState>,
    op: OperatorAuth,
    Path(payment_id): Path<String>,
) -> AppResult<axum::response::Response> {
    use http::HeaderValue;
    use http::header::{
        CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_SECURITY_POLICY, CONTENT_TYPE, X_CONTENT_TYPE_OPTIONS,
    };
    let (content_type, bytes) = admin_console::payment_proof(&state, &op.caller, path_id(&payment_id)?).await?;
    let mut response = (StatusCode::OK, bytes).into_response();
    let headers = response.headers_mut();
    if let Ok(value) = HeaderValue::from_str(&content_type) {
        headers.insert(CONTENT_TYPE, value);
    }
    headers.insert(CONTENT_DISPOSITION, HeaderValue::from_static("attachment"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    headers.insert(CONTENT_SECURITY_POLICY, HeaderValue::from_static("sandbox"));
    Ok(response)
}
