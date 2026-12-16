//! Platform billing (platform-billing.md): `/v1/workspaces/{id}/plan|usage|invoices`,
//! `/v1/platform-invoices/{id}` and the operators' `/v1/admin/plans`,
//! `/v1/admin/workspaces/{id}/plan`, `/v1/admin/platform-invoices/{id}/void`.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;

use crate::error::AppResult;
use crate::http::extract::{ApiJson, Auth, Human, OperatorAuth};
use crate::http::handlers::path_id;
use crate::models::DataList;
use crate::platform::service::{self, AdminPlanRequest, PlanRequest, PlanUpdate, UsageQuery, VoidRequest};
use crate::state::AppState;

pub async fn plan(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(workspace_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::workspace_plan(&state, &caller, path_id(&workspace_id)?).await?))
}

/// `GET /v1/workspaces/{id}/limits` (prd.md "Cloud plans"): the plan's limits and what is
/// over them.
pub async fn limits(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(workspace_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(crate::platform::limits::workspace_limits(&state, &caller, path_id(&workspace_id)?).await?))
}

pub async fn change_plan(
    State(state): State<AppState>,
    human: Human,
    Path(workspace_id): Path<String>,
    ApiJson(req): ApiJson<PlanRequest>,
) -> AppResult<impl IntoResponse> {
    let (plan, upgrade) = service::change_plan(&state, &human.caller, path_id(&workspace_id)?, req).await?;
    let status = if upgrade { http::StatusCode::ACCEPTED } else { http::StatusCode::OK };
    Ok((status, Json(plan)))
}

/// `GET /v1/plans`: the plans a new workspace may start on.
pub async fn plans(State(state): State<AppState>, Auth(_caller): Auth) -> AppResult<impl IntoResponse> {
    Ok(Json(service::plan_choices(&state).await?))
}

/// `POST /v1/workspaces/{id}/plan/checkout`: the checkout of what is due now.
pub async fn plan_checkout(
    State(state): State<AppState>,
    human: Human,
    Path(workspace_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::plan_checkout(&state, &human.caller, path_id(&workspace_id)?).await?))
}

/// `POST /v1/workspaces/{id}/credit/checkout`: a checkout that tops up the prepaid credit.
pub async fn credit_checkout(
    State(state): State<AppState>,
    human: Human,
    Path(workspace_id): Path<String>,
    ApiJson(req): ApiJson<crate::platform::credit::TopUp>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(crate::platform::credit::topup_checkout(&state, &human.caller, path_id(&workspace_id)?, req).await?))
}

pub async fn usage(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(workspace_id): Path<String>,
    Query(query): Query<UsageQuery>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::workspace_usage(&state, &caller, path_id(&workspace_id)?, query).await?))
}

pub async fn invoices(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(workspace_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(DataList { data: service::invoices(&state, &caller, path_id(&workspace_id)?).await? }))
}

pub async fn invoice(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(invoice_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::invoice(&state, &caller, path_id(&invoice_id)?).await?))
}

/// `GET /v1/platform-invoices/{id}/print`: a page to print, nothing it can run or fetch.
pub async fn invoice_print(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(invoice_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    use axum::http::header::{CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, X_CONTENT_TYPE_OPTIONS};
    let html = crate::platform::invoices::print(&state, &caller, path_id(&invoice_id)?).await?;
    Ok((
        [
            (CONTENT_TYPE, "text/html; charset=utf-8"),
            (CONTENT_SECURITY_POLICY, "default-src 'none'; style-src 'unsafe-inline'"),
            (X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (CACHE_CONTROL, "private, no-store"),
        ],
        html,
    ))
}

pub async fn invoice_details(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(workspace_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(crate::platform::invoices::details(&state, &caller, path_id(&workspace_id)?).await?))
}

pub async fn set_invoice_details(
    State(state): State<AppState>,
    human: Human,
    Path(workspace_id): Path<String>,
    ApiJson(req): ApiJson<crate::platform::invoices::InvoiceDetails>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(crate::platform::invoices::set_details(&state, &human.caller, path_id(&workspace_id)?, req).await?))
}

pub async fn admin_plans(State(state): State<AppState>, _op: OperatorAuth) -> AppResult<impl IntoResponse> {
    Ok(Json(DataList { data: service::admin_plans(&state).await? }))
}

pub async fn admin_update_plan(
    State(state): State<AppState>,
    op: OperatorAuth,
    Path(plan): Path<String>,
    ApiJson(req): ApiJson<PlanUpdate>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::admin_update_plan(&state, &op.caller, &plan, req).await?))
}

pub async fn admin_set_plan(
    State(state): State<AppState>,
    op: OperatorAuth,
    Path(workspace_id): Path<String>,
    ApiJson(req): ApiJson<AdminPlanRequest>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::admin_set_plan(&state, &op.caller, path_id(&workspace_id)?, req).await?))
}

pub async fn admin_set_currency(
    State(state): State<AppState>,
    op: OperatorAuth,
    Path(workspace_id): Path<String>,
    ApiJson(req): ApiJson<service::AdminCurrencyRequest>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::admin_set_currency(&state, &op.caller, path_id(&workspace_id)?, req).await?))
}

/// `POST /v1/admin/platform-payments/{id}/review` (admin.md "Reviewing manual payments").
pub async fn admin_review(
    State(state): State<AppState>,
    op: OperatorAuth,
    Path(payment_id): Path<String>,
    ApiJson(req): ApiJson<crate::platform::review::ReviewRequest>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(crate::platform::review::review(&state, &op.caller, path_id(&payment_id)?, req).await?))
}

pub async fn admin_void(
    State(state): State<AppState>,
    op: OperatorAuth,
    Path(invoice_id): Path<String>,
    ApiJson(req): ApiJson<VoidRequest>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::admin_void(&state, &op.caller, path_id(&invoice_id)?, req).await?))
}
