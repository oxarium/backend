//! Compute and deploy (`contract/compute.md`, slice 1): services, what each
//! environment runs of them, deployments of pre-built images, the project
//! summary.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use http::header::CACHE_CONTROL;
use serde::Deserialize;

use crate::compute::model::{
    AdminUpdateRuntimeRequest, CreateDeploymentRequest, CreateServiceRequest, PromoteRequest, RestartRequest,
    RollbackRequest, UpdateRuntimeRequest, UpdateServiceRequest,
};
use crate::domain::DeploymentStatus;
use crate::error::{AppError, AppResult};
use crate::http::extract::{ApiJson, Auth, OperatorAuth, OptionalJson};
use crate::http::handlers::{PageQuery, path_id};
use crate::models::DataList;
use crate::service::variables::Outcome;
use crate::service::workspaces::ConfirmNameRequest;
use crate::service::{compute, deployments};
use crate::state::AppState;
use crate::validation::Validator;

fn held<T: serde::Serialize>(outcome: Outcome<T>) -> Response {
    match outcome {
        Outcome::Applied(value) => Json(value).into_response(),
        Outcome::HeldForApproval(approval) => (StatusCode::ACCEPTED, Json(approval)).into_response(),
    }
}

fn held_empty(outcome: Outcome<()>) -> Response {
    match outcome {
        Outcome::Applied(()) => StatusCode::NO_CONTENT.into_response(),
        Outcome::HeldForApproval(approval) => (StatusCode::ACCEPTED, Json(approval)).into_response(),
    }
}

// ------------------------------------------------------------------ service definitions

pub async fn list_services(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(DataList { data: compute::list_services(&state, &caller, path_id(&project_id)?).await? }))
}

pub async fn create_service(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
    ApiJson(req): ApiJson<CreateServiceRequest>,
) -> AppResult<impl IntoResponse> {
    let service = compute::create_service(&state, &caller, path_id(&project_id)?, req).await?;
    Ok((StatusCode::CREATED, Json(service)))
}

pub async fn get_service(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(service_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(compute::get_service(&state, &caller, path_id(&service_id)?).await?))
}

pub async fn update_service(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(service_id): Path<String>,
    ApiJson(req): ApiJson<UpdateServiceRequest>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(compute::update_service(&state, &caller, path_id(&service_id)?, req).await?))
}

/// Humans only (the policy refuses tokens with `403`).
pub async fn delete_service(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(service_id): Path<String>,
    ApiJson(req): ApiJson<ConfirmNameRequest>,
) -> AppResult<impl IntoResponse> {
    compute::delete_service(&state, &caller, path_id(&service_id)?, req).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ------------------------------------------------------------------ service runtimes

pub async fn list_runtimes(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(environment_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(DataList { data: compute::list_runtimes(&state, &caller, path_id(&environment_id)?).await? }))
}

pub async fn get_runtime(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((environment_id, service_id)): Path<(String, String)>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(compute::get_runtime(&state, &caller, path_id(&environment_id)?, path_id(&service_id)?).await?))
}

/// `200` with the runtime when applied, `202` with an approval when held.
pub async fn update_runtime(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((environment_id, service_id)): Path<(String, String)>,
    ApiJson(req): ApiJson<UpdateRuntimeRequest>,
) -> AppResult<Response> {
    let outcome =
        compute::update_runtime(&state, &caller, path_id(&environment_id)?, path_id(&service_id)?, req).await?;
    Ok(held(outcome))
}

pub async fn remove_runtime(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((environment_id, service_id)): Path<(String, String)>,
) -> AppResult<Response> {
    let outcome = compute::remove_runtime(&state, &caller, path_id(&environment_id)?, path_id(&service_id)?).await?;
    Ok(held_empty(outcome))
}

pub async fn list_runs(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((environment_id, service_id)): Path<(String, String)>,
) -> AppResult<impl IntoResponse> {
    let runs = compute::list_runs(&state, &caller, path_id(&environment_id)?, path_id(&service_id)?).await?;
    Ok(Json(DataList { data: runs }))
}

pub async fn run_now(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((environment_id, service_id)): Path<(String, String)>,
) -> AppResult<Response> {
    let outcome = compute::run_now(&state, &caller, path_id(&environment_id)?, path_id(&service_id)?).await?;
    Ok(held_empty(outcome))
}

pub async fn restart(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(environment_id): Path<String>,
    OptionalJson(req): OptionalJson<RestartRequest>,
) -> AppResult<impl IntoResponse> {
    compute::restart(&state, &caller, path_id(&environment_id)?, req).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn admin_update_runtime(
    State(state): State<AppState>,
    operator: OperatorAuth,
    Path((environment_id, service_id)): Path<(String, String)>,
    ApiJson(req): ApiJson<AdminUpdateRuntimeRequest>,
) -> AppResult<impl IntoResponse> {
    let (environment_id, service_id) = (path_id(&environment_id)?, path_id(&service_id)?);
    Ok(Json(compute::admin_update_runtime(&state, &operator.caller, environment_id, service_id, req).await?))
}

// ------------------------------------------------------------------ deployments

#[derive(Debug, Default, Deserialize)]
pub struct DeploymentsQuery {
    status: Option<String>,
    limit: Option<String>,
    cursor: Option<String>,
}

pub async fn list_deployments(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(environment_id): Path<String>,
    Query(query): Query<DeploymentsQuery>,
) -> AppResult<impl IntoResponse> {
    let environment_id = path_id(&environment_id)?;
    let mut v = Validator::new();
    let page = PageQuery { limit: query.limit, cursor: query.cursor }.parse(&mut v);
    let status = query.status.as_deref().filter(|s| !s.is_empty()).and_then(|s| {
        let parsed = DeploymentStatus::parse(s);
        if parsed.is_none() {
            v.error("status", "invalid_value");
        }
        parsed
    });
    v.finish()?;
    Ok(Json(deployments::list(&state, &caller, environment_id, status, page).await?))
}

pub async fn create_deployment(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(environment_id): Path<String>,
    ApiJson(req): ApiJson<CreateDeploymentRequest>,
) -> AppResult<impl IntoResponse> {
    let created = deployments::create(&state, &caller, path_id(&environment_id)?, req).await?;
    Ok((StatusCode::CREATED, Json(created)))
}

pub async fn get_deployment(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(deployment_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(deployments::get(&state, &caller, path_id(&deployment_id)?).await?))
}

pub async fn start_deployment(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(deployment_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(deployments::start(&state, &caller, path_id(&deployment_id)?).await?))
}

pub async fn cancel_deployment(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(deployment_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(deployments::cancel(&state, &caller, path_id(&deployment_id)?).await?))
}

pub async fn promote_deployment(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(deployment_id): Path<String>,
    OptionalJson(req): OptionalJson<PromoteRequest>,
) -> AppResult<impl IntoResponse> {
    let deployment = deployments::promote(&state, &caller, path_id(&deployment_id)?, req).await?;
    Ok((StatusCode::CREATED, Json(deployment)))
}

pub async fn rollback(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(environment_id): Path<String>,
    OptionalJson(req): OptionalJson<RollbackRequest>,
) -> AppResult<impl IntoResponse> {
    let deployment = deployments::rollback(&state, &caller, path_id(&environment_id)?, req).await?;
    Ok((StatusCode::CREATED, Json(deployment)))
}

// ------------------------------------------------------------------ project summary

#[derive(Debug, Default, Deserialize)]
pub struct SummaryQuery {
    environment_id: Option<String>,
}

/// The project Overview in one request; clients may reuse it for 5 s.
pub async fn project_summary(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
    Query(query): Query<SummaryQuery>,
) -> AppResult<impl IntoResponse> {
    let environment_id = match query.environment_id.as_deref().filter(|s| !s.is_empty()) {
        None => None,
        Some(raw) => Some(
            crate::validation::parse_uuid(raw).ok_or_else(|| AppError::field("environment_id", "invalid_format"))?,
        ),
    };
    let summary = compute::project_summary(&state, &caller, path_id(&project_id)?, environment_id).await?;
    Ok(([(CACHE_CONTROL, "private, max-age=5")], Json(summary)))
}
