//! Compute and deploy (`contract/compute.md`, slice 1): services, what each
//! environment runs of them, deployments of pre-built images, the project
//! summary.

use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use http::StatusCode;
use http::header::CACHE_CONTROL;
use serde::Deserialize;

use crate::compute::model::{
    AdminUpdateRuntimeRequest, CreateDeploymentRequest, CreateServiceRequest, DeleteServiceRequest, PromoteRequest,
    RestartRequest, RollbackRequest, UpdateRuntimeRequest, UpdateServiceRequest,
};
use crate::domain::DeploymentStatus;
use crate::error::{AppError, AppResult};
use crate::http::extract::{ApiJson, Auth, OperatorAuth, OptionalJson};
use crate::http::handlers::{PageQuery, path_id};
use crate::models::DataList;
use crate::service::variables::Outcome;
use crate::service::workspaces::ConfirmNameRequest;
use crate::service::{compute, deployments, disks, domains, logs, registry, settings};
use crate::state::AppState;
use crate::validation::{Validator, parse_uuid};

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

// ------------------------------------------------------------------ compute sizes

#[derive(Debug, Deserialize)]
pub struct SizesQuery {
    pub workspace_id: Option<String>,
}

/// `GET /v1/compute/sizes` (compute.md "Compute sizes").
pub async fn sizes(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Query(query): Query<SizesQuery>,
) -> AppResult<impl IntoResponse> {
    let workspace_id = query.workspace_id.as_deref().map(path_id).transpose()?;
    Ok(Json(DataList { data: compute::sizes(&state, &caller, workspace_id).await? }))
}

// ------------------------------------------------------------------ service definitions

pub async fn list_services(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(compute::list_services(&state, &caller, path_id(&project_id)?).await?))
}

pub async fn create_service(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
    ApiJson(req): ApiJson<CreateServiceRequest>,
) -> AppResult<impl IntoResponse> {
    Ok(match compute::create_service(&state, &caller, path_id(&project_id)?, req).await? {
        Outcome::Applied(service) => (StatusCode::CREATED, Json(service)).into_response(),
        waits => held(waits),
    })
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
    Ok(held(compute::update_service(&state, &caller, path_id(&service_id)?, req).await?))
}

/// Humans only (the policy refuses tokens with `403`).
pub async fn delete_service(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(service_id): Path<String>,
    ApiJson(req): ApiJson<DeleteServiceRequest>,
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

pub async fn list_disks(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(environment_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(DataList { data: disks::list(&state, &caller, path_id(&environment_id)?).await? }))
}

pub async fn delete_disk(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((environment_id, disk_id)): Path<(String, String)>,
    ApiJson(req): ApiJson<ConfirmNameRequest>,
) -> AppResult<StatusCode> {
    disks::delete(&state, &caller, path_id(&environment_id)?, path_id(&disk_id)?, req).await?;
    Ok(StatusCode::NO_CONTENT)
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

/// `POST /v1/environments/{id}/services/{service_id}/pause` (compute.md "Plan limits").
pub async fn pause(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((environment_id, service_id)): Path<(String, String)>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(compute::pause(&state, &caller, path_id(&environment_id)?, path_id(&service_id)?).await?))
}

/// `POST /v1/environments/{id}/services/{service_id}/resume` (compute.md "Plan limits").
pub async fn resume(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((environment_id, service_id)): Path<(String, String)>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(compute::resume(&state, &caller, path_id(&environment_id)?, path_id(&service_id)?).await?))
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
    addon_id: Option<String>,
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
    let addon_id = query.addon_id.as_deref().filter(|id| !id.is_empty()).and_then(|id| {
        let parsed = parse_uuid(id);
        if parsed.is_none() {
            v.error("addon_id", "invalid_format");
        }
        parsed
    });
    v.finish()?;
    Ok(Json(deployments::list(&state, &caller, environment_id, addon_id, status, page).await?))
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
    let deployment = deployments::get(&state, &caller, path_id(&deployment_id)?).await?;
    if deployment.status == DeploymentStatus::Ready {
        state.compute.reached.everywhere(deployment.id).await;
    }
    Ok(Json(deployment))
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

// ------------------------------------------------------------------ metrics

#[derive(Debug, Default, Deserialize)]
pub struct MetricsQuery {
    environment_id: Option<String>,
    range: Option<String>,
}

/// A service's series in one environment (OB-01).
pub async fn service_metrics(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(service_id): Path<String>,
    Query(query): Query<MetricsQuery>,
) -> AppResult<impl IntoResponse> {
    let environment_id = query
        .environment_id
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::field("environment_id", "required"))?;
    let environment_id = crate::validation::parse_uuid(environment_id)
        .ok_or_else(|| AppError::field("environment_id", "invalid_format"))?;
    let service_id = path_id(&service_id)?;
    let metrics =
        crate::service::service_metrics::metrics(&state, &caller, service_id, environment_id, query.range.as_deref())
            .await?;
    Ok(Json(metrics))
}

// ------------------------------------------------------------------ registry

pub async fn list_registry_credentials(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    crate::compute::Part::Registries.require(&state)?;
    Ok(Json(DataList { data: registry::list(&state, &caller, path_id(&project_id)?).await? }))
}

pub async fn set_registry_credential(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((project_id, host)): Path<(String, String)>,
    ApiJson(req): ApiJson<registry::SetRegistryCredentialRequest>,
) -> AppResult<impl IntoResponse> {
    crate::compute::Part::Registries.require(&state)?;
    registry::set(&state, &caller, path_id(&project_id)?, &host, req).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn delete_registry_credential(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((project_id, host)): Path<(String, String)>,
) -> AppResult<impl IntoResponse> {
    crate::compute::Part::Registries.require(&state)?;
    registry::delete(&state, &caller, path_id(&project_id)?, &host).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /v1/registry/jwks`: the public keys registry tokens are verified
/// with (the registry's `auth.token.jwks`). Public; `501` on an instance
/// without a registry.
pub async fn registry_jwks(State(state): State<AppState>) -> AppResult<impl IntoResponse> {
    if !crate::compute::Part::Registries.on(&state) || state.config.compute.registry_host.is_none() {
        return Err(AppError::not_supported("a registry"));
    }
    let signer = crate::compute::registry::signer(&state).await?;
    Ok(([(CACHE_CONTROL, "public, max-age=300")], Json(signer.jwks())))
}

/// `POST /v1/registry/token`: the OAuth2 form of the token service is not
/// offered. `404` makes docker and BuildKit use the `GET`; the request's
/// body, credentials and cookies are not read.
pub async fn registry_token_oauth() -> AppError {
    AppError::not_found()
}

/// `GET /v1/registry/token`: Docker token authentication (HTTP Basic, no
/// cookie). `scope` may repeat. Never cached.
pub async fn registry_token(
    State(state): State<AppState>,
    crate::http::extract::Client(client): crate::http::extract::Client,
    headers: http::HeaderMap,
    uri: http::Uri,
) -> Response {
    let mut service = None;
    let mut scopes = Vec::new();
    for (key, value) in url::form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes()).take(32) {
        match &*key {
            "service" => service = Some(value.into_owned()),
            "scope" => scopes.push(value.into_owned()),
            _ => {}
        }
    }
    let authorization = headers.get(http::header::AUTHORIZATION).and_then(|v| v.to_str().ok());
    let answer =
        crate::compute::registry::token_service(&state, authorization, client.ip, service.as_deref(), &scopes).await;
    match answer {
        Ok(answer) => {
            let issued = answer.issued_at.format(&time::format_description::well_known::Rfc3339).unwrap_or_default();
            let body = serde_json::json!({
                "token": answer.token, "access_token": answer.token,
                "expires_in": answer.expires_in, "issued_at": issued,
            });
            ([(CACHE_CONTROL, "no-store")], Json(body)).into_response()
        }
        Err(err) => {
            let unauthenticated = err.code() == crate::error::ErrorCode::Unauthenticated;
            let mut response = err.into_response();
            if unauthenticated {
                response.headers_mut().insert(
                    http::header::WWW_AUTHENTICATE,
                    http::HeaderValue::from_static("Basic realm=\"oxarium registry\""),
                );
            }
            response
        }
    }
}

// ------------------------------------------------------------------ deploy settings

pub async fn get_deploy_settings(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    crate::compute::Part::Deploys.require(&state)?;
    Ok(Json(settings::get(&state, &caller, path_id(&project_id)?).await?))
}

pub async fn update_deploy_settings(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
    ApiJson(req): ApiJson<settings::UpdateDeploySettingsRequest>,
) -> AppResult<impl IntoResponse> {
    crate::compute::Part::Deploys.require(&state)?;
    Ok(Json(settings::update(&state, &caller, path_id(&project_id)?, req).await?))
}

// ------------------------------------------------------------------ domains

pub async fn list_domains(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(environment_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    crate::compute::Part::Domains.require(&state)?;
    Ok(Json(DataList { data: domains::list(&state, &caller, path_id(&environment_id)?).await? }))
}

pub async fn create_domain(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(environment_id): Path<String>,
    ApiJson(req): ApiJson<domains::CreateDomainRequest>,
) -> AppResult<impl IntoResponse> {
    crate::compute::Part::Domains.require(&state)?;
    let domain = domains::create(&state, &caller, path_id(&environment_id)?, req).await?;
    Ok((StatusCode::CREATED, Json(domain)))
}

pub async fn get_domain(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(domain_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    crate::compute::Part::Domains.require(&state)?;
    Ok(Json(domains::get(&state, &caller, path_id(&domain_id)?).await?))
}

pub async fn verify_domain(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(domain_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    crate::compute::Part::Domains.require(&state)?;
    Ok(Json(domains::verify(&state, &caller, path_id(&domain_id)?).await?))
}

pub async fn delete_domain(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(domain_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    crate::compute::Part::Domains.require(&state)?;
    domains::delete(&state, &caller, path_id(&domain_id)?).await?;
    Ok(StatusCode::NO_CONTENT)
}

// --------------------------------------------------------------------- logs

pub async fn environment_logs(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(environment_id): Path<String>,
    Query(query): Query<logs::LogsQuery>,
) -> AppResult<impl IntoResponse> {
    crate::compute::Part::Logs.require(&state)?;
    let place = state.answers.begin(Some(caller.principal.person()));
    let page = logs::search(&state, &caller, path_id(&environment_id)?, query, &place).await?;
    Ok((Extension(place), page))
}

pub async fn deployment_logs(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(deployment_id): Path<String>,
    Query(query): Query<logs::LogsQuery>,
) -> AppResult<impl IntoResponse> {
    crate::compute::Part::Logs.require(&state)?;
    let place = state.answers.begin(Some(caller.principal.person()));
    let page = logs::of_deployment(&state, &caller, path_id(&deployment_id)?, query, &place).await?;
    Ok((Extension(place), page))
}

pub async fn stream_logs(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(environment_id): Path<String>,
    Query(query): Query<logs::StreamQuery>,
) -> AppResult<axum::response::Response> {
    crate::compute::Part::Logs.require(&state)?;
    logs::stream(&state, &caller, path_id(&environment_id)?, query).await
}
