//! Billing, control-plane side (billing.md "Control-plane API").

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use http::header::{CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_SECURITY_POLICY, CONTENT_TYPE, X_CONTENT_TYPE_OPTIONS};
use http::{HeaderMap, HeaderValue, StatusCode};
use serde::Deserialize;
use serde_json::json;

use crate::error::AppResult;
use crate::http::IDEMPOTENCY_KEY;
use crate::http::extract::{ApiJson, Auth};
use crate::http::handlers::path_id;
use crate::service::billing::admin::{
    self, EntitlementChange, MarkRefunded, PaymentsQuery, ReviewRequest, SubscriptionsQuery,
};
use crate::service::billing::connections::{self, ConnectionInput, Scope};
use crate::service::billing::products::{self, ListQuery, ProductInput};
use crate::service::billing::settings::{self, SettingsUpdate};
use crate::service::variables::Outcome;
use crate::state::AppState;

/// Applied (`status`), or held for a human (`202` with the approval).
fn held<T: serde::Serialize>(outcome: Outcome<T>, status: StatusCode) -> Response {
    match outcome {
        Outcome::Applied(value) => (status, Json(value)).into_response(),
        Outcome::HeldForApproval(approval) => (StatusCode::ACCEPTED, Json(approval)).into_response(),
    }
}

pub async fn workspace_connections(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(workspace_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(connections::list_workspace(&state, &caller, path_id(&workspace_id)?).await?))
}

pub async fn put_workspace_connection(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((workspace_id, provider, mode)): Path<(String, String, String)>,
    ApiJson(input): ApiJson<ConnectionInput>,
) -> AppResult<impl IntoResponse> {
    let scope = Scope::Workspace(path_id(&workspace_id)?);
    Ok(held(connections::put(&state, &caller, scope, &provider, &mode, input).await?, StatusCode::OK))
}

pub async fn delete_workspace_connection(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((workspace_id, provider, mode)): Path<(String, String, String)>,
) -> AppResult<impl IntoResponse> {
    connections::delete(&state, &caller, Scope::Workspace(path_id(&workspace_id)?), &provider, &mode).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn project_connections(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(connections::list_project(&state, &caller, path_id(&project_id)?).await?))
}

pub async fn put_project_connection(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((project_id, provider, mode)): Path<(String, String, String)>,
    ApiJson(input): ApiJson<ConnectionInput>,
) -> AppResult<impl IntoResponse> {
    let scope = Scope::Project(path_id(&project_id)?);
    Ok(held(connections::put(&state, &caller, scope, &provider, &mode, input).await?, StatusCode::OK))
}

pub async fn delete_project_connection(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((project_id, provider, mode)): Path<(String, String, String)>,
) -> AppResult<impl IntoResponse> {
    connections::delete(&state, &caller, Scope::Project(path_id(&project_id)?), &provider, &mode).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn settings(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(settings::get(&state, &caller, path_id(&project_id)?).await?))
}

pub async fn update_settings(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
    ApiJson(req): ApiJson<SettingsUpdate>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(settings::update(&state, &caller, path_id(&project_id)?, req).await?))
}

pub async fn products(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
    Query(query): Query<ListQuery>,
) -> AppResult<impl IntoResponse> {
    let data = products::list(&state, &caller, path_id(&project_id)?, query).await?;
    Ok(Json(json!({ "data": data })))
}

pub async fn create_product(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
    ApiJson(input): ApiJson<ProductInput>,
) -> AppResult<impl IntoResponse> {
    Ok(held(products::create(&state, &caller, path_id(&project_id)?, input).await?, StatusCode::CREATED))
}

pub async fn product(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(product_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(products::get(&state, &caller, path_id(&product_id)?).await?))
}

pub async fn update_product(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(product_id): Path<String>,
    ApiJson(input): ApiJson<ProductInput>,
) -> AppResult<impl IntoResponse> {
    Ok(held(products::update(&state, &caller, path_id(&product_id)?, input).await?, StatusCode::OK))
}

pub async fn delete_product(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(product_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    products::delete(&state, &caller, path_id(&product_id)?).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Default, Deserialize)]
pub struct EnvironmentQuery {
    environment_id: Option<String>,
}

pub async fn workspace_summary(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(workspace_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(admin::workspace_summary(&state, &caller, path_id(&workspace_id)?).await?))
}

pub async fn summary(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
    Query(query): Query<EnvironmentQuery>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(admin::summary(&state, &caller, path_id(&project_id)?, query.environment_id.as_deref()).await?))
}

pub async fn payments(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
    Query(query): Query<PaymentsQuery>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(admin::payments(&state, &caller, path_id(&project_id)?, query).await?))
}

pub async fn payment(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((project_id, payment_id)): Path<(String, String)>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(admin::payment(&state, &caller, path_id(&project_id)?, path_id(&payment_id)?).await?))
}

pub async fn review_payment(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((project_id, payment_id)): Path<(String, String)>,
    ApiJson(req): ApiJson<ReviewRequest>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(admin::review(&state, &caller, path_id(&project_id)?, path_id(&payment_id)?, req).await?))
}

pub async fn mark_refunded(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((project_id, payment_id)): Path<(String, String)>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<MarkRefunded>,
) -> AppResult<impl IntoResponse> {
    let key = headers.get(IDEMPOTENCY_KEY).map(|value| value.to_str().unwrap_or(""));
    Ok(Json(admin::mark_refunded(&state, &caller, path_id(&project_id)?, path_id(&payment_id)?, key, req).await?))
}

/// The file itself, never a storage URL; headers as the contract lists them.
pub async fn payment_proof(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((project_id, payment_id)): Path<(String, String)>,
) -> AppResult<Response> {
    let (content_type, bytes) = admin::proof(&state, &caller, path_id(&project_id)?, path_id(&payment_id)?).await?;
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

pub async fn subscriptions(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
    Query(query): Query<SubscriptionsQuery>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(admin::subscriptions(&state, &caller, path_id(&project_id)?, query).await?))
}

pub async fn cancel_subscription(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((project_id, subscription_id)): Path<(String, String)>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(admin::cancel_subscription(&state, &caller, path_id(&project_id)?, path_id(&subscription_id)?).await?))
}

pub async fn user_entitlements(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((project_id, user_id)): Path<(String, String)>,
    Query(query): Query<EnvironmentQuery>,
) -> AppResult<impl IntoResponse> {
    let data = admin::entitlements(
        &state,
        &caller,
        path_id(&project_id)?,
        path_id(&user_id)?,
        query.environment_id.as_deref(),
    )
    .await?;
    Ok(Json(json!({ "data": data })))
}

pub async fn change_entitlement(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((project_id, user_id)): Path<(String, String)>,
    ApiJson(req): ApiJson<EntitlementChange>,
) -> AppResult<impl IntoResponse> {
    Ok(match admin::change_entitlement(&state, &caller, path_id(&project_id)?, path_id(&user_id)?, req).await? {
        Outcome::Applied(data) => Json(json!({ "data": data })).into_response(),
        Outcome::HeldForApproval(approval) => (StatusCode::ACCEPTED, Json(approval)).into_response(),
    })
}
