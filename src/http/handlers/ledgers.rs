//! Ledgers, control-plane side (billing.md "Control-plane API").

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use http::{HeaderMap, StatusCode};
use serde_json::json;

use crate::error::AppResult;
use crate::http::IDEMPOTENCY_KEY;
use crate::http::extract::{ApiJson, Auth};
use crate::http::handlers::path_id;
use crate::service::ledgers::{
    self as service, BalancesQuery, EntriesQuery, LedgerUpdate, MoveRequest, NewLedgerRequest,
};
use crate::service::variables::Outcome;
use crate::state::AppState;

/// The request's `Idempotency-Key`, if it is a header value at all.
pub fn idempotency_key(headers: &HeaderMap) -> Option<&str> {
    headers.get(IDEMPOTENCY_KEY).map(|value| value.to_str().unwrap_or(""))
}

pub async fn list(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(workspace_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    let data = service::list(&state, &caller, path_id(&workspace_id)?).await?;
    Ok(Json(json!({ "data": data })))
}

pub async fn create(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(workspace_id): Path<String>,
    ApiJson(req): ApiJson<NewLedgerRequest>,
) -> AppResult<impl IntoResponse> {
    let ledger = service::create(&state, &caller, path_id(&workspace_id)?, req).await?;
    Ok((StatusCode::CREATED, Json(ledger)))
}

pub async fn update(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((workspace_id, ledger)): Path<(String, String)>,
    ApiJson(req): ApiJson<LedgerUpdate>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::update(&state, &caller, path_id(&workspace_id)?, &ledger, req).await?))
}

pub async fn delete(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((workspace_id, ledger)): Path<(String, String)>,
) -> AppResult<impl IntoResponse> {
    service::delete(&state, &caller, path_id(&workspace_id)?, &ledger).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn balances(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((workspace_id, ledger)): Path<(String, String)>,
    Query(query): Query<BalancesQuery>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::balances(&state, &caller, path_id(&workspace_id)?, &ledger, query).await?))
}

pub async fn entries(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((workspace_id, ledger)): Path<(String, String)>,
    Query(query): Query<EntriesQuery>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::entries(&state, &caller, path_id(&workspace_id)?, &ledger, query).await?))
}

pub async fn adjust(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((workspace_id, ledger)): Path<(String, String)>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<MoveRequest>,
) -> AppResult<impl IntoResponse> {
    let key = idempotency_key(&headers);
    Ok(match service::adjust(&state, &caller, path_id(&workspace_id)?, &ledger, key, req).await? {
        Outcome::Applied(entry) => Json(entry).into_response(),
        Outcome::HeldForApproval(approval) => (StatusCode::ACCEPTED, Json(approval)).into_response(),
    })
}

pub async fn user_balances(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((workspace_id, user_id)): Path<(String, String)>,
) -> AppResult<impl IntoResponse> {
    let data = service::user_balances(&state, &caller, path_id(&workspace_id)?, path_id(&user_id)?).await?;
    Ok(Json(json!({ "data": data })))
}
