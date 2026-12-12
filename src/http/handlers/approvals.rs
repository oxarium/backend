use axum::Json;
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use serde::Deserialize;

use crate::domain::ApprovalStatus;
use crate::error::AppResult;
use crate::http::extract::{Auth, Human, OptionalJson};
use crate::http::handlers::{PageQuery, path_id};
use crate::service::approvals::{self, RejectRequest};
use crate::state::AppState;
use crate::validation::Validator;

#[derive(Debug, Default, Deserialize)]
pub struct ApprovalsQuery {
    status: Option<String>,
    /// Only approvals whose resource belongs to this project.
    project_id: Option<String>,
    limit: Option<String>,
    cursor: Option<String>,
}

pub async fn list(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(workspace_id): Path<String>,
    Query(query): Query<ApprovalsQuery>,
) -> AppResult<impl IntoResponse> {
    let workspace_id = path_id(&workspace_id)?;
    let mut v = Validator::new();
    let page = PageQuery { limit: query.limit, cursor: query.cursor }.parse(&mut v);
    let status = query.status.as_deref().filter(|s| !s.is_empty()).and_then(|s| {
        let parsed = ApprovalStatus::parse(s);
        if parsed.is_none() {
            v.error("status", "invalid_value");
        }
        parsed
    });
    let project_id = query.project_id.as_deref().filter(|s| !s.is_empty()).and_then(|raw| {
        let parsed = crate::validation::parse_uuid(raw);
        if parsed.is_none() {
            v.error("project_id", "invalid_format");
        }
        parsed
    });
    v.finish()?;
    Ok(Json(approvals::list(&state, &caller, workspace_id, status, project_id, page).await?))
}

pub async fn get(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(approval_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(approvals::get(&state, &caller, path_id(&approval_id)?).await?))
}

/// Humans only (session cookie).
pub async fn approve(
    State(state): State<AppState>,
    human: Human,
    Path(approval_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(approvals::approve(&state, &human.caller, path_id(&approval_id)?).await?))
}

/// Humans only (session cookie).
pub async fn reject(
    State(state): State<AppState>,
    human: Human,
    Path(approval_id): Path<String>,
    OptionalJson(req): OptionalJson<RejectRequest>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(approvals::reject(&state, &human.caller, path_id(&approval_id)?, req).await?))
}
