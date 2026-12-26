//! `/v1/workspaces/*`: workspaces, members, invitations, tokens, audit.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use http::StatusCode;
use serde::Deserialize;

use crate::domain::ActorType;
use crate::error::AppResult;
use crate::http::extract::{ApiJson, Auth, FlatJson, Human};
use crate::http::handlers::{PageQuery, path_id};
use crate::models::DataList;
use crate::repo::audit::Filter;
use crate::service::invitations::CreateInvitationRequest;
use crate::service::members::RoleRequest;
use crate::service::tokens::CreateTokenRequest;
use crate::service::workspaces::{ConfirmNameRequest, NameRequest};
use crate::service::{audit, invitations, members, tokens, workspaces};
use crate::state::AppState;
use crate::validation::{Validator, parse_uuid};

pub async fn list(State(state): State<AppState>, Auth(caller): Auth) -> AppResult<impl IntoResponse> {
    Ok(Json(DataList { data: workspaces::list(&state, &caller).await? }))
}

pub async fn create(
    State(state): State<AppState>,
    human: Human,
    headers: axum::http::HeaderMap,
    ApiJson(req): ApiJson<workspaces::CreateRequest>,
) -> AppResult<impl IntoResponse> {
    let language = headers.get(axum::http::header::ACCEPT_LANGUAGE).and_then(|v| v.to_str().ok());
    Ok((StatusCode::CREATED, Json(workspaces::create(&state, &human.account, &human.caller, req, language).await?)))
}

pub async fn get(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(workspace_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(workspaces::get(&state, &caller, path_id(&workspace_id)?).await?))
}

pub async fn rename(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(workspace_id): Path<String>,
    FlatJson(req): FlatJson<NameRequest>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(workspaces::rename(&state, &caller, path_id(&workspace_id)?, req).await?))
}

pub async fn delete(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(workspace_id): Path<String>,
    ApiJson(req): ApiJson<ConfirmNameRequest>,
) -> AppResult<impl IntoResponse> {
    caller.recent(&state).await?;
    let workspace = workspaces::delete(&state, &caller, path_id(&workspace_id)?, req).await?;
    Ok((StatusCode::ACCEPTED, Json(workspace)))
}

/// `POST /v1/workspaces/{id}/restore` (leaving.md).
pub async fn restore(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(workspace_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(crate::service::leaving::restore(&state, &caller, path_id(&workspace_id)?).await?))
}

/// `POST /v1/admin/workspaces/{id}/restore` (operators).
pub async fn admin_restore(
    State(state): State<AppState>,
    op: crate::http::extract::OperatorAuth,
    Path(workspace_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(crate::service::leaving::admin_restore(&state, &op.caller, path_id(&workspace_id)?).await?))
}

pub async fn exports(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(workspace_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    let data = crate::service::leaving::exports(&state, &caller, path_id(&workspace_id)?).await?;
    Ok(Json(serde_json::json!({ "data": data })))
}

pub async fn request_export(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(workspace_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    let export = crate::service::leaving::request_export(&state, &caller, path_id(&workspace_id)?).await?;
    Ok((StatusCode::ACCEPTED, Json(export)))
}

pub async fn summary(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(workspace_id): Path<String>,
    Query(query): Query<crate::service::workspace_summary::SummaryQuery>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(crate::service::workspace_summary::get(&state, &caller, path_id(&workspace_id)?, query).await?))
}

// ------------------------------------------------------------------ members

pub async fn list_members(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(workspace_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(DataList { data: members::list(&state, &caller, path_id(&workspace_id)?).await? }))
}

pub async fn change_member_role(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((workspace_id, account_id)): Path<(String, String)>,
    ApiJson(req): ApiJson<RoleRequest>,
) -> AppResult<impl IntoResponse> {
    if members::gives_admin(req.role.as_deref()) {
        caller.recent(&state).await?;
    }
    Ok(Json(members::change_role(&state, &caller, path_id(&workspace_id)?, path_id(&account_id)?, req).await?))
}

pub async fn remove_member(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((workspace_id, account_id)): Path<(String, String)>,
) -> AppResult<StatusCode> {
    members::remove(&state, &caller, path_id(&workspace_id)?, path_id(&account_id)?).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ------------------------------------------------------------------ invitations

pub async fn list_invitations(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(workspace_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(DataList { data: invitations::list(&state, &caller, path_id(&workspace_id)?).await? }))
}

pub async fn create_invitation(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(workspace_id): Path<String>,
    ApiJson(req): ApiJson<CreateInvitationRequest>,
) -> AppResult<impl IntoResponse> {
    if members::gives_admin(req.role.as_deref()) {
        caller.recent(&state).await?;
    }
    Ok((StatusCode::CREATED, Json(invitations::create(&state, &caller, path_id(&workspace_id)?, req).await?)))
}

pub async fn revoke_invitation(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((workspace_id, invitation_id)): Path<(String, String)>,
) -> AppResult<StatusCode> {
    invitations::revoke(&state, &caller, path_id(&workspace_id)?, path_id(&invitation_id)?).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ------------------------------------------------------------------ tokens

pub async fn list_tokens(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(workspace_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(DataList { data: tokens::list(&state, &caller, path_id(&workspace_id)?).await? }))
}

pub async fn create_token(
    State(state): State<AppState>,
    human: Human,
    Path(workspace_id): Path<String>,
    ApiJson(req): ApiJson<CreateTokenRequest>,
) -> AppResult<impl IntoResponse> {
    human.caller.recent(&state).await?;
    let created = tokens::create(&state, &human.account, &human.caller, path_id(&workspace_id)?, req).await?;
    Ok((StatusCode::CREATED, Json(created)))
}

pub async fn revoke_token(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((workspace_id, token_id)): Path<(String, String)>,
) -> AppResult<StatusCode> {
    tokens::revoke(&state, &caller, path_id(&workspace_id)?, path_id(&token_id)?).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ------------------------------------------------------------------ audit

#[derive(Debug, Default, Deserialize)]
pub struct AuditQuery {
    limit: Option<String>,
    cursor: Option<String>,
    action: Option<String>,
    actor_type: Option<String>,
    project_id: Option<String>,
}

pub async fn audit(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(workspace_id): Path<String>,
    Query(query): Query<AuditQuery>,
) -> AppResult<impl IntoResponse> {
    let workspace_id = path_id(&workspace_id)?;
    let mut v = Validator::new();
    let page = PageQuery { limit: query.limit, cursor: query.cursor }.parse(&mut v);
    let action_prefix = query.action.filter(|a| !a.is_empty());
    if action_prefix.as_ref().is_some_and(|a| a.chars().count() > 64) {
        v.error("action", "too_long");
    }
    let actor_type = query.actor_type.as_deref().filter(|t| !t.is_empty()).and_then(|t| {
        let parsed = ActorType::parse(t);
        if parsed.is_none() {
            v.error("actor_type", "invalid_value");
        }
        parsed
    });
    let project_id = query.project_id.as_deref().filter(|p| !p.is_empty()).and_then(|p| {
        let parsed = parse_uuid(p);
        if parsed.is_none() {
            v.error("project_id", "invalid_format");
        }
        parsed
    });
    v.finish()?;
    let filter = Filter { action_prefix, actor_type, project_id };
    Ok(Json(audit::list(&state, &caller, workspace_id, filter, page).await?))
}
