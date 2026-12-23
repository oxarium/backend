//! End users in the control-plane API (auth.md "Control-plane API",
//! "Permissions", AU-06): lists and detail for the dashboard, CLI and MCP,
//! ban and unban, sign out everywhere, erase and export (UU PDP), and
//! attribute writes by admins. The operations run against the Workspace DB
//! with the same SQL as the auth runtime ([`crate::enduser::users`]).
//!
//! The audit log keeps only user ids, never emails: it is append-only, and
//! an erased user must leave nothing personal behind.

use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::enduser::attributes::{self, Writer};
use crate::enduser::users::{self, Filter};
use crate::enduser::{connect_api, relay};
use crate::error::{AppError, AppResult, ErrorCode};
use crate::policy::{Access, Action, workspace_access};
use crate::principal::Caller;
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;
use crate::service::projects::project_access;
use crate::state::AppState;
use crate::validation::{Page, PageRequest, TimePageRequest, Validator};
use crate::wsdb::Conn;

const REASON_MAX: usize = 200;
const SEARCH_MAX: usize = 100;

#[derive(Debug, Default, Deserialize)]
pub struct ListQuery {
    pub limit: Option<String>,
    pub cursor: Option<String>,
    pub search: Option<String>,
    pub status: Option<String>,
    pub attribute: Option<String>,
    pub value: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct DetailQuery {
    pub project_id: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct BanRequest {
    pub reason: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct EraseRequest {
    pub confirm_email: Option<String>,
}

/// Sign-in configured on the instance and enabled for the workspace; then
/// a connection to its Workspace DB (`409 database_not_ready` while it is
/// being prepared, `503` when it does not answer).
async fn open(state: &AppState, workspace_id: Uuid) -> AppResult<Conn> {
    if !state.config.auth_enabled() {
        return Err(AppError::auth_not_ready());
    }
    if !repo::enduser::is_enabled(&state.db, workspace_id).await? {
        return Err(AppError::auth_disabled());
    }
    connect_api(state, workspace_id).await
}

/// The filters of a list; the page is the caller's (by id, or by when the
/// account joined).
fn filter(v: &mut Validator, q: ListQuery) -> Filter {
    let search = q.search.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
    if search.as_ref().is_some_and(|s| s.chars().count() > SEARCH_MAX || s.chars().any(char::is_control)) {
        v.error("search", "invalid_format");
    }
    let status = match q.status.as_deref() {
        None => None,
        Some(s @ ("active" | "banned")) => Some(s.to_owned()),
        Some(_) => {
            v.error("status", "invalid_value");
            None
        }
    };
    let attribute = crate::enduser::api::attribute_filter(v, q.attribute, q.value);
    Filter { search, status, attribute, ..Filter::default() }
}

/// `GET /v1/workspaces/{id}/users`.
pub async fn list_workspace(
    state: &AppState,
    caller: &Caller,
    workspace_id: Uuid,
    q: ListQuery,
) -> AppResult<Page<Value>> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::WorkspaceEndUserRead)?;
    let mut v = Validator::new();
    let page = PageRequest::parse(&mut v, q.limit.as_deref(), q.cursor.as_deref());
    let f = Filter { before: page.before, limit: page.fetch_limit(), ..filter(&mut v, q) };
    v.finish()?;
    let mut conn = open(state, workspace_id).await?;
    let rows = users::admin_list(&mut conn, None, &f).await?;
    Ok(Page::from_rows(rows, page, crate::enduser::api::value_id))
}

/// `GET /v1/projects/{id}/users`: people who use the project.
pub async fn list_project(state: &AppState, caller: &Caller, project_id: Uuid, q: ListQuery) -> AppResult<Page<Value>> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::EndUserRead, project.id)?;
    let mut v = Validator::new();
    let page = TimePageRequest::parse(&mut v, q.limit.as_deref(), q.cursor.as_deref());
    let f = Filter { before_joined: page.before, limit: page.fetch_limit(), ..filter(&mut v, q) };
    v.finish()?;
    let mut conn = open(state, project.workspace_id).await?;
    let rows = users::admin_list(&mut conn, Some(project.id), &f).await?;
    // By `joined_at`, then `id`.
    Ok(Page::from_rows_by_time(rows, page, |row| Page::<Value>::json_key(row, "joined_at")))
}

/// A project of the workspace the caller may see (`404` otherwise).
async fn project_of(state: &AppState, access: &Access, raw: Option<&str>) -> AppResult<Option<Uuid>> {
    let Some(raw) = raw.filter(|r| !r.is_empty()) else { return Ok(None) };
    let id = Uuid::try_parse(raw).map_err(|_| AppError::field("project_id", "invalid_format"))?;
    match repo::projects::get(&state.db, id).await? {
        Some(p) if p.workspace_id == access.workspace_id => {
            access.ensure_project_visible(p.id)?;
            Ok(Some(p.id))
        }
        _ => Err(AppError::not_found()),
    }
}

/// The detail with the names of the projects used (from the control
/// plane's database, one query).
async fn with_project_names(state: &AppState, workspace_id: Uuid, mut detail: Value) -> AppResult<Value> {
    let ids: Vec<Uuid> = detail["used_projects"]
        .as_array()
        .map(|a| a.iter().filter_map(|p| p["id"].as_str().and_then(|s| Uuid::try_parse(s).ok())).collect())
        .unwrap_or_default();
    let names = repo::enduser::project_names(&state.db, workspace_id, &ids).await?;
    if let Some(list) = detail["used_projects"].as_array_mut() {
        // A project deleted since keeps no name; it is left out.
        list.retain_mut(|p| {
            let id = p["id"].as_str().and_then(|s| Uuid::try_parse(s).ok());
            match names.iter().find(|(pid, _)| Some(*pid) == id) {
                Some((_, name)) => {
                    p["name"] = json!(name);
                    true
                }
                None => false,
            }
        });
    }
    Ok(detail)
}

/// `GET /v1/workspaces/{id}/users/{user_id}?project_id=`.
pub async fn detail(
    state: &AppState,
    caller: &Caller,
    workspace_id: Uuid,
    user_id: Uuid,
    q: DetailQuery,
) -> AppResult<Value> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::WorkspaceEndUserRead)?;
    let project = project_of(state, &access, q.project_id.as_deref()).await?;
    let mut conn = open(state, workspace_id).await?;
    let detail = users::admin_detail(&mut conn, user_id, project).await?.ok_or_else(AppError::not_found)?;
    with_project_names(state, workspace_id, detail).await
}

async fn audit(
    state: &AppState,
    caller: &Caller,
    workspace_id: Uuid,
    action: &'static str,
    user_id: Uuid,
    meta: Value,
) -> AppResult<()> {
    let ctx = AuditCtx::from_caller(caller);
    let name = user_id.to_string();
    repo::audit::insert(
        &state.db,
        &ctx.event(Some(workspace_id), action).resource(Resource::new("end_user", user_id, &name)).meta(meta),
    )
    .await?;
    Ok(())
}

/// Bans and unbans wait for an approval when a token asks (auth.md
/// "Permissions"); an approval names a project and an environment, which a
/// workspace-wide user does not have, so tokens are refused for now.
fn moderation_by_humans(access: &Access) -> AppResult<()> {
    if access.is_token() {
        return Err(AppError::new(
            http::StatusCode::FORBIDDEN,
            ErrorCode::Forbidden,
            "Banning needs an approval, which API tokens cannot request for end users yet: a workspace admin bans in the dashboard.",
        ));
    }
    Ok(())
}

/// `POST /v1/workspaces/{id}/users/{user_id}/ban` `{ reason }`.
pub async fn ban(
    state: &AppState,
    caller: &Caller,
    workspace_id: Uuid,
    user_id: Uuid,
    req: BanRequest,
) -> AppResult<Value> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::EndUserModerate)?;
    moderation_by_humans(&access)?;
    let reason = req.reason.as_deref().map(str::trim).unwrap_or("");
    if reason.is_empty() {
        return Err(AppError::field("reason", "required"));
    }
    if reason.chars().count() > REASON_MAX || reason.chars().any(char::is_control) {
        return Err(AppError::field("reason", "invalid_format"));
    }
    let mut conn = open(state, workspace_id).await?;
    let user = users::set_ban(&mut conn, user_id, Some(reason)).await?.ok_or_else(AppError::not_found)?;
    drop(conn);
    relay::relay_soon(state, workspace_id);
    audit(state, caller, workspace_id, "user.banned", user_id, json!({ "reason": reason })).await?;
    Ok(user)
}

/// `POST /v1/workspaces/{id}/users/{user_id}/unban`.
pub async fn unban(state: &AppState, caller: &Caller, workspace_id: Uuid, user_id: Uuid) -> AppResult<Value> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::EndUserModerate)?;
    moderation_by_humans(&access)?;
    let mut conn = open(state, workspace_id).await?;
    let user = users::set_ban(&mut conn, user_id, None).await?.ok_or_else(AppError::not_found)?;
    drop(conn);
    relay::relay_soon(state, workspace_id);
    audit(state, caller, workspace_id, "user.unbanned", user_id, json!({})).await?;
    Ok(user)
}

/// `POST /v1/workspaces/{id}/users/{user_id}/sessions/revoke`: sign out
/// everywhere (tokens with `auth:write` need no approval for this).
pub async fn revoke_sessions(state: &AppState, caller: &Caller, workspace_id: Uuid, user_id: Uuid) -> AppResult<()> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::EndUserModerate)?;
    let mut conn = open(state, workspace_id).await?;
    if !users::revoke_sessions(&mut conn, user_id).await? {
        return Err(AppError::not_found());
    }
    drop(conn);
    audit(state, caller, workspace_id, "user.sessions_revoked", user_id, json!({})).await
}

/// `DELETE /v1/workspaces/{id}/users/{user_id}` `{ confirm_email }`: erases
/// the user; a human types the email back.
pub async fn erase(
    state: &AppState,
    caller: &Caller,
    workspace_id: Uuid,
    user_id: Uuid,
    req: EraseRequest,
) -> AppResult<()> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::EndUserErase)?;
    let confirm = req.confirm_email.as_deref().map(crate::validation::normalize_email);
    let mut conn = open(state, workspace_id).await?;
    let email = users::email_of(&mut conn, user_id).await?.ok_or_else(AppError::not_found)?;
    if confirm.as_deref() != Some(email.as_str()) {
        return Err(AppError::field("confirm_email", "mismatch"));
    }
    let macs = crate::enduser::flow::Macs::new(crate::enduser::flow::runtime_key(state).await?, workspace_id);
    let erased = users::erase(&mut conn, &macs, user_id).await?.ok_or_else(AppError::not_found)?;
    drop(conn);
    // Their analytics too, one erasure per account (insights.md "Who erases").
    crate::analytics::erasure::request_accounts(&state.db, workspace_id, &erased.accounts).await?;
    relay::relay_soon(state, workspace_id);
    let projects = erased.projects;
    audit(state, caller, workspace_id, "user.deleted", user_id, json!({ "projects_told": projects })).await
}

/// `GET /v1/workspaces/{id}/users/{user_id}/export` (humans only).
pub async fn export(state: &AppState, caller: &Caller, workspace_id: Uuid, user_id: Uuid) -> AppResult<Value> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::EndUserErase)?;
    let mut conn = open(state, workspace_id).await?;
    let export = users::export(&mut conn, user_id).await?.ok_or_else(AppError::not_found)?;
    drop(conn);
    audit(state, caller, workspace_id, "user.exported", user_id, json!({})).await?;
    Ok(export)
}

/// `PATCH /v1/workspaces/{id}/users/{user_id}/attributes?project_id=`
/// `{ name: value | null }`: the admin's write (project-scope attributes
/// need `project_id`). Answers the detail.
pub async fn write_attributes(
    state: &AppState,
    caller: &Caller,
    workspace_id: Uuid,
    user_id: Uuid,
    q: DetailQuery,
    body: Value,
) -> AppResult<Value> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::EndUserAttributesWrite)?;
    let project = project_of(state, &access, q.project_id.as_deref()).await?;
    let requested = attributes::requested(&body, false)?;
    let mut conn = open(state, workspace_id).await?;
    let writable = users::writable(&mut conn, user_id, requested, project, false).await?;
    if !writable.visible {
        return Err(AppError::not_found());
    }
    let writes = attributes::check_all(requested, &writable.definitions, Writer::Admin)?;
    users::write_attributes(&mut conn, user_id, &writes, None).await?;
    let detail = users::admin_detail(&mut conn, user_id, project).await?.ok_or_else(AppError::not_found)?;
    drop(conn);
    relay::relay_soon(state, workspace_id);
    let names: Vec<&String> = requested.keys().collect();
    audit(
        state,
        caller,
        workspace_id,
        "user.attributes_updated",
        user_id,
        json!({ "attributes": names, "project_id": project }),
    )
    .await?;
    with_project_names(state, workspace_id, detail).await
}
