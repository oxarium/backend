//! End users in the control-plane API (auth.md "Control-plane API",
//! "Permissions", AU-06): lists and detail for the dashboard, CLI and MCP,
//! ban and unban, sign out everywhere, erase and export (UU PDP), and
//! attribute writes by admins. The operations run against the Workspace DB
//! with the same SQL as the auth runtime ([`crate::enduser::users`]).
//!
//! The audit log keeps only user ids, never emails: it is append-only, and
//! an erased user must leave nothing personal behind.

use serde::{Deserialize, Serialize};
use serde_json::value::to_raw_value;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::enduser::attributes::{self, Writer};
use crate::enduser::factors::{self, Ask, Change, Outcome, Owner, Verdict};
use crate::enduser::pages::Lang;
use crate::enduser::users::{self, Export, Fields, Filter};
use crate::enduser::{connect_api, notices, relay, tenant};
use crate::error::{AppError, AppResult, ErrorCode};
use crate::policy::{Access, Action, workspace_access};
use crate::principal::Caller;
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;
use crate::state::AppState;
use crate::validation::{Page, PageRequest, Validator};
use crate::wsdb::{Conn, first};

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

/// The body of a reset of the second step, an account's or a person's.
#[derive(Debug, Default, Deserialize)]
pub struct ResetRequest {
    pub keep_password: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
pub struct EraseRequest {
    pub confirm_email: Option<String>,
}

/// Sign-in configured on the instance and enabled for the workspace; then
/// a connection to its Workspace DB (`409 database_not_ready` while it is
/// being prepared, `503` when it does not answer).
pub(crate) async fn open(state: &AppState, workspace_id: Uuid) -> AppResult<Conn> {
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
async fn with_project_names(state: &AppState, workspace_id: Uuid, mut detail: Fields) -> AppResult<Fields> {
    let Some(field) = detail.get_mut("used_projects") else { return Ok(detail) };
    let mut used: Vec<Value> = serde_json::from_str(field.get()).map_err(AppError::internal)?;
    let id_of = |p: &Value| p["id"].as_str().and_then(|s| Uuid::try_parse(s).ok());
    let ids: Vec<Uuid> = used.iter().filter_map(id_of).collect();
    let names = repo::enduser::project_names(&state.db, workspace_id, &ids).await?;
    // A project deleted since keeps no name; it is left out.
    used.retain_mut(|p| {
        let id = id_of(p);
        match names.iter().find(|project| Some(project.id) == id) {
            Some(project) => {
                p["name"] = json!(project.name);
                true
            }
            None => false,
        }
    });
    *field = to_raw_value(&used).map_err(AppError::internal)?;
    Ok(detail)
}

/// `GET /v1/workspaces/{id}/users/{user_id}?project_id=`.
pub async fn detail(
    state: &AppState,
    caller: &Caller,
    workspace_id: Uuid,
    user_id: Uuid,
    q: DetailQuery,
) -> AppResult<Fields> {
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
    let (user, ended) = users::set_ban(&mut conn, user_id, Some(reason)).await?.ok_or_else(AppError::not_found)?;
    drop(conn);
    ended.tell(state, workspace_id).await;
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
    let (user, _) = users::set_ban(&mut conn, user_id, None).await?.ok_or_else(AppError::not_found)?;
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
    let ended = users::revoke_sessions(&mut conn, user_id).await?.ok_or_else(AppError::not_found)?;
    drop(conn);
    ended.tell(state, workspace_id).await;
    audit(state, caller, workspace_id, "user.sessions_revoked", user_id, json!({})).await
}

/// The answer to a reset.
#[derive(Debug, Serialize)]
pub struct ResetDone {
    /// Something is left to come in with: an address that was proved, a
    /// provider or a password.
    pub way_left: bool,
}

/// What a reset did ([`end_second_step`]).
pub(crate) struct Reset {
    /// Of the audit event.
    pub meta: Value,
    /// Who hears of it, and what.
    pub notice: Option<(String, Change)>,
    /// The person whose password of the workspace's pages went with their account's second step.
    pub person: Option<Uuid>,
    pub done: ResetDone,
}

/// Takes the second step of `owner` away ([`factors::reset`]): `404` without such an owner, `409` when they have none.
/// The caller has checked who may, writes the audit log and sends the mail.
pub(crate) async fn end_second_step(
    state: &AppState,
    workspace_id: Uuid,
    owner: Owner,
    req: &ResetRequest,
) -> AppResult<Reset> {
    let keep_password = req.keep_password.unwrap_or(false);
    let mut conn = open(state, workspace_id).await?;
    let outcome = factors::settle(state, workspace_id, &mut conn, &Ask::of_an_admin(owner), |look| {
        if !look.guarded() && look.passkeys.is_empty() {
            return Err(AppError::conflict(ErrorCode::Conflict, "There is no second step and no passkey to reset."));
        }
        let person = (look.pages_password && !keep_password).then_some(look.user);
        let (writes, left) = factors::reset(owner, look, keep_password);
        Ok(Verdict::Write((look.kinds(&look.all()), person, left), writes))
    })
    .await?;
    drop(conn);
    match outcome {
        Outcome::Written((kinds, person, left), written) => {
            written.ended.tell(state, workspace_id).await;
            let way_left = first(written.results.into_iter().nth(left))?.unwrap_or(false);
            let meta = json!({ "kinds": kinds, "keep_password": keep_password, "way_left": way_left });
            Ok(Reset { meta, notice: written.notice, person, done: ResetDone { way_left } })
        }
        Outcome::Refused(refused) => Err(refused),
        Outcome::Wrong(..) | Outcome::Gone | Outcome::Taken => Err(AppError::not_found()),
    }
}

/// `POST /v1/workspaces/{id}/users/{user_id}/second-step/reset`
/// `{ keep_password }`: the second step that the person set on the sign-in
/// pages. An account's own is reset in its project.
pub async fn reset_second_step(
    state: &AppState,
    caller: &Caller,
    workspace_id: Uuid,
    user_id: Uuid,
    req: ResetRequest,
) -> AppResult<ResetDone> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::EndUserErase)?;
    let workspace = repo::workspaces::get(&state.db, workspace_id).await?.ok_or_else(AppError::not_found)?;
    let Reset { meta, notice, done, .. } = end_second_step(state, workspace_id, Owner::Person(user_id), &req).await?;
    let tenant = tenant(state, &workspace.slug).await?;
    if let (Some(tenant), Some((to, change))) = (tenant, notice) {
        // Nobody knows the person's language here: English, as for every mail that the console causes.
        notices::second_step(state, &tenant, Lang::En, &to, None, change, None);
    }
    audit(state, caller, workspace_id, "user.second_step_reset", user_id, meta).await?;
    Ok(done)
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
    // Every token of each account ends for the Data API too.
    for account in &erased.accounts {
        crate::enduser::ended::account_closed(state, account.project_id, account.id).await;
    }
    // Their analytics too, one erasure per account (insights.md "Who erases").
    crate::analytics::erasure::request_accounts(&state.db, workspace_id, &erased.accounts).await?;
    relay::relay_soon(state, workspace_id);
    let projects = erased.projects;
    audit(state, caller, workspace_id, "user.deleted", user_id, json!({ "projects_told": projects })).await
}

/// `GET /v1/workspaces/{id}/users/{user_id}/export` (humans only).
pub async fn export(state: &AppState, caller: &Caller, workspace_id: Uuid, user_id: Uuid) -> AppResult<Export> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::EndUserErase)?;
    let mut conn = open(state, workspace_id).await?;
    let export = users::export(&mut conn, user_id, &[]).await?.ok_or_else(AppError::not_found)?;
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
) -> AppResult<Fields> {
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
