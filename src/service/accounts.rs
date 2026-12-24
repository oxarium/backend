//! The accounts of one project in the control-plane API (openapi
//! `/v1/projects/{project_id}/users…`): the list and the page of one
//! account. The work is the auth runtime's ([`crate::enduser::accounts`]);
//! an account is found by its id in this project only.

use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::enduser::accounts::{self, Filter};
use crate::enduser::gotrue::admin::write::{Invite, InviteFailure, Who, invite_account};
use crate::enduser::store::{self, KeyAccount, NewAccount};
use crate::enduser::web::{self, Ctx};
use crate::enduser::{member, relay, signin};
use crate::error::{AppError, AppResult, ErrorCode};
use crate::policy::{Access, Action};
use crate::principal::Caller;
use crate::repo::projects::ProjectRow;
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;
use crate::service::projects::project_access;
use crate::service::users::{ListQuery, open};
use crate::state::AppState;
use crate::validation::{Page, TimePageRequest, Validator};

const SEARCH_MAX: usize = 100;

fn filter(v: &mut Validator, q: ListQuery, page: &TimePageRequest) -> Filter {
    let search = q.search.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
    if search.as_ref().is_some_and(|s| s.chars().count() > SEARCH_MAX || s.chars().any(char::is_control)) {
        v.error("search", "invalid_format");
    }
    let status = match q.status.as_deref() {
        None => None,
        Some(s @ ("active" | "unconfirmed" | "anonymous" | "banned")) => Some(s.to_owned()),
        Some(_) => {
            v.error("status", "invalid_value");
            None
        }
    };
    let attribute = crate::enduser::api::attribute_filter(v, q.attribute, q.value);
    Filter { search, status, attribute, before: page.before, limit: page.fetch_limit() }
}

/// `GET /v1/projects/{id}/users`: the project's accounts, by when they
/// joined, then by id, the newest first; the total on the first page.
pub async fn list(state: &AppState, caller: &Caller, project_id: Uuid, q: ListQuery) -> AppResult<Value> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::EndUserRead, project.id)?;
    let mut v = Validator::new();
    let page = TimePageRequest::parse(&mut v, q.limit.as_deref(), q.cursor.as_deref());
    let f = filter(&mut v, q, &page);
    v.finish()?;
    let mut conn = open(state, project.workspace_id).await?;
    let listed = accounts::list(&mut conn, project.id, &f).await?;
    drop(conn);
    let first = f.before.is_none();
    let page = Page::from_rows_by_time(listed.rows, page, |row| Page::<Value>::json_key(row, "joined_at"));
    let mut answer = json!({ "data": page.data, "next_cursor": page.next_cursor });
    if let (true, Some(total)) = (first, listed.total) {
        answer["total"] = json!(total);
    }
    Ok(answer)
}

/// `GET /v1/projects/{id}/users/{user_id}`: one account by its id in this
/// project; another project's, a person's id and an unknown one: `404`.
pub async fn detail(state: &AppState, caller: &Caller, project_id: Uuid, id: Uuid) -> AppResult<Value> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::EndUserRead, project.id)?;
    let mut conn = open(state, project.workspace_id).await?;
    accounts::detail(&mut conn, project.id, id).await?.ok_or_else(AppError::not_found)
}

#[derive(Debug, Default, Deserialize)]
pub struct CreateRequest {
    pub email: Option<String>,
    pub invite: Option<bool>,
    pub password: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct DeleteRequest {
    pub confirm: Option<String>,
}

/// A person in the console changes an account: an admin of the
/// workspace; a token is refused (human-only).
fn admin_only(access: &Access) -> AppResult<()> {
    access.require(Action::EndUserErase)
}

/// The context of the project's API host for a console call.
async fn console_ctx(state: &AppState, caller: &Caller, project: &ProjectRow) -> AppResult<Ctx> {
    Ctx::console(state, &project.project_ref, caller.ip).await?.ok_or_else(AppError::auth_disabled)
}

/// The audit event of a console change of the account `id` of `project`,
/// with the person as its actor; the names of the fields given, never a
/// value. The same actions as the key's calls.
async fn audit(state: &AppState, caller: &Caller, project: &ProjectRow, action: &'static str, id: Uuid, meta: Value) {
    let ctx = AuditCtx::from_caller(caller);
    let mut event =
        ctx.event(Some(project.workspace_id), action).resource(Resource::new("end_user", id, "")).meta(meta);
    event.project_id = Some(project.id);
    if let Err(err) = repo::audit::insert(&state.db, &event).await {
        tracing::error!(error = %err, action, "the audit event of a console account change was not written");
    }
}

fn taken() -> AppError {
    AppError::conflict(ErrorCode::EmailTaken, "An account of this project has this address.")
}

/// `POST /v1/projects/{id}/users` `{ email, invite, password? }`: adds an
/// account (its address confirmed by the admin) or invites one (a mail,
/// good for seven days). `email_taken` names this project's accounts only;
/// whether the workspace knows the address elsewhere is never told. An
/// account that is there and not confirmed is invited again: `200`.
pub async fn create(
    state: &AppState,
    caller: &Caller,
    project_id: Uuid,
    req: CreateRequest,
) -> AppResult<(http::StatusCode, Value)> {
    let (project, access) = project_access(state, caller, project_id).await?;
    admin_only(&access)?;
    let mut v = Validator::new();
    let email = req.email.as_deref().and_then(web::email);
    if email.is_none() {
        v.error("email", if req.email.is_none() { "required" } else { "invalid_format" });
    }
    if req.invite.is_none() {
        v.error("invite", "required");
    }
    let password = req.password.filter(|p| !p.is_empty());
    if req.invite == Some(true) && password.is_some() {
        v.error("password", "not_allowed");
    }
    if password.as_ref().is_some_and(|p| p.chars().count() > 128) {
        v.error("password", "too_long");
    }
    v.finish()?;
    let (Some(email), Some(invite)) = (email, req.invite) else { return Err(AppError::field("email", "required")) };
    let ctx = console_ctx(state, caller, &project).await?;
    let client = web::client_of(state, &ctx, &project.project_ref).await?.ok_or_else(AppError::auth_disabled)?;
    let answer = accounts::account_sql();
    let fields: Vec<&str> = [("email", true), ("invite", true), ("password", password.is_some())]
        .into_iter()
        .filter(|f| f.1)
        .map(|f| f.0)
        .collect();
    if invite {
        let redirect = crate::enduser::gotrue::redirect_of(&ctx, &client, None)
            .map_err(|_| AppError::conflict(ErrorCode::Conflict, "The project has no redirect URI for the link."))?;
        let metadata = json!({});
        let i = Invite { email: &email, metadata: &metadata, client: &client, redirect };
        let invited = match invite_account(state, &ctx, Who::Console, &i, &answer).await {
            Ok(invited) => invited,
            Err(InviteFailure::Confirmed) => return Err(taken()),
            Err(InviteFailure::Limited) => return Err(AppError::rate_limited(60)),
            Err(InviteFailure::Mail) => return Err(AppError::overloaded()),
            Err(InviteFailure::App(err)) => return Err(err),
        };
        let body = invited.answer.map(|a| a.get().to_owned()).ok_or_else(|| AppError::internal("no account"))?;
        audit(state, caller, &project, "auth.user_invited", invited.id, json!({ "fields": fields })).await;
        let status = if invited.new { http::StatusCode::CREATED } else { http::StatusCode::OK };
        return Ok((status, serde_json::from_str(&body).map_err(AppError::internal)?));
    }
    let hash = match &password {
        None => None,
        Some(password) => {
            let min = usize::try_from(client.row.password_min_length).unwrap_or(signin::PASSWORD_MIN);
            if !signin::weak_reasons(password, &email, min).is_empty() {
                return Err(AppError::field("password", "too_weak"));
            }
            Some(state.passwords.hash_behind(password.clone(), project.id).await?)
        }
    };
    let none = json!({});
    let account = NewAccount {
        project: project.id,
        email: Some(&email),
        metadata: &none,
        password_hash: hash.as_deref(),
        scopes: crate::enduser::gotrue::SCOPE,
        preview: false,
        outside: None,
        key: Some(KeyAccount {
            id: None,
            confirm: true,
            app_metadata: &none,
            banned_until: None,
            audit: None,
            by: Who::Console.by(),
        }),
    };
    let mut conn = open(state, project.workspace_id).await?;
    let made = store::create_account(&mut conn, &ctx.macs, &account).await?.ok_or_else(taken)?;
    let body: Value = conn.query_one(&answer, crate::params![project.id, made.id]).await?;
    drop(conn);
    relay::relay_soon(state, project.workspace_id);
    audit(state, caller, &project, "auth.user_created", made.id, json!({ "fields": fields })).await;
    Ok((http::StatusCode::CREATED, body))
}

/// `DELETE /v1/projects/{id}/users/{user_id}` `{ confirm }`: ends the
/// account in this project for good, as the key's `deleteUser`; the person
/// goes with their last account only when nothing else is theirs. A human
/// types the address back, or the id of an account without one.
pub async fn delete(
    state: &AppState,
    caller: &Caller,
    project_id: Uuid,
    id: Uuid,
    req: DeleteRequest,
) -> AppResult<()> {
    #[derive(Deserialize)]
    struct Found {
        holder: Uuid,
        email: Option<String>,
    }
    let (project, access) = project_access(state, caller, project_id).await?;
    admin_only(&access)?;
    let confirm = req.confirm.as_deref().map(str::trim).filter(|c| !c.is_empty());
    let Some(confirm) = confirm else { return Err(AppError::field("confirm", "required")) };
    let mut conn = open(state, project.workspace_id).await?;
    let found: Found = conn
        .query_opt(&accounts::holder_sql(), crate::params![project.id, id])
        .await?
        .ok_or_else(AppError::not_found)?;
    let expected = found.email.clone().unwrap_or_else(|| id.to_string());
    if crate::validation::normalize_email(confirm) != expected && confirm != expected {
        return Err(AppError::field("confirm", "mismatch"));
    }
    if member::end_account_told(&mut conn, project.id, found.holder, None).await? == member::Ended::NoAccount {
        return Err(AppError::not_found());
    }
    drop(conn);
    relay::relay_soon(state, project.workspace_id);
    audit(state, caller, &project, "auth.user_deleted", id, json!({ "soft": false })).await;
    Ok(())
}
