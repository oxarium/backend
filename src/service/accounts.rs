//! The accounts of one project in the control-plane API (openapi
//! `/v1/projects/{project_id}/users…`): the list and the page of one
//! account. The work is the auth runtime's ([`crate::enduser::accounts`]);
//! an account is found by its id in this project only.

use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::domain::ApprovalAction;
use crate::enduser::accounts::{self, Filter};
use crate::enduser::attributes::Writer;
use crate::enduser::factors::Owner;
use crate::enduser::gotrue::admin::write::{Invite, InviteFailure, Who, invite_account};
use crate::enduser::store::{self, KeyAccount, NewAccount};
use crate::enduser::users::Fields;
use crate::enduser::web::{self, Ctx};
use crate::enduser::{ended, member, notices, relay, signin};
use crate::error::{AppError, AppResult, ErrorCode};
use crate::models::Approval;
use crate::policy::{Access, Action};
use crate::principal::Caller;
use crate::repo::projects::ProjectRow;
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;
use crate::service::projects::project_access;
use crate::service::users::{ListQuery, Reset, ResetDone, ResetRequest, end_second_step, open};
use crate::state::AppState;
use crate::validation::{Page, TimePageRequest, Validator};
use crate::wsdb::{Json, first};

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
pub async fn detail(state: &AppState, caller: &Caller, project_id: Uuid, id: Uuid) -> AppResult<Fields> {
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
    audit_in(state, caller, project.workspace_id, Some(project.id), action, id, meta).await;
}

/// [`audit`], or without a project for what concerns the person in the whole workspace.
async fn audit_in(
    state: &AppState,
    caller: &Caller,
    workspace_id: Uuid,
    project_id: Option<Uuid>,
    action: &'static str,
    id: Uuid,
    meta: Value,
) {
    let ctx = AuditCtx::from_caller(caller);
    let mut event = ctx.event(Some(workspace_id), action).resource(Resource::new("end_user", id, "")).meta(meta);
    event.project_id = project_id;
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
        let Json(body) = first(invited.answer)?.ok_or_else(|| AppError::internal("no account"))?;
        audit(state, caller, &project, "auth.user_invited", invited.id, json!({ "fields": fields })).await;
        let status = if invited.new { http::StatusCode::CREATED } else { http::StatusCode::OK };
        return Ok((status, body));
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
    // Closed for the Data API before and after (an entry for a deletion
    // that is then refused is harmless).
    ended::account_closed(state, project.id, id).await;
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
    ended::account_closed(state, project.id, id).await;
    relay::relay_soon(state, project.workspace_id);
    audit(state, caller, &project, "auth.user_deleted", id, json!({ "soft": false })).await;
    Ok(())
}

#[derive(Debug, Default, Deserialize)]
pub struct BanRequest {
    pub reason: Option<String>,
    pub until: Option<String>,
}

const REASON_MAX: usize = 200;

/// The account `id` of `project` before a ban or an unban (`404`).
async fn ban_state(conn: &mut crate::wsdb::Conn, project: Uuid, id: Uuid) -> AppResult<accounts::BanState> {
    conn.query_opt(&accounts::ban_state_sql(), crate::params![project, id]).await?.ok_or_else(AppError::not_found)
}

/// A token's ban or unban waits for a person's approval (`user.ban`,
/// `user.unban`) and names the account by its id only.
async fn hold_ban(
    state: &AppState,
    caller: &Caller,
    project: &ProjectRow,
    action: ApprovalAction,
    params: Value,
) -> AppResult<(http::StatusCode, Value)> {
    let account = params["account"].as_str().unwrap_or_default();
    let detail = format!("{} the account {account} of {}", action.as_str(), project.name);
    let approval = hold_for_approval(state, caller, project, action, &detail, params).await?;
    Ok((http::StatusCode::ACCEPTED, serde_json::to_value(&approval).map_err(AppError::internal)?))
}

/// A token's change of a project's sign-in waits for a person's approval.
/// `detail` is what they are shown of it.
pub(super) async fn hold_for_approval(
    state: &AppState,
    caller: &Caller,
    project: &ProjectRow,
    action: ApprovalAction,
    detail: &str,
    params: Value,
) -> AppResult<Approval> {
    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    let environment = repo::imports::production_environment(&mut *tx, project.id)
        .await?
        .ok_or_else(|| AppError::internal("project without a production environment"))?;
    let approval = repo::approvals::insert(
        &mut tx,
        &repo::approvals::NewApproval {
            id: Uuid::now_v7(),
            workspace_id: project.workspace_id,
            project_id: Some(project.id),
            environment_id: Some(environment),
            action,
            key: None,
            replaces_existing: false,
            value: None,
            requested_by: &audit.actor,
            reason: audit.reason.as_deref(),
            database: None,
            compute: None,
            billing: None,
            end_user: Some(repo::approvals::EndUserTarget { detail: detail.chars().take(300).collect(), params }),
        },
    )
    .await?;
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(project.workspace_id), "approval.requested")
            .resource(Resource::new("approval", approval.id, action.as_str()))
            .project(project.id)
            .meta(json!({ "approval_action": action, "environment_id": environment })),
    )
    .await?;
    tx.commit().await?;
    Ok(approval)
}

/// Bans (`Some`) or unbans the account and writes the person's audit event;
/// the answer is the account.
async fn apply_ban(
    state: &AppState,
    project: &ProjectRow,
    id: Uuid,
    ban: Option<&accounts::Ban<'_>>,
) -> AppResult<(Value, accounts::BanState)> {
    // A ban closes the account for the Data API before and after it; the
    // sessions it ends are of this project, inside that.
    if ban.is_some() {
        ended::account_closed(state, project.id, id).await;
    }
    let mut conn = open(state, project.workspace_id).await?;
    let found = ban_state(&mut conn, project.id, id).await?;
    if ban.is_none() && !found.project && found.person {
        return Err(AppError::conflict(
            ErrorCode::Conflict,
            "The person is banned in the workspace: only the workspace lifts that ban.",
        ));
    }
    let account = accounts::set_ban(&mut conn, project.id, (id, found.holder), ban, "admin")
        .await?
        .ok_or_else(AppError::not_found)?;
    drop(conn);
    if ban.is_some() {
        ended::account_closed(state, project.id, id).await;
    }
    relay::relay_soon(state, project.workspace_id);
    Ok((account, found))
}

fn ban_of(req: &BanRequest) -> AppResult<(String, Option<time::OffsetDateTime>)> {
    let reason = req.reason.as_deref().map(str::trim).unwrap_or("");
    if reason.is_empty() {
        return Err(AppError::field("reason", "required"));
    }
    if reason.chars().count() > REASON_MAX || reason.chars().any(char::is_control) {
        return Err(AppError::field("reason", "invalid_format"));
    }
    let until = match req.until.as_deref().filter(|u| !u.is_empty()) {
        None => None,
        Some(text) => {
            let at = time::OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339)
                .map_err(|_| AppError::field("until", "invalid_format"))?;
            if at <= time::OffsetDateTime::now_utc() {
                return Err(AppError::field("until", "in_the_past"));
            }
            Some(at)
        }
    };
    Ok((reason.to_owned(), until))
}

/// `POST /v1/projects/{id}/users/{user_id}/ban` `{ reason, until? }`: bans
/// the account in this project only and ends its sessions here at once;
/// banning again replaces the reason and the end. A token's request waits
/// for approval `user.ban` (`202`).
pub async fn ban(
    state: &AppState,
    caller: &Caller,
    project_id: Uuid,
    id: Uuid,
    req: BanRequest,
) -> AppResult<(http::StatusCode, Value)> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require(Action::EndUserModerate)?;
    let (reason, until) = ban_of(&req)?;
    if access.is_token() {
        // Known first: an approval is never asked for an account that is not there.
        ban_state(&mut open(state, project.workspace_id).await?, project.id, id).await?;
        let params = json!({ "account": id, "reason": reason, "until": req.until.filter(|u| !u.is_empty()) });
        return hold_ban(state, caller, &project, ApprovalAction::UserBan, params).await;
    }
    let ban = accounts::Ban { reason: &reason, until };
    let (account, _) = apply_ban(state, &project, id, Some(&ban)).await?;
    audit(state, caller, &project, "user.banned", id, json!({ "reason": reason, "until": until.is_some() })).await;
    Ok((http::StatusCode::OK, account))
}

/// `POST /v1/projects/{id}/users/{user_id}/unban`: lifts this project's
/// ban; a ban of the person is the workspace's to lift (`409`). A token's
/// request waits for approval `user.unban` (`202`).
pub async fn unban(
    state: &AppState,
    caller: &Caller,
    project_id: Uuid,
    id: Uuid,
) -> AppResult<(http::StatusCode, Value)> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require(Action::EndUserModerate)?;
    if access.is_token() {
        ban_state(&mut open(state, project.workspace_id).await?, project.id, id).await?;
        let params = json!({ "account": id });
        return hold_ban(state, caller, &project, ApprovalAction::UserUnban, params).await;
    }
    let (account, _) = apply_ban(state, &project, id, None).await?;
    audit(state, caller, &project, "user.unbanned", id, json!({})).await;
    Ok((http::StatusCode::OK, account))
}

/// Applies an approved `user.ban` or `user.unban` (the approver's
/// transaction holds the approval; the account changes in the Workspace
/// DB first, so an error leaves the approval pending).
pub async fn apply_approved(
    tx: &mut sqlx::PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    locked: &repo::approvals::Locked,
    requester: &crate::domain::Actor,
) -> AppResult<Value> {
    let project = repo::projects::get(&state.db, locked.project()?).await?.ok_or_else(AppError::not_found)?;
    let params = locked.params.clone().unwrap_or_default();
    let id = params["account"].as_str().and_then(|s| Uuid::try_parse(s).ok());
    let id = id.ok_or_else(|| AppError::internal("ban approval without an account"))?;
    let (action, account) = if locked.action == ApprovalAction::UserBan {
        let req = BanRequest {
            reason: params["reason"].as_str().map(str::to_owned),
            until: params["until"].as_str().map(str::to_owned),
        };
        // An end that passed while the approval waited: until lifted is
        // not what was asked, so it is refused.
        let (reason, until) = ban_of(&req)?;
        let ban = accounts::Ban { reason: &reason, until };
        ("user.banned", apply_ban(state, &project, id, Some(&ban)).await?.0)
    } else {
        ("user.unbanned", apply_ban(state, &project, id, None).await?.0)
    };
    let mut event = audit
        .event(Some(project.workspace_id), action)
        .resource(Resource::new("end_user", id, ""))
        .meta(json!({ "approval_id": locked.id, "requested_by": requester }));
    event.project_id = Some(project.id);
    repo::audit::insert(&mut *tx, &event).await?;
    Ok(json!({ "status": account["status"] }))
}

/// `POST /v1/projects/{id}/users/{user_id}/sessions/revoke`: signs the
/// account out of this project on every device.
pub async fn revoke_sessions(state: &AppState, caller: &Caller, project_id: Uuid, id: Uuid) -> AppResult<()> {
    end_sessions(state, caller, project_id, id, None).await
}

/// `DELETE /v1/projects/{id}/users/{user_id}/sessions/{session_id}`: ends
/// one session of the account in this project.
pub async fn end_session(
    state: &AppState,
    caller: &Caller,
    project_id: Uuid,
    id: Uuid,
    session: Uuid,
) -> AppResult<()> {
    end_sessions(state, caller, project_id, id, Some(session)).await
}

async fn end_sessions(
    state: &AppState,
    caller: &Caller,
    project_id: Uuid,
    id: Uuid,
    one: Option<Uuid>,
) -> AppResult<()> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require(Action::EndUserModerate)?;
    let mut conn = open(state, project.workspace_id).await?;
    let ended = accounts::end_sessions(&mut conn, project.id, id, one).await?.ok_or_else(AppError::not_found)?;
    drop(conn);
    ended.tell(state, project.workspace_id).await;
    audit(state, caller, &project, "user.sessions_revoked", id, json!({ "session": one.is_some() })).await;
    Ok(())
}

/// `POST /v1/projects/{id}/users/{user_id}/password-link`: mails the
/// account's address the link to set a new password, the same mail as
/// `resetPasswordForEmail` under the same limits; the answer never holds
/// the link. `409` when the account has no address or the project offers
/// no passwords.
pub async fn password_link(state: &AppState, caller: &Caller, project_id: Uuid, id: Uuid) -> AppResult<()> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require(Action::EndUserModerate)?;
    let ctx = console_ctx(state, caller, &project).await?;
    let client = web::client_of(state, &ctx, &project.project_ref).await?.ok_or_else(AppError::auth_disabled)?;
    if !crate::enduser::gotrue::offers_passwords(state, &ctx, &client) {
        return Err(AppError::conflict(ErrorCode::Conflict, "The project offers no passwords."));
    }
    let mut conn = open(state, project.workspace_id).await?;
    let email = accounts::address_of(&mut conn, project.id, id).await?.ok_or_else(AppError::not_found)?;
    drop(conn);
    let email = email.ok_or_else(|| AppError::conflict(ErrorCode::Conflict, "The account has no address."))?;
    let redirect = crate::enduser::gotrue::redirect_of(&ctx, &client, None)
        .map_err(|_| AppError::conflict(ErrorCode::Conflict, "The project has no redirect URI for the link."))?;
    match crate::enduser::gotrue::mail_reset(state, &ctx, &client, &email, redirect, None).await {
        Ok(store::CodeWritten::Limited) => return Err(AppError::rate_limited(60)),
        Ok(_) => {}
        Err(signin::CodeError::Mail) => return Err(AppError::overloaded()),
        Err(signin::CodeError::App(err)) => return Err(err),
    }
    audit(state, caller, &project, "user.password_link_sent", id, json!({})).await;
    Ok(())
}

/// `POST /v1/projects/{id}/users/{user_id}/second-step/reset`
/// `{ keep_password }`: the second step that was set in this project, for
/// somebody who has lost it. The person's is reset on the workspace.
pub async fn reset_second_step(
    state: &AppState,
    caller: &Caller,
    project_id: Uuid,
    id: Uuid,
    req: ResetRequest,
) -> AppResult<ResetDone> {
    let (project, access) = project_access(state, caller, project_id).await?;
    admin_only(&access)?;
    let ctx = console_ctx(state, caller, &project).await?;
    let client = web::client_of(state, &ctx, &project.project_ref).await?.ok_or_else(AppError::auth_disabled)?;
    let owner = Owner::Account { project: project.id, id };
    let Reset { meta, notice, person, done } = end_second_step(state, project.workspace_id, owner, &req).await?;
    if let Some((to, change)) = notice {
        let app = Some(client.branding.app_name.as_str());
        notices::second_step(state, &ctx.tenant, ctx.lang(None), &to, app, change);
    }
    audit(state, caller, &project, "user.second_step_reset", id, meta).await;
    if let Some(person) = person {
        let meta = json!({ "project_id": project.id, "account_id": id });
        audit_in(state, caller, project.workspace_id, None, "user.password_ended", person, meta).await;
    }
    Ok(done)
}

/// `PATCH /v1/projects/{id}/users/{user_id}/attributes` `{ name: value |
/// null }`: the project's own attributes and the shared ones (rule 8): a
/// person may write every shared one, a token only those that name this
/// project as a writer. Answers the account's page.
pub async fn write_attributes(
    state: &AppState,
    caller: &Caller,
    project_id: Uuid,
    id: Uuid,
    body: Value,
) -> AppResult<Fields> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::EndUserAttributesWrite, project.id)?;
    let requested = crate::enduser::attributes::requested(&body, false)?;
    let mut conn = open(state, project.workspace_id).await?;
    let writable = crate::enduser::users::writable(&mut conn, id, requested, Some(project.id), true).await?;
    let Some(person) = writable.person.filter(|_| writable.visible) else {
        return Err(AppError::not_found());
    };
    // A token writes what the project's key may (rule 8); a person every one.
    let writer = if access.is_token() { Writer::Token } else { Writer::Admin };
    let writes = crate::enduser::attributes::check_all(requested, &writable.definitions, writer)?;
    let page = accounts::write_attributes(&mut conn, project.id, (id, person), &writes)
        .await?
        .ok_or_else(AppError::not_found)?;
    drop(conn);
    relay::relay_soon(state, project.workspace_id);
    let names: Vec<&String> = requested.keys().collect();
    audit(state, caller, &project, "user.attributes_updated", id, json!({ "attributes": names })).await;
    Ok(page)
}

/// `GET /v1/projects/{id}/users/{user_id}/export` (humans only):
/// everything stored about the account in this project. A read of personal
/// data: its audit event is written before the answer, and without it
/// there is no answer.
pub async fn export(state: &AppState, caller: &Caller, project_id: Uuid, id: Uuid) -> AppResult<Box<RawValue>> {
    let (project, access) = project_access(state, caller, project_id).await?;
    admin_only(&access)?;
    let mut conn = open(state, project.workspace_id).await?;
    let export = accounts::export(&mut conn, project.id, id).await?.ok_or_else(AppError::not_found)?;
    drop(conn);
    let ctx = AuditCtx::from_caller(caller);
    let mut event = ctx.event(Some(project.workspace_id), "user.exported").resource(Resource::new("end_user", id, ""));
    event.project_id = Some(project.id);
    repo::audit::insert(&state.db, &event).await?;
    Ok(export)
}
