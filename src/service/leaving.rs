//! Leaving the cloud (contract leaving.md): a workspace's deletion waits 30 days, restorable,
//! then purges it with its databases' backups; an account can be deleted (anonymised); a
//! workspace can be exported (metadata and database dumps behind 7-day links).

use axum::body::Bytes;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::db::s3;
use crate::error::{AppError, AppResult, ErrorCode};
use crate::models::Workspace;
use crate::policy::{Action, workspace_access};
use crate::principal::{AccountPrincipal, Caller};
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;
use crate::service::workspaces::ConfirmNameRequest;
use crate::state::AppState;

/// How long a workspace waits in `pending_deletion` before it is purged.
pub const PURGE_AFTER: Duration = Duration::days(30);
/// How long an export's links last (the longest an S3 signature allows).
pub const EXPORT_FOR: Duration = Duration::days(7);
/// One export per workspace in this window.
const EXPORT_EVERY: Duration = Duration::days(1);

fn day(at: OffsetDateTime) -> String {
    crate::platform::prepaid::invoice_day(at)
}

fn console(state: &AppState) -> String {
    state.config.public_dashboard_url.trim_end_matches('/').to_owned()
}

/// Mails one address (plain text and the same paragraphs as HTML). Never fails.
pub(crate) fn mail(state: &AppState, to: &str, subject: &str, paragraphs: &[String]) {
    let auth = &state.config.auth;
    let (Some(smtp), Some(from)) = (auth.mail.as_ref(), auth.mail_from.as_ref()) else { return };
    let mail = crate::mailer::Mail {
        smtp: smtp.clone(),
        from: from.clone(),
        to: to.to_owned(),
        subject: subject.to_owned(),
        text: paragraphs.join("\n\n"),
        html: format!(
            "<!doctype html><html><body style=\"font-family:system-ui,sans-serif\">{}</body></html>",
            paragraphs.iter().map(|p| format!("<p>{}</p>", crate::platform::prepaid::escape(p))).collect::<String>()
        ),
    };
    if state.mailer.send(mail, crate::mailer::Priority::Notice).is_err() {
        tracing::warn!(subject, "leaving mail not queued");
    }
}

async fn owners(db: &crate::pool::Db, workspace_id: Uuid) -> AppResult<Vec<String>> {
    Ok(sqlx::query_scalar(
        "SELECT a.email FROM memberships m JOIN accounts a ON a.id = m.account_id \
         WHERE m.workspace_id = $1 AND m.role = 'owner' AND a.deleted_at IS NULL ORDER BY a.email",
    )
    .bind(workspace_id)
    .fetch_all(db)
    .await?)
}

async fn plan_of(db: impl sqlx::PgExecutor<'_>, workspace_id: Uuid) -> AppResult<String> {
    Ok(sqlx::query_scalar(
        "SELECT COALESCE((SELECT plan FROM workspace_plans WHERE workspace_id = $1 AND starts_at <= now() \
                          ORDER BY starts_at DESC LIMIT 1), 'free')",
    )
    .bind(workspace_id)
    .fetch_one(db)
    .await?)
}

async fn routes_changed(state: &AppState) {
    crate::compute::routes::changed(state).await;
    crate::db::routes::changed(state).await;
}

// ------------------------------------------------------------------ workspace deletion

/// `DELETE /v1/workspaces/{id}`: schedules the purge in 30 days (owner; the name typed).
pub async fn request_deletion(
    state: &AppState,
    caller: &Caller,
    workspace_id: Uuid,
    req: ConfirmNameRequest,
) -> AppResult<Workspace> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::WorkspaceDelete)?;
    let mut tx = state.db.begin().await?;
    let row = repo::workspaces::lock(&mut tx, workspace_id).await?.ok_or_else(AppError::not_found)?;
    if req.confirm_name.as_deref() != Some(row.name.as_str()) {
        return Err(AppError::unprocessable(
            ErrorCode::ConfirmationMismatch,
            "Type the workspace name exactly to confirm deletion.",
        ));
    }
    if row.status == "pending_deletion" {
        return Err(AppError::conflict(ErrorCode::Conflict, "This workspace is already scheduled for deletion."));
    }
    let reviewing: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM platform_payments WHERE workspace_id = $1 AND status = 'open' \
                        AND review_at IS NOT NULL)",
    )
    .bind(workspace_id)
    .fetch_one(&mut *tx)
    .await?;
    if reviewing {
        return Err(AppError::conflict(
            ErrorCode::Conflict,
            "A bank transfer for this workspace is waiting for an operator's review. Delete it once the transfer is reviewed.",
        ));
    }
    let plan = plan_of(&mut *tx, workspace_id).await?;
    let purge_at = OffsetDateTime::now_utc() + PURGE_AFTER;
    sqlx::query(
        "UPDATE workspaces SET status_before_deletion = status, status = 'pending_deletion', purge_at = $2, \
             updated_at = now() WHERE id = $1",
    )
    .bind(workspace_id)
    .bind(purge_at)
    .execute(&mut *tx)
    .await?;
    // Nobody pays for a workspace on its way out, and nobody joins it.
    sqlx::query("UPDATE platform_payments SET status = 'expired' WHERE workspace_id = $1 AND status = 'open'")
        .bind(workspace_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM invitations WHERE workspace_id = $1 AND accepted_at IS NULL")
        .bind(workspace_id)
        .execute(&mut *tx)
        .await?;
    repo::audit::insert(
        &mut *tx,
        &AuditCtx::from_caller(caller)
            .event(Some(workspace_id), "workspace.deletion_requested")
            .resource(Resource::new("workspace", workspace_id, &row.name))
            .meta(json!({ "slug": row.slug, "plan": plan, "purge_at": purge_at.unix_timestamp() })),
    )
    .await?;
    if plan != "free" && state.config.platform.enabled {
        let notice = crate::platform::notify::Notice {
            kind: "workspace_deletion",
            dedupe_key: Some(format!("workspace_deletion:{workspace_id}:{}", purge_at.unix_timestamp())),
            text: format!(
                "Paid workspace scheduled for deletion: {} ({}), plan {plan}.\nPurged on {} unless restored.",
                row.name,
                row.slug,
                day(purge_at)
            ),
            link: Some(format!("/admin/workspaces/{workspace_id}")),
            review: false,
        };
        crate::platform::notify::enqueue(&mut *tx, &notice).await?;
    }
    tx.commit().await?;
    routes_changed(state).await;
    let paragraphs = vec![
        format!("The workspace {} is scheduled for deletion. Its apps and databases have stopped.", row.name),
        format!(
            "It will be deleted for good on {}, with its projects, databases and backups. Until then an owner can restore it: {}/w/{}",
            day(purge_at),
            console(state),
            row.slug
        ),
        "Any paid period is not refunded. Invoices and payment records are kept, as the law requires.".to_owned(),
    ];
    for to in owners(&state.db, workspace_id).await? {
        mail(state, &to, &format!("{} is scheduled for deletion", row.name), &paragraphs);
    }
    let row = repo::workspaces::get(&state.db, workspace_id).await?.ok_or_else(AppError::not_found)?;
    Ok(row.with_role(access.role))
}

/// `POST /v1/workspaces/{id}/restore` (owner).
pub async fn restore(state: &AppState, caller: &Caller, workspace_id: Uuid) -> AppResult<Workspace> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::WorkspaceDelete)?;
    restore_in(state, caller, workspace_id).await.map(|row| row.with_role(access.role))
}

/// `POST /v1/admin/workspaces/{id}/restore` (operators; the route checks that).
pub async fn admin_restore(state: &AppState, caller: &Caller, workspace_id: Uuid) -> AppResult<Workspace> {
    restore_in(state, caller, workspace_id).await.map(|row| row.with_role(crate::domain::Role::Owner))
}

async fn restore_in(
    state: &AppState,
    caller: &Caller,
    workspace_id: Uuid,
) -> AppResult<repo::workspaces::WorkspaceRow> {
    let mut tx = state.db.begin().await?;
    let row = repo::workspaces::lock(&mut tx, workspace_id).await?.ok_or_else(AppError::not_found)?;
    if row.status != "pending_deletion" {
        return Err(AppError::conflict(ErrorCode::Conflict, "This workspace is not scheduled for deletion."));
    }
    sqlx::query(
        "UPDATE workspaces SET status = status_before_deletion, status_before_deletion = NULL, purge_at = NULL, \
             updated_at = now() WHERE id = $1",
    )
    .bind(workspace_id)
    .execute(&mut *tx)
    .await?;
    repo::audit::insert(
        &mut *tx,
        &AuditCtx::from_caller(caller)
            .event(Some(workspace_id), "workspace.restored")
            .resource(Resource::new("workspace", workspace_id, &row.name))
            .meta(json!({ "slug": row.slug })),
    )
    .await?;
    tx.commit().await?;
    routes_changed(state).await;
    // An expired period renews or suspends as usual.
    if state.config.platform.enabled
        && let Err(err) = crate::platform::prepaid::refresh(state, workspace_id).await
    {
        tracing::warn!(error = ?err, %workspace_id, "restored workspace not refreshed");
    }
    let paragraphs = vec![format!(
        "The workspace {} was restored: it is no longer scheduled for deletion, and its apps and databases serve again.",
        row.name
    )];
    for to in owners(&state.db, workspace_id).await? {
        mail(state, &to, &format!("{} was restored", row.name), &paragraphs);
    }
    repo::workspaces::get(&state.db, workspace_id).await?.ok_or_else(AppError::not_found)
}

/// Purges workspaces past `purge_at`: first their databases (with no retention, so the
/// database purge job removes their backups and WAL), then, once none is left, the workspace
/// and everything under it. Platform invoices and payments and the audit log stay.
pub async fn purge_due(state: &AppState) -> AppResult<usize> {
    let due: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM workspaces WHERE status = 'pending_deletion' AND purge_at <= now() ORDER BY purge_at LIMIT 10",
    )
    .fetch_all(&state.db)
    .await?;
    let audit = AuditCtx::system();
    let mut purged = 0;
    for workspace_id in due {
        let live: Vec<Uuid> =
            sqlx::query_scalar("SELECT id FROM databases WHERE workspace_id = $1 AND status <> 'deleting'")
                .bind(workspace_id)
                .fetch_all(&state.db)
                .await?;
        if !live.is_empty() {
            let mut tx = state.db.begin().await?;
            let mut effects = crate::db::controller::Effects::default();
            for id in live {
                effects.merge(crate::service::databases::delete_for_purge(&mut tx, state, &audit, id).await?);
            }
            effects.commit(state, tx).await?;
        }
        let left: i64 = sqlx::query_scalar("SELECT count(*) FROM databases WHERE workspace_id = $1")
            .bind(workspace_id)
            .fetch_one(&state.db)
            .await?;
        if left > 0 {
            // Their storage goes first; the next pass finishes.
            continue;
        }
        let emails = owners(&state.db, workspace_id).await?;
        let mut tx = state.db.begin().await?;
        let Some(row) = repo::workspaces::lock(&mut tx, workspace_id).await? else { continue };
        if row.status != "pending_deletion" || row.purge_at.is_none_or(|at| at > OffsetDateTime::now_utc()) {
            continue;
        }
        let effects = crate::service::compute::on_owner_deleting(&mut tx, Some(workspace_id), None, None).await?;
        // The audit log has no foreign keys: this event outlives the workspace.
        repo::audit::insert(
            &mut *tx,
            &audit
                .event(Some(workspace_id), "workspace.purged")
                .resource(Resource::new("workspace", workspace_id, &row.name))
                .meta(json!({ "slug": row.slug })),
        )
        .await?;
        crate::analytics::erasure::record_drops(&mut tx, crate::analytics::erasure::Scope::Workspace(workspace_id))
            .await?;
        repo::workspaces::delete(&mut *tx, workspace_id).await?;
        effects.commit(state, tx).await?;
        crate::policy::forget_roles();
        state.tokens.remove_where(|t| t.workspace_id == workspace_id);
        // Exports go with it.
        if let Some(client) = storage(state) {
            if let Err(err) = client.delete_prefix(&format!("exports/{workspace_id}/")).await {
                tracing::warn!(error = %err, %workspace_id, "exports of a purged workspace not deleted");
            }
            let _ = sqlx::query("UPDATE workspace_exports SET status = 'expired' WHERE workspace_id = $1")
                .bind(workspace_id)
                .execute(&state.db)
                .await;
        }
        let paragraphs = vec![format!(
            "The workspace {} was deleted for good, with its projects, databases and backups. Invoices and payment records are kept.",
            row.name
        )];
        for to in emails {
            mail(state, &to, &format!("{} was deleted", row.name), &paragraphs);
        }
        purged += 1;
    }
    Ok(purged)
}

// ------------------------------------------------------------------ account deletion

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteAccountRequest {
    pub confirm_email: Option<String>,
}

/// `DELETE /v1/me` (leaving.md "Account deletion").
pub async fn delete_account(
    state: &AppState,
    account: &AccountPrincipal,
    caller: &Caller,
    req: DeleteAccountRequest,
) -> AppResult<()> {
    let id = account.account_id;
    let typed = req.confirm_email.map(|e| e.trim().to_lowercase());
    if typed.as_deref() != Some(account.email.as_str()) {
        return Err(AppError::unprocessable(
            ErrorCode::ConfirmationMismatch,
            "Type your account's email exactly to confirm deletion.",
        ));
    }
    let site = crate::analytics::erasure::platform_workspace(state).await;
    let mut tx = state.db.begin().await?;
    sqlx::query("SELECT 1 FROM accounts WHERE id = $1 FOR UPDATE").bind(id).execute(&mut *tx).await?;
    let operator: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM operators WHERE account_id = $1)")
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
    if operator {
        return Err(AppError::conflict(
            ErrorCode::Conflict,
            "This account is an operator. Another operator has to remove the role before it can be deleted.",
        ));
    }
    let owned: Vec<(String, i64)> = sqlx::query_as(
        "SELECT w.name, (SELECT count(*) FROM memberships o WHERE o.workspace_id = w.id AND o.account_id <> $1) \
           FROM memberships m JOIN workspaces w ON w.id = m.workspace_id \
          WHERE m.account_id = $1 AND m.role = 'owner' AND w.status <> 'pending_deletion' ORDER BY w.name",
    )
    .bind(id)
    .fetch_all(&mut *tx)
    .await?;
    if let Some((name, _)) = owned.iter().find(|(_, others)| *others > 0) {
        return Err(AppError::conflict(
            ErrorCode::Conflict,
            format!("You own the workspace {name}, which has other members. Transfer its ownership first."),
        ));
    }
    if let Some((name, _)) = owned.first() {
        return Err(AppError::conflict(ErrorCode::Conflict, format!("You own the workspace {name}. Delete it first.")));
    }
    for sql in [
        "DELETE FROM sessions WHERE account_id = $1",
        "DELETE FROM mfa_tickets WHERE account_id = $1",
        "DELETE FROM recovery_codes WHERE account_id = $1",
        "DELETE FROM account_identities WHERE account_id = $1",
        "DELETE FROM github_states WHERE account_id = $1",
        "UPDATE api_tokens SET revoked_at = now() WHERE created_by = $1 AND revoked_at IS NULL",
        // A workspace pending deletion it owns keeps it as owner, so operators can restore it.
        "DELETE FROM memberships m WHERE m.account_id = $1 AND NOT (m.role = 'owner' AND EXISTS \
            (SELECT 1 FROM workspaces w WHERE w.id = m.workspace_id AND w.status = 'pending_deletion'))",
    ] {
        sqlx::query(sql).bind(id).execute(&mut *tx).await?;
    }
    sqlx::query("DELETE FROM console_email_links WHERE email = $1").bind(&account.email).execute(&mut *tx).await?;
    // Their sign-ins and payments on the operator's site (insights.md "Erasure tombstones").
    if let Some(workspace_id) = site {
        crate::analytics::erasure::request(&mut *tx, workspace_id, &crate::analytics::server::account_user(id)).await?;
    }
    sqlx::query(
        "UPDATE accounts SET email = 'deleted-' || id::text || '@deleted.invalid', name = 'Deleted user', \
             password_hash = '!deleted', mfa_enabled = false, totp_key_id = NULL, totp_secret = NULL, \
             totp_pending_key_id = NULL, totp_pending_secret = NULL, totp_last_step = NULL, \
             deleted_at = now(), updated_at = now() WHERE id = $1",
    )
    .bind(id)
    .execute(&mut *tx)
    .await?;
    repo::audit::insert(
        &mut *tx,
        &AuditCtx::from_caller(caller).event(None, "account.deleted").resource(Resource::new(
            "account",
            id,
            &id.to_string(),
        )),
    )
    .await?;
    tx.commit().await?;
    state.forget_account_sessions(id);
    state.tokens.remove_where(|_| true);
    crate::policy::forget_roles();
    mail(
        state,
        &account.email,
        "Your Oxarium account was deleted",
        &["Your Oxarium account was deleted, as you asked. Its sign-ins, sessions and tokens no longer work. You can sign up again with this email at any time.".to_owned()],
    );
    Ok(())
}

// ------------------------------------------------------------------ data export

fn storage(state: &AppState) -> Option<s3::S3Client> {
    let storage = state.config.databases.backup.as_ref()?;
    s3::S3Client::new(storage, state.fleet.provider.clone()).ok()
}

#[derive(Debug, sqlx::FromRow)]
struct ExportRow {
    id: Uuid,
    workspace_id: Uuid,
    status: String,
    metadata_key: Option<String>,
    metadata_size: Option<i64>,
    downloads: Vec<Uuid>,
    error: Option<String>,
    requested_at: OffsetDateTime,
    ready_at: Option<OffsetDateTime>,
    expires_at: Option<OffsetDateTime>,
}

const EXPORT_COLUMNS: &str =
    "id, workspace_id, status, metadata_key, metadata_size, downloads, error, requested_at, ready_at, expires_at";

/// An export's dump: database, its ref, status, object key, size, error.
type DumpRow = (Uuid, String, String, String, Option<i64>, Option<String>);

/// `WorkspaceExport` (openapi).
#[derive(Debug, Serialize)]
pub struct WorkspaceExport {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub status: String,
    #[serde(with = "time::serde::rfc3339")]
    pub requested_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub ready_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub expires_at: Option<OffsetDateTime>,
    /// Why a `failed` export failed.
    pub error: Option<String>,
    pub files: Vec<ExportFile>,
}

#[derive(Debug, Serialize)]
pub struct ExportFile {
    pub name: String,
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub database_id: Option<Uuid>,
    pub url: Option<String>,
    pub size_bytes: Option<i64>,
    pub error: Option<String>,
}

async fn view(state: &AppState, row: &ExportRow) -> AppResult<WorkspaceExport> {
    let now = OffsetDateTime::now_utc();
    let live = row.status == "ready" && row.expires_at.is_some_and(|at| at > now);
    let links = if live { crate::files::Links::of(state).await? } else { None };
    let link = |key: &str, name: &str| -> Option<String> {
        let left = row.expires_at? - now;
        let valid = std::time::Duration::from_secs(left.whole_seconds().clamp(1, EXPORT_FOR.whole_seconds()) as u64);
        Some(links.as_ref()?.to(key, name, valid))
    };
    let mut files = Vec::new();
    if let Some(key) = &row.metadata_key {
        files.push(ExportFile {
            name: "workspace.json".into(),
            kind: "metadata",
            database_id: None,
            url: link(key, "workspace.json"),
            size_bytes: row.metadata_size,
            error: None,
        });
    }
    let dumps: Vec<DumpRow> = sqlx::query_as(
        "SELECT b.database_id, COALESCE(d.ref, b.database_id::text), b.status, b.object_key, b.size_bytes, b.error \
           FROM backup_downloads b LEFT JOIN databases d ON d.id = b.database_id WHERE b.id = ANY($1) ORDER BY 2",
    )
    .bind(&row.downloads)
    .fetch_all(&state.db)
    .await?;
    for (database_id, db_ref, status, key, size, error) in dumps {
        let name = format!("{db_ref}.dump");
        files.push(ExportFile {
            kind: "database",
            database_id: Some(database_id),
            url: if status == "ready" { link(&key, &name) } else { None },
            name,
            size_bytes: size,
            error: if status == "failed" { error.or_else(|| Some("The dump failed.".into())) } else { None },
        });
    }
    Ok(WorkspaceExport {
        id: row.id,
        workspace_id: row.workspace_id,
        error: row.error.clone(),
        status: if row.status == "ready" && !live { "expired".into() } else { row.status.clone() },
        requested_at: row.requested_at,
        ready_at: row.ready_at,
        expires_at: row.expires_at,
        files,
    })
}

/// `POST /v1/workspaces/{id}/exports` (owner; one a day).
pub async fn request_export(state: &AppState, caller: &Caller, workspace_id: Uuid) -> AppResult<WorkspaceExport> {
    workspace_access(&state.db, &caller.principal, workspace_id).await?.require(Action::WorkspaceDelete)?;
    if state.config.databases.backup.is_none() {
        return Err(AppError::not_supported("workspace exports (no backup storage)"));
    }
    let crate::principal::Principal::Account(account) = &caller.principal else { return Err(AppError::forbidden()) };
    let requested_by = account.account_id;
    let mut tx = state.db.begin().await?;
    sqlx::query("SELECT 1 FROM workspaces WHERE id = $1 FOR UPDATE").bind(workspace_id).execute(&mut *tx).await?;
    let last: Option<OffsetDateTime> =
        sqlx::query_scalar("SELECT max(requested_at) FROM workspace_exports WHERE workspace_id = $1")
            .bind(workspace_id)
            .fetch_one(&mut *tx)
            .await?;
    if let Some(last) = last {
        let wait = last + EXPORT_EVERY - OffsetDateTime::now_utc();
        if wait.is_positive() {
            return Err(AppError::rate_limited(u64::try_from(wait.whole_seconds()).unwrap_or(1).max(1)));
        }
    }
    let row: ExportRow = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "INSERT INTO workspace_exports (id, workspace_id, requested_by) VALUES ($1, $2, $3) RETURNING {EXPORT_COLUMNS}"
    )))
    .bind(Uuid::now_v7())
    .bind(workspace_id)
    .bind(requested_by)
    .fetch_one(&mut *tx)
    .await?;
    repo::audit::insert(
        &mut *tx,
        &AuditCtx::from_caller(caller).event(Some(workspace_id), "workspace.export_requested").resource(Resource::new(
            "workspace_export",
            row.id,
            &row.id.to_string(),
        )),
    )
    .await?;
    tx.commit().await?;
    view(state, &row).await
}

/// `GET /v1/workspaces/{id}/exports` (owner), newest first.
pub async fn exports(state: &AppState, caller: &Caller, workspace_id: Uuid) -> AppResult<Vec<WorkspaceExport>> {
    workspace_access(&state.db, &caller.principal, workspace_id).await?.require(Action::WorkspaceDelete)?;
    let rows: Vec<ExportRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {EXPORT_COLUMNS} FROM workspace_exports WHERE workspace_id = $1 ORDER BY requested_at DESC LIMIT 20"
    )))
    .bind(workspace_id)
    .fetch_all(&state.db)
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        out.push(view(state, row).await?);
    }
    Ok(out)
}

/// What `workspace.json` holds: no secret, no variable value.
async fn metadata(db: &crate::pool::Db, workspace_id: Uuid) -> AppResult<Value> {
    let one = |sql: &'static str| sqlx::query_scalar::<_, Value>(sql).bind(workspace_id).fetch_one(db);
    Ok(json!({
        "format": "oxarium.workspace-export.v1",
        "exported_at": OffsetDateTime::now_utc().unix_timestamp(),
        "workspace": one("SELECT jsonb_build_object('id', id, 'name', name, 'slug', slug, 'status', status, \
                              'currency', currency, 'created_at', created_at) FROM workspaces WHERE id = $1").await?,
        "plan": plan_of(db, workspace_id).await?,
        "members": one("SELECT COALESCE(jsonb_agg(jsonb_build_object('email', a.email, 'name', a.name, 'role', m.role) \
                        ORDER BY a.email), '[]') FROM memberships m JOIN accounts a ON a.id = m.account_id \
                        WHERE m.workspace_id = $1").await?,
        "projects": one("SELECT COALESCE(jsonb_agg(jsonb_build_object('id', id, 'name', name, 'slug', slug, \
                         'ref', ref, 'created_at', created_at) ORDER BY created_at), '[]') FROM projects \
                         WHERE workspace_id = $1 AND addon_of IS NULL").await?,
        "environments": one("SELECT COALESCE(jsonb_agg(jsonb_build_object('id', e.id, 'project_id', e.project_id, \
                             'name', e.name, 'kind', e.kind) ORDER BY e.created_at), '[]') FROM environments e \
                             JOIN projects p ON p.id = e.project_id \
                             WHERE e.workspace_id = $1 AND p.addon_of IS NULL").await?,
        "services": one("SELECT COALESCE(jsonb_agg(jsonb_build_object('id', s.id, \
                         'project_id', COALESCE(o.project_id, s.project_id), 'name', s.name, 'kind', s.kind, \
                         'root', s.root) ORDER BY s.created_at), '[]') FROM services s \
                         JOIN projects p ON p.id = s.project_id LEFT JOIN environments o ON o.id = p.addon_of \
                         WHERE s.workspace_id = $1").await?,
        "databases": one("SELECT COALESCE(jsonb_agg(jsonb_build_object('id', d.id, 'ref', d.ref, 'kind', d.kind, \
                          'tier', d.tier, 'latest_backup', (SELECT max(finished_at) FROM database_backups b \
                          WHERE b.database_id = d.id)) ORDER BY d.ref), '[]') FROM databases d \
                          WHERE d.workspace_id = $1 AND d.status <> 'deleting'").await?,
        "domains": one("SELECT COALESCE(jsonb_agg(jsonb_build_object('hostname', hostname, 'status', status, \
                        'project_id', project_id, 'environment_id', environment_id) ORDER BY hostname), '[]') \
                        FROM domains WHERE workspace_id = $1").await?,
        "variable_names": one("SELECT COALESCE(jsonb_agg(jsonb_build_object('environment_id', v.environment_id, \
                               'key', v.key) ORDER BY v.environment_id, v.key), '[]') FROM variables v \
                               JOIN environments e ON e.id = v.environment_id JOIN projects p ON p.id = e.project_id \
                               WHERE e.workspace_id = $1 AND p.addon_of IS NULL").await?,
        "invoices": one("SELECT COALESCE(jsonb_agg(jsonb_build_object('number', number, 'status', status, \
                         'currency', currency, 'total', total, 'issued_at', issued_at) ORDER BY issued_at), '[]') \
                         FROM platform_invoices WHERE workspace_id = $1").await?,
    }))
}

/// The export job: writes metadata and asks for dumps, marks exports ready (and mails their
/// links) once every dump has finished, and deletes expired exports' objects.
pub async fn run_exports(state: &AppState) -> AppResult<()> {
    let open: Vec<ExportRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {EXPORT_COLUMNS} FROM workspace_exports WHERE status IN ('preparing', 'ready') ORDER BY requested_at LIMIT 20"
    )))
    .fetch_all(&state.db)
    .await?;
    if open.is_empty() {
        return Ok(());
    }
    let Some(client) = storage(state) else { return Ok(()) };
    let now = OffsetDateTime::now_utc();
    for row in open {
        if row.status == "ready" {
            if row.expires_at.is_some_and(|at| at <= now) {
                if let Some(key) = &row.metadata_key {
                    let _ = client.delete_keys(std::slice::from_ref(key)).await;
                }
                sqlx::query("UPDATE workspace_exports SET status = 'expired' WHERE id = $1")
                    .bind(row.id)
                    .execute(&state.db)
                    .await?;
            }
            continue;
        }
        if row.metadata_key.is_none() {
            if let Err(err) = start_export(state, &client, &row).await {
                tracing::warn!(error = ?err, export_id = %row.id, "workspace export failed");
                sqlx::query("UPDATE workspace_exports SET status = 'failed', error = $2 WHERE id = $1")
                    .bind(row.id)
                    .bind("The export could not be written to storage.")
                    .execute(&state.db)
                    .await?;
            }
            continue;
        }
        let preparing: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM backup_downloads WHERE id = ANY($1) AND status = 'preparing')",
        )
        .bind(&row.downloads)
        .fetch_one(&state.db)
        .await?;
        if preparing {
            continue;
        }
        // The links last as long as the earliest dump (each kept 7 days from its own end).
        let ready: Option<ExportRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "UPDATE workspace_exports SET status = 'ready', ready_at = now(), \
                 expires_at = LEAST(now() + interval '7 days', \
                     COALESCE((SELECT min(expires_at) FROM backup_downloads WHERE id = ANY(downloads) \
                               AND status = 'ready'), now() + interval '7 days')) \
              WHERE id = $1 AND status = 'preparing' RETURNING {EXPORT_COLUMNS}"
        )))
        .bind(row.id)
        .fetch_optional(&state.db)
        .await?;
        let Some(ready) = ready else { continue };
        repo::audit::insert(
            &state.db,
            &AuditCtx::system().event(Some(ready.workspace_id), "workspace.export_ready").resource(Resource::new(
                "workspace_export",
                ready.id,
                &ready.id.to_string(),
            )),
        )
        .await?;
        let export = view(state, &ready).await?;
        let mut paragraphs = vec![format!(
            "Your workspace export is ready. The links below work until {}.",
            export.expires_at.map(day).unwrap_or_default()
        )];
        for file in &export.files {
            match (&file.url, &file.error) {
                (Some(url), _) => paragraphs.push(format!("{}: {url}", file.name)),
                (None, Some(error)) => paragraphs.push(format!("{}: not available ({error})", file.name)),
                _ => {}
            }
        }
        for to in owners(&state.db, ready.workspace_id).await? {
            mail(state, &to, "Your Oxarium workspace export is ready", &paragraphs);
        }
    }
    Ok(())
}

async fn start_export(state: &AppState, client: &s3::S3Client, row: &ExportRow) -> AppResult<()> {
    let body = serde_json::to_vec_pretty(&metadata(&state.db, row.workspace_id).await?).map_err(AppError::internal)?;
    let key = format!("exports/{}/{}/workspace.json", row.workspace_id, row.id);
    let size = i64::try_from(body.len()).unwrap_or(i64::MAX);
    client.put(&key, Bytes::from(body)).await.map_err(AppError::internal)?;
    // A dump of each database's latest backup (one being prepared already is left out).
    let databases: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM databases WHERE workspace_id = $1 AND status <> 'deleting' ORDER BY ref")
            .bind(row.workspace_id)
            .fetch_all(&state.db)
            .await?;
    let mut downloads = Vec::new();
    for database_id in databases {
        let Some(latest) = repo::databases::backups(&state.db, database_id).await?.into_iter().next() else { continue };
        let id = Uuid::now_v7();
        if crate::db::downloads::insert_for_export(&state.db, id, database_id, &latest.name, row.id).await?.is_some() {
            downloads.push(id);
        }
    }
    sqlx::query("UPDATE workspace_exports SET metadata_key = $2, metadata_size = $3, downloads = $4 WHERE id = $1")
        .bind(row.id)
        .bind(&key)
        .bind(size)
        .bind(&downloads)
        .execute(&state.db)
        .await?;
    if !downloads.is_empty() {
        // The controller places the dumps on its next pass.
        crate::effects::Effects { kick: true, ..crate::effects::Effects::default() }.apply(state).await;
    }
    Ok(())
}

/// The minute job's part: purges and exports. Errors are logged.
pub async fn tick(state: &AppState) {
    if let Err(err) = purge_due(state).await {
        tracing::warn!(error = ?err, "workspace purge failed");
    }
    if let Err(err) = run_exports(state).await {
        tracing::warn!(error = ?err, "workspace exports failed");
    }
}
