//! Managed databases: the public API (database.md "Permissions and
//! approvals"), Workspace DB hooks and the operator API.
//!
//! Every change locks the database row first (lock order of migration
//! 0004), applies itself in one transaction with its audit event, and bumps
//! the routes generation last when routers must see it. Placement, restore,
//! move and cleanup run in [`crate::db::controller`].

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};
use sqlx::{PgConnection, PgExecutor};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

use crate::compute::needs::schema_of;
use crate::crypto::{Aad, new_db_login, new_db_ref, random_array, sha256};
use crate::db::console;
use crate::db::controller::{self, Effects};
use crate::db::model::{
    AdminDatabase, AdminDatabasePage, AdminListQuery, AdminUpdateDatabaseRequest, AppliedMigration, BackupList,
    CreateDbSessionRequest, Database, DbSession, DbSessionCreated, Extension as ExtensionView, Grant,
    MaintenanceRequest, MigrationFilesRequest, MigrationResult, MoveDatabaseRequest, PutAccessRequest, QueryRequest,
    RestoreNewRequest, RestoreRequest, RevealCredentialsRequest, RevealedCredentials, RotateCredentialsRequest,
    RotatePreviewLoginRequest, UpdateDatabaseRequest, WorkspaceDatabaseAccess, effective_time, effective_xid, present,
    present_admin, restore_window,
};
use crate::db::scram::{self, ScramKeys};
use crate::db::user_migrations::{self, MigrationPlan};
use crate::db::{spec, window};
use crate::domain::{Actor, ApprovalAction, DatabaseKind, DatabaseTier, DbRole, EnvironmentKind, Extension};
use crate::error::{AppError, AppResult, ErrorCode, FieldError, check_violation, unique_violation};
use crate::http::answers::{JsonText, Place};
use crate::models::Approval;
use crate::policy::{Access, Action, workspace_access};
use crate::principal::{Caller, Principal};
use crate::repo::approvals::{DatabaseTarget, Locked, NewApproval};
use crate::repo::databases::{DatabaseRow, NewCredential, NewDatabase};
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;
use crate::service::environments::environment_access;
use crate::service::projects::project_access;
pub use crate::service::variables::Outcome;
use crate::service::variables::count_if_told;
use crate::state::AppState;
use crate::validation::{Page, PageRequest, Validator};

pub const SESSION_TTL_DEFAULT: i64 = 3600;
const SQL_MAX_BYTES: usize = 100 * 1024;
/// Production statements are audited up to this many characters; a longer one says that it is.
const AUDIT_SQL_CHARS: usize = 1000;

fn not_configured() -> AppError {
    AppError::conflict(ErrorCode::DatabaseNotReady, "Managed databases are not configured on this installation.")
}

fn ensure_enabled(state: &AppState) -> AppResult<()> {
    if state.config.databases.enabled() { Ok(()) } else { Err(not_configured()) }
}

// ------------------------------------------------------------------ authorization

#[derive(Clone, Copy, PartialEq, Eq)]
enum Need {
    /// Metadata: get, backups, schema, extensions, sessions list.
    Read,
    /// Read-only query, `readonly` session, tunnel.
    Connect,
    /// Writes (tokens on production: approval).
    Write,
    /// Settings and delete: humans, admin+.
    Admin,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Gate {
    Allowed,
    /// A token on production: held for approval (or an approved retry).
    Approval,
}

fn authorize(access: &Access, caller: &Caller, row: &DatabaseRow, need: Need) -> AppResult<Gate> {
    match (row.kind, row.project_id) {
        (DatabaseKind::Project, Some(project_id)) => {
            let action = match need {
                Need::Read => Action::DatabaseRead,
                Need::Connect => Action::DatabaseConnect,
                Need::Write => Action::DatabaseWrite,
                Need::Admin => Action::DatabaseAdmin,
            };
            access.require_in_project(action, project_id)?;
            if need == Need::Write && row.is_production() {
                if caller.principal.is_token() {
                    return Ok(Gate::Approval);
                }
                access.require(Action::DatabaseWriteProduction)?;
            }
            Ok(Gate::Allowed)
        }
        _ => {
            // The Workspace DB: reads like production data of the whole
            // workspace; writes are for admins (no approvals: approvals
            // belong to an environment).
            access.require(Action::WorkspaceDatabaseRead)?;
            match need {
                Need::Read => {}
                Need::Connect if caller.principal.is_token() => {}
                Need::Connect => access.require(Action::DatabaseConnect)?,
                Need::Write | Need::Admin => access.require(Action::WorkspaceDatabaseAdmin)?,
            }
            Ok(Gate::Allowed)
        }
    }
}

/// The Postgres of the apps has no logins but theirs, and what is in it is the apps' own: nothing
/// that the console opens in a project's database is there.
fn not_for_apps(row: &DatabaseRow) -> AppResult<()> {
    if row.kind == DatabaseKind::Apps {
        return Err(AppError::not_found().with_detail("The Postgres of the apps does not have this."));
    }
    Ok(())
}

/// A live database and the caller's access to its workspace (`404` if the
/// caller cannot see it).
async fn database_access(state: &AppState, caller: &Caller, database_id: Uuid) -> AppResult<(DatabaseRow, Access)> {
    let row = repo::databases::get(&state.db, database_id).await?.ok_or_else(AppError::not_found)?;
    if row.status == "deleting" {
        return Err(AppError::not_found());
    }
    let workspace_id = row.workspace_id.ok_or_else(AppError::not_found)?;
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    if let Some(project_id) = row.project_id {
        access.ensure_project_visible(project_id)?;
    }
    Ok((row, access))
}

async fn reload(state: &AppState, id: Uuid) -> AppResult<Database> {
    let row = repo::databases::get(&state.db, id).await?.ok_or_else(AppError::not_found)?;
    Ok(present(&row, &state.config))
}

// ------------------------------------------------------------------ credentials and managed variables

/// A freshly generated credential, sealed for storage.
pub struct Minted {
    pub password: String,
    pub keys: ScramKeys,
    password_sealed: crate::crypto::Sealed,
    client_key_sealed: crate::crypto::Sealed,
}

pub fn mint(state: &AppState, database_id: Uuid, role: &str) -> AppResult<Minted> {
    seal_minted(state, database_id, role, scram::new_credential()?)
}

fn seal_minted(state: &AppState, database_id: Uuid, role: &str, cred: scram::NewCredential) -> AppResult<Minted> {
    let password_sealed = state.keyring.seal(cred.password.as_bytes(), Aad::DbPassword { database_id, role })?;
    let client_key_sealed = state.keyring.seal(&cred.keys.client_key, Aad::DbClientKey { database_id, role })?;
    Ok(Minted { password: cred.password, keys: cred.keys, password_sealed, client_key_sealed })
}

pub(crate) async fn store_credential(
    conn: &mut PgConnection,
    database_id: Uuid,
    role: &str,
    project_id: Option<Uuid>,
    minted: &Minted,
) -> AppResult<()> {
    repo::databases::upsert_credential(
        conn,
        &NewCredential {
            database_id,
            role,
            project_id,
            password: &minted.password_sealed,
            client_key: &minted.client_key_sealed,
            keys: &minted.keys,
        },
    )
    .await?;
    Ok(())
}

/// How long the old password works after a rotation at the latest (database.md "A rotation does
/// not interrupt the app"); maintenance ends it earlier once nothing runs with it.
const PREVIOUS_FOR: time::Duration = time::Duration::hours(24);

/// Who rotates: a person or a token gets `409 rotation_in_progress` while the previous password
/// still works; maintenance skips the login and comes back later.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Asker {
    Caller,
    Maintenance,
}

fn rotation_in_progress() -> AppError {
    AppError::conflict(
        ErrorCode::RotationInProgress,
        "The previous password still works until the app has restarted. Rotate with immediately to end it now.",
    )
}

/// The one rotation of every login (app, migration, a project's role, a preview login): a new
/// password with the current salt and iterations, so one SCRAM exchange checks both. The current
/// keys become `previous` for [`PREVIOUS_FOR`] (until [`wait_for`] finds nothing running with
/// them), unless `immediately`, which also ends an older previous. A role without credentials
/// gets its first. `Ok(None)`: maintenance found a rotation in progress and skips.
async fn rotate_login(
    conn: &mut PgConnection,
    state: &AppState,
    database_id: Uuid,
    role: &str,
    project_id: Option<Uuid>,
    immediately: bool,
    asker: Asker,
) -> AppResult<Option<Minted>> {
    let Some((iterations, salt, rotating)) = repo::databases::lock_credential(&mut *conn, database_id, role).await?
    else {
        let minted = mint(state, database_id, role)?;
        store_credential(conn, database_id, role, project_id, &minted).await?;
        return Ok(Some(minted));
    };
    if rotating && !immediately {
        return match asker {
            Asker::Maintenance => Ok(None),
            Asker::Caller => Err(rotation_in_progress()),
        };
    }
    let iterations = u32::try_from(iterations).map_err(AppError::internal)?;
    let minted = seal_minted(state, database_id, role, scram::new_credential_with(&salt, iterations)?)?;
    let keep_until = (!immediately).then(|| OffsetDateTime::now_utc() + PREVIOUS_FOR);
    let credential = NewCredential {
        database_id,
        role,
        project_id,
        password: &minted.password_sealed,
        client_key: &minted.client_key_sealed,
        keys: &minted.keys,
    };
    if !repo::databases::rotate_credential(&mut *conn, &credential, keep_until).await? {
        return Err(AppError::internal(format_args!("credential {role} of {database_id} vanished")));
    }
    Ok(Some(minted))
}

/// After the managed variables hold the new value: the environments whose instances must all
/// have restarted before the previous password ends (no-op without a previous).
async fn wait_for(conn: &mut PgConnection, database_id: Uuid, role: &str, environment_ids: &[Uuid]) -> AppResult<()> {
    repo::databases::set_previous_waits(conn, database_id, role, environment_ids).await?;
    Ok(())
}

/// Maintenance: previous passwords whose time is up, or that nothing runs with any more, end;
/// routers then end the connections opened with them.
pub async fn end_previous_passwords(state: &AppState) {
    match repo::databases::end_previous(&state.db).await {
        Ok(ended) if ended.is_empty() => {}
        Ok(ended) => {
            tracing::info!(count = ended.len(), "previous database passwords ended");
            crate::db::routes::changed(state).await;
        }
        Err(err) => tracing::warn!(error = %err, "ending previous database passwords failed"),
    }
}

async fn write_managed(
    conn: &mut PgConnection,
    state: &AppState,
    environment_id: Uuid,
    key: &str,
    value: &str,
) -> AppResult<()> {
    let sealed = state.keyring.seal(value.as_bytes(), Aad::Variable { environment_id, key })?;
    if !repo::variables::upsert_managed(&mut *conn, environment_id, key, &sealed).await? {
        not_of_an_addon(conn, environment_id, key).await?;
    }
    Ok(())
}

/// Nothing is written over in silence: the project works with what the add-on is.
async fn not_of_an_addon(db: impl PgExecutor<'_>, environment_id: Uuid, key: &str) -> AppResult<()> {
    let Some(addon) = repo::addons::whose(db, environment_id, key).await? else { return Ok(()) };
    let detail = format!(
        "`{key}` leads to the add-on `{addon}` here. Give that variable another name first, then create the database."
    );
    Err(AppError::conflict(ErrorCode::Conflict, detail))
}

/// Writes the variables of the environment by which its project calls the parts of the address: each name with its part.
async fn write_names(
    conn: &mut PgConnection,
    state: &AppState,
    environment_id: Uuid,
    row: &DatabaseRow,
    names: &BTreeMap<String, String>,
) -> AppResult<()> {
    let (app, migration) = (DbRole::App.as_str(), DbRole::Migration.as_str());
    for (name, part) in names {
        let value = match part.as_str() {
            "host" => spec::HOST.to_owned(),
            "port" => spec::PORT.to_string(),
            "user" => format!("{app}.{}", row.db_ref),
            "password" => role_password(conn, state, row.id, app).await?,
            "name" => spec::DATABASE_NAME.to_owned(),
            "url" => spec::connection_url(app, &row.db_ref, &role_password(conn, state, row.id, app).await?),
            "direct_url" => {
                let password = role_password(conn, state, row.id, migration).await?;
                spec::connection_url(migration, &row.db_ref, &password)
            }
            part => match schema_of(part) {
                Some(schema) => {
                    let url = spec::connection_url(app, &row.db_ref, &role_password(conn, state, row.id, app).await?);
                    format!("{url}?schema_search_path={schema}")
                }
                // The word that the project has for this kind of database.
                None => part.strip_prefix("type:").unwrap_or_default().to_owned(),
            },
        };
        write_managed(conn, state, environment_id, name, &value).await?;
    }
    Ok(())
}

/// Gives the parts of the address of an environment's database the names that its project has for them. What somebody
/// has set stays. Answers with the new ones, and what the server has to be told: it makes their schemas.
pub async fn add_names(
    conn: &mut PgConnection,
    state: &AppState,
    environment_id: Uuid,
    database_id: Uuid,
    names: &BTreeMap<String, String>,
) -> AppResult<(Vec<String>, Effects)> {
    let Some(row) = repo::databases::lock_one(conn, database_id).await? else { return Ok(Default::default()) };
    if row.status == "deleting" {
        return Ok(Default::default());
    }
    let has = repo::variables::keys(&mut *conn, environment_id).await?;
    let mut all = row.names.0.clone();
    let mut new = names.clone();
    new.retain(|name, part| match all.get(name) {
        Some(known) => known != part,
        None => !has.contains_key(name),
    });
    if new.is_empty() {
        return Ok(Default::default());
    }
    write_names(conn, state, environment_id, &row, &new).await?;
    all.extend(new.clone());
    repo::databases::set_names(&mut *conn, row.id, &all).await?;
    let mut effects = Effects::default();
    if new.values().any(|part| schema_of(part).is_some()) {
        effects.bumped = controller::respec(conn, state, row.id).await?;
    }
    Ok((new.into_keys().collect(), effects))
}

/// The stored password of a role (to rewrite managed variables).
async fn role_password(conn: &mut PgConnection, state: &AppState, database_id: Uuid, role: &str) -> AppResult<String> {
    let (key_id, blob) = repo::databases::credential_password(&mut *conn, database_id, role)
        .await?
        .ok_or_else(|| AppError::internal(format_args!("credential {role} of {database_id} missing")))?;
    let bytes = state.keyring.open(&key_id, &blob, Aad::DbPassword { database_id, role })?;
    String::from_utf8(bytes).map_err(AppError::internal)
}

/// `project_<14 characters>`: projects have no ref of their own.
fn new_project_role() -> AppResult<String> {
    Ok(format!("project_{}", new_db_ref()?))
}

// ------------------------------------------------------------------ approvals

struct Hold<'a> {
    workspace_id: Uuid,
    project_id: Uuid,
    environment_id: Uuid,
    environment_name: &'a str,
    action: ApprovalAction,
    database_id: Uuid,
    db_ref: &'a str,
    detail: String,
    params: Value,
    fingerprint: Option<[u8; 32]>,
}

async fn hold(state: &AppState, audit: &AuditCtx, h: Hold<'_>) -> AppResult<Approval> {
    let mut tx = state.db.begin().await?;
    let approval = repo::approvals::insert(
        &mut tx,
        &NewApproval {
            id: Uuid::now_v7(),
            workspace_id: h.workspace_id,
            project_id: Some(h.project_id),
            environment_id: Some(h.environment_id),
            action: h.action,
            key: None,
            replaces_existing: false,
            value: None,
            requested_by: &audit.actor,
            reason: audit.reason.as_deref(),
            database: Some(DatabaseTarget {
                id: h.database_id,
                db_ref: h.db_ref,
                detail: h.detail,
                params: h.params,
                fingerprint: h.fingerprint,
            }),
            compute: None,
            billing: None,
            end_user: None,
        },
    )
    .await?;
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(h.workspace_id), "approval.requested")
            .resource(Resource::new("approval", approval.id, h.action.as_str()))
            .project(h.project_id)
            .meta(json!({
                "approval_action": h.action,
                "environment_id": h.environment_id,
                "environment_name": h.environment_name,
                "database_id": h.database_id,
                "database_ref": h.db_ref,
            })),
    )
    .await?;
    tx.commit().await?;
    Ok(approval)
}

fn hold_for(row: &DatabaseRow, action: ApprovalAction, detail: String, params: Value) -> AppResult<Hold<'_>> {
    let (Some(workspace_id), Some(project_id), Some(environment_id)) =
        (row.workspace_id, row.project_id, row.environment_id)
    else {
        return Err(AppError::forbidden());
    };
    Ok(Hold {
        workspace_id,
        project_id,
        environment_id,
        environment_name: row.environment_name.as_deref().unwrap_or_default(),
        action,
        database_id: row.id,
        db_ref: &row.db_ref,
        detail,
        params,
        fingerprint: None,
    })
}

/// `X-Approval-Id` on a retry: consumes the approval or answers
/// `409 approval_invalid`.
async fn consume(
    state: &AppState,
    caller: &Caller,
    approval_id: Uuid,
    action: ApprovalAction,
    database_id: Uuid,
    fingerprint: &[u8; 32],
) -> AppResult<()> {
    let ok = repo::approvals::consume_retry(&state.db, approval_id, action, database_id, fingerprint, &caller.actor())
        .await?;
    if ok { Ok(()) } else { Err(AppError::approval_invalid()) }
}

fn fingerprint(parts: &[&[u8]]) -> [u8; 32] {
    let mut buf = Vec::new();
    for part in parts {
        buf.extend_from_slice(&(part.len() as u64).to_be_bytes());
        buf.extend_from_slice(part);
    }
    sha256(&buf)
}

// ------------------------------------------------------------------ reads

pub async fn list_for_project(state: &AppState, caller: &Caller, project_id: Uuid) -> AppResult<Vec<Database>> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::DatabaseRead, project.id)?;
    let rows = repo::databases::list_for_project(&state.db, project.id).await?;
    Ok(rows.iter().map(|r| present(r, &state.config)).collect())
}

/// `GET /v1/environments/{id}/database` (`404` if none).
pub async fn for_environment(state: &AppState, caller: &Caller, environment_id: Uuid) -> AppResult<Database> {
    let (env, access) = environment_access(state, caller, environment_id).await?;
    access.require_in_project(Action::DatabaseRead, env.project_id)?;
    let row = repo::databases::for_environment(&state.db, env.id).await?.ok_or_else(AppError::not_found)?;
    Ok(present(&row, &state.config))
}

pub async fn get(state: &AppState, caller: &Caller, database_id: Uuid) -> AppResult<Database> {
    let (row, access) = database_access(state, caller, database_id).await?;
    authorize(&access, caller, &row, Need::Read)?;
    Ok(present(&row, &state.config))
}

/// `POST /v1/databases/{id}/backups/{backup}/download` (database.md
/// "Retention by plan"): a pg_dump of the backup, prepared by a throwaway
/// restore. Admin+ humans: it hands out all the data.
pub async fn request_download(
    state: &AppState,
    caller: &Caller,
    database_id: Uuid,
    backup: &str,
) -> AppResult<crate::db::downloads::Download> {
    use crate::db::downloads;
    let (row, access) = database_access(state, caller, database_id).await?;
    authorize(&access, caller, &row, Need::Admin)?;
    not_for_apps(&row)?;
    crate::db::storage::require(state)?;
    ensure_serving(&row)?;
    let out_of_range = |detail: &str| AppError::unprocessable(ErrorCode::RestoreTargetOutOfRange, detail);
    let backups = repo::databases::backups(&state.db, row.id).await?;
    let Some(b) = backups.iter().find(|b| b.name == backup) else {
        return Err(out_of_range("No retained backup has this name."));
    };
    if let Some(days) = row.download_days
        && b.finished_at < OffsetDateTime::now_utc() - time::Duration::days(i64::from(days))
    {
        return Err(out_of_range("The backup is older than the plan's download window."));
    }
    let (today, preparing) = downloads::recent(&state.db, row.id).await?;
    if preparing {
        return Err(AppError::conflict(ErrorCode::DatabaseBusy, "A download of this database is being prepared."));
    }
    if today >= downloads::PER_DAY {
        return Err(AppError::rate_limited(3600));
    }
    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    let id = Uuid::now_v7();
    let created = downloads::insert(&mut *tx, id, row.id, &b.name, &audit.actor.name)
        .await?
        .ok_or_else(|| AppError::conflict(ErrorCode::DatabaseBusy, "A download of this database is being prepared."))?;
    audit_db(
        &mut tx,
        &audit,
        &row,
        "database.backup_download_requested",
        json!({ "backup": b.name, "download_id": id }),
    )
    .await?;
    // The controller places the copy on its next pass.
    Effects { kick: true, ..Effects::default() }.commit(state, tx).await?;
    Ok(downloads::view(&created))
}

pub async fn downloads(
    state: &AppState,
    caller: &Caller,
    database_id: Uuid,
) -> AppResult<Vec<crate::db::downloads::Download>> {
    let (row, access) = database_access(state, caller, database_id).await?;
    authorize(&access, caller, &row, Need::Admin)?;
    let rows = crate::db::downloads::list(&state.db, row.id).await?;
    Ok(rows.iter().map(crate::db::downloads::view).collect())
}

pub async fn download(
    state: &AppState,
    caller: &Caller,
    database_id: Uuid,
    id: Uuid,
) -> AppResult<crate::db::downloads::Download> {
    let (row, access) = database_access(state, caller, database_id).await?;
    authorize(&access, caller, &row, Need::Admin)?;
    let d = crate::db::downloads::get(&state.db, row.id, id).await?.ok_or_else(AppError::not_found)?;
    crate::db::downloads::view_with_link(state, &d, &row.db_ref).await
}

pub async fn backups(state: &AppState, caller: &Caller, database_id: Uuid) -> AppResult<BackupList> {
    let (row, access) = database_access(state, caller, database_id).await?;
    authorize(&access, caller, &row, Need::Read)?;
    let items = repo::databases::backups(&state.db, row.id).await?;
    let (mode, (earliest, latest)) = crate::db::model::shown_backups(&row, &state.config);
    let verification = repo::databases::latest_verification(&state.db, row.id).await?.map(|v| verification_view(&v));
    Ok(BackupList {
        data: items.into_iter().map(Into::into).collect(),
        mode,
        earliest_restore_at: earliest,
        latest_restore_at: latest,
        verification,
    })
}

/// `BackupVerification` of the contract: the stored detail and its times.
fn verification_view(v: &repo::databases::VerificationRow) -> Value {
    let mut out = json!({
        "result": v.result,
        "started_at": v.started_at.format(&Rfc3339).unwrap_or_default(),
        "finished_at": v.finished_at.and_then(|t| t.format(&Rfc3339).ok()),
        "rows": [],
    });
    if let (Some(o), Some(detail)) = (out.as_object_mut(), v.detail.as_object()) {
        for (k, value) in detail {
            o.insert(k.clone(), value.clone());
        }
    }
    out
}

/// Starts a restore verification now (operators, any tier; database.md
/// "Restore verification").
pub async fn admin_verify(state: &AppState, caller: &Caller, database_id: Uuid) -> AppResult<Value> {
    crate::db::storage::require(state)?;
    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    let row = repo::databases::lock_one(&mut tx, database_id).await?.ok_or_else(AppError::not_found)?;
    if row.status == "deleting" {
        return Err(AppError::not_found());
    }
    if row.status != "ready" || row.op.is_some() || row.instance_id.is_none() {
        return Err(AppError::conflict(ErrorCode::DatabaseNotReady, "The database is not ready."));
    }
    let Some(v) = repo::databases::request_verification(&mut *tx, row.id).await? else {
        return Err(AppError::conflict(ErrorCode::DatabaseBusy, "A verification is running."));
    };
    audit_db(&mut tx, &audit, &row, "database.backup_verification_requested", json!({})).await?;
    Effects { kick: true, ..Effects::default() }.commit(state, tx).await?;
    Ok(verification_view(&v))
}

/// Graph annotations (#34, insights.md "Database annotations"): what
/// changed the database's behaviour in `range`, oldest first, at most 500.
pub async fn annotations(
    state: &AppState,
    caller: &Caller,
    database_id: Uuid,
    range: Option<&str>,
) -> AppResult<Value> {
    let (row, access) = database_access(state, caller, database_id).await?;
    authorize(&access, caller, &row, Need::Read)?;
    let (span, _) = metrics_range(range)?;
    let since = OffsetDateTime::now_utc() - span;
    Ok(json!({ "data": annotation_list(state, &row, since).await? }))
}

/// `range` → its length and the series' step in seconds (insights.md).
pub(crate) fn metrics_range(range: Option<&str>) -> AppResult<(time::Duration, i64)> {
    Ok(match range.unwrap_or("24h") {
        "1h" => (time::Duration::HOUR, 60),
        "24h" => (time::Duration::DAY, 600),
        "7d" => (time::Duration::days(7), 3600),
        "30d" => (time::Duration::days(30), 3600),
        _ => return Err(AppError::field("range", "invalid")),
    })
}

/// The annotations of a database since `since`, oldest first, at most 500.
async fn annotation_list(state: &AppState, row: &DatabaseRow, since: OffsetDateTime) -> AppResult<Vec<Value>> {
    const LIMIT: usize = 500;
    let mut out: Vec<(OffsetDateTime, Value)> = Vec::new();
    let mut push = |at: OffsetDateTime, kind: &str, summary: String, detail: Value| {
        let at_text = at.format(&Rfc3339).unwrap_or_default();
        out.push((at, json!({ "at": at_text, "kind": kind, "summary": summary, "detail": detail })));
    };
    let events = repo::databases::annotation_events(
        &state.db,
        row.id,
        row.workspace_id,
        &ANNOTATED,
        since,
        i64::try_from(LIMIT).unwrap_or(500),
    )
    .await?;
    for (at, action, mut meta) in events {
        let Some((kind, summary)) = annotation_of(&action, &meta) else { continue };
        crate::service::audit::tenant_metadata(&action, &mut meta);
        push(at, kind, summary, meta);
    }
    for at in repo::databases::wake_events(&state.db, row.id, since, 500).await? {
        push(at, "wake", "Woke up".to_owned(), json!({}));
    }
    for b in repo::databases::backups(&state.db, row.id).await?.into_iter().filter(|b| b.finished_at >= since) {
        let summary = format!("Backup {}", b.name);
        push(b.finished_at, "backup", summary, json!({ "name": b.name, "size_bytes": b.size_bytes }));
    }
    out.sort_by_key(|(at, _)| *at);
    let skip = out.len().saturating_sub(LIMIT);
    Ok(out.into_iter().skip(skip).map(|(_, v)| v).collect())
}

/// `GET /v1/databases/{id}/metrics` (OB-01, insights.md "Databases, as
/// built"): one value per bucket of `step_s` (`null` where nothing
/// reported), the state spans and the annotations of the range.
pub async fn metrics(state: &AppState, caller: &Caller, database_id: Uuid, range: Option<&str>) -> AppResult<Value> {
    let (row, access) = database_access(state, caller, database_id).await?;
    authorize(&access, caller, &row, Need::Read)?;
    let (span, step) = metrics_range(range)?;
    let points = span.whole_seconds() / step;
    let now = OffsetDateTime::now_utc();
    let last = now.unix_timestamp() - now.unix_timestamp().rem_euclid(step);
    let first = last - (points - 1) * step;
    let from = OffsetDateTime::from_unix_timestamp(first).map_err(AppError::internal)?;
    let step_s = i32::try_from(step).unwrap_or(3600);
    let buckets = repo::databases::metrics_buckets(&state.db, row.id, step_s, from, step == 3600).await?;
    let n = usize::try_from(points).unwrap_or(0);
    let mut series: [Vec<Value>; 7] = std::array::from_fn(|_| vec![Value::Null; n]);
    for b in &buckets {
        let Ok(i) = usize::try_from((b.bucket.unix_timestamp() - first) / step) else { continue };
        if i >= n {
            continue;
        }
        let cpu = match (b.cpu_sum, b.cpu_n) {
            (Some(sum), Some(count)) if count > 0 => json!((sum / count as f64).round() as i64),
            _ => Value::Null,
        };
        let values = [
            cpu,
            json!(b.memory_bytes),
            json!(b.connections),
            json!(b.transactions),
            json!(b.wakes),
            json!(b.wake_p95_ms),
            json!(b.size_bytes),
        ];
        for (s, v) in series.iter_mut().zip(values) {
            s[i] = v;
        }
    }
    let at: Vec<String> = (0..points)
        .filter_map(|k| OffsetDateTime::from_unix_timestamp(first + k * step).ok())
        .map(|t| t.format(&Rfc3339).unwrap_or_default())
        .collect();
    let [cpu, memory, connections, transactions, wakes, wake_p95, size] = series;
    Ok(json!({
        "database_id": row.id,
        "range": range.unwrap_or("24h"),
        "step_s": step,
        "at": at,
        "limits": {
            "cpu_millis": row.cpu_millis,
            "memory_bytes": row.memory_bytes,
            "quota_bytes": crate::db::model::shown_quota(&row, &state.config),
        },
        "cpu_millis": cpu,
        "memory_bytes": memory,
        "connections": connections,
        "transactions": transactions,
        "wakes": wakes,
        "wake_p95_ms": wake_p95,
        "size_bytes": size,
        "states": state_spans(repo::databases::state_events(&state.db, row.id, from).await?, from),
        "annotations": annotation_list(state, &row, from).await?,
    }))
}

/// Spans of the contract's states from the serving instance's changes
/// (the first one may start before `from`: it is cut there).
pub(crate) fn state_spans(mut events: Vec<(OffsetDateTime, String)>, from: OffsetDateTime) -> Vec<Value> {
    events.sort_by_key(|(at, _)| *at);
    let shown = |s: &str| match s {
        "running" => "running",
        "sleeping" => "asleep",
        "waking" => "waking",
        "failed" => "failed",
        "stopped" => "stopped",
        _ => "starting",
    };
    let mut spans: Vec<Value> = Vec::new();
    for (k, (at, s)) in events.iter().enumerate() {
        let start = (*at).max(from);
        let end = events.get(k + 1).map(|(next, _)| *next);
        if end.is_some_and(|e| e <= from) {
            continue;
        }
        spans.push(json!({
            "from": start.format(&Rfc3339).unwrap_or_default(),
            "to": end.and_then(|e| e.format(&Rfc3339).ok()),
            "state": shown(s),
        }));
    }
    spans
}

/// Audit actions that become annotations (#34).
const ANNOTATED: [&str; 16] = [
    "database.backup_verified",
    "database.backup_verification_failed",
    "database.updated",
    "database.tier_changed",
    "database.extension_added",
    "database.extension_removed",
    "database.maintenance_done",
    "database.crash_loop",
    "database.oom_killed",
    "database.moved",
    "database.restored",
    "database.unarchived",
    "database.migrations_applied",
    "database.failed",
    "database.archived",
    "database.settings_updated",
];

/// An audit event's annotation kind and one-line summary.
fn annotation_of(action: &str, meta: &Value) -> Option<(&'static str, String)> {
    let s = |k: &str| meta.get(k).and_then(Value::as_str).unwrap_or_default().to_owned();
    Some(match action {
        "database.updated" | "database.settings_updated" => {
            let names: Vec<&str> = meta.as_object().map(|o| o.keys().map(String::as_str).collect()).unwrap_or_default();
            ("settings", format!("Settings changed: {}", names.join(", ")))
        }
        "database.tier_changed" => ("settings", "Tier changed".to_owned()),
        "database.extension_added" => ("settings", format!("Extension {} added", s("extension"))),
        "database.extension_removed" => ("settings", format!("Extension {} removed", s("extension"))),
        "database.maintenance_done" => {
            let what = if s("kind") == "image_update" { "Image update" } else { "Restart" };
            ("restart", format!("{what} ({})", s("result")))
        }
        "database.crash_loop" => ("restart", "Restarting after crashes".to_owned()),
        "database.oom_killed" => ("oom", "Out of memory: Postgres was killed".to_owned()),
        "database.moved" => ("move", "Moved to another server".to_owned()),
        "database.restored" => ("restore", "Restored".to_owned()),
        "database.unarchived" => ("restore", "Unarchived from its last backup".to_owned()),
        "database.migrations_applied" => ("migration", "Migrations applied".to_owned()),
        "database.failed" => (
            "failure",
            format!(
                "Failed{}",
                Some(s("status_message")).filter(|m| !m.is_empty()).map(|m| format!(": {m}")).unwrap_or_default()
            ),
        ),
        "database.archived" => ("archive", "Archived (unused)".to_owned()),
        "database.backup_verified" => ("backup", "Backup restore verified".to_owned()),
        "database.backup_verification_failed" => ("backup", "Backup restore verification failed".to_owned()),
        _ => return None,
    })
}

pub async fn extensions(state: &AppState, caller: &Caller, database_id: Uuid) -> AppResult<Vec<ExtensionView>> {
    let (row, access) = database_access(state, caller, database_id).await?;
    authorize(&access, caller, &row, Need::Read)?;
    Ok(Extension::ALL
        .iter()
        .map(|e| ExtensionView {
            name: e.as_str(),
            installed: row.extensions.iter().any(|x| x == e.as_str()),
            version: None,
        })
        .collect())
}

/// Ready (or sleeping: routers wake it) with a serving instance.
fn ensure_serving(row: &DatabaseRow) -> AppResult<()> {
    // An archive (#44) runs with the status still `ready`.
    if row.status == "ready" && row.instance_id.is_some() && row.op.is_none() {
        Ok(())
    } else {
        Err(AppError::database_not_ready(format!("The database is {}.", row.status)))
    }
}

pub async fn schema(state: &AppState, caller: &Caller, database_id: Uuid, place: &Place) -> AppResult<JsonText> {
    let (row, access) = database_access(state, caller, database_id).await?;
    authorize(&access, caller, &row, Need::Read)?;
    not_for_apps(&row)?;
    ensure_serving(&row)?;
    console::schema(state, &row.db_ref, place).await
}

// ------------------------------------------------------------------ create

/// `POST /v1/environments/{id}/database`.
pub async fn create(state: &AppState, caller: &Caller, environment_id: Uuid) -> AppResult<Outcome<Database>> {
    let (env, access) = environment_access(state, caller, environment_id).await?;
    access.require_in_project(Action::DatabaseWrite, env.project_id)?;
    crate::platform::prepaid::require_not_deleting(&state.db, env.workspace_id).await?;
    let production = env.kind == EnvironmentKind::Production;
    if production && !caller.principal.is_token() {
        access.require(Action::DatabaseWriteProduction)?;
    }
    ensure_enabled(state)?;
    if repo::databases::live_count(&state.db, None, None, Some(env.id)).await? > 0 {
        return Err(database_exists());
    }
    not_of_an_addon(&state.db, env.id, "DATABASE_URL").await?;
    let audit = AuditCtx::from_caller(caller);
    let id = Uuid::now_v7();
    let db_ref = new_db_ref()?;
    if production && caller.principal.is_token() {
        let approval = hold(
            state,
            &audit,
            Hold {
                workspace_id: env.workspace_id,
                project_id: env.project_id,
                environment_id: env.id,
                environment_name: &env.name,
                action: ApprovalAction::DatabaseCreate,
                database_id: id,
                db_ref: &db_ref,
                detail: format!("create database {db_ref} in {}", env.name),
                params: json!({ "id": id, "ref": db_ref }),
                fingerprint: None,
            },
        )
        .await?;
        return Ok(Outcome::HeldForApproval(Box::new(approval)));
    }
    let mut tx = state.db.begin().await?;
    let effects = create_project_database(&mut tx, state, &audit, &env, id, &db_ref, &audit.actor, None).await?;
    effects.commit(state, tx).await?;
    Ok(Outcome::Applied(reload(state, id).await?))
}

/// A preview's database, created with the environment (free tier). The
/// caller holds the transaction that created the environment.
pub async fn create_for_preview(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    env: &repo::environments::EnvironmentRef,
) -> AppResult<Effects> {
    Ok(create_for_code(conn, state, audit, env).await?.1)
}

/// The database that the code of a project asks for, made by the deployment that says so ([`crate::compute::needs`]).
pub async fn create_for_code(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    env: &repo::environments::EnvironmentRef,
) -> AppResult<(Uuid, Effects)> {
    let id = Uuid::now_v7();
    let db_ref = new_db_ref()?;
    Ok((id, create_project_database(conn, state, audit, env, id, &db_ref, &audit.actor, None).await?))
}

/// The code of a project makes and changes its tables with the login that it is given (database.md "The app's own
/// login"). A database of an older release gets that here, with the first deployment whose code asks for one.
pub async fn let_the_app_own(conn: &mut PgConnection, state: &AppState, id: Uuid) -> AppResult<Effects> {
    let Some(row) = repo::databases::lock_one(conn, id).await? else { return Ok(Effects::default()) };
    if row.app_as_owner || row.status == "deleting" {
        return Ok(Effects::default());
    }
    repo::databases::set_app_as_owner(&mut *conn, id, true).await?;
    let bumped = crate::db::controller::respec(conn, state, id).await?;
    Ok(Effects { bumped, ..Effects::default() })
}

/// Deletes the database of an environment that is being removed (an
/// auto-created preview): no confirmation, backups follow retention.
pub async fn delete_for_environment(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    environment_id: Uuid,
) -> AppResult<Effects> {
    let mut effects = Effects::default();
    for id in repo::databases::live_of_environment(&mut *conn, environment_id).await? {
        let Some(row) = repo::databases::lock_one(conn, id).await? else { continue };
        if row.status == "deleting" {
            continue;
        }
        effects.merge(delete_locked(conn, state, &row).await?);
        audit_db(conn, audit, &row, "database.deleted", json!({ "retention_days": spec::RETENTION_DAYS })).await?;
    }
    effects.merge(crate::service::app_databases::end(conn, None, Some(environment_id)).await?);
    Ok(effects)
}

fn database_exists() -> AppError {
    AppError::conflict(ErrorCode::DatabaseExists, "This environment already has a database.")
}

fn map_insert_error(err: sqlx::Error) -> AppError {
    if unique_violation(&err).is_some() { database_exists() } else { err.into() }
}

#[allow(clippy::too_many_arguments)]
async fn create_project_database(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    env: &repo::environments::EnvironmentRef,
    id: Uuid,
    db_ref: &str,
    created_by: &Actor,
    approval_id: Option<Uuid>,
) -> AppResult<Effects> {
    let key = random_array::<32>()?.to_vec();
    insert_project_database(conn, state, audit, env, id, db_ref, created_by, approval_id, DatabaseTier::Free, &key)
        .await
}

/// A project database of `tier` whose backups are encrypted with `key`.
#[allow(clippy::too_many_arguments)]
async fn insert_project_database(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    env: &repo::environments::EnvironmentRef,
    id: Uuid,
    db_ref: &str,
    created_by: &Actor,
    approval_id: Option<Uuid>,
    tier: DatabaseTier,
    key: &[u8],
) -> AppResult<Effects> {
    let tiers = &state.config.databases;
    let image = tiers.postgres_image.clone().ok_or_else(not_configured)?;
    not_of_an_addon(&mut *conn, env.id, "DATABASE_URL").await?;
    let backup_key = state.keyring.seal(key, Aad::DbBackupKey { database_id: id })?;
    // With platform billing the workspace's plan decides (database.md "Plan limits").
    let limits = crate::platform::limits::of(state, &mut *conn, env.workspace_id).await?;
    let tier = limits.as_ref().map_or(tier, |l| l.database_tier());
    // A new Free database waits while the free tier is full (prd.md "Cloud plans").
    if limits.is_some() && tier == DatabaseTier::Free {
        crate::platform::free::ensure_active_room(&mut *conn, state, env.workspace_id, env.project_id).await?;
        crate::platform::free::ensure_capacity(&mut *conn, state, crate::domain::Pool::DbFree).await?;
    }
    let mut sizing = match tier {
        DatabaseTier::Free => tiers.free,
        DatabaseTier::Paid => tiers.paid,
    };
    let size = limits.as_ref().map(|l| crate::compute::sizes::catalog().default_for(&l.plan));
    if let Some(size) = size {
        sizing.cpu_millis = i64::from(size.cpu_millis);
        sizing.memory_bytes = size.memory_bytes;
    }
    repo::databases::insert(
        &mut *conn,
        &NewDatabase {
            id,
            db_ref,
            kind: DatabaseKind::Project,
            workspace_id: env.workspace_id,
            project_id: Some(env.project_id),
            environment_id: Some(env.id),
            tier,
            image: &image,
            cpu_millis: sizing.cpu_millis,
            memory_bytes: sizing.memory_bytes,
            quota_bytes: sizing.quota_bytes,
            sleep_after_s: sizing.sleep_after_s,
            backup_key: &backup_key,
            created_by,
        },
    )
    .await
    .map_err(map_insert_error)?;
    if let Some(size) = size {
        repo::databases::set_plan_fields(&mut *conn, id, Some(&size.name), None).await?;
    }
    let mut urls = Vec::new();
    for role in DbRole::ALL {
        let minted = mint(state, id, role.as_str())?;
        store_credential(conn, id, role.as_str(), None, &minted).await?;
        urls.push((role, spec::connection_url(role.as_str(), db_ref, &minted.password)));
    }
    for (role, url) in &urls {
        let key = match role {
            DbRole::App => "DATABASE_URL",
            DbRole::Migration => "DATABASE_MIGRATION_URL",
            DbRole::Readonly => continue,
        };
        write_managed(conn, state, env.id, key, url).await?;
    }
    repo::audit::insert(
        &mut *conn,
        &audit
            .event(Some(env.workspace_id), "database.created")
            .resource(Resource::new("database", id, db_ref))
            .project(env.project_id)
            .meta(json!({
                "environment_id": env.id,
                "environment_name": env.name,
                "tier": tier,
                "approval_id": approval_id,
                "requested_by": approval_id.map(|_| created_by),
            })),
    )
    .await?;
    repo::fleet::notify_scheduler(conn).await?;
    Ok(Effects { kick: true, routes_changed: true, ..Effects::default() })
}

// ------------------------------------------------------------------ settings and delete

pub async fn update(
    state: &AppState,
    caller: &Caller,
    database_id: Uuid,
    req: UpdateDatabaseRequest,
) -> AppResult<Database> {
    let (row, access) = database_access(state, caller, database_id).await?;
    authorize(&access, caller, &row, Need::Admin)?;
    let size = size_change(state, caller, &req).await?;
    if req.statement_timeout_ms.is_none() && req.maintenance_window.is_none() && req.traffic.is_none() && size.is_none()
    {
        return Ok(present(&row, &state.config));
    }
    let ms = match req.statement_timeout_ms {
        Some(ms) if !(1000..=600_000).contains(&ms) => {
            return Err(AppError::field("statement_timeout_ms", "out_of_range"));
        }
        Some(ms) => Some(i32::try_from(ms).unwrap_or(30_000)),
        None => None,
    };
    // A window (#35): `{"weekday": "mon".."sun" | null, "hour": 0..23}`.
    let window = match req.maintenance_window {
        Some(Some(v)) => {
            let w = window::Window::parse(&v).ok_or_else(|| AppError::field("maintenance_window", "invalid"))?;
            Some(Some(serde_json::to_value(w).map_err(AppError::internal)?))
        }
        Some(None) => Some(None),
        None => None,
    };
    // Traffic control (#37): `deny` entries stored as hashes.
    let traffic = match req.traffic {
        Some(Some(v)) => Some(Some(crate::db::traffic::validate(&v)?)),
        Some(None) => Some(None),
        None => None,
    };
    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    let row = repo::databases::lock_one(&mut tx, row.id).await?.ok_or_else(AppError::not_found)?;
    if row.status == "deleting" {
        return Err(AppError::not_found());
    }
    let mut bumped = Vec::new();
    if let Some(ms) = ms {
        repo::databases::set_statement_timeout(&mut *tx, row.id, ms).await?;
        bumped = controller::respec(&mut tx, state, row.id).await?;
        audit_db(
            &mut tx,
            &audit,
            &row,
            "database.updated",
            json!({ "statement_timeout_ms": { "from": row.statement_timeout_ms, "to": ms } }),
        )
        .await?;
    }
    if let Some(w) = window
        && w != row.maintenance_window
    {
        repo::databases::set_maintenance_window(&mut *tx, row.id, w.as_ref()).await?;
        audit_db(
            &mut tx,
            &audit,
            &row,
            "database.updated",
            json!({ "maintenance_window": { "from": row.maintenance_window, "to": w } }),
        )
        .await?;
        // Work not started moves to the new window.
        let row = repo::databases::lock_one(&mut tx, row.id).await?.ok_or_else(AppError::not_found)?;
        window::rescheduled(&mut tx, &row).await?;
    }
    let mut routes_changed = false;
    if let Some(t) = traffic
        && t != row.traffic
    {
        repo::databases::set_traffic(&mut *tx, row.id, t.as_ref()).await?;
        audit_db(&mut tx, &audit, &row, "database.updated", json!({ "traffic": { "from": row.traffic, "to": t } }))
            .await?;
        routes_changed = true;
    }
    let mut effects = Effects { bumped, routes_changed, ..Effects::default() };
    if let Some(change) = size {
        let row = repo::databases::lock_one(&mut tx, row.id).await?.ok_or_else(AppError::not_found)?;
        let Some((sizing, resized)) = resize_locked(&mut tx, state, &row, &change).await? else {
            let tier = change.tier.unwrap_or(row.tier);
            let room = controller::free_room(&mut tx, tier.pool()).await?;
            return Err(does_not_fit(&row, &change, &room));
        };
        audit_db(
            &mut tx,
            &audit,
            &row,
            "database.updated",
            json!({
                "tier": { "from": row.tier, "to": sizing.tier },
                "memory_bytes": { "from": row.memory_bytes, "to": sizing.memory_bytes },
                "sleep_after_s": { "from": row.sleep_after_s, "to": sizing.sleep_after_s },
            }),
        )
        .await?;
        effects.bumped.extend(resized.bumped);
        effects.kick |= resized.kick;
        effects.routes_changed |= resized.routes_changed;
    }
    effects.commit(state, tx).await?;
    reload(state, row.id).await
}

/// `422 does_not_fit` for a size the server has no room for (database.md
/// "Self-hosted servers"): on the field that asked for it, with `limit`, the largest value that
/// passes both checks of fleet-protocol.md "Fit on a `system` node": counted as the database will
/// count (what the server has free plus what it counts now), and by itself (the server's memory
/// less the reserve); at most 32 GiB. A database that should stop sleeping and has no room to count
/// whole is told on `sleep_after_s`, with 86400: it may still sleep, after up to a day.
fn does_not_fit(row: &DatabaseRow, change: &SizeChange, room: &crate::fleet::scheduler::Room) -> AppError {
    let tier = change.tier.filter(|t| *t != row.tier);
    let mib = change.memory_bytes.map(|m| m / (1024 * 1024));
    let never = change.sleep_after_s == Some(None) && row.sleep_after_s.is_some();
    if tier.is_none() && never && change.memory_bytes.is_none_or(|m| m <= row.memory_bytes) {
        return AppError::validation(vec![FieldError::does_not_fit("sleep_after_s", "memory", 86_400)]).with_detail(
            "This server has no room for this database awake all the time, so it keeps sleeping when idle. \
             Free memory (shrink or delete another database or app) or let it sleep after up to a day.",
        );
    }
    let detail = match (tier, mib) {
        (Some(t), _) => format!(
            "No server here takes this database in the {} tier{}, so it stays as it is.",
            t.as_str(),
            mib.map(|m| format!(" with {m} MiB")).unwrap_or_default()
        ),
        (None, Some(m)) => format!(
            "This server has no room for {m} MiB for this database, so it stays as it is. Free memory \
             (shrink or delete another database) or choose less."
        ),
        (None, None) => "This server has no room for this change.".to_owned(),
    };
    // A tier is a place in the cloud's pools, not an amount: its error has no numbers.
    if tier.is_some() {
        return AppError::field("tier", "does_not_fit").with_detail(detail);
    }
    const MIB: i64 = 1 << 20;
    use crate::fleet::scheduler::{Placed, Share};
    let pool = room.pool(row.tier.pool());
    let (_, counted_now) = Share::on(pool, controller::placed(row)).count(row.cpu_millis, row.memory_bytes);
    let sleeps = match change.sleep_after_s {
        Some(value) => value.is_some(),
        None => row.sleep_after_s.is_some(),
    };
    let then = if sleeps { Placed::Sleeps } else { Placed::Other };
    let fits = Share::on(pool, then).largest(room.memory.max(0) + counted_now).min(room.alone_memory);
    let limit = (fits / MIB * MIB).min(32 << 30).max(row.memory_bytes);
    AppError::validation(vec![FieldError::does_not_fit("memory_bytes", "memory", limit)]).with_detail(detail)
}

/// The size part of a settings PATCH (database.md "Self-hosted servers"):
/// self-hosted servers only, and only from an operator; checked before
/// anything is stored.
async fn size_change(state: &AppState, caller: &Caller, req: &UpdateDatabaseRequest) -> AppResult<Option<SizeChange>> {
    if req.memory_bytes.is_none() && req.tier.is_none() && req.sleep_after_s.is_none() {
        return Ok(None);
    }
    if state.config.cloud() || state.config.platform.enabled {
        // Plans set the size (the cloud edition, or platform billing on).
        let mut plan = Validator::new();
        if req.memory_bytes.is_some() {
            plan.error("memory_bytes", "follows_plan");
        }
        if req.sleep_after_s.is_some() {
            plan.error("sleep_after_s", "follows_plan");
        }
        if req.tier.is_some() {
            plan.error("tier", "follows_plan");
        }
        plan.finish()?;
    }
    let mut v = Validator::new();
    let operator = match &caller.principal {
        Principal::Account(a) => repo::operators::is_operator(&state.db, a.account_id).await?,
        Principal::Token(_) => false,
    };
    if !operator {
        return Err(AppError::forbidden());
    }
    let tier = match req.tier.as_deref() {
        None => None,
        Some(t) => {
            let tier = DatabaseTier::parse(t);
            if tier.is_none() {
                v.error("tier", "invalid_value");
            }
            tier
        }
    };
    if req.memory_bytes.is_some_and(|m| !(134_217_728..=34_359_738_368).contains(&m)) {
        v.error("memory_bytes", "out_of_range");
    }
    if let Some(Some(s)) = req.sleep_after_s
        && !(60..=86_400).contains(&s)
    {
        v.error("sleep_after_s", "out_of_range");
    }
    v.finish()?;
    Ok(Some(SizeChange { tier, memory_bytes: req.memory_bytes, sleep_after_s: req.sleep_after_s }))
}

async fn audit_db(
    conn: &mut PgConnection,
    audit: &AuditCtx,
    row: &DatabaseRow,
    action: &'static str,
    meta: Value,
) -> AppResult<()> {
    repo::audit::insert(&mut *conn, &db_event(audit, row, action, meta)).await?;
    Ok(())
}

fn db_event<'a>(
    audit: &'a AuditCtx,
    row: &'a DatabaseRow,
    action: &'static str,
    mut meta: Value,
) -> repo::audit::NewEvent<'a> {
    if let Some(map) = meta.as_object_mut() {
        if let Some(env) = row.environment_id {
            map.insert("environment_id".into(), json!(env));
            map.insert("environment_name".into(), json!(row.environment_name));
        }
        map.insert("kind".into(), json!(row.kind));
    }
    let mut event = audit.event(row.workspace_id, action).resource(Resource::new("database", row.id, &row.db_ref));
    if let Some(project) = row.project_id {
        event = event.project(project);
    }
    event.meta(meta)
}

/// `DELETE /v1/databases/{id}` (humans, admin+, `confirm_name` = ref).
pub async fn delete(state: &AppState, caller: &Caller, database_id: Uuid, confirm_name: Option<&str>) -> AppResult<()> {
    let (row, access) = database_access(state, caller, database_id).await?;
    authorize(&access, caller, &row, Need::Admin)?;
    if confirm_name != Some(row.db_ref.as_str()) {
        return Err(AppError::unprocessable(
            ErrorCode::ConfirmationMismatch,
            "Type the database ref exactly to confirm deletion.",
        ));
    }
    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    let row = repo::databases::lock_one(&mut tx, row.id).await?.ok_or_else(AppError::not_found)?;
    if row.status == "deleting" {
        return Err(AppError::not_found());
    }
    if row.kind == DatabaseKind::Apps && repo::app_databases::count_open(&mut *tx, row.id).await? > 0 {
        return Err(AppError::conflict(ErrorCode::Conflict, "Apps of this workspace use it. Delete them first."));
    }
    let effects = delete_locked(&mut tx, state, &row).await?;
    audit_db(&mut tx, &audit, &row, "database.deleted", json!({ "retention_days": spec::RETENTION_DAYS })).await?;
    effects.commit(state, tx).await?;
    Ok(())
}

/// Deletes a database of a workspace being purged (leaving.md): as a user's delete, but with
/// no retention, so the purge job removes its backups and WAL from storage on its next pass.
pub async fn delete_for_purge(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    database_id: Uuid,
) -> AppResult<Effects> {
    let Some(row) = repo::databases::lock_one(conn, database_id).await? else { return Ok(Effects::default()) };
    if row.status == "deleting" {
        return Ok(Effects::default());
    }
    let effects = delete_locked(conn, state, &row).await?;
    repo::databases::mark_deleting(&mut *conn, row.id, 0).await?;
    audit_db(conn, audit, &row, "database.deleted", json!({ "retention_days": 0, "reason": "workspace_purge" }))
        .await?;
    Ok(effects)
}

/// Removes instances (volumes released for 24 h), managed variables,
/// credentials and sessions; backups stay for the retention period.
async fn delete_locked(conn: &mut PgConnection, state: &AppState, row: &DatabaseRow) -> AppResult<Effects> {
    let instances = repo::databases::instances_of(conn, row.id).await?;
    let nodes: BTreeSet<Uuid> = instances.iter().map(|i| i.node_id).collect();
    let nodes: Vec<Uuid> = nodes.into_iter().collect();
    repo::fleet::lock_nodes(conn, &nodes).await?;
    for inst in &instances {
        repo::databases::remove_instance(conn, inst.id, controller::KEEP_VOLUME_H).await?;
    }
    let environments = match (row.kind, row.environment_id, row.workspace_id) {
        (DatabaseKind::Project, Some(env), _) => vec![env],
        (DatabaseKind::Workspace, _, Some(ws)) => {
            repo::databases::workspace_environments(&mut *conn, ws).await?.into_iter().map(|(_, e)| e).collect()
        }
        _ => Vec::new(),
    };
    let keys = crate::db::model::managed_variables(row);
    repo::variables::delete_managed(&mut *conn, &environments, &keys).await?;
    if row.kind == DatabaseKind::Apps {
        repo::app_databases::forget_all(&mut *conn, row.id).await?;
    }
    repo::databases::delete_sessions_of(&mut *conn, row.id).await?;
    repo::databases::delete_credentials(&mut *conn, row.id).await?;
    repo::databases::mark_deleting(&mut *conn, row.id, spec::RETENTION_DAYS).await?;
    let bumped = repo::fleet::bump_generations(conn, &nodes, false).await?;
    let _ = state;
    Ok(Effects { bumped, routes_changed: true, kick: true, ..Effects::default() })
}

// ------------------------------------------------------------------ backup, restore, rotate, extensions

pub async fn backup_now(state: &AppState, caller: &Caller, database_id: Uuid) -> AppResult<Outcome<()>> {
    let (row, access) = database_access(state, caller, database_id).await?;
    let gate = authorize(&access, caller, &row, Need::Write)?;
    crate::db::storage::require(state)?;
    ensure_serving(&row)?;
    let audit = AuditCtx::from_caller(caller);
    if gate == Gate::Approval {
        let h = hold_for(&row, ApprovalAction::DatabaseBackup, "take a full backup now".into(), json!({}))?;
        return Ok(Outcome::HeldForApproval(Box::new(hold(state, &audit, h).await?)));
    }
    let mut tx = state.db.begin().await?;
    let effects = backup_locked(&mut tx, &audit, row.id, None).await?;
    effects.commit(state, tx).await?;
    Ok(Outcome::Applied(()))
}

async fn backup_locked(
    conn: &mut PgConnection,
    audit: &AuditCtx,
    database_id: Uuid,
    approval_id: Option<Uuid>,
) -> AppResult<Effects> {
    let row = repo::databases::lock_one(conn, database_id).await?.ok_or_else(AppError::not_found)?;
    ensure_serving(&row)?;
    let (Some(instance_id), Some(node_id)) = (row.instance_id, row.inst_node_id) else {
        return Err(AppError::database_not_ready("The database has no running instance."));
    };
    repo::fleet::lock_nodes(conn, &[node_id]).await?;
    let queued = repo::databases::insert_operation(
        conn,
        node_id,
        Some(row.id),
        None,
        "postgres.backup",
        &json!({ "instance_id": instance_id }),
        &audit.actor,
        3600,
    )
    .await?;
    if !queued {
        return Err(AppError::conflict(ErrorCode::DatabaseBusy, "A backup of this database is already running."));
    }
    audit_db(conn, audit, &row, "database.backup_requested", json!({ "approval_id": approval_id })).await?;
    let bumped = repo::fleet::bump_generations(conn, &[node_id], false).await?;
    Ok(Effects { bumped, ..Effects::default() })
}

/// Validates a restore target against the backup catalogue.
fn restore_target(
    row: &DatabaseRow,
    backups: &[repo::databases::BackupRow],
    target: Option<&Value>,
) -> AppResult<Value> {
    let out_of_range = |detail: &str| AppError::unprocessable(ErrorCode::RestoreTargetOutOfRange, detail);
    let target = target.and_then(Value::as_object).ok_or_else(|| AppError::field("target", "required"))?;
    if target.len() != 1 {
        return Err(AppError::field("target", "invalid_format"));
    }
    if let Some(name) = target.get("backup") {
        let name = name.as_str().filter(|n| !n.is_empty() && n.len() <= 128);
        let name = name.ok_or_else(|| AppError::field("target.backup", "invalid_format"))?;
        if !backups.iter().any(|b| b.name == name) {
            return Err(out_of_range("No retained backup has this name."));
        }
        return Ok(json!({ "backup": name }));
    }
    if let Some(time) = target.get("time") {
        let at = time
            .as_str()
            .and_then(|t| OffsetDateTime::parse(t, &Rfc3339).ok())
            .ok_or_else(|| AppError::field("target.time", "invalid_format"))?;
        // Free restores to a point in time within its plan's window (platform billing on).
        if row.tier == DatabaseTier::Free && row.pitr_days.is_none() {
            return Err(out_of_range("Daily backups restore to a backup, not to a point in time."));
        }
        let (earliest, latest) = restore_window(row);
        match (earliest, latest) {
            (Some(earliest), Some(latest)) if at >= earliest && at <= latest => {
                let text = at.to_offset(time::UtcOffset::UTC).format(&Rfc3339).map_err(AppError::internal)?;
                Ok(json!({ "time": text }))
            }
            _ => Err(out_of_range("The target time is outside the restore window.")),
        }
    } else {
        Err(AppError::field("target", "invalid_format"))
    }
}

/// The time a validated time target replays to when it is not the target
/// itself ([`effective_time`]), as RFC 3339.
fn effective_of(row: &DatabaseRow, target: &Value) -> AppResult<Option<String>> {
    let Some(at) = target.get("time").and_then(Value::as_str).and_then(|t| OffsetDateTime::parse(t, &Rfc3339).ok())
    else {
        return Ok(None);
    };
    effective_time(row, at)
        .map(|t| t.to_offset(time::UtcOffset::UTC).format(&Rfc3339).map_err(AppError::internal))
        .transpose()
}

/// The xid of that commit ([`effective_xid`]), for the agent only.
fn effective_xid_of(row: &DatabaseRow, target: &Value) -> Option<String> {
    let at = target.get("time").and_then(Value::as_str).and_then(|t| OffsetDateTime::parse(t, &Rfc3339).ok())?;
    effective_xid(row, at)
}

/// Operation parameters of a restore: the target, the effective time and,
/// for the agent, the xid of that commit.
fn restore_params(mut params: Value, effective: Option<&str>, xid: Option<String>) -> Value {
    params = with_effective(params, effective);
    if let (Some(x), Some(map), true) = (xid, params.as_object_mut(), effective.is_some()) {
        map.insert("effective_xid".into(), json!(x));
    }
    params
}

fn with_effective(mut object: Value, effective: Option<&str>) -> Value {
    if let (Some(t), Some(map)) = (effective, object.as_object_mut()) {
        map.insert("effective_time".into(), json!(t));
    }
    object
}

fn ensure_idle(row: &DatabaseRow) -> AppResult<()> {
    if row.op.is_some() || matches!(row.status.as_str(), "restoring" | "moving") {
        return Err(AppError::database_busy());
    }
    if !matches!(row.status.as_str(), "ready" | "failed") {
        return Err(AppError::database_not_ready(format!("The database is {}.", row.status)));
    }
    Ok(())
}

pub async fn restore(
    state: &AppState,
    caller: &Caller,
    database_id: Uuid,
    req: RestoreRequest,
) -> AppResult<Outcome<Database>> {
    let (row, access) = database_access(state, caller, database_id).await?;
    let gate = authorize(&access, caller, &row, Need::Write)?;
    if req.confirm_name.as_deref() != Some(row.db_ref.as_str()) {
        return Err(AppError::unprocessable(ErrorCode::ConfirmationMismatch, "Type the database ref to confirm."));
    }
    crate::db::storage::require(state)?;
    ensure_idle(&row)?;
    let backups = repo::databases::backups(&state.db, row.id).await?;
    let target = restore_target(&row, &backups, req.target.as_ref())?;
    let audit = AuditCtx::from_caller(caller);
    if gate == Gate::Approval {
        let detail = format!("restore {} in place; writes after it are lost", describe_target(&target));
        let h = hold_for(&row, ApprovalAction::DatabaseRestore, detail, json!({ "target": target }))?;
        return Ok(Outcome::HeldForApproval(Box::new(hold(state, &audit, h).await?)));
    }
    let mut tx = state.db.begin().await?;
    let effects = restore_locked(&mut tx, &audit, row.id, &target, None).await?;
    effects.commit(state, tx).await?;
    Ok(Outcome::Applied(reload(state, row.id).await?))
}

/// Brings an archived database back (#44): its latest backup is restored
/// on a node of the architecture that wrote it, through the move path
/// (`reason: unarchive`). Nothing is lost, so no approval: developer+.
pub async fn unarchive(state: &AppState, caller: &Caller, database_id: Uuid) -> AppResult<Database> {
    let (row, access) = database_access(state, caller, database_id).await?;
    authorize(&access, caller, &row, Need::Write)?;
    crate::db::storage::require(state)?;
    let from_server = crate::db::storage::archived_here(state, row.id).await?;
    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    let row = repo::databases::lock_one(&mut tx, row.id).await?.ok_or_else(AppError::not_found)?;
    if row.status != "archived" || row.op.is_some() {
        return Err(AppError::conflict(ErrorCode::DatabaseBusy, "The database is not archived."));
    }
    // A Free project runs again: the account's active Free projects (prd.md "Cloud plans").
    if let (Some(workspace_id), Some(project_id)) = (row.workspace_id, row.project_id) {
        crate::platform::free::ensure_active_room(&mut tx, state, workspace_id, project_id).await?;
    }
    let params = json!({
        "reason": crate::db::controller::UNARCHIVE,
        "node_id": null,
        "force": true,
        "phase": "restoring",
        "from_server": from_server,
    });
    repo::databases::set_op(&mut *tx, row.id, "restoring", Some("move"), Some(&params)).await?;
    audit_db(&mut tx, &audit, &row, "database.restore_requested", json!({ "unarchive": true })).await?;
    repo::fleet::notify_scheduler(&mut tx).await?;
    Effects { kick: true, routes_changed: true, ..Effects::default() }.commit(state, tx).await?;
    reload(state, row.id).await
}

/// `POST /v1/databases/{id}/archive`: the owner pauses a project database (database.md
/// "Archive"): backed up, its instance removed, data kept; `unarchive` restores it. On
/// Free this frees one of the account's active projects. Needs backup storage.
pub async fn archive(state: &AppState, caller: &Caller, database_id: Uuid) -> AppResult<Database> {
    let (row, access) = database_access(state, caller, database_id).await?;
    authorize(&access, caller, &row, Need::Write)?;
    crate::db::storage::require(state)?;
    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    let row = repo::databases::lock_one(&mut tx, row.id).await?.ok_or_else(AppError::not_found)?;
    if row.kind != DatabaseKind::Project {
        return Err(AppError::conflict(ErrorCode::DatabaseBusy, "Only a project database can be archived."));
    }
    if row.status != "ready" || row.op.is_some() {
        return Err(AppError::conflict(ErrorCode::DatabaseBusy, "The database is busy or not ready."));
    }
    repo::databases::set_op(&mut *tx, row.id, "ready", Some("archive"), Some(&json!({ "phase": "backup" }))).await?;
    audit_db(&mut tx, &audit, &row, "database.archive_requested", json!({})).await?;
    repo::fleet::notify_scheduler(&mut tx).await?;
    Effects { kick: true, routes_changed: true, ..Effects::default() }.commit(state, tx).await?;
    reload(state, row.id).await
}

fn describe_target(target: &Value) -> String {
    match (target.get("time"), target.get("backup")) {
        (Some(t), _) => format!("to {}", t.as_str().unwrap_or_default()),
        (_, Some(b)) => format!("backup {}", b.as_str().unwrap_or_default()),
        _ => "latest".to_owned(),
    }
}

/// Restore into a new database (the default, YouTube P0 #30): a new preview
/// environment in the source's project gets a new database (new ref and
/// credentials) restored from the source's backups. The source is untouched.
pub async fn restore_new(
    state: &AppState,
    caller: &Caller,
    database_id: Uuid,
    req: RestoreNewRequest,
) -> AppResult<Outcome<Database>> {
    let (row, access) = database_access(state, caller, database_id).await?;
    let gate = authorize(&access, caller, &row, Need::Write)?;
    let Some(project_id) = row.project_id.filter(|_| row.kind == DatabaseKind::Project) else {
        let detail = match row.kind {
            DatabaseKind::Apps => "The Postgres of the apps is one per workspace: restore it in place.",
            _ => "A Workspace DB is one per workspace: restore it in place.",
        };
        return Err(AppError::conflict(ErrorCode::DatabaseExists, detail));
    };
    access.require_in_project(Action::EnvironmentWrite, project_id)?;
    ensure_enabled(state)?;
    crate::db::storage::require(state)?;
    let backups = repo::databases::backups(&state.db, row.id).await?;
    let target = restore_target(&row, &backups, req.target.as_ref())?;
    let tier = match req.tier.as_deref() {
        None | Some("free") => DatabaseTier::Free,
        // Not more than the source has.
        Some("paid") if row.tier == DatabaseTier::Paid => DatabaseTier::Paid,
        Some(_) => return Err(AppError::field("tier", "invalid_value")),
    };
    let id = Uuid::now_v7();
    let db_ref = new_db_ref()?;
    let environment_name = match req.environment_name {
        Some(name) if crate::validation::is_environment_name(&name) => name,
        Some(_) => return Err(AppError::field("environment_name", "invalid_format")),
        None => format!("restore-{}", &db_ref[..8]),
    };
    let new = json!({ "id": id, "ref": db_ref, "environment_name": environment_name, "tier": tier });
    let audit = AuditCtx::from_caller(caller);
    if gate == Gate::Approval {
        let detail = format!("restore {} into a new database in {environment_name}", describe_target(&target));
        let h = hold_for(&row, ApprovalAction::DatabaseRestore, detail, json!({ "target": target, "new": new }))?;
        return Ok(Outcome::HeldForApproval(Box::new(hold(state, &audit, h).await?)));
    }
    let mut tx = state.db.begin().await?;
    let effects = restore_new_locked(&mut tx, state, &audit, row.id, &target, &new, &audit.actor, None).await?;
    effects.commit(state, tx).await?;
    Ok(Outcome::Applied(reload(state, id).await?))
}

#[allow(clippy::too_many_arguments)]
async fn restore_new_locked(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    source_id: Uuid,
    target: &Value,
    new: &Value,
    requester: &Actor,
    approval_id: Option<Uuid>,
) -> AppResult<Effects> {
    let peek = repo::databases::get(&mut *conn, source_id).await?.ok_or_else(AppError::not_found)?;
    let (Some(workspace_id), Some(project_id)) = (peek.workspace_id, peek.project_id) else {
        return Err(AppError::not_found());
    };
    // The project first, as when an environment is created.
    repo::projects::lock(&mut *conn, project_id).await?.ok_or_else(AppError::not_found)?;
    let src = repo::databases::lock_one(conn, source_id).await?.ok_or_else(AppError::not_found)?;
    if src.status == "deleting" {
        return Err(AppError::not_found());
    }
    let field = |name: &str| new.get(name).and_then(Value::as_str).unwrap_or_default().to_owned();
    let id: Uuid = field("id").parse().map_err(AppError::internal)?;
    let db_ref = field("ref");
    let environment_name = field("environment_name");
    let tier = DatabaseTier::parse(&field("tier")).unwrap_or(DatabaseTier::Free);

    crate::service::previews::ensure_room(conn, state, project_id).await?;
    let env = match repo::environments::insert(
        &mut *conn,
        workspace_id,
        project_id,
        &environment_name,
        EnvironmentKind::Preview,
    )
    .await
    {
        Ok(env) => env,
        Err(err) if unique_violation(&err).is_some() => {
            return Err(AppError::conflict(ErrorCode::NameTaken, "An environment with this name already exists."));
        }
        Err(err) => return Err(err.into()),
    };
    repo::audit::insert(
        &mut *conn,
        &audit
            .event(Some(workspace_id), "environment.created")
            .resource(Resource::new("environment", env.id, &env.name))
            .project(project_id)
            .meta(json!({ "kind": env.kind, "restored_from": src.id })),
    )
    .await?;
    let created = on_environment_created(conn, state, workspace_id, project_id, env.id).await?;
    crate::service::enduser_auth::on_environment_created(conn, state, workspace_id, project_id, env.id).await?;
    let env = repo::environments::get_ref(&mut *conn, env.id).await?.ok_or_else(AppError::not_found)?;

    // The source's key: the new database reads the source's backups.
    let (key_id, blob) = repo::databases::backup_key(&mut *conn, src.id).await?.ok_or_else(AppError::not_found)?;
    let key = state.keyring.open(&key_id, &blob, Aad::DbBackupKey { database_id: src.id })?;
    let mut effects =
        insert_project_database(conn, state, audit, &env, id, &db_ref, requester, approval_id, tier, &key).await?;
    effects.merge(created);
    // After the database, which has its own variables then, as in every new preview.
    effects.merge(crate::service::addons::for_preview(conn, state, audit, project_id, env.id).await?);
    let effective = effective_of(&src, target)?;
    let params = restore_params(
        json!({ "target": target, "from": src.id }),
        effective.as_deref(),
        effective_xid_of(&src, target),
    );
    repo::databases::set_op(&mut *conn, id, "restoring", Some("restore"), Some(&params)).await?;
    let from =
        with_effective(json!({ "database_id": src.id, "ref": src.db_ref, "target": target }), effective.as_deref());
    repo::databases::set_restored_from(&mut *conn, id, &from).await?;
    repo::databases::set_app_as_owner(&mut *conn, id, src.app_as_owner).await?;
    let meta = json!({
        "target": target,
        "into": { "database_id": id, "ref": db_ref, "environment_id": env.id, "tier": tier },
        "approval_id": approval_id,
    });
    audit_db(conn, audit, &src, "database.restore_started", with_effective(meta, effective.as_deref())).await?;
    effects.kick = true;
    Ok(effects)
}

async fn restore_locked(
    conn: &mut PgConnection,
    audit: &AuditCtx,
    database_id: Uuid,
    target: &Value,
    approval_id: Option<Uuid>,
) -> AppResult<Effects> {
    let row = repo::databases::lock_one(conn, database_id).await?.ok_or_else(AppError::not_found)?;
    ensure_idle(&row)?;
    let effective = effective_of(&row, target)?;
    let params = restore_params(json!({ "target": target }), effective.as_deref(), effective_xid_of(&row, target));
    repo::databases::set_op(&mut *conn, row.id, "restoring", Some("restore"), Some(&params)).await?;
    let meta = with_effective(json!({ "target": target, "approval_id": approval_id }), effective.as_deref());
    audit_db(conn, audit, &row, "database.restore_started", meta).await?;
    repo::fleet::notify_scheduler(conn).await?;
    Ok(Effects { kick: true, routes_changed: true, ..Effects::default() })
}

fn parse_rotate_role(role: Option<&str>) -> AppResult<DbRole> {
    match role.map(DbRole::parse) {
        None => Err(AppError::field("role", "required")),
        Some(Some(role @ (DbRole::App | DbRole::Migration))) => Ok(role),
        Some(_) => Err(AppError::field("role", "invalid_value")),
    }
}

pub async fn rotate(
    state: &AppState,
    caller: &Caller,
    database_id: Uuid,
    req: RotateCredentialsRequest,
) -> AppResult<Outcome<()>> {
    let (row, access) = database_access(state, caller, database_id).await?;
    let gate = authorize(&access, caller, &row, Need::Write)?;
    not_for_apps(&row)?;
    let role = parse_rotate_role(req.role.as_deref())?;
    let immediately = req.immediately.unwrap_or(false);
    let audit = AuditCtx::from_caller(caller);
    if gate == Gate::Approval {
        let detail = if immediately {
            format!("rotate the {role} password and end the old one now")
        } else {
            format!("rotate the {role} password")
        };
        let params = json!({ "role": role, "immediately": immediately });
        let h = hold_for(&row, ApprovalAction::DatabaseCredentialsRotate, detail, params)?;
        return Ok(Outcome::HeldForApproval(Box::new(hold(state, &audit, h).await?)));
    }
    let mut tx = state.db.begin().await?;
    let effects = rotate_locked(&mut tx, state, &audit, row.id, role, immediately, None).await?;
    effects.commit(state, tx).await?;
    Ok(Outcome::Applied(()))
}

/// `POST /v1/databases/{id}/connection/reveal` (database.md "Revealing a
/// password"): one user's password and URL, to an admin+ person. Nothing
/// else answers a password; the audit event names the role, never the secret.
pub async fn reveal(
    state: &AppState,
    caller: &Caller,
    database_id: Uuid,
    req: RevealCredentialsRequest,
) -> AppResult<RevealedCredentials> {
    let Principal::Account(account) = &caller.principal else {
        // Agents connect through the managed variables, the tunnel or the console.
        return Err(AppError::forbidden());
    };
    let (row, access) = database_access(state, caller, database_id).await?;
    authorize(&access, caller, &row, Need::Admin)?;
    let role = match (req.role, req.project_id, row.kind) {
        (Some(role), None, _) => {
            if !crate::db::model::users(&row, &row.roles).contains_key(&role) {
                return Err(AppError::field("role", "not_found"));
            }
            role
        }
        (None, Some(project_id), DatabaseKind::Workspace) => {
            repo::databases::project_role(&state.db, row.id, project_id)
                .await?
                .ok_or_else(|| AppError::field("project_id", "not_found"))?
        }
        (None, Some(_), DatabaseKind::Project) => return Err(AppError::field("project_id", "workspace_database_only")),
        _ => return Err(AppError::field("role", "role_or_project_id")),
    };
    state.limits.reveal_account.check(&account.account_id)?;
    let project_id = row.user_projects.0.get(&role).map(|p| p.project_id);
    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    let password = role_password(&mut tx, state, row.id, &role).await?;
    // Written before the answer: no secret leaves without its audit event.
    audit_db(&mut tx, &audit, &row, "database.credentials_revealed", json!({ "role": role, "project_id": project_id }))
        .await?;
    tx.commit().await?;
    Ok(RevealedCredentials {
        user: format!("{role}.{}", row.db_ref),
        url: spec::connection_url(&role, &row.db_ref, &password),
        role,
        password,
        project_id,
    })
}

async fn rotate_locked(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    database_id: Uuid,
    role: DbRole,
    immediately: bool,
    approval_id: Option<Uuid>,
) -> AppResult<Effects> {
    let row = repo::databases::lock_one(conn, database_id).await?.ok_or_else(AppError::not_found)?;
    if row.status == "deleting" {
        return Err(AppError::not_found());
    }
    let minted = rotate_login(conn, state, row.id, role.as_str(), None, immediately, Asker::Caller)
        .await?
        .ok_or_else(rotation_in_progress)?;
    let mut restart = Vec::new();
    if let (DatabaseKind::Project, Some(env)) = (row.kind, row.environment_id) {
        let key = if role == DbRole::App { "DATABASE_URL" } else { "DATABASE_MIGRATION_URL" };
        let url = spec::connection_url(role.as_str(), &row.db_ref, &minted.password);
        write_managed(conn, state, env, key, &url).await?;
        let of_the_role = |part: &str| match role {
            DbRole::App => matches!(part, "password" | "url") || schema_of(part).is_some(),
            _ => part == "direct_url",
        };
        let mut names = row.names.0.clone();
        names.retain(|_, part| of_the_role(part));
        write_names(conn, state, env, &row, &names).await?;
        // The environment's services connect with the old value until they restart.
        restart.push(env);
    }
    wait_for(conn, row.id, role.as_str(), &restart).await?;
    let bumped = controller::respec(conn, state, row.id).await?;
    let meta = json!({ "role": role, "immediately": immediately, "approval_id": approval_id });
    audit_db(conn, audit, &row, "database.credentials_rotated", meta).await?;
    Ok(Effects { bumped, routes_changed: true, restart, ..Effects::default() })
}

fn parse_extension(name: &str) -> AppResult<Extension> {
    Extension::parse(name).ok_or_else(|| {
        AppError::unprocessable(
            ErrorCode::ExtensionNotAllowed,
            "Allowed extensions: vector, pg_stat_statements, pgcrypto, citext, pg_trgm.",
        )
    })
}

pub async fn add_extension(
    state: &AppState,
    caller: &Caller,
    database_id: Uuid,
    name: &str,
) -> AppResult<Outcome<ExtensionView>> {
    let (row, access) = database_access(state, caller, database_id).await?;
    let gate = authorize(&access, caller, &row, Need::Write)?;
    not_for_apps(&row)?;
    let ext = parse_extension(name)?;
    let installed = ExtensionView { name: ext.as_str(), installed: true, version: None };
    if row.extensions.iter().any(|e| e == ext.as_str()) {
        return Ok(Outcome::Applied(installed));
    }
    let audit = AuditCtx::from_caller(caller);
    if gate == Gate::Approval {
        let h = hold_for(&row, ApprovalAction::DatabaseExtensionAdd, format!("install {ext}"), json!({ "name": ext }))?;
        return Ok(Outcome::HeldForApproval(Box::new(hold(state, &audit, h).await?)));
    }
    let mut tx = state.db.begin().await?;
    let effects = extension_add_locked(&mut tx, state, &audit, row.id, ext, None).await?;
    effects.commit(state, tx).await?;
    Ok(Outcome::Applied(installed))
}

async fn extension_add_locked(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    database_id: Uuid,
    ext: Extension,
    approval_id: Option<Uuid>,
) -> AppResult<Effects> {
    let row = repo::databases::lock_one(conn, database_id).await?.ok_or_else(AppError::not_found)?;
    if row.status == "deleting" {
        return Err(AppError::not_found());
    }
    if row.extensions.iter().any(|e| e == ext.as_str()) {
        return Ok(Effects::default());
    }
    if repo::databases::open_operation(&mut *conn, row.id, "postgres.extension_drop").await? {
        return Err(AppError::conflict(ErrorCode::DatabaseBusy, "An extension is being dropped; try again shortly."));
    }
    let mut list = row.extensions.clone();
    list.push(ext.as_str().to_owned());
    repo::databases::set_extensions(&mut *conn, row.id, &list).await?;
    let bumped = controller::respec(conn, state, row.id).await?;
    audit_db(conn, audit, &row, "database.extension_added", json!({ "extension": ext, "approval_id": approval_id }))
        .await?;
    Ok(Effects { bumped, ..Effects::default() })
}

pub async fn remove_extension(
    state: &AppState,
    caller: &Caller,
    database_id: Uuid,
    name: &str,
) -> AppResult<Outcome<()>> {
    let (row, access) = database_access(state, caller, database_id).await?;
    let gate = authorize(&access, caller, &row, Need::Write)?;
    not_for_apps(&row)?;
    let ext = parse_extension(name)?;
    if !row.extensions.iter().any(|e| e == ext.as_str()) {
        return Err(AppError::conflict(ErrorCode::Conflict, "This extension is not installed."));
    }
    ensure_serving(&row)?;
    if console::extension_in_use(state, &row.db_ref, ext).await? {
        return Err(AppError::conflict(
            ErrorCode::ExtensionInUse,
            "Objects in the database depend on this extension; drop them first.",
        ));
    }
    let audit = AuditCtx::from_caller(caller);
    if gate == Gate::Approval {
        let h = hold_for(&row, ApprovalAction::DatabaseExtensionRemove, format!("drop {ext}"), json!({ "name": ext }))?;
        return Ok(Outcome::HeldForApproval(Box::new(hold(state, &audit, h).await?)));
    }
    let mut tx = state.db.begin().await?;
    let effects = extension_remove_locked(&mut tx, state, &audit, row.id, ext, None).await?;
    effects.commit(state, tx).await?;
    Ok(Outcome::Applied(()))
}

/// Takes the extension out of the spec (so it is not reinstalled) and asks
/// the agent to drop it; if the drop fails the controller puts it back.
async fn extension_remove_locked(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    database_id: Uuid,
    ext: Extension,
    approval_id: Option<Uuid>,
) -> AppResult<Effects> {
    let row = repo::databases::lock_one(conn, database_id).await?.ok_or_else(AppError::not_found)?;
    if !row.extensions.iter().any(|e| e == ext.as_str()) {
        return Ok(Effects::default());
    }
    ensure_serving(&row)?;
    let (Some(instance_id), Some(node_id)) = (row.instance_id, row.inst_node_id) else {
        return Err(AppError::database_not_ready("The database has no running instance."));
    };
    let list: Vec<String> = row.extensions.iter().filter(|e| *e != ext.as_str()).cloned().collect();
    repo::databases::set_extensions(&mut *conn, row.id, &list).await?;
    let mut bumped = controller::respec(conn, state, row.id).await?;
    repo::fleet::lock_nodes(conn, &[node_id]).await?;
    let queued = repo::databases::insert_operation(
        conn,
        node_id,
        Some(row.id),
        None,
        "postgres.extension_drop",
        &json!({ "instance_id": instance_id, "name": ext }),
        &audit.actor,
        600,
    )
    .await?;
    if !queued {
        return Err(AppError::conflict(ErrorCode::DatabaseBusy, "An extension is already being dropped."));
    }
    bumped.extend(repo::fleet::bump_generations(conn, &[node_id], false).await?);
    audit_db(conn, audit, &row, "database.extension_removed", json!({ "extension": ext, "approval_id": approval_id }))
        .await?;
    Ok(Effects { bumped, ..Effects::default() })
}

// ------------------------------------------------------------------ console

fn query_params(req: &QueryRequest) -> AppResult<(String, bool, u32, u32)> {
    let mut v = Validator::new();
    let sql = req.sql.clone().unwrap_or_default();
    if sql.trim().is_empty() {
        v.error("sql", "required");
    } else if sql.len() > SQL_MAX_BYTES {
        v.error("sql", "too_long");
    } else if sql.contains('\0') {
        v.error("sql", "invalid_format");
    }
    let max_rows = req.max_rows.unwrap_or(500);
    if !(1..=5000).contains(&max_rows) {
        v.error("max_rows", "out_of_range");
    }
    let timeout_ms = req.timeout_ms.unwrap_or(10_000);
    if !(100..=60_000).contains(&timeout_ms) {
        v.error("timeout_ms", "out_of_range");
    }
    v.finish()?;
    Ok((
        sql,
        req.read_only.unwrap_or(true),
        u32::try_from(max_rows).unwrap_or(500),
        u32::try_from(timeout_ms).unwrap_or(10_000),
    ))
}

pub async fn query(
    state: &AppState,
    caller: &Caller,
    database_id: Uuid,
    approval_id: Option<Uuid>,
    req: QueryRequest,
    place: &Place,
) -> AppResult<Outcome<JsonText>> {
    let (row, access) = database_access(state, caller, database_id).await?;
    let (sql, read_only, max_rows, timeout_ms) = query_params(&req)?;
    let gate = authorize(&access, caller, &row, if read_only { Need::Connect } else { Need::Write })?;
    not_for_apps(&row)?;
    let audit = AuditCtx::from_caller(caller);
    if gate == Gate::Approval {
        let print = fingerprint(&[
            b"database.query",
            sql.as_bytes(),
            &[u8::from(read_only)],
            &max_rows.to_be_bytes(),
            &timeout_ms.to_be_bytes(),
        ]);
        match approval_id {
            Some(id) => consume(state, caller, id, ApprovalAction::DatabaseQuery, row.id, &print).await?,
            None => {
                let whole = json!({ "sql": sql });
                let mut h = hold_for(&row, ApprovalAction::DatabaseQuery, sql, whole)?;
                h.fingerprint = Some(print);
                state.limits.held_queries_workspace.check(&h.workspace_id)?;
                return Ok(Outcome::HeldForApproval(Box::new(hold(state, &audit, h).await?)));
            }
        }
    }
    ensure_serving(&row)?;
    let production = row.is_production() || row.kind == DatabaseKind::Workspace;
    let result = console::query(
        state,
        &console::QueryRequest { db_ref: &row.db_ref, sql: &sql, read_only, max_rows, timeout_ms, place },
    )
    .await;
    if production || !read_only {
        let (ok, sqlstate) = match &result {
            Ok(_) => (true, None),
            Err(err) => (false, Some(err.code().as_str())),
        };
        let mut meta =
            json!({ "read_only": read_only, "succeeded": ok, "error": sqlstate, "approval_id": approval_id });
        if production {
            meta["statement"] = json!(crate::text::beginning(&sql, AUDIT_SQL_CHARS));
        }
        // After the query: queued, so the answer never waits for a pool
        // connection once the statement has run.
        crate::audit_queue::record(state, &db_event(&audit, &row, "database.query", meta)).await?;
    }
    Ok(Outcome::Applied(result?))
}

// ------------------------------------------------------------------ migrations

/// `GET /v1/databases/{id}/migrations`: what `_platform.migrations` records,
/// with the deployment that applied each file (when one did).
pub async fn migrations_list(state: &AppState, caller: &Caller, database_id: Uuid) -> AppResult<Vec<AppliedMigration>> {
    let (row, access) = database_access(state, caller, database_id).await?;
    authorize(&access, caller, &row, Need::Read)?;
    not_for_apps(&row)?;
    ensure_serving(&row)?;
    let applied = user_migrations::applied(state, &row.db_ref).await?;
    let by: std::collections::HashMap<String, Option<Uuid>> =
        repo::migrations::applied_by(&state.db, row.id).await?.into_iter().collect();
    Ok(applied
        .into_iter()
        .map(|a| AppliedMigration {
            deployment_id: by.get(&a.name).copied().flatten(),
            name: a.name,
            sha256: a.sha256,
            applied_at: a.applied_at,
        })
        .collect())
}

fn migration_files(req: MigrationFilesRequest) -> AppResult<Vec<user_migrations::File>> {
    let Some(files) = req.files else { return Err(AppError::field("files", "required")) };
    let raw: Vec<(Option<String>, Option<String>)> = files.into_iter().map(|f| (f.name, f.sql)).collect();
    let mut errors = Vec::new();
    let files = user_migrations::validate(&raw, "files", &mut errors);
    if errors.is_empty() { Ok(files) } else { Err(AppError::validation(errors)) }
}

/// `POST /v1/databases/{id}/migrations/plan`: changes nothing.
pub async fn migrations_plan(
    state: &AppState,
    caller: &Caller,
    database_id: Uuid,
    req: MigrationFilesRequest,
) -> AppResult<MigrationPlan> {
    let (row, access) = database_access(state, caller, database_id).await?;
    authorize(&access, caller, &row, Need::Connect)?;
    not_for_apps(&row)?;
    let files = migration_files(req)?;
    ensure_serving(&row)?;
    let applied = user_migrations::applied(state, &row.db_ref).await?;
    user_migrations::plan(row.id, &files, &applied).await.map_err(user_migrations::Changed::into_error)
}

/// `POST /v1/databases/{id}/migrations`: applies the pending files. On
/// production a token is always held for approval, and so is anyone whose
/// files are destructive; the request is then repeated with `X-Approval-Id`.
pub async fn migrations_apply(
    state: &AppState,
    caller: &Caller,
    database_id: Uuid,
    approval_id: Option<Uuid>,
    req: MigrationFilesRequest,
) -> AppResult<Outcome<MigrationResult>> {
    let (row, access) = database_access(state, caller, database_id).await?;
    let gate = authorize(&access, caller, &row, Need::Write)?;
    not_for_apps(&row)?;
    let files = migration_files(req)?;
    ensure_serving(&row)?;
    let audit = AuditCtx::from_caller(caller);
    let applied = user_migrations::applied(state, &row.db_ref).await?;
    let plan = user_migrations::plan(row.id, &files, &applied).await.map_err(user_migrations::Changed::into_error)?;
    if gate == Gate::Approval || (plan.destructive && row.is_production()) {
        let mut parts: Vec<Vec<u8>> = vec![b"database.migration".to_vec()];
        for file in &files {
            parts.push(file.name.as_bytes().to_vec());
            parts.push(file.sha256().into_bytes());
        }
        let borrowed: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        let print = fingerprint(&borrowed);
        match approval_id {
            Some(id) => consume(state, caller, id, ApprovalAction::DatabaseMigration, row.id, &print).await?,
            None => {
                let names: Vec<String> = plan
                    .pending
                    .iter()
                    .map(|p| if p.destructive { format!("{} (destructive)", p.name) } else { p.name.clone() })
                    .collect();
                let detail = if names.is_empty() {
                    "No pending migrations".to_owned()
                } else {
                    let lost = plan.pending.iter().filter(|p| p.destructive).count();
                    let lost = if lost > 0 { format!(", {lost} destructive") } else { String::new() };
                    format!("Apply {} migration(s){lost}: {}", names.len(), names.join(", "))
                };
                let mut h = hold_for(&row, ApprovalAction::DatabaseMigration, detail, json!({}))?;
                h.fingerprint = Some(print);
                return Ok(Outcome::HeldForApproval(Box::new(hold(state, &audit, h).await?)));
            }
        }
    }
    // Detached: a client that goes away does not leave a file half-decided
    // (each file is one transaction either way).
    let task = {
        let (state, db_ref, id) = (state.clone(), row.db_ref.clone(), row.id);
        tokio::spawn(async move { user_migrations::apply(&state, &db_ref, id, &files).await })
    };
    let outcome = task.await.map_err(AppError::internal)?;
    repo::migrations::record_applied(&state.db, row.id, &outcome.applied, None).await?;
    if !outcome.applied.is_empty() || outcome.failure.is_some() {
        let meta = json!({
            "applied": outcome.applied,
            "succeeded": outcome.failure.is_none(),
            "error": outcome.failure.as_ref().map(user_migrations::Failure::audit_detail),
            "approval_id": approval_id,
        });
        let mut conn = state.db.acquire().await?;
        audit_db(&mut conn, &audit, &row, "database.migrations_applied", meta).await?;
        conn.done();
    }
    match outcome.failure {
        Some(failure) => Err(failure.into_error()),
        None => Ok(Outcome::Applied(MigrationResult { applied: outcome.applied })),
    }
}

// ------------------------------------------------------------------ sessions

pub async fn list_sessions(state: &AppState, caller: &Caller, database_id: Uuid) -> AppResult<Vec<DbSession>> {
    let (row, access) = database_access(state, caller, database_id).await?;
    authorize(&access, caller, &row, Need::Read)?;
    let rows = repo::databases::list_sessions(&state.db, row.id).await?;
    Ok(rows.into_iter().map(|s| DbSession::from_row(s, &row.db_ref)).collect())
}

pub async fn create_session(
    state: &AppState,
    caller: &Caller,
    database_id: Uuid,
    approval_id: Option<Uuid>,
    req: CreateDbSessionRequest,
) -> AppResult<Outcome<DbSessionCreated>> {
    let (row, access) = database_access(state, caller, database_id).await?;
    let mut v = Validator::new();
    let role = match req.role.as_deref().map(DbRole::parse) {
        None => {
            v.error("role", "required");
            DbRole::Readonly
        }
        Some(None) => {
            v.error("role", "invalid_value");
            DbRole::Readonly
        }
        Some(Some(role)) => role,
    };
    let ttl = req.ttl_s.unwrap_or(SESSION_TTL_DEFAULT);
    if !(60..=28_800).contains(&ttl) {
        v.error("ttl_s", "out_of_range");
    }
    v.finish()?;
    let ttl = i32::try_from(ttl).unwrap_or(3600);
    let need = if role == DbRole::Readonly { Need::Connect } else { Need::Write };
    let gate = authorize(&access, caller, &row, need)?;
    not_for_apps(&row)?;
    let audit = AuditCtx::from_caller(caller);
    if gate == Gate::Approval {
        let print = fingerprint(&[b"database.session", role.as_str().as_bytes(), &ttl.to_be_bytes()]);
        match approval_id {
            Some(id) => consume(state, caller, id, ApprovalAction::DatabaseSession, row.id, &print).await?,
            None => {
                let minutes = ttl / 60;
                let detail = format!("{role} login for {minutes} min");
                let mut h =
                    hold_for(&row, ApprovalAction::DatabaseSession, detail, json!({ "role": role, "ttl_s": ttl }))?;
                h.fingerprint = Some(print);
                return Ok(Outcome::HeldForApproval(Box::new(hold(state, &audit, h).await?)));
            }
        }
    }
    let cred = scram::new_credential()?;
    let login = new_db_login()?;
    let mut tx = state.db.begin().await?;
    let locked = repo::databases::lock_one(&mut tx, row.id).await?.ok_or_else(AppError::not_found)?;
    if locked.status == "deleting" {
        return Err(AppError::not_found());
    }
    let session = repo::databases::insert_session(
        &mut *tx,
        &repo::databases::NewSession {
            id: Uuid::now_v7(),
            database_id: row.id,
            login: &login,
            role: role.as_str(),
            keys: &cred.keys,
            created_by: &audit.actor,
            ttl_s: ttl,
        },
    )
    .await?;
    audit_db(
        &mut tx,
        &audit,
        &row,
        "database.session_created",
        json!({ "session_id": session.id, "login": login, "role": role, "ttl_s": ttl, "approval_id": approval_id }),
    )
    .await?;
    Effects { routes_changed: true, ..Effects::default() }.commit(state, tx).await?;
    Ok(Outcome::Applied(DbSessionCreated {
        session: DbSession::from_row(session, &row.db_ref),
        password: cred.password,
    }))
}

/// Creators may always revoke their own logins; others need the rights
/// to create that kind of login (no approval: tokens get `403`).
pub async fn revoke_session(state: &AppState, caller: &Caller, database_id: Uuid, session_id: Uuid) -> AppResult<()> {
    let (row, access) = database_access(state, caller, database_id).await?;
    let session = repo::databases::get_session(&state.db, row.id, session_id).await?.ok_or_else(AppError::not_found)?;
    let actor = caller.actor();
    let own = actor.kind.as_str() == session.created_by_type && actor.id.is_some() && actor.id == session.created_by_id;
    if !own {
        let need = if session.role == "readonly" { Need::Connect } else { Need::Write };
        if authorize(&access, caller, &row, need)? == Gate::Approval {
            return Err(AppError::forbidden());
        }
    }
    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    repo::databases::lock_one(&mut tx, row.id).await?.ok_or_else(AppError::not_found)?;
    let session =
        repo::databases::delete_session(&mut *tx, row.id, session_id).await?.ok_or_else(AppError::not_found)?;
    audit_db(
        &mut tx,
        &audit,
        &row,
        "database.session_revoked",
        json!({ "session_id": session.id, "login": session.login, "role": session.role }),
    )
    .await?;
    Effects { routes_changed: true, ..Effects::default() }.commit(state, tx).await?;
    Ok(())
}

/// Tunnel admission: the caller may connect and the database is serving.
pub async fn tunnel_target(state: &AppState, caller: &Caller, database_id: Uuid) -> AppResult<DatabaseRow> {
    let (row, access) = database_access(state, caller, database_id).await?;
    authorize(&access, caller, &row, Need::Connect)?;
    not_for_apps(&row)?;
    ensure_serving(&row)?;
    Ok(row)
}

// ------------------------------------------------------------------ approvals

/// Applies an approved database action inside the approve transaction.
/// Retry-gated actions (`database.session`, `database.query`) run nothing.
pub async fn apply_approved(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    locked: &Locked,
    requester: &Actor,
) -> AppResult<(Value, Effects)> {
    if locked.action.is_retry_gated() {
        return Ok((json!({ "retry_with": "X-Approval-Id" }), Effects::default()));
    }
    let params = locked.params.clone().unwrap_or(Value::Null);
    let approval = Some(locked.id);
    let database_id = locked.database_id.ok_or_else(|| AppError::internal("database approval without database"))?;
    let effects = match locked.action {
        ApprovalAction::DatabaseCreate => {
            ensure_enabled(state)?;
            let env = repo::environments::get_ref(&mut *conn, locked.environment()?)
                .await?
                .ok_or_else(AppError::not_found)?;
            if repo::databases::live_count(&mut *conn, None, None, Some(env.id)).await? > 0 {
                return Err(database_exists());
            }
            let db_ref = params.get("ref").and_then(Value::as_str).map(str::to_owned).unwrap_or(new_db_ref()?);
            create_project_database(conn, state, audit, &env, database_id, &db_ref, requester, approval).await?
        }
        ApprovalAction::DatabaseBackup => backup_locked(conn, audit, database_id, approval).await?,
        ApprovalAction::DatabaseRestore => {
            let row = repo::databases::get(&mut *conn, database_id).await?.ok_or_else(AppError::not_found)?;
            let backups = repo::databases::backups(&mut *conn, database_id).await?;
            let target = restore_target(&row, &backups, params.get("target"))?;
            match params.get("new") {
                Some(new) => {
                    ensure_enabled(state)?;
                    restore_new_locked(conn, state, audit, database_id, &target, new, requester, approval).await?
                }
                None => restore_locked(conn, audit, database_id, &target, approval).await?,
            }
        }
        ApprovalAction::DatabaseCredentialsRotate => {
            let role = parse_rotate_role(params.get("role").and_then(Value::as_str))?;
            let immediately = params.get("immediately").and_then(Value::as_bool).unwrap_or(false);
            rotate_locked(conn, state, audit, database_id, role, immediately, approval).await?
        }
        ApprovalAction::DatabaseExtensionAdd => {
            let ext = parse_extension(params.get("name").and_then(Value::as_str).unwrap_or_default())?;
            extension_add_locked(conn, state, audit, database_id, ext, approval).await?
        }
        ApprovalAction::DatabaseExtensionRemove => {
            let ext = parse_extension(params.get("name").and_then(Value::as_str).unwrap_or_default())?;
            extension_remove_locked(conn, state, audit, database_id, ext, approval).await?
        }
        _ => return Err(AppError::internal("not a database approval")),
    };
    Ok((json!({ "applied": true }), effects))
}

// ------------------------------------------------------------------ Workspace DB

pub async fn workspace_database(state: &AppState, caller: &Caller, workspace_id: Uuid) -> AppResult<Database> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::WorkspaceDatabaseRead)?;
    let row = repo::databases::workspace_database(&state.db, workspace_id).await?.ok_or_else(AppError::not_found)?;
    Ok(present(&row, &state.config))
}

pub async fn create_workspace_database(state: &AppState, caller: &Caller, workspace_id: Uuid) -> AppResult<Database> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::WorkspaceDatabaseAdmin)?;
    ensure_enabled(state)?;
    crate::platform::prepaid::require_not_deleting(&state.db, workspace_id).await?;
    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    repo::workspaces::lock(&mut tx, workspace_id).await?.ok_or_else(AppError::not_found)?;
    if repo::databases::lock_workspace_database(&mut tx, workspace_id).await?.is_some() {
        return Err(AppError::conflict(ErrorCode::DatabaseExists, "This workspace already has a Workspace DB."));
    }
    let id = create_workspace_database_locked(&mut tx, state, &audit, workspace_id).await?;
    Effects { kick: true, routes_changed: true, ..Effects::default() }.commit(state, tx).await?;
    reload(state, id).await
}

/// Creates the Workspace DB inside the caller's transaction (the workspace
/// row is locked and has no Workspace DB). Also used when end-user sign-in
/// is enabled for a workspace without one (auth.md "Where things are stored").
pub(crate) async fn create_workspace_database_locked(
    tx: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    workspace_id: Uuid,
) -> AppResult<Uuid> {
    let id = insert_of_workspace(tx, state, workspace_id, DatabaseKind::Workspace, &audit.actor).await?;
    let projects = repo::databases::workspace_projects(&mut *tx, workspace_id).await?;
    let created = repo::databases::get(&mut *tx, id).await?.ok_or_else(AppError::not_found)?;
    for project_id in projects {
        add_project_role(tx, state, audit, &created, project_id).await?;
        for preview in [false, true] {
            for env in repo::databases::project_environments_of(&mut *tx, project_id, preview).await? {
                count_if_told(tx, &state.keyring, project_id, env, &["WORKSPACE_DATABASE_URL"]).await?;
            }
        }
    }
    created_of_workspace(tx, audit, id).await?;
    Ok(id)
}

/// The Postgres for the apps of a workspace that has none (`service::app_databases`, which made
/// sure of that). Only they have a login there.
pub(crate) async fn create_for_apps(conn: &mut PgConnection, state: &AppState, workspace_id: Uuid) -> AppResult<Uuid> {
    let audit = AuditCtx::system();
    let id = insert_of_workspace(conn, state, workspace_id, DatabaseKind::Apps, &audit.actor).await?;
    created_of_workspace(conn, &audit, id).await?;
    Ok(id)
}

async fn created_of_workspace(conn: &mut PgConnection, audit: &AuditCtx, id: Uuid) -> AppResult<()> {
    let row = repo::databases::get(&mut *conn, id).await?.ok_or_else(AppError::not_found)?;
    audit_db(conn, audit, &row, "database.created", json!({ "tier": row.tier })).await?;
    repo::fleet::notify_scheduler(conn).await?;
    Ok(())
}

/// The row of a database that belongs to the workspace and to no project, as its plan allows it,
/// and the credentials of the roles that every database has.
async fn insert_of_workspace(
    tx: &mut PgConnection,
    state: &AppState,
    workspace_id: Uuid,
    kind: DatabaseKind,
    created_by: &Actor,
) -> AppResult<Uuid> {
    ensure_enabled(state)?;
    let tiers = &state.config.databases;
    let image = tiers.postgres_image.clone().ok_or_else(not_configured)?;
    let id = Uuid::now_v7();
    let db_ref = new_db_ref()?;
    let backup_key = state.keyring.seal(&random_array::<32>()?, Aad::DbBackupKey { database_id: id })?;
    // With platform billing the workspace's plan decides (database.md "Plan limits").
    let limits = crate::platform::limits::of(state, &mut *tx, workspace_id).await?;
    let tier = limits.as_ref().map_or(DatabaseTier::Free, |l| l.database_tier());
    // A new Free database waits while the free tier is full (prd.md "Cloud plans").
    if limits.is_some() && tier == DatabaseTier::Free {
        crate::platform::free::ensure_capacity(&mut *tx, state, crate::domain::Pool::DbFree).await?;
    }
    let mut sizing = match tier {
        DatabaseTier::Free => tiers.free,
        DatabaseTier::Paid => tiers.paid,
    };
    let size = limits.as_ref().map(|l| crate::compute::sizes::catalog().default_for(&l.plan));
    if let Some(size) = size {
        sizing.cpu_millis = i64::from(size.cpu_millis);
        sizing.memory_bytes = size.memory_bytes;
    }
    repo::databases::insert(
        &mut *tx,
        &NewDatabase {
            id,
            db_ref: &db_ref,
            kind,
            workspace_id,
            project_id: None,
            environment_id: None,
            tier,
            image: &image,
            cpu_millis: sizing.cpu_millis,
            memory_bytes: sizing.memory_bytes,
            quota_bytes: sizing.quota_bytes,
            sleep_after_s: sizing.sleep_after_s,
            backup_key: &backup_key,
            created_by,
        },
    )
    .await
    .map_err(|err| {
        if unique_violation(&err).is_some() {
            AppError::conflict(ErrorCode::DatabaseExists, "This workspace already has a Workspace DB.")
        } else {
            err.into()
        }
    })?;
    if let Some(size) = size {
        repo::databases::set_plan_fields(&mut *tx, id, Some(&size.name), None).await?;
    }
    for role in DbRole::ALL {
        store_credential(tx, id, role.as_str(), None, &mint(state, id, role.as_str())?).await?;
    }
    Ok(id)
}

/// Mints the `platform` role's credentials of a Workspace DB when it has
/// none (auth.md "Workspace DB changes"). The role itself is created in the
/// database by the system migration `auth_0001_platform_role`.
pub async fn ensure_platform_credential(
    conn: &mut PgConnection,
    state: &AppState,
    database_id: Uuid,
) -> AppResult<bool> {
    let role = spec::PLATFORM_ROLE;
    if repo::databases::credential_password(&mut *conn, database_id, role).await?.is_some() {
        return Ok(false);
    }
    store_credential(conn, database_id, role, None, &mint(state, database_id, role)?).await?;
    Ok(true)
}

/// Creates a project's role in the Workspace DB and writes `WORKSPACE_DATABASE_URL` into each of
/// its environments: previews get their own login when the database's nodes know it.
async fn add_project_role(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    db: &DatabaseRow,
    project_id: Uuid,
) -> AppResult<()> {
    let (database_id, db_ref) = (db.id, db.db_ref.as_str());
    let role = new_project_role()?;
    let minted = mint(state, database_id, &role)?;
    store_credential(conn, database_id, &role, Some(project_id), &minted).await?;
    let url = spec::connection_url(&role, db_ref, &minted.password);
    let previews = repo::databases::project_environments_of(&mut *conn, project_id, true).await?;
    let own_login = !previews.is_empty() && repo::databases::preview_logins_ready(&mut *conn, database_id).await?;
    for env in repo::databases::project_environments_of(&mut *conn, project_id, false).await? {
        write_managed(conn, state, env, "WORKSPACE_DATABASE_URL", &url).await?;
    }
    if own_login {
        write_preview_login(conn, state, audit, db, project_id, &role, "first_preview", false, Asker::Maintenance)
            .await?;
    } else {
        for env in previews {
            write_managed(conn, state, env, "WORKSPACE_DATABASE_URL", &url).await?;
        }
    }
    Ok(())
}

/// Hook (inside the project-create transaction): a role in the Workspace DB.
pub async fn on_project_created(
    conn: &mut PgConnection,
    state: &AppState,
    workspace_id: Uuid,
    project_id: Uuid,
) -> AppResult<Effects> {
    let Some(database_id) = repo::databases::lock_workspace_database(conn, workspace_id).await? else {
        return Ok(Effects::default());
    };
    let row = repo::databases::get(&mut *conn, database_id).await?.ok_or_else(AppError::not_found)?;
    add_project_role(conn, state, &AuditCtx::system(), &row, project_id).await?;
    let bumped = controller::respec(conn, state, database_id).await?;
    Ok(Effects { bumped, routes_changed: true, ..Effects::default() })
}

/// Hook (inside the environment-create transaction): the project's `WORKSPACE_DATABASE_URL`.
/// Production gets the project's role; a preview its preview login (database.md "Previews have a
/// Workspace DB login of their own"), made the first time and renewed when it is due.
pub async fn on_environment_created(
    conn: &mut PgConnection,
    state: &AppState,
    workspace_id: Uuid,
    project_id: Uuid,
    environment_id: Uuid,
) -> AppResult<Effects> {
    let Some(database_id) = repo::databases::lock_workspace_database(conn, workspace_id).await? else {
        return Ok(Effects::default());
    };
    let row = repo::databases::get(&mut *conn, database_id).await?.ok_or_else(AppError::not_found)?;
    let Some(role) = repo::databases::project_role(&mut *conn, database_id, project_id).await? else {
        return Ok(Effects::default());
    };
    let kind = repo::environments::get_ref(&mut *conn, environment_id).await?.map(|e| e.kind);
    // Until the node's agent knows the preview login, previews read with the project's role as
    // before; maintenance moves them over once it does ([`preview_logins_tick`]).
    if kind == Some(EnvironmentKind::Preview) && repo::databases::preview_logins_ready(&mut *conn, database_id).await? {
        if let Some((preview, set_at)) = repo::databases::preview_login(&mut *conn, database_id, project_id).await?
            && !preview_password_due(set_at)
        {
            let password = role_password(conn, state, database_id, &preview).await?;
            let url = spec::connection_url(&preview, &row.db_ref, &password);
            write_managed(conn, state, environment_id, "WORKSPACE_DATABASE_URL", &url).await?;
            return Ok(Effects::default());
        }
        let cause = if repo::databases::preview_login(&mut *conn, database_id, project_id).await?.is_none() {
            "first_preview"
        } else {
            "due"
        };
        let audit = AuditCtx::system();
        let created = Some(environment_id);
        return set_preview_login(
            conn,
            state,
            &audit,
            &row,
            project_id,
            &role,
            created,
            cause,
            false,
            Asker::Maintenance,
        )
        .await;
    }
    let password = role_password(conn, state, database_id, &role).await?;
    let url = spec::connection_url(&role, &row.db_ref, &password);
    write_managed(conn, state, environment_id, "WORKSPACE_DATABASE_URL", &url).await?;
    Ok(Effects::default())
}

// ------------------------------------------------------------------ preview logins

/// The preview login's password is renewed after this many days, at the next preview deploy.
const PREVIEW_PASSWORD_DAYS: i64 = 30;

fn preview_password_due(set_at: OffsetDateTime) -> bool {
    OffsetDateTime::now_utc() - set_at > time::Duration::days(PREVIEW_PASSWORD_DAYS)
}

/// A new password for the project's preview login (made if missing), written into each of the
/// project's previews, which restart. Production's login stays as it is, except the first time
/// for a project that already had previews: they held production's password until now, so it
/// gets a new one too, and production restarts with it.
#[allow(clippy::too_many_arguments)]
async fn set_preview_login(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    db: &DatabaseRow,
    project_id: Uuid,
    project_role: &str,
    created: Option<Uuid>,
    cause: &'static str,
    immediately: bool,
    asker: Asker,
) -> AppResult<Effects> {
    let first = repo::databases::preview_login(&mut *conn, db.id, project_id).await?.is_none();
    let Some(previews) =
        write_preview_login(conn, state, audit, db, project_id, project_role, cause, immediately, asker).await?
    else {
        // A rotation in progress: a new preview gets the current password, the others keep theirs.
        if let Some(env) = created {
            let role = format!("{project_role}{}", spec::PREVIEW_SUFFIX);
            let password = role_password(conn, state, db.id, &role).await?;
            let url = spec::connection_url(&role, &db.db_ref, &password);
            write_managed(conn, state, env, "WORKSPACE_DATABASE_URL", &url).await?;
        }
        return Ok(Effects::default());
    };
    let mut restart = previews.clone();
    // Previews older than this one (`created`) held the project's password until now. Its old
    // password ends when production and those previews have restarted (once: the first time).
    if first && previews.iter().any(|env| Some(*env) != created) {
        // Only an earlier rotation of this kind leaves a previous on the project's role: then
        // the previews must not keep production's password either, so it ends now.
        let minted =
            match rotate_login(conn, state, db.id, project_role, Some(project_id), false, Asker::Maintenance).await? {
                Some(minted) => minted,
                None => rotate_login(conn, state, db.id, project_role, Some(project_id), true, Asker::Maintenance)
                    .await?
                    .ok_or_else(|| AppError::internal("an immediate rotation was skipped"))?,
            };
        let url = spec::connection_url(project_role, &db.db_ref, &minted.password);
        let production = repo::databases::project_environments_of(&mut *conn, project_id, false).await?;
        for env in &production {
            write_managed(conn, state, *env, "WORKSPACE_DATABASE_URL", &url).await?;
            restart.push(*env);
        }
        let waits: Vec<Uuid> = production.iter().chain(previews.iter()).copied().collect();
        wait_for(conn, db.id, project_role, &waits).await?;
        audit_rotated(conn, audit, db, project_id, "project", "previews_held_its_password").await?;
    }
    let bumped = controller::respec(conn, state, db.id).await?;
    Ok(Effects { bumped, routes_changed: true, restart, ..Effects::default() })
}

/// Rotates the project's preview login (made if missing) and writes the new password into each
/// of the project's previews, which it returns; `None` when maintenance skips a rotation in
/// progress. Audited as `database.credentials_rotated` (`role: preview`, `cause`), in the
/// caller's transaction.
#[allow(clippy::too_many_arguments)]
async fn write_preview_login(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    db: &DatabaseRow,
    project_id: Uuid,
    project_role: &str,
    cause: &'static str,
    immediately: bool,
    asker: Asker,
) -> AppResult<Option<Vec<Uuid>>> {
    let (database_id, db_ref) = (db.id, db.db_ref.as_str());
    let role = format!("{project_role}{}", spec::PREVIEW_SUFFIX);
    let Some(minted) = rotate_login(conn, state, database_id, &role, Some(project_id), immediately, asker).await?
    else {
        return Ok(None);
    };
    let url = spec::connection_url(&role, db_ref, &minted.password);
    let previews = repo::databases::project_environments_of(&mut *conn, project_id, true).await?;
    for env in &previews {
        write_managed(conn, state, *env, "WORKSPACE_DATABASE_URL", &url).await?;
    }
    wait_for(conn, database_id, &role, &previews).await?;
    audit_rotated(conn, audit, db, project_id, "preview", cause).await?;
    Ok(Some(previews))
}

/// `database.credentials_rotated` for a project's login in the Workspace DB (never the secret).
async fn audit_rotated(
    conn: &mut PgConnection,
    audit: &AuditCtx,
    db: &DatabaseRow,
    project_id: Uuid,
    role: &'static str,
    cause: &'static str,
) -> AppResult<()> {
    let event = db_event(audit, db, "database.credentials_rotated", json!({ "role": role, "cause": cause }))
        .project(project_id);
    repo::audit::insert(&mut *conn, &event).await?;
    Ok(())
}

/// The project's preview login with a new password, in its own transaction: when it is due (a
/// preview deploy) or always (`force`, the rotation endpoint). `Ok(false)`: the project has no
/// Workspace DB role.
async fn renew_preview_login(
    state: &AppState,
    audit: &AuditCtx,
    workspace_id: Uuid,
    project_id: Uuid,
    force: bool,
    immediately: bool,
    cause: &'static str,
) -> AppResult<bool> {
    let mut tx = state.db.begin().await?;
    let Some(database_id) = repo::databases::lock_workspace_database(&mut tx, workspace_id).await? else {
        return Ok(false);
    };
    let Some(role) = repo::databases::project_role(&mut *tx, database_id, project_id).await? else {
        return Ok(false);
    };
    if !repo::databases::preview_logins_ready(&mut *tx, database_id).await? {
        if force {
            return Err(AppError::conflict(
                ErrorCode::Conflict,
                "The server of the Workspace DB needs a newer agent before previews can have a login of their own.",
            ));
        }
        return Ok(true);
    }
    if !force
        && let Some((_, set_at)) = repo::databases::preview_login(&mut *tx, database_id, project_id).await?
        && !preview_password_due(set_at)
    {
        return Ok(true);
    }
    let row = repo::databases::get(&mut *tx, database_id).await?.ok_or_else(AppError::not_found)?;
    let cause = if repo::databases::preview_login(&mut *tx, database_id, project_id).await?.is_none() {
        "previews_moved"
    } else {
        cause
    };
    // The endpoint answers `409 rotation_in_progress`; a deploy or maintenance tries again later.
    let asker = if force { Asker::Caller } else { Asker::Maintenance };
    let effects =
        set_preview_login(&mut tx, state, audit, &row, project_id, &role, None, cause, immediately, asker).await?;
    effects.commit(state, tx).await?;
    Ok(true)
}

/// Before a preview deploy: the preview login's password every 30 days.
pub async fn before_preview_deploy(state: &AppState, workspace_id: Uuid, project_id: Uuid) -> AppResult<()> {
    renew_preview_login(state, &AuditCtx::system(), workspace_id, project_id, false, false, "due").await.map(|_| ())
}

/// `POST /v1/projects/{id}/workspace-database/rotate-preview` (admin+): a new password for the
/// project's preview login. Production's login is not touched.
pub async fn rotate_preview_login(
    state: &AppState,
    caller: &Caller,
    project_id: Uuid,
    req: RotatePreviewLoginRequest,
) -> AppResult<()> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::DatabaseAdmin, project.id)?;
    let audit = AuditCtx::from_caller(caller);
    let immediately = req.immediately.unwrap_or(false);
    if !renew_preview_login(state, &audit, project.workspace_id, project.id, true, immediately, "requested").await? {
        return Err(AppError::not_found());
    }
    Ok(())
}

/// Hook (inside the environment-delete transaction, after the row is gone): when the project's
/// last preview goes, its login gets a new password nobody holds.
pub async fn on_preview_deleted(
    conn: &mut PgConnection,
    state: &AppState,
    workspace_id: Uuid,
    project_id: Uuid,
) -> AppResult<Effects> {
    if !repo::databases::project_environments_of(&mut *conn, project_id, true).await?.is_empty() {
        return Ok(Effects::default());
    }
    let Some(database_id) = repo::databases::lock_workspace_database(conn, workspace_id).await? else {
        return Ok(Effects::default());
    };
    let Some(role) = repo::databases::project_role(&mut *conn, database_id, project_id).await? else {
        return Ok(Effects::default());
    };
    if repo::databases::preview_login(&mut *conn, database_id, project_id).await?.is_none() {
        return Ok(Effects::default());
    }
    let row = repo::databases::get(&mut *conn, database_id).await?.ok_or_else(AppError::not_found)?;
    // Nobody needs the old password of the last preview: it ends now.
    let audit = AuditCtx::system();
    set_preview_login(
        conn,
        state,
        &audit,
        &row,
        project_id,
        &role,
        None,
        "last_preview_deleted",
        true,
        Asker::Maintenance,
    )
    .await
}

/// Maintenance: previews that existed before previews had a login of their own get one (and
/// restart), and the project's role a new password for production.
pub async fn preview_logins_tick(state: &AppState) {
    /// Projects moved over per pass.
    const PER_PASS: usize = 20;
    let due = match repo::databases::previews_without_login(&state.db).await {
        Ok(due) => due,
        Err(err) => {
            tracing::warn!(error = %err, "preview logins: listing failed");
            return;
        }
    };
    // Once per database, so a database whose node is not ready yet does not hold up the others.
    let mut ready = std::collections::HashMap::new();
    let mut moved = 0;
    for (database_id, workspace_id, project_id) in due {
        if moved == PER_PASS {
            break;
        }
        let is_ready = match ready.get(&database_id) {
            Some(known) => *known,
            None => {
                let known = repo::databases::preview_logins_ready(&state.db, database_id).await.unwrap_or(false);
                ready.insert(database_id, known);
                known
            }
        };
        if !is_ready {
            continue;
        }
        moved += 1;
        if let Err(err) =
            renew_preview_login(state, &AuditCtx::system(), workspace_id, project_id, false, false, "previews_moved")
                .await
        {
            tracing::warn!(error = %err, %project_id, "preview logins: could not give the previews their login");
        }
    }
}

/// Hook (before a project is deleted): refuses while it has databases;
/// drops its Workspace DB role.
pub async fn on_project_deleting(
    conn: &mut PgConnection,
    state: &AppState,
    workspace_id: Uuid,
    project_id: Uuid,
) -> AppResult<Effects> {
    if repo::databases::live_count(&mut *conn, None, Some(project_id), None).await? > 0 {
        return Err(has_databases("project"));
    }
    let mut effects = Effects::default();
    if let Some(database_id) = repo::databases::lock_workspace_database(conn, workspace_id).await?
        && repo::databases::delete_project_credential(&mut *conn, database_id, project_id).await?.is_some()
    {
        effects.bumped = controller::respec(conn, state, database_id).await?;
        effects.routes_changed = true;
    }
    effects.merge(crate::service::app_databases::end(conn, Some(project_id), None).await?);
    Ok(effects)
}

pub fn has_databases(what: &str) -> AppError {
    AppError::conflict(ErrorCode::Conflict, format!("Delete the databases of this {what} first."))
}

/// Maps the `databases_attached` check (an owner deleted under a live
/// database) to `409`.
pub fn map_owner_delete(err: sqlx::Error, what: &str) -> AppError {
    if check_violation(&err) == Some("databases_attached") { has_databases(what) } else { err.into() }
}

pub async fn list_access(
    state: &AppState,
    caller: &Caller,
    workspace_id: Uuid,
) -> AppResult<Vec<WorkspaceDatabaseAccess>> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::WorkspaceDatabaseRead)?;
    let row = repo::databases::workspace_database(&state.db, workspace_id).await?.ok_or_else(AppError::not_found)?;
    let creds = repo::databases::credentials(&state.db, row.id).await?;
    Ok(creds
        .into_iter()
        .filter_map(|c| {
            Some(WorkspaceDatabaseAccess {
                project_id: c.project_id?,
                project_name: c.project_name.unwrap_or_default(),
                role: c.role,
                grants: c.grants,
            })
        })
        .collect())
}

fn is_table_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && (b[0].is_ascii_lowercase() || b[0] == b'_')
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

fn validate_grants(req: PutAccessRequest) -> AppResult<Vec<Grant>> {
    let mut v = Validator::new();
    let raw = req.grants.unwrap_or_default();
    if raw.len() > 200 {
        v.error("grants", "too_many");
    }
    let mut out: Vec<Grant> = Vec::new();
    for (i, g) in raw.into_iter().enumerate() {
        let schema = g.schema.unwrap_or_else(|| "shared".into());
        if schema != "shared" {
            v.error(&format!("grants[{i}].schema"), "invalid_value");
        }
        let table = g.table.unwrap_or_default();
        if !is_table_name(&table) {
            v.error(&format!("grants[{i}].table"), "invalid_format");
        }
        let mut privileges = g.privileges.unwrap_or_default();
        if privileges.is_empty() {
            v.error(&format!("grants[{i}].privileges"), "required");
        }
        if privileges.iter().any(|p| !matches!(p.as_str(), "select" | "insert" | "update" | "delete")) {
            v.error(&format!("grants[{i}].privileges"), "invalid_value");
        }
        let count = privileges.len();
        privileges.sort();
        privileges.dedup();
        if privileges.len() != count {
            v.error(&format!("grants[{i}].privileges"), "duplicate");
        }
        if out.iter().any(|o| o.schema == schema && o.table == table) {
            v.error(&format!("grants[{i}].table"), "duplicate");
        }
        out.push(Grant { schema, table, privileges });
    }
    v.finish()?;
    Ok(out)
}

pub async fn put_access(
    state: &AppState,
    caller: &Caller,
    workspace_id: Uuid,
    project_id: Uuid,
    req: PutAccessRequest,
) -> AppResult<WorkspaceDatabaseAccess> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::WorkspaceDatabaseAdmin)?;
    let row = repo::databases::workspace_database(&state.db, workspace_id).await?.ok_or_else(AppError::not_found)?;
    let project = repo::projects::get(&state.db, project_id).await?.ok_or_else(AppError::not_found)?;
    if project.workspace_id != workspace_id {
        return Err(AppError::not_found());
    }
    let grants = validate_grants(req)?;
    let grants_json = serde_json::to_value(&grants).map_err(AppError::internal)?;
    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    let locked = repo::databases::lock_one(&mut tx, row.id).await?.ok_or_else(AppError::not_found)?;
    if !repo::databases::set_grants(&mut *tx, row.id, project_id, &grants_json).await? {
        return Err(AppError::not_found());
    }
    let bumped = controller::respec(&mut tx, state, row.id).await?;
    audit_db(
        &mut tx,
        &audit,
        &locked,
        "database.access_updated",
        json!({ "project_id": project_id, "project_name": project.name, "grants": grants_json }),
    )
    .await?;
    Effects { bumped, ..Effects::default() }.commit(state, tx).await?;
    let role = repo::databases::project_role(&state.db, row.id, project_id).await?.unwrap_or_default();
    Ok(WorkspaceDatabaseAccess { project_id, project_name: project.name, role, grants: grants_json })
}

// ------------------------------------------------------------------ operators

pub async fn admin_list(state: &AppState, query: AdminListQuery) -> AppResult<AdminDatabasePage> {
    let mut v = Validator::new();
    let page = PageRequest::parse(&mut v, query.limit.as_deref(), query.cursor.as_deref());
    let node_id = match query.node_id.as_deref() {
        None => None,
        Some(raw) => {
            let id = Uuid::try_parse(raw).ok();
            if id.is_none() {
                v.error("node_id", "invalid_format");
            }
            id
        }
    };
    let tier = match query.tier.as_deref() {
        None => None,
        Some(t) => {
            let tier = DatabaseTier::parse(t);
            if tier.is_none() {
                v.error("tier", "invalid_value");
            }
            tier
        }
    };
    let (status, sleeping) = match query.status.as_deref() {
        None => (None, false),
        Some("sleeping") => (None, true),
        Some(s @ ("provisioning" | "ready" | "restoring" | "moving" | "failed")) => (Some(s.to_owned()), false),
        Some(_) => {
            v.error("status", "invalid_value");
            (None, false)
        }
    };
    v.finish()?;
    let rows = repo::databases::list_admin(
        &state.db,
        &repo::databases::AdminFilter {
            node_id,
            tier,
            status,
            sleeping,
            before: page.before,
            limit: page.fetch_limit(),
        },
    )
    .await?;
    let page = Page::from_rows(rows, page, |r| r.id);
    Ok(AdminDatabasePage {
        data: page.data.iter().map(|r| present_admin(r, &state.config)).collect(),
        next_cursor: page.next_cursor,
    })
}

pub async fn admin_get(state: &AppState, database_id: Uuid) -> AppResult<AdminDatabase> {
    let row = repo::databases::get(&state.db, database_id).await?.ok_or_else(AppError::not_found)?;
    if row.status == "deleting" {
        return Err(AppError::not_found());
    }
    Ok(present_admin(&row, &state.config))
}

pub async fn admin_update(
    state: &AppState,
    caller: &Caller,
    database_id: Uuid,
    req: AdminUpdateDatabaseRequest,
) -> AppResult<AdminDatabase> {
    let mut v = Validator::new();
    let tier = match req.tier.as_deref() {
        None => None,
        Some(t) => {
            let tier = DatabaseTier::parse(t);
            if tier.is_none() {
                v.error("tier", "invalid_value");
            }
            // With platform billing the workspace's plan decides the tier
            // (database.md "Plan limits"): operators change the plan.
            if state.config.platform.enabled {
                v.error("tier", "follows_plan");
            }
            tier
        }
    };
    if req.memory_bytes.is_some_and(|m| !(134_217_728..=34_359_738_368).contains(&m)) {
        v.error("memory_bytes", "out_of_range");
    }
    if let Some(Some(s)) = req.sleep_after_s
        && !(60..=86_400).contains(&s)
    {
        v.error("sleep_after_s", "out_of_range");
    }
    v.finish()?;
    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    let row = repo::databases::lock_one(&mut tx, database_id).await?.ok_or_else(AppError::not_found)?;
    if row.status == "deleting" {
        return Err(AppError::not_found());
    }
    let change = SizeChange { tier, memory_bytes: req.memory_bytes, sleep_after_s: req.sleep_after_s };
    let Some((sizing, effects)) = resize_locked(&mut tx, state, &row, &change).await? else {
        return Err(no_node_for(&row, change.tier.unwrap_or(row.tier)));
    };
    audit_db(
        &mut tx,
        &audit,
        &row,
        "database.admin_updated",
        json!({
            "tier": { "from": row.tier, "to": sizing.tier },
            "memory_bytes": { "from": row.memory_bytes, "to": sizing.memory_bytes },
            "sleep_after_s": { "from": row.sleep_after_s, "to": sizing.sleep_after_s },
        }),
    )
    .await?;
    effects.commit(state, tx).await?;
    admin_get(state, row.id).await
}

/// A change of a database's size: what an operator asks for, from the admin
/// API or (self-hosted servers) the database's settings.
struct SizeChange {
    tier: Option<DatabaseTier>,
    memory_bytes: Option<i64>,
    /// `Some(None)`: never sleeps.
    sleep_after_s: Option<Option<i64>>,
}

/// Stores a size change under the row lock and plans how it applies (G1):
/// in place, or by a move for a tier change. `None` when no node has room;
/// nothing is stored then. A memory change on the same tier applies in place
/// only, so it must fit the node serving the database.
async fn resize_locked(
    tx: &mut PgConnection,
    state: &AppState,
    row: &DatabaseRow,
    change: &SizeChange,
) -> AppResult<Option<(repo::databases::Sizing, Effects)>> {
    let new_tier = change.tier.unwrap_or(row.tier);
    let tier_changed = new_tier != row.tier;
    if tier_changed {
        ensure_idle(row)?;
    }
    let defaults = match new_tier {
        DatabaseTier::Free => state.config.databases.free,
        DatabaseTier::Paid => state.config.databases.paid,
    };
    let sizing = repo::databases::Sizing {
        tier: new_tier,
        cpu_millis: if tier_changed { defaults.cpu_millis } else { row.cpu_millis },
        memory_bytes: change.memory_bytes.unwrap_or(if tier_changed {
            defaults.memory_bytes
        } else {
            row.memory_bytes
        }),
        quota_bytes: if tier_changed { defaults.quota_bytes.max(row.quota_bytes) } else { row.quota_bytes },
        sleep_after_s: match change.sleep_after_s {
            Some(value) => value.and_then(|s| i32::try_from(s).ok()),
            None if tier_changed => defaults.sleep_after_s,
            None => row.sleep_after_s,
        },
    };
    let resize = if row.status == "archived" {
        // No instance: a tier change moves (restores it in the new tier's
        // pool); a memory change applies when it comes back.
        if tier_changed { controller::Resize::Move } else { controller::Resize::InPlace }
    } else if tier_changed {
        controller::plan_resize(&mut *tx, row, &resized(row, &sizing)).await?
    } else if row.inst_node_id.is_some()
        && (sizing.memory_bytes > row.memory_bytes || (row.sleep_after_s.is_some() && sizing.sleep_after_s.is_none()))
    {
        // More memory on the same tier, or no more sleep (it counts whole then: fleet-protocol.md
        // "Fit on a `system` node"): on its node, or not at all.
        match controller::plan_resize(&mut *tx, row, &resized(row, &sizing)).await? {
            controller::Resize::InPlace => controller::Resize::InPlace,
            controller::Resize::Move | controller::Resize::NoTarget => controller::Resize::NoTarget,
        }
    } else {
        controller::Resize::InPlace
    };
    if resize == controller::Resize::NoTarget {
        return Ok(None);
    }
    repo::databases::set_sizing(&mut *tx, row.id, &sizing).await?;
    let mut effects = Effects::default();
    if resize == controller::Resize::Move {
        // The new tier's pool is elsewhere: move (stop, archive, restore there).
        let params = json!({ "reason": "tier", "node_id": null, "force": false, "phase": "stopping",
                             "revert": controller::revert_params(row) });
        repo::databases::set_op(&mut *tx, row.id, "moving", Some("move"), Some(&params)).await?;
        repo::fleet::notify_scheduler(&mut *tx).await?;
        effects.kick = true;
    } else {
        effects.bumped = controller::respec(&mut *tx, state, row.id).await?;
    }
    if tier_changed {
        effects.routes_changed = true;
    }
    Ok(Some((sizing, effects)))
}

/// `row` with the tier, CPU and memory of `sizing`, for [`controller::plan_resize`].
fn resized(row: &DatabaseRow, sizing: &repo::databases::Sizing) -> DatabaseRow {
    DatabaseRow {
        tier: sizing.tier,
        cpu_millis: sizing.cpu_millis,
        memory_bytes: sizing.memory_bytes,
        sleep_after_s: sizing.sleep_after_s,
        ..row.clone()
    }
}

/// `503 capacity` for a tier change no node has room for, logged for the operator.
fn no_node_for(row: &DatabaseRow, tier: DatabaseTier) -> AppError {
    tracing::warn!(database_id = %row.id, from = row.tier.as_str(), to = tier.as_str(), node = ?row.inst_node_id,
        "tier change refused: no node of the new tier's pool has room for this database");
    AppError::capacity(format!(
        "No node of the {} pool has room for this database, so it stays where it is. Add a node to that pool, \
         then try again.",
        tier.pool().as_str()
    ))
}

/// Databases whose plan's tier waits for a node, so the sweep logs each once.
static WAITING_FOR_NODE: std::sync::LazyLock<std::sync::Mutex<std::collections::HashSet<Uuid>>> =
    std::sync::LazyLock::new(Default::default);

/// Puts a database on its workspace's plan (database.md "Plan limits",
/// [`crate::platform::limits`]): the plan's tier, which lives in its pool (a
/// move, as an operator's tier change) and brings its disk, pool and sleep; its
/// size, kept on an upgrade and `nano` after a downgrade; and, after a downgrade to a smaller disk, a write limit instead
/// of a smaller volume, so nothing is deleted. The row is locked by the caller.
/// `None` while the database is busy (the sweep comes back); otherwise whether
/// anything changed, and the effects.
pub(crate) async fn apply_plan(
    conn: &mut PgConnection,
    state: &AppState,
    row: &DatabaseRow,
    limits: &crate::platform::limits::Limits,
    audit: &AuditCtx,
) -> AppResult<Option<(bool, Effects)>> {
    let tier = limits.database_tier();
    let defaults = match tier {
        DatabaseTier::Free => state.config.databases.free,
        DatabaseTier::Paid => state.config.databases.paid,
    };
    let quota_bytes = defaults.quota_bytes.max(row.quota_bytes);
    let write_limit =
        (tier == DatabaseTier::Free && quota_bytes > defaults.quota_bytes).then_some(defaults.quota_bytes);
    if tier == row.tier {
        // The plan's windows follow at once; a write limit is set or lifted.
        let changed = row.write_limit_bytes != write_limit;
        if changed {
            repo::databases::set_plan_fields(&mut *conn, row.id, row.size.as_deref(), write_limit).await?;
        }
        let bumped = controller::respec(conn, state, row.id).await?;
        return Ok(Some((changed, Effects { bumped, ..Effects::default() })));
    }
    // An archived (paused) database has no instance to move: its settings change, and an
    // unarchive restores it in its tier's pool.
    let archived = row.status == "archived" && row.op.is_none();
    if !archived && (row.op.is_some() || !matches!(row.status.as_str(), "ready" | "sleeping" | "failed")) {
        return Ok(None);
    }
    // An upgrade keeps the size (the owner picks another); a downgrade is `nano`.
    let catalog = crate::compute::sizes::catalog();
    let size = match row.size.as_deref().and_then(|n| catalog.get(n)) {
        Some(size) if limits.paid => size,
        _ => catalog.free(),
    };
    let sizing = repo::databases::Sizing {
        tier,
        cpu_millis: i64::from(size.cpu_millis),
        memory_bytes: size.memory_bytes,
        quota_bytes,
        sleep_after_s: defaults.sleep_after_s,
    };
    let resize = if archived {
        controller::Resize::InPlace
    } else {
        controller::plan_resize(conn, row, &resized(row, &sizing)).await?
    };
    {
        let mut waiting = WAITING_FOR_NODE.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if resize == controller::Resize::NoTarget {
            // Never stop a database that has nowhere to go: it keeps its tier and
            // serves; the sweep comes back once a node has room.
            if waiting.insert(row.id) {
                tracing::warn!(database_id = %row.id, plan = %limits.plan, from = row.tier.as_str(), to = tier.as_str(),
                    "the plan's database tier waits: no node of its pool has room; the database keeps serving");
            }
            return Ok(None);
        }
        waiting.remove(&row.id);
    }
    repo::databases::set_sizing(&mut *conn, row.id, &sizing).await?;
    repo::databases::set_plan_fields(&mut *conn, row.id, Some(&size.name), write_limit).await?;
    if archived {
        audit_db(
            conn,
            audit,
            row,
            "database.plan_applied",
            json!({ "plan": limits.plan, "tier": { "from": row.tier, "to": tier }, "archived": true }),
        )
        .await?;
        return Ok(Some((true, Effects::default())));
    }
    let applied = json!({
        "plan": limits.plan,
        "tier": { "from": row.tier, "to": tier },
        "size": size.name,
        "quota_bytes": quota_bytes,
        "write_limit_bytes": write_limit,
        "in_place": resize == controller::Resize::InPlace,
    });
    if resize == controller::Resize::InPlace {
        // Its node serves the new tier too: new limits and settings on the same node
        // and volume, no move (G1).
        let bumped = controller::respec(conn, state, row.id).await?;
        audit_db(conn, audit, row, "database.plan_applied", applied).await?;
        return Ok(Some((true, Effects { bumped, routes_changed: true, ..Effects::default() })));
    }
    // The new tier's pool is elsewhere: move (stop, archive, restore there). A
    // sleeping database comes back awake on a paid node.
    let params = json!({ "reason": "plan", "node_id": null, "force": false, "phase": "stopping",
                         "revert": controller::revert_params(row) });
    repo::databases::set_op(&mut *conn, row.id, "moving", Some("move"), Some(&params)).await?;
    repo::fleet::notify_scheduler(conn).await?;
    audit_db(conn, audit, row, "database.plan_applied", applied).await?;
    Ok(Some((true, Effects { kick: true, routes_changed: true, ..Effects::default() })))
}

/// Schedules an operator's image update or restart in the database's window
/// (#35); urgent work starts at once.
pub async fn admin_maintenance(
    state: &AppState,
    caller: &Caller,
    database_id: Uuid,
    req: MaintenanceRequest,
) -> AppResult<AdminDatabase> {
    let kind = match req.kind.as_str() {
        "image_update" => window::Kind::ImageUpdate,
        "restart" => window::Kind::Restart,
        _ => return Err(AppError::field("kind", "invalid")),
    };
    let reason = req.reason.as_deref().map(str::trim).filter(|r| !r.is_empty());
    if reason.is_some_and(|r| r.chars().count() > 200) {
        return Err(AppError::field("reason", "too_long"));
    }
    if req.urgent && reason.is_none() {
        return Err(AppError::field("reason", "required"));
    }
    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    let row = repo::databases::lock_one(&mut tx, database_id).await?.ok_or_else(AppError::not_found)?;
    if row.status != "ready" || row.instance_id.is_none() {
        return Err(AppError::conflict(ErrorCode::DatabaseBusy, "Only a ready database takes planned work."));
    }
    if row.maintenance.is_some() {
        return Err(AppError::conflict(ErrorCode::DatabaseBusy, "Maintenance is already scheduled."));
    }
    if kind == window::Kind::ImageUpdate && state.config.databases.postgres_image.as_deref() == Some(row.image.as_str())
    {
        return Err(AppError::field("kind", "image_current"));
    }
    let mut p = window::schedule(&mut tx, &row, kind, reason.unwrap_or("operator"), req.urgent, &audit).await?;
    let mut effects = Effects::default();
    if req.urgent && row.op.is_none() {
        let row = repo::databases::lock_one(&mut tx, row.id).await?.ok_or_else(AppError::not_found)?;
        effects = window::start(&mut tx, state, &row, &mut p).await?;
    }
    effects.commit(state, tx).await?;
    admin_get(state, database_id).await
}

/// After a node loss (#43, database.md "Restore order"): queues a forced
/// move of every database on the node, restored in that order, one at a time
/// per target node by the controller.
pub async fn admin_restore_elsewhere(state: &AppState, caller: &Caller, node_id: Uuid) -> AppResult<Value> {
    use crate::domain::{NodeHealth, NodeStatus};
    let node = repo::fleet::get_node(&state.db, node_id).await?.ok_or_else(AppError::not_found)?;
    if node.health != NodeHealth::Down && node.status != NodeStatus::Removed {
        return Err(AppError::conflict(
            ErrorCode::DatabaseBusy,
            "The node is not down: drain it instead (its databases move with a clean stop).",
        ));
    }
    if state.config.databases.backup.is_none() {
        return Err(AppError::database_not_ready(
            "Backup storage is not configured (BACKUP_S3_*, Cloudflare R2): there is nothing to restore from.",
        ));
    }
    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    let mut queued = Vec::new();
    for (id, db_ref, tier) in repo::databases::on_node_for_restore(&mut *tx, node_id).await? {
        let Some(row) = repo::databases::lock_one(&mut tx, id).await? else { continue };
        if row.op.is_some() || window::planned(&row).is_some_and(|p| p.started) {
            continue;
        }
        window::schedule(&mut tx, &row, window::Kind::Move, controller::NODE_LOST, true, &audit).await?;
        queued.push(json!({ "database_id": id, "ref": db_ref, "tier": tier }));
    }
    repo::fleet::notify_scheduler(&mut tx).await?;
    Effects { kick: true, ..Effects::default() }.commit(state, tx).await?;
    Ok(json!({ "data": queued }))
}

/// Cancels planned work that has not started (#35).
pub async fn admin_cancel_maintenance(
    state: &AppState,
    caller: &Caller,
    database_id: Uuid,
) -> AppResult<AdminDatabase> {
    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    let row = repo::databases::lock_one(&mut tx, database_id).await?.ok_or_else(AppError::not_found)?;
    let Some(p) = window::planned(&row) else {
        return Err(AppError::conflict(ErrorCode::DatabaseBusy, "No maintenance is scheduled."));
    };
    if p.started {
        return Err(AppError::conflict(ErrorCode::DatabaseBusy, "The maintenance has started."));
    }
    repo::databases::set_maintenance(&mut *tx, row.id, None).await?;
    audit_db(&mut tx, &audit, &row, "database.maintenance_canceled", json!({ "kind": p.kind.as_str() })).await?;
    tx.commit().await?;
    admin_get(state, database_id).await
}

pub async fn admin_move(
    state: &AppState,
    caller: &Caller,
    database_id: Uuid,
    req: MoveDatabaseRequest,
) -> AppResult<AdminDatabase> {
    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    let row = repo::databases::lock_one(&mut tx, database_id).await?.ok_or_else(AppError::not_found)?;
    if row.status == "deleting" {
        return Err(AppError::not_found());
    }
    ensure_idle(&row)?;
    if let Some(node_id) = req.node_id {
        let node =
            repo::fleet::get_node(&mut *tx, node_id).await?.ok_or_else(|| AppError::field("node_id", "not_found"))?;
        if Some(node_id) == row.inst_node_id {
            return Err(AppError::field("node_id", "same_node"));
        }
        if !controller::serves(node.pool, row.tier) {
            return Err(AppError::field("node_id", "wrong_pool"));
        }
        let source = match row.inst_node_id {
            Some(id) => repo::fleet::get_node(&mut *tx, id).await?.and_then(|n| n.arch),
            None => None,
        };
        if controller::arch_mismatch(source.as_deref(), node.arch.as_deref()) {
            return Err(AppError::unprocessable(
                ErrorCode::RestoreArchMismatch,
                format!(
                    "The database's data files were written on {}; they cannot be restored on a {} node.",
                    source.as_deref().unwrap_or_default(),
                    node.arch.as_deref().unwrap_or_default()
                ),
            ));
        }
    }
    if !req.force && row.inst_node_id.is_some() && !controller::move_fits(&mut tx, &row, req.node_id).await? {
        tracing::warn!(database_id = %row.id, node = ?req.node_id, "move refused: no other node has room for this database");
        return Err(AppError::capacity(
            "No other node of this database's pool has room for it, so it stays where it is.".to_owned(),
        ));
    }
    let params = json!({ "reason": "operator", "node_id": req.node_id, "force": req.force, "phase": "stopping" });
    repo::databases::set_op(&mut *tx, row.id, "moving", Some("move"), Some(&params)).await?;
    // An operator's move replaces a drain's planned one (#35).
    if window::planned(&row).is_some_and(|p| p.kind == window::Kind::Move && !p.started) {
        repo::databases::set_maintenance(&mut *tx, row.id, None).await?;
    }
    audit_db(&mut tx, &audit, &row, "database.move_started", json!({ "node_id": req.node_id, "force": req.force }))
        .await?;
    repo::fleet::notify_scheduler(&mut tx).await?;
    Effects { kick: true, routes_changed: true, ..Effects::default() }.commit(state, tx).await?;
    admin_get(state, row.id).await
}
