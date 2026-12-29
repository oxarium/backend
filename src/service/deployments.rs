//! Deployments (compute.md "Deployments", "Promote and rollback").
//!
//! Releases images that already exist: `source.type = images`, those of a
//! compose file ([`crate::service::apps`]), and the images of an earlier
//! deployment (promote, rollback, restart). Sources that need a build answer
//! `409 builds_unavailable`. Migration files and
//! the seed are stored with the deployment; the controller plans and runs
//! them (compute.md "Migrations (DB-04)").
//!
//! Creating a deployment only writes rows; the controller
//! ([`crate::compute::controller`]) moves it on.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};
use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::apps::restores::{self, Lost};
use crate::compute::builders::CannotBuild;
use crate::compute::config::{self, File, ServiceConfig};
use crate::compute::model::{
    CreateDeploymentRequest, Deployment, DeploymentBuild, DeploymentCreated, DeploymentSource, GitInput, MAX_IMAGES,
    PromoteRequest, RollbackRequest,
};
use crate::compute::needs::Wants;
use crate::compute::{builds, choice, ensure_enabled, spec};
use crate::db::user_migrations;
use crate::domain::{Actor, ActorType, ApprovalStatus, DeploymentStatus, EnvironmentKind, ServiceKind, ServiceMaker};
use crate::effects::Effects;
use crate::error::{AppError, AppResult, ErrorCode, FieldError};
use crate::models::AddonRef;
use crate::policy::{Access, Action, workspace_access};
use crate::principal::Caller;
use crate::repo::audit::Resource;
use crate::repo::compute::{DeploymentRow, DeploymentServiceRow, EnvRow, RuntimeRow, ServiceRow, ShownDeployment};
use crate::repo::{self};
use crate::service::AuditCtx;
use crate::service::app_builds::{self, Asked};
use crate::service::apps::Disks;
use crate::service::environments::environment_access;
use crate::service::projects::access_within;
use crate::state::AppState;
use crate::validation::{Page, PageRequest, parse_uuid};

const IMAGE_MAX: usize = 512;
const SQL_MAX: usize = 1024 * 1024;

// ------------------------------------------------------------------ views

fn build_view(row: &DeploymentServiceRow) -> DeploymentBuild {
    DeploymentBuild {
        service_id: row.service_id,
        service_name: row.service_name.clone(),
        state: row.state.clone(),
        // Which servers built it is the operators' business (README "Operators and fleet").
        location: if row.location == "external" { "external" } else { "platform" }.to_owned(),
        builder: row.builder.clone(),
        framework: row.framework.clone(),
        runtime: row.runtime.clone(),
        start: row.start.clone(),
        image: row.image.clone(),
        image_bytes: row.image_bytes,
        duration_ms: row.duration_ms,
        reused: row.reused,
        strategy: row.strategy.clone(),
    }
}

fn view(shown: ShownDeployment, services: &[DeploymentServiceRow]) -> Deployment {
    let row = shown.row;
    let created_by = row.created_by();
    // An add-on is a part of the project that it was added to.
    let added = shown.added.map(|added| added.0);
    let (project_id, environment_id) =
        added.as_ref().map_or((row.project_id, row.environment_id), |added| (added.project_id, added.environment_id));
    Deployment {
        builds: services.iter().filter(|s| s.deployment_id == row.id).map(build_view).collect(),
        id: row.id,
        number: row.number,
        project_id,
        environment_id,
        status: row.status,
        status_message: row.status_message,
        status_detail: row.status_detail,
        source: DeploymentSource {
            kind: row.source_type,
            deployment_id: row.source_deployment_id,
            source_kind: row.source_kind,
            compose_file: shown.compose_file,
        },
        trigger: row.trigger,
        git: row.git,
        migrations: shown.shown_plan.map(|plan| plan.0),
        release_command: row.release_command,
        awaited_images: shown.awaited_images.map(|awaited| awaited.0),
        awaited_addons: row.awaited_addons.map(|awaited| awaited.0),
        needs: row.needs.map(|needs| needs.0),
        choice: row.choice.map(|choice| choice.0),
        approval_id: row.approval_id,
        schema_newer: row.schema_newer,
        addon: added.map(|added| AddonRef { id: added.id, name: added.name }),
        created_by,
        created_at: row.created_at,
        started_at: row.started_at,
        finished_at: row.finished_at,
    }
}

async fn load_view(state: &AppState, id: Uuid) -> AppResult<Deployment> {
    let shown = repo::compute::shown_deployment(&state.db, id).await?.ok_or_else(AppError::not_found)?;
    let services = repo::compute::deployment_services(&state.db, &[id]).await?;
    Ok(view(shown, &services))
}

async fn deployment_access(state: &AppState, caller: &Caller, id: Uuid) -> AppResult<(DeploymentRow, Access)> {
    let row = repo::compute::deployment(&state.db, id).await?.ok_or_else(AppError::not_found)?;
    let access = workspace_access(&state.db, &caller.principal, row.workspace_id).await?;
    let access = access_within(state, access, row.project_id).await?;
    Ok((row, access))
}

pub async fn get(state: &AppState, caller: &Caller, id: Uuid) -> AppResult<Deployment> {
    let (row, access) = deployment_access(state, caller, id).await?;
    access.require_in_project(Action::ComputeRead, row.project_id)?;
    ensure_enabled(state)?;
    load_view(state, id).await
}

/// Those of the environment itself, or those of one of its add-ons.
pub async fn list(
    state: &AppState,
    caller: &Caller,
    environment_id: Uuid,
    addon_id: Option<Uuid>,
    status: Option<DeploymentStatus>,
    page: PageRequest,
) -> AppResult<Page<Deployment>> {
    let (env, access) = environment_access(state, caller, environment_id).await?;
    access.require_in_project(Action::ComputeRead, env.project_id)?;
    ensure_enabled(state)?;
    let of = match addon_id {
        None => env.id,
        Some(id) => {
            let addon = repo::addons::get(&state.db, id).await?.filter(|addon| addon.environment_id == env.id);
            addon.ok_or_else(AppError::not_found)?.inside_id
        }
    };
    let rows = repo::compute::deployments_page(&state.db, of, status, page.before, page.fetch_limit()).await?;
    let ids: Vec<Uuid> = rows.iter().map(|r| r.row.id).collect();
    let services = repo::compute::deployment_services(&state.db, &ids).await?;
    let page = Page::from_rows(rows, page, |r| r.row.id);
    Ok(Page { data: page.data.into_iter().map(|row| view(row, &services)).collect(), next_cursor: page.next_cursor })
}

// ------------------------------------------------------------------ creating

/// One service a deployment releases.
struct Planned {
    service_id: Uuid,
    name: String,
    kind: ServiceKind,
    image: String,
    runtime: String,
    config: Value,
    reused: bool,
    /// The deployment's own build has made it.
    built: bool,
    /// What a build decided (`None` for images built elsewhere).
    builder: Option<String>,
    framework: Option<String>,
    start: Option<String>,
    image_bytes: Option<i64>,
    duration_ms: Option<i64>,
}

struct Plan<'a> {
    env: &'a EnvRow,
    source_type: &'a str,
    source_deployment_id: Option<Uuid>,
    source_kind: Option<&'a str>,
    /// The compose file behind it ([`crate::apps::source`]).
    app_source_id: Option<Uuid>,
    /// Of an app from a compose file.
    lost_disks: Lost,
    git: Option<Value>,
    config_text: Option<&'a str>,
    release_command: Option<Value>,
    /// What its builds say that the project needs beside its code.
    wants: Option<Wants>,
    needs_approval: bool,
    /// Rollback: a later deployment applied migrations that stay applied.
    schema_newer: bool,
    /// `config_invalid` and its detail: the deployment is recorded as failed.
    failure: Option<(&'static str, String)>,
    services: Vec<Planned>,
    by: &'a Actor,
    /// A built deployment that takes its images now: its id and where it
    /// was built (`None`: a new deployment).
    fill: Option<(Uuid, &'a str)>,
}

/// Inserts the deployment, its services and the runtimes it needs; older
/// deployments that still wait are superseded (latest wins). The caller
/// holds the environment's lock.
async fn insert_plan(conn: &mut PgConnection, state: &AppState, plan: &Plan<'_>) -> AppResult<DeploymentRow> {
    let env = plan.env;
    if repo::admin_console::project_suspended(&mut *conn, env.project_id).await? {
        return Err(crate::service::admin_console::project_suspended());
    }
    if plan.app_source_id.is_some() {
        restores::may_begin(conn, env, plan.lost_disks).await?;
    }
    // A workspace pending or suspended for its plan's payment starts nothing.
    crate::platform::prepaid::require_running(&mut *conn, env.workspace_id).await?;
    // A new build waits for credit once it is used up (platform-billing.md "Usage above the plan").
    if plan.fill.is_none() && plan.source_deployment_id.is_none() && state.config.platform.enabled {
        crate::platform::credit::require_credit(&mut *conn, env.workspace_id).await?;
    }
    // A deploy starts the project: the account's active Free projects (prd.md "Cloud plans").
    if plan.failure.is_none() {
        crate::platform::free::ensure_active_room(&mut *conn, state, env.workspace_id, env.shown_project()).await?;
    }
    let (status, message, detail) = match &plan.failure {
        Some((message, detail)) => (DeploymentStatus::Failed, Some(*message), Some(detail.as_str())),
        None => (DeploymentStatus::Queued, None, None),
    };
    let row = match plan.fill {
        Some((id, _)) => {
            let failed = message.zip(detail);
            let (command, wants) = (plan.release_command.as_ref(), plan.wants.as_ref());
            repo::compute::fill_deployment(conn, id, failed, plan.config_text, command, wants, plan.app_source_id)
                .await?
                .ok_or_else(AppError::not_found)?
        }
        None => insert_new(conn, plan, status, message, detail).await?,
    };
    if plan.failure.is_some() {
        return Ok(row);
    }
    attach(conn, state, plan, &row).await?;
    // A restart for a rotated password leaves the deployments that wait, and their approvals, in
    // place: it goes first ([`DeploymentRow::is_rotation_restart`], compute.md).
    let rotation = plan.source_kind == Some(repo::compute::RESTART_KIND) && plan.by.kind == ActorType::System;
    if plan.fill.is_none() && !rotation {
        repo::compute::close_superseded_approvals(&mut *conn, env.id, row.id).await?;
        repo::compute::supersede_open(&mut *conn, env.id, row.id).await?;
    }
    Ok(row)
}

async fn insert_new(
    conn: &mut PgConnection,
    plan: &Plan<'_>,
    status: DeploymentStatus,
    message: Option<&str>,
    detail: Option<&str>,
) -> AppResult<DeploymentRow> {
    let env = plan.env;
    let row = repo::compute::insert_deployment(
        conn,
        &repo::compute::NewDeployment {
            id: Uuid::now_v7(),
            workspace_id: env.workspace_id,
            project_id: env.project_id,
            environment_id: env.id,
            status,
            status_message: message,
            status_detail: detail,
            source_type: plan.source_type,
            source_deployment_id: plan.source_deployment_id,
            source_kind: plan.source_kind,
            app_source_id: plan.app_source_id,
            git: plan.git.as_ref(),
            config_text: plan.config_text,
            release_command: plan.release_command.as_ref(),
            wants: plan.wants.as_ref(),
            needs_approval: plan.needs_approval,
            schema_newer: plan.schema_newer,
            created_by: plan.by,
        },
    )
    .await?;
    Ok(row)
}

/// The deployment's services with their images, and their runtime rows.
async fn attach(conn: &mut PgConnection, state: &AppState, plan: &Plan<'_>, row: &DeploymentRow) -> AppResult<()> {
    let env = plan.env;
    // A new service starts on the plan's tier and size (compute.md "Plan limits").
    let limits = crate::platform::limits::of(state, &mut *conn, env.workspace_id).await?;
    for s in &plan.services {
        let cfg = ServiceConfig::from_stored(&s.config);
        let runtime = crate::service::compute::new_runtime(
            &state.config.compute,
            env,
            s.service_id,
            s.kind,
            &cfg,
            limits.as_ref(),
        );
        let inserted = repo::compute::insert_runtime(&mut *conn, &runtime).await?;
        // A new Free service waits while the free tier is full (prd.md "Cloud plans").
        if inserted && limits.as_ref().is_some_and(|l| !l.paid) {
            crate::platform::free::ensure_capacity(&mut *conn, state, crate::domain::Pool::Compute).await?;
        }
        if inserted && let Some(limits) = &limits {
            let size = crate::compute::sizes::catalog().default_for(&limits.plan);
            repo::compute::set_runtime_size(&mut *conn, runtime.id, Some(&size.name), None).await?;
        }
        // A deploy is the owner's activity: the idle clock restarts and a paused service
        // runs again (compute.md "Plan limits").
        repo::compute::touch_activity(&mut *conn, env.id, s.service_id).await?;
        repo::compute::insert_deployment_service(
            &mut *conn,
            &repo::compute::NewDeploymentService {
                deployment_id: row.id,
                service_id: s.service_id,
                service_name: &s.name,
                kind: s.kind,
                // Built outside the platform or by an earlier deployment,
                // unless this deployment's own build made it.
                location: plan.fill.filter(|_| s.built).map_or("external", |(_, location)| location),
                builder: s.builder.as_deref(),
                framework: s.framework.as_deref(),
                runtime: &s.runtime,
                start: cfg.start.as_deref().or(s.start.as_deref()),
                image: &s.image,
                image_bytes: s.image_bytes,
                reused: s.reused,
                config: &s.config,
            },
        )
        .await?;
        if s.built {
            repo::builds::mark_built(&mut *conn, row.id, s.service_id, s.duration_ms).await?;
        }
    }
    Ok(())
}

async fn audit_created(
    conn: &mut PgConnection,
    audit: &AuditCtx,
    env: &EnvRow,
    row: &DeploymentRow,
    action: &'static str,
    extra: Value,
) -> AppResult<()> {
    let name = format!("#{}", row.number);
    let mut meta = json!({
        "environment_id": env.id,
        "environment_name": env.name,
        "number": row.number,
        "source": row.source_type,
        "source_kind": row.source_kind,
        "status": row.status,
    });
    if let (Value::Object(meta), Value::Object(extra)) = (&mut meta, extra) {
        meta.extend(extra);
    }
    repo::audit::insert(
        &mut *conn,
        &audit
            .event(Some(env.workspace_id), action)
            .resource(Resource::new("deployment", row.id, &name))
            .project(env.project_id)
            .meta(meta),
    )
    .await?;
    Ok(())
}

pub(super) fn is_image(image: &str) -> bool {
    let Some((repository, digest)) = image.rsplit_once("@sha256:") else { return false };
    image.len() <= IMAGE_MAX
        && digest.len() == 64
        && digest.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        // A reference starts with a host or path component, never with an
        // option-like or separator character.
        && repository.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && repository.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-/:".contains(&b))
}

fn git_value(git: Option<&GitInput>, errors: &mut Vec<FieldError>) -> Option<Value> {
    let git = git?;
    let mut text = |field: &str, value: &Option<String>, max: usize| -> Option<String> {
        let value = value.as_deref()?;
        if value.chars().count() > max || value.chars().any(|c| c.is_control() && c != '\n') {
            errors.push(FieldError::new(format!("git.{field}"), "invalid_format"));
            return None;
        }
        Some(value.to_owned())
    };
    let repository = text("repository", &git.repository, 200);
    let branch = text("branch", &git.branch, 255);
    let message = text("message", &git.message, 500);
    let author = text("author", &git.author, 100);
    let sha = match git.sha.as_deref() {
        Some(sha) if sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) => {
            Some(sha.to_owned())
        }
        Some(_) => {
            errors.push(FieldError::new("git.sha", "invalid_format"));
            None
        }
        None => None,
    };
    Some(json!({
        "repository": repository,
        "sha": sha,
        "branch": branch,
        "message": message,
        "author": author,
        "pull_request": git.pull_request,
    }))
}

pub fn builds_unavailable(why: CannotBuild) -> AppError {
    AppError::conflict(ErrorCode::BuildsUnavailable, why.detail())
}

/// There is none for what is uploaded and for what a build leaves behind.
pub fn no_bucket() -> AppError {
    builds_unavailable(CannotBuild::NotSetUp)
}

/// What a project has that names no service (compute.md, "Configuration in the repository").
const ONLY_SERVICE: &str = "web";
/// `source_kind` of a version that comes from another environment.
const PROMOTE_KIND: &str = "promote";

/// The services as the version with this file has them.
struct Resolved {
    /// New definitions to insert.
    create: Vec<(String, ServiceKind, String, ServiceConfig, Vec<String>)>,
    /// The new one is what the first build made of a project that names none.
    unnamed: bool,
    /// Those that the project has already and that are others with it: id, root, config, keys.
    update: Vec<(Uuid, String, ServiceConfig, Vec<String>)>,
}

fn merge(base: &ServiceConfig, old_file_keys: &[String], file: &ServiceConfig) -> ServiceConfig {
    let mut merged = base.clone();
    merged.clear(old_file_keys);
    let mut map = match merged.to_stored() {
        Value::Object(map) => map,
        _ => Map::new(),
    };
    if let Value::Object(file) = file.to_stored() {
        map.extend(file);
    }
    ServiceConfig::from_stored(&Value::Object(map))
}

/// A file speaks for its own version (compute.md), so what the definitions have from another one counts for nothing
/// here. `None`: the version says nothing about its services. `Err(detail)`: the file does not fit the project
/// (`config_invalid`).
fn resolve(file: Option<File>, existing: &[ServiceRow], built: &[BuiltService]) -> Result<Resolved, String> {
    let mut out = Resolved { create: Vec::new(), unnamed: false, update: Vec::new() };
    let named = existing.iter().any(|row| row.made_by != ServiceMaker::File || row.name == ONLY_SERVICE)
        || file.as_ref().is_some_and(|file| !file.services.is_empty());
    if let ([only], false) = (built, named)
        && only.name == ONLY_SERVICE
    {
        // It stays where it was found when the repository gets another app.
        let root = only.root.clone().unwrap_or_else(|| ".".to_owned());
        out.create.push((only.name.clone(), ServiceKind::Web, root, ServiceConfig::default(), Vec::new()));
        out.unnamed = true;
    }
    let Some(mut file) = file else { return Ok(out) };
    let is_from_file = |row: &ServiceRow, key: &str| row.config_keys_from_file.iter().any(|set| set == key);
    let root_by_hand = |row: &ServiceRow| if is_from_file(row, "root") { ".".to_owned() } else { row.root.clone() };
    let is_an_app = existing.iter().any(|service| config::of_a_compose_file(&service.config));
    for (name, service) in file.services.iter_mut() {
        if is_an_app && service.config.disks.is_some() {
            return Err(format!("oxarium.toml: `services.{name}.disks` cannot stand beside a compose file"));
        }
        match existing.iter().find(|s| s.name == *name) {
            Some(row) if config::of_a_compose_file(&row.config) => {
                return Err(format!("oxarium.toml: `services.{name}` is a service of the project's compose file"));
            }
            Some(row) => {
                if service.kind.is_some_and(|kind| kind != row.kind) {
                    return Err(format!(
                        "oxarium.toml: `services.{name}.kind` cannot change (the service is `{}`)",
                        row.kind.as_str()
                    ));
                }
                service.resolve(name, row.kind).map_err(|e| e.detail)?;
                let merged =
                    merge(&ServiceConfig::from_stored(&row.config), &row.config_keys_from_file, &service.config);
                let root = service.root.clone().unwrap_or_else(|| root_by_hand(row));
                out.update.push((row.id, root, merged, keys_of(service)));
            }
            None => {
                let Some(kind) = service.kind else {
                    return Err(format!("oxarium.toml: missing key `services.{name}.kind`"));
                };
                service.resolve(name, kind).map_err(|e| e.detail)?;
                let root = service.root.clone().unwrap_or_else(|| ".".to_owned());
                out.create.push((name.clone(), kind, root, service.config.clone(), keys_of(service)));
            }
        }
    }
    // One that it does not list has only what somebody has set by hand.
    for row in existing.iter().filter(|r| !r.config_keys_from_file.is_empty()) {
        if !file.services.contains_key(&row.name) {
            let merged =
                merge(&ServiceConfig::from_stored(&row.config), &row.config_keys_from_file, &ServiceConfig::default());
            out.update.push((row.id, root_by_hand(row), merged, Vec::new()));
        }
    }
    Ok(out)
}

/// What a file sets of a service, its folder too.
fn keys_of(service: &config::FileService) -> Vec<String> {
    let mut keys = service.keys.clone();
    keys.extend(service.root.iter().map(|_| "root".to_owned()));
    keys.sort_unstable();
    keys
}

/// Whether the project's definitions follow this version once it is live. One that is back, or starts again, changes
/// nothing.
pub fn defines(d: &DeploymentRow) -> bool {
    d.source_kind.as_deref().is_none_or(|kind| kind == PROMOTE_KIND)
}

/// The project's definitions are what runs in production: those of the services there take the file of the version that
/// is live now, and the apps that were picked for it. One that production does not have takes it from any version whose
/// file names it, and there it never replaces what somebody has set by hand. A version that no longer fits changes
/// nothing.
pub async fn define(conn: &mut PgConnection, env: &EnvRow, d: &DeploymentRow) -> AppResult<()> {
    if !defines(d) {
        return Ok(());
    }
    if env.kind == EnvironmentKind::Production {
        let picked = repo::compute::picked_for(&mut *conn, d.id).await?;
        choice::keep(&mut *conn, &AuditCtx::new(d.created_by(), None), env, &picked).await?;
    }
    let Some(text) = repo::compute::file_of_deployment(&mut *conn, d.id).await? else { return Ok(()) };
    let rows = repo::compute::lock_services(&mut *conn, env.project_id).await?;
    let in_production = repo::compute::services_in_production(&mut *conn, env.project_id).await?;
    let Ok(file) = config::parse_file(&text) else { return Ok(()) };
    let named: Vec<String> = file.services.keys().cloned().collect();
    let Ok(resolved) = resolve(Some(file), &rows, &[]) else { return Ok(()) };
    for (id, root, config, keys) in &resolved.update {
        let Some(row) = rows.iter().find(|row| row.id == *id) else { continue };
        let (is_named, is_there) = (named.contains(&row.name), in_production.contains(id));
        let by_hand = |key: &String| {
            let is_set = if key == "root" { row.root != "." } else { row.config.get(key).is_some() };
            is_set && !row.config_keys_from_file.contains(key)
        };
        let follows = match env.kind {
            EnvironmentKind::Production => is_named || is_there,
            _ => is_named && !is_there && row.made_by != ServiceMaker::Person && !keys.iter().any(by_hand),
        };
        if !follows {
            continue;
        }
        // From here on it goes when the file does not name it any more.
        if is_named && env.kind == EnvironmentKind::Production && row.made_by == ServiceMaker::Build {
            repo::compute::set_maker(&mut *conn, *id, ServiceMaker::File).await?;
        }
        let config = config.to_stored();
        if (root, &config, keys) != (&row.root, &row.config, &row.config_keys_from_file) {
            repo::compute::update_service(&mut *conn, *id, root, &config, keys).await?;
        }
    }
    Ok(())
}

/// `POST /v1/environments/{id}/deployments`.
pub async fn create(
    state: &AppState,
    caller: &Caller,
    environment_id: Uuid,
    req: CreateDeploymentRequest,
) -> AppResult<DeploymentCreated> {
    let (env_ref, access) = environment_access(state, caller, environment_id).await?;
    access.require_in_project(Action::DeploymentWrite, env_ref.project_id)?;
    ensure_enabled(state)?;

    let Some(mut source) = req.source else { return Err(AppError::field("source", "required")) };
    let of_a_file = match source.kind.as_deref() {
        None => return Err(AppError::field("source.type", "required")),
        Some("images" | "git" | "upload") => false,
        Some("compose") if crate::apps::on(&state.config) => true,
        Some(_) => return Err(AppError::field("source.type", "invalid_format")),
    };
    let needs_build = matches!(source.kind.as_deref(), Some("git" | "upload"));
    let mut errors = Vec::new();
    let compose = Asked::read(&mut source, needs_build, &mut errors);
    let file = of_a_file.then(|| crate::service::apps::Given::read(&mut source, &mut errors));
    // `preview { branch }` on the production environment: the deployment
    // goes to that branch's preview environment.
    let preview_branch = match req.preview.as_ref() {
        None => None,
        Some(_) if env_ref.kind != EnvironmentKind::Production => {
            errors.push(FieldError::new("preview", "invalid_value"));
            None
        }
        Some(preview) => match preview.branch.as_deref() {
            Some(branch) if crate::service::previews::is_branch(branch) => Some(branch.to_owned()),
            Some(_) => {
                errors.push(FieldError::new("preview.branch", "invalid_format"));
                None
            }
            None => {
                errors.push(FieldError::new("preview.branch", "required"));
                None
            }
        },
    };
    let upload =
        if needs_build { Some(build_source(state, caller, &env_ref, &source, &mut errors).await?) } else { None };
    let images = source.images.clone().unwrap_or_default();
    if needs_build {
        // The builder reads configuration and migrations from the source.
        if !images.is_empty() {
            errors.push(FieldError::new("source.images", "invalid_value"));
        }
    } else if of_a_file {
        // The file names them.
    } else if images.is_empty() {
        errors.push(FieldError::new("source.images", "required"));
    } else if images.len() > MAX_IMAGES {
        errors.push(FieldError::new("source.images", "too_many"));
    }
    for (name, image) in &images {
        if !config::is_service_name(name) || !is_image(image) {
            errors.push(FieldError::new(format!("source.images.{name}"), "invalid_format"));
        }
    }
    // An app is updated with them (`UpdateAppRequest`), which asks for more.
    let empty_disks = req.empty_disks.unwrap_or_default();
    if empty_disks && of_a_file {
        errors.push(FieldError::new("empty_disks", "not_allowed"));
    }
    let without_backup = req.without_backup.unwrap_or_default();
    if without_backup && !needs_build {
        errors.push(FieldError::new("without_backup", "not_allowed"));
    }
    let apps = req.apps.unwrap_or_default();
    if !apps.is_empty() {
        access.require_in_project(Action::ServiceWrite, env_ref.project_id)?;
        if !needs_build {
            errors.push(FieldError::new("apps", "not_allowed"));
        } else if apps.len() > choice::MAX_APPS {
            errors.push(FieldError::new("apps", "too_many"));
        }
    }
    if !compose.is_empty() {
        if compose.has_values() {
            access.require_in_project(Action::VariableWrite, env_ref.project_id)?;
        }
        if !crate::apps::on(&state.config) {
            errors.push(FieldError::new("source.compose_file", "not_allowed"));
        }
        for (name, _) in [("apps", !apps.is_empty()), ("preview", req.preview.is_some())].into_iter().filter(|x| x.1) {
            errors.push(FieldError::new(name, "not_allowed"));
        }
        if errors.is_empty() {
            builds::ensure_compose(state).await?;
        }
    }
    if source.config.as_ref().is_some_and(|c| c.len() > config::FILE_MAX_BYTES) {
        errors.push(FieldError::new("source.config", "too_long"));
    }
    let raw: Vec<(Option<String>, Option<String>)> =
        source.migrations.unwrap_or_default().into_iter().map(|f| (f.name, f.sql)).collect();
    let migrations = user_migrations::validate(&raw, "source.migrations", &mut errors);
    match source.seed.as_deref() {
        Some(seed) if seed.len() > SQL_MAX => errors.push(FieldError::new("source.seed", "too_long")),
        Some(seed) if seed.contains('\0') => errors.push(FieldError::new("source.seed", "invalid_format")),
        _ => {}
    }
    let git = git_value(req.git.as_ref(), &mut errors);
    if !errors.is_empty() {
        return Err(AppError::validation(errors));
    }
    let audit = AuditCtx::from_caller(caller);
    let env_ref = match preview_branch {
        Some(branch) => {
            let id = crate::service::previews::find_or_create(state, &audit, &env_ref, &branch).await?;
            repo::environments::get_ref(&state.db, id).await?.ok_or_else(AppError::not_found)?
        }
        None => env_ref,
    };
    if env_ref.kind == EnvironmentKind::Preview {
        // The preview login's password every 30 days, at the next preview deploy.
        crate::service::databases::before_preview_deploy(state, env_ref.workspace_id, env_ref.project_id).await?;
    }
    if let Some(build) = upload {
        let by_token = caller.principal.is_token();
        let begin = Begin { git, disks: Disks { without_backup, empty: empty_disks }, apps, compose };
        return create_build(state, by_token, &audit, &env_ref, build, begin).await;
    }
    if let Some(file) = file {
        let id = crate::service::apps::deploy_file(state, caller, &access, &env_ref, file, git).await?;
        return Ok(DeploymentCreated { deployment: load_view(state, id).await?, upload: None });
    }
    let input = Images {
        images,
        config: source.config,
        migrations,
        seed: source.seed,
        git,
        by_token: caller.principal.is_token(),
        empty_disks,
        fill: None,
    };
    let id = apply(state, &audit, env_ref.id, input).await?.ok_or_else(AppError::not_found)?;
    Ok(DeploymentCreated { deployment: load_view(state, id).await?, upload: None })
}

/// What a deployment releases: one image per service with the
/// configuration file, migrations and seed that travel with them.
struct Images {
    images: BTreeMap<String, String>,
    config: Option<String>,
    migrations: Vec<user_migrations::File>,
    seed: Option<String>,
    git: Option<Value>,
    by_token: bool,
    /// Of a new one: see [`begin_empty`].
    empty_disks: bool,
    /// The deployment whose build produced them (`None`: a new one).
    fill: Option<Fill>,
}

struct Fill {
    deployment_id: Uuid,
    wants: Option<Wants>,
    location: String,
    services: Vec<BuiltService>,
}

/// One service of a finished build.
#[derive(Debug)]
pub struct BuiltService {
    pub name: String,
    /// The folder of the repository that it was found in, when nobody has said one.
    pub root: Option<String>,
    /// `sha256:…`
    pub digest: String,
    pub builder: Option<String>,
    pub framework: Option<String>,
    pub runtime: String,
    pub start: Option<String>,
    /// The one that its image names.
    pub port: Option<u16>,
    pub image_bytes: Option<i64>,
    pub duration_ms: Option<i64>,
    /// What brings its tables up to date, before each release.
    pub release: Option<String>,
    /// The names under which its code reads its own address, and which part of it each takes.
    pub address: BTreeMap<String, String>,
    /// Its code takes a database only with TLS.
    pub database_tls: bool,
}

/// What a finished build hands to its deployment.
pub struct Built {
    pub services: Vec<BuiltService>,
    /// What these need beside their code.
    pub wants: Wants,
    pub config: Option<String>,
    pub migrations: Vec<(String, String)>,
    pub seed: Option<String>,
    /// The compose file whose services they are, with what lies beside it ([`crate::service::app_builds`]).
    pub compose: Option<String>,
    pub location: String,
}

/// The settings of a service as one deployment of it keeps them: the port of its image counts where nobody has set one,
/// and its names for its own address are there.
fn as_built(config: &Value, built: Option<&BuiltService>) -> Value {
    let mut config = config.clone();
    if let (Some(built), Some(keys)) = (built, config.as_object_mut()) {
        if let Some(port) = built.port {
            keys.entry("port").or_insert_with(|| json!(port));
        }
        if !built.address.is_empty() {
            keys.insert("address".to_owned(), json!(built.address));
        }
        if built.builder.as_deref().is_some_and(|builder| builder != "dockerfile") {
            keys.insert("template".to_owned(), json!(true));
        }
        if built.database_tls {
            keys.insert("database_tls".to_owned(), json!(true));
        }
    }
    config
}

/// Somebody said that this deployment begins with empty disks in the place of those that went with a lost server.
/// Without that it takes them from the newest backup first (compute.md "Disks").
async fn begin_empty(conn: &mut PgConnection, env: &EnvRow, deployment_id: Uuid) -> AppResult<()> {
    if env.kind == EnvironmentKind::Production {
        repo::app_backups::insert_update(conn, deployment_id, true, true).await?;
    }
    Ok(())
}

/// Files alone keep nothing: what a build made a static site of has no place for a disk.
fn site_with_disks(built: &[BuiltService], services: &[ServiceRow]) -> Option<String> {
    let site = built.iter().filter(|built| built.runtime == spec::STATIC_RUNTIME).find(|site| {
        let of_it = services.iter().find(|service| service.name == site.name);
        of_it.is_some_and(|service| ServiceConfig::from_stored(&service.config).disks.is_some())
    })?;
    Some(format!("`{}` is a static site, which has no disks: take `disks` out of its settings", site.name))
}

/// Records the images (services from the file, runtimes, migration files)
/// on a new deployment, or on the built one in `input.fill`. `Ok(None)`:
/// the built deployment is no longer building.
async fn apply(state: &AppState, audit: &AuditCtx, environment_id: Uuid, input: Images) -> AppResult<Option<Uuid>> {
    let images = &input.images;
    let migrations = &input.migrations;
    let mut tx = state.db.begin().await?;
    let env = repo::compute::lock_environment(&mut tx, environment_id).await?.ok_or_else(AppError::not_found)?;
    repo::projects::lock(&mut tx, env.project_id).await?.ok_or_else(AppError::not_found)?;
    // A built deployment keeps what was decided when it was created.
    let mut filled_approval = None;
    if let Some(fill) = &input.fill {
        match repo::compute::lock_building(&mut tx, fill.deployment_id).await? {
            Some(needs_approval) => filled_approval = Some(needs_approval),
            None => return Ok(None),
        }
    }
    let mut existing = repo::compute::services_of_project(&mut *tx, env.project_id).await?;
    if let Some(fill) = &input.fill {
        choice::over(&mut existing, &repo::compute::picked_for(&mut *tx, fill.deployment_id).await?);
    }

    // The file is strict: an unknown key fails the deployment and names it.
    let mut release_command = None;
    let parsed = match input.config.as_deref() {
        // The source of a build has none.
        None => Ok(input.fill.is_some().then(File::default)),
        Some(text) => config::parse_file(text).map(Some).map_err(|e| e.detail),
    };
    let resolved = parsed.and_then(|file| {
        if let Some(release) = file.as_ref().and_then(|f| f.release.as_ref()) {
            let service = release.service.clone().or_else(|| images.keys().next().cloned()).unwrap_or_default();
            if !images.contains_key(&service) {
                return Err(format!(
                    "oxarium.toml: `release.service` names `{service}`, which this deployment does not release"
                ));
            }
            release_command = Some(json!({ "command": release.command, "service_name": service, "state": "pending" }));
        } else if let Some((built, command)) =
            input.fill.iter().flat_map(|fill| &fill.services).find_map(|built| Some((built, built.release.as_ref()?)))
        {
            release_command = Some(json!({ "command": command, "service_name": built.name, "state": "pending" }));
        }
        resolve(file, &existing, input.fill.as_ref().map_or(&[], |fill| &fill.services))
    });

    let mut failure = None;
    match resolved {
        Err(detail) => failure = Some(("config_invalid", detail)),
        Ok(resolved) => {
            let known =
                |name: &str| existing.iter().any(|s| s.name == name) || resolved.create.iter().any(|(n, ..)| n == name);
            // The images of a compose file stand in it, and so do their disks and everything else.
            let of_a_file =
                |name: &str| existing.iter().any(|s| s.name == name && config::of_a_compose_file(&s.config));
            let code = |name: &str| match (known(name), of_a_file(name)) {
                (false, _) => Some("unknown_service"),
                (true, true) => Some("not_allowed"),
                (true, false) => None,
            };
            let unknown: Vec<FieldError> = images
                .keys()
                .filter_map(|name| Some(FieldError::new(format!("source.images.{name}"), code(name)?)))
                .collect();
            let (there, most) = repo::compute::service_room(&mut *tx, env.project_id).await?;
            let too_many = !resolved.create.is_empty()
                && there.saturating_add(i64::try_from(resolved.create.len()).unwrap_or(i64::MAX)) > most;
            let new: Vec<&str> = resolved.create.iter().map(|(name, ..)| name.as_str()).collect();
            let taken =
                if new.is_empty() { None } else { repo::addons::have_name(&mut *tx, env.project_id, &new).await? };
            if input.fill.is_some() && (!unknown.is_empty() || too_many) {
                // Nobody waits for an answer: the built deployment fails.
                let detail = match unknown.first() {
                    Some(first) if first.code == "not_allowed" => {
                        format!(
                            "the build produced `{}`, which is a service of the project's compose file",
                            first.field
                        )
                    }
                    Some(first) => {
                        format!("the build produced `{}`, which is not a service of the project", first.field)
                    }
                    None => "the project would have too many services".to_owned(),
                };
                failure = Some(("config_invalid", detail));
            } else if !unknown.is_empty() {
                return Err(AppError::validation(unknown));
            } else if too_many {
                return Err(crate::service::compute::too_many_services(most));
            } else if let Some(name) = taken {
                if input.fill.is_none() {
                    return Err(crate::service::compute::an_addon_has(&name));
                }
                let file = if resolved.unnamed { "" } else { "oxarium.toml: " };
                let detail = format!("{file}an add-on of the project is called `{name}` already");
                failure = Some(("config_invalid", detail));
            }
            // This version has them so. The project has when it is live ([`define`]).
            for (id, root, cfg, keys) in resolved.update {
                if let Some(row) = existing.iter_mut().find(|s| s.id == id) {
                    (row.root, row.config, row.config_keys_from_file) = (root, cfg.to_stored(), keys);
                }
            }
            let made_by = if resolved.unnamed { ServiceMaker::Build } else { ServiceMaker::File };
            for (name, kind, root, cfg, keys) in resolved.create.iter().filter(|_| failure.is_none()) {
                let row = repo::compute::insert_service(
                    &mut *tx,
                    &repo::compute::NewService {
                        id: Uuid::now_v7(),
                        project_id: env.project_id,
                        workspace_id: env.workspace_id,
                        name,
                        kind: *kind,
                        root,
                        config: &cfg.to_stored(),
                        keys_from_file: keys,
                        made_by,
                    },
                )
                .await?;
                repo::audit::insert(
                    &mut *tx,
                    &audit
                        .event(Some(env.workspace_id), "service.created")
                        .resource(Resource::new("service", row.id, &row.name))
                        .project(env.project_id)
                        .meta(json!({ "kind": kind, "from": if resolved.unnamed { "build" } else { "oxarium.toml" } })),
                )
                .await?;
                existing.push(row);
            }
        }
    }
    if let (None, Some(fill)) = (&failure, &input.fill) {
        failure = site_with_disks(&fill.services, &existing).map(|detail| ("config_invalid", detail));
    }

    let services: Vec<Planned> = if failure.is_some() {
        Vec::new()
    } else {
        images
            .iter()
            .filter_map(|(name, image)| {
                let row = existing.iter().find(|s| s.name == *name)?;
                let built = input.fill.as_ref().and_then(|f| f.services.iter().find(|b| b.name == *name));
                Some(Planned {
                    service_id: row.id,
                    name: row.name.clone(),
                    kind: row.kind,
                    image: image.clone(),
                    runtime: built.map_or_else(|| spec::CONTAINER_RUNTIME.to_owned(), |b| b.runtime.clone()),
                    config: as_built(&row.config, built),
                    reused: false,
                    built: built.is_some(),
                    builder: built.and_then(|b| b.builder.clone()),
                    framework: built.and_then(|b| b.framework.clone()),
                    start: built.and_then(|b| b.start.clone()),
                    image_bytes: built.and_then(|b| b.image_bytes),
                    duration_ms: built.and_then(|b| b.duration_ms),
                })
            })
            .collect()
    };
    let by_setting = repo::settings::production_needs_approval(&mut *tx, env.project_id).await?;
    let row = insert_plan(
        &mut tx,
        state,
        &Plan {
            env: &env,
            source_type: "images",
            source_deployment_id: None,
            source_kind: None,
            app_source_id: None,
            lost_disks: Lost::Refused,
            git: input.git.clone(),
            config_text: input.config.as_deref(),
            release_command,
            wants: input.fill.as_ref().and_then(|fill| fill.wants.clone()),
            needs_approval: filled_approval
                .unwrap_or(env.kind == EnvironmentKind::Production && (input.by_token || by_setting)),
            schema_newer: false,
            failure,
            services,
            by: &audit.actor,
            fill: input.fill.as_ref().map(|f| (f.deployment_id, f.location.as_str())),
        },
    )
    .await?;
    if input.empty_disks {
        begin_empty(&mut tx, &env, row.id).await?;
    }
    // In name order: the order they are applied in.
    for (i, file) in migrations.iter().enumerate() {
        repo::compute::insert_deployment_file(
            &mut *tx,
            row.id,
            &repo::compute::NewFile {
                kind: "migration",
                position: i32::try_from(i).unwrap_or(i32::MAX),
                name: &file.name,
                sha256: crate::crypto::sha256(file.sql.as_bytes()),
                sql: &file.sql,
            },
        )
        .await?;
    }
    if let Some(seed) = input.seed.as_deref() {
        repo::compute::insert_deployment_file(
            &mut *tx,
            row.id,
            &repo::compute::NewFile {
                kind: "seed",
                position: 0,
                name: "seed.sql",
                sha256: crate::crypto::sha256(seed.as_bytes()),
                sql: seed,
            },
        )
        .await?;
    }
    if input.fill.is_none() {
        audit_created(
            &mut tx,
            audit,
            &env,
            &row,
            "deployment.created",
            json!({ "services": images.keys().collect::<Vec<_>>(), "migration_files": migrations.len() }),
        )
        .await?;
    }
    if row.status == DeploymentStatus::Failed {
        audit_created(&mut tx, audit, &env, &row, "deployment.failed", json!({ "status_message": row.status_message }))
            .await?;
    }
    let id = row.id;
    Effects { attention: vec![env.id], ..Effects::default() }.commit(state, tx).await?;
    Ok(Some(id))
}

/// A service of a compose file with its image, as the next deployment starts it.
pub struct AppService {
    pub id: Uuid,
    pub name: String,
    /// Another one than its definition has when a new version of the file changes it.
    pub kind: ServiceKind,
    pub image: String,
    pub image_bytes: i64,
    pub config: Value,
    /// The deployment's own build has made its image,
    pub built: bool,
    /// and took so long.
    pub duration_ms: Option<i64>,
}

/// The services that a compose file starts together ([`crate::service::apps`]).
pub struct App {
    pub source_id: Uuid,
    pub services: Vec<AppService>,
    pub by_token: bool,
    /// Somebody has said yes to it already.
    pub approved: bool,
    pub lost_disks: Lost,
    pub git: Option<Value>,
    /// The deployment whose build has made some of the images, and where that was. None: a new one.
    pub fill: Option<(Uuid, String)>,
}

/// Records their deployment. The caller holds the environment's lock and has written the source.
pub async fn release_app(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    env: &EnvRow,
    app: App,
) -> AppResult<DeploymentRow> {
    let names: Vec<String> = app.services.iter().map(|service| service.name.clone()).collect();
    let planned = |service: AppService| Planned {
        service_id: service.id,
        name: service.name,
        kind: service.kind,
        image: service.image,
        runtime: spec::CONTAINER_RUNTIME.to_owned(),
        config: service.config,
        reused: false,
        built: service.built,
        builder: None,
        framework: None,
        start: None,
        image_bytes: Some(service.image_bytes),
        duration_ms: service.duration_ms,
    };
    let by_setting = repo::settings::production_needs_approval(&mut *conn, env.shown_project()).await?;
    let plan = Plan {
        env,
        source_type: "compose",
        source_deployment_id: None,
        source_kind: None,
        app_source_id: Some(app.source_id),
        lost_disks: app.lost_disks,
        git: app.git,
        config_text: None,
        release_command: None,
        wants: None,
        needs_approval: env.kind == EnvironmentKind::Production && !app.approved && (app.by_token || by_setting),
        schema_newer: false,
        failure: None,
        services: app.services.into_iter().map(planned).collect(),
        by: &audit.actor,
        fill: app.fill.as_ref().map(|(id, location)| (*id, location.as_str())),
    };
    let row = insert_plan(&mut *conn, state, &plan).await?;
    if app.fill.is_none() {
        audit_created(conn, audit, env, &row, "deployment.created", json!({ "services": names })).await?;
    }
    Ok(row)
}

/// A build ended well: the deployment takes its images, the configuration
/// file and the migrations found in the source, checked like a request's.
/// What does not pass fails the deployment (`config_invalid`).
pub async fn fill_built(state: &AppState, deployment_id: Uuid, built: Built) -> AppResult<()> {
    let Some(row) = repo::compute::deployment(&state.db, deployment_id).await? else { return Ok(()) };
    let env = repo::compute::environment(&state.db, row.environment_id).await?.ok_or_else(AppError::not_found)?;
    let registry = state.config.compute.registry_host.as_deref().unwrap_or_default();
    // The repository is ours to name; the builder only says the digest.
    let images: BTreeMap<String, String> = built
        .services
        .iter()
        .filter(|s| config::is_service_name(&s.name))
        .map(|s| (s.name.clone(), format!("{registry}/{}/{}@{}", env.project_ref, s.name, s.digest)))
        .collect();
    let mut errors = Vec::new();
    if images.len() != built.services.len() || images.values().any(|image| !is_image(image)) {
        errors.push(FieldError::new("services", "invalid_format"));
    }
    if built.config.as_ref().is_some_and(|c| c.len() > config::FILE_MAX_BYTES) {
        errors.push(FieldError::new("oxarium.toml", "too_long"));
    }
    let raw: Vec<(Option<String>, Option<String>)> =
        built.migrations.into_iter().map(|(name, sql)| (Some(name), Some(sql))).collect();
    let migrations = user_migrations::validate(&raw, "migrations", &mut errors);
    if built.seed.as_deref().is_some_and(|seed| seed.len() > SQL_MAX || seed.contains('\0')) {
        errors.push(FieldError::new("seed.sql", "invalid_format"));
    }
    if let Some(first) = errors.first() {
        let detail = format!("the build's output was refused: `{}` ({})", first.field, first.code);
        let mut tx = state.db.begin().await?;
        repo::compute::lock_environment(&mut tx, env.id).await?;
        if repo::compute::lock_building(&mut tx, deployment_id).await?.is_some() {
            let failed = Some(("config_invalid", detail.as_str()));
            repo::compute::fill_deployment(&mut tx, deployment_id, failed, None, None, None, None).await?;
            audit_created(
                &mut tx,
                &AuditCtx::system(),
                &env,
                &row,
                "deployment.failed",
                json!({ "status_message": "config_invalid" }),
            )
            .await?;
        }
        tx.commit().await?;
        return Ok(());
    }
    let input = Images {
        images,
        config: built.config,
        migrations,
        seed: built.seed,
        git: row.git.clone(),
        by_token: row.created_by_type == "token",
        // Said when it was created.
        empty_disks: false,
        fill: Some(Fill {
            deployment_id,
            wants: Some(built.wants).filter(|wants| !wants.is_empty()),
            location: built.location,
            services: built.services,
        }),
    };
    apply(state, &AuditCtx::system(), env.id, input).await?;
    Ok(())
}

/// A validated `git` or `upload` source.
struct BuildSource {
    stored: Value,
    /// upload: the archive's size.
    size: Option<u64>,
    /// git: the commit that the deployment shows when its caller names none.
    shown: Option<Value>,
}

fn is_hex(text: &str, len: usize) -> bool {
    text.len() == len && text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

async fn build_source(
    state: &AppState,
    caller: &Caller,
    env: &crate::repo::environments::EnvironmentRef,
    source: &crate::compute::model::SourceInput,
    errors: &mut Vec<FieldError>,
) -> AppResult<BuildSource> {
    let git = source.kind.as_deref() == Some("git");
    let offer = builds::offer(state).await?;
    let possible = if git { offer.github() } else { offer.upload };
    possible.map_err(builds_unavailable)?;
    // Builds by tokens use builder time before any approval.
    if caller.principal.is_token() {
        let (count, wait) = repo::builds::by_tokens_last_hour(&state.db, env.workspace_id).await?;
        if count >= i64::from(state.config.compute.build_rate_per_hour) {
            // Truncation is fine: a wait in seconds within the hour.
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            return Err(AppError::rate_limited(wait.unwrap_or(60.0).clamp(1.0, 3600.0).ceil() as u64));
        }
    }
    if git {
        let asked = crate::service::repository::source(state, env.project_id, source, errors).await?;
        return Ok(BuildSource { stored: asked.stored, size: None, shown: asked.shown });
    }
    match source.sha256.as_deref() {
        None => errors.push(FieldError::new("source.sha256", "required")),
        Some(sha) if !is_hex(sha, 64) => errors.push(FieldError::new("source.sha256", "invalid_format")),
        Some(_) => {}
    }
    let size = match source.size_bytes {
        None => {
            errors.push(FieldError::new("source.size_bytes", "required"));
            0
        }
        Some(n) if n < 1 => {
            errors.push(FieldError::new("source.size_bytes", "invalid_value"));
            0
        }
        Some(n) => u64::try_from(n).unwrap_or(u64::MAX),
    };
    if size > builds::SOURCE_MAX_BYTES {
        return Err(AppError::new(
            hyper::StatusCode::PAYLOAD_TOO_LARGE,
            ErrorCode::SourceTooLarge,
            "The source archive is larger than 100 MiB.",
        ));
    }
    Ok(BuildSource {
        stored: json!({ "type": "upload", "sha256": source.sha256, "size_bytes": size }),
        size: Some(size),
        shown: None,
    })
}

/// How a deployment begins that is built first.
struct Begin {
    /// The commit that its caller names.
    git: Option<Value>,
    disks: Disks,
    /// Apps of the repository that become services before it.
    apps: Vec<String>,
    /// The compose file of the repository that runs instead.
    compose: Asked,
}

/// Creates a deployment that waits for its upload (`awaiting_upload`) or,
/// for a git source, for a builder (`queued`).
async fn create_build(
    state: &AppState,
    by_token: bool,
    audit: &AuditCtx,
    env_ref: &crate::repo::environments::EnvironmentRef,
    mut build: BuildSource,
    begin: Begin,
) -> AppResult<DeploymentCreated> {
    let source_type = if build.size.is_some() { "upload" } else { "git" };
    let mut tx = state.db.begin().await?;
    let env = repo::compute::lock_environment(&mut tx, env_ref.id).await?.ok_or_else(AppError::not_found)?;
    // Refused before building, not after (the fill checks again, in `insert_plan`).
    crate::platform::free::ensure_active_room(&mut tx, state, env.workspace_id, env.shown_project()).await?;
    let takes_back = !begin.apps.is_empty();
    let file = app_builds::settle(&mut tx, state, audit, &env, begin.compose, takes_back, by_token).await?;
    if let Some(file) = &file {
        let lost = if begin.disks.empty { Lost::BeginEmpty } else { Lost::Refused };
        restores::may_begin(&mut tx, &env, lost).await?;
        build.stored["compose_file"] = json!(file);
    } else if begin.disks.without_backup {
        // Nothing waits for a backup of services that were made one by one.
        return Err(AppError::field("without_backup", "not_allowed"));
    }
    // What a person picks for production is how the project is set up from now on. An API token waits for a yes with it,
    // and another environment goes on with it by itself.
    let production = env.kind == EnvironmentKind::Production;
    let mut picked =
        if production || file.is_some() { Vec::new() } else { repo::compute::picked_in(&mut *tx, env.id).await? };
    if !begin.apps.is_empty() {
        choice::settle(&mut tx, audit, &env, &begin.apps, &mut picked).await?;
    }
    if production && !by_token {
        choice::keep(&mut tx, audit, &env, &std::mem::take(&mut picked)).await?;
    }
    let by_setting = repo::settings::production_needs_approval(&mut *tx, env.project_id).await?;
    let status = if build.size.is_some() { DeploymentStatus::AwaitingUpload } else { DeploymentStatus::Queued };
    let plan = Plan {
        env: &env,
        source_type,
        source_deployment_id: None,
        source_kind: None,
        app_source_id: None,
        lost_disks: Lost::Refused,
        git: begin.git.or(build.shown.take()),
        config_text: None,
        release_command: None,
        wants: None,
        needs_approval: env.kind == EnvironmentKind::Production && (by_token || by_setting),
        schema_newer: false,
        failure: None,
        services: Vec::new(),
        by: &audit.actor,
        fill: None,
    };
    let row = insert_new(&mut tx, &plan, status, None, None).await?;
    if !picked.is_empty() {
        repo::compute::set_picked(&mut *tx, row.id, &picked).await?;
    }
    if begin.disks.empty {
        begin_empty(&mut tx, &env, row.id).await?;
    } else if begin.disks.without_backup {
        repo::app_backups::insert_update(&mut *tx, row.id, true, false).await?;
    }
    repo::compute::close_superseded_approvals(&mut *tx, env.id, row.id).await?;
    repo::compute::supersede_open(&mut *tx, env.id, row.id).await?;
    let key = builds::source_key(row.id);
    if build.size.is_some() {
        build.stored["key"] = json!(key);
    }
    repo::builds::insert(
        &mut *tx,
        &repo::builds::NewBuild {
            deployment_id: row.id,
            workspace_id: env.workspace_id,
            project_id: env.project_id,
            environment_id: env.id,
            source: &build.stored,
            by_token,
            queued: build.size.is_none(),
        },
    )
    .await?;
    let mut said = json!({ "source": source_type });
    if let Some(file) = &file {
        said["compose_file"] = json!(file);
    }
    audit_created(&mut tx, audit, &env, &row, "deployment.created", said).await?;
    tx.commit().await?;
    let upload = match build.size {
        Some(size) => {
            let storage = crate::compute::logs::storage(state).ok_or_else(no_bucket)?;
            let url = storage.presign_put(&key, Some(size), builds::UPLOAD_VALID);
            let expires = OffsetDateTime::now_utc() + builds::UPLOAD_VALID;
            Some(json!({
                "url": url.as_str(),
                "headers": {},
                "expires_at": expires.format(&time::format_description::well_known::Rfc3339).map_err(AppError::internal)?,
            }))
        }
        None => {
            builds::kick(state);
            None
        }
    };
    Ok(DeploymentCreated { deployment: load_view(state, row.id).await?, upload })
}

fn reuse(services: &[DeploymentServiceRow]) -> Vec<Planned> {
    services
        .iter()
        .filter_map(|s| {
            Some(Planned {
                service_id: s.service_id,
                name: s.service_name.clone(),
                kind: s.kind,
                image: s.image.clone()?,
                runtime: s.runtime.clone().unwrap_or_else(|| spec::CONTAINER_RUNTIME.to_owned()),
                config: s.config.clone(),
                reused: true,
                built: false,
                builder: None,
                framework: s.framework.clone(),
                start: None,
                image_bytes: None,
                duration_ms: None,
            })
        })
        .collect()
}

/// `POST /v1/deployments/{id}/promote`.
pub async fn promote(state: &AppState, caller: &Caller, id: Uuid, req: PromoteRequest) -> AppResult<Deployment> {
    let (source, access) = deployment_access(state, caller, id).await?;
    access.require_in_project(Action::DeploymentWrite, source.project_id)?;
    ensure_enabled(state)?;
    let target = match req.environment_id.as_deref() {
        None => repo::compute::production_environment(&state.db, source.project_id).await?,
        Some(raw) => {
            let id = parse_uuid(raw).ok_or_else(|| AppError::field("environment_id", "invalid_format"))?;
            repo::compute::environment(&state.db, id).await?.filter(|e| e.project_id == source.project_id)
        }
    }
    .ok_or_else(|| AppError::field("environment_id", "not_found"))?;
    let not_promotable = |detail: &str| AppError::conflict(ErrorCode::DeploymentNotPromotable, detail);
    if source.status != DeploymentStatus::Ready {
        return Err(not_promotable("Only a ready deployment can be promoted."));
    }
    if target.id == source.environment_id {
        return Err(not_promotable("A deployment cannot be promoted into its own environment."));
    }

    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    let env = repo::compute::lock_environment(&mut tx, target.id).await?.ok_or_else(AppError::not_found)?;
    if repo::settings::is_pruned(&mut *tx, source.id).await? {
        return Err(not_promotable("The images of this deployment are past retention."));
    }
    let services = reuse(&repo::compute::deployment_services(&mut *tx, &[source.id]).await?);
    if services.is_empty() {
        return Err(not_promotable("The deployment has no images to promote."));
    }
    let by_setting = repo::settings::production_needs_approval(&mut *tx, env.project_id).await?;
    let row = insert_plan(
        &mut tx,
        state,
        &Plan {
            env: &env,
            source_type: "deployment",
            source_deployment_id: Some(source.id),
            source_kind: Some(PROMOTE_KIND),
            app_source_id: source.app_source_id,
            lost_disks: Lost::Refused,
            git: source.git.clone(),
            config_text: None,
            // Planned and run again against the target's database.
            release_command: source.release_command.clone().map(|mut command| {
                command["state"] = json!("pending");
                command
            }),
            // Another environment, which may have none of it yet.
            wants: source.wants.map(|wants| wants.0),
            needs_approval: env.kind == EnvironmentKind::Production && (caller.principal.is_token() || by_setting),
            schema_newer: false,
            failure: None,
            services,
            by: &audit.actor,
            fill: None,
        },
    )
    .await?;
    repo::migrations::copy_deployment_files(&mut *tx, source.id, row.id).await?;
    audit_created(
        &mut tx,
        &audit,
        &env,
        &row,
        "deployment.promoted",
        json!({ "from_deployment_id": source.id, "from_environment_id": source.environment_id }),
    )
    .await?;
    let id = row.id;
    Effects { attention: vec![env.id], ..Effects::default() }.commit(state, tx).await?;
    load_view(state, id).await
}

fn no_rollback_target() -> AppError {
    AppError::conflict(ErrorCode::NoRollbackTarget, "There is no earlier ready deployment to roll back to.")
}

/// `POST /v1/environments/{id}/rollback`: a new deployment with the images
/// of an earlier ready one. Never needs approval; never undoes a migration.
pub async fn rollback(
    state: &AppState,
    caller: &Caller,
    environment_id: Uuid,
    req: RollbackRequest,
) -> AppResult<Deployment> {
    let (env_ref, access) = environment_access(state, caller, environment_id).await?;
    access.require_in_project(Action::DeploymentWrite, env_ref.project_id)?;
    ensure_enabled(state)?;
    let wanted = match req.deployment_id.as_deref() {
        None => None,
        Some(raw) => Some(parse_uuid(raw).ok_or_else(|| AppError::field("deployment_id", "invalid_format"))?),
    };

    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    let env = repo::compute::lock_environment(&mut tx, env_ref.id).await?.ok_or_else(AppError::not_found)?;
    let active = match env.active_deployment_id {
        Some(id) => repo::compute::deployment(&mut *tx, id).await?,
        None => None,
    };
    let target = match wanted {
        Some(id) => repo::compute::deployment(&mut *tx, id)
            .await?
            .filter(|d| d.environment_id == env.id)
            .ok_or_else(|| AppError::field("deployment_id", "not_found"))?,
        None => {
            let Some(active) = active.as_ref() else { return Err(no_rollback_target()) };
            repo::compute::previous_ready(&mut *tx, env.id, Some(active.number))
                .await?
                .ok_or_else(no_rollback_target)?
        }
    };
    if Some(target.id) == env.active_deployment_id {
        return Err(no_rollback_target());
    }
    let row = roll_back_to(&mut tx, state, &env, &target, &audit.actor, Lost::Refused).await?;
    let row = row.ok_or_else(no_rollback_target)?;
    audit_created(
        &mut tx,
        &audit,
        &env,
        &row,
        "deployment.rolled_back",
        json!({ "to_deployment_id": target.id, "to_number": target.number }),
    )
    .await?;
    let id = row.id;
    Effects { attention: vec![env.id], ..Effects::default() }.commit(state, tx).await?;
    load_view(state, id).await
}

/// A deployment with the images of an earlier one of the environment. `Ok(None)`: it never became ready, or
/// its images are gone. The caller holds the environment's lock and audits.
pub async fn roll_back_to(
    conn: &mut PgConnection,
    state: &AppState,
    env: &EnvRow,
    target: &DeploymentRow,
    by: &Actor,
    lost_disks: Lost,
) -> AppResult<Option<DeploymentRow>> {
    // Past retention: its images may be gone.
    if target.status != DeploymentStatus::Ready || repo::settings::is_pruned(&mut *conn, target.id).await? {
        return Ok(None);
    }
    let services = repo::compute::deployment_services(&mut *conn, &[target.id]).await?;
    roll_back_services(conn, state, env, target, &services, by, lost_disks).await
}

/// The same with these services: each may be as another deployment before `target` has left it. The caller has seen to
/// it that their images are there.
pub(super) async fn roll_back_services(
    conn: &mut PgConnection,
    state: &AppState,
    env: &EnvRow,
    target: &DeploymentRow,
    services: &[DeploymentServiceRow],
    by: &Actor,
    lost_disks: Lost,
) -> AppResult<Option<DeploymentRow>> {
    let services = reuse(services);
    if services.is_empty() {
        return Ok(None);
    }
    let schema_newer = repo::migrations::schema_newer_than(&mut *conn, env.id, target.number).await?;
    let row = insert_plan(
        conn,
        state,
        &Plan {
            env,
            source_type: "deployment",
            source_deployment_id: Some(target.id),
            source_kind: Some("rollback"),
            app_source_id: target.app_source_id,
            lost_disks,
            git: target.git.clone(),
            config_text: None,
            // No migrations and no release command: a rollback never
            // undoes or repeats either.
            release_command: None,
            wants: None,
            needs_approval: false,
            schema_newer,
            failure: None,
            services,
            by,
            fill: None,
        },
    )
    .await?;
    Ok(Some(row))
}

/// A `restart` deployment: the images each runtime runs now, released again
/// with the variables as they are then. `only`: these services. `Ok(None)`:
/// nothing to restart, or (`explicit == false`) another deployment is in
/// progress. The caller holds the environment's lock and audits.
pub async fn restart_locked(
    conn: &mut PgConnection,
    state: &AppState,
    env: &EnvRow,
    only: Option<&[Uuid]>,
    by: &Actor,
    explicit: bool,
    lost_disks: Lost,
) -> AppResult<Option<Uuid>> {
    let runtimes = repo::compute::runtimes_of_environment(&mut *conn, env.id).await?;
    if let Some(only) = only
        && explicit
        && only.iter().any(|id| !runtimes.iter().any(|r| r.service_id == *id))
    {
        return Err(AppError::field("service_ids", "not_found"));
    }
    let services: Vec<Planned> = runtimes
        .iter()
        .filter(|r| only.is_none_or(|ids| ids.contains(&r.service_id)))
        .filter_map(|r| {
            Some(Planned {
                service_id: r.service_id,
                name: r.service_name.clone(),
                kind: r.kind,
                image: r.image.clone()?,
                runtime: r.runtime.clone().unwrap_or_else(|| spec::CONTAINER_RUNTIME.to_owned()),
                config: r.config.clone(),
                reused: true,
                built: false,
                builder: None,
                framework: None,
                start: None,
                image_bytes: None,
                duration_ms: None,
            })
        })
        .collect();
    if services.is_empty() {
        return Ok(None);
    }
    let open = repo::compute::open_deployments(&mut *conn, env.id).await?;
    if explicit && !open.is_empty() {
        return Err(AppError::conflict(
            ErrorCode::DeploymentInProgress,
            "A deployment of this environment is in progress.",
        ));
    }
    // After a rotation (compute.md): a deployment that migrates or releases goes on, and the
    // release that serves when it ends restarts then if its values are old. One that only waits
    // (upload, build, approval) stays, and the serving release restarts now. A rotation restart
    // that has not taken its variables yet takes the newest ones: no second one.
    if !explicit
        && open.iter().any(|d| {
            matches!(d.status, DeploymentStatus::Migrating | DeploymentStatus::Releasing)
                || (d.is_rotation_restart() && d.variables_version.is_none())
        })
    {
        return Ok(None);
    }
    // What has lost its disks waits for them, or for a person's word: a password is no reason to begin.
    if !explicit && lost_disks != Lost::ComeBack {
        let settings = || services.iter().map(|s| (s, ServiceConfig::from_stored(&s.config)));
        let an_app = settings().any(|(_, config)| config.compose.is_some());
        let used: Vec<String> =
            settings().flat_map(|(s, config)| config.disks_of(&s.name)).map(|(disk, _)| disk).collect();
        let disks = repo::apps::volumes(&mut *conn, env.id).await?;
        if disks.iter().any(|disk| disk.lost_at.is_some() && (an_app || used.contains(&disk.key))) {
            return Ok(None);
        }
    }
    let source = runtimes.iter().find_map(|r| r.deployment_id).or(env.active_deployment_id);
    // Services of a compose file get their containers from the file that runs now.
    let of_a_file = |r: &&RuntimeRow| {
        services.iter().any(|s| s.service_id == r.service_id) && ServiceConfig::from_stored(&r.config).compose.is_some()
    };
    let running = runtimes.iter().filter(of_a_file).find_map(|r| r.deployment_id);
    let app_source_id = match running {
        Some(id) => repo::compute::deployment(&mut *conn, id).await?.and_then(|d| d.app_source_id),
        None => None,
    };
    let row = insert_plan(
        conn,
        state,
        &Plan {
            env,
            source_type: "deployment",
            source_deployment_id: source,
            source_kind: Some(repo::compute::RESTART_KIND),
            app_source_id,
            lost_disks,
            git: None,
            config_text: None,
            release_command: None,
            wants: None,
            needs_approval: false,
            schema_newer: false,
            failure: None,
            services,
            by,
            fill: None,
        },
    )
    .await?;
    if lost_disks == Lost::BeginEmpty {
        begin_empty(conn, env, row.id).await?;
    }
    Ok(Some(row.id))
}

/// After a managed variable was rotated: the services of these
/// environments restart (rolling) so that they connect with the new value.
/// Skipped while a deployment is in progress there (`config_stale` stays
/// true until the next deployment or restart).
pub async fn restart_after_rotation(state: &AppState, environment_ids: &[Uuid]) {
    if !state.config.compute.enabled() {
        return;
    }
    let by = Actor::system();
    for id in environment_ids {
        let done: AppResult<()> = async {
            let mut tx = state.db.begin().await?;
            let Some(env) = repo::compute::lock_environment(&mut tx, *id).await? else { return Ok(()) };
            let Some(deployment) = restart_locked(&mut tx, state, &env, None, &by, false, Lost::Refused).await? else {
                return Ok(());
            };
            let audit = AuditCtx::system();
            repo::audit::insert(
                &mut *tx,
                &audit
                    .event(Some(env.workspace_id), "service.restarted")
                    .resource(Resource::new("environment", env.id, &env.name))
                    .project(env.project_id)
                    .meta(json!({ "deployment_id": deployment, "cause": "managed_variable_rotated" })),
            )
            .await?;
            tx.commit().await?;
            crate::compute::attention(state, &[*id]).await;
            Ok(())
        }
        .await;
        if let Err(err) = done {
            tracing::warn!(environment_id = %id, error = ?err, "restart after a variable rotation failed");
        }
    }
}

/// `POST /v1/deployments/{id}/start`: the source archive is uploaded; the
/// deployment is queued. `409 conflict` when it does not wait for an upload
/// (never did, or `start` was already called).
pub async fn start(state: &AppState, caller: &Caller, id: Uuid) -> AppResult<Deployment> {
    let (row, access) = deployment_access(state, caller, id).await?;
    access.require_in_project(Action::DeploymentWrite, row.project_id)?;
    ensure_enabled(state)?;
    if row.status != DeploymentStatus::AwaitingUpload {
        return Err(AppError::conflict(ErrorCode::Conflict, "The deployment is not waiting for an upload."));
    }
    let storage = crate::compute::logs::storage(state).ok_or_else(no_bucket)?;
    let key = builds::source_key(id);
    let expected = repo::builds::source_size(&state.db, id).await?;
    // The signed length makes any other size impossible; a missing object
    // means nothing was uploaded.
    match storage.size(&key).await.map_err(AppError::internal)? {
        Some(size) if Some(size) == expected.and_then(|n| u64::try_from(n).ok()) => {}
        _ => return Err(AppError::conflict(ErrorCode::Conflict, "The source archive has not been uploaded.")),
    }
    let mut tx = state.db.begin().await?;
    repo::compute::lock_environment(&mut tx, row.environment_id).await?.ok_or_else(AppError::not_found)?;
    if !repo::builds::set_deployment_queued(&mut *tx, id).await? || !repo::builds::set_queued(&mut *tx, id).await? {
        return Err(AppError::conflict(ErrorCode::Conflict, "The deployment is not waiting for an upload."));
    }
    tx.commit().await?;
    builds::kick(state);
    load_view(state, id).await
}

/// `POST /v1/deployments/{id}/cancel`: until `migrating` starts, and an app's update while it waits for its images.
pub async fn cancel(state: &AppState, caller: &Caller, id: Uuid) -> AppResult<Deployment> {
    let (row, access) = deployment_access(state, caller, id).await?;
    access.require_in_project(Action::DeploymentWrite, row.project_id)?;
    ensure_enabled(state)?;
    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    let env = repo::compute::lock_environment(&mut tx, row.environment_id).await?.ok_or_else(AppError::not_found)?;
    let row = repo::compute::deployment(&mut *tx, id).await?.ok_or_else(AppError::not_found)?;
    // The controller starts its first container under the same lock.
    let waits = matches!(row.status, DeploymentStatus::Planned | DeploymentStatus::Releasing)
        && repo::compute::awaited_images(&mut *tx, id).await?.is_some();
    if !row.status.is_cancelable() && !waits {
        return Err(if row.status.is_final() {
            AppError::conflict(ErrorCode::Conflict, "The deployment is already finished.")
        } else {
            AppError::conflict(
                ErrorCode::DeploymentInProgress,
                "The deployment is past the point where it can be canceled (migrations or the release started).",
            )
        });
    }
    call_off(&mut tx, state, &audit, &env, &row, waits).await?.commit(state, tx).await?;
    load_view(state, id).await
}

/// Ends a deployment that has not ended. `begun`: the controller may hold something for it, and that is given back.
/// The caller holds its environment.
pub(super) async fn call_off(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    env: &EnvRow,
    row: &DeploymentRow,
    begun: bool,
) -> AppResult<Effects> {
    if let Some(approval_id) = row.approval_id {
        // Nothing is left to approve (approval rows are locked before deployment rows).
        let note = Some("The deployment was canceled.");
        repo::approvals::decide(&mut *conn, approval_id, ApprovalStatus::Rejected, &audit.actor, note).await?;
    }
    // A build that runs for it ends now, not with the next minute.
    let room_for_builds = matches!(row.status, DeploymentStatus::Queued | DeploymentStatus::Building);
    let mut effects = Effects { attention: vec![env.id], room_for_builds, ..Effects::default() };
    if begun {
        effects.merge(crate::compute::controller::take_back(&mut *conn, state, env, row).await?);
    }
    let canceled = DeploymentStatus::Canceled;
    repo::compute::set_deployment_status(&mut *conn, row.id, &[row.status], canceled, None, None).await?;
    audit_created(conn, audit, env, row, "deployment.canceled", json!({ "from_status": row.status })).await?;
    Ok(effects)
}

/// Applies an approved `deployment.release`: the deployment continues with
/// `migrating`. A deployment that was canceled or superseded meanwhile
/// stays as it is (`applied: false`).
pub async fn apply_approved(conn: &mut PgConnection, locked: &repo::approvals::Locked) -> AppResult<(Value, Effects)> {
    let Some(deployment_id) = locked.deployment_id else {
        return Err(AppError::internal("deployment approval without a deployment"));
    };
    let next = match repo::compute::deployment(&mut *conn, deployment_id).await? {
        Some(deployment) => crate::compute::controller::approved(conn, &deployment).await?,
        None => DeploymentStatus::Migrating,
    };
    let waits = [DeploymentStatus::AwaitingApproval];
    let applied = repo::compute::set_deployment_status(&mut *conn, deployment_id, &waits, next, None, None).await?;
    let effects = Effects { attention: vec![locked.environment()?], ..Effects::default() };
    Ok((json!({ "applied": applied, "deployment_id": deployment_id }), effects))
}

/// A deployment of a commit of the project's linked repository, made by a
/// push or a pull request (`trigger`): no caller, the actor is the system with
/// who pushed in `git`.
pub async fn deploy_git(
    state: &AppState,
    environment_id: Uuid,
    stored: Value,
    git: Value,
    trigger: &str,
) -> AppResult<Uuid> {
    let env_ref = repo::environments::get_ref(&state.db, environment_id).await?.ok_or_else(AppError::not_found)?;
    let build = BuildSource { stored, size: None, shown: None };
    let begin = Begin { git: Some(git), disks: Disks::default(), apps: Vec::new(), compose: Asked::default() };
    let created = create_build(state, false, &AuditCtx::system(), &env_ref, build, begin).await?;
    repo::github::set_trigger(&state.db, created.deployment.id, trigger).await?;
    Ok(created.deployment.id)
}

#[cfg(test)]
mod tests {
    use super::is_image;

    #[test]
    fn images_are_digest_pinned_references() {
        let digest = "a".repeat(64);
        assert!(is_image(&format!("registry.example/acme/web@sha256:{digest}")));
        assert!(is_image(&format!("localhost:5000/web:d-1@sha256:{digest}")));
        for bad in [
            "registry.example/acme/web:latest".to_owned(),
            format!("registry.example/acme/web@sha256:{}", "a".repeat(63)),
            format!("registry.example/acme/web@sha256:{}", "A".repeat(64)),
            format!("@sha256:{digest}"),
            format!("-registry.example/web@sha256:{digest}"),
            format!("/web@sha256:{digest}"),
            format!("registry.example/we b@sha256:{digest}"),
            format!("registry.example/web?x=1@sha256:{digest}"),
            format!("{}@sha256:{digest}", "a".repeat(600)),
        ] {
            assert!(!is_image(&bad), "{bad}");
        }
    }
}
