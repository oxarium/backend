//! Services and what each environment runs of them (compute.md "Resource
//! model", "Tiers and sizing", "Permissions and approvals").
//!
//! Every change of an environment locks its row first (0005, lock order)
//! and queues it for the deployment controller after the commit.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::apps::restores::Lost;
use crate::compute::config::{self, ServiceConfig};
use crate::compute::model::{
    AdminUpdateRuntimeRequest, CreateServiceRequest, CronRun, DeleteServiceRequest, ProjectSummary, RestartRequest,
    Service, ServiceInstance, ServiceList, ServiceResources, ServiceRuntime, SummaryActivity, SummaryApprovals,
    SummaryCompute, SummaryDatabase, SummaryDeployment, UpdateRuntimeRequest, UpdateServiceRequest,
};
use crate::compute::sizes::{self, Availability};
use crate::compute::{choice, controller, ensure_enabled, hostnames, release, spec};
use crate::config::{ComputeConfig, Sandbox};
use crate::domain::{Actor, ApprovalAction, EnvironmentKind, ServiceKind, ServiceMaker, ServiceTier};
use crate::effects::Effects;
use crate::error::{AppError, AppResult, ErrorCode, FieldError, unique_violation};
use crate::models::Approval;
use crate::policy::{Access, Action, workspace_access};
use crate::principal::Caller;
use crate::repo::audit::Resource;
use crate::repo::compute::{AppInstanceRow, CronRunRow, EnvRow, RuntimeRow, ServiceRow};
use crate::repo::{self};
use crate::service::environments::environment_access;
use crate::service::projects::project_access;
use crate::service::variables::Outcome;
use crate::service::{AuditCtx, deployments};
use crate::state::AppState;

const RESOURCES_CPU: std::ops::RangeInclusive<i64> = 50..=4000;
const RESOURCES_MEMORY: std::ops::RangeInclusive<i64> = (32 << 20)..=(8 << 30);
const SLEEP_RANGE: std::ops::RangeInclusive<i64> = 60..=86_400;

// ------------------------------------------------------------------ service definitions

fn service_view(row: ServiceRow) -> Service {
    let config = ServiceConfig::from_stored(&row.config);
    Service {
        id: row.id,
        project_id: row.project_id,
        name: row.name,
        kind: row.kind,
        root: row.root,
        config: config.view(row.kind),
        config_keys_from_file: row.config_keys_from_file,
        created_at: row.created_at,
        updated_at: row.updated_at,
    }
}

pub fn name_taken() -> AppError {
    AppError::conflict(ErrorCode::NameTaken, "A service with this name already exists in the project.")
}

/// A service of the project cannot be called like something of its add-ons: they share a network.
pub fn an_addon_has(name: &str) -> AppError {
    AppError::conflict(ErrorCode::NameTaken, format!("An add-on of this project is called `{name}`."))
}

pub fn too_many_services(most: i64) -> AppError {
    AppError::conflict(ErrorCode::Conflict, format!("A project has at most {most} services."))
}

/// What stands in the way of disks beside a compose file: a restore brings all of an environment back at once.
pub(super) fn disks_of_the_file() -> AppError {
    AppError::conflict(
        ErrorCode::Conflict,
        "A service of this project has disks of its own. Install the app into another project.",
    )
}

/// The project of a service that keeps `disks`: an app has those of its compose file and no others.
async fn ensure_no_app(conn: &mut PgConnection, project_id: Uuid, config: &ServiceConfig) -> AppResult<()> {
    if config.disks.is_some() && repo::apps::app(&mut *conn, project_id).await?.is_some() {
        return Err(AppError::field("config.disks", "not_allowed"));
    }
    Ok(())
}

fn config_errors(errors: Vec<config::KeyError>) -> AppResult<()> {
    if errors.is_empty() {
        return Ok(());
    }
    Err(AppError::validation(errors.into_iter().map(|e| FieldError::new(e.key, e.code)).collect()))
}

/// The service, the project that it is seen in, and what the caller may do in the one that it is a part of.
async fn service_access(state: &AppState, caller: &Caller, service_id: Uuid) -> AppResult<(ServiceRow, Uuid, Access)> {
    let shown = repo::compute::shown_service(&state.db, service_id).await?.ok_or_else(AppError::not_found)?;
    let access = workspace_access(&state.db, &caller.principal, shown.row.workspace_id).await?;
    access.ensure_project_visible(shown.shown_project_id)?;
    let access = access.within(shown.row.project_id);
    Ok((shown.row, shown.shown_project_id, access))
}

pub async fn list_services(state: &AppState, caller: &Caller, project_id: Uuid) -> AppResult<ServiceList> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::ComputeRead, project.id)?;
    ensure_enabled(state)?;
    let rows = repo::compute::services_of_project(&state.db, project.id).await?;
    let choice = match repo::apps::compose_file_of(&state.db, project.id).await? {
        // Something else runs in their place.
        Some(_) => None,
        None => repo::compute::newest_choice(&state.db, project.id).await?,
    };
    let found = match choice {
        Some(choice) => {
            // One that only a preview has, or that waits for a yes, can still follow in production.
            let there = repo::compute::services_in_production(&state.db, project.id).await?;
            let its = rows.iter().filter(|row| row.made_by != ServiceMaker::File || there.contains(&row.id));
            choice::not_running(choice, &its.cloned().collect::<Vec<_>>())
        }
        None => Vec::new(),
    };
    Ok(ServiceList { data: rows.into_iter().map(service_view).collect(), found })
}

/// `POST /v1/projects/{id}/services`. The next build in production has it too, so a token waits for a yes.
pub async fn create_service(
    state: &AppState,
    caller: &Caller,
    project_id: Uuid,
    req: CreateServiceRequest,
) -> AppResult<Outcome<Service>> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::ServiceWrite, project.id)?;
    ensure_enabled(state)?;
    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    let service = add_service(&mut tx, &audit, project.id, project.workspace_id, &req, json!({})).await?;
    if !caller.principal.is_token() {
        tx.commit().await?;
        return Ok(Outcome::Applied(service));
    }
    tx.rollback().await?;
    let root = req.root.as_deref().filter(|root| *root != ".");
    let said = in_words(root, req.config.iter().flatten());
    let detail = format!("New {} {}, from the next deployment on{said}", service.kind, service.name);
    let params = json!({ "service": req });
    hold_definition(state, &audit, project.id, (None, &service.name), Ask { detail, params, fingerprint: None }).await
}

/// `root` and the keys of `config` that somebody says of a service, for whoever has to say yes to them.
fn in_words<'a>(root: Option<&str>, config: impl Iterator<Item = (&'a String, &'a Value)>) -> String {
    let root = root.map(|root| format!("root {root:?}"));
    let config = config.map(|(key, value)| match value {
        Value::Null => format!("{key} by itself"),
        // What cannot be seen of it is written out.
        Value::String(text) => format!("{key} {text:?}"),
        value => format!("{key} {value}"),
    });
    let said: Vec<String> = root.into_iter().chain(config).collect();
    if said.is_empty() { String::new() } else { format!(": {}", said.join(", ")) }
}

/// What a token says about how the project is built and started: a person answers it, as for production.
async fn hold_definition(
    state: &AppState,
    audit: &AuditCtx,
    project_id: Uuid,
    service: (Option<Uuid>, &str),
    ask: Ask,
) -> AppResult<Outcome<Service>> {
    let env = repo::compute::production_environment(&state.db, project_id).await?.ok_or_else(AppError::not_found)?;
    let approval = hold_for(state, audit, &env, ApprovalAction::ServiceUpdate, service, ask).await?;
    Ok(Outcome::HeldForApproval(Box::new(approval)))
}

/// Adds a service to the project, or says why not.
async fn add_service(
    conn: &mut PgConnection,
    audit: &AuditCtx,
    project_id: Uuid,
    workspace_id: Uuid,
    req: &CreateServiceRequest,
    extra: Value,
) -> AppResult<Service> {
    let mut errors = Vec::new();
    let name = match req.name.as_deref() {
        None => {
            errors.push(FieldError::new("name", "required"));
            ""
        }
        Some(name) if !config::is_service_name(name) => {
            errors.push(FieldError::new("name", "invalid_format"));
            ""
        }
        Some(name) => name,
    };
    let kind = match req.kind.as_deref().map(ServiceKind::parse) {
        None => {
            errors.push(FieldError::new("kind", "required"));
            None
        }
        Some(None) => {
            errors.push(FieldError::new("kind", "invalid_format"));
            None
        }
        Some(kind) => kind,
    };
    let root = req.root.as_deref().unwrap_or(".");
    if !config::is_root(root) {
        errors.push(FieldError::new("root", "invalid_format"));
    }
    let mut cfg = ServiceConfig::default();
    if let (Some(kind), Some(patch)) = (kind, req.config.as_ref()) {
        let mut key_errors = Vec::new();
        cfg.apply(patch, kind, "config", &mut key_errors);
        errors.extend(key_errors.into_iter().map(|e| FieldError::new(e.key, e.code)));
    }
    let Some(kind) = kind.filter(|_| errors.is_empty()) else { return Err(AppError::validation(errors)) };

    // Serializes creations in one project (the count below).
    repo::projects::lock(&mut *conn, project_id).await?.ok_or_else(AppError::not_found)?;
    if let Some(file) = repo::apps::compose_file_of(&mut *conn, project_id).await? {
        let detail = format!("`{file}` in the project's repository says what its services are. Add this one there.");
        return Err(AppError::conflict(ErrorCode::Conflict, detail));
    }
    let (services, most) = repo::compute::service_room(&mut *conn, project_id).await?;
    if services >= most {
        return Err(too_many_services(most));
    }
    if let Some(name) = repo::addons::have_name(&mut *conn, project_id, &[name]).await? {
        return Err(an_addon_has(&name));
    }
    ensure_no_app(&mut *conn, project_id, &cfg).await?;
    let stored = cfg.to_stored();
    let row = match repo::compute::insert_service(
        &mut *conn,
        &repo::compute::NewService {
            id: Uuid::now_v7(),
            project_id,
            workspace_id,
            name,
            kind,
            root,
            config: &stored,
            keys_from_file: &[],
            made_by: ServiceMaker::Person,
        },
    )
    .await
    {
        Ok(row) => row,
        Err(err) if unique_violation(&err) == Some(repo::compute::SERVICE_NAME_CONSTRAINT) => return Err(name_taken()),
        Err(err) => return Err(err.into()),
    };
    repo::audit::insert(
        &mut *conn,
        &audit
            .event(Some(workspace_id), "service.created")
            .resource(Resource::new("service", row.id, &row.name))
            .project(project_id)
            .meta(with(json!({ "kind": kind }), extra)),
    )
    .await?;
    Ok(service_view(row))
}

/// `meta` of an audit event and what else belongs to it.
fn with(mut meta: Value, extra: Value) -> Value {
    if let (Value::Object(meta), Value::Object(extra)) = (&mut meta, extra) {
        meta.extend(extra);
    }
    meta
}

pub async fn get_service(state: &AppState, caller: &Caller, service_id: Uuid) -> AppResult<Service> {
    let (row, project_id, access) = service_access(state, caller, service_id).await?;
    access.require_in_project(Action::ComputeRead, row.project_id)?;
    ensure_enabled(state)?;
    Ok(Service { project_id, ..service_view(row) })
}

/// `PATCH /v1/services/{id}`. The next build in production has it so, and a token waits for a yes.
pub async fn update_service(
    state: &AppState,
    caller: &Caller,
    service_id: Uuid,
    req: UpdateServiceRequest,
) -> AppResult<Outcome<Service>> {
    let (row, project_id, access) = service_access(state, caller, service_id).await?;
    access.require_in_project(Action::ServiceWrite, row.project_id)?;
    ensure_enabled(state)?;
    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    let (before, after) = change_service(&mut tx, &audit, row.project_id, row.id, &req, json!({})).await?;
    let is_same = (&before.root, &before.config) == (&after.root, &after.config);
    if is_same || !caller.principal.is_token() {
        tx.commit().await?;
        return Ok(Outcome::Applied(Service { project_id, ..service_view(after) }));
    }
    tx.rollback().await?;
    let root = req.root.as_deref().filter(|_| before.root != after.root);
    let is_other = |key: &str| before.config.get(key) != after.config.get(key);
    let config = req.config.iter().flatten().filter(|(key, _)| is_other(key));
    let detail = format!("{}, from its next deployment on{}", row.name, in_words(root, config));
    let params = json!({ "definition": req });
    let service = (Some(row.id), row.name.as_str());
    hold_definition(state, &audit, row.project_id, service, Ask { detail, params, fingerprint: None }).await
}

/// Changes how a service is built and started, or says why not. It answers with what it was and what it is.
async fn change_service(
    conn: &mut PgConnection,
    audit: &AuditCtx,
    project_id: Uuid,
    service_id: Uuid,
    req: &UpdateServiceRequest,
    extra: Value,
) -> AppResult<(ServiceRow, ServiceRow)> {
    if req.root.as_deref().is_some_and(|root| !config::is_root(root)) {
        return Err(AppError::field("root", "invalid_format"));
    }
    // No compose file comes into the project meanwhile.
    if req.config.as_ref().is_some_and(|patch| patch.contains_key("disks")) {
        repo::projects::lock(&mut *conn, project_id).await?.ok_or_else(AppError::not_found)?;
    }
    let row = repo::compute::lock_service(&mut *conn, service_id).await?.ok_or_else(AppError::not_found)?;
    // A compose file says all of it itself.
    if config::of_a_compose_file(&row.config) {
        let keys = req.config.iter().flat_map(|patch| patch.keys()).map(|key| format!("config.{key}"));
        let keys = keys.chain(req.root.iter().map(|_| "root".to_owned()));
        config_errors(keys.map(|key| config::KeyError { key, code: "set_by_file" }).collect())?;
    }
    let root = req.root.as_deref().unwrap_or(&row.root);
    // What the last oxarium.toml set stays with the file.
    if root != row.root && row.config_keys_from_file.iter().any(|key| key == "root") {
        return Err(AppError::field("root", "set_by_file"));
    }
    let mut cfg = ServiceConfig::from_stored(&row.config);
    let mut changed: Vec<String> = Vec::new();
    if let Some(patch) = req.config.as_ref() {
        let mut errors: Vec<config::KeyError> = patch
            .keys()
            .filter(|key| row.config_keys_from_file.contains(key))
            .map(|key| config::KeyError { key: format!("config.{key}"), code: "set_by_file" })
            .collect();
        changed = cfg.apply(patch, row.kind, "config", &mut errors);
        config_errors(errors)?;
        if patch.contains_key("disks") {
            ensure_no_app(&mut *conn, row.project_id, &cfg).await?;
        }
    }
    let updated = repo::compute::update_service(&mut *conn, row.id, root, &cfg.to_stored(), &row.config_keys_from_file)
        .await?
        .ok_or_else(AppError::not_found)?;
    let meta = json!({ "keys": changed, "root_changed": root != row.root });
    repo::audit::insert(
        &mut *conn,
        &audit
            .event(Some(row.workspace_id), "service.updated")
            .resource(Resource::new("service", row.id, &row.name))
            .project(row.project_id)
            .meta(with(meta, extra)),
    )
    .await?;
    Ok((row, updated))
}

/// `DELETE /v1/services/{id}`: a service that runs nowhere, or with `everywhere` one that stops in this step.
pub async fn delete_service(
    state: &AppState,
    caller: &Caller,
    service_id: Uuid,
    req: DeleteServiceRequest,
) -> AppResult<()> {
    let (row, _, access) = service_access(state, caller, service_id).await?;
    access.require_in_project(Action::ServiceDelete, row.project_id)?;
    ensure_enabled(state)?;
    if req.confirm_name.as_deref() != Some(row.name.as_str()) {
        return Err(AppError::unprocessable(
            ErrorCode::ConfirmationMismatch,
            "Type the service name exactly to confirm deletion.",
        ));
    }
    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    // Its addresses go with it, those of a deployment that never became ready too.
    let mut effects = Effects { http_routes_changed: true, ..Effects::default() };
    let everywhere = req.everywhere.unwrap_or_default();
    if everywhere {
        access.require_in_project(Action::RuntimeRemove, row.project_id)?;
        effects.merge(remove_everywhere(&mut tx, &audit, &row).await?);
    }
    let row = repo::compute::lock_service(&mut tx, service_id).await?.ok_or_else(AppError::not_found)?;
    if repo::compute::is_in_use(&mut *tx, row.id).await? {
        let detail = if everywhere {
            "A deployment with the service is under way: wait until it has ended, or cancel it."
        } else {
            "An environment still runs the service, or a deployment with it is under way: remove it from every \
             environment first, or cancel the deployment."
        };
        return Err(AppError::conflict(ErrorCode::Conflict, detail));
    }
    repo::compute::delete_service(&mut *tx, row.id).await?;
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(row.workspace_id), "service.deleted")
            .resource(Resource::new("service", row.id, &row.name))
            .project(row.project_id)
            .meta(json!({ "kind": row.kind })),
    )
    .await?;
    effects.commit(state, tx).await
}

/// Takes the service out of every environment that has it.
async fn remove_everywhere(conn: &mut PgConnection, audit: &AuditCtx, row: &ServiceRow) -> AppResult<Effects> {
    if config::of_a_compose_file(&row.config) {
        let detail = "The project's compose file says what its services are: take this one out of the file.";
        return Err(AppError::conflict(ErrorCode::Conflict, detail));
    }
    let locked = repo::compute::lock_environments(&mut *conn, None, Some(row.project_id), None).await?;
    // The nodes of all of them before any instance goes: in one order, whoever else is at it.
    let placed = repo::compute::instance_nodes(&mut *conn, &locked, Some(row.id)).await?;
    let mut nodes: Vec<Uuid> = placed.into_iter().map(|(_, node)| node).collect();
    nodes.sort();
    nodes.dedup();
    repo::fleet::lock_nodes(conn, &nodes).await?;
    let mut effects = Effects::default();
    for env in repo::compute::environments_with(&mut *conn, row.id).await? {
        effects.merge(remove_locked(conn, audit, &env, row.id, json!({})).await?);
    }
    Ok(effects)
}

// ------------------------------------------------------------------ service runtimes (views)

fn cron_run(row: &CronRunRow) -> CronRun {
    CronRun {
        scheduled_for: row.scheduled_for,
        started_at: row.started_at,
        finished_at: row.finished_at,
        state: row.state.clone(),
        exit_code: row.exit_code,
        trigger: row.trigger.clone(),
    }
}

fn app_number(inst: &AppInstanceRow, key: &str) -> Option<i64> {
    inst.app.as_ref().and_then(|a| a.get(key)).and_then(Value::as_i64)
}

fn app_text(inst: &AppInstanceRow, key: &str) -> Option<String> {
    inst.app.as_ref().and_then(|a| a.get(key)).and_then(Value::as_str).map(str::to_owned)
}

fn instance_view(inst: &AppInstanceRow) -> ServiceInstance {
    // Until the agent reports the current generation the instance is pending.
    let state = if inst.current() { inst.state.as_str() } else { "pending" };
    ServiceInstance {
        id: inst.id,
        deployment_id: inst.deployment_id,
        state: state.to_owned(),
        healthy: inst.healthy.filter(|_| inst.current()),
        restarts: inst.restarts,
        started_at: inst.started_at,
        memory_bytes: app_number(inst, "memory_bytes"),
        cpu_millis: app_number(inst, "cpu_millis"),
        last_exit: app_text(inst, "last_exit"),
    }
}

/// The most instances a service can have, whatever its tier allows.
fn max_replicas(env: &EnvRow, kind: ServiceKind, config: &ServiceConfig) -> i32 {
    // What is added to a project is one thing, which others know by one name.
    let one = kind == ServiceKind::Cron || config.job() || config.keeps() || env.parent_id.is_some();
    if one { 1 } else { crate::limits::SELF_HOST_MAX_REPLICAS }
}

/// `ServiceStatus` and `status_message` from the runtime's own instances. `ended`: it has done its work.
fn status_of(rt: &RuntimeRow, ended: bool, own: &[&AppInstanceRow]) -> (&'static str, Option<String>) {
    if rt.deployment_id.is_none() {
        return ("not_deployed", None);
    }
    if ended {
        return ("stopped", None);
    }
    if rt.paused_at.is_some() {
        return ("paused", None);
    }
    let wanted = if rt.kind == ServiceKind::Cron { rt.replicas.min(1) } else { rt.replicas };
    if wanted == 0 {
        return ("stopped", None);
    }
    let ready = own
        .iter()
        .filter(|i| release::observe(rt.kind, i.current(), &i.state, i.healthy, None) == release::Observed::Ready)
        .count();
    let sleeping = own.iter().filter(|i| i.current() && i.state == "sleeping").count();
    let failing = |i: &&&AppInstanceRow| i.current() && (i.state == "failed" || i.healthy == Some(false));
    let message = || -> Option<String> {
        if let Some(stored) = rt.status_message.as_deref() {
            return Some(stored.to_owned());
        }
        let bad: Vec<&&AppInstanceRow> = own.iter().filter(failing).collect();
        let text = |i: &&&AppInstanceRow| i.message.as_deref().unwrap_or_default().to_ascii_lowercase();
        if bad.iter().any(|i| app_text(i, "last_exit").as_deref() == Some("oom")) {
            Some("out_of_memory")
        } else if bad.iter().any(|i| text(i).contains("pull")) {
            Some("image_pull_failed")
        } else if bad.iter().any(|i| text(i).contains("sandbox") || text(i).contains("runsc")) {
            Some("sandbox_unavailable")
        } else if bad.iter().any(|i| i.restarts >= 3) {
            Some("crash_loop")
        } else if !bad.is_empty() {
            Some("unhealthy")
        } else {
            None
        }
        .map(str::to_owned)
    };
    let wanted = usize::try_from(wanted).unwrap_or(1);
    if ready == 0 {
        let failed = own.iter().any(|i| failing(&i)) || rt.status_message.is_some();
        return if failed { ("failed", message()) } else { ("starting", None) };
    }
    if rt.kind == ServiceKind::Cron {
        return ("scheduled", None);
    }
    if sleeping == ready {
        return ("sleeping", None);
    }
    if ready < wanted { ("degraded", message()) } else { ("running", None) }
}

fn runtime_view(
    compute: &ComputeConfig,
    edge_port: u16,
    env: &EnvRow,
    rt: &RuntimeRow,
    instances: &[AppInstanceRow],
    last_run: Option<&CronRunRow>,
    now: OffsetDateTime,
) -> ServiceRuntime {
    let own: Vec<&AppInstanceRow> = instances
        .iter()
        .filter(|i| i.service_id == rt.service_id && Some(i.deployment_id) == rt.deployment_id)
        .filter(|i| i.draining_since.is_none())
        .collect();
    let config = ServiceConfig::from_stored(&rt.config);
    // A deployment would not be there without the good end of its jobs.
    let ended = rt.deployment_id.is_some() && (config.job() || controller::has_ended(rt, &config, &own));
    let (status, status_message) = status_of(rt, ended, &own);
    let routed = rt.kind.routed();
    let url = (routed && rt.public).then(|| {
        let domain = compute.apps_domain.as_deref().unwrap_or_default();
        crate::config::edge_url(edge_port, &hostnames::hostname(&rt.label, domain))
    });
    let is_static = rt.runtime.as_deref() == Some(spec::STATIC_RUNTIME);
    let (cpu_millis, memory_bytes) = if is_static {
        (compute.static_cpu_millis, compute.static_memory_bytes)
    } else {
        (rt.cpu_millis, rt.memory_bytes)
    };
    let of_the_file = config.compose.as_deref();
    let resources = ServiceResources {
        cpu_millis,
        memory_bytes,
        cpu_max_millis: of_the_file.map(|c| c.cpu_max_millis),
        memory_max_bytes: of_the_file.map(|c| c.memory_max_bytes),
    };
    let cron = rt.kind == ServiceKind::Cron;
    let max_replicas = max_replicas(env, rt.kind, &config);
    let schedule = config.schedule;
    ServiceRuntime {
        service_id: rt.service_id,
        service_name: rt.service_name.clone(),
        kind: rt.kind,
        environment_id: env.shown_id(),
        runtime: rt.runtime.clone(),
        tier: rt.tier,
        status,
        status_message,
        ended,
        deployment_id: rt.deployment_id,
        addon: env.addon(),
        image: rt.image.clone(),
        url,
        internal_host: routed.then(|| format!("{}.internal", rt.service_name)),
        replicas: rt.replicas,
        max_replicas,
        resources,
        size: if is_static { None } else { rt.size.clone() },
        size_pending: if is_static { None } else { rt.size_pending.clone() },
        sleep_after_s: if routed { rt.sleep_after_s } else { None },
        public: routed && rt.public,
        // Static services get no variables.
        config_stale: rt.deployment_id.is_some() && !is_static && env.variables_version > rt.variables_version,
        instances: instances
            .iter()
            .filter(|i| i.service_id == rt.service_id && i.desired_state != "stopped")
            .map(instance_view)
            .collect(),
        last_request_at: rt.last_request_at,
        pause_at: rt.pause_at,
        paused_at: rt.paused_at,
        next_run_at: cron.then(|| {
            schedule
                .as_deref()
                .filter(|_| rt.deployment_id.is_some() && rt.replicas > 0)
                .and_then(|expr| config::next_run(expr, now))
                .and_then(|t| t.format(&time::format_description::well_known::Rfc3339).ok())
        }),
        schedule: cron.then_some(schedule),
        last_run: cron.then(|| last_run.map(cron_run)),
    }
}

/// The runtimes of these environments as the API shows them, one environment after the other: four
/// queries whatever the number of services.
async fn runtime_views(state: &AppState, envs: &[EnvRow]) -> AppResult<Vec<ServiceRuntime>> {
    let ids: Vec<Uuid> = envs.iter().map(|env| env.id).collect();
    let runtimes = repo::compute::runtimes_of_environments(&state.db, &ids).await?;
    let instances = repo::compute::instances_of_environments(&state.db, &ids).await?;
    let cron: Vec<Uuid> = runtimes.iter().filter(|r| r.kind == ServiceKind::Cron).map(|r| r.id).collect();
    let runs: HashMap<Uuid, CronRunRow> = if cron.is_empty() {
        HashMap::new()
    } else {
        repo::compute::last_cron_runs(&state.db, &cron).await?.into_iter().map(|r| (r.runtime_id, r)).collect()
    };
    let (compute, edge_port, now) = (&state.config.compute, state.config.public_edge_port, OffsetDateTime::now_utc());
    let mut views = Vec::with_capacity(runtimes.len());
    for env in envs {
        for rt in runtimes.iter().filter(|rt| rt.environment_id == env.id) {
            views.push(runtime_view(compute, edge_port, env, rt, &instances, runs.get(&rt.id), now));
        }
    }
    Ok(views)
}

async fn compute_env(state: &AppState, environment_id: Uuid) -> AppResult<EnvRow> {
    repo::compute::environment(&state.db, environment_id).await?.ok_or_else(AppError::not_found)
}

/// [`environment_access`] for compute: the environment as compute needs it
/// and the caller's access, from one read of the row (404 if invisible).
///
/// `service_id`: what the call is about. One of an add-on runs in an environment of its own, and it is
/// reached through the one that the add-on is in. That other id is nobody's to know.
pub(super) async fn compute_access(
    state: &AppState,
    caller: &Caller,
    environment_id: Uuid,
    service_id: Option<Uuid>,
) -> AppResult<(EnvRow, Access)> {
    let env = repo::compute::environment_of(&state.db, environment_id, service_id).await?;
    let env = env.filter(|env| env.shown_id() == environment_id).ok_or_else(AppError::not_found)?;
    let access = access_in(state, caller, &env).await?;
    Ok((env, access))
}

pub(super) async fn access_in(state: &AppState, caller: &Caller, env: &EnvRow) -> AppResult<Access> {
    let access = workspace_access(&state.db, &caller.principal, env.workspace_id).await?;
    access.ensure_project_visible(env.shown_project())?;
    Ok(access.within(env.project_id))
}

/// The project's own first, and then those of its add-ons.
pub async fn list_runtimes(state: &AppState, caller: &Caller, environment_id: Uuid) -> AppResult<Vec<ServiceRuntime>> {
    let envs = repo::compute::environment_with_addons(&state.db, environment_id).await?;
    let env = envs.first().filter(|env| env.shown_id() == environment_id).ok_or_else(AppError::not_found)?;
    let access = access_in(state, caller, env).await?;
    access.require_in_project(Action::ComputeRead, env.project_id)?;
    ensure_enabled(state)?;
    runtime_views(state, &envs).await
}

async fn runtime_view_of(state: &AppState, env: &EnvRow, service_id: Uuid) -> AppResult<ServiceRuntime> {
    let views = runtime_views(state, std::slice::from_ref(env)).await?;
    views.into_iter().find(|r| r.service_id == service_id).ok_or_else(AppError::not_found)
}

async fn one_runtime(state: &AppState, environment_id: Uuid, service_id: Uuid) -> AppResult<ServiceRuntime> {
    let env = compute_env(state, environment_id).await?;
    runtime_view_of(state, &env, service_id).await
}

pub async fn get_runtime(
    state: &AppState,
    caller: &Caller,
    environment_id: Uuid,
    service_id: Uuid,
) -> AppResult<ServiceRuntime> {
    let (env, access) = compute_access(state, caller, environment_id, Some(service_id)).await?;
    access.require_in_project(Action::ComputeRead, env.project_id)?;
    ensure_enabled(state)?;
    runtime_view_of(state, &env, service_id).await
}

pub async fn list_runs(
    state: &AppState,
    caller: &Caller,
    environment_id: Uuid,
    service_id: Uuid,
) -> AppResult<Vec<CronRun>> {
    let (env, access) = compute_access(state, caller, environment_id, Some(service_id)).await?;
    access.require_in_project(Action::ComputeRead, env.project_id)?;
    ensure_enabled(state)?;
    let rt = repo::compute::runtime(&state.db, env.id, service_id).await?.ok_or_else(AppError::not_found)?;
    let rows = repo::compute::cron_runs(&state.db, rt.id, repo::compute::CRON_RUNS_KEPT).await?;
    Ok(rows.iter().map(cron_run).collect())
}

// ------------------------------------------------------------------ service runtimes (changes)

/// A change of a runtime's settings, as validated; also what a
/// `service.update` approval stores.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuntimeChange {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replicas: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_millis: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_bytes: Option<i64>,
    /// `sleep_after_s` is part of the change (`sleep_after_s: None` = never).
    #[serde(default)]
    pub set_sleep: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sleep_after_s: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public: Option<bool>,
    /// A compute size applied now (`cpu_millis` and `memory_bytes` follow it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<String>,
    /// An add-on size that waits for its prepaid checkout.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_pending: Option<String>,
}

impl RuntimeChange {
    fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    fn summary(&self) -> String {
        let mut parts = Vec::new();
        if let Some(size) = &self.size {
            parts.push(format!("size {size}"));
        }
        if let Some(size) = &self.size_pending {
            parts.push(format!("size {size} (add-on, after payment)"));
        }
        if let Some(n) = self.replicas {
            parts.push(format!("replicas {n}"));
        }
        if let (None, Some(cpu)) = (&self.size, self.cpu_millis) {
            parts.push(format!("cpu {cpu} m"));
        }
        if let (None, Some(memory)) = (&self.size, self.memory_bytes) {
            parts.push(format!("memory {} MiB", memory >> 20));
        }
        if self.set_sleep {
            parts.push(match self.sleep_after_s {
                Some(s) => format!("sleep after {s} s"),
                None => "never sleep".to_owned(),
            });
        }
        if let Some(public) = self.public {
            parts.push(if public { "public".to_owned() } else { "private".to_owned() });
        }
        parts.join(", ")
    }
}

/// Shape and absolute ranges (`422 validation_failed`).
fn parse_change(
    env: &EnvRow,
    req: &UpdateRuntimeRequest,
    kind: ServiceKind,
    config: &ServiceConfig,
) -> AppResult<RuntimeChange> {
    let mut errors = Vec::new();
    let mut change = RuntimeChange::default();
    if let Some(replicas) = req.replicas {
        if (0..=i64::from(max_replicas(env, kind, config))).contains(&replicas) {
            change.replicas = i32::try_from(replicas).ok();
        } else {
            errors.push(FieldError::new("replicas", "out_of_range"));
        }
    }
    if config.compose.is_some() && req.resources.is_some() {
        // Its compose file says it.
        errors.push(FieldError::new("resources", "not_supported"));
    } else if let Some(resources) = req.resources {
        match resources.cpu_millis {
            Some(cpu) if RESOURCES_CPU.contains(&cpu) => change.cpu_millis = i32::try_from(cpu).ok(),
            Some(_) => errors.push(FieldError::new("resources.cpu_millis", "out_of_range")),
            None => errors.push(FieldError::new("resources.cpu_millis", "required")),
        }
        match resources.memory_bytes {
            Some(memory) if RESOURCES_MEMORY.contains(&memory) => change.memory_bytes = Some(memory),
            Some(_) => errors.push(FieldError::new("resources.memory_bytes", "out_of_range")),
            None => errors.push(FieldError::new("resources.memory_bytes", "required")),
        }
    }
    match req.sleep_after_s.as_ref() {
        None => {}
        Some(_) if !kind.routed() => errors.push(FieldError::new("sleep_after_s", "not_supported")),
        Some(Value::Null) => change.set_sleep = true,
        Some(value) => match value.as_i64() {
            Some(s) if SLEEP_RANGE.contains(&s) => {
                change.set_sleep = true;
                change.sleep_after_s = i32::try_from(s).ok();
            }
            Some(_) => errors.push(FieldError::new("sleep_after_s", "out_of_range")),
            None => errors.push(FieldError::new("sleep_after_s", "invalid_type")),
        },
    }
    if let Some(public) = req.public {
        // web is always public, worker and cron never are.
        if kind == ServiceKind::Api {
            change.public = Some(public);
        } else {
            errors.push(FieldError::new("public", "not_supported"));
        }
    }
    if errors.is_empty() { Ok(change) } else { Err(AppError::validation(errors)) }
}

/// What the service's tier allows (`422 tier_limit_exceeded`).
fn check_tier(limits: crate::limits::AppLimits, change: &RuntimeChange) -> AppResult<()> {
    let mut errors = Vec::new();
    if change.replicas.is_some_and(|n| n > limits.max_replicas) {
        errors.push(FieldError::tier_limit("replicas", Some(i64::from(limits.max_replicas))));
    }
    // A size is the plan's to allow (`size_change`), not the tier's.
    let sized = change.size.is_some();
    if !sized && change.cpu_millis.is_some_and(|cpu| cpu > limits.max_cpu_millis) {
        errors.push(FieldError::tier_limit("resources.cpu_millis", Some(i64::from(limits.max_cpu_millis))));
    }
    if !sized && change.memory_bytes.is_some_and(|memory| memory > limits.max_memory_bytes) {
        errors.push(FieldError::tier_limit("resources.memory_bytes", Some(limits.max_memory_bytes)));
    }
    // A tier that sleeps allows at most its own idle time, and never "never".
    if let (true, Some(most)) = (change.set_sleep, limits.longest_sleep_s)
        && change.sleep_after_s.is_none_or(|s| s > most)
    {
        errors.push(FieldError::tier_limit("sleep_after_s", Some(i64::from(most))));
    }
    if errors.is_empty() { Ok(()) } else { Err(AppError::tier_limit(errors)) }
}

/// A self-hosted server has no plan limits (self-host.md "No plans, no plan limits"): what it has
/// no room for is `422 does_not_fit` before anything changes, by the databases' fit check. The
/// growth is probed as one piece: on one server that is exact, across several a little strict.
/// Instances count as fleet-protocol.md "Fit on a `system` node" says (a quarter while they may
/// sleep, half otherwise), and each has to fit by itself with its whole memory. An app that should
/// stop sleeping and has no room to count half is told on `sleep_after_s`, with 86400.
pub(crate) async fn fits_on_the_server(
    conn: &mut sqlx::PgConnection,
    rt: &repo::compute::RuntimeRow,
    replicas: i32,
    cpu_millis: i32,
    memory_bytes: i64,
    sleep_after_s: Option<i32>,
) -> AppResult<()> {
    use crate::fleet::scheduler::{Placed, Share};
    const MIB: i64 = 1 << 20;
    let room = crate::db::controller::free_room(conn, crate::domain::Pool::Compute).await?;
    // Only web and api sleep (compute/spec.rs); what they count is the node's pool's to say.
    let share = |sleep: Option<i32>| {
        let placed = if rt.kind.routed() && sleep.is_some() { Placed::Sleeps } else { Placed::App };
        Share::on(room.pool(crate::domain::Pool::Compute), placed)
    };
    let (share_now, share_new) = (share(rt.sleep_after_s), share(sleep_after_s));
    let total = |share: Share, n: i32, cpu: i32, memory: i64| {
        let (cpu, memory) = share.count(i64::from(cpu), memory);
        (i64::from(n) * cpu, i64::from(n).saturating_mul(memory))
    };
    let (cpu_now, memory_now) = total(share_now, rt.replicas, rt.cpu_millis, rt.memory_bytes);
    let (cpu_new, memory_new) = total(share_new, replicas, cpu_millis, memory_bytes);
    let (cpu_more, memory_more) = ((cpu_new - cpu_now).max(0), (memory_new - memory_now).max(0));
    // By itself, whole (only what grows is checked: an app that is already larger stays).
    if memory_bytes > rt.memory_bytes && replicas > 0 && memory_bytes > room.alone_memory {
        let limit = (room.alone_memory / MIB * MIB).min(crate::limits::SELF_HOST_MAX_MEMORY_BYTES).max(rt.memory_bytes);
        let detail = format!("This server has no room for that: at most {} MiB per instance.", limit / MIB);
        return Err(AppError::validation(vec![FieldError::does_not_fit("resources.memory_bytes", "memory", limit)])
            .with_detail(detail));
    }
    if cpu_more == 0 && memory_more == 0 {
        return Ok(());
    }
    // The growth is already counted: probed whole.
    let Err(_) =
        crate::db::controller::room_for(conn, crate::domain::Pool::Compute, cpu_more, memory_more, Placed::Other)
            .await?
    else {
        return Ok(());
    };
    let resized = replicas != rt.replicas || cpu_millis != rt.cpu_millis || memory_bytes != rt.memory_bytes;
    if !resized {
        return Err(AppError::validation(vec![FieldError::does_not_fit("sleep_after_s", "memory", 86_400)])
            .with_detail(
                "This server has no room for this service awake all the time, so it keeps sleeping when idle. Free \
             memory (shrink or delete another service or database) or let it sleep after up to a day.",
            ));
    }
    // The answer to "how much can I have then?" (compute.md, `does_not_fit`): with r, s the wanted
    // number and size and r0, s0 today's, (1) r of s0 fit: the size is too big, the largest size
    // for r; (2) else r0 of s fit: the number is, how many of s fit; (3) else the size for r0.
    // Every answer is true and none is below today's value.
    let room = Room {
        cpu: room.cpu.max(0) + cpu_now,
        memory: room.memory.max(0) + memory_now,
        alone_memory: room.alone_memory,
        share: share_new,
    };
    let (r, r0) = (i64::from(replicas.max(1)), i64::from(rt.replicas.max(1)));
    let (cpu, memory) = (i64::from(cpu_millis), memory_bytes);
    let (cpu0, memory0) = (i64::from(rt.cpu_millis), rt.memory_bytes);
    let (field, resource, limit) = if room.fits(r, cpu0, memory0) {
        room.largest_size(r, (cpu, memory), (cpu0, memory0))
    } else if room.fits(r0, cpu, memory) {
        let (resource, n) = room.how_many(cpu, memory);
        ("replicas", resource, n.max(i64::from(rt.replicas)))
    } else {
        room.largest_size(r0, (cpu, memory), (cpu0, memory0))
    };
    let detail = match field {
        "replicas" => format!("This server has no room for that: at most {limit} instances of this size now."),
        "resources.cpu_millis" => {
            format!("This server has no CPU to spare: at most {limit} millicores per instance now.")
        }
        _ => format!("This server has no room for that: at most {} MiB per instance now.", limit / MIB),
    };
    Err(AppError::validation(vec![FieldError::does_not_fit(field, resource, limit)]).with_detail(detail))
}

/// What a service may hold on the server: what is free plus what it holds now, as the fit
/// check counts it (with the pool's overcommit and what an instance counts there), and the most
/// one instance may have by itself.
struct Room {
    cpu: i64,
    memory: i64,
    alone_memory: i64,
    /// What one instance of the new setting counts.
    share: crate::fleet::scheduler::Share,
}

impl Room {
    fn fits(&self, n: i64, cpu: i64, memory: i64) -> bool {
        let (cpu, counted) = self.share.count(cpu, memory);
        n.saturating_mul(cpu) <= self.cpu && n.saturating_mul(counted) <= self.memory && memory <= self.alone_memory
    }

    /// The largest size for `n` instances in what is short (`(field, resource, limit)`), never
    /// below today's; when CPU and memory are both short, the one that gives the smaller share
    /// of what was asked for.
    fn largest_size(
        &self,
        n: i64,
        (cpu, memory): (i64, i64),
        (cpu0, memory0): (i64, i64),
    ) -> (&'static str, &'static str, i64) {
        const MIB: i64 = 1 << 20;
        let n = n.max(1);
        let memory_limit = (self.share.largest(self.memory / n).min(self.alone_memory) / MIB * MIB)
            .min(crate::limits::SELF_HOST_MAX_MEMORY_BYTES)
            .max(memory0);
        let cpu_limit = self.share.largest(self.cpu / n).min(i64::from(i32::MAX)).max(cpu0);
        let (counted_cpu, counted_memory) = self.share.count(cpu, memory);
        let memory_short = n.saturating_mul(counted_memory) > self.memory || memory > self.alone_memory;
        let cpu_short = n.saturating_mul(counted_cpu) > self.cpu;
        // Shares of what was asked for, compared without floats: limit_m / memory vs limit_c / cpu.
        let cpu_smaller =
            i128::from(cpu_limit) * i128::from(memory.max(1)) < i128::from(memory_limit) * i128::from(cpu.max(1));
        if cpu_short && (!memory_short || cpu_smaller) {
            ("resources.cpu_millis", "cpu", cpu_limit)
        } else {
            ("resources.memory_bytes", "memory", memory_limit)
        }
    }

    /// How many instances of a size fit, by memory and by CPU: the smaller, at most the server's 10.
    fn how_many(&self, cpu: i64, memory: i64) -> (&'static str, i64) {
        let (cpu, memory) = self.share.count(cpu, memory);
        let by_memory = self.memory / memory.max(1);
        let by_cpu = self.cpu / cpu.max(1);
        let most = i64::from(crate::limits::SELF_HOST_MAX_REPLICAS);
        if by_cpu < by_memory { ("cpu", by_cpu.min(most)) } else { ("memory", by_memory.min(most)) }
    }
}

/// `size` in a PATCH (compute.md "Compute sizes"): with platform billing on, the
/// workspace's plan decides. Free keeps its one size (`403 plan_required`); Pro
/// takes the included sizes at once and keeps a larger add-on size pending until
/// its prepaid checkout is paid. `resources` is the size's to set then.
async fn size_change(
    state: &AppState,
    env: &EnvRow,
    rt: &RuntimeRow,
    req: &UpdateRuntimeRequest,
    change: &mut RuntimeChange,
) -> AppResult<()> {
    let enabled = state.config.platform.enabled;
    if enabled && req.resources.is_some() {
        return Err(AppError::field("resources", "not_supported"));
    }
    let Some(name) = req.size.as_deref() else { return Ok(()) };
    if !enabled || rt.runtime.as_deref() == Some(spec::STATIC_RUNTIME) {
        return Err(AppError::field("size", "not_supported"));
    }
    let catalog = sizes::catalog();
    let Some(size) = catalog.get(name) else { return Err(AppError::field("size", "unknown")) };
    let periods = crate::platform::usage::periods(&state.db, env.workspace_id).await?;
    let plan = crate::platform::usage::plan_at(&periods, OffsetDateTime::now_utc());
    let taken = catalog.per_workspace
        && repo::compute::included_size_taken(&state.db, env.workspace_id, &catalog.free().name, Some(rt.id)).await?;
    match catalog.availability(plan, name, taken) {
        Availability::NotAllowed => Err(AppError::plan_required("size")),
        Availability::Included => {
            change.size = Some(size.name.clone());
            change.cpu_millis = Some(size.cpu_millis);
            change.memory_bytes = Some(size.memory_bytes);
            Ok(())
        }
        Availability::AddOn => {
            // A size costing no more than the current add-on applies at once, without a
            // refund (platform-billing.md "Compute add-ons"): nothing would be due.
            let currency = crate::platform::limits::workspace_currency(&state.db, env.workspace_id).await?;
            let current = rt
                .size
                .as_deref()
                .filter(|now| catalog.availability(plan, now, taken) == Availability::AddOn)
                .and_then(|now| catalog.price(now, &currency));
            if current.is_some_and(|now| catalog.price(name, &currency).is_some_and(|new| new <= now)) {
                change.size = Some(size.name.clone());
                change.cpu_millis = Some(size.cpu_millis);
                change.memory_bytes = Some(size.memory_bytes);
            } else {
                change.size_pending = Some(size.name.clone());
            }
            Ok(())
        }
    }
}

/// The size catalog, with what each size is on the workspace's plan when one is named.
pub async fn sizes(state: &AppState, caller: &Caller, workspace_id: Option<Uuid>) -> AppResult<Vec<sizes::SizeView>> {
    let catalog = sizes::catalog();
    let (plan, taken, currency) = match workspace_id {
        Some(id) => {
            workspace_access(&state.db, &caller.principal, id).await?.require(Action::PlanRead)?;
            let periods = crate::platform::usage::periods(&state.db, id).await?;
            let plan = crate::platform::usage::plan_at(&periods, OffsetDateTime::now_utc()).to_owned();
            let taken = catalog.per_workspace
                && repo::compute::included_size_taken(&state.db, id, &catalog.free().name, None).await?;
            let currency = crate::platform::limits::workspace_currency(&state.db, id).await?;
            (Some(plan), taken, Some(currency))
        }
        None => (None, false, None),
    };
    Ok(sizes::views(catalog, plan.as_deref(), taken, currency.as_deref()))
}

/// Whether a token must be held for approval here.
pub(super) fn token_on_production(caller: &Caller, kind: EnvironmentKind) -> bool {
    caller.principal.is_token() && kind == EnvironmentKind::Production
}

/// What a person is asked, and what a yes does.
pub(super) struct Ask {
    pub detail: String,
    pub params: Value,
    /// `service.exec`: the MAC of the call that a yes fits.
    pub fingerprint: Option<[u8; 32]>,
}

pub(super) async fn hold(
    state: &AppState,
    audit: &AuditCtx,
    env: &EnvRow,
    action: ApprovalAction,
    rt: &RuntimeRow,
    ask: Ask,
) -> AppResult<Approval> {
    hold_for(state, audit, env, action, (Some(rt.service_id), &rt.service_name), ask).await
}

/// The same for a service whether it runs or not. A new one has only a name.
async fn hold_for(
    state: &AppState,
    audit: &AuditCtx,
    env: &EnvRow,
    action: ApprovalAction,
    (service_id, service_name): (Option<Uuid>, &str),
    ask: Ask,
) -> AppResult<Approval> {
    let Ask { detail, params, fingerprint } = ask;
    let mut tx = state.db.begin().await?;
    let approval = repo::approvals::insert(
        &mut tx,
        &repo::approvals::NewApproval {
            id: Uuid::now_v7(),
            workspace_id: env.workspace_id,
            project_id: Some(env.project_id),
            environment_id: Some(env.id),
            action,
            key: None,
            replaces_existing: false,
            value: None,
            requested_by: &audit.actor,
            reason: audit.reason.as_deref(),
            database: None,
            compute: Some(repo::approvals::ComputeTarget {
                deployment_id: None,
                service_id,
                detail,
                params,
                fingerprint,
            }),
            billing: None,
            end_user: None,
        },
    )
    .await?;
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(env.workspace_id), "approval.requested")
            .resource(Resource::new("approval", approval.id, action.as_str()))
            .project(env.project_id)
            .meta(json!({
                "approval_action": action,
                "environment_id": env.id,
                "environment_name": env.name,
                "service_id": service_id,
                "service_name": service_name,
            })),
    )
    .await?;
    tx.commit().await?;
    Ok(approval)
}

/// Applies a validated change under the environment's lock.
async fn apply_change(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    env: &EnvRow,
    service_id: Uuid,
    change: &RuntimeChange,
    extra: Value,
) -> AppResult<Effects> {
    let rt = repo::compute::runtime(&mut *conn, env.id, service_id).await?.ok_or_else(AppError::not_found)?;
    check_tier(crate::limits::app(&state.config, rt.tier), change)?;
    // Replicas from 0 start the service: the account's active Free projects.
    if rt.replicas == 0
        && change.replicas.is_some_and(|n| n > 0)
        && rt.deployment_id.is_some()
        && rt.paused_at.is_none()
    {
        crate::platform::free::ensure_active_room(&mut *conn, state, env.workspace_id, env.shown_project()).await?;
    }
    let cpu = change.cpu_millis.unwrap_or(rt.cpu_millis);
    let memory = change.memory_bytes.unwrap_or(rt.memory_bytes);
    if state.config.console.edition == crate::config::Edition::SelfHost {
        let sleep = if change.set_sleep { change.sleep_after_s } else { rt.sleep_after_s };
        fits_on_the_server(&mut *conn, &rt, change.replicas.unwrap_or(rt.replicas), cpu, memory, sleep).await?;
    }
    repo::compute::set_runtime_settings(
        &mut *conn,
        rt.id,
        &repo::compute::RuntimeSettings {
            tier: rt.tier,
            replicas: change.replicas.unwrap_or(rt.replicas),
            cpu_millis: cpu,
            memory_bytes: memory,
            sleep_after_s: if change.set_sleep { change.sleep_after_s } else { rt.sleep_after_s },
            public: change.public.unwrap_or(rt.public),
            sandbox: rt.sandbox.as_deref(),
        },
    )
    .await?;
    if change.memory_bytes.is_some() {
        repo::compute::chose_memory(&mut *conn, rt.id).await?;
    }
    // A size applied now ends any pending add-on; a pending one keeps the size.
    if change.size.is_some() || change.size_pending.is_some() {
        let size = change.size.as_deref().or(rt.size.as_deref());
        repo::compute::set_runtime_size(&mut *conn, rt.id, size, change.size_pending.as_deref()).await?;
    }
    let mut meta = json!({
        "environment_id": env.id,
        "environment_name": env.name,
        "change": change,
    });
    if let (Value::Object(meta), Value::Object(extra)) = (&mut meta, extra) {
        meta.extend(extra);
    }
    repo::audit::insert(
        &mut *conn,
        &audit
            .event(Some(env.workspace_id), "service.updated")
            .resource(Resource::new("service", rt.service_id, &rt.service_name))
            .project(env.project_id)
            .meta(meta),
    )
    .await?;
    // New resources come with new instances: the controller replaces the
    // running ones one set at a time (make-before-break).
    Ok(Effects { attention: vec![env.id], http_routes_changed: change.public.is_some(), ..Effects::default() })
}

pub async fn update_runtime(
    state: &AppState,
    caller: &Caller,
    environment_id: Uuid,
    service_id: Uuid,
    req: UpdateRuntimeRequest,
) -> AppResult<Outcome<ServiceRuntime>> {
    let (env, access) = compute_access(state, caller, environment_id, Some(service_id)).await?;
    access.require_in_project(Action::RuntimeWrite, env.project_id)?;
    ensure_enabled(state)?;
    // Humans need admin on production; tokens are held for approval there.
    if env.kind == EnvironmentKind::Production && !caller.principal.is_token() {
        access.require_in_project(Action::RuntimeWriteProduction, env.project_id)?;
    }
    let rt = repo::compute::runtime(&state.db, env.id, service_id).await?.ok_or_else(AppError::not_found)?;
    let mut change = parse_change(&env, &req, rt.kind, &ServiceConfig::from_stored(&rt.config))?;
    size_change(state, &env, &rt, &req, &mut change).await?;
    check_tier(crate::limits::app(&state.config, rt.tier), &change)?;
    let audit = AuditCtx::from_caller(caller);
    if !change.is_empty() {
        if token_on_production(caller, env.kind) {
            let detail = format!("{} in {}: {}", rt.service_name, env.name, change.summary());
            let params = serde_json::to_value(&change).map_err(AppError::internal)?;
            let ask = Ask { detail, params, fingerprint: None };
            let approval = hold(state, &audit, &env, ApprovalAction::ServiceUpdate, &rt, ask).await?;
            return Ok(Outcome::HeldForApproval(Box::new(approval)));
        }
        let mut tx = state.db.begin().await?;
        let env = repo::compute::lock_environment(&mut tx, env.id).await?.ok_or_else(AppError::not_found)?;
        let effects = apply_change(&mut tx, state, &audit, &env, service_id, &change, json!({})).await?;
        effects.commit(state, tx).await?;
    }
    Ok(Outcome::Applied(one_runtime(state, env.id, service_id).await?))
}

/// Removes a runtime with its instances (nodes locked before the rows go).
async fn remove_locked(
    conn: &mut PgConnection,
    audit: &AuditCtx,
    env: &EnvRow,
    service_id: Uuid,
    extra: Value,
) -> AppResult<Effects> {
    let Some(rt) = repo::compute::runtime(&mut *conn, env.id, service_id).await? else {
        return Ok(Effects::default());
    };
    let placed = repo::compute::instance_nodes(&mut *conn, &[env.id], Some(service_id)).await?;
    let mut nodes: Vec<Uuid> = placed.iter().map(|(_, node)| *node).collect();
    nodes.sort();
    nodes.dedup();
    repo::fleet::lock_nodes(conn, &nodes).await?;
    let ids: Vec<Uuid> = placed.iter().map(|(id, _)| *id).collect();
    repo::compute::delete_instances(conn, &ids).await?;
    repo::compute::delete_runtime(&mut *conn, rt.id).await?;
    let bumped = repo::fleet::bump_generations(conn, &nodes, false).await?;
    let mut meta = json!({ "environment_id": env.id, "environment_name": env.name });
    if let (Value::Object(meta), Value::Object(extra)) = (&mut meta, extra) {
        meta.extend(extra);
    }
    repo::audit::insert(
        &mut *conn,
        &audit
            .event(Some(env.workspace_id), "service.removed")
            .resource(Resource::new("service", rt.service_id, &rt.service_name))
            .project(env.project_id)
            .meta(meta),
    )
    .await?;
    Ok(Effects { bumped, http_routes_changed: true, attention: vec![env.id], kick: true, ..Effects::default() })
}

pub async fn remove_runtime(
    state: &AppState,
    caller: &Caller,
    environment_id: Uuid,
    service_id: Uuid,
) -> AppResult<Outcome<()>> {
    let (env, access) = compute_access(state, caller, environment_id, Some(service_id)).await?;
    access.require_in_project(Action::RuntimeRemove, env.project_id)?;
    ensure_enabled(state)?;
    let rt = repo::compute::runtime(&state.db, env.id, service_id).await?.ok_or_else(AppError::not_found)?;
    let audit = AuditCtx::from_caller(caller);
    if token_on_production(caller, env.kind) {
        let detail = format!("Stop running {} in {}", rt.service_name, env.name);
        let ask = Ask { detail, params: json!({}), fingerprint: None };
        let approval = hold(state, &audit, &env, ApprovalAction::ServiceRemove, &rt, ask).await?;
        return Ok(Outcome::HeldForApproval(Box::new(approval)));
    }
    let mut tx = state.db.begin().await?;
    let env = repo::compute::lock_environment(&mut tx, env.id).await?.ok_or_else(AppError::not_found)?;
    let effects = remove_locked(&mut tx, &audit, &env, service_id, json!({})).await?;
    effects.commit(state, tx).await?;
    Ok(Outcome::Applied(()))
}

fn not_runnable(detail: &str) -> AppError {
    AppError::conflict(ErrorCode::Conflict, detail)
}

/// Queues `instance.run` for the runtime's cron instance.
async fn run_locked(
    conn: &mut PgConnection,
    audit: &AuditCtx,
    env: &EnvRow,
    service_id: Uuid,
    by: &Actor,
    extra: Value,
) -> AppResult<Effects> {
    let rt = repo::compute::runtime(&mut *conn, env.id, service_id).await?.ok_or_else(AppError::not_found)?;
    if rt.kind != ServiceKind::Cron {
        return Err(not_runnable("Only cron services can be run on demand."));
    }
    let instances = repo::compute::instances_of_environment(&mut *conn, env.id).await?;
    let Some(inst) = instances.iter().find(|i| {
        i.service_id == service_id && Some(i.deployment_id) == rt.deployment_id && i.draining_since.is_none()
    }) else {
        return Err(not_runnable("The service is not deployed in this environment (or has 0 replicas)."));
    };
    repo::fleet::lock_nodes(conn, &[inst.node_id]).await?;
    if !repo::compute::insert_run_operation(conn, inst.node_id, inst.id, by).await? {
        return Err(not_runnable("A run of this service was already requested."));
    }
    let bumped = repo::fleet::bump_generations(conn, &[inst.node_id], false).await?;
    let mut meta = json!({ "environment_id": env.id, "environment_name": env.name });
    if let (Value::Object(meta), Value::Object(extra)) = (&mut meta, extra) {
        meta.extend(extra);
    }
    repo::audit::insert(
        &mut *conn,
        &audit
            .event(Some(env.workspace_id), "service.run_requested")
            .resource(Resource::new("service", rt.service_id, &rt.service_name))
            .project(env.project_id)
            .meta(meta),
    )
    .await?;
    Ok(Effects { bumped, ..Effects::default() })
}

pub async fn run_now(
    state: &AppState,
    caller: &Caller,
    environment_id: Uuid,
    service_id: Uuid,
) -> AppResult<Outcome<()>> {
    let (env, access) = compute_access(state, caller, environment_id, Some(service_id)).await?;
    access.require_in_project(Action::DeploymentWrite, env.project_id)?;
    ensure_enabled(state)?;
    let rt = repo::compute::runtime(&state.db, env.id, service_id).await?.ok_or_else(AppError::not_found)?;
    if rt.kind != ServiceKind::Cron {
        return Err(not_runnable("Only cron services can be run on demand."));
    }
    let audit = AuditCtx::from_caller(caller);
    if token_on_production(caller, env.kind) {
        let detail = format!("Run {} now in {}", rt.service_name, env.name);
        let ask = Ask { detail, params: json!({}), fingerprint: None };
        let approval = hold(state, &audit, &env, ApprovalAction::ServiceRun, &rt, ask).await?;
        return Ok(Outcome::HeldForApproval(Box::new(approval)));
    }
    let mut tx = state.db.begin().await?;
    let env = repo::compute::lock_environment(&mut tx, env.id).await?.ok_or_else(AppError::not_found)?;
    let effects = run_locked(&mut tx, &audit, &env, service_id, &audit.actor, json!({})).await?;
    effects.commit(state, tx).await?;
    Ok(Outcome::Applied(()))
}

/// `POST /v1/environments/{id}/services/{service_id}/pause`: the owner pauses a deployed
/// service (compute.md "Plan limits"): its instances leave, visits do not wake it, settings
/// and deployments stay; `resume` brings it back. On Free this frees one of the account's
/// active projects once nothing else of the project runs.
pub async fn pause(
    state: &AppState,
    caller: &Caller,
    environment_id: Uuid,
    service_id: Uuid,
) -> AppResult<ServiceRuntime> {
    let (env, access) = compute_access(state, caller, environment_id, Some(service_id)).await?;
    access.require_in_project(Action::DeploymentWrite, env.project_id)?;
    ensure_enabled(state)?;
    let rt = repo::compute::runtime(&state.db, env.id, service_id).await?.ok_or_else(AppError::not_found)?;
    if rt.deployment_id.is_none() {
        return Err(not_runnable("The service is not deployed in this environment."));
    }
    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    let env = repo::compute::lock_environment(&mut tx, env.id).await?.ok_or_else(AppError::not_found)?;
    let paused = sqlx::query(
        "UPDATE service_runtimes SET paused_at = now(), pause_at = NULL, updated_at = now() \
          WHERE id = $1 AND paused_at IS NULL",
    )
    .bind(rt.id)
    .execute(&mut *tx)
    .await?
    .rows_affected()
        > 0;
    let effects = if paused {
        repo::audit::insert(
            &mut *tx,
            &audit
                .event(Some(env.workspace_id), "service.paused")
                .resource(Resource::new("service", rt.service_id, &rt.service_name))
                .project(env.project_id)
                .meta(json!({ "environment_id": env.id, "environment_name": env.name, "by": "owner" })),
        )
        .await?;
        Effects { attention: vec![env.id], http_routes_changed: true, ..Effects::default() }
    } else {
        Effects::default()
    };
    effects.commit(state, tx).await?;
    runtime_view_of(state, &env, service_id).await
}

/// `POST /v1/environments/{id}/services/{service_id}/resume`: the owner's click that brings
/// a paused Free service back (compute.md "Plan limits"); visits never do. Also ends a
/// pending pause notice. Its instances start like after a deploy.
pub async fn resume(
    state: &AppState,
    caller: &Caller,
    environment_id: Uuid,
    service_id: Uuid,
) -> AppResult<ServiceRuntime> {
    let (env, access) = compute_access(state, caller, environment_id, Some(service_id)).await?;
    access.require_in_project(Action::DeploymentWrite, env.project_id)?;
    ensure_enabled(state)?;
    let rt = repo::compute::runtime(&state.db, env.id, service_id).await?.ok_or_else(AppError::not_found)?;
    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    let env = repo::compute::lock_environment(&mut tx, env.id).await?.ok_or_else(AppError::not_found)?;
    // A Free project runs again: the account's active Free projects (prd.md "Cloud plans").
    if rt.paused_at.is_some() && rt.replicas > 0 {
        crate::platform::free::ensure_active_room(&mut tx, state, env.workspace_id, env.shown_project()).await?;
    }
    let was_paused = repo::compute::touch_activity(&mut tx, env.id, service_id).await?;
    let effects = if was_paused {
        repo::audit::insert(
            &mut *tx,
            &audit
                .event(Some(env.workspace_id), "service.resumed")
                .resource(Resource::new("service", rt.service_id, &rt.service_name))
                .project(env.project_id)
                .meta(json!({ "environment_id": env.id, "environment_name": env.name })),
        )
        .await?;
        Effects { attention: vec![env.id], http_routes_changed: true, ..Effects::default() }
    } else {
        Effects::default()
    };
    effects.commit(state, tx).await?;
    runtime_view_of(state, &env, service_id).await
}

/// `POST /v1/environments/{id}/restart`: a rolling restart with the same
/// images and the current variables. Never needs approval. Without names it is
/// the project's own code, and an add-on goes on.
pub async fn restart(state: &AppState, caller: &Caller, environment_id: Uuid, req: RestartRequest) -> AppResult<()> {
    let (env_ref, access) = environment_access(state, caller, environment_id).await?;
    access.require_in_project(Action::DeploymentWrite, env_ref.project_id)?;
    ensure_enabled(state)?;
    let only: Option<Vec<Uuid>> = match req.service_ids {
        None => None,
        Some(ids) if ids.len() > 10 => return Err(AppError::field("service_ids", "too_many")),
        Some(ids) => Some(
            ids.iter()
                .map(|id| {
                    crate::validation::parse_uuid(id).ok_or_else(|| AppError::field("service_ids", "invalid_format"))
                })
                .collect::<AppResult<Vec<Uuid>>>()?,
        ),
    };
    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    let environment_id = match only.as_deref() {
        None | Some([]) => env_ref.id,
        Some(ids) => {
            // An add-on has deployments of its own: nothing else restarts with it.
            let run_in = repo::compute::environments_of(&mut *tx, env_ref.id, ids).await?;
            let &[id] = &run_in[..] else { return Err(AppError::field("service_ids", "conflict")) };
            id
        }
    };
    let env = repo::compute::lock_environment(&mut tx, environment_id).await?.ok_or_else(AppError::not_found)?;
    let lost_disks = if req.empty_disks == Some(true) { Lost::BeginEmpty } else { Lost::Refused };
    let deployment = deployments::restart_locked(&mut tx, state, &env, only.as_deref(), &audit.actor, true, lost_disks)
        .await?
        .ok_or_else(|| not_runnable("Nothing is deployed in this environment."))?;
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(env.workspace_id), "service.restarted")
            .resource(Resource::new("environment", env.id, &env.name))
            .project(env.project_id)
            .meta(json!({ "deployment_id": deployment, "service_ids": only })),
    )
    .await?;
    Effects { attention: vec![env.id], ..Effects::default() }.commit(state, tx).await
}

/// `PATCH /v1/admin/environments/{id}/services/{service_id}` (operators):
/// tier, resources beyond the tier, sandbox. A compose file says itself what its services have.
pub async fn admin_update_runtime(
    state: &AppState,
    operator: &Caller,
    environment_id: Uuid,
    service_id: Uuid,
    req: AdminUpdateRuntimeRequest,
) -> AppResult<ServiceRuntime> {
    ensure_enabled(state)?;
    let mut errors = Vec::new();
    let tier = match req.tier.as_deref().map(ServiceTier::parse) {
        Some(None) => {
            errors.push(FieldError::new("tier", "invalid_format"));
            None
        }
        // With platform billing the workspace's plan decides the tier
        // (compute.md "Plan limits"): operators change the plan.
        Some(Some(_)) if state.config.platform.enabled => {
            errors.push(FieldError::new("tier", "follows_plan"));
            None
        }
        other => other.flatten(),
    };
    let mut cpu = None;
    let mut memory = None;
    if let Some(resources) = req.resources {
        match resources.cpu_millis {
            Some(v) if RESOURCES_CPU.contains(&v) => cpu = i32::try_from(v).ok(),
            Some(_) => errors.push(FieldError::new("resources.cpu_millis", "out_of_range")),
            None => errors.push(FieldError::new("resources.cpu_millis", "required")),
        }
        match resources.memory_bytes {
            Some(v) if RESOURCES_MEMORY.contains(&v) => memory = Some(v),
            Some(_) => errors.push(FieldError::new("resources.memory_bytes", "out_of_range")),
            None => errors.push(FieldError::new("resources.memory_bytes", "required")),
        }
    }
    let sandbox = match req.sandbox.as_deref() {
        None => None,
        Some("gvisor") => Some("gvisor"),
        // Only installations that chose runc run tenant code without the sandbox.
        Some("runc") if state.config.compute.sandbox == Sandbox::Runc => Some("runc"),
        Some("runc") => {
            errors.push(FieldError::new("sandbox", "not_allowed"));
            None
        }
        Some(_) => {
            errors.push(FieldError::new("sandbox", "invalid_format"));
            None
        }
    };
    if !errors.is_empty() {
        return Err(AppError::validation(errors));
    }

    let audit = AuditCtx::from_caller(operator);
    let mut tx = state.db.begin().await?;
    let env = repo::compute::environment_of(&mut *tx, environment_id, Some(service_id)).await?;
    let env = env.filter(|env| env.shown_id() == environment_id).ok_or_else(AppError::not_found)?;
    let env = repo::compute::lock_environment(&mut tx, env.id).await?.ok_or_else(AppError::not_found)?;
    let rt = repo::compute::runtime(&mut *tx, env.id, service_id).await?.ok_or_else(AppError::not_found)?;
    let new_tier = tier.unwrap_or(rt.tier);
    let limits = state.config.compute.tier(new_tier);
    // A new tier brings its defaults; explicit resources win.
    let tier_changed = new_tier != rt.tier;
    let settings = repo::compute::RuntimeSettings {
        tier: new_tier,
        replicas: rt.replicas.min(crate::limits::app(&state.config, new_tier).max_replicas),
        cpu_millis: cpu.unwrap_or(if tier_changed { limits.cpu_millis } else { rt.cpu_millis }),
        memory_bytes: memory.unwrap_or(if tier_changed { limits.memory_bytes } else { rt.memory_bytes }),
        sleep_after_s: if tier_changed { limits.sleep_after_s } else { rt.sleep_after_s },
        public: rt.public,
        sandbox: sandbox.or(rt.sandbox.as_deref()),
    };
    repo::compute::set_runtime_settings(&mut *tx, rt.id, &settings).await?;
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(env.workspace_id), "service.updated")
            .resource(Resource::new("service", rt.service_id, &rt.service_name))
            .project(env.project_id)
            .meta(json!({
                "environment_id": env.id,
                "environment_name": env.name,
                "operator": true,
                "tier": new_tier,
                "resources": { "cpu_millis": settings.cpu_millis, "memory_bytes": settings.memory_bytes },
                "sandbox": settings.sandbox,
            })),
    )
    .await?;
    // Resources and the sandbox come with new instances: the controller
    // replaces the running ones (make-before-break).
    let environment_id = env.id;
    Effects { attention: vec![environment_id], ..Effects::default() }.commit(state, tx).await?;
    one_runtime(state, environment_id, service_id).await
}

// ------------------------------------------------------------------ approvals

/// Applies an approved `service.*` action. `.0` is the approval's result.
pub async fn apply_approved(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    locked: &repo::approvals::Locked,
    requester: &Actor,
) -> AppResult<(Value, Effects)> {
    if locked.action.is_retry_gated() {
        return Ok((json!({ "retry_with": "X-Approval-Id" }), Effects::default()));
    }
    let Some(env) = repo::compute::lock_environment(conn, locked.environment()?).await? else {
        return Ok((json!({ "applied": false }), Effects::default()));
    };
    let extra = json!({ "approval_id": locked.id, "requested_by": requester });
    let said = |what: &str| locked.params.as_ref().and_then(|params| params.get(what)).cloned();
    if let Some(service) = said("service") {
        let req = serde_json::from_value(service).map_err(AppError::internal)?;
        let service = add_service(conn, audit, env.project_id, env.workspace_id, &req, extra).await?;
        return Ok((json!({ "applied": true, "service_id": service.id }), Effects::default()));
    }
    let service_id = locked.service_id.ok_or_else(|| AppError::internal("service approval without a service"))?;
    if let Some(definition) = said("definition") {
        let req = serde_json::from_value(definition).map_err(AppError::internal)?;
        change_service(conn, audit, env.project_id, service_id, &req, extra).await?;
        return Ok((json!({ "applied": true }), Effects::default()));
    }
    let effects = match locked.action {
        ApprovalAction::ServiceUpdate => {
            let change: RuntimeChange = locked
                .params
                .clone()
                .map(serde_json::from_value)
                .transpose()
                .map_err(AppError::internal)?
                .unwrap_or_default();
            apply_change(conn, state, audit, &env, service_id, &change, extra).await?
        }
        ApprovalAction::ServiceRemove => remove_locked(conn, audit, &env, service_id, extra).await?,
        ApprovalAction::ServiceRun => run_locked(conn, audit, &env, service_id, requester, extra).await?,
        _ => return Err(AppError::internal("not a service approval")),
    };
    Ok((json!({ "applied": true }), effects))
}

// ------------------------------------------------------------------ owners going away

/// Hook (before an environment, a project or a workspace is deleted, and
/// before any other lock of that transaction): its app instances and its
/// builds leave their nodes' desired state, its sandboxes end, and its disks
/// are deleted a day later. The other rows go with the cascade.
pub async fn on_owner_deleting(
    conn: &mut PgConnection,
    workspace_id: Option<Uuid>,
    project_id: Option<Uuid>,
    environment_id: Option<Uuid>,
) -> AppResult<Effects> {
    let environments = repo::compute::lock_environments(conn, workspace_id, project_id, environment_id).await?;
    let mut placed = repo::compute::instance_nodes(&mut *conn, &environments, None).await?;
    let builds = repo::builds::placed_for(&mut *conn, &environments).await?;
    let room_for_builds = !builds.is_empty();
    placed.extend(builds);
    let sandboxes = repo::sandboxes::containers_of(&mut *conn, &environments).await?;
    let mut nodes: Vec<Uuid> = placed.iter().chain(&sandboxes).map(|(_, node)| *node).collect();
    nodes.sort();
    nodes.dedup();
    repo::fleet::lock_nodes(conn, &nodes).await?;
    let ids: Vec<Uuid> = placed.iter().map(|(id, _)| *id).collect();
    if !ids.is_empty() {
        repo::compute::delete_instances(conn, &ids).await?;
    }
    let commands: Vec<Uuid> = sandboxes.into_iter().map(|(id, _)| id).collect();
    let ports = crate::sandboxes::on_owner_deleting(conn, &commands).await?;
    repo::apps::delete_volumes_of(&mut *conn, &environments).await?;
    let bumped = repo::fleet::bump_generations(conn, &nodes, false).await?;
    let serves = !ids.is_empty();
    Ok(Effects {
        bumped,
        http_routes_changed: serves || ports,
        kick: serves,
        commands,
        room_for_builds,
        ..Effects::default()
    })
}

// ------------------------------------------------------------------ project summary

pub(super) fn summary_of(row: &repo::compute::SummaryDeploymentRow) -> SummaryDeployment {
    SummaryDeployment {
        id: row.id,
        number: row.number,
        status: row.status.clone(),
        status_message: row.status_message.clone(),
        created_at: row.created_at,
        git_sha: row.git_sha.clone(),
        git_message: row.git_message.clone(),
    }
}

/// `GET /v1/projects/{id}/summary`: the project Overview in a fixed number
/// of queries.
pub async fn project_summary(
    state: &AppState,
    caller: &Caller,
    project_id: Uuid,
    environment_id: Option<Uuid>,
) -> AppResult<ProjectSummary> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::ProjectRead, project.id)?;
    let env = match environment_id {
        Some(id) => repo::compute::environment(&state.db, id).await?.filter(|e| e.project_id == project.id),
        None => repo::compute::production_environment(&state.db, project.id).await?,
    }
    .ok_or_else(AppError::not_found)?;

    let databases: Vec<SummaryDatabase> =
        if state.config.databases.enabled() && access.allows_in_project(Action::DatabaseRead, project.id) {
            let rows = repo::databases::list_for_project(&state.db, project.id).await?;
            rows.iter()
                .map(|row| {
                    let d = crate::db::model::present(row, &state.config);
                    SummaryDatabase {
                        id: d.id,
                        environment_id: d.environment_id,
                        status: d.status,
                        status_message: d.status_message,
                        tier: d.tier.as_str().to_owned(),
                        size_bytes: d.size_bytes,
                        quota_bytes: d.quota_bytes,
                    }
                })
                .collect()
        } else {
            Vec::new()
        };
    let database = databases.iter().find(|d| d.environment_id == Some(env.id)).cloned();

    let compute = if state.config.compute.enabled() && access.allows_in_project(Action::ComputeRead, project.id) {
        let views = runtime_views(state, std::slice::from_ref(&env)).await?;
        let rows = repo::compute::summary_deployments(&state.db, env.id, env.active_deployment_id).await?;
        let active = rows.iter().find(|r| Some(r.id) == env.active_deployment_id);
        let latest = rows.first().filter(|r| Some(r.id) != env.active_deployment_id);
        let count = |status: &[&str]| views.iter().filter(|v| status.contains(&v.status)).count() as i64;
        let url = views.iter().filter(|v| v.kind == ServiceKind::Web).chain(views.iter()).find_map(|v| v.url.clone());
        Some(SummaryCompute {
            services: views.len() as i64,
            running: count(&["running", "degraded", "scheduled"]),
            sleeping: count(&["sleeping"]),
            failed: count(&["failed"]),
            active_deployment: active.map(summary_of),
            latest_deployment: latest.map(summary_of),
            url,
            disks: repo::apps::count_volumes(&state.db, env.id).await?,
        })
    } else {
        None
    };

    let pending = if access.allows_in_project(Action::ApprovalsRead, project.id) {
        repo::compute::pending_approvals(&state.db, project.id).await?
    } else {
        0
    };
    let last_activity = if access.allows(Action::AuditRead) {
        repo::compute::last_activity(&state.db, project.workspace_id, project.id).await?.map(
            |(at, action, actor_type, actor_id, actor_name)| SummaryActivity {
                at,
                action,
                actor: Actor::from_columns(&actor_type, actor_id, actor_name),
            },
        )
    } else {
        None
    };
    // Auth: null without the feature or while the workspace's sign-in is off.
    let auth = if state.config.auth_enabled() && access.allows_in_project(Action::ProjectAuthRead, project.id) {
        let settings = repo::enduser::settings(&state.db, project.workspace_id).await?;
        match (settings.filter(|s| s.enabled), repo::enduser::project_settings(&state.db, project.id).await?) {
            (Some(_), Some(row)) => {
                let slug = repo::workspaces::get(&state.db, project.workspace_id).await?.map(|w| w.slug);
                let pages = slug.and_then(|slug| crate::enduser::sign_in_url(&state.config, &slug));
                Some(crate::compute::model::SummaryAuth {
                    enabled: true,
                    login_url: pages.map(|pages| crate::enduser::project_login_url(&pages, &row.project_ref)),
                    users: row.users_total,
                    new_users_7d: row.users_new_7d,
                    sign_ins_24h: repo::numbers::project_active_24h(&state.db, project.id).await?,
                })
            }
            _ => None,
        }
    } else {
        None
    };
    // Billing: null without the feature or while no payment connection covers
    // the project. Live numbers in production, test numbers elsewhere.
    let billing = if state.config.billing_enabled()
        && access.allows_in_project(Action::BillingRead, project.id)
        && repo::numbers::has_billing(&state.db, project.workspace_id, project.id).await?
    {
        let mode = if env.kind == EnvironmentKind::Production { "live" } else { "test" };
        let b = repo::numbers::environment_billing(&state.db, env.id, mode).await?;
        Some(crate::compute::model::SummaryBilling {
            currency: b.currency,
            revenue_30d: b.revenue_30d,
            payments_30d: b.payments_30d,
            pending_payments: b.pending_payments,
            active_subscriptions: b.active_subscriptions,
            needs_attention: b.awaiting_review,
        })
    } else {
        None
    };
    // Null without the analytics (compute) feature or while analytics is off.
    let analytics = if state.config.compute.enabled() {
        let mut conn = state.db.acquire().await?;
        let settings = repo::analytics::settings(&mut *conn, project.id).await?;
        let analytics = if settings.enabled {
            let (now, before, _) = repo::analytics::daily_totals(&mut *conn, env.id, &settings.time_zone, 7).await?;
            Some(crate::compute::model::SummaryAnalytics {
                visitors_7d: now.visitors,
                pageviews_7d: now.pageviews,
                visitors_previous_7d: before.visitors,
            })
        } else {
            None
        };
        conn.done();
        analytics
    } else {
        None
    };
    Ok(ProjectSummary {
        project_id: project.id,
        environment_id: env.id,
        database,
        databases,
        compute,
        auth,
        billing,
        analytics,
        approvals: SummaryApprovals { pending },
        last_activity,
    })
}

/// A runtime's defaults for a new service in an environment: the tier and
/// size of the workspace's plan with platform billing on (`limits`), else the
/// free tier.
pub fn new_runtime(
    compute: &ComputeConfig,
    env: &EnvRow,
    service_id: Uuid,
    kind: ServiceKind,
    cfg: &ServiceConfig,
    limits: Option<&crate::platform::limits::Limits>,
) -> repo::compute::NewRuntime {
    let tier = limits.map_or(ServiceTier::Free, |l| l.service_tier());
    let defaults = compute.tier(tier);
    let size = limits.map(|l| sizes::catalog().default_for(&l.plan));
    // A compose file says itself what its containers count, and nobody expects them to sleep.
    let compose = cfg.compose.as_deref();
    let of_the_plan = size.map_or(defaults.cpu_millis, |s| s.cpu_millis);
    let memory_of_the_plan = size.map_or(defaults.memory_bytes, |s| s.memory_bytes);
    repo::compute::NewRuntime {
        id: Uuid::now_v7(),
        service_id,
        environment_id: env.id,
        project_id: env.project_id,
        tier,
        replicas: 1,
        cpu_millis: compose.map_or(of_the_plan, |c| c.cpu_millis),
        memory_bytes: compose.map_or(memory_of_the_plan, |c| c.memory_bytes),
        sleep_after_s: if compose.is_some() { None } else { defaults.sleep_after_s },
        public: cfg.public_default(kind),
    }
}

/// Puts the services of an environment on its workspace's plan (compute.md
/// "Plan limits", [`crate::platform::limits`]): the plan's tier (replicas,
/// sleep, the concurrent requests of a Free service) and size. An upgrade keeps
/// the size (the owner picks another); a downgrade puts every service on the
/// Free size and drops a pending add-on. The controller replaces the running
/// instances (make-before-break). Returns how many services changed.
pub(crate) async fn apply_plan(
    conn: &mut PgConnection,
    state: &AppState,
    environment_id: Uuid,
    limits: &crate::platform::limits::Limits,
    audit: &AuditCtx,
) -> AppResult<usize> {
    let Some(env) = repo::compute::lock_environment(conn, environment_id).await? else { return Ok(0) };
    let tier = limits.service_tier();
    let defaults = state.config.compute.tier(tier);
    let catalog = sizes::catalog();
    let mut changed = 0;
    for rt in repo::compute::runtimes_of_environment(&mut *conn, env.id).await? {
        if rt.tier == tier {
            continue;
        }
        let size = if rt.runtime.as_deref() == Some(spec::STATIC_RUNTIME) {
            None
        } else if limits.paid {
            // An upgrade keeps the size: picking a larger one is the owner's
            // (an add-on above the included one).
            Some(rt.size.as_deref().and_then(|n| catalog.get(n)).unwrap_or_else(|| catalog.free()))
        } else {
            Some(catalog.free())
        };
        let settings = repo::compute::RuntimeSettings {
            tier,
            replicas: rt.replicas.min(crate::limits::app(&state.config, tier).max_replicas),
            cpu_millis: size.map_or(rt.cpu_millis, |s| s.cpu_millis),
            memory_bytes: size.map_or(rt.memory_bytes, |s| s.memory_bytes),
            sleep_after_s: defaults.sleep_after_s,
            public: rt.public,
            sandbox: rt.sandbox.as_deref(),
        };
        repo::compute::set_runtime_settings(&mut *conn, rt.id, &settings).await?;
        repo::compute::set_runtime_size(&mut *conn, rt.id, size.map(|s| s.name.as_str()), None).await?;
        if limits.paid {
            // Pro never pauses: a paused service runs again.
            repo::compute::touch_activity(&mut *conn, env.id, rt.service_id).await?;
        }
        repo::audit::insert(
            &mut *conn,
            &audit
                .event(Some(env.workspace_id), "service.plan_applied")
                .resource(Resource::new("service", rt.service_id, &rt.service_name))
                .project(env.project_id)
                .meta(json!({
                    "environment_id": env.id,
                    "environment_name": env.name,
                    "plan": limits.plan,
                    "tier": { "from": rt.tier, "to": tier },
                    "size": size.map(|s| s.name.as_str()),
                    "replicas": settings.replicas,
                    "sleep_after_s": settings.sleep_after_s,
                })),
        )
        .await?;
        changed += 1;
    }
    Ok(changed)
}
