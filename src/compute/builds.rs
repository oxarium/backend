//! Builds (compute.md "Build"): a deployment whose source is an uploaded
//! archive or a git commit gets one `build` instance on a `builder` node
//! (or the `system` node when the operator allows it). The instance builds
//! and pushes the images; its report and its artifacts archive turn the
//! deployment into one that carries images, and the usual release follows.
//!
//! Nothing a builder says is trusted beyond its own project: repositories
//! are computed here, digests and names are validated, the configuration
//! file and the migrations go through the same checks as an API request.

use std::collections::BTreeSet;
use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use hyper::StatusCode;
use serde_json::{Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::compute::model::DeploymentNeeds;
use crate::compute::needs::Wants;
use crate::compute::{config, logs};
use crate::crypto::{Aad, sha256};
use crate::db::s3::S3Client;
use crate::error::{AppError, AppResult};
use crate::fleet::model::DesiredInstance;
use crate::fleet::{GIT_SINCE, agent_knows};
use crate::git::push::{clipped, is_sha};
use crate::objects::keys::{ARTIFACTS, ARTIFACTS_MAX};
use crate::repo::builds::{BuildRow, InstanceBuild, Place};
use crate::repo::{self, audit::Resource};
use crate::service::deployments::{Built, BuiltService, builds_unavailable};
use crate::service::previews::is_branch;
use crate::service::{AuditCtx, git, repository};
use crate::state::AppState;
use crate::validation::is_variable_key;

/// Compressed source archives above this are refused (`413`).
pub const SOURCE_MAX_BYTES: u64 = 100 << 20;
pub const UPLOAD_VALID: Duration = Duration::from_secs(15 * 60);
const ARTIFACTS_UNPACKED_MAX: u64 = 16 << 20;
/// URLs and tokens in a build spec live this long.
const SPEC_VALID: Duration = Duration::from_secs(3600);
/// A build waits this long for a node with room.
const WAIT_FOR_NODE: time::Duration = time::Duration::minutes(10);
/// After `timeout_s` the agent stops the build; this is how much longer the
/// control plane waits for its report.
const REPORT_GRACE: time::Duration = time::Duration::seconds(120);
const FAILURES: [&str; 7] = [
    "config_invalid",
    "detection_failed",
    "start_command_required",
    "source_fetch_failed",
    "build_failed",
    "build_out_of_memory",
    "build_timeout",
];

/// The project's file lists variables for its builds that this one was not given.
const MISSED: &str = "build_env_missed";
/// As many of them are said.
const MAX_MISSED: usize = 40;

/// Limits of a `build` instance by where it runs.
struct Limits {
    memory_mb: i64,
    cpu_millis: i64,
    disk_bytes: i64,
    pids: i64,
    weight: i64,
    concurrent: i64,
    max_image_bytes: i64,
}

fn limits(state: &AppState, location: &str) -> Limits {
    let c = &state.config.compute;
    let base = if location == "system" {
        Limits {
            memory_mb: 384,
            cpu_millis: 1000,
            disk_bytes: 2 << 30,
            pids: 512,
            weight: 10,
            concurrent: 1,
            max_image_bytes: 1 << 30,
        }
    } else {
        Limits {
            memory_mb: 4096,
            cpu_millis: 2000,
            disk_bytes: 8 << 30,
            pids: 2048,
            weight: 100,
            concurrent: 2,
            max_image_bytes: 2 << 30,
        }
    };
    Limits {
        memory_mb: c.build_memory_mb.map_or(base.memory_mb, i64::from),
        cpu_millis: c.build_cpu_millis.map_or(base.cpu_millis, i64::from),
        ..base
    }
}

/// The bucket that builds take an uploaded source from. The storage on the server itself is none for them: they run
/// other people's code and get no way to it (self-host.md).
fn bucket(state: &AppState) -> Option<Arc<S3Client>> {
    logs::storage(state).filter(|_| !state.config.storage_is_here())
}

/// There are a builder image and a registry.
fn configured(state: &AppState) -> bool {
    let c = &state.config.compute;
    c.enabled() && c.builder_image.is_some() && c.registry_host.is_some()
}

/// Every kind of build can run: there is a bucket too, and a `builder` node exists or the system node may build
/// (`Meta.features: builds`).
pub async fn available(state: &AppState) -> AppResult<bool> {
    if !configured(state) || bucket(state).is_none() {
        return Ok(false);
    }
    Ok(state.config.compute.build_on_system_node || repo::builds::builder_exists(&state.db).await?)
}

/// Builds from any Git can run, which need no bucket but a node whose agent knows them (`Meta.features: git`).
pub async fn from_git(state: &AppState) -> AppResult<bool> {
    if !configured(state) {
        return Ok(false);
    }
    let versions = repo::builds::agent_versions(&state.db, state.config.compute.build_on_system_node).await?;
    Ok(versions.iter().any(|version| agent_knows(version.as_deref(), GIT_SINCE)))
}

/// Builds from a repository of a GitHub installation can run, in the one way or the other.
pub async fn from_github(state: &AppState) -> AppResult<bool> {
    Ok(available(state).await? || from_git(state).await?)
}

pub fn source_key(deployment_id: Uuid) -> String {
    format!("sources/{deployment_id}.tar.zst")
}

fn artifacts_key(deployment_id: Uuid) -> String {
    format!("{ARTIFACTS}{deployment_id}.tar.zst")
}

/// The stored spec of a build instance: everything but the secrets
/// ([`inject`] adds those when the node asks).
async fn spec(conn: &mut sqlx::PgConnection, state: &AppState, b: &BuildRow, location: &str) -> AppResult<Value> {
    let c = &state.config.compute;
    let registry = c.registry_host.as_deref().unwrap_or_default();
    let project = repo::projects::get(&mut *conn, b.project_id).await?.ok_or_else(AppError::not_found)?;
    let prefix = format!("{registry}/{}", project.project_ref);
    let services: Vec<Value> = repo::compute::services_of_project(&mut *conn, b.project_id)
        .await?
        .iter()
        .map(|s| {
            let key = |name: &str| s.config.get(name).cloned().unwrap_or(Value::Null);
            json!({
                "name": s.name, "root": s.root, "builder": s.config.get("builder").cloned().unwrap_or(json!("auto")),
                "dockerfile": key("dockerfile"), "build": key("build"), "start": key("start"),
                "output": key("output"), "port": key("port"), "repository": format!("{prefix}/{}", s.name),
            })
        })
        .collect();
    let l = limits(state, location);
    let source = if is_git(&b.source) {
        json!({ "type": "git" })
    } else {
        json!({ "type": "archive", "sha256": b.source["sha256"] })
    };
    Ok(json!({
        "image": c.builder_image,
        "deployment_id": b.deployment_id,
        "source": source,
        "services": services,
        "build_env": {},
        "push": { "registry": registry, "repository_prefix": prefix, "username": "oxa-build" },
        "cache": true,
        "static_base": c.static_base_image,
        "max_image_bytes": l.max_image_bytes,
        "resources": {
            "cpu_millis": l.cpu_millis, "memory_bytes": l.memory_mb << 20, "disk_bytes": l.disk_bytes, "pids": l.pids
        },
        "weights": { "cpu": l.weight, "io": l.weight },
        "timeout_s": c.build_timeout.as_secs(),
    }))
}

fn is_git(stored: &Value) -> bool {
    stored.get("type").and_then(Value::as_str) == Some("git")
}

/// The builder has its source: what opens a repository is not handed out again.
fn fetched(report: Option<&Value>) -> bool {
    report.and_then(|r| r.get("phase")?.as_str()).is_some_and(|phase| phase != "fetching")
}

/// The secret fields of one build: the source with what opens it, the push password and, where the builder uploads
/// what it leaves behind, the URL for that, each good for an hour.
async fn complete(state: &AppState, b: &InstanceBuild, spec: &mut Value) -> AppResult<()> {
    let bucket = bucket(state);
    if is_git(&b.source) {
        spec["source"] = repository::clone_source(state, &b.source, fetched(b.report.as_ref())).await?;
    } else {
        let key = b.source.get("key").and_then(Value::as_str).unwrap_or_default();
        let url = bucket.as_ref().ok_or_else(builds_unavailable)?.presign_get(key, SPEC_VALID);
        spec["source"]["url"] = json!(url.as_str());
    }
    spec["push"]["token"] = json!(crate::compute::registry::signer(state).await?.build_password(b.project_id)?);
    add_variables(state, b.environment_id, spec).await?;
    if let Some(key) = b.artifacts_key.as_deref() {
        let url = bucket.as_ref().ok_or_else(builds_unavailable)?.presign_put(key, None, SPEC_VALID);
        spec["artifacts_url"] = json!(url.as_str());
    }
    Ok(())
}

/// The variables of the environment that builds see, a mark that changes with them (a layer of the cache knows nothing
/// of the secrets that it was built with), and the names of the others, so that a build can say which it misses.
async fn add_variables(state: &AppState, environment_id: Uuid, spec: &mut Value) -> AppResult<()> {
    let (mut seen, mut others, mut mark) = (serde_json::Map::new(), Vec::new(), String::new());
    for v in repo::variables::for_a_build(&state.db, environment_id).await? {
        let (Some(key_id), Some(blob)) = (v.value_key_id, v.value_sealed) else {
            others.push(v.key);
            continue;
        };
        let value = state.keyring.open(&key_id, &blob, Aad::Variable { environment_id, key: &v.key })?;
        mark.push_str(&format!("{} {}\n", v.key, v.updated_at.unix_timestamp_nanos()));
        seen.insert(v.key, json!(String::from_utf8_lossy(&value)));
    }
    let mark = data_encoding::HEXLOWER.encode(&sha256(format!("{environment_id}\n{mark}").as_bytes())[..8]);
    spec["build_env_mark"] = if seen.is_empty() { Value::Null } else { json!(mark) };
    spec["build_env"] = Value::Object(seen);
    spec["build_env_unseen"] = json!(others);
    Ok(())
}

/// Adds the secret fields to the `build` instances of a node's desired state. A build whose source is not to be had
/// (its link is gone, GitHub refuses) fails and is left out: the rest of the node does not wait for it.
pub async fn inject(state: &AppState, instances: &mut Vec<DesiredInstance>) -> AppResult<()> {
    let ids: Vec<Uuid> = instances.iter().filter(|i| i.kind == "build").map(|i| i.id).collect();
    if ids.is_empty() {
        return Ok(());
    }
    let builds = repo::builds::of_instances(&state.db, &ids).await?;
    let mut failed = Vec::new();
    for instance in instances.iter_mut().filter(|i| i.kind == "build") {
        let Some(b) = builds.iter().find(|b| b.instance_id == instance.id) else { continue };
        let Err(err) = complete(state, b, &mut instance.spec).await else { continue };
        // The console's own trouble is no fault of the build: the node asks again.
        if matches!(err.status(), StatusCode::INTERNAL_SERVER_ERROR | StatusCode::SERVICE_UNAVAILABLE) {
            return Err(err);
        }
        let detail = err.detail().unwrap_or("The source of this build is not there any more.");
        let report = json!({ "phase": "fetching", "failure": "source_fetch_failed", "failure_detail": detail });
        repo::builds::report_failure(&state.db, instance.id, &report).await?;
        failed.push(instance.id);
    }
    if !failed.is_empty() {
        instances.retain(|i| !failed.contains(&i.id));
        kick(state);
    }
    Ok(())
}

/// Looks at every build that waits or runs.
pub async fn run(state: &AppState) {
    let open = match repo::builds::open(&state.db).await {
        Ok(open) => open,
        Err(err) => {
            tracing::warn!(error = ?err, "listing builds failed");
            return;
        }
    };
    for (deployment_id, environment_id) in open {
        if let Err(err) = step(state, deployment_id, environment_id).await {
            tracing::warn!(deployment_id = %deployment_id, error = ?err, "advancing a build failed");
        }
    }
}

/// Runs [`run`] in the background (after a request or a report).
pub fn kick(state: &AppState) {
    let state = state.clone();
    tokio::spawn(async move { run(&state).await });
}

async fn remove_instance(conn: &mut sqlx::PgConnection, b: &BuildRow) -> AppResult<Vec<(Uuid, i64)>> {
    let (Some(instance), Some(node)) = (b.instance_id, b.node_id) else { return Ok(Vec::new()) };
    repo::builds::delete_instance(&mut *conn, instance).await?;
    Ok(repo::fleet::bump_generations(conn, &[node], false).await?)
}

async fn fail(conn: &mut sqlx::PgConnection, b: &BuildRow, message: &str, detail: &str) -> AppResult<()> {
    if repo::builds::close_deployment(conn, b.deployment_id, Some((message, detail))).await?
        && let Some(d) = repo::compute::deployment(&mut *conn, b.deployment_id).await?
    {
        let name = format!("#{}", d.number);
        let ctx = AuditCtx::system();
        let event = ctx
            .event(Some(d.workspace_id), "deployment.failed")
            .resource(Resource::new("deployment", d.id, &name))
            .project(d.project_id)
            .meta(json!({ "environment_id": d.environment_id, "status_message": message }));
        repo::audit::insert(&mut *conn, &event).await?;
    }
    repo::builds::finish(&mut *conn, b.deployment_id, "failed").await?;
    Ok(())
}

async fn step(state: &AppState, deployment_id: Uuid, environment_id: Uuid) -> AppResult<()> {
    let mut tx = state.db.begin().await?;
    if repo::compute::lock_environment(&mut tx, environment_id).await?.is_none() {
        return Ok(());
    }
    let Some(b) = repo::builds::lock(&mut tx, deployment_id).await? else { return Ok(()) };
    let now = OffsetDateTime::now_utc();
    let limit = time::Duration::seconds(i64::try_from(state.config.compute.build_timeout.as_secs()).unwrap_or(900));
    let stopped = matches!(b.instance_state.as_deref(), Some("stopped" | "failed"));
    let mut bumped = Vec::new();
    // The images are taken and the deployment went on (fleet-protocol.md
    // "`done` comes before the cache export"): the instance exports the
    // layer cache and is removed when it stops, or at the build timeout.
    if b.state == "building" && b.status != "building" && reported_done(b.report.as_ref()) {
        if !(stopped || b.started_at.is_some_and(|at| now - at > limit + REPORT_GRACE)) {
            return Ok(());
        }
        bumped = remove_instance(&mut tx, &b).await?;
        let state_now = if b.status == "failed" { "failed" } else { "succeeded" };
        repo::builds::finish(&mut *tx, deployment_id, state_now).await?;
        tx.commit().await?;
        state.fleet.hub.publish_all(&bumped);
        return Ok(());
    }
    // Canceled, superseded or failed meanwhile: the build goes with it.
    if !matches!(b.status.as_str(), "queued" | "building") {
        bumped = remove_instance(&mut tx, &b).await?;
        repo::builds::finish(&mut *tx, deployment_id, "canceled").await?;
        tx.commit().await?;
        state.fleet.hub.publish_all(&bumped);
        return Ok(());
    }
    match b.state.as_str() {
        "queued" => {
            let nodes = repo::builds::nodes(&mut *tx, state.config.compute.build_on_system_node).await?;
            let location = |pool: &str| if pool == "builder" { "builder" } else { "system" };
            // An older agent knows no Git but GitHub's, and the builder needs a bucket there.
            let any = bucket(state).is_some() && git::link_of(&b.source).is_none();
            let room = |node: &Place| node.running < limits(state, location(&node.pool)).concurrent;
            let known = nodes.iter().map(|node| (node, agent_knows(node.agent_version.as_deref(), GIT_SINCE)));
            match known.into_iter().find(|(node, knows)| (any || *knows) && room(node)) {
                Some((node, brings)) => {
                    let (node_id, location) = (node.id, location(&node.pool));
                    let spec = spec(&mut tx, state, &b, location).await?;
                    let l = limits(state, location);
                    let instance_id = Uuid::now_v7();
                    repo::builds::insert_instance(
                        &mut *tx,
                        &repo::builds::NewInstance {
                            id: instance_id,
                            node_id,
                            spec: &spec,
                            cpu_millis: l.cpu_millis,
                            memory_bytes: l.memory_mb << 20,
                        },
                    )
                    .await?;
                    let key = (!brings).then(|| artifacts_key(deployment_id));
                    repo::builds::set_building(&mut *tx, deployment_id, instance_id, node_id, location, key.as_deref())
                        .await?;
                    repo::builds::set_deployment_building(&mut *tx, deployment_id).await?;
                    bumped = repo::fleet::bump_generations(&mut tx, &[node_id], false).await?;
                }
                None if b.queued_at.is_some_and(|at| now - at > WAIT_FOR_NODE) => {
                    fail(&mut tx, &b, "insufficient_capacity", "no builder had room for this build within 10 minutes")
                        .await?;
                }
                None => return Ok(()),
            }
        }
        "building" => {
            let report = b.report.clone().unwrap_or(Value::Null);
            let told = took(&mut tx, &b, &report).await?;
            let failure = report.get("failure").and_then(Value::as_str);
            let detail: String =
                report.get("failure_detail").and_then(Value::as_str).unwrap_or_default().chars().take(500).collect();
            if let Some(failure) = failure {
                bumped = remove_instance(&mut tx, &b).await?;
                let missed = missed(&report);
                // Who has to wait for a yes gets nothing more into a build before it: that yes comes after the build.
                if failure == MISSED && !b.needs_approval && show(&mut tx, &b, &missed).await? {
                    repo::builds::begin_again(&mut *tx, deployment_id).await?;
                    tx.commit().await?;
                    state.fleet.hub.publish_all(&bumped);
                    kick(state);
                    return Ok(());
                }
                let message = FAILURES.iter().find(|f| **f == failure).copied().unwrap_or("build_failed");
                fail(&mut tx, &b, message, &detail).await?;
                let all = repo::variables::for_a_build(&mut *tx, b.environment_id).await?;
                let unseen = all.into_iter().filter(|v| v.value_sealed.is_none()).map(|v| v.key);
                let build: Vec<String> = unseen.filter(|name| missed.contains(name)).collect();
                if !build.is_empty() {
                    let needs = DeploymentNeeds { build, ..DeploymentNeeds::default() };
                    repo::compute::set_needs(&mut *tx, deployment_id, &needs).await?;
                }
            } else if reported_done(Some(&report)) {
                // The images exist: the deployment takes them (in its own
                // transaction; object storage is read without locks held),
                // also while the builder still exports the layer cache.
                tx.commit().await?;
                return finish(state, b).await;
            } else if stopped {
                bumped = remove_instance(&mut tx, &b).await?;
                fail(&mut tx, &b, "build_failed", "the builder stopped without a result").await?;
            } else if b.started_at.is_some_and(|at| now - at > limit + REPORT_GRACE) {
                bumped = remove_instance(&mut tx, &b).await?;
                fail(&mut tx, &b, "build_timeout", "the build did not finish in time").await?;
            } else if !told {
                return Ok(());
            }
        }
        _ => return Ok(()),
    }
    tx.commit().await?;
    state.fleet.hub.publish_all(&bumped);
    Ok(())
}

/// The names that a build has missed: variables of its environment that builds do not see.
fn missed(report: &Value) -> Vec<String> {
    let services = report["services"].as_array().into_iter().flatten();
    let names = services.flat_map(|service| service["build_env"].as_array().into_iter().flatten());
    let names = names.filter_map(Value::as_str).filter(|name| is_variable_key(name)).map(str::to_owned);
    names.collect::<BTreeSet<_>>().into_iter().take(MAX_MISSED).collect()
}

/// Lets builds see what the project's file lists for them. `false`: they saw all of it before.
async fn show(conn: &mut sqlx::PgConnection, b: &BuildRow, names: &[String]) -> AppResult<bool> {
    let shown = repo::variables::show_to_builds(&mut *conn, b.environment_id, names).await?;
    let ctx = AuditCtx { reason: Some("oxarium.toml lists it for builds.".into()), ..AuditCtx::system() };
    for name in &shown {
        let event = ctx
            .event(Some(b.workspace_id), "variable.set")
            .resource(Resource { kind: "variable", id: None, name })
            .project(b.project_id)
            .meta(json!({
                "environment_id": b.environment_id, "deployment_id": b.deployment_id, "key": name, "created": false,
                "build": true,
            }));
        repo::audit::insert(&mut *conn, &event).await?;
    }
    Ok(!shown.is_empty())
}

/// What the builder says it took: the deployment shows it, and a linked repository learns from it what its link has
/// left open. `false`: nothing new. Of a repository by its address only the builder knows the commit; of one at GitHub
/// the message about the push has said it before.
async fn took(conn: &mut sqlx::PgConnection, b: &BuildRow, report: &Value) -> AppResult<bool> {
    let Some(source) = report.get("source").filter(|source| source.is_object() && is_git(&b.source)) else {
        return Ok(false);
    };
    let link = git::link_of(&b.source);
    let text = |name: &str| source.get(name).and_then(Value::as_str).map(str::to_owned);
    let sha = text("sha").filter(|sha| is_sha(sha));
    let branch = text("branch").filter(|branch| is_branch(branch));
    let before = b.git.clone().filter(Value::is_object).unwrap_or_else(|| {
        json!({
            "repository": b.source.get("repository"), "sha": null, "branch": null, "message": null, "author": null,
            "pull_request": null,
        })
    });
    let mut git = before.clone();
    let mut learned = false;
    for (name, said) in [
        ("sha", sha),
        ("branch", branch.clone()),
        ("message", clipped(source, &["/message"], 500)),
        ("author", clipped(source, &["/author"], 100)),
    ] {
        if let Some(said) = said.filter(|_| link.is_some() || git[name].is_null()) {
            git[name] = json!(said);
        }
    }
    if let Some(link) = link {
        // Asked for neither a commit nor a branch, the builder took the repository's own one.
        let open = ["sha", "branch"].iter().all(|name| b.source.get(name).is_none_or(Value::is_null));
        let own = branch.as_deref().filter(|_| open);
        learned = git::learned(&mut *conn, link, text("host_key").as_deref(), own).await?;
    }
    if git != before {
        repo::builds::set_git(&mut *conn, b.deployment_id, &git).await?;
    }
    Ok(learned || git != before)
}

/// What a build leaves behind, brought by the node that runs it (`PUT /agent/v1/builds/{deployment_id}/artifacts`).
pub async fn take_artifacts(state: &AppState, node_id: Uuid, deployment_id: Uuid, packed: &[u8]) -> AppResult<()> {
    if repo::builds::put_artifacts(&state.db, deployment_id, node_id, packed).await? {
        return Ok(());
    }
    Err(AppError::not_found())
}

/// The builder reported its images pushed and its artefact uploaded.
fn reported_done(report: Option<&Value>) -> bool {
    report.is_some_and(|r| {
        r.get("phase").and_then(Value::as_str) == Some("done") && r.get("failure").is_none_or(Value::is_null)
    })
}

fn built_services(report: &Value) -> Result<Vec<BuiltService>, String> {
    let list = report.get("services").and_then(Value::as_array).ok_or("the build reported no services")?;
    if list.is_empty() || list.len() > 20 {
        return Err("the build reported no services".to_owned());
    }
    let mut out = Vec::new();
    for s in list {
        let text = |key: &str| s.get(key).and_then(Value::as_str).map(str::to_owned);
        let name = text("name").ok_or("a built service has no name")?;
        if text("state").as_deref() != Some("succeeded") {
            return Err(format!("service `{name}` was not built"));
        }
        let digest = text("digest").unwrap_or_default();
        let hex = digest.strip_prefix("sha256:").unwrap_or_default();
        if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            return Err(format!("service `{name}` has no image digest"));
        }
        let runtime = match text("runtime").as_deref() {
            Some("static") => "static",
            _ => "container",
        };
        out.push(BuiltService {
            name,
            digest,
            builder: text("builder").map(|b| b.chars().take(40).collect()),
            framework: clipped(s, &["/framework"], 40).map(|name| name.replace('\n', " ")),
            runtime: runtime.to_owned(),
            start: text("start").filter(|s| s.len() <= 2000),
            port: s.get("port").and_then(Value::as_u64).and_then(|n| u16::try_from(n).ok()).filter(|n| *n > 0),
            image_bytes: s.get("image_bytes").and_then(Value::as_i64).filter(|n| *n >= 0),
            duration_ms: s.get("duration_ms").and_then(Value::as_i64).filter(|n| *n >= 0),
            release: s.pointer("/needs/release").and_then(config::release_command),
        });
    }
    Ok(out)
}

/// What the built services need beside their code.
fn wants(report: &Value) -> Wants {
    let mut all = Wants::default();
    for service in report["services"].as_array().into_iter().flatten() {
        all.take(&service["needs"]);
    }
    all
}

/// Files of the builder's artifacts archive that the deployment takes.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Artifacts {
    pub config: Option<String>,
    pub migrations: Vec<(String, String)>,
    pub seed: Option<String>,
}

/// Reads a `tar.zst` of regular files: `oxarium.toml`, `migrations/*.sql`
/// and `seed.sql`; anything else is ignored.
pub fn read_artifacts(packed: &[u8]) -> Result<Artifacts, String> {
    let decoder = ruzstd::decoding::StreamingDecoder::new(packed).map_err(|_| "the artifacts are not a zstd stream")?;
    let mut tar = Vec::new();
    decoder.take(ARTIFACTS_UNPACKED_MAX + 1).read_to_end(&mut tar).map_err(|_| "the artifacts cannot be read")?;
    if tar.len() as u64 > ARTIFACTS_UNPACKED_MAX {
        return Err("the artifacts are too large".to_owned());
    }
    let mut out = Artifacts::default();
    let mut at = 0usize;
    let mut entries = 0;
    while at + 512 <= tar.len() {
        let header = &tar[at..at + 512];
        if header.iter().all(|b| *b == 0) {
            break;
        }
        entries += 1;
        if entries > 2000 {
            return Err("the artifacts have too many entries".to_owned());
        }
        let field = |range: std::ops::Range<usize>| {
            let raw = &header[range];
            let end = raw.iter().position(|b| *b == 0).unwrap_or(raw.len());
            String::from_utf8_lossy(&raw[..end]).trim().to_owned()
        };
        let size = usize::from_str_radix(&field(124..136), 8).map_err(|_| "the artifacts have a damaged entry")?;
        let start = at + 512;
        let end = start.checked_add(size).filter(|end| *end <= tar.len()).ok_or("the artifacts are cut short")?;
        at = start + size.div_ceil(512) * 512;
        // Regular files only; no links, no directories.
        if !matches!(header[156], b'0' | 0) {
            continue;
        }
        let (prefix, name) = (field(345..500), field(0..100));
        let path = if prefix.is_empty() { name } else { format!("{prefix}/{name}") };
        let path = path.trim_start_matches("./");
        let text = || String::from_utf8(tar[start..end].to_vec()).map_err(|_| format!("`{path}` is not UTF-8"));
        match path {
            "oxarium.toml" => out.config = Some(text()?),
            "seed.sql" => out.seed = Some(text()?),
            _ => {
                if let Some(file) = path.strip_prefix("migrations/")
                    && !file.contains('/')
                    && file.ends_with(".sql")
                {
                    out.migrations.push((file.to_owned(), text()?));
                }
            }
        }
    }
    Ok(out)
}

/// A build that ended well: its images, configuration and migrations
/// become the deployment's.
async fn finish(state: &AppState, b: BuildRow) -> AppResult<()> {
    let report = b.report.clone().unwrap_or(Value::Null);
    let storage = logs::storage(state);
    let outcome: Result<Built, (&'static str, String)> = async {
        let services = built_services(&report).map_err(|e| ("build_failed", e))?;
        // `None`: a source without configuration or migrations leaves nothing behind.
        let packed = match (b.artifacts_key.as_deref(), storage.as_ref()) {
            (None, _) => {
                let brought = repo::builds::artifacts(&state.db, b.deployment_id).await;
                brought.map_err(|e| ("internal", e.to_string()))?.map(Bytes::from)
            }
            (Some(key), Some(storage)) => match storage.size(key).await {
                Ok(Some(size)) if size > ARTIFACTS_MAX => {
                    return Err(("build_failed", "the build's artifacts are too large".to_owned()));
                }
                Ok(Some(_)) => storage.get(key).await.map_err(|e| ("internal", e.to_string()))?,
                Ok(None) => None,
                Err(e) => return Err(("internal", e.to_string())),
            },
            (Some(_), None) => None,
        };
        let artifacts = match packed {
            Some(packed) => read_artifacts(&packed).map_err(|e| ("build_failed", e))?,
            None => Artifacts::default(),
        };
        Ok(Built {
            services,
            wants: wants(&report),
            config: artifacts.config,
            migrations: artifacts.migrations,
            seed: artifacts.seed,
            location: b.location.clone().unwrap_or_else(|| "builder".to_owned()),
        })
    }
    .await;
    let failed = match outcome {
        Ok(built) => {
            crate::service::deployments::fill_built(state, b.deployment_id, built).await?;
            None
        }
        Err(failure) => Some(failure),
    };
    let mut tx = state.db.begin().await?;
    if repo::compute::lock_environment(&mut tx, b.environment_id).await?.is_none() {
        return Ok(());
    }
    let Some(b) = repo::builds::lock(&mut tx, b.deployment_id).await? else { return Ok(()) };
    let stopped = matches!(b.instance_state.as_deref(), Some("stopped" | "failed"));
    let mut bumped = Vec::new();
    match failed {
        Some((message, detail)) => {
            bumped = remove_instance(&mut tx, &b).await?;
            fail(&mut tx, &b, message, &detail).await?;
        }
        None if stopped => {
            bumped = remove_instance(&mut tx, &b).await?;
            let state_now = if b.status == "failed" { "failed" } else { "succeeded" };
            repo::builds::finish(&mut *tx, b.deployment_id, state_now).await?;
        }
        // Still exporting the layer cache: [`step`] removes it when it stops.
        None => {}
    }
    tx.commit().await?;
    state.fleet.hub.publish_all(&bumped);
    // The source archive and the artifacts are not needed again.
    if let Some(storage) = storage {
        let mut keys: Vec<String> = b.artifacts_key.iter().cloned().collect();
        if let Some(key) = b.source.get("key").and_then(Value::as_str) {
            keys.push(key.to_owned());
        }
        if let Err(err) = storage.delete_keys(&keys).await {
            tracing::warn!(error = %err, "deleting a build's source and artifacts failed");
        }
    }
    crate::compute::attention(state, &[b.environment_id]).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tar(files: &[(&str, u8, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, kind, data) in files {
            let mut header = [0u8; 512];
            header[..name.len()].copy_from_slice(name.as_bytes());
            let size = format!("{:011o}", data.len());
            header[124..135].copy_from_slice(size.as_bytes());
            header[156] = *kind;
            out.extend_from_slice(&header);
            out.extend_from_slice(data);
            out.resize(out.len().div_ceil(512) * 512, 0);
        }
        out.extend_from_slice(&[0u8; 1024]);
        ruzstd::encoding::compress_to_vec(out.as_slice(), ruzstd::encoding::CompressionLevel::Fastest)
    }

    #[test]
    fn artifacts_take_known_regular_files_only() {
        let packed = tar(&[
            ("./oxarium.toml", b'0', b"[services.web]\nkind = \"web\"\n"),
            ("result.json", b'0', b"{}"),
            ("migrations/0001_init.sql", b'0', b"CREATE TABLE a ();"),
            ("migrations/nested/0002.sql", b'0', b"x"),
            ("migrations/0003_link.sql", b'2', b""),
            ("migrations/readme.md", b'0', b"x"),
            ("../etc/passwd", b'0', b"x"),
            ("seed.sql", 0, b"INSERT INTO a DEFAULT VALUES;"),
        ]);
        let read = read_artifacts(&packed).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(read.config.as_deref(), Some("[services.web]\nkind = \"web\"\n"));
        assert_eq!(read.migrations, [("0001_init.sql".to_owned(), "CREATE TABLE a ();".to_owned())]);
        assert_eq!(read.seed.as_deref(), Some("INSERT INTO a DEFAULT VALUES;"));
        assert!(read_artifacts(b"junk").is_err());
        let cut = {
            let mut header = [0u8; 512];
            header[..4].copy_from_slice(b"a.sq");
            header[124..135].copy_from_slice(b"00000001000");
            ruzstd::encoding::compress_to_vec(&header[..], ruzstd::encoding::CompressionLevel::Fastest)
        };
        assert!(read_artifacts(&cut).is_err());
        assert!(read_artifacts(&tar(&[("oxarium.toml", b'0', &[0xff, 0xfe])])).is_err());
    }

    #[test]
    fn build_reports_are_validated() {
        let digest = format!("sha256:{}", "ab".repeat(32));
        let ok = json!({ "phase": "done", "services": [
            { "name": "web", "state": "succeeded", "builder": "nextjs", "runtime": "container", "digest": digest,
              "image_bytes": 81234567, "start": "next start", "duration_ms": 84211 },
            { "name": "site", "state": "succeeded", "runtime": "static", "digest": digest }
        ]});
        let services = built_services(&ok).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(services.len(), 2);
        assert_eq!((services[0].runtime.as_str(), services[1].runtime.as_str()), ("container", "static"));
        assert_eq!(services[0].image_bytes, Some(81234567));
        for bad in [
            json!({}),
            json!({ "services": [] }),
            json!({ "services": [{ "name": "web", "state": "failed", "digest": digest }] }),
            json!({ "services": [{ "name": "web", "state": "succeeded", "digest": "sha256:xyz" }] }),
            json!({ "services": [{ "name": "web", "state": "succeeded", "digest": "registry.evil/x@sha256:00" }] }),
            json!({ "services": [{ "state": "succeeded", "digest": digest }] }),
        ] {
            assert!(built_services(&bad).is_err(), "{bad}");
        }
    }
}
