//! Compute: services, service runtimes, deployments, app instances, cron
//! runs, certificates and the HTTP routes generation. SQL only.

use futures_util::stream::BoxStream;
use serde_json::Value;
use serde_json::value::RawValue;
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::compute::choice::PickedApp;
use crate::compute::model::{AwaitedImages, DeploymentChoice, DeploymentNeeds};
use crate::compute::needs::Wants;
use crate::crypto::Sealed;
use crate::domain::{Actor, DeploymentStatus, EnvironmentKind, ServiceKind, ServiceMaker, ServiceTier};
use crate::models::AddonRef;
use crate::repo::addons::Added;

pub const HTTP_ROUTES_CHANNEL: &str = "oxarium_http_routes";
pub const SERVICE_NAME_CONSTRAINT: &str = "services_project_name_key";
pub const MAX_SERVICES: i64 = 10;
/// The same of a project that is an app from a compose file.
pub const MAX_APP_SERVICES: i64 = 30;
pub const CRON_RUNS_KEPT: i64 = 100;

// ------------------------------------------------------------------ environments

/// An environment as the compute layer needs it.
#[derive(Clone, Debug, FromRow)]
pub struct EnvRow {
    pub id: Uuid,
    pub project_id: Uuid,
    pub workspace_id: Uuid,
    pub name: String,
    #[sqlx(try_from = "String")]
    pub kind: EnvironmentKind,
    pub project_ref: String,
    pub project_name: String,
    pub workspace_slug: String,
    pub variables_version: i64,
    pub active_deployment_id: Option<Uuid>,
    /// Of an add-on ([`crate::repo::addons`]), which is inside a project of its own: the environment that it was added
    /// to, and that one's project.
    pub parent_id: Option<Uuid>,
    pub parent_project_id: Option<Uuid>,
}

impl EnvRow {
    /// The environment that people know it as: an add-on is a part of the one that it was added to.
    pub fn shown_id(&self) -> Uuid {
        self.parent_id.unwrap_or(self.id)
    }

    pub fn shown_project(&self) -> Uuid {
        self.parent_project_id.unwrap_or(self.project_id)
    }

    /// The add-on that it is inside: its project has its name.
    pub fn addon(&self) -> Option<AddonRef> {
        self.parent_id.map(|_| AddonRef { id: self.project_id, name: self.project_name.clone() })
    }
}

macro_rules! env_select {
    () => {
        "SELECT e.id, e.project_id, e.workspace_id, e.name, e.kind, p.ref AS project_ref, p.name AS project_name, \
                w.slug AS workspace_slug, v.variables AS variables_version, e.active_deployment_id, \
                o.id AS parent_id, o.project_id AS parent_project_id \
         FROM environments e JOIN projects p ON p.id = e.project_id \
         JOIN workspaces w ON w.id = e.workspace_id \
         JOIN environment_versions v ON v.environment_id = e.id \
         LEFT JOIN environments o ON o.id = p.addon_of "
    };
}

pub async fn environment(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<EnvRow>, sqlx::Error> {
    sqlx::query_as(concat!(env_select!(), "WHERE e.id = $1")).bind(id).fetch_optional(db).await
}

/// The environment, or that of one of its add-ons when the service is a part of it.
pub async fn environment_of(
    db: impl PgExecutor<'_>,
    id: Uuid,
    service_id: Option<Uuid>,
) -> Result<Option<EnvRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        env_select!(),
        "WHERE e.id = COALESCE((SELECT a.inside_id FROM addons a JOIN services s ON s.project_id = a.id \
                                WHERE a.environment_id = $1 AND s.id = $2), $1)"
    ))
    .bind(id)
    .bind(service_id)
    .fetch_optional(db)
    .await
}

/// The environment first, and then those of its add-ons by their names.
pub async fn environment_with_addons(db: impl PgExecutor<'_>, id: Uuid) -> Result<Vec<EnvRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        env_select!(),
        "WHERE e.id IN (SELECT $1 UNION ALL SELECT inside_id FROM addons WHERE environment_id = $1) \
         ORDER BY e.id <> $1, p.name"
    ))
    .bind(id)
    .fetch_all(db)
    .await
}

/// Where these services run, of what is reached through the environment: there, or in the environments of its add-ons.
pub async fn environments_of(
    db: impl PgExecutor<'_>,
    id: Uuid,
    service_ids: &[Uuid],
) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT DISTINCT COALESCE(a.inside_id, $1) FROM unnest($2::uuid[]) AS asked(id) \
         LEFT JOIN services s ON s.id = asked.id \
         LEFT JOIN addons a ON a.id = s.project_id AND a.environment_id = $1",
    )
    .bind(id)
    .bind(service_ids)
    .fetch_all(db)
    .await
}

/// Locks the environment row: the first lock of every compute change.
pub async fn lock_environment(conn: &mut PgConnection, id: Uuid) -> Result<Option<EnvRow>, sqlx::Error> {
    sqlx::query_as(concat!(env_select!(), "WHERE e.id = $1 FOR NO KEY UPDATE OF e")).bind(id).fetch_optional(conn).await
}

/// Locks the environments of an owner that is about to be deleted, those of their add-ons among them, in id order (the
/// first locks of that transaction). The owner is a workspace, a project or an environment.
pub async fn lock_environments(
    conn: &mut PgConnection,
    workspace_id: Option<Uuid>,
    project_id: Option<Uuid>,
    environment_id: Option<Uuid>,
) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT id FROM environments WHERE id IN ( \
           SELECT id FROM environments WHERE workspace_id = $1 OR project_id = $2 OR id = $3 \
           UNION ALL \
           SELECT a.inside_id FROM addons a JOIN environments e ON e.id = a.environment_id \
           WHERE e.project_id = $2 OR e.id = $3) \
         ORDER BY id FOR NO KEY UPDATE",
    )
    .bind(workspace_id)
    .bind(project_id)
    .bind(environment_id)
    .fetch_all(conn)
    .await
}

pub async fn production_environment(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<Option<EnvRow>, sqlx::Error> {
    sqlx::query_as(concat!(env_select!(), "WHERE e.project_id = $1 AND e.kind = 'production' ORDER BY e.id LIMIT 1"))
        .bind(project_id)
        .fetch_optional(db)
        .await
}

pub async fn set_active_deployment(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
    deployment_id: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE environments SET active_deployment_id = $2 WHERE id = $1")
        .bind(environment_id)
        .bind(deployment_id)
        .execute(db)
        .await
        .map(|_| ())
}

// ------------------------------------------------------------------ services

#[derive(Clone, Debug, FromRow)]
pub struct ServiceRow {
    pub id: Uuid,
    pub project_id: Uuid,
    pub workspace_id: Uuid,
    pub name: String,
    #[sqlx(try_from = "String")]
    pub kind: ServiceKind,
    pub root: String,
    pub config: Value,
    /// Those of `config` that the `oxarium.toml` has set, and `root` when it has.
    pub config_keys_from_file: Vec<String>,
    #[sqlx(try_from = "String")]
    pub made_by: ServiceMaker,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

macro_rules! service_columns {
    () => {
        "id, project_id, workspace_id, name, kind, root, config, config_keys_from_file, made_by, created_at, \
         updated_at"
    };
}

pub async fn services_of_project(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<Vec<ServiceRow>, sqlx::Error> {
    sqlx::query_as(concat!("SELECT ", service_columns!(), " FROM services WHERE project_id = $1 ORDER BY name"))
        .bind(project_id)
        .fetch_all(db)
        .await
}

/// The same, for a change of them: nobody else changes them before this transaction ends.
pub async fn lock_services(conn: &mut PgConnection, project_id: Uuid) -> Result<Vec<ServiceRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT ",
        service_columns!(),
        " FROM services WHERE project_id = $1 ORDER BY name FOR NO KEY UPDATE"
    ))
    .bind(project_id)
    .fetch_all(conn)
    .await
}

/// Those that production has.
pub async fn services_in_production(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT r.service_id FROM service_runtimes r JOIN environments e ON e.id = r.environment_id \
         WHERE r.project_id = $1 AND r.deployment_id IS NOT NULL AND e.kind = 'production'",
    )
    .bind(project_id)
    .fetch_all(db)
    .await
}

/// Those services of a project that a deployment has started somewhere.
pub async fn services_that_ran(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT DISTINCT service_id FROM service_runtimes WHERE project_id = $1 AND deployment_id IS NOT NULL",
    )
    .bind(project_id)
    .fetch_all(db)
    .await
}

/// A service, and the project that it is seen in: one of an add-on is seen in the project that this was added to.
#[derive(FromRow)]
pub struct ShownService {
    #[sqlx(flatten)]
    pub row: ServiceRow,
    pub shown_project_id: Uuid,
}

pub async fn shown_service(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<ShownService>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT ",
        service_columns!(),
        ", COALESCE((SELECT o.project_id FROM projects p JOIN environments o ON o.id = p.addon_of \
                     WHERE p.id = services.project_id), project_id) AS shown_project_id \
         FROM services WHERE id = $1"
    ))
    .bind(id)
    .fetch_optional(db)
    .await
}

pub async fn lock_service(conn: &mut PgConnection, id: Uuid) -> Result<Option<ServiceRow>, sqlx::Error> {
    sqlx::query_as(concat!("SELECT ", service_columns!(), " FROM services WHERE id = $1 FOR NO KEY UPDATE"))
        .bind(id)
        .fetch_optional(conn)
        .await
}

/// Whoever has made it: from now on it is there because of `maker`.
pub async fn set_maker(db: impl PgExecutor<'_>, id: Uuid, maker: ServiceMaker) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE services SET made_by = $2 WHERE id = $1").bind(id).bind(maker.as_str()).execute(db).await?;
    Ok(())
}

/// How many services a project has, and how many it may have. One that a new version of its compose
/// file has left out counts no more ([`crate::repo::apps`]).
pub async fn service_room(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<(i64, i64), sqlx::Error> {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM services s WHERE s.project_id = $1 \
                 AND (NOT s.config ? 'compose' \
                      OR EXISTS (SELECT 1 FROM service_runtimes r WHERE r.service_id = s.id))), \
                CASE WHEN EXISTS (SELECT 1 FROM project_apps a WHERE a.project_id = $1) THEN $2 ELSE $3 END",
    )
    .bind(project_id)
    .bind(MAX_APP_SERVICES)
    .bind(MAX_SERVICES)
    .fetch_one(db)
    .await
}

pub async fn service_count(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT count(*) FROM services WHERE project_id = $1").bind(project_id).fetch_one(db).await
}

pub struct NewService<'a> {
    pub id: Uuid,
    pub project_id: Uuid,
    pub workspace_id: Uuid,
    pub name: &'a str,
    pub kind: ServiceKind,
    pub root: &'a str,
    pub config: &'a Value,
    pub keys_from_file: &'a [String],
    pub made_by: ServiceMaker,
}

pub async fn insert_service(db: impl PgExecutor<'_>, s: &NewService<'_>) -> Result<ServiceRow, sqlx::Error> {
    sqlx::query_as(concat!(
        "INSERT INTO services (id, project_id, workspace_id, name, kind, root, config, config_keys_from_file, \
                               made_by) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING ",
        service_columns!()
    ))
    .bind(s.id)
    .bind(s.project_id)
    .bind(s.workspace_id)
    .bind(s.name)
    .bind(s.kind.as_str())
    .bind(s.root)
    .bind(s.config)
    .bind(s.keys_from_file)
    .bind(s.made_by.as_str())
    .fetch_one(db)
    .await
}

pub async fn update_service(
    db: impl PgExecutor<'_>,
    id: Uuid,
    root: &str,
    config: &Value,
    keys_from_file: &[String],
) -> Result<Option<ServiceRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        "UPDATE services SET root = $2, config = $3, config_keys_from_file = $4, updated_at = now() WHERE id = $1 \
         RETURNING ",
        service_columns!()
    ))
    .bind(id)
    .bind(root)
    .bind(config)
    .bind(keys_from_file)
    .fetch_optional(db)
    .await
}

pub async fn delete_service(db: impl PgExecutor<'_>, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM services WHERE id = $1").bind(id).execute(db).await.map(|_| ())
}

/// Deletes the services of a project where nothing goes with them: none has ever run, and what somebody has said about
/// each is which app of the repository it is, and nothing else. All of them or none.
pub async fn delete_unused_services(
    db: impl PgExecutor<'_>,
    project_id: Uuid,
) -> Result<Vec<(Uuid, String)>, sqlx::Error> {
    sqlx::query_as(
        "WITH used AS ( \
             SELECT 1 FROM services s WHERE s.project_id = $1 AND ( \
                 (s.made_by = 'person' AND (s.config - 'build' <> '{}' OR (s.root = '.' AND s.config = '{}'))) \
                 OR EXISTS (SELECT 1 FROM service_runtimes r WHERE r.service_id = s.id AND r.deployment_id IS NOT NULL) \
                 OR EXISTS (SELECT 1 FROM instances i WHERE i.service_id = s.id) \
                 OR EXISTS (SELECT 1 FROM domains d WHERE d.service_id = s.id)) \
         ) \
         DELETE FROM services WHERE project_id = $1 AND NOT EXISTS (SELECT 1 FROM used) RETURNING id, name",
    )
    .bind(project_id)
    .fetch_all(db)
    .await
}

/// The environments that have the service, in id order. Whoever takes it out of them has locked those of its project.
pub async fn environments_with(db: impl PgExecutor<'_>, service_id: Uuid) -> Result<Vec<EnvRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        env_select!(),
        "WHERE e.id IN (SELECT environment_id FROM service_runtimes WHERE service_id = $1) ORDER BY e.id"
    ))
    .bind(service_id)
    .fetch_all(db)
    .await
}

/// Whether the service runs in an environment, or a deployment with it is under way. One whose deployments have all
/// failed or were refused runs nowhere.
pub async fn is_in_use(db: impl PgExecutor<'_>, service_id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM service_runtimes WHERE service_id = $1 AND deployment_id IS NOT NULL) \
             OR EXISTS (SELECT 1 FROM instances WHERE service_id = $1) \
             OR EXISTS (SELECT 1 FROM deployment_services s JOIN deployments d ON d.id = s.deployment_id \
                        WHERE s.service_id = $1 AND d.status NOT IN ('ready', 'failed', 'canceled', 'superseded'))",
    )
    .bind(service_id)
    .fetch_one(db)
    .await
}

// ------------------------------------------------------------------ service runtimes

#[derive(Clone, Debug, FromRow)]
pub struct RuntimeRow {
    pub id: Uuid,
    pub service_id: Uuid,
    pub environment_id: Uuid,
    pub project_id: Uuid,
    pub service_name: String,
    /// The first label of its default hostname.
    pub label: String,
    #[sqlx(try_from = "String")]
    pub kind: ServiceKind,
    #[sqlx(try_from = "String")]
    pub tier: ServiceTier,
    pub replicas: i32,
    pub cpu_millis: i32,
    pub memory_bytes: i64,
    /// Somebody has set it: no version of the code changes it.
    pub memory_chosen: bool,
    pub sleep_after_s: Option<i32>,
    pub public: bool,
    pub sandbox: Option<String>,
    pub deployment_id: Option<Uuid>,
    pub image: Option<String>,
    pub runtime: Option<String>,
    pub config: Value,
    pub route_status: String,
    pub status_message: Option<String>,
    pub variables_version: i64,
    pub last_request_at: Option<OffsetDateTime>,
    /// The compute size (compute.md "Compute sizes"); null with platform billing off.
    pub size: Option<String>,
    /// A larger add-on size waiting for its payment.
    pub size_pending: Option<String>,
    /// Free and idle: paused at this time unless a request comes first (the notice went out).
    pub pause_at: Option<OffsetDateTime>,
    /// Paused: no instances, routes do not wake it; the owner resumes it.
    pub paused_at: Option<OffsetDateTime>,
}

macro_rules! runtime_select {
    () => {
        "SELECT r.id, r.service_id, r.environment_id, r.project_id, s.name AS service_name, r.label, s.kind, r.tier, \
                r.replicas, r.cpu_millis, r.memory_bytes, r.memory_chosen, r.sleep_after_s, r.public, r.sandbox, \
                r.deployment_id, r.image, r.runtime, r.config, r.route_status, r.status_message, \
                r.variables_version, st.last_request_at, r.size, r.size_pending, r.pause_at, r.paused_at \
         FROM service_runtimes r JOIN services s ON s.id = r.service_id \
         LEFT JOIN http_service_stats st ON st.runtime_id = r.id "
    };
}

pub async fn runtimes_of_environment(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
) -> Result<Vec<RuntimeRow>, sqlx::Error> {
    sqlx::query_as(concat!(runtime_select!(), "WHERE r.environment_id = $1 ORDER BY s.name"))
        .bind(environment_id)
        .fetch_all(db)
        .await
}

pub async fn runtimes_of_environments(db: impl PgExecutor<'_>, ids: &[Uuid]) -> Result<Vec<RuntimeRow>, sqlx::Error> {
    sqlx::query_as(concat!(runtime_select!(), "WHERE r.environment_id = ANY($1) ORDER BY s.name"))
        .bind(ids)
        .fetch_all(db)
        .await
}

pub async fn runtime(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
    service_id: Uuid,
) -> Result<Option<RuntimeRow>, sqlx::Error> {
    sqlx::query_as(concat!(runtime_select!(), "WHERE r.environment_id = $1 AND r.service_id = $2"))
        .bind(environment_id)
        .bind(service_id)
        .fetch_optional(db)
        .await
}

pub struct NewRuntime {
    pub id: Uuid,
    pub service_id: Uuid,
    pub environment_id: Uuid,
    pub project_id: Uuid,
    pub tier: ServiceTier,
    pub replicas: i32,
    pub cpu_millis: i32,
    pub memory_bytes: i64,
    pub sleep_after_s: Option<i32>,
    pub public: bool,
}

/// Creates the runtime unless it exists.
pub async fn insert_runtime(db: impl PgExecutor<'_>, r: &NewRuntime) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "INSERT INTO service_runtimes (id, service_id, environment_id, project_id, tier, replicas, cpu_millis, \
                                       memory_bytes, sleep_after_s, public) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) ON CONFLICT (environment_id, service_id) DO NOTHING",
    )
    .bind(r.id)
    .bind(r.service_id)
    .bind(r.environment_id)
    .bind(r.project_id)
    .bind(r.tier.as_str())
    .bind(r.replicas)
    .bind(r.cpu_millis)
    .bind(r.memory_bytes)
    .bind(r.sleep_after_s)
    .bind(r.public)
    .execute(db)
    .await?;
    Ok(done.rows_affected() == 1)
}

pub struct RuntimeSettings<'a> {
    pub tier: ServiceTier,
    pub replicas: i32,
    pub cpu_millis: i32,
    pub memory_bytes: i64,
    pub sleep_after_s: Option<i32>,
    pub public: bool,
    pub sandbox: Option<&'a str>,
}

pub async fn set_memory(db: impl PgExecutor<'_>, id: Uuid, bytes: i64) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE service_runtimes SET memory_bytes = $2, updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(bytes)
        .execute(db)
        .await
        .map(|_| ())
}

/// Somebody has set how much memory it has.
pub async fn chose_memory(db: impl PgExecutor<'_>, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE service_runtimes SET memory_chosen = true WHERE id = $1").bind(id).execute(db).await.map(|_| ())
}

/// What a version needs that does not serve yet: more than its service has.
pub async fn set_memory_of_version(
    db: impl PgExecutor<'_>,
    deployment_id: Uuid,
    service_id: Uuid,
    bytes: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE deployment_services SET memory_bytes = $3 WHERE deployment_id = $1 AND service_id = $2")
        .bind(deployment_id)
        .bind(service_id)
        .bind(bytes)
        .execute(db)
        .await
        .map(|_| ())
}

/// One container at a time, whatever was set before: two would write to one disk.
pub async fn run_once(db: impl PgExecutor<'_>, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE service_runtimes SET replicas = 1, updated_at = now() WHERE id = $1 AND replicas > 1")
        .bind(id)
        .execute(db)
        .await
        .map(|_| ())
}

pub async fn set_runtime_settings(
    db: impl PgExecutor<'_>,
    id: Uuid,
    s: &RuntimeSettings<'_>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE service_runtimes SET tier = $2, replicas = $3, cpu_millis = $4, memory_bytes = $5, \
                sleep_after_s = $6, public = $7, sandbox = $8, updated_at = now() WHERE id = $1",
    )
    .bind(id)
    .bind(s.tier.as_str())
    .bind(s.replicas)
    .bind(s.cpu_millis)
    .bind(s.memory_bytes)
    .bind(s.sleep_after_s)
    .bind(s.public)
    .bind(s.sandbox)
    .execute(db)
    .await
    .map(|_| ())
}

/// Whether another service runtime or database of the workspace has a size
/// other than `free_size` (`COMPUTE_PRO_INCLUDED=per_workspace`).
pub async fn included_size_taken(
    db: impl PgExecutor<'_>,
    workspace_id: Uuid,
    free_size: &str,
    except_runtime: Option<Uuid>,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM service_runtimes r JOIN projects p ON p.id = r.project_id \
                        WHERE p.workspace_id = $1 AND r.size IS NOT NULL AND r.size <> $2 \
                          AND r.id IS DISTINCT FROM $3) \
             OR EXISTS (SELECT 1 FROM databases d \
                        WHERE d.workspace_id = $1 AND d.deleted_at IS NULL \
                          AND d.size IS NOT NULL AND d.size <> $2)",
    )
    .bind(workspace_id)
    .bind(free_size)
    .bind(except_runtime)
    .fetch_one(db)
    .await
}

/// The runtime's compute size and the add-on size waiting for payment.
/// The owner's activity on a service (a deploy, a resume): the idle clock restarts and a
/// notice or pause ends (compute.md "Plan limits"). Whether it was paused.
pub async fn touch_activity(
    conn: &mut PgConnection,
    environment_id: Uuid,
    service_id: Uuid,
) -> Result<bool, sqlx::Error> {
    let was: Option<bool> = sqlx::query_scalar(
        "UPDATE service_runtimes r SET activity_since = now(), pause_at = NULL, paused_at = NULL, updated_at = now() \
           FROM service_runtimes prev \
          WHERE r.id = prev.id AND r.environment_id = $1 AND r.service_id = $2 \
         RETURNING prev.paused_at IS NOT NULL",
    )
    .bind(environment_id)
    .bind(service_id)
    .fetch_optional(conn)
    .await?;
    Ok(was.unwrap_or(false))
}

pub async fn set_runtime_size(
    db: impl PgExecutor<'_>,
    id: Uuid,
    size: Option<&str>,
    pending: Option<&str>,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE service_runtimes SET size = $2, size_pending = $3, updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(size)
        .bind(pending)
        .execute(db)
        .await
        .map(|_| ())
}

/// The release switched: what the runtime runs from now on.
pub async fn set_runtime_release(
    db: impl PgExecutor<'_>,
    id: Uuid,
    deployment_id: Uuid,
    image: &str,
    runtime: &str,
    config: &Value,
    variables_version: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE service_runtimes SET deployment_id = $2, image = $3, runtime = $4, config = $5, \
                variables_version = $6, route_status = 'active', status_message = NULL, updated_at = now() \
         WHERE id = $1",
    )
    .bind(id)
    .bind(deployment_id)
    .bind(image)
    .bind(runtime)
    .bind(config)
    .bind(variables_version)
    .execute(db)
    .await
    .map(|_| ())
}

/// What a released compose file says of a service beyond its configuration: what an instance counts,
/// and its kind. One that becomes a web service is public, one that is none any more is not.
pub async fn set_runtime_of_file(
    conn: &mut PgConnection,
    rt: &RuntimeRow,
    kind: ServiceKind,
    cpu_millis: i32,
    memory_bytes: i64,
) -> Result<(), sqlx::Error> {
    let public = if kind == rt.kind { rt.public } else { kind.routed() };
    sqlx::query(
        "UPDATE service_runtimes SET cpu_millis = $2, memory_bytes = $3, public = $4, updated_at = now() WHERE id = $1",
    )
    .bind(rt.id)
    .bind(cpu_millis)
    .bind(memory_bytes)
    .bind(public)
    .execute(&mut *conn)
    .await?;
    if kind != rt.kind {
        sqlx::query("UPDATE services SET kind = $2, updated_at = now() WHERE id = $1")
            .bind(rt.service_id)
            .bind(kind.as_str())
            .execute(conn)
            .await?;
    }
    Ok(())
}

/// The services of an earlier compose file that the released one does not have run no more. Their
/// definitions stay: older deployments name them, and a later file may have them again.
pub async fn delete_runtimes_left_out(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
    released: &[Uuid],
) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "DELETE FROM service_runtimes r USING services s \
         WHERE s.id = r.service_id AND r.environment_id = $1 AND s.config ? 'compose' AND r.service_id <> ALL($2)",
    )
    .bind(environment_id)
    .bind(released)
    .execute(db)
    .await?;
    Ok(done.rows_affected() > 0)
}

pub async fn set_route_status(db: impl PgExecutor<'_>, id: Uuid, status: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE service_runtimes SET route_status = $2, updated_at = now() WHERE id = $1 AND route_status <> $2",
    )
    .bind(id)
    .bind(status)
    .execute(db)
    .await
    .map(|_| ())
}

pub async fn set_runtime_message(db: impl PgExecutor<'_>, id: Uuid, message: Option<&str>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE service_runtimes SET status_message = $2, updated_at = now() \
         WHERE id = $1 AND status_message IS DISTINCT FROM $2",
    )
    .bind(id)
    .bind(message)
    .execute(db)
    .await
    .map(|_| ())
}

pub async fn delete_runtime(db: impl PgExecutor<'_>, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM service_runtimes WHERE id = $1").bind(id).execute(db).await.map(|_| ())
}

// ------------------------------------------------------------------ app instances

#[derive(Clone, Debug, FromRow)]
pub struct AppInstanceRow {
    pub id: Uuid,
    pub node_id: Uuid,
    pub service_id: Uuid,
    pub deployment_id: Uuid,
    pub generation: i64,
    pub spec: Value,
    pub cpu_millis: i64,
    pub memory_bytes: i64,
    pub desired_state: String,
    pub state: String,
    pub state_generation: Option<i64>,
    /// Reports from this generation on are about the container as it runs
    /// now (in-place spec changes raise `generation` only).
    pub run_generation: i64,
    pub healthy: Option<bool>,
    pub message: Option<String>,
    pub restarts: i32,
    pub started_at: Option<OffsetDateTime>,
    pub address: Option<String>,
    pub draining_since: Option<OffsetDateTime>,
    pub app: Option<Value>,
    pub created_at: OffsetDateTime,
}

impl AppInstanceRow {
    /// The reported state is about the container as it is wanted now.
    pub fn current(&self) -> bool {
        self.state_generation.is_some_and(|g| g >= self.run_generation)
    }
}

macro_rules! app_instance_columns {
    () => {
        "id, node_id, service_id, deployment_id, generation, spec, cpu_millis, memory_bytes, \
     desired_state, state, state_generation, run_generation, healthy, message, restarts, started_at, address, \
     draining_since, app, \
     created_at"
    };
}

pub async fn instances_of_environment(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
) -> Result<Vec<AppInstanceRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT ",
        app_instance_columns!(),
        " FROM instances WHERE environment_id = $1 AND NOT one_off ORDER BY id"
    ))
    .bind(environment_id)
    .fetch_all(db)
    .await
}

pub async fn instances_of_environments(
    db: impl PgExecutor<'_>,
    ids: &[Uuid],
) -> Result<Vec<AppInstanceRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT ",
        app_instance_columns!(),
        " FROM instances WHERE environment_id = ANY($1) AND NOT one_off ORDER BY id"
    ))
    .bind(ids)
    .fetch_all(db)
    .await
}

/// One-off instances of the environment (release commands).
pub async fn one_offs_of_environment(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
) -> Result<Vec<AppInstanceRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT ",
        app_instance_columns!(),
        " FROM instances WHERE environment_id = $1 AND one_off ORDER BY id"
    ))
    .bind(environment_id)
    .fetch_all(db)
    .await
}

pub struct NewAppInstance<'a> {
    pub id: Uuid,
    pub node_id: Uuid,
    pub service_id: Uuid,
    pub environment_id: Uuid,
    pub deployment_id: Uuid,
    pub spec: &'a Value,
    pub cpu_millis: i64,
    pub memory_bytes: i64,
}

/// The caller holds the node's lock.
pub async fn insert_instance(conn: &mut PgConnection, i: &NewAppInstance<'_>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO instances (id, workload_id, node_id, kind, generation, spec, cpu_millis, memory_bytes, \
                                service_id, environment_id, deployment_id) \
         VALUES ($1, NULL, $2, 'container', 1, $3, $4, $5, $6, $7, $8)",
    )
    .bind(i.id)
    .bind(i.node_id)
    .bind(i.spec)
    .bind(i.cpu_millis)
    .bind(i.memory_bytes)
    .bind(i.service_id)
    .bind(i.environment_id)
    .bind(i.deployment_id)
    .execute(conn)
    .await
    .map(|_| ())
}

/// Deletes instances of apps and builds (their nodes locked by the caller);
/// open operations on them fail.
pub async fn delete_instances(conn: &mut PgConnection, ids: &[Uuid]) -> Result<(), sqlx::Error> {
    if ids.is_empty() {
        return Ok(());
    }
    sqlx::query(
        "UPDATE operations SET state = 'failed', message = 'instance removed', updated_at = now(), \
                completed_at = now() \
         WHERE instance_id = ANY($1) AND state IN ('pending', 'running')",
    )
    .bind(ids)
    .execute(&mut *conn)
    .await?;
    sqlx::query("DELETE FROM instances WHERE id = ANY($1) AND (service_id IS NOT NULL OR kind = 'build')")
        .bind(ids)
        .execute(conn)
        .await
        .map(|_| ())
}

pub async fn set_draining(conn: &mut PgConnection, ids: &[Uuid]) -> Result<(), sqlx::Error> {
    if ids.is_empty() {
        return Ok(());
    }
    sqlx::query("UPDATE instances SET draining_since = now() WHERE id = ANY($1) AND draining_since IS NULL")
        .bind(ids)
        .execute(conn)
        .await
        .map(|_| ())
}

/// Asks the agent to stop an instance (a new generation).
pub async fn stop_instance(conn: &mut PgConnection, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE instances SET desired_state = 'stopped', generation = generation + 1, \
                run_generation = generation + 1, generation_since = now() \
         WHERE id = $1 AND desired_state <> 'stopped'",
    )
    .bind(id)
    .execute(conn)
    .await
    .map(|_| ())
}

/// Replaces an instance's spec in place (a new generation); `false` when
/// the stored spec already equals it.
pub async fn set_instance_spec(conn: &mut PgConnection, id: Uuid, spec: &Value) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "UPDATE instances SET spec = $2, generation = generation + 1, generation_since = now() \
         WHERE id = $1 AND spec IS DISTINCT FROM $2",
    )
    .bind(id)
    .bind(spec)
    .execute(conn)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// App instances of the environments, or of one service there, and the nodes that hold them (to lock before deleting
/// them).
pub async fn instance_nodes(
    db: impl PgExecutor<'_>,
    environments: &[Uuid],
    service_id: Option<Uuid>,
) -> Result<Vec<(Uuid, Uuid)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, node_id FROM instances \
         WHERE environment_id = ANY($1) AND ($2::uuid IS NULL OR service_id = $2) ORDER BY node_id, id",
    )
    .bind(environments)
    .bind(service_id)
    .fetch_all(db)
    .await
}

/// Overlay addresses of the nodes with a placed instance of the system
/// workload whose identity is `identity` (sorted, no prefix length).
pub async fn router_overlays(db: impl PgExecutor<'_>, identity: &str) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT DISTINCT n.overlay_address FROM instances i \
         JOIN system_workloads w ON w.id = i.workload_id JOIN nodes n ON n.id = i.node_id \
         WHERE w.spec->>'identity' = $1 AND n.status <> 'removed' ORDER BY 1",
    )
    .bind(identity)
    .fetch_all(db)
    .await
}

/// The address that a node with the system workload `identity` advertises (a self-hosted server has one).
pub async fn router_address(db: impl PgExecutor<'_>, identity: &str) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT n.advertise_address FROM instances i \
         JOIN system_workloads w ON w.id = i.workload_id JOIN nodes n ON n.id = i.node_id \
         WHERE w.spec->>'identity' = $1 AND n.status <> 'removed' ORDER BY n.id LIMIT 1",
    )
    .bind(identity)
    .fetch_optional(db)
    .await
}

pub async fn stored_routers(db: impl PgExecutor<'_>) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT app_routers FROM fleet_state").fetch_one(db).await
}

pub async fn set_stored_routers(db: impl PgExecutor<'_>, routers: &[String]) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE fleet_state SET app_routers = $1").bind(routers).execute(db).await.map(|_| ())
}

// ------------------------------------------------------------------ deployments

#[derive(Clone, Debug, FromRow)]
pub struct DeploymentRow {
    pub id: Uuid,
    pub number: i32,
    pub workspace_id: Uuid,
    pub project_id: Uuid,
    pub environment_id: Uuid,
    #[sqlx(try_from = "String")]
    pub status: DeploymentStatus,
    pub status_message: Option<String>,
    pub status_detail: Option<String>,
    pub source_type: String,
    pub source_deployment_id: Option<Uuid>,
    pub source_kind: Option<String>,
    /// The compose file that it was made from ([`crate::repo::apps`]), also of a restart, a promotion
    /// and a rollback.
    pub app_source_id: Option<Uuid>,
    pub trigger: String,
    pub git: Option<Value>,
    /// The migration plan without its files: [`ShownDeployment`] has them.
    pub migration_plan: Option<Value>,
    pub release_command: Option<Value>,
    pub needs_approval: bool,
    pub approval_id: Option<Uuid>,
    pub schema_newer: bool,
    pub variables_version: Option<i64>,
    pub created_by_type: String,
    pub created_by_id: Option<Uuid>,
    pub created_by_name: String,
    pub created_at: OffsetDateTime,
    pub started_at: Option<OffsetDateTime>,
    pub switched_at: Option<OffsetDateTime>,
    pub finished_at: Option<OffsetDateTime>,
    pub migrated_at: Option<OffsetDateTime>,
    /// What was added to the preview and does not run yet: it waits for these, or went on without them.
    pub awaited_addons: Option<Json<Vec<AddonRef>>>,
    /// What its builds say that the project needs beside its code, and what has come of it, since when.
    pub wants: Option<Json<Wants>>,
    pub needs: Option<Json<DeploymentNeeds>>,
    pub needs_at: Option<OffsetDateTime>,
    /// Several apps where its build looked for one.
    pub choice: Option<Json<DeploymentChoice>>,
}

impl DeploymentRow {
    pub fn created_by(&self) -> Actor {
        Actor::from_columns(&self.created_by_type, self.created_by_id, self.created_by_name.clone())
    }

    pub fn git_sha(&self) -> Option<&str> {
        self.git.as_ref().and_then(|g| g.get("sha")).and_then(Value::as_str)
    }
}

macro_rules! deployment_columns {
    () => {
        "id, number, workspace_id, project_id, environment_id, status, status_message, \
     status_detail, source_type, source_deployment_id, source_kind, app_source_id, trigger, git, \
     migration_plan - 'pending' AS migration_plan, release_command, \
     needs_approval, approval_id, schema_newer, variables_version, created_by_type, created_by_id, created_by_name, \
     created_at, started_at, switched_at, finished_at, migrated_at, awaited_addons, wants, needs, needs_at, choice"
    };
}

impl DeploymentRow {
    /// A restart the platform made for a changed managed variable (a rotation,
    /// `restart_after_rotation`): it goes before deployments that only wait and supersedes none.
    pub fn is_rotation_restart(&self) -> bool {
        self.source_kind.as_deref() == Some(RESTART_KIND) && self.created_by_type == "system"
    }
}

/// A deployment with its migration plan as the API shows it.
#[derive(Clone, Debug, FromRow)]
pub struct ShownDeployment {
    #[sqlx(flatten)]
    pub row: DeploymentRow,
    /// As Postgres wrote it.
    pub shown_plan: Option<Json<Box<RawValue>>>,
    pub awaited_images: Option<Json<AwaitedImages>>,
    /// The add-on that it starts, and where that was added.
    pub added: Option<Json<Added>>,
    /// The compose file of the repository that says what runs.
    pub compose_file: Option<String>,
}

/// Of the update of an app that waits for its images, and only as long as nothing of it has started: how many of them
/// its server holds. It can be canceled until then, so this one condition decides both. One in `planned` waits for the
/// backup of its disks when it has them all, and that says by itself how far it is.
macro_rules! awaited_images {
    () => {
        "CASE WHEN status IN ('planned', 'releasing') AND app_source_id IS NOT NULL THEN \
           (SELECT jsonb_build_object('held', count(a.held_at), 'needed', count(*)) \
            FROM awaited_images a WHERE a.deployment_id = deployments.id \
            HAVING count(*) > CASE WHEN deployments.status = 'planned' THEN count(a.held_at) ELSE 0 END \
               AND NOT EXISTS (SELECT 1 FROM deployment_services s \
                               WHERE s.deployment_id = deployments.id AND s.phase <> 'pending')) \
         END AS awaited_images"
    };
}

/// The `added` of a [`ShownDeployment`].
macro_rules! added {
    () => {
        "(SELECT jsonb_build_object('id', p.id, 'name', p.name, 'project_id', o.project_id, 'environment_id', o.id) \
          FROM projects p JOIN environments o ON o.id = p.addon_of WHERE p.id = deployments.project_id) AS added"
    };
}

/// The columns of a [`ShownDeployment`], with at most `$listed` findings in its plan and as many warnings: the first
/// ones over all its files, the true numbers beside them. Postgres leaves out the rest: a plan may be stored from the
/// time when it kept them all, tens of MiB long.
macro_rules! shown_columns {
    ($listed:literal) => {
        concat!(
            deployment_columns!(),
            ", ",
            awaited_images!(),
            ", ",
            added!(),
            ", (SELECT b.source ->> 'compose_file' FROM builds b WHERE b.deployment_id = deployments.id) AS compose_file, \
               (SELECT (migration_plan - 'pending') || jsonb_build_object('pending', COALESCE(jsonb_agg( \
                  (file - 'findings' - 'warnings') || jsonb_build_object( \
                    'findings', jsonb_path_query_array(file, '$.findings[0 to $n]', \
                                                       jsonb_build_object('n', ",
            $listed,
            " - 1 - findings_before)), \
                    'warnings', jsonb_path_query_array(file, '$.warnings[0 to $n]', \
                                                       jsonb_build_object('n', ",
            $listed,
            " - 1 - warnings_before)), \
                    'findings_count', findings, 'warnings_count', warnings) ORDER BY n), '[]'::jsonb)) \
                FROM (SELECT file, n, findings, warnings, \
                             COALESCE(sum(findings) OVER earlier, 0) AS findings_before, \
                             COALESCE(sum(warnings) OVER earlier, 0) AS warnings_before \
                      FROM (SELECT file, n, \
                                   COALESCE((file ->> 'findings_count')::int, \
                                            jsonb_array_length(file -> 'findings'), 0) AS findings, \
                                   COALESCE((file ->> 'warnings_count')::int, \
                                            jsonb_array_length(file -> 'warnings'), 0) AS warnings \
                            FROM jsonb_array_elements(migration_plan -> 'pending') WITH ORDINALITY AS f(file, n) \
                           ) AS counted \
                      WINDOW earlier AS (ORDER BY n ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING)) AS files \
               ) AS shown_plan"
        )
    };
}

/// `source_kind` of a restart.
pub const RESTART_KIND: &str = "restart";

pub async fn deployment(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<DeploymentRow>, sqlx::Error> {
    sqlx::query_as(concat!("SELECT ", deployment_columns!(), " FROM deployments WHERE id = $1"))
        .bind(id)
        .fetch_optional(db)
        .await
}

/// The `oxarium.toml` of a deployment, or of the one that it comes from. It is empty where its source has none. `None`:
/// images without one, which say nothing about their services, and compose files.
pub async fn file_of_deployment(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<String>, sqlx::Error> {
    let text: Option<Option<String>> = sqlx::query_scalar(
        "WITH RECURSIVE it AS ( \
             SELECT source_type, source_deployment_id, config_text FROM deployments WHERE id = $1 \
             UNION ALL \
             SELECT d.source_type, d.source_deployment_id, d.config_text \
             FROM it JOIN deployments d ON d.id = it.source_deployment_id \
         ) \
         SELECT COALESCE(config_text, CASE WHEN source_type <> 'images' THEN '' END) FROM it \
         WHERE source_type IN ('images', 'git', 'upload')",
    )
    .bind(id)
    .fetch_optional(db)
    .await?;
    Ok(text.flatten())
}

/// The deployment as the API shows it. Its plan lists 100 findings (`user_migrations::LISTED_MAX`).
pub async fn shown_deployment(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<ShownDeployment>, sqlx::Error> {
    sqlx::query_as(concat!("SELECT ", shown_columns!(100), " FROM deployments WHERE id = $1"))
        .bind(id)
        .fetch_optional(db)
        .await
}

/// The images that a deployment waits for, as [`awaited_images`] tells them. Read under the environment's lock it says
/// whether the deployment can still be canceled.
pub async fn awaited_images(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<AwaitedImages>, sqlx::Error> {
    let awaited: Option<Option<Json<AwaitedImages>>> =
        sqlx::query_scalar(concat!("SELECT ", awaited_images!(), " FROM deployments WHERE id = $1"))
            .bind(id)
            .fetch_optional(db)
            .await?;
    Ok(awaited.flatten().map(|awaited| awaited.0))
}

/// Keyset page of an environment's deployments, newest first. Their plans
/// list no findings, only how many there are.
pub async fn deployments_page(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
    status: Option<DeploymentStatus>,
    before: Option<Uuid>,
    limit: i64,
) -> Result<Vec<ShownDeployment>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT ",
        shown_columns!(0),
        " FROM deployments \
         WHERE environment_id = $1 AND ($2::text IS NULL OR status = $2) AND ($3::uuid IS NULL OR id < $3) \
         ORDER BY id DESC LIMIT $4"
    ))
    .bind(environment_id)
    .bind(status.map(DeploymentStatus::as_str))
    .bind(before)
    .bind(limit)
    .fetch_all(db)
    .await
}

/// Deployments of the environment that are not finished, oldest first.
pub async fn open_deployments(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
) -> Result<Vec<DeploymentRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT ",
        deployment_columns!(),
        " FROM deployments \
         WHERE environment_id = $1 AND status NOT IN ('ready', 'failed', 'canceled', 'superseded') ORDER BY number"
    ))
    .bind(environment_id)
    .fetch_all(db)
    .await
}

/// Whether a restart the platform made in the environment ([`DeploymentRow::is_rotation_restart`])
/// is under way.
pub async fn rotation_restart_open(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<bool, sqlx::Error> {
    Ok(open_deployments(db, environment_id).await?.iter().any(DeploymentRow::is_rotation_restart))
}

/// The registry on this server is reached under another host: the images in it are named after it.
pub async fn rename_registry(conn: &mut PgConnection, was: &str, now: &str) -> Result<u64, sqlx::Error> {
    let mut renamed = 0;
    for statement in [
        "UPDATE service_runtimes SET image = $2 || substr(image, char_length($1) + 1) WHERE starts_with(image, $1)",
        "UPDATE deployment_services SET image = $2 || substr(image, char_length($1) + 1) WHERE starts_with(image, $1)",
    ] {
        let done = sqlx::query(statement).bind(format!("{was}/")).bind(format!("{now}/")).execute(&mut *conn).await?;
        renamed += done.rows_affected();
    }
    Ok(renamed)
}

/// The newest `ready` deployment before `before_number` (or at all).
pub async fn previous_ready(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
    before_number: Option<i32>,
) -> Result<Option<DeploymentRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT ",
        deployment_columns!(),
        " FROM deployments \
         WHERE environment_id = $1 AND status = 'ready' AND images_pruned_at IS NULL AND ($2::int IS NULL OR number < $2) \
         ORDER BY number DESC LIMIT 1"
    ))
    .bind(environment_id)
    .bind(before_number)
    .fetch_optional(db)
    .await
}

pub struct NewDeployment<'a> {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub project_id: Uuid,
    pub environment_id: Uuid,
    pub status: DeploymentStatus,
    pub status_message: Option<&'a str>,
    pub status_detail: Option<&'a str>,
    pub source_type: &'a str,
    pub source_deployment_id: Option<Uuid>,
    pub source_kind: Option<&'a str>,
    pub app_source_id: Option<Uuid>,
    pub git: Option<&'a Value>,
    pub config_text: Option<&'a str>,
    pub release_command: Option<&'a Value>,
    pub wants: Option<&'a Wants>,
    pub needs_approval: bool,
    pub schema_newer: bool,
    pub created_by: &'a Actor,
}

/// Inserts the deployment with the environment's next number (the caller
/// holds the environment's lock).
/// Locks a deployment that is `building`; answers its `needs_approval`.
pub async fn lock_building(conn: &mut PgConnection, id: Uuid) -> Result<Option<bool>, sqlx::Error> {
    sqlx::query_scalar("SELECT needs_approval FROM deployments WHERE id = $1 AND status = 'building' FOR UPDATE")
        .bind(id)
        .fetch_optional(&mut *conn)
        .await
}

/// A built deployment takes its configuration and goes back to `queued`
/// (the images exist now), or fails with `failed`.
pub async fn fill_deployment(
    conn: &mut PgConnection,
    id: Uuid,
    failed: Option<(&str, &str)>,
    config_text: Option<&str>,
    release_command: Option<&Value>,
    wants: Option<&Wants>,
    app_source_id: Option<Uuid>,
) -> Result<Option<DeploymentRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        "UPDATE deployments SET status = CASE WHEN $2::text IS NULL THEN 'queued' ELSE 'failed' END, \
                status_message = $2, status_detail = left($3, 2000), config_text = $4, release_command = $5, wants = $6, \
                app_source_id = $7, finished_at = CASE WHEN $2::text IS NULL THEN NULL ELSE now() END \
         WHERE id = $1 AND status = 'building' RETURNING ",
        deployment_columns!()
    ))
    .bind(id)
    .bind(failed.map(|f| f.0))
    .bind(failed.map(|f| f.1))
    .bind(config_text)
    .bind(release_command)
    .bind(wants.map(Json))
    .bind(app_source_id)
    .fetch_optional(&mut *conn)
    .await
}

/// What the code of an environment's newest deployment needs beside it. `None`: nothing, or nobody has looked at it.
pub async fn newest_wants(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<Option<Wants>, sqlx::Error> {
    // One that is still being built says nothing yet, and one that somebody has canceled before that never does.
    let wants: Option<Option<Json<Wants>>> = sqlx::query_scalar(
        "SELECT wants FROM deployments d WHERE environment_id = $1 \
           AND (wants IS NOT NULL OR EXISTS (SELECT FROM deployment_services s WHERE s.deployment_id = d.id)) \
         ORDER BY number DESC LIMIT 1",
    )
    .bind(environment_id)
    .fetch_optional(db)
    .await?;
    Ok(wants.flatten().map(|wants| wants.0))
}

pub async fn insert_deployment(conn: &mut PgConnection, d: &NewDeployment<'_>) -> Result<DeploymentRow, sqlx::Error> {
    sqlx::query_as(concat!(
        "INSERT INTO deployments (id, number, workspace_id, project_id, environment_id, status, status_message, \
                                  status_detail, source_type, source_deployment_id, source_kind, git, config_text, \
                                  release_command, needs_approval, schema_newer, created_by_type, created_by_id, \
                                  created_by_name, app_source_id, wants, finished_at) \
         VALUES ($1, (SELECT COALESCE(max(number), 0) + 1 FROM deployments WHERE environment_id = $4), $2, $3, $4, \
                 $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, \
                 CASE WHEN $5 IN ('failed') THEN now() END) \
         RETURNING ",
        deployment_columns!()
    ))
    .bind(d.id)
    .bind(d.workspace_id)
    .bind(d.project_id)
    .bind(d.environment_id)
    .bind(d.status.as_str())
    .bind(d.status_message)
    .bind(d.status_detail)
    .bind(d.source_type)
    .bind(d.source_deployment_id)
    .bind(d.source_kind)
    .bind(d.git)
    .bind(d.config_text)
    .bind(d.release_command)
    .bind(d.needs_approval)
    .bind(d.schema_newer)
    .bind(d.created_by.kind.as_str())
    .bind(d.created_by.id)
    .bind(&d.created_by.name)
    .bind(d.app_source_id)
    .bind(d.wants.map(Json))
    .fetch_one(conn)
    .await
}

/// Moves a deployment to `status` if it still is in one of `from`. Sets
/// `started_at` once, `switched_at` on `ready`, `finished_at` on final states.
pub async fn set_deployment_status(
    db: impl PgExecutor<'_>,
    id: Uuid,
    from: &[DeploymentStatus],
    status: DeploymentStatus,
    message: Option<&str>,
    detail: Option<&str>,
) -> Result<bool, sqlx::Error> {
    let from: Vec<&str> = from.iter().map(|s| s.as_str()).collect();
    let done = sqlx::query(
        "UPDATE deployments SET status = $3, status_message = $4, status_detail = left($5, 2000), \
                started_at = CASE WHEN $3 NOT IN ('queued', 'awaiting_upload', 'canceled', 'superseded') \
                                  THEN COALESCE(started_at, now()) ELSE started_at END, \
                switched_at = CASE WHEN $3 = 'ready' THEN now() ELSE switched_at END, \
                finished_at = CASE WHEN $3 IN ('ready', 'failed', 'canceled', 'superseded') THEN now() END \
         WHERE id = $1 AND status = ANY($2)",
    )
    .bind(id)
    .bind(&from)
    .bind(status.as_str())
    .bind(message)
    .bind(detail)
    .execute(db)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// What a build found where it looked for one app ([`DeploymentRow::choice`]).
pub async fn set_choice(db: impl PgExecutor<'_>, id: Uuid, choice: &DeploymentChoice) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE deployments SET choice = $2 WHERE id = $1").bind(id).bind(Json(choice)).execute(db).await?;
    Ok(())
}

/// The choice of the newest deployment in production that has one.
pub async fn newest_choice(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<Option<DeploymentChoice>, sqlx::Error> {
    let choice: Option<Json<DeploymentChoice>> = sqlx::query_scalar(
        "SELECT d.choice FROM deployments d JOIN environments e ON e.id = d.environment_id \
         WHERE d.project_id = $1 AND d.choice IS NOT NULL AND e.kind = 'production' ORDER BY d.id DESC LIMIT 1",
    )
    .bind(project_id)
    .fetch_optional(db)
    .await?;
    Ok(choice.map(|choice| choice.0))
}

/// The choice of an environment's newest deployment that has one, else of the project's.
pub async fn choice_for(
    db: impl PgExecutor<'_>,
    project_id: Uuid,
    environment_id: Uuid,
) -> Result<Option<DeploymentChoice>, sqlx::Error> {
    let choice: Option<Json<DeploymentChoice>> = sqlx::query_scalar(
        "SELECT choice FROM deployments WHERE project_id = $1 AND choice IS NOT NULL \
         ORDER BY environment_id = $2 DESC, id DESC LIMIT 1",
    )
    .bind(project_id)
    .bind(environment_id)
    .fetch_optional(db)
    .await?;
    Ok(choice.map(|choice| choice.0))
}

/// The apps that somebody has picked for one deployment alone.
pub async fn set_picked(db: impl PgExecutor<'_>, id: Uuid, picked: &[PickedApp]) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE deployments SET picked = $2 WHERE id = $1").bind(id).bind(Json(picked)).execute(db).await?;
    Ok(())
}

/// Those of a deployment, or of the one that it comes from.
pub async fn picked_for(db: impl PgExecutor<'_>, id: Uuid) -> Result<Vec<PickedApp>, sqlx::Error> {
    let picked: Option<Json<Vec<PickedApp>>> = sqlx::query_scalar(
        "WITH RECURSIVE it AS ( \
             SELECT source_deployment_id, picked FROM deployments WHERE id = $1 \
             UNION ALL \
             SELECT d.source_deployment_id, d.picked FROM it JOIN deployments d ON d.id = it.source_deployment_id \
         ) \
         SELECT picked FROM it WHERE picked IS NOT NULL LIMIT 1",
    )
    .bind(id)
    .fetch_optional(db)
    .await?;
    Ok(picked.map(|picked| picked.0).unwrap_or_default())
}

/// Those of an environment's newest deployment that has some.
pub async fn picked_in(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<Vec<PickedApp>, sqlx::Error> {
    let picked: Option<Json<Vec<PickedApp>>> = sqlx::query_scalar(
        "SELECT picked FROM deployments WHERE environment_id = $1 AND picked IS NOT NULL ORDER BY id DESC LIMIT 1",
    )
    .bind(environment_id)
    .fetch_optional(db)
    .await?;
    Ok(picked.map(|picked| picked.0).unwrap_or_default())
}

/// What has come of what its project needs ([`DeploymentRow::needs`]).
pub async fn set_needs(db: impl PgExecutor<'_>, id: Uuid, needs: &DeploymentNeeds) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE deployments SET needs = $2, needs_at = now() WHERE id = $1")
        .bind(id)
        .bind(Json(needs))
        .execute(db)
        .await
        .map(|_| ())
}

/// What it waits for, or went on without ([`DeploymentRow::awaited_addons`]).
pub async fn set_awaited_addons(db: impl PgExecutor<'_>, id: Uuid, addons: &[AddonRef]) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE deployments SET awaited_addons = $2 WHERE id = $1")
        .bind(id)
        .bind((!addons.is_empty()).then_some(Json(addons)))
        .execute(db)
        .await
        .map(|_| ())
}

pub async fn set_deployment_approval(db: impl PgExecutor<'_>, id: Uuid, approval_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE deployments SET approval_id = $2 WHERE id = $1")
        .bind(id)
        .bind(approval_id)
        .execute(db)
        .await
        .map(|_| ())
}

pub async fn set_deployment_variables_version(
    db: impl PgExecutor<'_>,
    id: Uuid,
    version: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE deployments SET variables_version = $2 WHERE id = $1")
        .bind(id)
        .bind(version)
        .execute(db)
        .await
        .map(|_| ())
}

/// Closes the pending approvals of the deployments [`supersede_open`] is
/// about to supersede (approval rows are locked before deployment rows,
/// as when an approval is decided).
pub async fn close_superseded_approvals(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
    except: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE approvals a SET status = 'rejected', decided_by_type = 'system', decided_by_name = 'system', \
                decided_at = now(), note = 'The deployment was superseded by a newer one.' \
         FROM deployments d \
         WHERE d.approval_id = a.id AND a.status = 'pending' AND d.environment_id = $1 AND d.id <> $2 \
           AND d.status IN ('awaiting_upload', 'queued', 'building', 'planned', 'awaiting_approval')",
    )
    .bind(environment_id)
    .bind(except)
    .execute(db)
    .await
    .map(|_| ())
}

/// Supersedes every deployment of the environment that has not reached
/// `migrating` (latest wins); returns their ids and numbers.
pub async fn supersede_open(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
    except: Uuid,
) -> Result<Vec<(Uuid, i32)>, sqlx::Error> {
    sqlx::query_as(
        "UPDATE deployments SET status = 'superseded', finished_at = now() \
         WHERE environment_id = $1 AND id <> $2 \
           AND status IN ('awaiting_upload', 'queued', 'building', 'planned', 'awaiting_approval') \
         RETURNING id, number",
    )
    .bind(environment_id)
    .bind(except)
    .fetch_all(db)
    .await
}

/// The state of the approval a deployment waits for: status and whether it
/// is past its expiry.
pub async fn approval_state(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<(String, bool)>, sqlx::Error> {
    sqlx::query_as("SELECT status, expires_at <= now() FROM approvals WHERE id = $1").bind(id).fetch_optional(db).await
}

/// Fails deployments whose approval expired; returns
/// `(id, number, workspace, project, environment)` for the audit log.
pub async fn fail_expired_approvals(
    db: impl PgExecutor<'_>,
) -> Result<Vec<(Uuid, i32, Uuid, Uuid, Uuid)>, sqlx::Error> {
    sqlx::query_as(
        "UPDATE deployments d SET status = 'failed', status_message = 'approval_expired', finished_at = now() \
         FROM approvals a \
         WHERE a.id = d.approval_id AND d.status = 'awaiting_approval' \
           AND (a.status = 'expired' OR (a.status = 'pending' AND a.expires_at <= now())) \
         RETURNING d.id, d.number, d.workspace_id, d.project_id, d.environment_id",
    )
    .fetch_all(db)
    .await
}

#[derive(Clone, Debug, FromRow)]
pub struct DeploymentServiceRow {
    pub deployment_id: Uuid,
    pub service_id: Uuid,
    pub service_name: String,
    #[sqlx(try_from = "String")]
    pub kind: ServiceKind,
    pub state: String,
    pub location: String,
    pub builder: Option<String>,
    /// What people call the thing it is made with: Next.js, Laravel.
    pub framework: Option<String>,
    pub runtime: Option<String>,
    pub start: Option<String>,
    pub image: Option<String>,
    pub image_bytes: Option<i64>,
    pub duration_ms: Option<i64>,
    pub reused: bool,
    pub strategy: Option<String>,
    pub config: Value,
    pub phase: String,
    pub phase_since: Option<OffsetDateTime>,
    /// More than the service had when it ran out: the service gets it when the version serves.
    pub memory_bytes: Option<i64>,
}

macro_rules! deployment_service_columns {
    () => {
        "deployment_id, service_id, service_name, kind, state, location, builder, framework, \
     runtime, start, image, image_bytes, duration_ms, reused, strategy, config, phase, phase_since, memory_bytes"
    };
}

/// The services of several deployments (one query for a page).
pub async fn deployment_services(
    db: impl PgExecutor<'_>,
    deployment_ids: &[Uuid],
) -> Result<Vec<DeploymentServiceRow>, sqlx::Error> {
    if deployment_ids.is_empty() {
        return Ok(Vec::new());
    }
    sqlx::query_as(concat!(
        "SELECT ",
        deployment_service_columns!(),
        " FROM deployment_services WHERE deployment_id = ANY($1) \
         ORDER BY deployment_id, service_name"
    ))
    .bind(deployment_ids)
    .fetch_all(db)
    .await
}

/// Each of these services as the newest deployment up to `target` left it that became ready with it. Not here: it had
/// none yet.
pub async fn services_as_of(
    db: impl PgExecutor<'_>,
    target: &DeploymentRow,
    services: &[Uuid],
) -> Result<Vec<DeploymentServiceRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT DISTINCT ON (service_id) ",
        deployment_service_columns!(),
        " FROM deployment_services WHERE service_id = ANY($1) AND image IS NOT NULL \
            AND deployment_id IN (SELECT id FROM deployments \
                                  WHERE environment_id = $2 AND status = 'ready' AND number <= $3) \
          ORDER BY service_id, deployment_id DESC"
    ))
    .bind(services)
    .bind(target.environment_id)
    .bind(target.number)
    .fetch_all(db)
    .await
}

/// Whether a service of a deployment has disks of its own.
pub async fn has_disks(db: impl PgExecutor<'_>, deployment_id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM deployment_services WHERE deployment_id = $1 AND config ? 'disks')",
    )
    .bind(deployment_id)
    .fetch_one(db)
    .await
}

pub struct NewDeploymentService<'a> {
    pub deployment_id: Uuid,
    pub service_id: Uuid,
    pub service_name: &'a str,
    pub kind: ServiceKind,
    pub location: &'a str,
    pub builder: Option<&'a str>,
    pub framework: Option<&'a str>,
    pub runtime: &'a str,
    pub start: Option<&'a str>,
    pub image: &'a str,
    pub image_bytes: Option<i64>,
    pub reused: bool,
    pub config: &'a Value,
}

pub async fn insert_deployment_service(
    db: impl PgExecutor<'_>,
    s: &NewDeploymentService<'_>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO deployment_services (deployment_id, service_id, service_name, kind, state, location, builder, \
                                          runtime, start, image, image_bytes, reused, config, framework) \
         VALUES ($1, $2, $3, $4, 'skipped', $5, $6, $7, $8, $9, $10, $11, $12, $13)",
    )
    .bind(s.deployment_id)
    .bind(s.service_id)
    .bind(s.service_name)
    .bind(s.kind.as_str())
    .bind(s.location)
    .bind(s.builder)
    .bind(s.runtime)
    .bind(s.start)
    .bind(s.image)
    .bind(s.image_bytes)
    .bind(s.reused)
    .bind(s.config)
    .bind(s.framework)
    .execute(db)
    .await
    .map(|_| ())
}

/// What a deployment of a compose file knows of a service only when it begins.
pub async fn set_deployment_service(
    db: impl PgExecutor<'_>,
    deployment_id: Uuid,
    service_id: Uuid,
    kind: ServiceKind,
    config: &Value,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE deployment_services SET kind = $3, config = $4 WHERE deployment_id = $1 AND service_id = $2")
        .bind(deployment_id)
        .bind(service_id)
        .bind(kind.as_str())
        .bind(config)
        .execute(db)
        .await
        .map(|_| ())
}

/// The deadline of a service runs from now on: its server is still on the way with the image.
pub async fn restart_service_phase(
    db: impl PgExecutor<'_>,
    deployment_id: Uuid,
    service_ids: &[Uuid],
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE deployment_services SET phase_since = now() \
         WHERE deployment_id = $1 AND service_id = ANY($2) AND phase = 'starting'",
    )
    .bind(deployment_id)
    .bind(service_ids)
    .execute(db)
    .await
    .map(|_| ())
}

pub async fn set_service_phase(
    db: impl PgExecutor<'_>,
    deployment_id: Uuid,
    service_id: Uuid,
    phase: &str,
    strategy: Option<&str>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE deployment_services SET phase = $3, phase_since = now(), strategy = COALESCE($4, strategy) \
         WHERE deployment_id = $1 AND service_id = $2",
    )
    .bind(deployment_id)
    .bind(service_id)
    .bind(phase)
    .bind(strategy)
    .execute(db)
    .await
    .map(|_| ())
}

pub struct NewFile<'a> {
    pub kind: &'a str,
    pub position: i32,
    pub name: &'a str,
    pub sha256: [u8; 32],
    pub sql: &'a str,
}

pub async fn insert_deployment_file(
    db: impl PgExecutor<'_>,
    deployment_id: Uuid,
    f: &NewFile<'_>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO deployment_files (deployment_id, kind, position, name, sha256, sql) VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(deployment_id)
    .bind(f.kind)
    .bind(f.position)
    .bind(f.name)
    .bind(f.sha256.as_slice())
    .bind(f.sql)
    .execute(db)
    .await
    .map(|_| ())
}

pub async fn deployment_file_count(db: impl PgExecutor<'_>, deployment_id: Uuid) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT count(*) FROM deployment_files WHERE deployment_id = $1")
        .bind(deployment_id)
        .fetch_one(db)
        .await
}

pub async fn put_deployment_env(
    db: impl PgExecutor<'_>,
    deployment_id: Uuid,
    sealed: &Sealed,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO deployment_env (deployment_id, key_id, sealed) VALUES ($1, $2, $3) \
         ON CONFLICT (deployment_id) DO UPDATE SET key_id = EXCLUDED.key_id, sealed = EXCLUDED.sealed",
    )
    .bind(deployment_id)
    .bind(&sealed.key_id)
    .bind(&sealed.blob)
    .execute(db)
    .await
    .map(|_| ())
}

/// The sealed variable snapshots of `deployment_ids`.
pub async fn deployment_envs(
    db: impl PgExecutor<'_>,
    deployment_ids: &[Uuid],
) -> Result<Vec<(Uuid, String, Vec<u8>)>, sqlx::Error> {
    if deployment_ids.is_empty() {
        return Ok(Vec::new());
    }
    sqlx::query_as("SELECT deployment_id, key_id, sealed FROM deployment_env WHERE deployment_id = ANY($1)")
        .bind(deployment_ids)
        .fetch_all(db)
        .await
}

/// The sealed variable snapshots of the releases an environment runs.
pub async fn running_envs(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
) -> Result<Vec<(Uuid, String, Vec<u8>)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT deployment_id, key_id, sealed FROM deployment_env WHERE deployment_id IN \
           (SELECT deployment_id FROM service_runtimes WHERE environment_id = $1)",
    )
    .bind(environment_id)
    .fetch_all(db)
    .await
}

/// `count` variables changed and so did [`running_envs`]: what runs is as far behind as before.
pub async fn variables_followed(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
    count: usize,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE service_runtimes SET variables_version = variables_version + $2 WHERE environment_id = $1")
        .bind(environment_id)
        .bind(count as i64)
        .execute(db)
        .await
        .map(|_| ())
}

/// Every variable of an environment, sealed (managed ones included).
pub async fn sealed_variables(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
) -> Result<Vec<(String, String, Vec<u8>)>, sqlx::Error> {
    sqlx::query_as("SELECT key, value_key_id, value_sealed FROM variables WHERE environment_id = $1 ORDER BY key")
        .bind(environment_id)
        .fetch_all(db)
        .await
}

/// The environment's managed variables (sealed), as [`sealed_variables`].
pub async fn sealed_managed_variables(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
) -> Result<Vec<(String, String, Vec<u8>)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT key, value_key_id, value_sealed FROM variables WHERE environment_id = $1 AND managed ORDER BY key",
    )
    .bind(environment_id)
    .fetch_all(db)
    .await
}

/// The environment's `variables_version` as committed now.
pub async fn variables_version(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT variables FROM environment_versions WHERE environment_id = $1")
        .bind(environment_id)
        .fetch_one(db)
        .await
}

// ------------------------------------------------------------------ attention queue

/// Asks the controller to look at an environment at `due_at` or earlier.
/// Never call inside a transaction that holds other locks (0005, lock order).
pub async fn enqueue(db: impl PgExecutor<'_>, environment_ids: &[Uuid], delay_s: f64) -> Result<(), sqlx::Error> {
    if environment_ids.is_empty() {
        return Ok(());
    }
    sqlx::query(
        "INSERT INTO compute_attention (environment_id, due_at) \
         SELECT DISTINCT id, now() + make_interval(secs => $2) FROM UNNEST($1::uuid[]) AS t(id) \
         ON CONFLICT (environment_id) DO UPDATE SET due_at = LEAST(compute_attention.due_at, EXCLUDED.due_at)",
    )
    .bind(environment_ids)
    .bind(delay_s)
    .execute(db)
    .await
    .map(|_| ())
}

/// Every environment with something deployed or in progress (startup, a
/// router set change, the periodic resync).
pub async fn enqueue_all(db: impl PgExecutor<'_>) -> Result<u64, sqlx::Error> {
    let done = sqlx::query(
        "INSERT INTO compute_attention (environment_id) \
         SELECT environment_id FROM service_runtimes \
         UNION SELECT environment_id FROM deployments WHERE status NOT IN ('ready', 'failed', 'canceled', 'superseded') \
         ON CONFLICT (environment_id) DO UPDATE SET due_at = LEAST(compute_attention.due_at, EXCLUDED.due_at)",
    )
    .execute(db)
    .await?;
    Ok(done.rows_affected())
}

/// Environments with app instances on `node_ids`.
pub async fn enqueue_for_nodes(db: impl PgExecutor<'_>, node_ids: &[Uuid]) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO compute_attention (environment_id) \
         SELECT DISTINCT environment_id FROM instances WHERE node_id = ANY($1) AND environment_id IS NOT NULL \
         ON CONFLICT (environment_id) DO UPDATE SET due_at = LEAST(compute_attention.due_at, EXCLUDED.due_at)",
    )
    .bind(node_ids)
    .execute(db)
    .await
    .map(|_| ())
}

/// Takes up to `limit` due environments off the queue.
pub async fn take_due(db: impl PgExecutor<'_>, limit: i64) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "DELETE FROM compute_attention WHERE environment_id IN \
           (SELECT environment_id FROM compute_attention WHERE due_at <= now() ORDER BY due_at LIMIT $1) \
         RETURNING environment_id",
    )
    .bind(limit)
    .fetch_all(db)
    .await
}

/// Seconds until the next queued environment is due (`None`: queue empty).
pub async fn next_due_in(db: impl PgExecutor<'_>) -> Result<Option<f64>, sqlx::Error> {
    sqlx::query_scalar("SELECT EXTRACT(EPOCH FROM min(due_at) - now())::float8 FROM compute_attention")
        .fetch_one(db)
        .await
}

// ------------------------------------------------------------------ operations

/// Queues `instance.run` for a cron instance (its node locked); `false`
/// when one is already open.
pub async fn insert_run_operation(
    conn: &mut PgConnection,
    node_id: Uuid,
    instance_id: Uuid,
    by: &Actor,
) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "INSERT INTO operations (id, node_id, instance_id, kind, params, deadline, created_by_type, created_by_id, \
                                 created_by_name) \
         VALUES ($1, $2, $3, 'instance.run', jsonb_build_object('instance_id', $3::text), \
                 now() + interval '10 minutes', $4, $5, $6) \
         ON CONFLICT DO NOTHING",
    )
    .bind(Uuid::now_v7())
    .bind(node_id)
    .bind(instance_id)
    .bind(by.kind.as_str())
    .bind(by.id)
    .bind(&by.name)
    .execute(conn)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// Nodes that hold app instances or have had sandboxes, and have had no prune for `every_h` hours.
pub async fn nodes_due_for_prune(db: impl PgExecutor<'_>, every_h: i32, limit: i64) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT n.id FROM nodes n \
         WHERE n.status <> 'removed' AND n.health = 'healthy' \
           AND (EXISTS (SELECT 1 FROM instances i WHERE i.node_id = n.id AND i.service_id IS NOT NULL) \
                OR EXISTS (SELECT 1 FROM sandboxes s WHERE s.node_id = n.id)) \
           AND NOT EXISTS (SELECT 1 FROM operations o WHERE o.node_id = n.id AND o.kind = 'image.prune' \
                           AND o.created_at > now() - make_interval(hours => $1)) \
         ORDER BY n.id LIMIT $2",
    )
    .bind(every_h)
    .bind(limit)
    .fetch_all(db)
    .await
}

/// Queues `image.prune` on a node (locked by the caller) keeping the
/// digests its instances still use, and those that its sandboxes have used
/// for as long as these are remembered: 7 days.
pub async fn insert_prune_operation(conn: &mut PgConnection, node_id: Uuid) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "INSERT INTO operations (id, node_id, kind, params, deadline, created_by_type, created_by_name) \
         SELECT $1, $2, 'image.prune', \
                jsonb_build_object('keep', COALESCE( \
                    (SELECT jsonb_agg(k.digest) FROM ( \
                       SELECT substring(i.spec->>'image' from '@(sha256:[0-9a-f]{64})$') AS digest \
                       FROM instances i WHERE i.node_id = $2 AND i.spec->>'image' ~ '@sha256:[0-9a-f]{64}$' \
                       UNION SELECT s.image_digest FROM sandboxes s \
                       WHERE s.node_id = $2 AND s.started_at IS NOT NULL) k), \
                    '[]'::jsonb)), \
                now() + interval '1 hour', 'system', 'system' \
         ON CONFLICT DO NOTHING",
    )
    .bind(Uuid::now_v7())
    .bind(node_id)
    .execute(conn)
    .await?;
    Ok(done.rows_affected() == 1)
}

// ------------------------------------------------------------------ cron runs

pub struct ReportedRun<'a> {
    pub instance_id: Uuid,
    pub scheduled_for: OffsetDateTime,
    pub started_at: Option<OffsetDateTime>,
    pub finished_at: Option<OffsetDateTime>,
    pub state: &'a str,
    pub exit_code: Option<i32>,
}

/// Stores the runs a node reported for its own cron instances, marks the
/// run a pending "run now" started as `manual`, and keeps the last 100 per
/// service runtime. Runs inside the report's transaction (node row locked).
pub async fn record_cron_runs(
    conn: &mut PgConnection,
    node_id: Uuid,
    runs: &[ReportedRun<'_>],
) -> Result<(), sqlx::Error> {
    if runs.is_empty() {
        return Ok(());
    }
    let ids: Vec<Uuid> = runs.iter().map(|_| Uuid::now_v7()).collect();
    let instances: Vec<Uuid> = runs.iter().map(|r| r.instance_id).collect();
    let scheduled: Vec<OffsetDateTime> = runs.iter().map(|r| r.scheduled_for).collect();
    let started: Vec<Option<OffsetDateTime>> = runs.iter().map(|r| r.started_at).collect();
    let finished: Vec<Option<OffsetDateTime>> = runs.iter().map(|r| r.finished_at).collect();
    let states: Vec<&str> = runs.iter().map(|r| r.state).collect();
    let codes: Vec<Option<i32>> = runs.iter().map(|r| r.exit_code).collect();
    let runtimes: Vec<Uuid> = sqlx::query_scalar(
        "INSERT INTO cron_runs (id, runtime_id, scheduled_for, started_at, finished_at, state, exit_code) \
         SELECT t.id, r.id, t.scheduled_for, t.started_at, t.finished_at, t.state, t.exit_code \
         FROM UNNEST($2::uuid[], $3::uuid[], $4::timestamptz[], $5::timestamptz[], $6::timestamptz[], $7::text[], \
                     $8::int[]) AS t(id, instance_id, scheduled_for, started_at, finished_at, state, exit_code) \
         JOIN instances i ON i.id = t.instance_id AND i.node_id = $1 \
         JOIN service_runtimes r ON r.service_id = i.service_id AND r.environment_id = i.environment_id \
         ON CONFLICT (runtime_id, scheduled_for) DO UPDATE SET \
           started_at = EXCLUDED.started_at, finished_at = EXCLUDED.finished_at, state = EXCLUDED.state, \
           exit_code = EXCLUDED.exit_code \
         RETURNING runtime_id",
    )
    .bind(node_id)
    .bind(&ids)
    .bind(&instances)
    .bind(&scheduled)
    .bind(&started)
    .bind(&finished)
    .bind(&states)
    .bind(&codes)
    .fetch_all(&mut *conn)
    .await?;
    if runtimes.is_empty() {
        return Ok(());
    }
    // A "run now" (`instance.run`) shows up as the next run of its instance.
    sqlx::query(
        "WITH pick AS ( \
           SELECT DISTINCT ON (o.id) o.id AS op_id, c.id AS run_id \
           FROM operations o JOIN instances i ON i.id = o.instance_id \
           JOIN service_runtimes r ON r.service_id = i.service_id AND r.environment_id = i.environment_id \
           JOIN cron_runs c ON c.runtime_id = r.id AND c.trigger = 'schedule' AND c.state <> 'skipped_overlap' \
                AND c.started_at >= o.created_at - interval '5 seconds' \
                AND c.started_at <= o.created_at + interval '15 minutes' \
           WHERE o.node_id = $1 AND o.kind = 'instance.run' AND o.handled_at IS NULL \
             AND o.created_at > now() - interval '1 hour' \
           ORDER BY o.id, c.started_at), \
         done AS (UPDATE operations o SET handled_at = now() FROM pick WHERE o.id = pick.op_id) \
         UPDATE cron_runs c SET trigger = 'manual' FROM pick WHERE c.id = pick.run_id",
    )
    .bind(node_id)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "DELETE FROM cron_runs c USING ( \
           SELECT id FROM (SELECT id, row_number() OVER (PARTITION BY runtime_id ORDER BY scheduled_for DESC) AS n \
                           FROM cron_runs WHERE runtime_id = ANY($1)) ranked WHERE n > $2) old \
         WHERE c.id = old.id",
    )
    .bind(&runtimes)
    .bind(CRON_RUNS_KEPT)
    .execute(conn)
    .await
    .map(|_| ())
}

#[derive(Clone, Debug, FromRow)]
pub struct CronRunRow {
    pub runtime_id: Uuid,
    pub scheduled_for: OffsetDateTime,
    pub started_at: Option<OffsetDateTime>,
    pub finished_at: Option<OffsetDateTime>,
    pub state: String,
    pub exit_code: Option<i32>,
    pub trigger: String,
}

/// The newest runs of a runtime.
pub async fn cron_runs(db: impl PgExecutor<'_>, runtime_id: Uuid, limit: i64) -> Result<Vec<CronRunRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT runtime_id, scheduled_for, started_at, finished_at, state, exit_code, trigger FROM cron_runs \
         WHERE runtime_id = $1 ORDER BY scheduled_for DESC LIMIT $2",
    )
    .bind(runtime_id)
    .bind(limit)
    .fetch_all(db)
    .await
}

/// The newest run of each of `runtime_ids`.
pub async fn last_cron_runs(db: impl PgExecutor<'_>, runtime_ids: &[Uuid]) -> Result<Vec<CronRunRow>, sqlx::Error> {
    if runtime_ids.is_empty() {
        return Ok(Vec::new());
    }
    sqlx::query_as(
        "SELECT DISTINCT ON (runtime_id) runtime_id, scheduled_for, started_at, finished_at, state, exit_code, trigger \
         FROM cron_runs WHERE runtime_id = ANY($1) ORDER BY runtime_id, scheduled_for DESC",
    )
    .bind(runtime_ids)
    .fetch_all(db)
    .await
}

// ------------------------------------------------------------------ certificates

#[derive(Clone, Debug, FromRow)]
pub struct CertificateRow {
    pub id: Uuid,
    pub origin: String,
    pub names: Vec<String>,
    pub chain_pem: String,
    pub key_key_id: String,
    pub key_sealed: Vec<u8>,
    pub not_after: OffsetDateTime,
}

pub async fn certificates(db: impl PgExecutor<'_>) -> Result<Vec<CertificateRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, origin, names, chain_pem, key_key_id, key_sealed, not_after FROM certificates ORDER BY id",
    )
    .fetch_all(db)
    .await
}

/// The operator's certificate of `origin` (`operator`: APPS_DOMAIN,
/// `operator_auth`: AUTH_DOMAIN).
pub async fn operator_certificate(
    db: impl PgExecutor<'_>,
    origin: &str,
) -> Result<Option<CertificateRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, origin, names, chain_pem, key_key_id, key_sealed, not_after FROM certificates \
         WHERE origin = $1",
    )
    .bind(origin)
    .fetch_optional(db)
    .await
}

/// Stores the operator's certificate under `id` (the id seals its key);
/// `false` when another replica stored one first.
pub async fn insert_operator_certificate(
    db: impl PgExecutor<'_>,
    origin: &str,
    id: Uuid,
    names: &[String],
    chain_pem: &str,
    key: &Sealed,
    not_after: OffsetDateTime,
) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "INSERT INTO certificates (id, origin, names, chain_pem, key_key_id, key_sealed, not_after) \
         VALUES ($1, $7, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING",
    )
    .bind(id)
    .bind(names)
    .bind(chain_pem)
    .bind(&key.key_id)
    .bind(&key.blob)
    .bind(not_after)
    .bind(origin)
    .execute(db)
    .await?;
    Ok(done.rows_affected() == 1)
}

pub async fn update_certificate(
    db: impl PgExecutor<'_>,
    id: Uuid,
    names: &[String],
    chain_pem: &str,
    key: &Sealed,
    not_after: OffsetDateTime,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE certificates SET names = $2, chain_pem = $3, key_key_id = $4, key_sealed = $5, not_after = $6, \
                updated_at = now() WHERE id = $1",
    )
    .bind(id)
    .bind(names)
    .bind(chain_pem)
    .bind(&key.key_id)
    .bind(&key.blob)
    .bind(not_after)
    .execute(db)
    .await
    .map(|_| ())
}

pub async fn delete_operator_certificate(db: impl PgExecutor<'_>) -> Result<u64, sqlx::Error> {
    sqlx::query("DELETE FROM certificates WHERE origin = 'operator'").execute(db).await.map(|d| d.rows_affected())
}

// ------------------------------------------------------------------ HTTP routes

/// Bumps the HTTP routes generation and queues the NOTIFY (a short
/// transaction of its own, after the change committed).
pub async fn bump_http_routes(conn: &mut PgConnection) -> Result<i64, sqlx::Error> {
    let generation: i64 = sqlx::query_scalar(
        "UPDATE fleet_state SET http_routes_generation = http_routes_generation + 1 RETURNING http_routes_generation",
    )
    .fetch_one(&mut *conn)
    .await?;
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(HTTP_ROUTES_CHANNEL)
        .bind(generation.to_string())
        .execute(conn)
        .await?;
    Ok(generation)
}

pub async fn http_routes_generation(db: impl PgExecutor<'_>) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT http_routes_generation FROM fleet_state").fetch_one(db).await
}

/// One routed service runtime with one of its instances (or none).
#[derive(Debug, FromRow)]
pub struct RouteRow {
    pub runtime_id: Uuid,
    pub environment_id: Uuid,
    pub project_id: Uuid,
    /// The project collects analytics.
    pub analytics: bool,
    /// Page views the project does not count (insights.md "Settings").
    pub excluded_paths: Vec<String>,
    pub name: String,
    pub tier: String,
    pub public: bool,
    pub route_status: String,
    /// The environment or its project is suspended.
    pub suspended: bool,
    pub port: Option<i32>,
    pub deployment_id: Option<Uuid>,
    /// The first label of its default hostname.
    pub label: String,
    pub instance_id: Option<Uuid>,
    pub node_id: Option<Uuid>,
    pub address: Option<String>,
    pub state: Option<String>,
    pub state_current: Option<bool>,
    pub healthy: Option<bool>,
    pub desired_state: Option<String>,
    pub draining: Option<bool>,
    pub instance_deployment_id: Option<Uuid>,
    pub overlay_address: Option<String>,
    pub node_health: Option<String>,
    /// `config.mount` (compute.md "Path routes").
    pub mount_service: Option<String>,
    pub mount_path: Option<String>,
    /// Its project was made for an app from the store or a compose file.
    pub installed: bool,
}

/// Routed runtimes (web and api) ordered by runtime, each with its
/// addressable instances. The only server counts as `suspect` at most
/// ([`super::workloads::load_sched_nodes`]). An instance in a crash loop is
/// `failed` until it has run for a minute; it has a start time while it runs,
/// and is `running` here then: its visitors need not wait for that minute.
pub fn route_rows(conn: &mut PgConnection) -> BoxStream<'_, Result<RouteRow, sqlx::Error>> {
    sqlx::query_as(
        "SELECT r.id AS runtime_id, r.environment_id, r.project_id, COALESCE(a.enabled, false) AS analytics, \
                COALESCE(a.excluded_paths, '{}') AS excluded_paths, s.name, r.tier, r.public, r.route_status, \
                (e.suspended_at IS NOT NULL OR p.suspended_at IS NOT NULL OR r.paused_at IS NOT NULL \
                 OR EXISTS (SELECT 1 FROM workspaces w WHERE w.id = p.workspace_id \
                            AND w.status IN ('suspended', 'pending_deletion'))) \
                  AS suspended, \
                (r.config->>'port')::int AS port, r.deployment_id, r.label, i.id AS instance_id, i.node_id, \
                i.address, \
                CASE WHEN i.state = 'failed' AND i.started_at IS NOT NULL THEN 'running' ELSE i.state END AS state, \
                i.state_generation >= i.run_generation AS state_current, i.healthy, i.desired_state, \
                i.draining_since IS NOT NULL AS draining, i.deployment_id AS instance_deployment_id, \
                n.overlay_address, \
                CASE WHEN n.health = 'down' AND NOT EXISTS (SELECT 1 FROM nodes x WHERE x.id <> n.id \
                                                            AND x.status <> 'removed') \
                     THEN 'suspect' ELSE n.health END AS node_health, \
                r.config->'mount'->>'service' AS mount_service, r.config->'mount'->>'path' AS mount_path, \
                o.project_id IS NOT NULL AS installed \
         FROM service_runtimes r JOIN services s ON s.id = r.service_id \
         JOIN environments e ON e.id = r.environment_id JOIN projects p ON p.id = r.project_id \
         LEFT JOIN analytics_settings a ON a.project_id = r.project_id \
         LEFT JOIN project_apps o ON o.project_id = r.project_id \
         LEFT JOIN instances i ON i.environment_id = r.environment_id AND i.service_id = r.service_id \
              AND i.address IS NOT NULL AND NOT i.one_off \
         LEFT JOIN nodes n ON n.id = i.node_id \
         WHERE s.kind IN ('web', 'api') \
         ORDER BY r.id, i.id",
    )
    .fetch(conn)
}

/// Suspends or resumes an environment; `true` when that changed it.
pub async fn set_environment_suspended(
    db: impl PgExecutor<'_>,
    id: Uuid,
    suspended: bool,
) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "UPDATE environments SET suspended_at = CASE WHEN $2 THEN now() END \
         WHERE id = $1 AND (suspended_at IS NOT NULL) <> $2",
    )
    .bind(id)
    .bind(suspended)
    .execute(db)
    .await
    .map(|r| r.rows_affected() > 0)
}

/// Suspends or resumes a project (every environment of it); `true` when
/// that changed it.
pub async fn set_project_suspended(db: impl PgExecutor<'_>, id: Uuid, suspended: bool) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "UPDATE projects SET suspended_at = CASE WHEN $2 THEN now() END \
         WHERE id = $1 AND (suspended_at IS NOT NULL) <> $2",
    )
    .bind(id)
    .bind(suspended)
    .execute(db)
    .await
    .map(|r| r.rows_affected() > 0)
}

/// Addresses of every environment's app instances, ordered by environment.
pub fn source_rows(conn: &mut PgConnection) -> BoxStream<'_, Result<(Uuid, String), sqlx::Error>> {
    sqlx::query_as(
        "SELECT environment_id, address FROM instances \
         WHERE environment_id IS NOT NULL AND address IS NOT NULL ORDER BY environment_id, address",
    )
    .fetch(conn)
}

/// One service's counters of a router report.
pub struct HttpStat {
    pub runtime_id: Uuid,
    pub requests: i64,
    pub status: [i64; 4],
    pub bytes_in: i64,
    pub bytes_out: i64,
    pub latency_p50_ms: Option<i32>,
    pub latency_p95_ms: Option<i32>,
    pub latency_p999_ms: Option<i32>,
    pub latency_max_ms: Option<i32>,
    pub bytes_to_client: i64,
    pub wakes: i64,
    pub wake_p50_ms: Option<i32>,
    pub wake_p95_ms: Option<i32>,
    pub wake_max_ms: Option<i32>,
    pub held: i64,
    pub shed: i64,
}

/// Adds one router report's counters (unknown runtimes are ignored).
pub async fn record_http_report(db: impl PgExecutor<'_>, stats: &[HttpStat]) -> Result<(), sqlx::Error> {
    if stats.is_empty() {
        return Ok(());
    }
    let col = |f: fn(&HttpStat) -> i64| stats.iter().map(f).collect::<Vec<i64>>();
    let opt = |f: fn(&HttpStat) -> Option<i32>| stats.iter().map(f).collect::<Vec<Option<i32>>>();
    sqlx::query(
        "INSERT INTO http_service_stats AS st (runtime_id, requests, status_2xx, status_3xx, status_4xx, status_5xx, \
                                               bytes_in, bytes_out, latency_p50_ms, latency_p95_ms, wakes, \
                                               wake_p50_ms, wake_p95_ms, wake_max_ms, held, shed, last_request_at, \
                                               latency_p999_ms, latency_max_ms, bytes_to_client) \
         SELECT t.id, t.requests, t.s2, t.s3, t.s4, t.s5, t.bytes_in, t.bytes_out, t.p50, t.p95, t.wakes, t.w50, \
                t.w95, t.wmax, t.held, t.shed, CASE WHEN t.requests > 0 THEN now() END, t.p999, t.pmax, t.to_client \
         FROM UNNEST($1::uuid[], $2::bigint[], $3::bigint[], $4::bigint[], $5::bigint[], $6::bigint[], $7::bigint[], \
                     $8::bigint[], $9::int[], $10::int[], $11::bigint[], $12::int[], $13::int[], $14::int[], \
                     $15::bigint[], $16::bigint[], $17::int[], $18::int[], $19::bigint[]) \
              AS t(id, requests, s2, s3, s4, s5, bytes_in, bytes_out, p50, p95, wakes, w50, w95, wmax, held, shed, \
                   p999, pmax, to_client) \
         JOIN service_runtimes r ON r.id = t.id \
         ON CONFLICT (runtime_id) DO UPDATE SET \
           requests = st.requests + EXCLUDED.requests, status_2xx = st.status_2xx + EXCLUDED.status_2xx, \
           status_3xx = st.status_3xx + EXCLUDED.status_3xx, status_4xx = st.status_4xx + EXCLUDED.status_4xx, \
           status_5xx = st.status_5xx + EXCLUDED.status_5xx, bytes_in = st.bytes_in + EXCLUDED.bytes_in, \
           bytes_out = st.bytes_out + EXCLUDED.bytes_out, \
           latency_p50_ms = COALESCE(EXCLUDED.latency_p50_ms, st.latency_p50_ms), \
           latency_p95_ms = COALESCE(EXCLUDED.latency_p95_ms, st.latency_p95_ms), \
           latency_p999_ms = COALESCE(EXCLUDED.latency_p999_ms, st.latency_p999_ms), \
           latency_max_ms = COALESCE(EXCLUDED.latency_max_ms, st.latency_max_ms), \
           bytes_to_client = st.bytes_to_client + EXCLUDED.bytes_to_client, \
           wakes = st.wakes + EXCLUDED.wakes, wake_p50_ms = COALESCE(EXCLUDED.wake_p50_ms, st.wake_p50_ms), \
           wake_p95_ms = COALESCE(EXCLUDED.wake_p95_ms, st.wake_p95_ms), \
           wake_max_ms = COALESCE(EXCLUDED.wake_max_ms, st.wake_max_ms), held = st.held + EXCLUDED.held, \
           shed = st.shed + EXCLUDED.shed, \
           last_request_at = COALESCE(EXCLUDED.last_request_at, st.last_request_at), updated_at = now()",
    )
    .bind(stats.iter().map(|s| s.runtime_id).collect::<Vec<Uuid>>())
    .bind(col(|s| s.requests))
    .bind(col(|s| s.status[0]))
    .bind(col(|s| s.status[1]))
    .bind(col(|s| s.status[2]))
    .bind(col(|s| s.status[3]))
    .bind(col(|s| s.bytes_in))
    .bind(col(|s| s.bytes_out))
    .bind(opt(|s| s.latency_p50_ms))
    .bind(opt(|s| s.latency_p95_ms))
    .bind(col(|s| s.wakes))
    .bind(opt(|s| s.wake_p50_ms))
    .bind(opt(|s| s.wake_p95_ms))
    .bind(opt(|s| s.wake_max_ms))
    .bind(col(|s| s.held))
    .bind(col(|s| s.shed))
    .bind(opt(|s| s.latency_p999_ms))
    .bind(opt(|s| s.latency_max_ms))
    .bind(col(|s| s.bytes_to_client))
    .execute(db)
    .await
    .map(|_| ())
}

// ------------------------------------------------------------------ project summary

#[derive(Debug, FromRow)]
pub struct SummaryDeploymentRow {
    pub id: Uuid,
    pub number: i32,
    pub status: String,
    pub status_message: Option<String>,
    pub created_at: OffsetDateTime,
    pub git_sha: Option<String>,
    pub git_message: Option<String>,
}

/// The active deployment (if any) and the newest one of the environment.
pub async fn summary_deployments(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
    active: Option<Uuid>,
) -> Result<Vec<SummaryDeploymentRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, number, status, status_message, created_at, git->>'sha' AS git_sha, git->>'message' AS git_message \
         FROM deployments \
         WHERE id = $2 OR id = (SELECT id FROM deployments WHERE environment_id = $1 ORDER BY number DESC LIMIT 1) \
         ORDER BY number DESC",
    )
    .bind(environment_id)
    .bind(active)
    .fetch_all(db)
    .await
}

/// Those about its add-ons are among them.
pub async fn pending_approvals(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT count(*) FROM approvals \
         WHERE project_id = ANY (ARRAY(SELECT $1 UNION ALL SELECT p.id FROM environments e \
                                       JOIN projects p ON p.addon_of = e.id WHERE e.project_id = $1)) \
           AND status = 'pending' AND expires_at > now()",
    )
    .bind(project_id)
    .fetch_one(db)
    .await
}

/// The newest audit event of a project.
pub async fn last_activity(
    db: impl PgExecutor<'_>,
    workspace_id: Uuid,
    project_id: Uuid,
) -> Result<Option<(OffsetDateTime, String, String, Option<Uuid>, String)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT occurred_at, action, actor_type, actor_id, actor_name FROM audit_events \
         WHERE workspace_id = $1 AND project_id = $2 ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace_id)
    .bind(project_id)
    .fetch_optional(db)
    .await
}
