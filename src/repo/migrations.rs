//! Deployment jobs (migration plan and apply), what each deployment applied,
//! and one-off instances (the release command).

use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

/// A deployment's job as the controller and the job itself see it.
#[derive(Debug, Clone, FromRow)]
pub struct JobRow {
    pub job: Option<String>,
    pub job_state: Option<String>,
    /// Seconds since the last heartbeat.
    pub beat_age_s: Option<f64>,
    pub job_error: Option<Value>,
    pub status: String,
    pub environment_id: Uuid,
    pub project_id: Uuid,
    pub workspace_id: Uuid,
    pub number: i32,
    /// The plan's `after_switch`.
    pub after_switch: Option<Value>,
}

pub async fn job(db: impl PgExecutor<'_>, deployment_id: Uuid) -> Result<Option<JobRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT job, job_state, extract(epoch FROM now() - job_beat_at)::float8 AS beat_age_s, job_error, status, \
                environment_id, project_id, workspace_id, number, migration_plan -> 'after_switch' AS after_switch \
         FROM deployments WHERE id = $1",
    )
    .bind(deployment_id)
    .fetch_optional(db)
    .await
}

/// Starts (or restarts) the job `kind` of a deployment.
pub async fn start_job(db: impl PgExecutor<'_>, deployment_id: Uuid, kind: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE deployments SET job = $2, job_state = 'running', job_beat_at = now(), job_error = NULL WHERE id = $1",
    )
    .bind(deployment_id)
    .bind(kind)
    .execute(db)
    .await
    .map(|_| ())
}

pub async fn clear_job(db: impl PgExecutor<'_>, deployment_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE deployments SET job = NULL, job_state = NULL, job_beat_at = NULL, job_error = NULL WHERE id = $1",
    )
    .bind(deployment_id)
    .execute(db)
    .await
    .map(|_| ())
}

/// `false`: the job is no longer this one (the deployment moved on).
pub async fn beat_job(db: impl PgExecutor<'_>, deployment_id: Uuid, kind: &str) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "UPDATE deployments SET job_beat_at = now() WHERE id = $1 AND job = $2 AND job_state = 'running' \
           AND (status NOT IN ('ready', 'failed', 'canceled', 'superseded') OR (status = 'ready' AND job = 'contract'))",
    )
    .bind(deployment_id)
    .bind(kind)
    .execute(db)
    .await
    .map(|r| r.rows_affected() == 1)
}

/// Ends the running job `kind`: `error` = `{ message, detail }` on failure.
/// `plan`: the migration plan a `plan` job computed.
pub async fn finish_job(
    db: impl PgExecutor<'_>,
    deployment_id: Uuid,
    kind: &str,
    plan: Option<&Value>,
    applied: i32,
    error: Option<&Value>,
) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "UPDATE deployments SET job_state = CASE WHEN $5::jsonb IS NULL THEN 'done' ELSE 'failed' END, \
                job_error = $5, migration_plan = COALESCE($3, migration_plan), \
                migrations_applied = migrations_applied + $4 \
         WHERE id = $1 AND job = $2 AND job_state = 'running'",
    )
    .bind(deployment_id)
    .bind(kind)
    .bind(plan)
    .bind(applied)
    .bind(error)
    .execute(db)
    .await
    .map(|r| r.rows_affected() == 1)
}

pub async fn set_plan(db: impl PgExecutor<'_>, deployment_id: Uuid, plan: &Value) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE deployments SET migration_plan = $2 WHERE id = $1")
        .bind(deployment_id)
        .bind(plan)
        .execute(db)
        .await
        .map(|_| ())
}

/// The files of the deployment's plan in order: the name, and whether it has destructive statements.
pub async fn planned_files(db: impl PgExecutor<'_>, deployment_id: Uuid) -> Result<Vec<(String, bool)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT COALESCE(file ->> 'name', ''), COALESCE((file ->> 'destructive')::boolean, false) \
         FROM deployments, jsonb_array_elements(migration_plan -> 'pending') WITH ORDINALITY AS f(file, n) \
         WHERE id = $1 ORDER BY n",
    )
    .bind(deployment_id)
    .fetch_all(db)
    .await
}

pub async fn set_migrated(db: impl PgExecutor<'_>, deployment_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE deployments SET migrated_at = now() WHERE id = $1")
        .bind(deployment_id)
        .execute(db)
        .await
        .map(|_| ())
}

/// Sets `after_switch_state` (and its error) in the deployment's plan.
pub async fn set_after_switch(
    db: impl PgExecutor<'_>,
    deployment_id: Uuid,
    state: &str,
    error: Option<&str>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE deployments SET migration_plan = migration_plan \
                || jsonb_build_object('after_switch_state', $2::text, 'after_switch_error', $3::text) \
         WHERE id = $1 AND migration_plan IS NOT NULL",
    )
    .bind(deployment_id)
    .bind(state)
    .bind(error)
    .execute(db)
    .await
    .map(|_| ())
}

/// Whether the serving deployment `deployment_id` has contract files that
/// wait to run (#27). A primary-key lookup: the controller asks on every pass.
pub async fn after_switch_pending(db: impl PgExecutor<'_>, deployment_id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM deployments WHERE id = $1 AND status = 'ready' \
            AND migration_plan->>'after_switch_state' = 'pending')",
    )
    .bind(deployment_id)
    .fetch_one(db)
    .await
}

pub async fn set_needs_approval(db: impl PgExecutor<'_>, deployment_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE deployments SET needs_approval = true WHERE id = $1")
        .bind(deployment_id)
        .execute(db)
        .await
        .map(|_| ())
}

/// Stores the release command's state; `started`: it starts running now.
pub async fn set_release_command(
    db: impl PgExecutor<'_>,
    deployment_id: Uuid,
    command: &Value,
    started: bool,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE deployments SET release_command = $2, \
                release_started_at = CASE WHEN $3 THEN now() ELSE release_started_at END WHERE id = $1",
    )
    .bind(deployment_id)
    .bind(command)
    .bind(started)
    .execute(db)
    .await
    .map(|_| ())
}

/// A later deployment of the environment applied migrations.
pub async fn schema_newer_than(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
    number: i32,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM deployments \
                        WHERE environment_id = $1 AND number > $2 AND migrations_applied > 0)",
    )
    .bind(environment_id)
    .bind(number)
    .fetch_one(db)
    .await
}

/// A stored migration or seed file.
#[derive(Debug, Clone, FromRow)]
pub struct FileRow {
    pub kind: String,
    pub position: i32,
    pub name: String,
    pub sql: String,
}

pub async fn deployment_files(db: impl PgExecutor<'_>, deployment_id: Uuid) -> Result<Vec<FileRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT kind, position, name, sql FROM deployment_files WHERE deployment_id = $1 ORDER BY kind, position",
    )
    .bind(deployment_id)
    .fetch_all(db)
    .await
}

/// Copies the files of `from` to `to` (promote).
pub async fn copy_deployment_files(db: impl PgExecutor<'_>, from: Uuid, to: Uuid) -> Result<u64, sqlx::Error> {
    sqlx::query(
        "INSERT INTO deployment_files (deployment_id, kind, position, name, sha256, sql) \
         SELECT $2, kind, position, name, sha256, sql FROM deployment_files WHERE deployment_id = $1",
    )
    .bind(from)
    .bind(to)
    .execute(db)
    .await
    .map(|r| r.rows_affected())
}

/// The live database of an environment: id, ref, status.
pub async fn environment_database(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
) -> Result<Option<(Uuid, String, String)>, sqlx::Error> {
    sqlx::query_as("SELECT id, ref, status FROM databases WHERE environment_id = $1 AND status <> 'deleting'")
        .bind(environment_id)
        .fetch_optional(db)
        .await
}

pub async fn record_applied(
    db: impl PgExecutor<'_>,
    database_id: Uuid,
    names: &[String],
    deployment_id: Option<Uuid>,
) -> Result<(), sqlx::Error> {
    if names.is_empty() {
        return Ok(());
    }
    sqlx::query(
        "INSERT INTO database_migrations (database_id, name, deployment_id) \
         SELECT $1, name, $3 FROM unnest($2::text[]) AS t(name) \
         ON CONFLICT (database_id, name) DO UPDATE SET deployment_id = EXCLUDED.deployment_id, applied_at = now()",
    )
    .bind(database_id)
    .bind(names)
    .bind(deployment_id)
    .execute(db)
    .await
    .map(|_| ())
}

/// Migration name → the deployment that applied it.
pub async fn applied_by(
    db: impl PgExecutor<'_>,
    database_id: Uuid,
) -> Result<Vec<(String, Option<Uuid>)>, sqlx::Error> {
    sqlx::query_as("SELECT name, deployment_id FROM database_migrations WHERE database_id = $1")
        .bind(database_id)
        .fetch_all(db)
        .await
}

// ------------------------------------------------------------------ one-off instances

pub struct NewOneOff<'a> {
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
pub async fn insert_one_off(conn: &mut PgConnection, i: &NewOneOff<'_>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO instances (id, workload_id, node_id, kind, generation, spec, cpu_millis, memory_bytes, \
                                service_id, environment_id, deployment_id, one_off) \
         VALUES ($1, NULL, $2, 'container', 1, $3, $4, $5, $6, $7, $8, true)",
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

/// When the release command of a deployment started.
pub async fn release_started_at(
    db: impl PgExecutor<'_>,
    deployment_id: Uuid,
) -> Result<Option<OffsetDateTime>, sqlx::Error> {
    sqlx::query_scalar("SELECT release_started_at FROM deployments WHERE id = $1")
        .bind(deployment_id)
        .fetch_one(db)
        .await
}
