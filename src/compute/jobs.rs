//! Deployment jobs: the migration plan and the migrations themselves
//! (compute.md "Migrations (DB-04)").
//!
//! Both talk to the user's database through a DB router, which can take
//! seconds (a sleeping database wakes) to minutes (a large migration). The
//! controller never waits for that inside its transaction: it marks the job
//! on the deployment row and, after its commit, [`spawn`]s it here. The job
//! writes its outcome back to the row and queues the environment again.
//!
//! A job beats while it runs. If its process dies, the controller sees a
//! stale beat and starts it again: every file is applied atomically and
//! recorded in the database, so a restart continues where the first run
//! stopped.

use std::time::Duration;

use serde_json::{Value, json};
use uuid::Uuid;

use crate::db::user_migrations::{self as engine, Failure, MigrationPlan};
use crate::error::{AppError, AppResult, ErrorCode};
use crate::repo;
use crate::repo::audit::Resource;
use crate::service::AuditCtx;
use crate::state::AppState;

pub const PLAN: &str = "plan";
pub const MIGRATE: &str = "migrate";
/// The contract files of a deployment, after its switch (#27).
pub const CONTRACT: &str = "contract";
/// Record name of a preview database's seed in `_platform.migrations`.
pub const SEED_NAME: &str = "oxarium:seed";

const BEAT: Duration = Duration::from_secs(10);
/// A running job without a beat for this long lost its process.
pub const STALE_AFTER_S: f64 = 45.0;
/// How long a job waits for a database that is not ready yet.
const DATABASE_WAIT: Duration = Duration::from_secs(120);
const DATABASE_RETRY: Duration = Duration::from_secs(3);

/// Starts the job in the background unless this process already runs one
/// for the deployment.
pub fn spawn(state: &AppState, deployment_id: Uuid, kind: &'static str) {
    {
        let mut running = match state.compute.jobs.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if !running.insert(deployment_id) {
            return;
        }
    }
    let state = state.clone();
    tokio::spawn(async move {
        let work = run(&state, deployment_id, kind);
        tokio::pin!(work);
        let mut ticker = tokio::time::interval(BEAT);
        ticker.tick().await;
        let outcome = loop {
            tokio::select! {
                outcome = &mut work => break outcome,
                _ = ticker.tick() => {
                    // A background turn for the beat; the job's own work takes none (it talks
                    // to the project's database), so this task never holds two.
                    let beat = {
                        let _turn = state.turns.take("deployment job beat").await;
                        repo::migrations::beat_job(&state.db, deployment_id, kind).await
                    };
                    // The deployment was canceled, failed or moved on: stop.
                    if !matches!(beat, Ok(true) | Err(_)) {
                        break Ok(None);
                    }
                }
            }
        };
        let environment = match outcome {
            Ok(environment) => environment,
            Err(err) => {
                tracing::warn!(%deployment_id, job = kind, error = ?err, "deployment job failed");
                let error = json!({ "message": "internal", "detail": "the job could not run; see the server log" });
                let _ = repo::migrations::finish_job(&state.db, deployment_id, kind, None, 0, Some(&error)).await;
                repo::migrations::job(&state.db, deployment_id).await.ok().flatten().map(|j| j.environment_id)
            }
        };
        {
            let mut running = match state.compute.jobs.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            running.remove(&deployment_id);
        }
        if let Some(environment_id) = environment {
            crate::compute::attention(&state, &[environment_id]).await;
        }
    });
}

/// `Some(environment)`: the job ended and the controller should look.
async fn run(state: &AppState, deployment_id: Uuid, kind: &'static str) -> AppResult<Option<Uuid>> {
    let Some(job) = repo::migrations::job(&state.db, deployment_id).await? else { return Ok(None) };
    if job.job.as_deref() != Some(kind) || job.job_state.as_deref() != Some("running") {
        return Ok(None);
    }
    let files = repo::migrations::deployment_files(&state.db, deployment_id).await?;
    let mut migrations: Vec<engine::File> = files
        .iter()
        .filter(|f| f.kind == "migration")
        .map(|f| engine::File { name: f.name.clone(), sql: f.sql.clone() })
        .collect();
    migrations.sort_by(|a, b| a.name.cmp(&b.name));
    let seed = files.iter().find(|f| f.kind == "seed").map(|f| f.sql.clone());
    let database = repo::migrations::environment_database(&state.db, job.environment_id).await?;

    match kind {
        PLAN => {
            let outcome = match &database {
                None => Ok(MigrationPlan::empty(None)),
                Some((id, db_ref, _)) => plan(state, *id, db_ref, &migrations).await,
            };
            match outcome {
                Ok(mut plan) => {
                    // Old code keeps serving until the switch: what it may
                    // still need is removed only after it (#27).
                    let serving = repo::compute::environment(&state.db, job.environment_id)
                        .await?
                        .is_some_and(|e| e.active_deployment_id.is_some_and(|id| id != deployment_id));
                    if serving {
                        plan.defer_contract();
                    }
                    let plan = serde_json::to_value(&plan).map_err(AppError::internal)?;
                    repo::migrations::finish_job(&state.db, deployment_id, kind, Some(&plan), 0, None).await?;
                }
                Err(error) => {
                    repo::migrations::finish_job(&state.db, deployment_id, kind, None, 0, Some(&error)).await?;
                }
            }
        }
        _ => {
            let Some((database_id, db_ref, _)) = database else {
                // The database went away after the plan: nothing can run.
                repo::migrations::finish_job(&state.db, deployment_id, kind, None, 0, None).await?;
                return Ok(Some(job.environment_id));
            };
            let preview = repo::compute::environment(&state.db, job.environment_id)
                .await?
                .is_some_and(|e| e.kind == crate::domain::EnvironmentKind::Preview);
            let contract = kind == CONTRACT;
            let after_switch: Vec<String> = job
                .migration_plan
                .as_ref()
                .and_then(|p| p.get("after_switch"))
                .and_then(Value::as_array)
                .map(|names| names.iter().filter_map(Value::as_str).map(str::to_owned).collect())
                .unwrap_or_default();
            if !contract {
                migrations.retain(|f| !after_switch.contains(&f.name));
            }
            let seed = seed.filter(|_| preview && !contract);
            let (applied, failure) = migrate(state, database_id, &db_ref, &migrations, seed.as_deref()).await;
            repo::migrations::record_applied(&state.db, database_id, &applied, Some(deployment_id)).await?;
            let error = failure.as_ref().map(|f| {
                let message = match f {
                    Failure::Changed(_) => "migration_changed",
                    _ => "migration_failed",
                };
                json!({ "message": message, "detail": f.detail() })
            });
            let count = i32::try_from(applied.len()).unwrap_or(i32::MAX);
            // The deployment's log shows what ran (never the SQL itself).
            let mut lines: Vec<String> = applied.iter().map(|name| format!("applied {name}")).collect();
            if let Some(f) = &failure {
                lines.push(format!("failed: {}", f.audit_detail()));
            } else if !contract && !after_switch.is_empty() {
                lines.push(format!("after the switch: {}", after_switch.join(", ")));
            }
            if let Err(err) =
                crate::compute::logs::write(state, job.environment_id, deployment_id, "migration", &lines).await
            {
                tracing::warn!(deployment_id = %deployment_id, error = ?err, "storing the migration log failed");
            }
            // At once: whoever sees that the job is over finds its entry in the audit log.
            let mut tx = state.db.begin().await?;
            if contract {
                let detail = failure.as_ref().map(Failure::audit_detail);
                let state_now = if failure.is_some() { "failed" } else { "done" };
                repo::migrations::set_after_switch(&mut *tx, deployment_id, state_now, detail.as_deref()).await?;
            } else if failure.is_none() && !after_switch.is_empty() {
                repo::migrations::set_after_switch(&mut *tx, deployment_id, "pending", None).await?;
            }
            let finished =
                repo::migrations::finish_job(&mut *tx, deployment_id, kind, None, count, error.as_ref()).await?;
            if finished && (!applied.is_empty() || (contract && failure.is_some())) {
                let name = format!("#{}", job.number);
                let ctx = AuditCtx::system();
                let event = ctx
                    .event(Some(job.workspace_id), "deployment.migrations_applied")
                    .resource(Resource::new("deployment", deployment_id, &name))
                    .project(job.project_id)
                    .meta(json!({
                        "environment_id": job.environment_id,
                        "database_id": database_id,
                        "applied": applied,
                        "failed": failure.is_some(),
                        "after_switch": contract,
                    }));
                repo::audit::insert(&mut *tx, &event).await?;
            }
            tx.commit().await?;
        }
    }
    Ok(Some(job.environment_id))
}

/// Retries while the database is not reachable yet (still starting, asleep
/// behind a router that is restarting).
async fn with_database<T, F, Fut>(mut call: F) -> AppResult<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = AppResult<T>>,
{
    let deadline = tokio::time::Instant::now() + DATABASE_WAIT;
    loop {
        match call().await {
            Err(err)
                if matches!(err.code(), ErrorCode::DatabaseNotReady | ErrorCode::DatabaseBusy)
                    && tokio::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(DATABASE_RETRY).await;
            }
            other => return other,
        }
    }
}

async fn plan(
    state: &AppState,
    database_id: Uuid,
    db_ref: &str,
    migrations: &[engine::File],
) -> Result<MigrationPlan, Value> {
    let applied = with_database(|| engine::applied(state, db_ref)).await.map_err(|err| {
        tracing::warn!(%database_id, error = ?err, "reading applied migrations failed");
        json!({ "message": "migration_failed", "detail": "the database could not be reached to plan the migrations" })
    })?;
    engine::plan(database_id, migrations, &applied)
        .map_err(|changed| json!({ "message": "migration_changed", "detail": changed.detail() }))
}

/// Applies the pending migrations, then the seed of a preview database once.
async fn migrate(
    state: &AppState,
    database_id: Uuid,
    db_ref: &str,
    migrations: &[engine::File],
    seed: Option<&str>,
) -> (Vec<String>, Option<Failure>) {
    let deadline = tokio::time::Instant::now() + DATABASE_WAIT;
    let mut applied = Vec::new();
    loop {
        let outcome = engine::apply(state, db_ref, database_id, migrations).await;
        applied.extend(outcome.applied);
        match outcome.failure {
            Some(Failure::Unavailable(err))
                if matches!(err.code(), ErrorCode::DatabaseNotReady | ErrorCode::DatabaseBusy)
                    && tokio::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(DATABASE_RETRY).await;
            }
            Some(failure) => return (applied, Some(failure)),
            None => break,
        }
    }
    if let Some(sql) = seed {
        let outcome = engine::apply_seed(state, db_ref, SEED_NAME, "seed.sql", sql).await;
        if let Some(failure) = outcome.failure {
            return (applied, Some(failure));
        }
    }
    (applied, None)
}
