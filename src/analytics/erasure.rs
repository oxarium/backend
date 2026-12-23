//! Erasure and purge delivery (contract insights.md "Erasure tombstones"): the control plane
//! keeps what is to be erased or dropped, and the minute job sends it to the shards until each
//! answers. A shard tombstones at once (no answer shows the rows) and rewrites its files later;
//! it answers `done` once the rewrite ran.

use std::collections::BTreeMap;
use std::time::Duration;

use hyper::body::Bytes;
use serde_json::{Value, json};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::analytics::forward;
use crate::state::AppState;

const TIMEOUT: Duration = Duration::from_secs(30);

/// Erases `user_id`'s analytics in every environment of the workspace (again, if it was done
/// before: rows may have arrived since).
pub async fn request(db: impl sqlx::PgExecutor<'_>, workspace_id: Uuid, user_id: &str) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO analytics_erasures (workspace_id, user_id) VALUES ($1, $2) \
         ON CONFLICT (workspace_id, project_id, user_id) \
         DO UPDATE SET requested_at = now(), done_at = NULL, tries = 0, last_error = NULL",
    )
    .bind(workspace_id)
    .bind(user_id)
    .execute(db)
    .await
    .map(|_| ())
}

/// Erases each account's analytics, `(project, sub)`, in that project's environments only: a
/// `sub` is unique in its project, and another project may know somebody else by it.
pub async fn request_accounts(
    db: impl sqlx::PgExecutor<'_>,
    workspace_id: Uuid,
    accounts: &[crate::enduser::users::ErasedAccount],
) -> sqlx::Result<()> {
    if accounts.is_empty() {
        return Ok(());
    }
    let projects: Vec<Uuid> = accounts.iter().map(|a| a.project_id).collect();
    let ids: Vec<String> = accounts.iter().map(|a| a.id.to_string()).collect();
    sqlx::query(
        "INSERT INTO analytics_erasures (workspace_id, project_id, user_id) \
         SELECT $1, a.project_id, a.user_id FROM unnest($2::uuid[], $3::text[]) a (project_id, user_id) \
           JOIN projects p ON p.id = a.project_id AND p.workspace_id = $1 \
         ON CONFLICT (workspace_id, project_id, user_id) \
         DO UPDATE SET requested_at = now(), done_at = NULL, tries = 0, last_error = NULL",
    )
    .bind(workspace_id)
    .bind(&projects)
    .bind(&ids)
    .execute(db)
    .await
    .map(|_| ())
}

/// The workspace of `PLATFORM_ANALYTICS_ENVIRONMENT` (where `account:<id>` users live).
pub async fn platform_workspace(state: &AppState) -> Option<Uuid> {
    let env = super::server::platform_environment(state).await?;
    sqlx::query_scalar(
        "SELECT p.workspace_id FROM environments e JOIN projects p ON p.id = e.project_id WHERE e.id = $1",
    )
    .bind(env)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten()
}

/// What is about to be deleted.
#[derive(Clone, Copy, Debug)]
pub enum Scope {
    Workspace(Uuid),
    Project(Uuid),
    Environment(Uuid),
}

/// Records, in the deleting transaction, the shards holding rows of the environments in
/// `scope` (their placements go with them).
pub async fn record_drops(conn: &mut PgConnection, scope: Scope) -> sqlx::Result<()> {
    let (workspace, project, environment) = match scope {
        Scope::Workspace(id) => (Some(id), None, None),
        Scope::Project(id) => (None, Some(id), None),
        Scope::Environment(id) => (None, None, Some(id)),
    };
    sqlx::query(
        "INSERT INTO analytics_drops (environment_id, shard_id) \
         SELECT p.environment_id, s.shard_id FROM analytics_placements p \
           JOIN environments e ON e.id = p.environment_id JOIN projects pr ON pr.id = e.project_id \
           CROSS JOIN LATERAL (VALUES (p.shard_id), (p.target_shard_id)) s (shard_id) \
          WHERE s.shard_id IS NOT NULL AND pr.workspace_id = coalesce($1, pr.workspace_id) \
            AND pr.id = coalesce($2, pr.id) AND e.id = coalesce($3, e.id) \
         ON CONFLICT DO NOTHING",
    )
    .bind(workspace)
    .bind(project)
    .bind(environment)
    .execute(&mut *conn)
    .await
    .map(|_| ())
}

/// The minute job: pending erasures and drops.
pub async fn tick(state: &AppState) {
    let Some(forward) = state.analytics.forwarder(state.config.analytics_v2.as_ref()) else { return };
    if let Err(err) = forward.map.refresh(&state.db, &state.keyring, false).await {
        tracing::warn!(error = %err, "analytics shards not read; erasures wait");
        return;
    }
    match deliver_erasures(state, &forward.map).await {
        Ok(0) => {}
        Ok(n) => tracing::info!(erasures = n, "analytics erasures done"),
        Err(err) => tracing::warn!(error = %err, "analytics erasures failed"),
    }
    if let Err(err) = deliver_drops(state, &forward.map).await {
        tracing::warn!(error = %err, "analytics drops failed");
    }
    let _ = sqlx::query("DELETE FROM analytics_erasures WHERE done_at < now() - interval '30 days'")
        .execute(&state.db)
        .await;
}

async fn ask(shard: &super::shards::Shard, path: &str, body: Option<Value>) -> Result<Value, String> {
    let method = if body.is_some() { hyper::Method::POST } else { hyper::Method::DELETE };
    let body = body.map(|b| Bytes::from(b.to_string()));
    let got = forward::call_as(shard, method, path, "application/json", None, body, TIMEOUT)
        .await
        .map_err(|e| format!("{}: {e}", shard.name))?;
    if !got.status.is_success() {
        return Err(format!("{}: {}", shard.name, got.status));
    }
    Ok(serde_json::from_slice(&got.body).unwrap_or(Value::Null))
}

/// Sends each pending erasure to the shards owning (or receiving) an environment of its
/// workspace; marks it done once every one says so. Returns how many finished.
async fn deliver_erasures(state: &AppState, map: &super::shards::ShardMap) -> Result<usize, crate::error::AppError> {
    let pending: Vec<Erasure> = sqlx::query_as(
        "SELECT workspace_id, project_id, user_id FROM analytics_erasures WHERE done_at IS NULL \
          AND (tries < 5 OR requested_at < now() - make_interval(mins => LEAST(tries, 60))) \
          ORDER BY requested_at LIMIT 50",
    )
    .fetch_all(&state.db)
    .await?;
    send_erasures(state, map, pending, true).await
}

/// Nightly: erasures done in the last 30 days go out again, so a shard that gained an
/// environment of the workspace since (a move, a rebuild) tombstones it too.
pub async fn resend_recent(state: &AppState, map: &super::shards::ShardMap) -> Result<usize, crate::error::AppError> {
    let recent: Vec<Erasure> = sqlx::query_as(
        "SELECT workspace_id, project_id, user_id FROM analytics_erasures \
          WHERE done_at > now() - interval '30 days' LIMIT 5000",
    )
    .fetch_all(&state.db)
    .await?;
    send_erasures(state, map, recent, false).await
}

/// An erasure: the workspace, the project (`None`: all of the workspace's), the user's id.
type Erasure = (Uuid, Option<Uuid>, String);

/// `record`: count tries and mark done (pending ones).
async fn send_erasures(
    state: &AppState,
    map: &super::shards::ShardMap,
    erasures: Vec<Erasure>,
    record: bool,
) -> Result<usize, crate::error::AppError> {
    let mut finished = 0;
    for (workspace_id, project_id, user_id) in erasures {
        let places: Vec<(Uuid, Uuid, Option<Uuid>)> = sqlx::query_as(
            "SELECT p.environment_id, p.shard_id, p.target_shard_id FROM analytics_placements p \
               JOIN environments e ON e.id = p.environment_id JOIN projects pr ON pr.id = e.project_id \
              WHERE pr.workspace_id = $1 AND ($2::uuid IS NULL OR pr.id = $2)",
        )
        .bind(workspace_id)
        .bind(project_id)
        .fetch_all(&state.db)
        .await?;
        let mut by_shard: BTreeMap<Uuid, Vec<Uuid>> = BTreeMap::new();
        for (env, shard, target) in places {
            for s in std::iter::once(shard).chain(target) {
                by_shard.entry(s).or_default().push(env);
            }
        }
        let mut error = None;
        let mut all_done = true;
        for (shard_id, envs) in by_shard {
            let Some(shard) = map.shard(shard_id) else {
                error = Some(format!("shard {shard_id} unknown"));
                all_done = false;
                continue;
            };
            let body = json!({ "workspace_id": workspace_id, "user_id": user_id, "environment_ids": envs });
            match ask(&shard, "/internal/v1/erase", Some(body)).await {
                Ok(answer) => all_done &= answer["done"] == json!(true),
                Err(err) => {
                    error = Some(err);
                    all_done = false;
                }
            }
        }
        if !record {
            finished += usize::from(all_done);
        } else if all_done {
            sqlx::query(
                "UPDATE analytics_erasures SET done_at = now(), last_error = NULL \
                  WHERE workspace_id = $1 AND user_id = $2 AND project_id IS NOT DISTINCT FROM $3",
            )
            .bind(workspace_id)
            .bind(&user_id)
            .bind(project_id)
            .execute(&state.db)
            .await?;
            finished += 1;
        } else {
            sqlx::query(
                "UPDATE analytics_erasures SET tries = tries + 1, last_error = left($3, 500) \
                  WHERE workspace_id = $1 AND user_id = $2 AND project_id IS NOT DISTINCT FROM $4",
            )
            .bind(workspace_id)
            .bind(&user_id)
            .bind(error)
            .bind(project_id)
            .execute(&state.db)
            .await?;
        }
    }
    Ok(finished)
}

async fn deliver_drops(state: &AppState, map: &super::shards::ShardMap) -> Result<(), crate::error::AppError> {
    let due: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT environment_id, shard_id FROM analytics_drops \
          WHERE tries < 5 OR requested_at < now() - make_interval(mins => LEAST(tries, 60)) ORDER BY requested_at LIMIT 50",
    )
    .fetch_all(&state.db)
    .await?;
    for (env, shard_id) in due {
        let sent = match map.shard(shard_id) {
            Some(shard) => ask(&shard, &format!("/internal/v1/environments/{env}"), None).await.map(|_| ()),
            None => Err(format!("shard {shard_id} unknown")),
        };
        match sent {
            Ok(()) => {
                sqlx::query("DELETE FROM analytics_drops WHERE environment_id = $1 AND shard_id = $2")
                    .bind(env)
                    .bind(shard_id)
                    .execute(&state.db)
                    .await?;
            }
            Err(err) => {
                tracing::warn!(error = %err, environment = %env, "analytics drop not delivered; retried");
                sqlx::query("UPDATE analytics_drops SET tries = tries + 1 WHERE environment_id = $1 AND shard_id = $2")
                    .bind(env)
                    .bind(shard_id)
                    .execute(&state.db)
                    .await?;
            }
        }
    }
    Ok(())
}
