//! Restore verification of paid databases (iteration 8, database.md
//! "Restore verification"): every [`EVERY_DAYS`] the latest backup is
//! restored into a throwaway copy that the agent checks
//! (fleet-protocol "Restore verification"); the result is kept and the copy
//! removed. Runs inside the controller pass, which holds the placement lock.

use serde_json::{Value, json};
use sqlx::{Acquire, PgConnection};
use time::OffsetDateTime;
use uuid::Uuid;

use super::controller::{Capacity, Effects, create_instance};
use super::spec;
use crate::error::AppResult;
use crate::repo;
use crate::repo::audit::Resource;
use crate::repo::databases::{DatabaseRow, OpenVerification};
use crate::service::AuditCtx;
use crate::state::AppState;

/// Days between two verifications of a database.
pub const EVERY_DAYS: i32 = 7;
/// A copy that has not reported by then failed.
const TIMEOUT: time::Duration = time::Duration::hours(3);
/// Scheduled verifications queued per pass (the rest wait for the next).
const QUEUE_PER_PASS: i64 = 4;
/// What an agent without verification answers (fleet-protocol).
const OLD_AGENT: &str = "init.mode must be new or restore";
const ERROR_MAX: usize = 500;

/// Queues due verifications, places waiting ones (one per node at a time)
/// and ends the finished ones. Returns whether work is left (never: the
/// next pass is soon enough).
pub(super) async fn run_pass(
    conn: &mut PgConnection,
    state: &AppState,
    cap: &mut Capacity,
    effects: &mut Effects,
) -> AppResult<bool> {
    // Nothing to restore from without backup storage.
    if state.config.databases.backup.is_none() {
        return Ok(false);
    }
    repo::databases::queue_due_verifications(&mut *conn, EVERY_DAYS, QUEUE_PER_PASS).await?;
    let open = repo::databases::open_verifications(&mut *conn).await?;
    let mut busy: Vec<Uuid> =
        open.iter().filter(|v| v.instance_id.is_some() && !v.instance_gone).filter_map(|v| v.node_id).collect();
    for v in &open {
        let mut tx = conn.begin().await?;
        match step(&mut tx, state, cap, v, &mut busy).await {
            Ok(fx) => {
                tx.commit().await?;
                effects.merge(fx);
            }
            Err(err) => {
                drop(tx);
                tracing::warn!(database_id = %v.database_id, error = ?err, "restore verification step failed");
            }
        }
    }
    Ok(false)
}

async fn step(
    conn: &mut PgConnection,
    state: &AppState,
    cap: &mut Capacity,
    v: &OpenVerification,
    busy: &mut Vec<Uuid>,
) -> AppResult<Effects> {
    let mut fx = Effects::default();
    let Some(row) = repo::databases::lock_one(conn, v.database_id).await? else { return Ok(fx) };
    if let Some((result, detail)) = outcome(v, OffsetDateTime::now_utc()) {
        if let (Some(instance), Some(node), false) = (v.instance_id, v.node_id, v.instance_gone) {
            repo::fleet::lock_nodes(conn, &[node]).await?;
            repo::databases::remove_instance(conn, instance, 0).await?;
            fx.bumped = repo::fleet::bump_generations(conn, &[node], false).await?;
            busy.retain(|n| *n != node);
        }
        repo::databases::finish_verification(conn, v.id, row.id, result, &detail).await?;
        match result {
            "passed" => audit(conn, &row, "database.backup_verified", &detail).await?,
            "failed" => announce_failure(conn, &row, &detail).await?,
            _ => {}
        }
        tracing::info!(database_id = %row.id, result, "restore verification ended");
        return Ok(fx);
    }
    if v.instance_id.is_some() {
        return Ok(fx);
    }
    // Waiting for a node.
    if row.status != "ready" || row.op.is_some() || row.instance_id.is_none() {
        let detail = json!({ "error": "the database was not ready" });
        repo::databases::finish_verification(conn, v.id, row.id, "skipped", &detail).await?;
        return Ok(fx);
    }
    let mut exclude = busy.clone();
    exclude.extend(cap.other_arch(row.inst_node_id));
    // Another node than the serving one when one fits: a real second copy.
    let mut elsewhere = exclude.clone();
    elsewhere.extend(row.inst_node_id);
    let node = match cap.place(&row, None, &elsewhere).or_else(|_| cap.place(&row, None, &exclude)) {
        Ok(node) => node,
        Err(reason) => {
            tracing::debug!(database_id = %row.id, reason, "restore verification waits for a node");
            return Ok(fx);
        }
    };
    repo::fleet::lock_nodes(conn, &[node]).await?;
    let instance = create_instance(
        conn,
        state,
        &row,
        node,
        spec::init_verify(spec::key_prefix(state.config.databases.backup.as_ref()), row.id),
    )
    .await?;
    repo::databases::set_verification_placed(&mut *conn, v.id, instance, node).await?;
    fx.bumped = repo::fleet::bump_generations(conn, &[node], false).await?;
    busy.push(node);
    Ok(fx)
}

/// The result of a verification that ended, with its detail.
fn outcome(v: &OpenVerification, now: OffsetDateTime) -> Option<(&'static str, Value)> {
    if let Some(block) = &v.block {
        let passed = block.get("result").and_then(Value::as_str) == Some("passed");
        return Some((if passed { "passed" } else { "failed" }, stored(block)));
    }
    if v.instance_gone {
        return Some(("failed", json!({ "error": "the copy was removed before it reported" })));
    }
    if v.instance_failed {
        let message = v.instance_message.clone().unwrap_or_default();
        if message.contains(OLD_AGENT) {
            let error = "the node's agent does not support restore verification";
            return Some(("skipped", json!({ "error": error })));
        }
        return Some(("failed", json!({ "error": cut(message, ERROR_MAX) })));
    }
    if v.started_at + TIMEOUT < now {
        let error = if v.instance_id.is_some() { "timed out" } else { "no node had room within 3 hours" };
        return Some(("failed", json!({ "error": error })));
    }
    None
}

/// The agent's block, keeping only the contract's fields and sizes.
fn stored(block: &Value) -> Value {
    let int = |k: &str| block.get(k).and_then(Value::as_u64);
    let rows: Vec<Value> = block
        .get("rows")
        .and_then(Value::as_array)
        .map(|rows| {
            rows.iter()
                .take(5)
                .filter_map(|r| {
                    let table = r.get("table").and_then(Value::as_str)?;
                    let count = r.get("rows").and_then(Value::as_u64)?;
                    Some(json!({ "table": cut(table.to_owned(), 130), "rows": count }))
                })
                .collect()
        })
        .unwrap_or_default();
    let error = block.get("error").and_then(Value::as_str).map(|e| cut(e.to_owned(), ERROR_MAX));
    json!({
        "restore_ms": int("restore_ms"),
        "check_ms": int("check_ms"),
        "size_bytes": int("size_bytes"),
        "tables": int("tables"),
        "checksum_failures": int("checksum_failures"),
        "rows": rows,
        "error": error,
    })
}

fn cut(mut s: String, max: usize) -> String {
    while s.len() > max {
        s.pop();
    }
    s
}

async fn audit(conn: &mut PgConnection, row: &DatabaseRow, action: &'static str, detail: &Value) -> AppResult<()> {
    let ctx = AuditCtx::system();
    let mut event = ctx.event(row.workspace_id, action).resource(Resource::new("database", row.id, &row.db_ref));
    if let Some(project) = row.project_id {
        event = event.project(project);
    }
    repo::audit::insert(&mut *conn, &event.meta(detail.clone())).await?;
    Ok(())
}

/// `database.backup_verification_failed`: audit and webhook.
async fn announce_failure(conn: &mut PgConnection, row: &DatabaseRow, detail: &Value) -> AppResult<()> {
    const EVENT: &str = "database.backup_verification_failed";
    audit(conn, row, EVENT, detail).await?;
    if let Some(environment_id) = row.environment_id {
        let data = json!({ "database_id": row.id, "ref": row.db_ref, "verification": detail });
        let new = crate::webhooks::NewEvent {
            id: None,
            event_type: EVENT,
            environment_id,
            subject: Some(&row.db_ref),
            data: &data,
        };
        crate::webhooks::enqueue(conn, &new).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open(block: Option<Value>, failed: bool, message: Option<&str>, age_h: i64) -> OpenVerification {
        OpenVerification {
            id: Uuid::nil(),
            database_id: Uuid::nil(),
            instance_id: Some(Uuid::nil()),
            node_id: Some(Uuid::nil()),
            started_at: OffsetDateTime::now_utc() - time::Duration::hours(age_h),
            instance_gone: false,
            instance_failed: failed,
            instance_message: message.map(str::to_owned),
            block,
        }
    }

    #[test]
    fn outcomes_and_stored_detail() {
        let now = OffsetDateTime::now_utc();
        assert!(outcome(&open(None, false, None, 1), now).is_none(), "still running");
        let block = json!({ "result": "passed", "restore_ms": 10, "rows": [{ "table": "public.t", "rows": 3 }],
                            "extra": "dropped", "checksum_failures": 0 });
        let (result, detail) = outcome(&open(Some(block), false, None, 1), now).unwrap_or(("none", json!(null)));
        assert_eq!(result, "passed");
        assert_eq!(detail["rows"][0]["rows"], 3);
        assert!(detail.get("extra").is_none());
        let old = open(None, true, Some("invalid spec: init.mode must be new or restore"), 1);
        assert_eq!(outcome(&old, now).map(|o| o.0), Some("skipped"));
        assert_eq!(outcome(&open(None, true, Some("restore failed"), 1), now).map(|o| o.0), Some("failed"));
        let late = outcome(&open(None, false, None, 4), now).unwrap_or(("none", json!(null)));
        assert_eq!((late.0, late.1["error"].as_str()), ("failed", Some("timed out")));
    }
}
