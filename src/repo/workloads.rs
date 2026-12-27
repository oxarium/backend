//! System workloads, their instances (scheduler state) and operations.

use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::domain::{Actor, NodeHealth, NodeStatus, OperationState, Pool};
use crate::fleet::model::{ContainerSpec, Operation, SystemWorkload, WorkloadStatus};
use crate::fleet::scheduler::{Plan, SchedInstance, SchedNode, SchedWorkload};

#[derive(FromRow)]
struct WorkloadRow {
    id: Uuid,
    name: String,
    #[sqlx(try_from = "String")]
    pool: Pool,
    replicas: i32,
    generation: i64,
    spec: Value,
    unschedulable_reason: Option<String>,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
    placed: i64,
    running: i64,
}

impl WorkloadRow {
    fn into_model(self) -> Result<SystemWorkload, sqlx::Error> {
        let spec: ContainerSpec = serde_json::from_value(self.spec).map_err(|e| sqlx::Error::Decode(Box::new(e)))?;
        Ok(SystemWorkload {
            id: self.id,
            name: self.name,
            pool: self.pool,
            replicas: self.replicas,
            generation: self.generation,
            spec,
            status: WorkloadStatus {
                placed: self.placed,
                running: self.running,
                unschedulable_reason: self.unschedulable_reason,
            },
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

macro_rules! workload_select {
    () => {
        "SELECT w.id, w.name, w.pool, w.replicas, w.generation, w.spec, w.unschedulable_reason, w.created_at, \
                w.updated_at, \
                (SELECT count(*) FROM instances i WHERE i.workload_id = w.id AND i.replaced_by IS NULL) AS placed, \
                (SELECT count(*) FROM instances i JOIN nodes n ON n.id = i.node_id \
                 WHERE i.workload_id = w.id AND i.replaced_by IS NULL AND i.state = 'running' \
                   AND i.state_generation = i.generation AND n.health <> 'down') AS running \
         FROM system_workloads w "
    };
}

pub async fn get(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<SystemWorkload>, sqlx::Error> {
    let row: Option<WorkloadRow> =
        sqlx::query_as(concat!(workload_select!(), "WHERE w.id = $1")).bind(id).fetch_optional(db).await?;
    row.map(WorkloadRow::into_model).transpose()
}

pub async fn list(db: impl PgExecutor<'_>) -> Result<Vec<SystemWorkload>, sqlx::Error> {
    let rows: Vec<WorkloadRow> = sqlx::query_as(concat!(workload_select!(), "ORDER BY w.name")).fetch_all(db).await?;
    rows.into_iter().map(WorkloadRow::into_model).collect()
}

/// Inserts a workload; a duplicate name is a unique violation on
/// `system_workloads_name_key`.
pub async fn insert(
    db: impl PgExecutor<'_>,
    id: Uuid,
    name: &str,
    pool: Pool,
    replicas: i32,
    spec: &ContainerSpec,
) -> Result<(), sqlx::Error> {
    let json = serde_json::to_value(spec).map_err(|e| sqlx::Error::Encode(Box::new(e)))?;
    sqlx::query(
        "INSERT INTO system_workloads (id, name, pool, replicas, spec, cpu_millis, memory_bytes) \
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(id)
    .bind(name)
    .bind(pool.as_str())
    .bind(replicas)
    .bind(json)
    .bind(spec.resources.cpu_millis)
    .bind(spec.resources.memory_bytes)
    .execute(db)
    .await
    .map(|_| ())
}

/// The id, replicas and spec of a workload by name (row locked).
pub async fn lock_by_name(conn: &mut PgConnection, name: &str) -> Result<Option<(Uuid, i32, Value)>, sqlx::Error> {
    sqlx::query_as("SELECT id, replicas, spec FROM system_workloads WHERE name = $1 FOR NO KEY UPDATE")
        .bind(name)
        .fetch_optional(conn)
        .await
}

#[derive(FromRow)]
pub struct LockedWorkload {
    pub id: Uuid,
    pub name: String,
    pub replicas: i32,
    pub generation: i64,
    pub spec: Value,
}

pub async fn lock(conn: &mut PgConnection, id: Uuid) -> Result<Option<LockedWorkload>, sqlx::Error> {
    sqlx::query_as("SELECT id, name, replicas, generation, spec FROM system_workloads WHERE id = $1 FOR UPDATE")
        .bind(id)
        .fetch_optional(conn)
        .await
}

/// Updates replicas and, when given, the spec (bumping the generation).
pub async fn update(
    conn: &mut PgConnection,
    id: Uuid,
    replicas: i32,
    spec: Option<&ContainerSpec>,
) -> Result<(), sqlx::Error> {
    let json = spec.map(serde_json::to_value).transpose().map_err(|e| sqlx::Error::Encode(Box::new(e)))?;
    sqlx::query(
        "UPDATE system_workloads SET replicas = $2, updated_at = now(), \
                spec = COALESCE($3, spec), \
                cpu_millis = COALESCE($4, cpu_millis), memory_bytes = COALESCE($5, memory_bytes), \
                generation = CASE WHEN $3 IS NULL THEN generation ELSE generation + 1 END \
         WHERE id = $1",
    )
    .bind(id)
    .bind(replicas)
    .bind(json)
    .bind(spec.map(|s| s.resources.cpu_millis))
    .bind(spec.map(|s| s.resources.memory_bytes))
    .execute(conn)
    .await
    .map(|_| ())
}

/// Deletes a workload (instances cascade); returns the nodes it ran on.
pub async fn delete(conn: &mut PgConnection, id: Uuid) -> Result<Vec<Uuid>, sqlx::Error> {
    let nodes: Vec<Uuid> = sqlx::query_scalar("SELECT DISTINCT node_id FROM instances WHERE workload_id = $1")
        .bind(id)
        .fetch_all(&mut *conn)
        .await?;
    // The cascade deletes instance rows: their nodes first (lock order).
    super::fleet::lock_nodes(&mut *conn, &nodes).await?;
    sqlx::query("DELETE FROM system_workloads WHERE id = $1").bind(id).execute(conn).await?;
    Ok(nodes)
}

/// Locks workload rows in id order (before any node row, see
/// [`super::fleet::lock_nodes`]).
pub async fn lock_many(conn: &mut PgConnection, ids: &[Uuid]) -> Result<(), sqlx::Error> {
    if ids.is_empty() {
        return Ok(());
    }
    sqlx::query("SELECT id FROM system_workloads WHERE id = ANY($1) ORDER BY id FOR NO KEY UPDATE")
        .bind(ids)
        .execute(conn)
        .await
        .map(|_| ())
}

/// Node of an instance (unlocked; callers lock the node, then the instance).
pub async fn instance_node(conn: &mut PgConnection, id: Uuid) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar("SELECT node_id FROM instances WHERE id = $1").bind(id).fetch_optional(conn).await
}

pub async fn counts(db: impl PgExecutor<'_>) -> Result<(i64, i64), sqlx::Error> {
    sqlx::query_as("SELECT count(*), count(*) FILTER (WHERE unschedulable_reason IS NOT NULL) FROM system_workloads")
        .fetch_one(db)
        .await
}

// ------------------------------------------------------------------ operations

#[derive(FromRow)]
pub struct RestartTarget {
    pub instance_id: Uuid,
    pub node_id: Uuid,
    #[sqlx(try_from = "String")]
    pub node_status: NodeStatus,
    pub workload_name: String,
}

pub async fn lock_instance(conn: &mut PgConnection, id: Uuid) -> Result<Option<RestartTarget>, sqlx::Error> {
    sqlx::query_as(
        "SELECT i.id AS instance_id, i.node_id, n.status AS node_status, w.name AS workload_name \
         FROM instances i JOIN nodes n ON n.id = i.node_id JOIN system_workloads w ON w.id = i.workload_id \
         WHERE i.id = $1 FOR UPDATE OF i",
    )
    .bind(id)
    .fetch_optional(conn)
    .await
}

/// Queues an operation; `None` if one is already open for the instance.
pub async fn insert_operation(
    conn: &mut PgConnection,
    node_id: Uuid,
    instance_id: Uuid,
    kind: &str,
    params: &Value,
    deadline_seconds: i32,
    by: &Actor,
) -> Result<Option<Operation>, sqlx::Error> {
    let row: Option<(Uuid, String, Uuid, String, Option<String>, OffsetDateTime)> = sqlx::query_as(
        "INSERT INTO operations (id, node_id, instance_id, kind, params, deadline, created_by_type, created_by_id, \
                                 created_by_name) \
         VALUES ($1, $2, $3, $4, $5, now() + make_interval(secs => $6), $7, $8, $9) \
         ON CONFLICT (instance_id) WHERE state IN ('pending', 'running') AND kind = 'instance.restart' DO NOTHING \
         RETURNING id, kind, node_id, state, message, created_at",
    )
    .bind(Uuid::now_v7())
    .bind(node_id)
    .bind(instance_id)
    .bind(kind)
    .bind(params)
    .bind(f64::from(deadline_seconds))
    .bind(by.kind.as_str())
    .bind(by.id)
    .bind(&by.name)
    .fetch_optional(conn)
    .await?;
    Ok(row.map(|(id, kind, node_id, state, message, created_at)| Operation {
        id,
        kind,
        node_id,
        state: OperationState::parse(&state).unwrap_or(OperationState::Pending),
        message,
        created_at,
    }))
}

/// Fails open operations past their deadline; returns the affected nodes.
/// Nodes with open operations past their deadline (what
/// [`expire_operations`] will touch in the same transaction: `now()` is the
/// transaction's start time).
pub async fn expiring_operation_nodes(conn: &mut PgConnection) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT DISTINCT node_id FROM operations WHERE state IN ('pending', 'running') AND deadline <= now()",
    )
    .fetch_all(conn)
    .await
}

pub async fn expire_operations(conn: &mut PgConnection) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "UPDATE operations SET state = 'failed', message = 'deadline exceeded', updated_at = now(), \
                completed_at = now() \
         WHERE state IN ('pending', 'running') AND deadline <= now() RETURNING node_id",
    )
    .fetch_all(conn)
    .await
}

// ------------------------------------------------------------------ scheduler state

#[derive(FromRow)]
struct SchedNodeRow {
    id: Uuid,
    pool: String,
    status: String,
    health: String,
    cpu_millis: i64,
    placeable_memory_bytes: i64,
    most_cpu_millis: i64,
    most_memory_bytes: i64,
    agent_version: Option<String>,
}

/// The servers, for whoever places something on them. The only one counts as `suspect` at most: what it has stays there
/// while nothing is heard of it, for it may well go on running, and there is no other server for it.
pub async fn load_sched_nodes(conn: &mut PgConnection) -> Result<Vec<SchedNode>, sqlx::Error> {
    let rows: Vec<SchedNodeRow> = sqlx::query_as(
        "SELECT id, pool, status, health, cpu_millis, placeable_memory_bytes, agent_version, \
                greatest(most_cpu_millis, cpu_millis) AS most_cpu_millis, \
                greatest(most_memory_bytes, memory_bytes) AS most_memory_bytes \
           FROM nodes WHERE status <> 'removed' ORDER BY id",
    )
    .fetch_all(conn)
    .await?;
    let mut nodes: Vec<SchedNode> = rows
        .into_iter()
        .filter_map(|r| {
            let pool = Pool::parse(&r.pool)?;
            Some(SchedNode {
                id: r.id,
                pool,
                status: NodeStatus::parse(&r.status)?,
                health: NodeHealth::parse(&r.health)?,
                cpu_millis: r.cpu_millis,
                memory_bytes: r.placeable_memory_bytes,
                most_cpu_millis: r.most_cpu_millis,
                most_memory_bytes: r.placeable_memory_bytes.max(r.most_memory_bytes - pool.reserve_bytes()),
                knows_egress_to: crate::fleet::agent_knows(r.agent_version.as_deref(), crate::fleet::EGRESS_TO_SINCE),
                knows_apps: crate::fleet::agent_knows(r.agent_version.as_deref(), crate::fleet::APPS_SINCE),
            })
        })
        .collect();
    if let [only] = &mut nodes[..]
        && only.health == NodeHealth::Down
    {
        only.health = NodeHealth::Suspect;
    }
    Ok(nodes)
}

#[derive(FromRow)]
struct SchedWorkloadRow {
    id: Uuid,
    name: String,
    pool: String,
    replicas: i32,
    generation: i64,
    cpu_millis: i64,
    memory_bytes: i64,
    unschedulable_reason: Option<String>,
    host_network: bool,
    egress_to: bool,
}

pub async fn load_sched_workloads(conn: &mut PgConnection) -> Result<Vec<SchedWorkload>, sqlx::Error> {
    let rows: Vec<SchedWorkloadRow> = sqlx::query_as(
        "SELECT id, name, pool, replicas, generation, cpu_millis, memory_bytes, unschedulable_reason, \
                COALESCE(spec->>'network' = 'host', false) AS host_network, \
                COALESCE(jsonb_typeof(spec->'egress_to') = 'array', false) AS egress_to \
         FROM system_workloads ORDER BY id",
    )
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|r| {
            Some(SchedWorkload {
                id: r.id,
                name: r.name,
                pool: Pool::parse(&r.pool)?,
                replicas: u32::try_from(r.replicas).unwrap_or(0),
                generation: r.generation,
                cpu_millis: r.cpu_millis,
                memory_bytes: r.memory_bytes,
                unschedulable_reason: r.unschedulable_reason,
                host_network: r.host_network,
                egress_to: r.egress_to,
            })
        })
        .collect())
}

#[derive(FromRow)]
struct SchedInstanceRow {
    id: Uuid,
    workload_id: Uuid,
    node_id: Uuid,
    generation: i64,
    cpu_millis: i64,
    memory_bytes: i64,
    state: String,
    state_generation: Option<i64>,
    replaced_by: Option<Uuid>,
    retiring_since: Option<OffsetDateTime>,
}

/// CPU and memory placed per node by database instances.
pub async fn load_database_usage(conn: &mut PgConnection) -> Result<Vec<(Uuid, i64, i64)>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT node_id, sum(cpu_millis)::bigint, sum(memory_bytes)::bigint FROM ",
        placed_instances!(),
        " i WHERE workload_id IS NULL GROUP BY node_id"
    ))
    .fetch_all(conn)
    .await
}

pub async fn load_sched_instances(conn: &mut PgConnection) -> Result<Vec<SchedInstance>, sqlx::Error> {
    let rows: Vec<SchedInstanceRow> = sqlx::query_as(
        "SELECT id, workload_id, node_id, generation, cpu_millis, memory_bytes, state, state_generation, \
                replaced_by, retiring_since \
         FROM instances WHERE kind = 'container' AND workload_id IS NOT NULL ORDER BY id",
    )
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| SchedInstance {
            id: r.id,
            workload_id: r.workload_id,
            node_id: r.node_id,
            generation: r.generation,
            cpu_millis: r.cpu_millis,
            memory_bytes: r.memory_bytes,
            running: r.state == "running" && r.state_generation == Some(r.generation),
            replaced_by: r.replaced_by,
            retiring_since: r.retiring_since,
        })
        .collect())
}

/// Writes a plan. Returns the nodes whose desired state changed.
pub async fn apply_plan(conn: &mut PgConnection, plan: &Plan) -> Result<Vec<Uuid>, sqlx::Error> {
    if !plan.deletes.is_empty() {
        sqlx::query("DELETE FROM instances WHERE id = ANY($1)").bind(&plan.deletes).execute(&mut *conn).await?;
    }
    if !plan.unretire.is_empty() {
        sqlx::query("UPDATE instances SET replaced_by = NULL, retiring_since = NULL WHERE id = ANY($1)")
            .bind(&plan.unretire)
            .execute(&mut *conn)
            .await?;
    }
    if !plan.creates.is_empty() {
        let ids: Vec<Uuid> = plan.creates.iter().map(|c| c.id).collect();
        let workloads: Vec<Uuid> = plan.creates.iter().map(|c| c.workload_id).collect();
        let nodes: Vec<Uuid> = plan.creates.iter().map(|c| c.node_id).collect();
        sqlx::query(
            "INSERT INTO instances (id, workload_id, node_id, generation, spec, cpu_millis, memory_bytes) \
             SELECT t.id, t.workload_id, t.node_id, w.generation, w.spec, w.cpu_millis, w.memory_bytes \
             FROM UNNEST($1::uuid[], $2::uuid[], $3::uuid[]) AS t(id, workload_id, node_id) \
             JOIN system_workloads w ON w.id = t.workload_id",
        )
        .bind(&ids)
        .bind(&workloads)
        .bind(&nodes)
        .execute(&mut *conn)
        .await?;
    }
    if !plan.retire.is_empty() {
        let old: Vec<Uuid> = plan.retire.iter().map(|r| r.0).collect();
        let new: Vec<Uuid> = plan.retire.iter().map(|r| r.1).collect();
        sqlx::query(
            "UPDATE instances i SET replaced_by = t.new, retiring_since = now() \
             FROM UNNEST($1::uuid[], $2::uuid[]) AS t(old, new) WHERE i.id = t.old",
        )
        .bind(&old)
        .bind(&new)
        .execute(&mut *conn)
        .await?;
    }
    if !plan.upgrades.is_empty() {
        sqlx::query(
            "UPDATE instances i SET generation = w.generation, spec = w.spec, cpu_millis = w.cpu_millis, \
                    memory_bytes = w.memory_bytes, generation_since = now() \
             FROM system_workloads w WHERE w.id = i.workload_id AND i.id = ANY($1)",
        )
        .bind(&plan.upgrades)
        .execute(&mut *conn)
        .await?;
    }
    for (workload_id, reason) in &plan.reasons {
        sqlx::query("UPDATE system_workloads SET unschedulable_reason = $2 WHERE id = $1")
            .bind(workload_id)
            .bind(reason.as_deref())
            .execute(&mut *conn)
            .await?;
    }
    Ok(plan.touched_nodes.clone())
}
