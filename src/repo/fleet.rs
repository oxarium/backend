//! Fleet SQL: the CA, join tokens, nodes, reports, health and the desired
//! state snapshot. Generation bumps and their NOTIFY go together
//! ([`bump_generations`]): a node's long-poll wakes when its row changes.

use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::domain::{Actor, InstanceState, NodeHealth, NodeStatus, Pool};
use crate::fleet::model::{
    Capacity, DesiredInstance, DesiredOperation, Instance, JoinToken, Node, NodeCounts, PoolSummary,
};

/// LISTEN/NOTIFY channel for generation changes: payload `id:gen,id:gen…`,
/// or `*` (re-read every subscribed node).
pub const GENERATION_CHANNEL: &str = "oxarium_fleet";
/// LISTEN/NOTIFY channel that asks the scheduler for a pass.
pub const SCHEDULER_CHANNEL: &str = "oxarium_sched";
/// LISTEN/NOTIFY channel that says a DB router began to run: every replica looks which of the
/// routers its connections go through that one replaces.
pub const ROUTERS_CHANNEL: &str = "oxarium_db_routers";
/// Advisory lock keys (namespace "oxarium", purpose).
pub const IPAM_LOCK: i64 = 0x7061_6173_0001;
pub const SCHEDULER_LOCK: i64 = 0x7061_6173_0002;

// ------------------------------------------------------------------ CA

#[derive(FromRow)]
pub struct CaRow {
    pub id: Uuid,
    pub cert_pem: String,
    pub key_key_id: String,
    pub key_sealed: Vec<u8>,
}

pub async fn load_ca(db: impl PgExecutor<'_>) -> Result<Option<CaRow>, sqlx::Error> {
    sqlx::query_as("SELECT id, cert_pem, key_key_id, key_sealed FROM fleet_ca").fetch_optional(db).await
}

/// Stores the CA unless another replica stored one first.
pub async fn insert_ca(
    db: impl PgExecutor<'_>,
    id: Uuid,
    cert_pem: &str,
    key_id: &str,
    sealed: &[u8],
    pin: &str,
    not_after: OffsetDateTime,
) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "INSERT INTO fleet_ca (id, cert_pem, key_key_id, key_sealed, pin, not_after) VALUES ($1, $2, $3, $4, $5, $6) \
         ON CONFLICT (singleton) DO NOTHING",
    )
    .bind(id)
    .bind(cert_pem)
    .bind(key_id)
    .bind(sealed)
    .bind(pin)
    .bind(not_after)
    .execute(db)
    .await?;
    Ok(done.rows_affected() == 1)
}

// ------------------------------------------------------------------ join tokens

#[derive(FromRow)]
struct JoinTokenRow {
    id: Uuid,
    #[sqlx(try_from = "String")]
    pool: Pool,
    expires_at: OffsetDateTime,
    created_by_type: String,
    created_by_id: Option<Uuid>,
    created_by_name: String,
    created_at: OffsetDateTime,
}

impl From<JoinTokenRow> for JoinToken {
    fn from(r: JoinTokenRow) -> Self {
        JoinToken {
            id: r.id,
            pool: r.pool,
            expires_at: r.expires_at,
            created_by: Actor::from_columns(&r.created_by_type, r.created_by_id, r.created_by_name),
            created_at: r.created_at,
        }
    }
}

pub async fn insert_join_token(
    db: impl PgExecutor<'_>,
    id: Uuid,
    secret_hash: &[u8; 32],
    pool: Pool,
    expires_in_minutes: i32,
    by: &Actor,
) -> Result<JoinToken, sqlx::Error> {
    let row: JoinTokenRow = sqlx::query_as(
        "INSERT INTO join_tokens (id, secret_hash, pool, expires_at, created_by_type, created_by_id, created_by_name) \
         VALUES ($1, $2, $3, now() + make_interval(mins => $4), $5, $6, $7) \
         RETURNING id, pool, expires_at, created_by_type, created_by_id, created_by_name, created_at",
    )
    .bind(id)
    .bind(&secret_hash[..])
    .bind(pool.as_str())
    .bind(expires_in_minutes)
    .bind(by.kind.as_str())
    .bind(by.id)
    .bind(&by.name)
    .fetch_one(db)
    .await?;
    Ok(row.into())
}

pub async fn list_open_join_tokens(db: impl PgExecutor<'_>) -> Result<Vec<JoinToken>, sqlx::Error> {
    let rows: Vec<JoinTokenRow> = sqlx::query_as(
        "SELECT id, pool, expires_at, created_by_type, created_by_id, created_by_name, created_at FROM join_tokens \
         WHERE used_at IS NULL AND revoked_at IS NULL AND expires_at > now() ORDER BY created_at DESC, id DESC",
    )
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().map(JoinToken::from).collect())
}

/// Revokes an open token; `None` if unknown, used, expired or revoked.
pub async fn revoke_join_token(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<JoinToken>, sqlx::Error> {
    let row: Option<JoinTokenRow> = sqlx::query_as(
        "UPDATE join_tokens SET revoked_at = now() \
         WHERE id = $1 AND used_at IS NULL AND revoked_at IS NULL AND expires_at > now() \
         RETURNING id, pool, expires_at, created_by_type, created_by_id, created_by_name, created_at",
    )
    .bind(id)
    .fetch_optional(db)
    .await?;
    Ok(row.map(JoinToken::from))
}

#[derive(FromRow)]
pub struct LockedJoinToken {
    pub secret_hash: Vec<u8>,
    #[sqlx(try_from = "String")]
    pub pool: Pool,
    /// Unused, unrevoked and unexpired.
    pub usable: bool,
}

pub async fn lock_join_token(conn: &mut PgConnection, id: Uuid) -> Result<Option<LockedJoinToken>, sqlx::Error> {
    sqlx::query_as(
        "SELECT secret_hash, pool, (used_at IS NULL AND revoked_at IS NULL AND expires_at > now()) AS usable \
         FROM join_tokens WHERE id = $1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(conn)
    .await
}

pub async fn mark_join_token_used(conn: &mut PgConnection, id: Uuid, node_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE join_tokens SET used_at = now(), used_by_node = $2 WHERE id = $1")
        .bind(id)
        .bind(node_id)
        .execute(conn)
        .await
        .map(|_| ())
}

// ------------------------------------------------------------------ nodes

/// Next free IPAM index (1-based; never reused while records exist), under
/// a transaction-scoped advisory lock. `None` when the address plan is full.
pub async fn allocate_ipam_index(conn: &mut PgConnection, capacity: u32) -> Result<Option<i32>, sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)").bind(IPAM_LOCK).execute(&mut *conn).await?;
    let capacity = i32::try_from(capacity).unwrap_or(i32::MAX);
    let next: i32 =
        sqlx::query_scalar("SELECT COALESCE(max(ipam_index), 0) + 1 FROM nodes").fetch_one(&mut *conn).await?;
    if next <= capacity {
        return Ok(Some(next));
    }
    sqlx::query_scalar(
        "SELECT n FROM generate_series(1, $1) AS n WHERE NOT EXISTS (SELECT 1 FROM nodes WHERE ipam_index = n) \
         ORDER BY n LIMIT 1",
    )
    .bind(capacity)
    .fetch_optional(conn)
    .await
}

/// What a server has, as its agent says it.
#[derive(Clone, Copy, Debug, Default)]
pub struct Has {
    pub capacity: Capacity,
    /// What all containers together may hold there. None: the agent holds them to nothing together.
    pub workload_memory_bytes: Option<i64>,
}

pub struct NewNode<'a> {
    pub id: Uuid,
    pub hostname: &'a str,
    pub pool: Pool,
    pub labels: &'a Value,
    pub has: Has,
    pub advertise_address: &'a str,
    pub wg_public_key: &'a str,
    pub wg_listen_port: i32,
    pub ipam_index: i32,
    pub overlay_address: &'a str,
    pub instance_subnet: &'a str,
    pub agent_version: &'a str,
    pub os: &'a str,
    pub arch: &'a str,
    pub join_token_id: Uuid,
}

pub async fn insert_node(conn: &mut PgConnection, n: &NewNode<'_>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO nodes (id, hostname, pool, labels, cpu_millis, memory_bytes, disk_bytes, advertise_address, \
                            wg_public_key, wg_listen_port, ipam_index, overlay_address, instance_subnet, \
                            agent_version, os, arch, join_token_id, workload_memory_bytes) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)",
    )
    .bind(n.id)
    .bind(n.hostname)
    .bind(n.pool.as_str())
    .bind(n.labels)
    .bind(n.has.capacity.cpu_millis)
    .bind(n.has.capacity.memory_bytes)
    .bind(n.has.capacity.disk_bytes)
    .bind(n.advertise_address)
    .bind(n.wg_public_key)
    .bind(n.wg_listen_port)
    .bind(n.ipam_index)
    .bind(n.overlay_address)
    .bind(n.instance_subnet)
    .bind(n.agent_version)
    .bind(n.os)
    .bind(n.arch)
    .bind(n.join_token_id)
    .bind(n.has.workload_memory_bytes)
    .execute(conn)
    .await
    .map(|_| ())
}

/// Marks the peer set changed (join, removal); the scheduler propagates it.
/// Run in its own short transaction after the change committed
/// ([`crate::fleet::peers_changed`]).
pub async fn bump_peers_version(conn: &mut PgConnection) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE fleet_state SET peers_version = peers_version + 1").execute(&mut *conn).await?;
    notify_scheduler(conn).await
}

pub async fn notify_scheduler(conn: &mut PgConnection) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_notify($1, '')").bind(SCHEDULER_CHANNEL).execute(conn).await.map(|_| ())
}

pub async fn notify_routers(conn: &mut PgConnection) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_notify($1, '')").bind(ROUTERS_CHANNEL).execute(conn).await.map(|_| ())
}

/// Lock order of the fleet tables: workload rows, then node rows in id order,
/// then instance and operation rows. A report locks its node row first (it
/// updates `last_report_at`) and then its instances, so any transaction that
/// writes instance or operation rows must hold their nodes' locks before it
/// touches them, or the two deadlock. `FOR NO KEY UPDATE` is the lock an
/// `UPDATE` of non-key columns takes, so it does not block foreign-key checks.
/// Nodes whose agent reports another version than their database specs were last built for
/// (`specs_built_for`, [`crate::db::controller::respec_learned`]).
pub async fn specs_out_of_date(db: impl PgExecutor<'_>, limit: i64) -> Result<Vec<(Uuid, String)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, agent_version FROM nodes \
          WHERE status <> 'removed' AND agent_version IS NOT NULL AND specs_built_for IS DISTINCT FROM agent_version \
          ORDER BY id LIMIT $1",
    )
    .bind(limit)
    .fetch_all(db)
    .await
}

/// Records that the node's database specs were built for `version`; nothing when the node has
/// reported yet another version since.
pub async fn set_specs_built_for(db: impl PgExecutor<'_>, id: Uuid, version: &str) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE nodes SET specs_built_for = $2 WHERE id = $1 AND agent_version = $2")
        .bind(id)
        .bind(version)
        .execute(db)
        .await
        .map(|_| ())
}

/// The agent versions of nodes (a node that never reported one is missing).
pub async fn agent_versions(
    db: impl PgExecutor<'_>,
    ids: &[Uuid],
) -> Result<std::collections::HashMap<Uuid, String>, sqlx::Error> {
    let rows: Vec<(Uuid, String)> =
        sqlx::query_as("SELECT id, agent_version FROM nodes WHERE id = ANY($1) AND agent_version IS NOT NULL")
            .bind(ids)
            .fetch_all(db)
            .await?;
    Ok(rows.into_iter().collect())
}

pub async fn lock_nodes(conn: &mut PgConnection, ids: &[Uuid]) -> Result<(), sqlx::Error> {
    if ids.is_empty() {
        return Ok(());
    }
    sqlx::query("SELECT id FROM nodes WHERE id = ANY($1) ORDER BY id FOR NO KEY UPDATE")
        .bind(ids)
        .execute(conn)
        .await
        .map(|_| ())
}

/// [`lock_nodes`] for every node that is not removed.
pub async fn lock_all_nodes(conn: &mut PgConnection) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT id FROM nodes WHERE status <> 'removed' ORDER BY id FOR NO KEY UPDATE")
        .execute(conn)
        .await
        .map(|_| ())
}

/// Bumps the generation of each node (skipping removed ones unless
/// `include_removed`) and queues the NOTIFY; returns the new generations.
pub async fn bump_generations(
    conn: &mut PgConnection,
    node_ids: &[Uuid],
    include_removed: bool,
) -> Result<Vec<(Uuid, i64)>, sqlx::Error> {
    if node_ids.is_empty() {
        return Ok(Vec::new());
    }
    let rows: Vec<(Uuid, i64)> = sqlx::query_as(
        "UPDATE nodes SET generation = generation + 1, updated_at = now() \
         WHERE id = ANY($1) AND ($2 OR status <> 'removed') RETURNING id, generation",
    )
    .bind(node_ids)
    .bind(include_removed)
    .fetch_all(&mut *conn)
    .await?;
    notify_generations(conn, &rows).await?;
    Ok(rows)
}

/// NOTIFY payloads stay well below the 8000-byte limit.
pub async fn notify_generations(conn: &mut PgConnection, generations: &[(Uuid, i64)]) -> Result<(), sqlx::Error> {
    for chunk in generations.chunks(150) {
        let payload: Vec<String> = chunk.iter().map(|(id, generation)| format!("{id}:{generation}")).collect();
        sqlx::query("SELECT pg_notify($1, $2)")
            .bind(GENERATION_CHANNEL)
            .bind(payload.join(","))
            .execute(&mut *conn)
            .await?;
    }
    Ok(())
}

pub async fn notify_everyone(conn: &mut PgConnection) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_notify($1, '*')").bind(GENERATION_CHANNEL).execute(conn).await.map(|_| ())
}

/// What the mTLS gate needs about a node.
pub async fn node_status(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<NodeStatus>, sqlx::Error> {
    let status: Option<String> =
        sqlx::query_scalar("SELECT status FROM nodes WHERE id = $1").bind(id).fetch_optional(db).await?;
    Ok(status.and_then(|s| NodeStatus::parse(&s)))
}

pub async fn generation(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<(i64, NodeStatus)>, sqlx::Error> {
    let row: Option<(i64, String)> =
        sqlx::query_as("SELECT generation, status FROM nodes WHERE id = $1").bind(id).fetch_optional(db).await?;
    Ok(row.and_then(|(generation, status)| NodeStatus::parse(&status).map(|s| (generation, s))))
}

pub async fn generations(db: impl PgExecutor<'_>, ids: &[Uuid]) -> Result<Vec<(Uuid, i64)>, sqlx::Error> {
    sqlx::query_as("SELECT id, generation FROM nodes WHERE id = ANY($1)").bind(ids).fetch_all(db).await
}

#[derive(FromRow)]
struct NodeRow {
    id: Uuid,
    hostname: String,
    #[sqlx(try_from = "String")]
    pool: Pool,
    #[sqlx(try_from = "String")]
    status: NodeStatus,
    #[sqlx(try_from = "String")]
    health: NodeHealth,
    labels: Value,
    cpu_millis: i64,
    memory_bytes: i64,
    disk_bytes: i64,
    advertise_address: String,
    overlay_address: String,
    instance_subnet: String,
    agent_version: Option<String>,
    arch: Option<String>,
    usage: Option<Value>,
    disk_high: bool,
    last_report_at: Option<OffsetDateTime>,
    joined_at: OffsetDateTime,
    instances_count: i64,
    allocated_cpu: i64,
    allocated_memory: i64,
}

impl From<NodeRow> for Node {
    fn from(r: NodeRow) -> Self {
        Node {
            id: r.id,
            hostname: r.hostname,
            pool: r.pool,
            drained: r.status == NodeStatus::Draining && r.instances_count == 0,
            status: r.status,
            health: r.health,
            labels: r.labels,
            capacity: Capacity { cpu_millis: r.cpu_millis, memory_bytes: r.memory_bytes, disk_bytes: r.disk_bytes },
            allocated: Capacity { cpu_millis: r.allocated_cpu, memory_bytes: r.allocated_memory, disk_bytes: 0 },
            usage: r.usage,
            disk_high: r.disk_high,
            advertise_address: Some(r.advertise_address),
            overlay_address: r.overlay_address,
            instance_subnet: r.instance_subnet,
            agent_version: r.agent_version,
            arch: r.arch,
            instances_count: r.instances_count,
            last_report_at: r.last_report_at,
            joined_at: r.joined_at,
        }
    }
}

macro_rules! node_select {
    () => {
        concat!(
        "SELECT n.id, n.hostname, n.pool, n.status, n.health, n.labels, n.cpu_millis, n.memory_bytes, n.disk_bytes, \
                n.advertise_address, n.overlay_address, n.instance_subnet, n.agent_version, n.arch, n.usage, \
                n.disk_high, n.last_report_at, n.joined_at, \
                COALESCE(a.count, 0) AS instances_count, COALESCE(a.cpu, 0) AS allocated_cpu, \
                COALESCE(a.mem, 0) AS allocated_memory \
         FROM nodes n \
         LEFT JOIN LATERAL (SELECT count(*) AS count, sum(i.cpu_millis)::bigint AS cpu, \
                                   sum(i.memory_bytes)::bigint AS mem \
                            FROM ",
        placed_instances!(),
        " i WHERE i.node_id = n.id) a ON true "
        )
    };
}

pub async fn get_node(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<Node>, sqlx::Error> {
    let row: Option<NodeRow> =
        sqlx::query_as(concat!(node_select!(), "WHERE n.id = $1")).bind(id).fetch_optional(db).await?;
    Ok(row.map(Node::from))
}

pub struct NodeFilter {
    pub pool: Option<Pool>,
    pub health: Option<NodeHealth>,
    pub include_removed: bool,
}

pub async fn list_nodes(db: impl PgExecutor<'_>, f: &NodeFilter) -> Result<Vec<Node>, sqlx::Error> {
    let rows: Vec<NodeRow> = sqlx::query_as(concat!(
        node_select!(),
        "WHERE ($1::text IS NULL OR n.pool = $1) AND ($2::text IS NULL OR n.health = $2) \
           AND ($3 OR n.status <> 'removed') \
         ORDER BY n.pool, n.hostname, n.id"
    ))
    .bind(f.pool.map(Pool::as_str))
    .bind(f.health.map(NodeHealth::as_str))
    .bind(f.include_removed)
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().map(Node::from).collect())
}

#[derive(FromRow)]
pub struct LockedNode {
    pub id: Uuid,
    pub hostname: String,
    #[sqlx(try_from = "String")]
    pub status: NodeStatus,
    #[sqlx(try_from = "String")]
    pub health: NodeHealth,
    pub instances: i64,
}

pub async fn lock_node(conn: &mut PgConnection, id: Uuid) -> Result<Option<LockedNode>, sqlx::Error> {
    sqlx::query_as(
        "SELECT n.id, n.hostname, n.status, n.health, \
                (SELECT count(*) FROM instances i WHERE i.node_id = n.id) AS instances \
         FROM nodes n WHERE n.id = $1 FOR UPDATE OF n",
    )
    .bind(id)
    .fetch_optional(conn)
    .await
}

pub async fn set_status(conn: &mut PgConnection, id: Uuid, status: NodeStatus) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE nodes SET status = $2, updated_at = now(), \
                removed_at = CASE WHEN $2 = 'removed' THEN now() ELSE removed_at END WHERE id = $1",
    )
    .bind(id)
    .bind(status.as_str())
    .execute(conn)
    .await
    .map(|_| ())
}

/// Instances on a node are deleted when it is removed; pending operations fail.
pub async fn evict_node(conn: &mut PgConnection, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM instances WHERE node_id = $1").bind(id).execute(&mut *conn).await?;
    // Volumes left on the node go with it.
    sqlx::query("DELETE FROM volumes WHERE node_id = $1").bind(id).execute(&mut *conn).await?;
    crate::repo::apps::forget_node(&mut *conn, id).await?;
    sqlx::query(
        "UPDATE operations SET state = 'failed', message = 'node removed', updated_at = now(), completed_at = now() \
         WHERE node_id = $1 AND state IN ('pending', 'running')",
    )
    .bind(id)
    .execute(conn)
    .await
    .map(|_| ())
}

// ------------------------------------------------------------------ reports and health

pub struct ReportUpdate<'a> {
    pub observed_generation: i64,
    pub agent_version: &'a str,
    /// None: its agent says it only when it joins.
    pub has: Option<Has>,
    pub usage: &'a Value,
    pub wireguard: Option<&'a Value>,
    /// Why it can have no sandbox though its agent knows them.
    pub cannot_sandbox: Option<&'a str>,
}

pub struct ReportOutcome {
    pub old_status: NodeStatus,
    pub old_health: NodeHealth,
    pub hostname: String,
    /// `disk_high` before and after (blog #10).
    pub disk_high: (bool, bool),
    /// What the server had before, and what it has now.
    pub cpu_millis: (i64, i64),
    pub memory_bytes: (i64, i64),
    /// Of its memory, what it has for instances.
    pub placeable_memory_bytes: (i64, i64),
}

#[derive(FromRow)]
struct ReportedRow {
    old_status: String,
    old_health: String,
    hostname: String,
    was_high: bool,
    is_high: bool,
    old_cpu: i64,
    new_cpu: i64,
    old_memory: i64,
    new_memory: i64,
    old_placeable: i64,
    new_placeable: i64,
}

/// A node's disk use from its `usage` (blog #10): at it, no new database.
pub const DISK_FULL: f64 = 0.80;
/// `disk_high` from here (until under [`DISK_FULL`]).
pub const DISK_HIGH: f64 = 0.85;

/// The share of the node's volume path in use, when it reported one.
pub fn disk_ratio(usage: &Value) -> Option<f64> {
    let used = usage.get("disk_bytes_used")?.as_f64()?;
    let total = used + usage.get("disk_bytes_available")?.as_f64()?;
    (total > 0.0).then(|| used / total)
}

/// Records the heartbeat: the node becomes `healthy`, a `joining` node
/// becomes `ready`. `None` if the node is unknown or removed.
///
/// What it has now is what it is taken for from here on. Its memory only follows when it has got more, or less by more
/// than a sixteenth: another kernel shows some MiB less of the same. What its containers may hold together is always what
/// the agent says now, for that is what it holds them to; one that says nothing of it holds them to nothing.
pub async fn record_report(
    conn: &mut PgConnection,
    node_id: Uuid,
    r: &ReportUpdate<'_>,
) -> Result<Option<ReportOutcome>, sqlx::Error> {
    let row: Option<ReportedRow> = sqlx::query_as(
        "UPDATE nodes SET last_report_at = now(), observed_generation = $2, agent_version = $3, usage = $4, \
                wireguard = COALESCE($5, wireguard), health = 'healthy', \
                status = CASE WHEN status = 'joining' THEN 'ready' ELSE status END, \
                disk_high = CASE WHEN $6::float8 IS NULL THEN disk_high WHEN $6 >= $7 THEN true \
                                 WHEN $6 < $8 THEN false ELSE disk_high END, \
                cpu_millis = COALESCE($9, cpu_millis), \
                memory_bytes = CASE WHEN $10 > memory_bytes OR $10 < memory_bytes - memory_bytes / 16 THEN $10 \
                                    ELSE memory_bytes END, \
                disk_bytes = COALESCE($11, disk_bytes), \
                most_cpu_millis = greatest(most_cpu_millis, cpu_millis, $9), \
                most_memory_bytes = greatest(most_memory_bytes, memory_bytes, $10), \
                workload_memory_bytes = $12, cannot_sandbox = $13 \
         WHERE id = $1 AND status <> 'removed' \
         RETURNING old.status AS old_status, old.health AS old_health, hostname, old.disk_high AS was_high, \
                   new.disk_high AS is_high, old.cpu_millis AS old_cpu, new.cpu_millis AS new_cpu, \
                   old.memory_bytes AS old_memory, new.memory_bytes AS new_memory, \
                   old.placeable_memory_bytes AS old_placeable, new.placeable_memory_bytes AS new_placeable",
    )
    .bind(node_id)
    .bind(r.observed_generation)
    .bind(r.agent_version)
    .bind(r.usage)
    .bind(r.wireguard)
    .bind(disk_ratio(r.usage))
    .bind(DISK_HIGH)
    .bind(DISK_FULL)
    .bind(r.has.map(|has| has.capacity.cpu_millis))
    .bind(r.has.map(|has| has.capacity.memory_bytes))
    .bind(r.has.map(|has| has.capacity.disk_bytes))
    .bind(r.has.and_then(|has| has.workload_memory_bytes))
    .bind(r.cannot_sandbox)
    .fetch_optional(conn)
    .await?;
    Ok(row.and_then(|row| {
        Some(ReportOutcome {
            old_status: NodeStatus::parse(&row.old_status)?,
            old_health: NodeHealth::parse(&row.old_health)?,
            hostname: row.hostname,
            disk_high: (row.was_high, row.is_high),
            cpu_millis: (row.old_cpu, row.new_cpu),
            memory_bytes: (row.old_memory, row.new_memory),
            placeable_memory_bytes: (row.old_placeable, row.new_placeable),
        })
    }))
}

pub struct HealthChange {
    pub id: Uuid,
    pub hostname: String,
    pub old: NodeHealth,
    pub new: NodeHealth,
}

/// Re-derives every node's health from its last report (healthy < 20 s,
/// suspect < 60 s, down after; unknown if it never reported). `None`: a
/// silent node stays `suspect` (one already `down` stays down): the guards
/// of [`crate::fleet::health`]. `Some`: when they allowed it, by this
/// database's clock ([`silence`]). Ten seconds later that is worth nothing:
/// everything may have stood still in between. Rows are only
/// touched when the value changes, so concurrent runs on several replicas
/// each see a transition once. The rows to change are locked in id order
/// first (the fleet lock order), so the sweep cannot deadlock with a
/// scheduler pass or another replica's sweep.
pub async fn refresh_health(
    db: impl PgExecutor<'_>,
    down_allowed: Option<OffsetDateTime>,
) -> Result<Vec<HealthChange>, sqlx::Error> {
    let rows: Vec<(Uuid, String, String, String)> = sqlx::query_as(
        "WITH derived AS ( \
             SELECT id, CASE WHEN last_report_at IS NULL THEN 'unknown' \
                             WHEN last_report_at > now() - interval '20 seconds' THEN 'healthy' \
                             WHEN last_report_at > now() - interval '60 seconds' THEN 'suspect' \
                             WHEN now() < $1::timestamptz + interval '10 seconds' OR health = 'down' THEN 'down' \
                             ELSE 'suspect' END AS health \
             FROM nodes WHERE status <> 'removed'), \
         locked AS ( \
             SELECT n.id, d.health FROM nodes n JOIN derived d ON d.id = n.id WHERE n.health <> d.health \
             ORDER BY n.id FOR NO KEY UPDATE OF n) \
         UPDATE nodes n SET health = l.health, updated_at = now() \
         FROM locked l WHERE n.id = l.id AND n.health <> l.health \
         RETURNING n.id, n.hostname, old.health, new.health",
    )
    .bind(down_allowed)
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|(id, hostname, old, new)| {
            Some(HealthChange { id, hostname, old: NodeHealth::parse(&old)?, new: NodeHealth::parse(&new)? })
        })
        .collect())
}

/// Nodes that are not removed and have reported, how many of them have been
/// silent for 60 s or more without being `down` yet, and the time of that.
pub async fn silence(db: impl PgExecutor<'_>) -> Result<(i64, i64, OffsetDateTime), sqlx::Error> {
    sqlx::query_as(
        "SELECT count(*) FILTER (WHERE last_report_at IS NOT NULL), \
                count(*) FILTER (WHERE health <> 'down' AND last_report_at <= now() - interval '60 seconds'), now() \
         FROM nodes WHERE status <> 'removed'",
    )
    .fetch_one(db)
    .await
}

// ------------------------------------------------------------------ desired state snapshot

#[derive(FromRow)]
pub struct SnapshotNode {
    pub hostname: String,
    pub generation: i64,
    #[sqlx(try_from = "String")]
    pub pool: Pool,
    #[sqlx(try_from = "String")]
    pub status: NodeStatus,
    pub labels: Value,
    pub overlay_address: String,
    pub instance_subnet: String,
    pub wg_listen_port: i32,
    pub peers_version: i64,
    pub agent_version: Option<String>,
    /// What the node has, and what it has for instances.
    pub memory_bytes: i64,
    pub placeable_memory_bytes: i64,
    pub cannot_sandbox: Option<String>,
}

pub async fn snapshot_node(conn: &mut PgConnection, id: Uuid) -> Result<Option<SnapshotNode>, sqlx::Error> {
    sqlx::query_as(
        "SELECT n.hostname, n.generation, n.pool, n.status, n.labels, n.overlay_address, n.instance_subnet, \
                n.wg_listen_port, s.peers_version, n.agent_version, n.memory_bytes, n.placeable_memory_bytes, \
                n.cannot_sandbox \
         FROM nodes n CROSS JOIN fleet_state s WHERE n.id = $1",
    )
    .bind(id)
    .fetch_optional(conn)
    .await
}

#[derive(FromRow)]
struct DesiredInstanceRow {
    id: Uuid,
    workload_id: Option<Uuid>,
    generation: i64,
    kind: String,
    desired_state: String,
    spec: Value,
    one_off: bool,
}

/// The node's instances as stored (postgres specs still lack their secrets,
/// see `fleet::agent::snapshot`).
pub async fn snapshot_instances(conn: &mut PgConnection, node_id: Uuid) -> Result<Vec<DesiredInstance>, sqlx::Error> {
    let rows: Vec<DesiredInstanceRow> = sqlx::query_as(
        "SELECT id, workload_id, generation, kind, desired_state, spec, one_off FROM instances WHERE node_id = $1 \
         ORDER BY id",
    )
    .bind(node_id)
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| DesiredInstance {
            id: r.id,
            workload_id: r.workload_id,
            generation: r.generation,
            kind: r.kind,
            desired_state: r.desired_state,
            spec: r.spec,
            one_off: r.one_off,
        })
        .collect())
}

pub async fn snapshot_operations(conn: &mut PgConnection, node_id: Uuid) -> Result<Vec<DesiredOperation>, sqlx::Error> {
    let rows: Vec<(Uuid, String, Value, OffsetDateTime)> = sqlx::query_as(
        "SELECT id, kind, params, deadline FROM operations \
         WHERE node_id = $1 AND state IN ('pending', 'running') ORDER BY id",
    )
    .bind(node_id)
    .fetch_all(conn)
    .await?;
    Ok(rows.into_iter().map(|(id, kind, params, deadline)| DesiredOperation { id, kind, params, deadline }).collect())
}

#[derive(FromRow)]
pub struct PeerRow {
    pub id: Uuid,
    pub wg_public_key: String,
    pub advertise_address: String,
    pub wg_listen_port: i32,
    pub overlay_address: String,
    pub instance_subnet: String,
}

/// The overlay addresses of all nodes but removed ones, the first node's first.
pub async fn overlay_addresses(db: impl PgExecutor<'_>) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT overlay_address FROM nodes WHERE status <> 'removed' ORDER BY ipam_index")
        .fetch_all(db)
        .await
}

/// Every node that is part of the mesh (all but removed), with the version
/// of the peer set read in the same statement.
pub async fn peers(conn: &mut PgConnection) -> Result<(i64, Vec<PeerRow>), sqlx::Error> {
    let version: i64 = sqlx::query_scalar("SELECT peers_version FROM fleet_state").fetch_one(&mut *conn).await?;
    let rows = sqlx::query_as(
        "SELECT id, wg_public_key, advertise_address, wg_listen_port, overlay_address, instance_subnet \
         FROM nodes WHERE status <> 'removed' ORDER BY id",
    )
    .fetch_all(conn)
    .await?;
    Ok((version, rows))
}

// ------------------------------------------------------------------ instances as reported

pub struct InstanceReportRow {
    pub id: Uuid,
    pub generation: i64,
    pub state: &'static str,
    pub message: Option<String>,
    pub restarts: i32,
    pub started_at: Option<OffsetDateTime>,
    pub healthy: Option<bool>,
    pub address: Option<String>,
    /// App instances: what `instances.app` keeps of the `app` block.
    pub app: Option<Value>,
}

/// Stores reported states for the node's own instances (others are
/// ignored). Returns whether any reported-running instance is the
/// replacement of a retiring one (the scheduler can finish that move).
/// What a batch of instance reports changed.
#[derive(Debug, Default, Clone, Copy)]
pub struct InstanceReportOutcome {
    /// A replacement instance became ready (the old one can go).
    pub moved: bool,
    /// A postgres instance changed state (the database controller acts).
    pub postgres_changed: bool,
    /// A serving postgres instance changed address, or fell asleep or woke
    /// (routes change: a router wakes a `sleeping` database before trying it).
    pub routes_changed: bool,
    /// An app instance changed state, health or address, began or ceased to run (in a crash loop it is `failed` before
    /// and after), or ended for another reason than the last time: its environment was queued for the deployment
    /// controller and HTTP routes may change.
    pub apps_changed: bool,
    /// A DB router began to run: the one before it ends within seconds.
    pub router_runs: bool,
}

pub async fn record_instance_reports(
    conn: &mut PgConnection,
    node_id: Uuid,
    reports: &[InstanceReportRow],
) -> Result<InstanceReportOutcome, sqlx::Error> {
    if reports.is_empty() {
        return Ok(InstanceReportOutcome::default());
    }
    let ids: Vec<Uuid> = reports.iter().map(|r| r.id).collect();
    let generations: Vec<i64> = reports.iter().map(|r| r.generation).collect();
    let states: Vec<&str> = reports.iter().map(|r| r.state).collect();
    let messages: Vec<Option<&str>> = reports.iter().map(|r| r.message.as_deref()).collect();
    let restarts: Vec<i32> = reports.iter().map(|r| r.restarts).collect();
    let started: Vec<Option<OffsetDateTime>> = reports.iter().map(|r| r.started_at).collect();
    let healthy: Vec<Option<bool>> = reports.iter().map(|r| r.healthy).collect();
    let addresses: Vec<Option<&str>> = reports.iter().map(|r| r.address.as_deref()).collect();
    let apps: Vec<Option<&Value>> = reports.iter().map(|r| r.app.as_ref()).collect();
    // `q`: the one place a transaction writes the attention queue (0005):
    // the report holds its node's lock only, and the queue row is the last
    // thing it takes.
    let changed: (bool, bool, bool, bool, bool) = sqlx::query_as(
        "WITH r AS (SELECT * FROM UNNEST($2::uuid[], $3::bigint[], $4::text[], $5::text[], $6::int[], \
                                         $7::timestamptz[], $8::bool[], $9::text[], $10::jsonb[]) \
                    AS t(id, generation, state, message, restarts, started_at, healthy, address, app)), \
              u AS (UPDATE instances i SET state = r.state, state_generation = r.generation, message = r.message, \
                           restarts = r.restarts, started_at = r.started_at, healthy = r.healthy, \
                           address = r.address, reported_at = now(), \
                           app = CASE WHEN i.service_id IS NULL OR r.app IS NULL THEN i.app \
                                      WHEN i.app ? 'run_in_progress' AND NOT r.app ? 'run_in_progress' \
                                      THEN r.app || jsonb_build_object('run_in_progress', i.app->'run_in_progress') \
                                      ELSE r.app END \
                    FROM r WHERE i.id = r.id AND i.node_id = $1 \
                    RETURNING i.id, i.kind, i.workload_id, new.state, new.state_generation, i.generation, \
                              old.state AS old_state, old.state_generation AS old_generation, \
                              old.address AS old_address, new.address, i.environment_id, \
                              old.healthy AS old_healthy, new.healthy, \
                              (new.started_at IS NULL) <> (old.started_at IS NULL) AS runs_or_not, \
                              new.app->>'last_exit' IS DISTINCT FROM old.app->>'last_exit' AS ended_otherwise), \
              a AS (SELECT DISTINCT environment_id FROM u \
                    WHERE environment_id IS NOT NULL \
                      AND (state <> old_state OR state_generation IS DISTINCT FROM old_generation \
                           OR healthy IS DISTINCT FROM old_healthy OR address IS DISTINCT FROM old_address \
                           OR runs_or_not OR ended_otherwise)), \
              q AS (INSERT INTO compute_attention (environment_id) SELECT environment_id FROM a \
                    ON CONFLICT (environment_id) DO UPDATE SET due_at = LEAST(compute_attention.due_at, EXCLUDED.due_at)), \
              w AS (INSERT INTO database_events (database_id, kind, detail) \
                    SELECT d.id, e.kind, e.detail FROM u JOIN databases d ON d.instance_id = u.id, \
                           LATERAL (VALUES ('state', jsonb_build_object('state', u.state)), \
                                           ('wake', '{}'::jsonb)) AS e(kind, detail) \
                    WHERE u.kind = 'postgres' AND u.state <> u.old_state \
                      AND (e.kind = 'state' OR (u.old_state = 'sleeping' AND u.state = 'running'))) \
         SELECT EXISTS (SELECT 1 FROM u JOIN instances prev ON prev.replaced_by = u.id \
                        WHERE u.state = 'running' AND u.state_generation = u.generation), \
                EXISTS (SELECT 1 FROM u WHERE u.kind = 'postgres' AND (u.state <> u.old_state \
                        OR u.state_generation IS DISTINCT FROM u.old_generation)), \
                EXISTS (SELECT 1 FROM u JOIN databases d ON d.instance_id = u.id \
                        WHERE u.address IS DISTINCT FROM u.old_address \
                           OR (u.state = 'sleeping') <> (u.old_state = 'sleeping')) \
                  OR EXISTS (SELECT 1 FROM u JOIN app_databases ad ON ad.environment_id = u.environment_id \
                             WHERE ad.locked_at IS NULL AND u.address <> COALESCE(u.old_address, '')), \
                EXISTS (SELECT 1 FROM a), \
                EXISTS (SELECT 1 FROM u JOIN system_workloads sw ON sw.id = u.workload_id \
                        WHERE sw.spec->>'identity' = 'db-router' AND u.state = 'running' \
                          AND (u.old_state <> 'running' OR u.state_generation IS DISTINCT FROM u.old_generation))",
    )
    .bind(node_id)
    .bind(&ids)
    .bind(&generations)
    .bind(&states)
    .bind(&messages)
    .bind(&restarts)
    .bind(&started)
    .bind(&healthy)
    .bind(&addresses)
    .bind(&apps)
    .fetch_one(conn)
    .await?;
    let (moved, postgres_changed, routes_changed, apps_changed, router_runs) = changed;
    Ok(InstanceReportOutcome { moved, postgres_changed, routes_changed, apps_changed, router_runs })
}

/// What these operations of a node are: `(id, kind)`.
pub async fn operation_kinds(
    db: impl PgExecutor<'_>,
    node_id: Uuid,
    ids: &[Uuid],
) -> Result<Vec<(Uuid, String)>, sqlx::Error> {
    sqlx::query_as("SELECT id, kind FROM operations WHERE node_id = $1 AND id = ANY($2)")
        .bind(node_id)
        .bind(ids)
        .fetch_all(db)
        .await
}

/// Applies operation results for the node's own operations; final states
/// are immutable. Returns how many operations reached a final state.
pub async fn record_operation_reports(
    conn: &mut PgConnection,
    node_id: Uuid,
    reports: &[(Uuid, &'static str, Option<String>, Option<Value>)],
) -> Result<u64, sqlx::Error> {
    if reports.is_empty() {
        return Ok(0);
    }
    let ids: Vec<Uuid> = reports.iter().map(|r| r.0).collect();
    let states: Vec<&str> = reports.iter().map(|r| r.1).collect();
    let messages: Vec<Option<&str>> = reports.iter().map(|r| r.2.as_deref()).collect();
    let results: Vec<Option<Value>> = reports.iter().map(|r| r.3.clone()).collect();
    let finished: i64 = sqlx::query_scalar(
        "WITH r AS (SELECT * FROM UNNEST($2::uuid[], $3::text[], $4::text[], $5::jsonb[]) \
                    AS t(id, state, message, result)), \
              u AS (UPDATE operations o SET state = r.state, message = r.message, result = r.result, \
                           updated_at = now(), \
                           completed_at = CASE WHEN r.state IN ('succeeded', 'failed') THEN now() END \
                    FROM r WHERE o.id = r.id AND o.node_id = $1 AND o.state IN ('pending', 'running') \
                      AND NOT (o.state = 'running' AND r.state = 'running') \
                    RETURNING o.state) \
         SELECT count(*) FROM u WHERE state IN ('succeeded', 'failed')",
    )
    .bind(node_id)
    .bind(&ids)
    .bind(&states)
    .bind(&messages)
    .bind(&results)
    .fetch_one(conn)
    .await?;
    Ok(u64::try_from(finished).unwrap_or(0))
}

// ------------------------------------------------------------------ admin views of instances

#[derive(FromRow)]
struct InstanceRow {
    id: Uuid,
    kind: String,
    workload_id: Option<Uuid>,
    workload_name: String,
    database_id: Option<Uuid>,
    node_id: Uuid,
    node_hostname: String,
    generation: i64,
    state: String,
    node_health: String,
    healthy: Option<bool>,
    address: Option<String>,
    restarts: i32,
    started_at: Option<OffsetDateTime>,
    message: Option<String>,
    service_id: Option<Uuid>,
    deployment_id: Option<Uuid>,
}

impl From<InstanceRow> for Instance {
    fn from(r: InstanceRow) -> Self {
        let state = if r.node_health == NodeHealth::Down.as_str() {
            InstanceState::Lost
        } else {
            InstanceState::parse(&r.state).unwrap_or(InstanceState::Pending)
        };
        Instance {
            id: r.id,
            kind: r.kind,
            workload_id: r.workload_id,
            database_id: r.database_id,
            workload_name: r.workload_name,
            node_id: r.node_id,
            node_hostname: r.node_hostname,
            generation: r.generation,
            state,
            healthy: r.healthy,
            address: r.address,
            restarts: r.restarts,
            started_at: r.started_at,
            message: r.message,
            service_id: r.service_id,
            deployment_id: r.deployment_id,
        }
    }
}

macro_rules! instance_select {
    () => {
        "SELECT i.id, i.kind, i.workload_id, \
                COALESCE(w.name, d.ref, COALESCE(op.ref, sp.ref) || '/' || sv.name, '') AS workload_name, \
                i.database_id, i.node_id, \
                n.hostname AS node_hostname, i.generation, i.state, n.health AS node_health, i.healthy, i.address, \
                i.restarts, i.started_at, i.message, i.service_id, i.deployment_id \
         FROM instances i LEFT JOIN system_workloads w ON w.id = i.workload_id \
         LEFT JOIN databases d ON d.id = i.database_id \
         LEFT JOIN services sv ON sv.id = i.service_id LEFT JOIN projects sp ON sp.id = sv.project_id \
         LEFT JOIN environments oe ON oe.id = sp.addon_of LEFT JOIN projects op ON op.id = oe.project_id \
         JOIN nodes n ON n.id = i.node_id "
    };
}

pub async fn instances_of_node(db: impl PgExecutor<'_>, node_id: Uuid) -> Result<Vec<Instance>, sqlx::Error> {
    let rows: Vec<InstanceRow> =
        sqlx::query_as(concat!(instance_select!(), "WHERE i.node_id = $1 ORDER BY i.kind, workload_name, i.id"))
            .bind(node_id)
            .fetch_all(db)
            .await?;
    Ok(rows.into_iter().map(Instance::from).collect())
}

pub async fn instances_of_workload(db: impl PgExecutor<'_>, workload_id: Uuid) -> Result<Vec<Instance>, sqlx::Error> {
    let rows: Vec<InstanceRow> =
        sqlx::query_as(concat!(instance_select!(), "WHERE i.workload_id = $1 ORDER BY n.hostname, i.id"))
            .bind(workload_id)
            .fetch_all(db)
            .await?;
    Ok(rows.into_iter().map(Instance::from).collect())
}

// ------------------------------------------------------------------ overview

pub async fn node_counts(db: impl PgExecutor<'_>) -> Result<NodeCounts, sqlx::Error> {
    let (total, healthy, suspect, down, unknown): (i64, i64, i64, i64, i64) = sqlx::query_as(
        "SELECT count(*), count(*) FILTER (WHERE health = 'healthy'), count(*) FILTER (WHERE health = 'suspect'), \
                count(*) FILTER (WHERE health = 'down'), count(*) FILTER (WHERE health = 'unknown') \
         FROM nodes WHERE status <> 'removed'",
    )
    .fetch_one(db)
    .await?;
    Ok(NodeCounts { total, healthy, suspect, down, unknown })
}

#[derive(FromRow)]
struct PoolRow {
    pool: String,
    nodes: i64,
    cpu: i64,
    memory: i64,
    placeable: i64,
    disk: i64,
    allocated_cpu: i64,
    allocated_memory: i64,
    instances: i64,
    disk_full_nodes: i64,
}

/// Per pool: nodes (not removed), capacity, placed resources, instances.
pub async fn pool_summaries(db: impl PgExecutor<'_>) -> Result<Vec<PoolSummary>, sqlx::Error> {
    let rows: Vec<PoolRow> = sqlx::query_as(concat!(
        "SELECT n.pool, count(*) AS nodes, sum(n.cpu_millis)::bigint AS cpu, sum(n.memory_bytes)::bigint AS memory, \
                sum(n.placeable_memory_bytes)::bigint AS placeable, \
                sum(n.disk_bytes)::bigint AS disk, COALESCE(sum(a.cpu), 0)::bigint AS allocated_cpu, \
                COALESCE(sum(a.mem), 0)::bigint AS allocated_memory, COALESCE(sum(a.count), 0)::bigint AS instances, \
                count(*) FILTER (WHERE (usage->>'disk_bytes_used')::numeric / NULLIF((usage->>'disk_bytes_used')::numeric + (usage->>'disk_bytes_available')::numeric, 0) >= $1) AS disk_full_nodes \
         FROM nodes n \
         LEFT JOIN LATERAL (SELECT count(*) AS count, sum(i.cpu_millis) AS cpu, sum(i.memory_bytes) AS mem \
                            FROM ",
        placed_instances!(),
        " i WHERE i.node_id = n.id) a ON true \
         WHERE n.status <> 'removed' GROUP BY n.pool ORDER BY n.pool"
    ))
    .bind(DISK_FULL)
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|r| {
            let pool = Pool::parse(&r.pool)?;
            // New work may no longer fit (fleet-protocol.md "Add a node").
            let (_, placeable) = pool.placeable(r.cpu, r.placeable);
            #[allow(clippy::cast_precision_loss)]
            let memory_full = r.memory > 0 && r.allocated_memory as f64 >= placeable as f64 * DISK_FULL;
            let reason = if r.nodes > 0 && r.disk_full_nodes >= r.nodes {
                Some("disk")
            } else if memory_full {
                Some("memory")
            } else {
                None
            };
            Some(PoolSummary {
                pool,
                disk_full_nodes: r.disk_full_nodes,
                add_node: reason.is_some(),
                add_node_reason: reason,
                nodes: r.nodes,
                capacity: Capacity { cpu_millis: r.cpu, memory_bytes: r.memory, disk_bytes: r.disk },
                placeable_memory_bytes: r.placeable,
                allocated: Capacity { cpu_millis: r.allocated_cpu, memory_bytes: r.allocated_memory, disk_bytes: 0 },
                instances: r.instances,
            })
        })
        .collect())
}
