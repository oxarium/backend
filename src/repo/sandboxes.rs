//! Sandboxes (migration 0144, contract sandboxes.md): what people see of one, and its container on a server, which is
//! the row with the same id in `instances`. The two end one after the other: a sandbox is over when somebody says so,
//! its container when the server has said that it is gone.
//!
//! Lock order: the environment and its project, the node, then its sandboxes.

use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::crypto::Sealed;
use crate::domain::Actor;

/// One that does not run after so long never will.
pub const START_S: i32 = 600;
/// So long after its time was over the console says so by itself when its server says nothing.
pub const SILENCE_S: i32 = 60;
/// An address that one has had rests for so long.
const REST_S: i32 = 60;
/// What has ended can be read for so long, and an environment has so many at most.
const KEPT_S: i32 = 7 * 86_400;
const KEPT_MAX: i64 = 10_000;
/// A server that has read its desired state speaks of everything that it has. What it has not spoken of for so long is
/// not there.
const UNKNOWN_S: i32 = 60;

/// A server in service that apps run on, and what its sandboxes have of it.
#[derive(Clone, Debug, FromRow)]
pub struct Server {
    pub id: Uuid,
    pub agent_version: Option<String>,
    /// Its own word for why it can have none.
    pub cannot_sandbox: Option<String>,
    pub healthy: bool,
    /// What its containers may hold together.
    pub placeable_memory_bytes: i64,
    /// What it had free for containers at its last report.
    pub memory_free: Option<i64>,
    pub disk_used: Option<i64>,
    pub disk_free: Option<i64>,
    /// The memory of all its sandboxes, and of those among them that did not run yet when it last spoke.
    pub taken_bytes: i64,
    pub coming_bytes: i64,
    /// What they may still write.
    pub unwritten_bytes: i64,
    /// What waits for them makes its desired state longer by so much: those that do not run yet, and commands.
    pub waiting_bytes: i64,
    pub sandboxes: i64,
    /// Addresses that rest after a sandbox.
    pub resting: i64,
    /// All its other containers.
    pub others: i64,
    /// In how many seconds something of this is free again, as far as anybody can say.
    pub next_free_s: Option<i64>,
    /// Another sandbox has had this image there, or is loading it.
    pub has_image: bool,
}

/// What a node `n` is told of its sandboxes that do not run yet, and of commands that it has not begun with, in bytes.
macro_rules! waiting_bytes {
    () => {
        "(COALESCE((SELECT sum(octet_length(w.secret_sealed)) FROM sandboxes w \
                    WHERE w.node_id = n.id AND w.state = 'starting'), 0) \
          + COALESCE((SELECT sum(octet_length(w.params::text) + octet_length(w.secret_sealed)) \
                      FROM service_commands w \
                      WHERE w.node_id = n.id AND w.sandbox_id IS NOT NULL AND w.state = 'waiting' \
                        AND NOT w.settled), 0))::bigint"
    };
}

/// The same for one that the caller has locked.
pub async fn waiting_on(db: impl PgExecutor<'_>, node_id: Uuid) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(concat!("SELECT ", waiting_bytes!(), " FROM nodes n WHERE n.id = $1"))
        .bind(node_id)
        .fetch_one(db)
        .await
}

/// The servers that sandboxes could run on. With the row of one of them locked its numbers are exact: whoever starts
/// one there and whoever writes down that one is gone has it locked too. `image_digest`: of the image that one is to
/// have.
pub async fn servers(
    db: impl PgExecutor<'_>,
    only: Option<Uuid>,
    image_digest: Option<&str>,
) -> Result<Vec<Server>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT n.id, n.agent_version, n.cannot_sandbox, n.health = 'healthy' AS healthy, n.placeable_memory_bytes, \
                (n.usage->>'memory_bytes_available')::bigint AS memory_free, \
                (n.usage->>'disk_bytes_used')::bigint AS disk_used, \
                (n.usage->>'disk_bytes_available')::bigint AS disk_free, \
                c.taken_bytes, c.coming_bytes, c.unwritten_bytes, c.sandboxes, c.others, r.resting, ",
        waiting_bytes!(),
        " AS waiting_bytes, \
                ceil(LEAST(c.next_free_s, r.next_free_s))::bigint AS next_free_s, \
                EXISTS (SELECT 1 FROM sandboxes h \
                        WHERE h.image_digest = $2 AND h.node_id = n.id \
                          AND (h.started_at IS NOT NULL OR h.state = 'starting')) AS has_image \
         FROM nodes n \
         CROSS JOIN LATERAL ( \
             SELECT COALESCE(sum(i.memory_bytes) FILTER (WHERE i.kind = 'sandbox'), 0)::bigint AS taken_bytes, \
                    COALESCE(sum(i.memory_bytes) FILTER (WHERE i.kind = 'sandbox' \
                                 AND i.state IN ('pending', 'pulling', 'starting')), 0)::bigint AS coming_bytes, \
                    COALESCE(sum(GREATEST((i.spec->'resources'->>'disk_bytes')::bigint \
                                          - COALESCE(s.written_bytes, 0), 0)) \
                             FILTER (WHERE i.kind = 'sandbox'), 0)::bigint AS unwritten_bytes, \
                    count(*) FILTER (WHERE i.kind = 'sandbox') AS sandboxes, \
                    count(*) FILTER (WHERE i.kind <> 'sandbox') AS others, \
                    min(CASE WHEN i.kind <> 'sandbox' THEN NULL \
                             WHEN i.desired_state = 'stopped' OR s.id IS NULL OR s.state = 'ended' THEN 1 \
                             ELSE EXTRACT(EPOCH FROM s.started_at + make_interval(secs => s.lifetime_s) - now()) \
                        END) AS next_free_s \
             FROM instances i LEFT JOIN sandboxes s ON s.id = i.id WHERE i.node_id = n.id) c \
         CROSS JOIN LATERAL ( \
             SELECT count(*) AS resting, min(EXTRACT(EPOCH FROM q.until - now())) AS next_free_s \
             FROM sandbox_rests q WHERE q.node_id = n.id AND q.until > now()) r \
         WHERE n.status = 'ready' AND n.pool IN ('system', 'compute') AND ($1::uuid IS NULL OR n.id = $1) \
         ORDER BY n.id"
    ))
    .bind(only)
    .bind(image_digest)
    .fetch_all(db)
    .await
}

pub struct NewSandbox<'a> {
    pub id: Uuid,
    pub environment_id: Uuid,
    pub node_id: Uuid,
    /// `None`: the project's own code.
    pub by: Option<&'a Actor>,
    pub by_name: &'a str,
    pub image: &'a str,
    pub image_digest: &'a str,
    pub memory_mb: i32,
    pub cpu_millis: i32,
    pub disk_mb: i32,
    pub folder: &'a str,
    pub internet: bool,
    pub labels: &'a Value,
    pub lifetime_s: i32,
    pub of_one_call: bool,
    /// `env`, for as long as it does not run.
    pub secret: Option<&'a Sealed>,
    /// What its server gets of it, without what is secret.
    pub spec: &'a Value,
}

macro_rules! sandbox_columns {
    () => {
        "s.id, s.environment_id, s.node_id, s.created_by_type, s.created_by_id, s.created_by_name, s.image, \
         s.image_digest, s.memory_mb, s.cpu_millis, s.disk_mb, s.folder, s.internet, s.labels, s.of_one_call, \
         s.state, s.ended_as, s.detail, s.created_at, s.started_at, \
         s.started_at + make_interval(secs => s.lifetime_s) AS ends_at, s.ended_at"
    };
}

/// Not `Debug`: a label may say something about whoever it is for.
#[derive(Clone, FromRow)]
pub struct SandboxRow {
    pub id: Uuid,
    pub environment_id: Uuid,
    pub node_id: Uuid,
    pub created_by_type: String,
    pub created_by_id: Option<Uuid>,
    pub created_by_name: String,
    pub image: String,
    pub image_digest: String,
    pub memory_mb: i32,
    pub cpu_millis: i32,
    pub disk_mb: i32,
    pub folder: String,
    pub internet: bool,
    pub labels: Value,
    pub of_one_call: bool,
    pub state: String,
    pub ended_as: Option<String>,
    pub detail: Option<String>,
    pub created_at: OffsetDateTime,
    pub started_at: Option<OffsetDateTime>,
    pub ends_at: Option<OffsetDateTime>,
    pub ended_at: Option<OffsetDateTime>,
    /// It has not ended, and nothing is to be expected of its server any more ([`overdue`]).
    pub overdue: bool,
}

impl SandboxRow {
    /// Whether this account or token has made it. `None`: the project's own code.
    pub fn is_by(&self, actor: Option<&Actor>) -> bool {
        match actor {
            Some(actor) => self.created_by_type == actor.kind.as_str() && self.created_by_id == actor.id,
            None => self.created_by_type == "app",
        }
    }
}

/// What a project says about sandboxes.
#[derive(Clone, Debug, FromRow)]
pub struct Rules {
    /// `off`, `people` or `people_and_app`.
    pub sandboxes: String,
    /// Nothing new begins in it.
    pub suspended: bool,
}

macro_rules! rules {
    ($more:literal) => {
        concat!(
            "SELECT p.sandboxes, p.suspended_at IS NOT NULL AS suspended \
             FROM environments e JOIN projects p ON p.id = e.project_id WHERE e.id = $1",
            $more
        )
    };
}

pub async fn rules(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<Option<Rules>, sqlx::Error> {
    sqlx::query_as(rules!("")).bind(environment_id).fetch_optional(db).await
}

/// Whether a project's own code may make sandboxes.
pub async fn for_apps(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM projects WHERE id = $1 AND sandboxes = 'people_and_app')")
        .bind(project_id)
        .fetch_one(db)
        .await
}

/// What the project of a secret key says, and the second name that its address may have.
#[derive(Clone, Debug, FromRow)]
pub struct KeyRules {
    #[sqlx(flatten)]
    pub rules: Rules,
    pub api_label: Option<String>,
}

/// `None`: the key does not count any longer.
pub async fn rules_of_key(db: impl PgExecutor<'_>, key_id: Uuid) -> Result<Option<KeyRules>, sqlx::Error> {
    sqlx::query_as(
        "SELECT p.sandboxes, p.suspended_at IS NOT NULL OR e.suspended_at IS NOT NULL AS suspended, p.api_label \
           FROM auth_secret_keys k JOIN projects p ON p.id = k.project_id JOIN environments e ON e.id = k.environment_id \
          WHERE k.id = $1 AND (k.expires_at IS NULL OR k.expires_at > now())",
    )
    .bind(key_id)
    .fetch_optional(db)
    .await
}

/// They stay as they are until the end of the transaction, and so does the environment: whoever changes the one or
/// deletes the other waits for the sandbox that is being made, and then ends it.
pub async fn hold_rules(conn: &mut PgConnection, environment_id: Uuid) -> Result<Option<Rules>, sqlx::Error> {
    sqlx::query_as(rules!(" FOR SHARE OF e, p")).bind(environment_id).fetch_optional(conn).await
}

/// Writes down one that its server, which the caller has locked, has room for.
pub async fn insert(conn: &mut PgConnection, n: &NewSandbox<'_>) -> Result<SandboxRow, sqlx::Error> {
    sqlx::query(
        "INSERT INTO instances (id, workload_id, node_id, kind, generation, spec, cpu_millis, memory_bytes) \
         VALUES ($1, NULL, $2, 'sandbox', 1, $3, $4, $5)",
    )
    .bind(n.id)
    .bind(n.node_id)
    .bind(n.spec)
    .bind(i64::from(n.cpu_millis))
    .bind(i64::from(n.memory_mb) << 20)
    .execute(&mut *conn)
    .await?;
    sqlx::query_as(concat!(
        "INSERT INTO sandboxes AS s (id, environment_id, node_id, created_by_type, created_by_id, created_by_name, \
                                     image, image_digest, memory_mb, cpu_millis, disk_mb, folder, internet, labels, \
                                     lifetime_s, of_one_call, secret_key_id, secret_sealed) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18) \
         RETURNING ",
        sandbox_columns!(),
        ", false AS overdue"
    ))
    .bind(n.id)
    .bind(n.environment_id)
    .bind(n.node_id)
    .bind(n.by.map_or("app", |by| by.kind.as_str()))
    .bind(n.by.and_then(|by| by.id))
    .bind(n.by_name)
    .bind(n.image)
    .bind(n.image_digest)
    .bind(n.memory_mb)
    .bind(n.cpu_millis)
    .bind(n.disk_mb)
    .bind(n.folder)
    .bind(n.internet)
    .bind(n.labels)
    .bind(n.lifetime_s)
    .bind(n.of_one_call)
    .bind(n.secret.map(|s| &s.key_id))
    .bind(n.secret.map(|s| &s.blob))
    .fetch_one(conn)
    .await
}

/// When nobody expects anything more of a server for a sandbox: it should have run by then, or its time is over. `$1`
/// and `$2` are [`START_S`] and [`SILENCE_S`].
macro_rules! overdue {
    () => {
        "(s.state <> 'ended' AND now() >= CASE \
              WHEN s.started_at IS NULL THEN s.created_at + make_interval(secs => $1) \
              ELSE s.started_at + make_interval(secs => s.lifetime_s + $2) END)"
    };
}

pub async fn get(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<SandboxRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT ",
        sandbox_columns!(),
        ", ",
        overdue!(),
        " AS overdue FROM sandboxes s WHERE s.id = $3"
    ))
    .bind(START_S)
    .bind(SILENCE_S)
    .bind(id)
    .fetch_optional(db)
    .await
}

/// Which sandboxes of an environment a list is about.
#[derive(Clone, Default)]
pub struct Wanted {
    pub state: Option<&'static str>,
    /// Objects with one label each: those that have all of them.
    pub labels: Vec<Value>,
    /// Only what this account or token has made (`type`, `id`), `app` without an id.
    pub made_by: Option<(&'static str, Option<Uuid>)>,
}

/// The newest first, one more than `limit` asks for.
pub async fn list(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
    wanted: &Wanted,
    before: Option<Uuid>,
    fetch_limit: i64,
) -> Result<Vec<SandboxRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT ",
        sandbox_columns!(),
        ", ",
        overdue!(),
        " AS overdue FROM sandboxes s \
         WHERE s.environment_id = $3 AND ($4::uuid IS NULL OR s.id < $4) AND ($5::text IS NULL OR s.state = $5) \
           AND s.labels @> ALL($6) \
           AND ($7::text IS NULL OR (s.created_by_type = $7 AND s.created_by_id IS NOT DISTINCT FROM $8)) \
         ORDER BY s.id DESC LIMIT $9"
    ))
    .bind(START_S)
    .bind(SILENCE_S)
    .bind(environment_id)
    .bind(before)
    .bind(wanted.state)
    .bind(&wanted.labels)
    .bind(wanted.made_by.map(|(kind, _)| kind))
    .bind(wanted.made_by.and_then(|(_, id)| id))
    .bind(fetch_limit)
    .fetch_all(db)
    .await
}

// ------------------------------------------------------------------ what becomes of one

/// One that has not been said to run yet, and what is secret of it: `env`.
#[derive(FromRow)]
pub struct Starting {
    pub id: Uuid,
    pub secret_key_id: Option<String>,
    pub secret_sealed: Option<Vec<u8>>,
}

pub async fn starting_on(db: impl PgExecutor<'_>, node_id: Uuid) -> Result<Vec<Starting>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, secret_key_id, secret_sealed FROM sandboxes WHERE node_id = $1 AND state = 'starting' ORDER BY id",
    )
    .bind(node_id)
    .fetch_all(db)
    .await
}

/// A sandbox that is in another state than before.
#[derive(Clone, Debug, FromRow)]
pub struct Changed {
    pub id: Uuid,
    pub node_id: Uuid,
    pub workspace_id: Uuid,
    pub project_id: Uuid,
    pub environment_id: Uuid,
    pub environment_name: String,
    pub created_by_type: String,
    pub created_by_id: Option<Uuid>,
    pub created_by_name: String,
    pub image: String,
    pub of_one_call: bool,
    pub ended_as: Option<String>,
    pub started_at: Option<OffsetDateTime>,
    pub ended_at: Option<OffsetDateTime>,
    /// One of its ports has an address.
    pub has_address: bool,
}

/// The end of a statement that begins with `WITH u AS (UPDATE sandboxes s`: what is in another state now.
macro_rules! changed {
    () => {
        " RETURNING s.*, old.state AS before) \
         SELECT u.id, u.node_id, e.workspace_id, e.project_id, u.environment_id, e.name AS environment_name, \
                u.created_by_type, u.created_by_id, u.created_by_name, u.image, u.of_one_call, u.ended_as, \
                u.started_at, u.ended_at, \
                EXISTS (SELECT 1 FROM sandbox_addresses a WHERE a.sandbox_id = u.id) AS has_address \
         FROM u JOIN environments e ON e.id = u.environment_id WHERE u.state <> u.before ORDER BY u.id"
    };
}

/// What one that ends says of its end: not later than when its time was over, whenever somebody heard of it.
macro_rules! ended_now {
    () => {
        "ended_at = LEAST(now(), s.started_at + make_interval(secs => s.lifetime_s)), \
         secret_key_id = NULL, secret_sealed = NULL"
    };
}

/// What a server says of one of its sandboxes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Said {
    pub id: Uuid,
    pub runs: bool,
    /// How it has ended, and for one that has failed why.
    pub ended_as: Option<&'static str>,
    pub detail: Option<String>,
    /// It has run, and has had an address.
    pub ran: bool,
    /// Nothing of its container is left.
    pub gone: bool,
    pub written_bytes: Option<i64>,
}

/// Writes down what a server says of its sandboxes. What has ended before stays as it has.
pub async fn record(db: impl PgExecutor<'_>, node_id: Uuid, said: &[Said]) -> Result<Vec<Changed>, sqlx::Error> {
    let ids: Vec<Uuid> = said.iter().map(|s| s.id).collect();
    let runs: Vec<bool> = said.iter().map(|s| s.runs).collect();
    let ended_as: Vec<Option<&str>> = said.iter().map(|s| s.ended_as).collect();
    let details: Vec<Option<&str>> = said.iter().map(|s| s.detail.as_deref()).collect();
    let ran: Vec<bool> = said.iter().map(|s| s.ran).collect();
    let written: Vec<Option<i64>> = said.iter().map(|s| s.written_bytes).collect();
    sqlx::query_as(concat!(
        "WITH r AS (SELECT * FROM UNNEST($2::uuid[], $3::bool[], $4::text[], $5::text[], $6::bool[], $7::bigint[]) \
                    AS t(id, runs, ended_as, detail, ran, written_bytes)), \
              o AS (UPDATE sandboxes s SET written_bytes = r.written_bytes \
                    FROM r WHERE s.id = r.id AND s.node_id = $1 AND s.state = 'running' AND r.ended_as IS NULL \
                      AND s.written_bytes <> r.written_bytes), \
              e AS (SELECT * FROM r WHERE ended_as IS NOT NULL), \
              b AS (SELECT * FROM r WHERE ended_as IS NULL AND runs), \
              u AS (UPDATE sandboxes s \
                    SET state = CASE WHEN r.ended_as IS NULL THEN 'running' ELSE 'ended' END, \
                        ended_as = r.ended_as, detail = r.detail, \
                        written_bytes = COALESCE(r.written_bytes, s.written_bytes), \
                        started_at = CASE WHEN r.runs OR r.ran THEN COALESCE(s.started_at, now()) \
                                          ELSE s.started_at END, \
                        ended_at = CASE WHEN r.ended_as IS NOT NULL \
                                        THEN LEAST(now(), s.started_at + make_interval(secs => s.lifetime_s)) END, \
                        secret_key_id = NULL, secret_sealed = NULL \
                    FROM (SELECT * FROM e UNION ALL SELECT * FROM b) r \
                    WHERE s.id = r.id AND s.node_id = $1 \
                      AND (s.state = 'starting' OR (s.state = 'running' AND r.ended_as IS NOT NULL))",
        changed!()
    ))
    .bind(node_id)
    .bind(&ids)
    .bind(&runs)
    .bind(&ended_as)
    .bind(&details)
    .bind(&ran)
    .bind(&written)
    .fetch_all(db)
    .await
}

/// The containers of these are gone, their server says. Their places are free, and their addresses rest. Answers how
/// many of them it still had in its desired state.
pub async fn gone(db: impl PgExecutor<'_>, node_id: Uuid, ids: &[Uuid], ran: &[bool]) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "WITH g AS (DELETE FROM instances i \
                    USING UNNEST($2::uuid[], $3::bool[]) AS t(id, ran) LEFT JOIN sandboxes s ON s.id = t.id \
                    WHERE i.id = t.id AND i.node_id = $1 AND i.kind = 'sandbox' \
                    RETURNING i.id, t.ran OR s.started_at IS NOT NULL AS ran), \
              r AS (INSERT INTO sandbox_rests (id, node_id, until) \
                    SELECT id, $1, now() + make_interval(secs => $4) FROM g WHERE ran ON CONFLICT DO NOTHING) \
         SELECT count(*) FROM g",
    )
    .bind(node_id)
    .bind(ids)
    .bind(ran)
    .bind(REST_S)
    .fetch_one(db)
    .await
}

/// Ends these for everybody. Their servers, which the caller has locked, hear of it with their next desired state.
pub async fn end(
    conn: &mut PgConnection,
    ids: &[Uuid],
    ended_as: &str,
    detail: Option<&str>,
) -> Result<Vec<Changed>, sqlx::Error> {
    stop(&mut *conn, ids).await?;
    sqlx::query_as(concat!(
        "WITH u AS (UPDATE sandboxes s SET state = 'ended', ended_as = $2, detail = $3, ",
        ended_now!(),
        " WHERE s.id = ANY($1) AND s.state <> 'ended'",
        changed!()
    ))
    .bind(ids)
    .bind(ended_as)
    .bind(detail)
    .fetch_all(conn)
    .await
}

/// Gives one that runs `seconds` from now on, but never less than it has, nor more than `most` from its start. Its
/// server, which the caller has locked, hears of it. `None`: it does not run any more. The second value: whether that
/// has changed anything.
pub async fn extend(
    conn: &mut PgConnection,
    id: Uuid,
    seconds: i32,
    most: i32,
    exactly: bool,
) -> Result<Option<(SandboxRow, bool)>, sqlx::Error> {
    let row: Option<SandboxRow> = sqlx::query_as(concat!(
        "UPDATE sandboxes s \
         SET lifetime_s = GREATEST(CASE WHEN $4 THEN 0 ELSE s.lifetime_s END, \
                                   LEAST($3, ceil(EXTRACT(EPOCH FROM now() - s.started_at))::int + $2)) \
         WHERE s.id = $1 AND s.state = 'running' \
           AND now() < s.started_at + make_interval(secs => s.lifetime_s) RETURNING ",
        sandbox_columns!(),
        ", false AS overdue"
    ))
    .bind(id)
    .bind(seconds)
    .bind(most)
    .bind(exactly)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(row) = row else { return Ok(None) };
    let done = sqlx::query(
        "UPDATE instances i SET generation = i.generation + 1, generation_since = now(), \
                spec = jsonb_set(i.spec, '{lifetime_s}', to_jsonb(s.lifetime_s)) \
         FROM sandboxes s \
         WHERE i.id = $1 AND s.id = $1 AND i.desired_state = 'running' \
           AND i.spec->'lifetime_s' <> to_jsonb(s.lifetime_s)",
    )
    .bind(id)
    .execute(conn)
    .await?;
    Ok(Some((row, done.rows_affected() > 0)))
}

/// Notes that somebody goes into one that they have not made. Whether that is new.
pub async fn entered(db: impl PgExecutor<'_>, id: Uuid, account_id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "UPDATE sandboxes SET entered_by = array_append(entered_by, $2) \
         WHERE id = $1 AND NOT entered_by @> ARRAY[$2::uuid]",
    )
    .bind(id)
    .bind(account_id)
    .execute(db)
    .await
    .map(|done| done.rows_affected() > 0)
}

/// The servers of these containers end them.
pub async fn stop(db: impl PgExecutor<'_>, ids: &[Uuid]) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE instances SET desired_state = 'stopped', generation = generation + 1, generation_since = now() \
         WHERE id = ANY($1) AND kind = 'sandbox' AND desired_state = 'running'",
    )
    .bind(ids)
    .execute(db)
    .await
    .map(|_| ())
}

/// Ends all of a node that is taken away, which the caller has locked: it says nothing more, and its containers are
/// gone with it.
pub async fn forget_node(db: impl PgExecutor<'_>, node_id: Uuid) -> Result<Vec<Changed>, sqlx::Error> {
    sqlx::query_as(concat!(
        "WITH u AS (UPDATE sandboxes s SET state = 'ended', ended_as = 'server_restarted', ",
        ended_now!(),
        " WHERE s.node_id = $1 AND s.state <> 'ended'",
        changed!()
    ))
    .bind(node_id)
    .fetch_all(db)
    .await
}

/// A sandbox that has not ended, and its server.
#[derive(Clone, Copy, Debug, FromRow)]
pub struct Open {
    pub id: Uuid,
    pub node_id: Uuid,
    /// It has run.
    pub ran: bool,
}

/// Which of those that have not ended.
#[derive(Clone, Copy, Debug)]
pub enum Which {
    One(Uuid),
    /// All of a project, or only those that its own code has made.
    OfProject {
        id: Uuid,
        only_its_apps: bool,
    },
    All,
}

pub async fn open(db: impl PgExecutor<'_>, which: Which) -> Result<Vec<Open>, sqlx::Error> {
    let (one, project, only_its_apps) = match which {
        Which::One(id) => (Some(id), None, false),
        Which::OfProject { id, only_its_apps } => (None, Some(id), only_its_apps),
        Which::All => (None, None, false),
    };
    sqlx::query_as(
        "SELECT s.id, s.node_id, s.started_at IS NOT NULL AS ran \
         FROM sandboxes s JOIN environments e ON e.id = s.environment_id \
         WHERE s.state <> 'ended' AND ($1::uuid IS NULL OR s.id = $1) AND ($2::uuid IS NULL OR e.project_id = $2) \
           AND (NOT $3 OR s.created_by_type = 'app') ORDER BY s.id",
    )
    .bind(one)
    .bind(project)
    .bind(only_its_apps)
    .fetch_all(db)
    .await
}

/// Those that nothing is to be expected of any more, one or all.
pub async fn overdue(db: impl PgExecutor<'_>, only: Option<Uuid>) -> Result<Vec<Open>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT s.id, s.node_id, s.started_at IS NOT NULL AS ran FROM sandboxes s \
         WHERE ($3::uuid IS NULL OR s.id = $3) AND ",
        overdue!(),
        " ORDER BY s.id"
    ))
    .bind(START_S)
    .bind(SILENCE_S)
    .bind(only)
    .fetch_all(db)
    .await
}

/// The containers of sandboxes in these environments, and their servers.
pub async fn containers_of(
    db: impl PgExecutor<'_>,
    environment_ids: &[Uuid],
) -> Result<Vec<(Uuid, Uuid)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT i.id, i.node_id FROM sandboxes s JOIN instances i ON i.id = s.id \
         WHERE s.environment_id = ANY($1) ORDER BY i.id",
    )
    .bind(environment_ids)
    .fetch_all(db)
    .await
}

// ------------------------------------------------------------------ once a minute

/// Containers that nobody waits for any more and that are not on their way out: their sandbox is gone from the list,
/// with its environment.
pub async fn left_behind(db: impl PgExecutor<'_>) -> Result<Vec<(Uuid, Uuid)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT i.id, i.node_id FROM instances i \
         WHERE i.kind = 'sandbox' AND i.desired_state = 'running' \
           AND NOT EXISTS (SELECT 1 FROM sandboxes s WHERE s.id = i.id AND s.state <> 'ended') ORDER BY i.id",
    )
    .fetch_all(db)
    .await
}

/// Containers that should be gone, and that their server has not spoken of for a while though it speaks and has read
/// its desired state: it never had them, or has lost them.
pub async fn unknown_there(db: impl PgExecutor<'_>) -> Result<Vec<(Uuid, Uuid)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT i.id, i.node_id FROM instances i JOIN nodes n ON n.id = i.node_id \
         WHERE i.kind = 'sandbox' AND i.desired_state = 'stopped' \
           AND GREATEST(i.reported_at, i.generation_since) < now() - make_interval(secs => $1) \
           AND n.health = 'healthy' AND n.observed_generation >= n.generation ORDER BY i.id",
    )
    .bind(UNKNOWN_S)
    .fetch_all(db)
    .await
}

/// The public addresses of the fleet, IPv4 ones: no sandbox reaches any of them.
pub async fn addresses_of_the_fleet(db: impl PgExecutor<'_>) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT DISTINCT advertise_address FROM nodes \
         WHERE status <> 'removed' AND family(advertise_address::inet) = 4 ORDER BY 1",
    )
    .fetch_all(db)
    .await
}

/// The servers with sandboxes whose network is another one than this: a server has joined or gone, or a router.
pub async fn other_network(
    db: impl PgExecutor<'_>,
    closed: &Value,
    ingress_from: &Value,
) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT DISTINCT node_id FROM instances WHERE kind = 'sandbox' AND desired_state = 'running' \
           AND (spec->'network'->'closed' <> $1 OR spec->'network'->'ingress_from' <> $2) ORDER BY 1",
    )
    .bind(closed)
    .bind(ingress_from)
    .fetch_all(db)
    .await
}

/// Gives those of these servers, which the caller has locked, this network.
pub async fn set_network(
    db: impl PgExecutor<'_>,
    node_ids: &[Uuid],
    closed: &Value,
    ingress_from: &Value,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE instances SET generation = generation + 1, generation_since = now(), \
                spec = jsonb_set(spec, '{network}', spec->'network' \
                                 || jsonb_build_object('closed', $2::jsonb, 'ingress_from', $3::jsonb)) \
         WHERE node_id = ANY($1) AND kind = 'sandbox' AND desired_state = 'running' \
           AND (spec->'network'->'closed' <> $2 OR spec->'network'->'ingress_from' <> $3)",
    )
    .bind(node_ids)
    .bind(closed)
    .bind(ingress_from)
    .execute(db)
    .await
    .map(|_| ())
}

/// Deletes what was kept long enough, what an environment has too many of, and the rests that are over.
pub async fn sweep(conn: &mut PgConnection) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM sandboxes WHERE ended_at <= now() - make_interval(secs => $1)")
        .bind(KEPT_S)
        .execute(&mut *conn)
        .await?;
    sqlx::query(
        "WITH many AS (SELECT environment_id FROM sandboxes GROUP BY environment_id HAVING count(*) > $1) \
         DELETE FROM sandboxes s USING many m \
         WHERE s.environment_id = m.environment_id AND s.state = 'ended' \
           AND s.id <= (SELECT o.id FROM sandboxes o WHERE o.environment_id = m.environment_id \
                        ORDER BY o.id DESC OFFSET $1 LIMIT 1)",
    )
    .bind(KEPT_MAX)
    .execute(&mut *conn)
    .await?;
    sqlx::query("DELETE FROM sandbox_rests WHERE until <= now()").execute(conn).await.map(|_| ())
}
