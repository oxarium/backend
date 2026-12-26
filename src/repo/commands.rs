//! Commands in running containers (migration 0140, contract exec.md): what somebody asked for, the operation that a
//! server gets of it, and what came of it. A terminal is one as well: without a time that it has to end in, and with
//! the process of the console that has its client.
//!
//! Lock order: the node, then its commands. The approval that a command uses comes before both, and after both when it
//! is given back: then nobody holds it.

use serde::{Deserialize, Serialize};
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::compute::model::Window;
use crate::crypto::Sealed;
use crate::domain::Actor;

/// A server has so long to start a command.
pub const START_S: i32 = 30;
/// Nobody can say any more how a command ended when its server has said nothing for so long: after it should have
/// started, and after its time was over.
const SILENCE_S: i32 = 60;
/// So long a command can be read after its end.
const KEPT_S: i32 = 3600;

/// NOTIFY when there is something new of a command: its id.
pub const CHANNEL: &str = "oxarium_commands";

/// What its server gets of it, without what is secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Params {
    /// `None`: a shell, for a terminal.
    pub command: Option<Vec<String>>,
    /// `None`: a terminal.
    pub timeout_s: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal: Option<Window>,
}

/// An instance that a command can go to.
#[derive(Clone, Debug, FromRow)]
pub struct Target {
    pub id: Uuid,
    pub node_id: Uuid,
    pub agent_version: Option<String>,
    /// Its process runs, or sleeps and is woken.
    pub runs: bool,
}

/// The instances of a service in an environment, the best for a command first: one that runs, of the deployment that
/// serves, on a server that answers.
pub async fn targets(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
    service_id: Uuid,
    serving: Option<Uuid>,
) -> Result<Vec<Target>, sqlx::Error> {
    sqlx::query_as(
        "SELECT i.id, i.node_id, n.agent_version, \
                COALESCE(i.state IN ('starting', 'running', 'sleeping') AND i.state_generation >= i.run_generation \
                         AND i.desired_state = 'running' AND n.health <> 'down', false) AS runs \
         FROM instances i JOIN nodes n ON n.id = i.node_id \
         WHERE i.environment_id = $1 AND i.service_id = $2 AND NOT i.one_off \
         ORDER BY runs DESC, i.deployment_id IS DISTINCT FROM $3, i.draining_since IS NOT NULL, \
                  n.health <> 'healthy', array_position(ARRAY['running', 'sleeping'], i.state), \
                  i.healthy IS FALSE, i.id",
    )
    .bind(environment_id)
    .bind(service_id)
    .bind(serving)
    .fetch_all(db)
    .await
}

/// What a node is busy with.
#[derive(Clone, Copy, Debug, FromRow)]
pub struct Busy {
    /// Commands that may run in the instance.
    pub in_instance: i64,
    /// Those of the workspace on the whole node.
    pub of_workspace: i64,
    /// And everybody's there.
    pub on_node: i64,
    /// What those that wait make its desired state longer by.
    pub bytes: i64,
}

/// What the node, which the caller has locked, is busy with.
pub async fn busy(
    db: impl PgExecutor<'_>,
    node_id: Uuid,
    instance_id: Uuid,
    workspace_id: Uuid,
) -> Result<Busy, sqlx::Error> {
    sqlx::query_as(
        "SELECT count(*) FILTER (WHERE instance_id = $2) AS in_instance, \
                count(*) FILTER (WHERE workspace_id = $3) AS of_workspace, count(*) AS on_node, \
                COALESCE(sum(octet_length(params::text) + octet_length(secret_sealed)) \
                         FILTER (WHERE state = 'waiting'), 0)::bigint AS bytes \
         FROM service_commands WHERE node_id = $1 AND NOT settled",
    )
    .bind(node_id)
    .bind(instance_id)
    .bind(workspace_id)
    .fetch_one(db)
    .await
}

pub struct NewCommand<'a> {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub project_id: Uuid,
    pub environment_id: Uuid,
    pub service_id: Uuid,
    pub instance_id: Uuid,
    pub node_id: Uuid,
    pub by: &'a Actor,
    pub approval_id: Option<Uuid>,
    /// The process of the console that has the client of a terminal.
    pub console_id: Option<Uuid>,
    pub params: &'a Params,
    /// `env` and `stdin` as they go to its server.
    pub secret: &'a Sealed,
}

macro_rules! command_columns {
    () => {
        "c.id, c.environment_id, c.service_id, c.instance_id, c.created_by_type, c.created_by_id, c.params, \
         c.state, c.refused, c.exit_code, c.problem, c.stdout, c.stderr, c.truncated, c.created_at, c.started_at, \
         c.ended_at"
    };
}

pub async fn insert(db: impl PgExecutor<'_>, c: &NewCommand<'_>) -> Result<CommandRow, sqlx::Error> {
    sqlx::query_as(concat!(
        "INSERT INTO service_commands AS c (id, workspace_id, project_id, environment_id, service_id, instance_id, \
                                            node_id, created_by_type, created_by_id, created_by_name, approval_id, \
                                            console_id, params, secret_key_id, secret_sealed) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) \
         RETURNING ",
        command_columns!(),
        ", false AS overdue"
    ))
    .bind(c.id)
    .bind(c.workspace_id)
    .bind(c.project_id)
    .bind(c.environment_id)
    .bind(c.service_id)
    .bind(c.instance_id)
    .bind(c.node_id)
    .bind(c.by.kind.as_str())
    .bind(c.by.id)
    .bind(&c.by.name)
    .bind(c.approval_id)
    .bind(c.console_id)
    .bind(Json(c.params))
    .bind(&c.secret.key_id)
    .bind(&c.secret.blob)
    .fetch_one(db)
    .await
}

/// Not `Debug`: a program may print what is secret.
#[derive(Clone, FromRow)]
pub struct CommandRow {
    pub id: Uuid,
    pub environment_id: Uuid,
    pub service_id: Uuid,
    pub instance_id: Uuid,
    created_by_type: String,
    created_by_id: Uuid,
    pub params: Json<Params>,
    pub state: String,
    /// The word of its server for why it did not start it.
    pub refused: Option<String>,
    pub exit_code: Option<i32>,
    pub problem: Option<String>,
    pub stdout: Option<Vec<u8>>,
    pub stderr: Option<Vec<u8>>,
    pub truncated: bool,
    pub created_at: OffsetDateTime,
    pub started_at: Option<OffsetDateTime>,
    pub ended_at: Option<OffsetDateTime>,
    /// It has not ended, and nothing is to be expected of its server any more ([`give_up`]).
    pub overdue: bool,
}

impl CommandRow {
    pub fn is_by(&self, actor: &Actor) -> bool {
        self.created_by_type == actor.kind.as_str() && Some(self.created_by_id) == actor.id
    }
}

/// When a command that has not ended is given up: what no server was given in time, what its server did not start, and
/// what it has not told the end of. That of a terminal is known to the process that has its client. `$1` and `$2` are
/// [`START_S`] and [`SILENCE_S`].
macro_rules! overdue {
    () => {
        "(c.ended_at IS NULL AND now() >= CASE \
              WHEN c.handed_at IS NULL THEN c.created_at + make_interval(secs => $1) \
              WHEN c.state = 'waiting' THEN c.created_at + make_interval(secs => $1 + $2) \
              ELSE c.started_at + make_interval(secs => (c.params ->> 'timeout_s')::int + $2) END)"
    };
}

/// A command, for as long as it is kept.
pub async fn get(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<CommandRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT ",
        command_columns!(),
        ", ",
        overdue!(),
        " AS overdue \
         FROM service_commands c \
         WHERE c.id = $3 AND c.console_id IS NULL \
           AND (c.ended_at IS NULL OR c.ended_at > now() - make_interval(secs => $4))"
    ))
    .bind(START_S)
    .bind(SILENCE_S)
    .bind(id)
    .bind(KEPT_S)
    .fetch_optional(db)
    .await
}

/// Of a command whose caller hears at once that it did not start nothing is kept.
pub async fn delete(db: impl PgExecutor<'_>, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM service_commands WHERE id = $1").bind(id).execute(db).await.map(|_| ())
}

// ------------------------------------------------------------------ its server

/// A command of which a node may still have something to say.
#[derive(Clone, Debug, FromRow)]
pub struct OpenCommand {
    pub id: Uuid,
    pub instance_id: Uuid,
    pub params: Json<Params>,
    /// The node may start it still.
    pub fresh: bool,
    /// The node has had it before.
    pub handed: bool,
    /// A terminal.
    pub stream: bool,
    pub created_at: OffsetDateTime,
}

pub async fn open_on(db: impl PgExecutor<'_>, node_id: Uuid) -> Result<Vec<OpenCommand>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, instance_id, params, handed_at IS NOT NULL AS handed, console_id IS NOT NULL AS stream, \
                created_at, state = 'waiting' AND created_at > now() - make_interval(secs => $2) AS fresh \
         FROM service_commands WHERE node_id = $1 AND NOT settled ORDER BY id",
    )
    .bind(node_id)
    .bind(START_S)
    .fetch_all(db)
    .await
}

/// What a command brings along that is secret, sealed.
#[derive(FromRow)]
pub struct Secret {
    pub id: Uuid,
    pub secret_key_id: String,
    pub secret_sealed: Vec<u8>,
}

/// Gives those of `ids` that may still start to their node. From here on each of them may have run: whoever finds one
/// without `handed_at` knows that it has not.
pub async fn hand_out(db: impl PgExecutor<'_>, node_id: Uuid, ids: &[Uuid]) -> Result<Vec<Secret>, sqlx::Error> {
    sqlx::query_as(
        "UPDATE service_commands SET handed_at = COALESCE(handed_at, now()) \
         WHERE id = ANY($1) AND node_id = $2 AND state = 'waiting' AND secret_sealed IS NOT NULL \
           AND created_at > now() - make_interval(secs => $3) \
         RETURNING id, secret_key_id, secret_sealed",
    )
    .bind(ids)
    .bind(node_id)
    .bind(START_S)
    .fetch_all(db)
    .await
}

/// Which of the operations that a node reports are commands that it can still say something new of, and whether it has
/// said that it is at work on them. They stay locked.
pub async fn reported(db: impl PgExecutor<'_>, node_id: Uuid, ids: &[Uuid]) -> Result<Vec<(Uuid, bool)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, started_at IS NOT NULL FROM service_commands \
         WHERE id = ANY($1) AND node_id = $2 AND NOT settled ORDER BY id FOR UPDATE",
    )
    .bind(ids)
    .bind(node_id)
    .fetch_all(db)
    .await
}

/// What a node says of a command. Not `Debug`, as [`CommandRow`].
#[derive(Clone, Default)]
pub struct News {
    pub id: Uuid,
    /// `running`, `ended` or `failed`.
    pub state: &'static str,
    pub exit_code: Option<i32>,
    pub problem: Option<&'static str>,
    pub refused: Option<String>,
    pub stdout: Option<Vec<u8>>,
    pub stderr: Option<Vec<u8>>,
    pub truncated: bool,
}

/// A command of which something new is known.
#[derive(Clone, Debug, FromRow)]
pub struct Changed {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub project_id: Uuid,
    pub environment_id: Uuid,
    pub environment_name: String,
    pub service_id: Uuid,
    pub service_name: String,
    pub instance_id: Uuid,
    pub created_by_type: String,
    pub created_by_id: Option<Uuid>,
    pub created_by_name: String,
    pub approval_id: Option<Uuid>,
    /// Not a command, a terminal.
    pub stream: bool,
    pub exit_code: Option<i32>,
    pub problem: Option<String>,
    pub started_at: Option<OffsetDateTime>,
    pub ended_at: Option<OffsetDateTime>,
    /// This end of it was known before.
    pub again: bool,
}

/// The end of a statement that begins with `WITH u AS (UPDATE service_commands c`: what it has changed.
macro_rules! changed {
    () => {
        " RETURNING c.*, old.ended_at IS NOT NULL AND old.problem IS NOT DISTINCT FROM new.problem AS again) \
         SELECT u.id, u.workspace_id, u.project_id, u.environment_id, e.name AS environment_name, u.service_id, \
                s.name AS service_name, u.instance_id, u.created_by_type, u.created_by_id, u.created_by_name, \
                u.approval_id, u.console_id IS NOT NULL AS stream, u.exit_code, u.problem, u.started_at, u.ended_at, \
                u.again \
         FROM u JOIN environments e ON e.id = u.environment_id JOIN services s ON s.id = u.service_id ORDER BY u.id"
    };
}

/// Writes down what a node says ([`reported`] has these commands locked). What was secret goes with its first word. One
/// that was given up comes back when its node speaks after all, but as running only once: not when its time is over.
pub async fn record(db: impl PgExecutor<'_>, news: &[News]) -> Result<Vec<Changed>, sqlx::Error> {
    let ids: Vec<Uuid> = news.iter().map(|n| n.id).collect();
    let states: Vec<&str> = news.iter().map(|n| n.state).collect();
    let exit_codes: Vec<Option<i32>> = news.iter().map(|n| n.exit_code).collect();
    let problems: Vec<Option<&str>> = news.iter().map(|n| n.problem).collect();
    let refused: Vec<Option<&str>> = news.iter().map(|n| n.refused.as_deref()).collect();
    let stdout: Vec<Option<&[u8]>> = news.iter().map(|n| n.stdout.as_deref()).collect();
    let stderr: Vec<Option<&[u8]>> = news.iter().map(|n| n.stderr.as_deref()).collect();
    let truncated: Vec<bool> = news.iter().map(|n| n.truncated).collect();
    sqlx::query_as(concat!(
        "WITH r AS (SELECT * FROM UNNEST($1::uuid[], $2::text[], $3::int[], $4::text[], $5::text[], $6::bytea[], \
                                         $7::bytea[], $8::bool[]) \
                    AS t(id, state, exit_code, problem, refused, stdout, stderr, truncated)), \
              u AS (UPDATE service_commands c \
                    SET state = r.state, exit_code = r.exit_code, problem = r.problem, refused = r.refused, \
                        stdout = r.stdout, stderr = r.stderr, truncated = r.truncated, \
                        secret_key_id = NULL, secret_sealed = NULL, \
                        started_at = CASE WHEN r.problem IN ('not_found', 'not_started') THEN NULL \
                                          WHEN r.state = 'running' THEN COALESCE(c.started_at, now()) \
                                          ELSE COALESCE(c.started_at, c.handed_at) END, \
                        ended_at = CASE WHEN r.state <> 'running' THEN now() END, \
                        settled = r.state <> 'running' \
                    FROM r \
                    WHERE c.id = r.id AND NOT c.settled AND (r.state <> 'running' OR c.started_at IS NULL)",
        changed!()
    ))
    .bind(&ids)
    .bind(&states)
    .bind(&exit_codes)
    .bind(&problems)
    .bind(&refused)
    .bind(&stdout)
    .bind(&stderr)
    .bind(&truncated)
    .fetch_all(db)
    .await
}

/// What has become of a command that nobody has said the end of: what no server was given has not run and never will.
macro_rules! unsaid {
    () => {
        "CASE WHEN c.handed_at IS NULL THEN 'not_started' ELSE 'unknown_end' END"
    };
}

/// Ends what is overdue, one command or all. How one ended that its server was given it may still say: it stays in the
/// desired state for that.
pub async fn give_up(db: impl PgExecutor<'_>, only: Option<Uuid>) -> Result<Vec<Changed>, sqlx::Error> {
    sqlx::query_as(concat!(
        "WITH u AS (UPDATE service_commands c \
                    SET state = 'failed', ended_at = now(), problem = ",
        unsaid!(),
        ", settled = c.handed_at IS NULL, secret_key_id = NULL, secret_sealed = NULL \
                    WHERE ($3::uuid IS NULL OR c.id = $3) AND ",
        overdue!(),
        changed!()
    ))
    .bind(START_S)
    .bind(SILENCE_S)
    .bind(only)
    .fetch_all(db)
    .await
}

/// Ends all of a node that is taken away, which the caller has locked: it says nothing more.
pub async fn forget_node(db: impl PgExecutor<'_>, node_id: Uuid) -> Result<Vec<Changed>, sqlx::Error> {
    sqlx::query_as(concat!(
        "WITH u AS (UPDATE service_commands c \
                    SET state = 'failed', ended_at = COALESCE(c.ended_at, now()), problem = COALESCE(c.problem, ",
        unsaid!(),
        "), settled = true, secret_key_id = NULL, secret_sealed = NULL \
                    WHERE c.node_id = $1 AND NOT c.settled",
        changed!()
    ))
    .bind(node_id)
    .fetch_all(db)
    .await
}

// ------------------------------------------------------------------ terminals

/// The process of the console in which the client of a terminal waits for the stream of its server, `node_id`.
pub async fn console_of(db: impl PgExecutor<'_>, id: Uuid, node_id: Uuid) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT console_id FROM service_commands \
         WHERE id = $1 AND node_id = $2 AND console_id IS NOT NULL AND ended_at IS NULL \
           AND created_at > now() - make_interval(secs => $3)",
    )
    .bind(id)
    .bind(node_id)
    .bind(START_S)
    .fetch_optional(db)
    .await
}

/// What a server has reported of a terminal.
#[derive(Clone, Debug, FromRow)]
pub struct Told {
    pub ended: bool,
    pub problem: Option<String>,
    pub refused: Option<String>,
}

pub async fn told(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<Told>, sqlx::Error> {
    sqlx::query_as("SELECT ended_at IS NOT NULL AS ended, problem, refused FROM service_commands WHERE id = $1")
        .bind(id)
        .fetch_optional(db)
        .await
}

/// The stream of a terminal is there. Its server has all of it then, also what was secret.
pub async fn joined(db: impl PgExecutor<'_>, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE service_commands SET state = 'running', started_at = COALESCE(started_at, now()), \
                                     secret_key_id = NULL, secret_sealed = NULL \
         WHERE id = $1 AND ended_at IS NULL",
    )
    .bind(id)
    .execute(db)
    .await
    .map(|_| ())
}

/// Ends a terminal, unless its server has said the end of it before. What nobody knows of an end it may still say.
/// `ran`: its process has run, also when that is not written down yet.
pub async fn close(
    db: impl PgExecutor<'_>,
    id: Uuid,
    ran: bool,
    exit_code: Option<i32>,
    problem: Option<&str>,
) -> Result<Vec<Changed>, sqlx::Error> {
    sqlx::query_as(concat!(
        "WITH u AS (UPDATE service_commands c \
                    SET state = CASE WHEN $4::text IS NULL THEN 'ended' ELSE 'failed' END, exit_code = $3, \
                        problem = $4, ended_at = now(), \
                        started_at = CASE WHEN $2 THEN COALESCE(c.started_at, c.handed_at) END, \
                        settled = $4 IS DISTINCT FROM 'unknown_end', secret_key_id = NULL, secret_sealed = NULL \
                    WHERE c.id = $1 AND c.ended_at IS NULL",
        changed!()
    ))
    .bind(id)
    .bind(ran)
    .bind(exit_code)
    .bind(problem)
    .fetch_all(db)
    .await
}

/// Whether a server is there, as far as its reports tell.
pub async fn answers(db: impl PgExecutor<'_>, node_id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM nodes WHERE id = $1 AND health <> 'down' AND status <> 'removed')")
        .bind(node_id)
        .fetch_one(db)
        .await
}

/// Tells every console that there is something new of these.
pub async fn notify(db: impl PgExecutor<'_>, ids: &[Uuid]) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_notify($1, id::text) FROM UNNEST($2::uuid[]) AS t(id)")
        .bind(CHANNEL)
        .bind(ids)
        .execute(db)
        .await
        .map(|_| ())
}

/// Once a minute: what is secret of commands that can start no more, and those that were kept long enough.
pub async fn sweep(conn: &mut PgConnection) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE service_commands SET secret_key_id = NULL, secret_sealed = NULL \
         WHERE NOT settled AND secret_sealed IS NOT NULL AND created_at <= now() - make_interval(secs => $1)",
    )
    .bind(START_S)
    .execute(&mut *conn)
    .await?;
    sqlx::query("DELETE FROM service_commands WHERE ended_at <= now() - make_interval(secs => $1)")
        .bind(KEPT_S)
        .execute(conn)
        .await
        .map(|_| ())
}
