//! Commands in running containers (migrations 0140 and 0145, contracts exec.md and sandboxes.md): what somebody asked
//! for, the operation that a server gets of it, and what came of it. A terminal is one as well: without a time that it
//! has to end in, and with the process of the console that has its client. In a sandbox there are more kinds of such
//! operations ([`CommandKind`]).
//!
//! Lock order: the node, its sandboxes, then its commands. The approval that a command uses comes before them, and
//! after them when it is given back: then nobody holds it.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::compute::model::Window;
use crate::crypto::Sealed;
use crate::domain::{Actor, CommandKind};

/// A server has so long to start a command, when what it is to run in runs.
pub const START_S: i32 = 30;
/// Nobody can say any more how a command ended when its server has said nothing for so long: after it should have
/// started, and after its time was over.
const SILENCE_S: i32 = 60;
/// So long a command can be read after its end.
const KEPT_S: i32 = 3600;
/// And so long what is no command: whoever has asked for it is there.
const ANSWER_KEPT_S: i32 = 60;
/// Of the sandboxes of a project so many commands are kept for that hour, the newest, and so much of all that they have
/// printed: nobody counts what runs there one after the other.
const KEPT_MAX: i64 = 10_000;
const PRINTED_MAX_BYTES: i64 = 32 << 20;

/// NOTIFY when there is something new of a command: its id.
pub const CHANNEL: &str = "oxarium_commands";

/// What its server gets of a command, without what is secret.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Params {
    /// `None`: a shell, for a terminal.
    pub command: Option<Vec<String>>,
    /// `None`: a terminal, or a command that runs on until its sandbox ends.
    pub timeout_s: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal: Option<Window>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<InSandbox>,
}

/// What only a command in a sandbox can have.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct InSandbox {
    /// Where it begins. `None`: in the sandbox's own folder.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
    /// It runs on, and nobody waits for its end.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub detach: bool,
    /// Files come over its stream before it starts.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub takes_files: bool,
    /// Which files go over its stream after its end.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub collect: Vec<String>,
    /// Its sandbox ends with it.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub then_end: bool,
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

/// What the node, which the caller has locked, is busy with. Its sandboxes are not counted here ([`busy_with`]).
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
         FROM service_commands WHERE node_id = $1 AND NOT settled AND service_id IS NOT NULL",
    )
    .bind(node_id)
    .bind(instance_id)
    .bind(workspace_id)
    .fetch_one(db)
    .await
}

/// How many operations of this kind a sandbox, whose node the caller has locked, is busy with: commands and terminals
/// that may run in it, or files on their way.
pub async fn busy_with(db: impl PgExecutor<'_>, sandbox_id: Uuid, kind: CommandKind) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT count(*) FROM service_commands WHERE sandbox_id = $1 AND kind = $2 AND ended_at IS NULL")
        .bind(sandbox_id)
        .bind(kind.as_str())
        .fetch_one(db)
        .await
}

/// What a command runs in.
#[derive(Clone, Copy, Debug)]
pub enum Place {
    /// An instance of a service.
    Service {
        id: Uuid,
        instance_id: Uuid,
    },
    Sandbox(Uuid),
}

impl Place {
    /// `(service_id, sandbox_id, instance_id)`
    fn ids(self) -> (Option<Uuid>, Option<Uuid>, Uuid) {
        match self {
            Self::Service { id, instance_id } => (Some(id), None, instance_id),
            Self::Sandbox(id) => (None, Some(id), id),
        }
    }
}

pub struct NewCommand<'a> {
    pub id: Uuid,
    pub kind: CommandKind,
    pub workspace_id: Uuid,
    pub project_id: Uuid,
    pub environment_id: Uuid,
    pub place: Place,
    pub node_id: Uuid,
    /// `None`: a project's own code, which `by_name` names.
    pub by: Option<&'a Actor>,
    pub by_name: &'a str,
    pub approval_id: Option<Uuid>,
    /// The process of the console that has the client of its stream.
    pub console_id: Option<Uuid>,
    /// Of the operation: [`Params`] of a command.
    pub params: &'a Value,
    /// `env` and `stdin` as they go to its server.
    pub secret: &'a Sealed,
    /// Its server may start it for so long.
    pub start_s: i32,
}

macro_rules! command_columns {
    () => {
        "c.id, c.kind, c.environment_id, c.service_id, c.sandbox_id, c.instance_id, c.created_by_type, \
         c.created_by_id, c.params, c.handed_at IS NOT NULL AS handed, c.state, c.refused, c.exit_code, c.problem, \
         c.disk_full, c.stdout, c.stderr, c.truncated, c.created_at, c.started_at, c.ended_at, c.settled"
    };
}

pub async fn insert(db: impl PgExecutor<'_>, c: &NewCommand<'_>) -> Result<CommandRow, sqlx::Error> {
    let (service_id, sandbox_id, instance_id) = c.place.ids();
    sqlx::query_as(concat!(
        "INSERT INTO service_commands AS c (id, workspace_id, project_id, environment_id, service_id, instance_id, \
                                            node_id, created_by_type, created_by_id, created_by_name, approval_id, \
                                            console_id, params, secret_key_id, secret_sealed, sandbox_id, kind, \
                                            start_s) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18) \
         RETURNING ",
        command_columns!(),
        ", false AS overdue"
    ))
    .bind(c.id)
    .bind(c.workspace_id)
    .bind(c.project_id)
    .bind(c.environment_id)
    .bind(service_id)
    .bind(instance_id)
    .bind(c.node_id)
    .bind(c.by.map_or("app", |by| by.kind.as_str()))
    .bind(c.by.and_then(|by| by.id))
    .bind(c.by_name)
    .bind(c.approval_id)
    .bind(c.console_id)
    .bind(c.params)
    .bind(&c.secret.key_id)
    .bind(&c.secret.blob)
    .bind(sandbox_id)
    .bind(c.kind.as_str())
    .bind(c.start_s)
    .fetch_one(db)
    .await
}

/// Not `Debug`: a program may print what is secret.
#[derive(Clone, FromRow)]
pub struct CommandRow {
    pub id: Uuid,
    #[sqlx(try_from = "String")]
    pub kind: CommandKind,
    pub environment_id: Uuid,
    pub service_id: Option<Uuid>,
    pub sandbox_id: Option<Uuid>,
    pub instance_id: Uuid,
    created_by_type: String,
    created_by_id: Option<Uuid>,
    /// Of a command. Another kind has none of them.
    pub params: Json<Params>,
    /// Its server has been given it, so it may have run.
    pub handed: bool,
    pub state: String,
    /// The word of its server for why it did not start it.
    pub refused: Option<String>,
    pub exit_code: Option<i32>,
    pub problem: Option<String>,
    pub disk_full: bool,
    pub stdout: Option<Vec<u8>>,
    pub stderr: Option<Vec<u8>>,
    pub truncated: bool,
    pub created_at: OffsetDateTime,
    pub started_at: Option<OffsetDateTime>,
    pub ended_at: Option<OffsetDateTime>,
    /// Nothing more is to be heard of the operation. A command may run on then.
    pub settled: bool,
    /// It has not ended, and nothing is to be expected of its server any more ([`give_up`]).
    pub overdue: bool,
}

impl CommandRow {
    pub fn is_by(&self, actor: &Actor) -> bool {
        self.created_by_type == actor.kind.as_str() && self.created_by_id == actor.id
    }

    /// It runs on in its sandbox, and nobody waits for its end.
    pub fn detached(&self) -> bool {
        self.params.0.sandbox.as_ref().is_some_and(|of| of.detach)
    }
}

/// When a command that has not ended is given up: what no server was given in time, what its server did not start, and
/// what it has not told the end of. That of one with a stream is known to the process that has its client. With a
/// sandbox all that is in it ends: at once what its server will say nothing more of, and the rest when it has not said
/// that in time. `$1` is [`SILENCE_S`].
macro_rules! overdue {
    () => {
        "(c.ended_at IS NULL AND (COALESCE(now() >= CASE \
              WHEN c.handed_at IS NULL THEN c.created_at + make_interval(secs => c.start_s) \
              WHEN c.state = 'waiting' THEN c.created_at + make_interval(secs => c.start_s + $1) \
              WHEN c.console_id IS NULL \
                  THEN c.started_at + make_interval(secs => (c.params ->> 'timeout_s')::int + $1) END, false) \
          OR EXISTS (SELECT 1 FROM sandboxes s \
                     WHERE s.id = c.sandbox_id AND s.state = 'ended' \
                       AND (c.handed_at IS NULL OR c.settled OR s.ended_at <= now() - make_interval(secs => $1)))))"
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
         WHERE c.id = $2 AND c.console_id IS NULL \
           AND (c.ended_at IS NULL OR c.ended_at > now() - make_interval(secs => $3))"
    ))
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
    #[sqlx(try_from = "String")]
    pub kind: CommandKind,
    pub instance_id: Uuid,
    pub in_sandbox: bool,
    pub params: Value,
    /// The node may start it still.
    pub fresh: bool,
    /// The node has had it before.
    pub handed: bool,
    /// The console has the other end of its stream.
    pub stream: bool,
    /// Until when the node may start it.
    pub deadline: OffsetDateTime,
}

pub async fn open_on(db: impl PgExecutor<'_>, node_id: Uuid) -> Result<Vec<OpenCommand>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, kind, instance_id, sandbox_id IS NOT NULL AS in_sandbox, params, \
                handed_at IS NOT NULL AS handed, console_id IS NOT NULL AS stream, \
                created_at + make_interval(secs => start_s) AS deadline, \
                state = 'waiting' AND created_at > now() - make_interval(secs => start_s) AS fresh \
         FROM service_commands WHERE node_id = $1 AND NOT settled ORDER BY id",
    )
    .bind(node_id)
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
           AND created_at > now() - make_interval(secs => start_s) \
         RETURNING id, secret_key_id, secret_sealed",
    )
    .bind(ids)
    .bind(node_id)
    .fetch_all(db)
    .await
}

/// An operation that a node reports and can still say something new of.
#[derive(Clone, Copy, Debug, FromRow)]
pub struct Reported {
    pub id: Uuid,
    #[sqlx(try_from = "String")]
    pub kind: CommandKind,
    /// It has said that it is at work on it.
    pub ran: bool,
    pub in_sandbox: bool,
    /// A command that runs on, and nobody waits for its end.
    pub detached: bool,
}

/// Which of the operations that a node reports are commands. They stay locked.
pub async fn reported(db: impl PgExecutor<'_>, node_id: Uuid, ids: &[Uuid]) -> Result<Vec<Reported>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, kind, started_at IS NOT NULL AS ran, sandbox_id IS NOT NULL AS in_sandbox, \
                COALESCE((params->'sandbox'->'detach')::bool, false) AS detached \
         FROM service_commands WHERE id = ANY($1) AND node_id = $2 AND NOT settled ORDER BY id FOR UPDATE",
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
    /// The node has nothing more to say of the operation.
    pub settled: bool,
    pub exit_code: Option<i32>,
    pub problem: Option<&'static str>,
    pub refused: Option<String>,
    pub disk_full: bool,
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
    /// `None`: it is one in a sandbox.
    pub service_id: Option<Uuid>,
    pub service_name: Option<String>,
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
    /// Its node need not have it any longer.
    pub leaves: bool,
}

/// The end of a statement that begins with `WITH u AS (UPDATE service_commands c`: what it has changed.
macro_rules! changed {
    () => {
        " RETURNING c.*, old.ended_at IS NOT NULL AND old.problem IS NOT DISTINCT FROM new.problem AS again, \
                    new.settled AND NOT old.settled AND old.handed_at IS NOT NULL AS leaves) \
         SELECT u.id, u.workspace_id, u.project_id, u.environment_id, e.name AS environment_name, u.service_id, \
                v.name AS service_name, u.instance_id, u.created_by_type, u.created_by_id, u.created_by_name, \
                u.approval_id, u.console_id IS NOT NULL AS stream, u.exit_code, u.problem, u.started_at, u.ended_at, \
                u.again, u.leaves \
         FROM u JOIN environments e ON e.id = u.environment_id LEFT JOIN services v ON v.id = u.service_id \
         ORDER BY u.id"
    };
}

/// Writes down what a node says ([`reported`] has these commands locked). What was secret goes with its first word. One
/// that was given up comes back when its node speaks after all, but as running only once: not when its time is over.
pub async fn record(db: impl PgExecutor<'_>, news: &[News]) -> Result<Vec<Changed>, sqlx::Error> {
    let ids: Vec<Uuid> = news.iter().map(|n| n.id).collect();
    let states: Vec<&str> = news.iter().map(|n| n.state).collect();
    let settled: Vec<bool> = news.iter().map(|n| n.settled).collect();
    let exit_codes: Vec<Option<i32>> = news.iter().map(|n| n.exit_code).collect();
    let problems: Vec<Option<&str>> = news.iter().map(|n| n.problem).collect();
    let refused: Vec<Option<&str>> = news.iter().map(|n| n.refused.as_deref()).collect();
    let disks_full: Vec<bool> = news.iter().map(|n| n.disk_full).collect();
    let stdout: Vec<Option<&[u8]>> = news.iter().map(|n| n.stdout.as_deref()).collect();
    let stderr: Vec<Option<&[u8]>> = news.iter().map(|n| n.stderr.as_deref()).collect();
    let truncated: Vec<bool> = news.iter().map(|n| n.truncated).collect();
    sqlx::query_as(concat!(
        "WITH r AS (SELECT * FROM UNNEST($1::uuid[], $2::text[], $3::int[], $4::text[], $5::text[], $6::bytea[], \
                                         $7::bytea[], $8::bool[], $9::bool[], $10::bool[]) \
                    AS t(id, state, exit_code, problem, refused, stdout, stderr, truncated, settled, disk_full)), \
              u AS (UPDATE service_commands c \
                    SET state = r.state, exit_code = r.exit_code, problem = r.problem, refused = r.refused, \
                        stdout = r.stdout, stderr = r.stderr, truncated = r.truncated, disk_full = r.disk_full, \
                        secret_key_id = NULL, secret_sealed = NULL, \
                        started_at = CASE WHEN r.problem IN ('not_found', 'not_started') THEN NULL \
                                          WHEN r.state = 'running' THEN COALESCE(c.started_at, now()) \
                                          ELSE COALESCE(c.started_at, c.handed_at) END, \
                        ended_at = CASE WHEN r.state <> 'running' THEN now() END, \
                        settled = r.settled \
                    FROM r WHERE c.id = r.id AND NOT c.settled AND (r.settled OR c.started_at IS NULL)",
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
    .bind(&settled)
    .bind(&disks_full)
    .fetch_all(db)
    .await
}

/// How a command that ran on in a sandbox has ended, as its node says it with the sandbox.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RanOn {
    pub id: Uuid,
    pub sandbox_id: Uuid,
    pub exit_code: Option<i32>,
    /// A word when it has no exit code.
    pub problem: Option<&'static str>,
    pub disk_full: bool,
}

/// Writes down the ends of such commands. What the console has ended itself stays as it is.
pub async fn ran_on(db: impl PgExecutor<'_>, node_id: Uuid, ends: &[RanOn]) -> Result<Vec<Changed>, sqlx::Error> {
    let ids: Vec<Uuid> = ends.iter().map(|e| e.id).collect();
    let sandboxes: Vec<Uuid> = ends.iter().map(|e| e.sandbox_id).collect();
    let exit_codes: Vec<Option<i32>> = ends.iter().map(|e| e.exit_code).collect();
    let problems: Vec<Option<&str>> = ends.iter().map(|e| e.problem).collect();
    let disks_full: Vec<bool> = ends.iter().map(|e| e.disk_full).collect();
    sqlx::query_as(concat!(
        "WITH r AS (SELECT * FROM UNNEST($2::uuid[], $3::uuid[], $4::int[], $5::text[], $6::bool[]) \
                    AS t(id, sandbox_id, exit_code, problem, disk_full)), \
              u AS (UPDATE service_commands c \
                    SET state = CASE WHEN r.problem IS NULL THEN 'ended' ELSE 'failed' END, \
                        exit_code = r.exit_code, problem = r.problem, disk_full = r.disk_full, \
                        started_at = COALESCE(c.started_at, c.handed_at), ended_at = now(), settled = true, \
                        secret_key_id = NULL, secret_sealed = NULL \
                    FROM r \
                    WHERE c.id = r.id AND c.sandbox_id = r.sandbox_id AND c.node_id = $1 AND c.ended_at IS NULL \
                      AND c.handed_at IS NOT NULL AND (c.params->'sandbox'->'detach')::bool",
        changed!()
    ))
    .bind(node_id)
    .bind(&ids)
    .bind(&sandboxes)
    .bind(&exit_codes)
    .bind(&problems)
    .bind(&disks_full)
    .fetch_all(db)
    .await
}

/// What has become of a command that nobody has said the end of: what no server was given has not run and never will,
/// and what ran in a sandbox has ended with it.
macro_rules! unsaid {
    () => {
        "CASE WHEN c.handed_at IS NULL THEN 'not_started' \
              WHEN c.started_at IS NULL THEN 'unknown_end' \
              ELSE COALESCE((SELECT CASE WHEN s.ended_as IN ('out_of_memory', 'too_many_processes') THEN s.ended_as \
                                         ELSE 'container_ended' END \
                             FROM sandboxes s WHERE s.id = c.sandbox_id AND s.state = 'ended'), 'unknown_end') END"
    };
}

/// Which commands may be given up.
#[derive(Clone, Copy, Debug)]
pub enum Which<'a> {
    All,
    One(Uuid),
    /// Those in these sandboxes.
    In(&'a [Uuid]),
}

/// Ends what is overdue of these. How one ended that its server was given it may still say: it stays in the desired
/// state for that.
pub async fn give_up(db: impl PgExecutor<'_>, which: Which<'_>) -> Result<Vec<Changed>, sqlx::Error> {
    let (one, sandboxes) = match which {
        Which::All => (None, None),
        Which::One(id) => (Some(id), None),
        Which::In(sandboxes) => (None, Some(sandboxes)),
    };
    sqlx::query_as(concat!(
        "WITH u AS (UPDATE service_commands c \
                    SET state = 'failed', ended_at = now(), problem = ",
        unsaid!(),
        ", settled = c.settled OR c.handed_at IS NULL, secret_key_id = NULL, secret_sealed = NULL \
                    WHERE ($2::uuid IS NULL OR c.id = $2) AND ($3::uuid[] IS NULL OR c.sandbox_id = ANY($3)) AND ",
        overdue!(),
        changed!()
    ))
    .bind(SILENCE_S)
    .bind(one)
    .bind(sandboxes)
    .fetch_all(db)
    .await
}

/// Ends one that no server has been given yet: it has not run and never will. Nothing changes when it is too late.
pub async fn withdraw(db: impl PgExecutor<'_>, id: Uuid) -> Result<Vec<Changed>, sqlx::Error> {
    sqlx::query_as(concat!(
        "WITH u AS (UPDATE service_commands c \
                    SET state = 'failed', ended_at = now(), problem = 'not_started', settled = true, \
                        secret_key_id = NULL, secret_sealed = NULL \
                    WHERE c.id = $1 AND c.handed_at IS NULL AND c.ended_at IS NULL",
        changed!()
    ))
    .bind(id)
    .fetch_all(db)
    .await
}

/// Whether its server has been told already to end a command.
pub async fn is_ending(db: impl PgExecutor<'_>, sandbox_id: Uuid, id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM service_commands \
                        WHERE sandbox_id = $1 AND kind = 'sandbox.command' AND NOT settled \
                          AND params->>'do' = 'end' AND params->>'command_id' = $2::uuid::text)",
    )
    .bind(sandbox_id)
    .bind(id)
    .fetch_one(db)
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
           AND created_at > now() - make_interval(secs => start_s)",
    )
    .bind(id)
    .bind(node_id)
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

/// Once a minute: what is secret of commands that can start no more, those that were kept long enough, and what a
/// project's sandboxes have too much of. Of an operation that was no command nothing is kept.
pub async fn sweep(conn: &mut PgConnection) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE service_commands SET secret_key_id = NULL, secret_sealed = NULL \
         WHERE NOT settled AND secret_sealed IS NOT NULL AND created_at <= now() - make_interval(secs => start_s)",
    )
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "DELETE FROM service_commands \
         WHERE ended_at <= now() - make_interval(secs => $1) \
            OR (kind <> 'instance.exec' AND ended_at <= now() - make_interval(secs => $2))",
    )
    .bind(KEPT_S)
    .bind(ANSWER_KEPT_S)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "DELETE FROM service_commands c \
         USING (SELECT id, row_number() OVER (PARTITION BY project_id ORDER BY ended_at DESC, id) AS nth \
                FROM service_commands WHERE sandbox_id IS NOT NULL AND ended_at IS NOT NULL) k \
         WHERE k.id = c.id AND k.nth > $1",
    )
    .bind(KEPT_MAX)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "UPDATE service_commands c SET stdout = NULL, stderr = NULL, truncated = true \
         FROM (SELECT id, sum(octet_length(COALESCE(stdout, '')) + octet_length(COALESCE(stderr, ''))) \
                              OVER (PARTITION BY project_id ORDER BY ended_at DESC, id) AS bytes \
               FROM service_commands WHERE sandbox_id IS NOT NULL AND ended_at IS NOT NULL) k \
         WHERE k.id = c.id AND k.bytes > $1 AND (c.stdout <> '' OR c.stderr <> '')",
    )
    .bind(PRINTED_MAX_BYTES)
    .execute(conn)
    .await
    .map(|_| ())
}
