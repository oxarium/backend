//! Commands in running containers (contracts exec.md and sandboxes.md), between the console and the servers: what a
//! server gets of them with its desired state, what its reports say of them, and the calls that wait for that.
//! Terminals are among them; what goes through one is [`crate::compute::terminal`]'s.
//!
//! Each command is an operation of its server, but in a table of its own ([`repo::commands`]): the operators' view of a
//! server lists the others, and what somebody runs in a container is not for them.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use data_encoding::BASE64;
use serde_json::{Map, Value, json};
use sqlx::PgConnection;
use time::OffsetDateTime;
use tokio::sync::watch;
use tokio::time::{Instant, sleep_until, timeout};
use uuid::Uuid;

use crate::compute::terminal::{Expected, Stream, Terminals};
use crate::crypto::{Aad, Sealed};
use crate::domain::{Actor, CommandKind};
use crate::effects::Effects;
use crate::error::{AppError, AppResult};
use crate::fleet::model::{DesiredOperation, OperationReport, ReportedOperationState};
use crate::http::inflight::Slot;
use crate::repo::audit::Resource;
use crate::repo::commands::{Changed, CommandRow, News, OpenCommand, Params, RanOn, Reported, Secret, Told, Which};
use crate::repo::{self};
use crate::service::AuditCtx;
use crate::service::sandbox_files::Files;
use crate::state::AppState;

/// What is kept of what a command prints: the end of each of its two streams.
const OUTPUT_MAX: usize = 64 * 1024;
/// So many calls wait for one command. One more is answered with what is known.
const WAITING_MAX: usize = 8;
/// A call that waits looks for itself so often: a wake-up can get lost.
const LOOK_AGAIN: Duration = Duration::from_secs(3);
/// The word for an end that nobody can say more of.
pub const UNKNOWN_END: &str = "unknown_end";

/// A server that has just asked for a stream has it by then.
const UPGRADES_WITHIN: Duration = Duration::from_secs(5);

/// The commands that calls of this process wait for, its terminals, and the files that go through it.
#[derive(Default)]
pub struct Exec {
    waiting: Mutex<HashMap<Uuid, watch::Sender<()>>>,
    pub terminals: Terminals,
    pub files: Files,
}

impl Exec {
    fn lock(&self) -> MutexGuard<'_, HashMap<Uuid, watch::Sender<()>>> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn follow(&self, id: Uuid) -> Option<watch::Receiver<()>> {
        let mut waiting = self.lock();
        waiting.retain(|_, news| news.receiver_count() > 0);
        let news = waiting.entry(id).or_default();
        (news.receiver_count() < WAITING_MAX).then(|| news.subscribe())
    }

    /// There is something new of these commands.
    pub fn news(&self, ids: &[Uuid]) {
        let waiting = self.lock();
        for news in ids.iter().filter_map(|id| waiting.get(id)) {
            news.send_replace(());
        }
    }
}

/// The stream of an operation that its server has still to open.
pub struct Coming {
    /// Of the operation.
    pub id: Uuid,
    expected: Expected,
    /// Its server has reported something of it.
    news: Option<watch::Receiver<()>>,
    until: Instant,
}

/// Why there is no stream.
pub enum NoStream {
    /// Nothing has begun, and nothing will.
    NotStarted,
    /// The operation has ended before.
    Ended(Told),
    /// What it belongs to is deleted, and it with that.
    Gone,
    /// It may have begun.
    Lost,
}

impl Coming {
    /// Its server is only told of the operation afterwards: it may ask for the stream at once.
    pub fn new(state: &AppState, node_id: Uuid, until: Instant) -> Self {
        let (id, exec) = (Uuid::now_v7(), &state.compute.exec);
        Self { id, expected: exec.terminals.expect(id, node_id), news: exec.follow(id), until }
    }

    pub async fn opened(&mut self, state: &AppState) -> Result<Stream, NoStream> {
        loop {
            let now = Instant::now();
            if now >= self.until {
                // A server asks for the stream before it starts anything, and from now on it asks in vain.
                if self.expected.give_up() {
                    return Err(NoStream::NotStarted);
                }
                return match timeout(UPGRADES_WITHIN, &mut self.expected.stream).await {
                    Ok(Ok(stream)) => Ok(stream),
                    _ => Err(NoStream::Lost),
                };
            }
            let news = self.news.as_mut();
            let news = async move {
                match news {
                    Some(news) => news.changed().await.is_ok(),
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                stream = &mut self.expected.stream => return stream.map_err(|_| NoStream::Lost),
                _ = news => {}
                () = sleep_until(self.until.min(now + LOOK_AGAIN)) => {}
            }
            match repo::commands::told(&state.db, self.id).await {
                Ok(Some(told)) if !told.ended => {}
                Ok(Some(told)) => return Err(NoStream::Ended(told)),
                Ok(None) => return Err(NoStream::Gone),
                Err(err) => tracing::warn!(command = %self.id, error = %err, "looking at an operation failed"),
            }
        }
    }

    /// From now on its server asks in vain, and starts nothing.
    pub fn give_up(&self) {
        self.expected.give_up();
    }
}

// ------------------------------------------------------------------ to the server

/// Seals what is secret of a command as its server gets it.
pub fn seal(state: &AppState, id: Uuid, env: &BTreeMap<String, String>, stdin: Option<&str>) -> AppResult<Sealed> {
    sealed(state, id, &json!({ "env": env, "stdin": stdin.map(|text| BASE64.encode(text.as_bytes())) }))
}

/// The same for an operation that has nothing secret: that its server has not been given it yet is told by this.
pub fn seal_nothing(state: &AppState, id: Uuid) -> AppResult<Sealed> {
    sealed(state, id, &json!({}))
}

fn sealed(state: &AppState, id: Uuid, secret: &Value) -> AppResult<Sealed> {
    let mut plain = serde_json::to_vec(secret).map_err(AppError::internal)?;
    let sealed = state.keyring.seal(&plain, Aad::ServiceCommand { command_id: id });
    plain.fill(0);
    sealed
}

fn open(state: &AppState, secret: &Secret) -> AppResult<Map<String, Value>> {
    let aad = Aad::ServiceCommand { command_id: secret.id };
    let mut plain = state.keyring.open(&secret.secret_key_id, &secret.secret_sealed, aad)?;
    let opened = serde_json::from_slice(&plain).map_err(AppError::internal);
    plain.fill(0);
    opened
}

/// What a node gets of a command, or of another operation of this table, without what is secret. `fresh`: it may still
/// start it. Afterwards one in a sandbox stays without its words: there may be a thousand of them on one node.
fn order(c: &OpenCommand, fresh: bool) -> serde_json::Result<Value> {
    if c.kind != CommandKind::Exec {
        let mut order = c.params.clone();
        if let Some(order) = order.as_object_mut() {
            order.insert("instance_id".to_owned(), json!(c.instance_id));
            if let Some(path) = order.get_mut("path").filter(|_| !fresh) {
                *path = json!("");
            }
        }
        return Ok(order);
    }
    let Params { command, timeout_s, terminal, sandbox } = serde_json::from_value(c.params.clone())?;
    let mut order = json!({
        "instance_id": c.instance_id,
        "command": if fresh || !c.in_sandbox { command } else { Some(Vec::new()) },
        "env": {},
        "stdin": null,
        "terminal": terminal,
        "timeout_s": timeout_s,
        "stream": c.stream,
    });
    if let (Some(order), Value::Object(more)) = (order.as_object_mut(), json!(sandbox)) {
        order.extend(more);
    }
    Ok(order)
}

/// The commands of a node as operations of its desired state. One that the node has had stays there until it has told
/// the end, for it to speak of, but without what is secret and with a deadline that is long over: a node that never got
/// it, or that has lost it, must not start it then.
pub async fn operations(
    state: &AppState,
    node_id: Uuid,
    commands: Vec<OpenCommand>,
) -> AppResult<Vec<DesiredOperation>> {
    let fresh: Vec<Uuid> = commands.iter().filter(|c| c.fresh).map(|c| c.id).collect();
    let given = match fresh.is_empty() {
        true => Vec::new(),
        false => repo::commands::hand_out(&state.db, node_id, &fresh).await?,
    };
    let mut given: HashMap<Uuid, Secret> = given.into_iter().map(|secret| (secret.id, secret)).collect();
    let mut operations = Vec::with_capacity(commands.len());
    for c in commands {
        let (id, secret) = (c.id, given.remove(&c.id));
        if secret.is_none() && !c.handed {
            continue;
        }
        let mut params = order(&c, secret.is_some()).map_err(AppError::internal)?;
        let mut deadline = OffsetDateTime::UNIX_EPOCH;
        match secret.map(|secret| open(state, &secret)) {
            Some(Ok(secret)) => {
                deadline = c.deadline;
                if let Some(params) = params.as_object_mut() {
                    params.extend(secret);
                }
            }
            // It ends as one that did not start.
            Some(Err(err)) => tracing::error!(command = %id, error = ?err, "what is secret of a command is unreadable"),
            None => {}
        }
        operations.push(DesiredOperation { id, kind: c.kind.as_str().to_owned(), params, deadline });
    }
    Ok(operations)
}

// ------------------------------------------------------------------ from the server

/// What a report has told of commands.
#[derive(Debug, Default)]
pub struct Heard {
    /// Those with something new.
    pub of: Vec<Uuid>,
    /// The node has said all that it can of one of them, and need not have it any longer.
    pub ended: bool,
}

impl Heard {
    fn from(changed: &[Changed]) -> Self {
        Self { of: changed.iter().map(|c| c.id).collect(), ended: changed.iter().any(|c| c.leaves) }
    }
}

/// Takes the commands out of the operations that a node reports, and writes down what is new of them.
pub async fn heard(conn: &mut PgConnection, node_id: Uuid, operations: &mut Vec<OperationReport>) -> AppResult<Heard> {
    if operations.is_empty() {
        return Ok(Heard::default());
    }
    let ids: Vec<Uuid> = operations.iter().map(|o| o.id).collect();
    let open: HashMap<Uuid, Reported> =
        repo::commands::reported(&mut *conn, node_id, &ids).await?.into_iter().map(|of| (of.id, of)).collect();
    if open.is_empty() {
        return Ok(Heard::default());
    }
    let mut news = Vec::with_capacity(open.len());
    for operation in std::mem::take(operations) {
        match open.get(&operation.id) {
            Some(of) if of.kind == CommandKind::Exec => news.push(said(operation, of)),
            Some(_) => news.push(done(operation)),
            None => operations.push(operation),
        }
    }
    let changed = repo::commands::record(&mut *conn, &news).await?;
    follow_up(conn, &changed).await?;
    Ok(Heard::from(&changed))
}

/// What a node's word of a command means.
fn said(OperationReport { id, state, message, result }: OperationReport, of: &Reported) -> News {
    let result = result.unwrap_or_default();
    let exit_code = result.get("exit_code").and_then(Value::as_i64).and_then(|code| i32::try_from(code).ok());
    let is = |name: &str| result.get(name).and_then(Value::as_bool).unwrap_or(false);
    let failed = |problem| News { id, state: "failed", settled: true, problem: Some(problem), ..News::default() };
    let word = message.as_deref().unwrap_or_default();
    let mut news = match (state, exit_code) {
        (ReportedOperationState::Running, _) => return News { id, state: "running", ..News::default() },
        (ReportedOperationState::Succeeded, Some(_)) => {
            News { id, state: "ended", settled: true, exit_code, ..News::default() }
        }
        // It runs on. Its end comes with its sandbox ([`ran_on`]).
        (ReportedOperationState::Succeeded, None) if of.detached && is("started") => {
            return News { id, state: "running", settled: true, ..News::default() };
        }
        _ => match problem(word, of.in_sandbox) {
            Some(problem) => failed(problem),
            None if REFUSALS.contains(&word) || (!of.ran && does_not_know(word)) => {
                News { refused: Some(word.chars().take(64).collect()), ..failed("not_started") }
            }
            None => failed(UNKNOWN_END),
        },
    };
    let (stdout, more_out) = output(&result, "stdout");
    let (stderr, more_err) = output(&result, "stderr");
    // A node that was started anew since then has no output any more, and what is not here was in front of it.
    let has_run = news.refused.is_none() && !matches!(news.problem, Some("not_found" | UNKNOWN_END));
    let lost = has_run && stdout.is_none() && stderr.is_none();
    news.truncated = is("truncated") || more_out || more_err || lost;
    news.disk_full = of.in_sandbox && is("disk_full");
    News { stdout, stderr, ..news }
}

/// The words of a node for why a command has no exit code. In a sandbox there are more.
fn problem(word: &str, in_sandbox: bool) -> Option<&'static str> {
    let of_every = ["not_found", "timed_out", "container_ended"];
    let of_sandboxes = ["out_of_memory", "too_many_processes"].into_iter().filter(|_| in_sandbox);
    of_every.into_iter().chain(of_sandboxes).find(|known| *known == word)
}

/// What a node's word of another operation in a sandbox means: it has done it, or not and why.
fn done(OperationReport { id, state, message, result }: OperationReport) -> News {
    let result = result.unwrap_or_default();
    match state {
        ReportedOperationState::Running => News { id, state: "running", ..News::default() },
        ReportedOperationState::Succeeded => {
            let ((stdout, more_out), (stderr, more_err)) = (output(&result, "stdout"), output(&result, "stderr"));
            let truncated = more_out || more_err || result.get("truncated").and_then(Value::as_bool).unwrap_or(false);
            News { id, state: "ended", settled: true, stdout, stderr, truncated, ..News::default() }
        }
        ReportedOperationState::Failed => News {
            id,
            state: "failed",
            settled: true,
            problem: Some("not_started"),
            refused: Some(message.unwrap_or_default().chars().take(64).collect()),
            ..News::default()
        },
    }
}

/// Of so many commands that ran on in a sandbox a node says the end in one report.
const ENDS_MAX: usize = 20;

/// The ends of commands that ran on in a sandbox, as its node says them in the block of the sandbox.
pub fn ends(sandbox_id: Uuid, block: &Value) -> Vec<RanOn> {
    let said = block.get("commands").and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default();
    let disk_full = block.get("disk_full").and_then(Value::as_bool).unwrap_or(false);
    let one = |of: &Value| {
        let id = of.get("id").and_then(Value::as_str).and_then(|id| Uuid::parse_str(id).ok())?;
        let code = of.get("exit_code").and_then(Value::as_i64).and_then(|code| i32::try_from(code).ok());
        let word = of.get("problem").and_then(Value::as_str);
        let (exit_code, problem) = match (word, code) {
            (Some(word), _) => (None, problem(word, true).or(Some(UNKNOWN_END))),
            (None, None) => (None, Some(UNKNOWN_END)),
            (None, code) => (code, None),
        };
        Some(RanOn { id, sandbox_id, exit_code, problem, disk_full })
    };
    said.iter().take(ENDS_MAX).filter_map(one).collect()
}

/// Writes them down. The caller has the node locked.
pub async fn ran_on(conn: &mut PgConnection, node_id: Uuid, ends: &[RanOn]) -> Result<Heard, sqlx::Error> {
    if ends.is_empty() {
        return Ok(Heard::default());
    }
    let changed = repo::commands::ran_on(&mut *conn, node_id, ends).await?;
    follow_up(conn, &changed).await?;
    Ok(Heard::from(&changed))
}

/// Ends a command that its server has not been given yet, and answers whether that was in time.
pub async fn withdraw(conn: &mut PgConnection, id: Uuid) -> Result<bool, sqlx::Error> {
    let changed = repo::commands::withdraw(&mut *conn, id).await?;
    follow_up(conn, &changed).await?;
    Ok(!changed.is_empty())
}

/// Sandboxes have ended, and with each of them what was in it. Answers with the commands that end with that.
pub async fn end_in(conn: &mut PgConnection, sandboxes: &[Uuid]) -> Result<Vec<Uuid>, sqlx::Error> {
    let changed = repo::commands::give_up(&mut *conn, Which::In(sandboxes)).await?;
    follow_up(conn, &changed).await?;
    Ok(changed.iter().map(|c| c.id).collect())
}

/// The words of a node for a command that has not run and never will. It may have been at work on it before.
const REFUSALS: [&str; 5] = ["not_an_app", "not_running", "too_many", "no_shell", "not_started"];

/// Those of an agent that knows no commands: an older one in the place of the one that was there.
fn does_not_know(word: &str) -> bool {
    word == "unsupported_operation" || word == "deadline_exceeded" || word.starts_with("invalid_operation")
}

/// The end of one of the streams, and whether there was more.
fn output(result: &Value, name: &str) -> (Option<Vec<u8>>, bool) {
    let text = result.get(name).and_then(Value::as_str);
    let Some(mut bytes) = text.and_then(|text| BASE64.decode(text.as_bytes()).ok()) else { return (None, false) };
    let more = bytes.len().saturating_sub(OUTPUT_MAX);
    bytes.drain(..more);
    (Some(bytes), more > 0)
}

/// What the change of a command brings with it: the audit log has its end, whoever waits hears of it, and one that has
/// not run has not used up its approval. What is done in a sandbox is not for the audit log (sandboxes.md "Who").
async fn follow_up(conn: &mut PgConnection, changed: &[Changed]) -> Result<(), sqlx::Error> {
    if changed.is_empty() {
        return Ok(());
    }
    for c in changed {
        let Some(ended_at) = c.ended_at.filter(|_| !c.again) else { continue };
        let (Some(service_id), Some(service_name)) = (c.service_id, c.service_name.as_deref()) else { continue };
        let by = Actor::from_columns(&c.created_by_type, c.created_by_id, c.created_by_name.clone());
        // Not whoever made the console look: they have nothing to do with it.
        let audit = AuditCtx { actor: by, ip: None, reason: None };
        let event = audit
            .event(Some(c.workspace_id), if c.stream { "service.terminal_closed" } else { "service.exec_ended" })
            .resource(Resource::new("service", service_id, service_name))
            .project(c.project_id)
            .meta(json!({
                "environment_id": c.environment_id,
                "environment_name": c.environment_name,
                "command_id": c.id,
                "instance_id": c.instance_id,
                "exit_code": c.exit_code,
                "problem": c.problem,
                "duration_s": c.started_at.map(|at| (ended_at - at).whole_seconds()),
            }));
        repo::audit::insert(&mut *conn, &event).await?;
    }
    let unused = changed.iter().filter(|c| c.problem.as_deref() == Some("not_started"));
    let unused: Vec<Uuid> = unused.filter_map(|c| c.approval_id).collect();
    if !unused.is_empty() {
        repo::approvals::give_back(&mut *conn, &unused).await?;
    }
    let ids: Vec<Uuid> = changed.iter().map(|c| c.id).collect();
    repo::commands::notify(conn, &ids).await
}

// ------------------------------------------------------------------ to the caller

/// A command as it is now. With that an overdue one has ended.
pub async fn look(state: &AppState, id: Uuid) -> AppResult<Option<CommandRow>> {
    let command = repo::commands::get(&state.db, id).await?;
    if !command.as_ref().is_some_and(|c| c.overdue) {
        return Ok(command);
    }
    give_up(state, Which::One(id)).await?;
    Ok(repo::commands::get(&state.db, id).await?)
}

/// Waits until `command` has ended, or until `until`, and answers with the newest that is known of it. A call that
/// waits has no connection of the database and no slot. Nor does it hold up a restart, of the console or of its
/// database.
pub async fn ended(state: &AppState, command: CommandRow, until: Instant, slot: Option<&Slot>) -> CommandRow {
    let id = command.id;
    news_of(state, id, command, |command| command.ended_at.is_some(), || look(state, id), until, slot).await
}

/// Waits like that for anything that the servers' reports tell something new of: until it is `done`, or gone.
pub async fn news_of<T, F, Fut>(
    state: &AppState,
    id: Uuid,
    mut of: T,
    done: fn(&T) -> bool,
    look: F,
    until: Instant,
    slot: Option<&Slot>,
) -> T
where
    F: Fn() -> Fut,
    Fut: Future<Output = AppResult<Option<T>>>,
{
    let Some(mut news) = state.compute.exec.follow(id) else { return of };
    let mut shutdown = state.fleet.shutdown.subscribe();
    loop {
        match look().await {
            Ok(Some(newest)) => of = newest,
            Ok(None) => return of,
            Err(err) => tracing::warn!(%id, error = ?err, "looking for news of a command or a sandbox failed"),
        }
        let now = Instant::now();
        if done(&of) || now >= until || *shutdown.borrow() || state.hold.held() {
            return of;
        }
        if let Some(slot) = slot {
            slot.release();
        }
        tokio::select! {
            _ = news.changed() => {}
            _ = shutdown.changed() => {}
            () = tokio::time::sleep_until(until.min(now + LOOK_AGAIN)) => {}
        }
        if let Some(slot) = slot
            && slot.reacquire().await.is_err()
        {
            return of;
        }
    }
}

/// A server is taken away, and nobody will say any more how what runs there ends. The caller has it locked.
pub async fn forget_node(conn: &mut PgConnection, node_id: Uuid) -> Result<(), sqlx::Error> {
    let changed = repo::commands::forget_node(&mut *conn, node_id).await?;
    follow_up(conn, &changed).await
}

async fn give_up(state: &AppState, which: Which<'_>) -> AppResult<()> {
    let mut tx = state.db.begin().await?;
    let changed = repo::commands::give_up(&mut *tx, which).await?;
    follow_up(&mut tx, &changed).await?;
    let commands = changed.iter().map(|c| c.id).collect();
    Effects { commands, ..Effects::default() }.commit(state, tx).await
}

/// Writes down how a terminal has ended, unless its server has said that before. Its server need not have it any longer
/// then, but for an end that nobody knows: that it may still tell.
pub async fn close(
    state: &AppState,
    (id, node_id): (Uuid, Uuid),
    ran: bool,
    exit_code: Option<i32>,
    problem: Option<&str>,
) -> AppResult<()> {
    let mut tx = state.db.begin().await?;
    repo::fleet::lock_nodes(&mut tx, &[node_id]).await?;
    let changed = repo::commands::close(&mut *tx, id, ran, exit_code, problem).await?;
    follow_up(&mut tx, &changed).await?;
    let mut effects = Effects::default();
    if changed.iter().any(|c| c.leaves) {
        effects.bumped = repo::fleet::bump_generations(&mut tx, &[node_id], false).await?;
    }
    effects.commit(state, tx).await
}

/// Every minute ([`crate::compute::maintenance`]).
pub async fn maintenance(state: &AppState) {
    let swept = async {
        give_up(state, Which::All).await?;
        let mut conn = state.db.acquire().await?;
        repo::commands::sweep(&mut conn).await?;
        conn.done();
        Ok::<(), AppError>(())
    };
    if let Err(err) = swept.await {
        tracing::warn!(error = ?err, "ending and deleting commands failed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn word(state: ReportedOperationState, message: Option<&str>, result: Value) -> OperationReport {
        OperationReport { id: Uuid::nil(), state, message: message.map(str::to_owned), result: Some(result) }
    }

    fn of(in_sandbox: bool, detached: bool, ran: bool) -> Reported {
        Reported { id: Uuid::nil(), kind: CommandKind::Exec, ran, in_sandbox, detached }
    }

    fn heard(state: ReportedOperationState, message: Option<&str>, result: Value, ran: bool) -> News {
        said(word(state, message, result), &of(false, false, ran))
    }

    #[test]
    fn what_a_server_says() {
        use ReportedOperationState::{Failed, Running, Succeeded};
        let news = heard(Running, None, Value::Null, false);
        assert_eq!((news.state, news.problem, news.settled), ("running", None, false));
        let news = heard(Succeeded, None, json!({ "exit_code": 137, "stdout": "aGk=", "stderr": "" }), true);
        assert_eq!((news.state, news.exit_code, news.problem), ("ended", Some(137), None));
        assert!(news.settled && !news.disk_full);
        assert_eq!((news.stdout.as_deref(), news.stderr.as_deref()), (Some(b"hi".as_slice()), Some(b"".as_slice())));
        assert!(!news.truncated);
        // Its output is gone when the agent was started anew before it could tell.
        let news = heard(Succeeded, None, json!({ "exit_code": 0 }), true);
        assert_eq!((news.state, news.exit_code, news.truncated), ("ended", Some(0), true));
        let news = heard(Failed, Some("container_ended"), Value::Null, true);
        assert_eq!((news.problem, news.stdout.is_none(), news.truncated), (Some("container_ended"), true, true));
        // Without a word of how it ended nobody knows it.
        assert_eq!(heard(Succeeded, None, Value::Null, true).problem, Some("unknown_end"));
        // What it had printed until then is kept.
        let news = heard(Failed, Some("timed_out"), json!({ "exit_code": null, "stdout": "aGk=" }), true);
        assert_eq!((news.state, news.exit_code, news.problem), ("failed", None, Some("timed_out")));
        assert_eq!(news.stdout.as_deref(), Some(b"hi".as_slice()));
        let failed = |word, ran| {
            let news = heard(Failed, Some(word), Value::Null, ran);
            (news.problem.unwrap_or_default(), news.refused)
        };
        assert_eq!(failed("not_found", false), ("not_found", None));
        assert_eq!(failed("container_ended", true), ("container_ended", None));
        assert_eq!(failed("too_many", false), ("not_started", Some("too_many".into())));
        // It was at work on it, and restarted just before the start.
        assert_eq!(failed("not_started", true), ("not_started", Some("not_started".into())));
        assert_eq!(failed("unsupported_operation", false), ("not_started", Some("unsupported_operation".into())));
        assert_eq!(failed("invalid_operation: env", false).0, "not_started");
        // What an older agent says of one that another was at work on tells nothing.
        assert_eq!(failed("unsupported_operation", true), ("unknown_end", None));
        assert_eq!(failed("interrupted: the agent restarted", false), ("unknown_end", None));
        assert_eq!(failed("", false), ("unknown_end", None));
        // In a service's container these are no words.
        assert_eq!(failed("out_of_memory", true), ("unknown_end", None));
        assert_eq!(heard(Succeeded, None, json!({ "started": true }), false).problem, Some("unknown_end"));
    }

    #[test]
    fn what_a_server_says_of_one_in_a_sandbox() {
        use ReportedOperationState::{Failed, Running, Succeeded};
        let heard = |state, message, result| said(word(state, message, result), &of(true, false, true));
        let news = heard(Failed, Some("out_of_memory"), json!({ "stdout": "aGk=", "disk_full": true }));
        assert_eq!((news.problem, news.disk_full, news.truncated), (Some("out_of_memory"), true, false));
        assert_eq!(news.stdout.as_deref(), Some(b"hi".as_slice()));
        let news = heard(Failed, Some("too_many_processes"), Value::Null);
        assert_eq!((news.problem, news.truncated), (Some("too_many_processes"), true));
        // Only one that was to run on has begun with that, and has nothing more to say.
        assert_eq!(heard(Succeeded, None, json!({ "started": true })).problem, Some("unknown_end"));
        let detached = |state, message, result| said(word(state, message, result), &of(true, true, false));
        let news = detached(Succeeded, None, json!({ "started": true }));
        assert_eq!((news.state, news.settled, news.problem), ("running", true, None));
        assert!(!detached(Running, None, Value::Null).settled);
        assert_eq!(detached(Failed, Some("not_found"), Value::Null).problem, Some("not_found"));
        assert_eq!(detached(Succeeded, None, json!({ "started": 1 })).problem, Some("unknown_end"));
        let news = detached(Failed, Some("not_running"), Value::Null);
        assert_eq!((news.problem, news.refused.as_deref()), (Some("not_started"), Some("not_running")));

        // Another operation is done, or it is not.
        let news = done(word(Succeeded, None, json!({ "running": true, "stdout": "aGk=", "truncated": true })));
        assert_eq!((news.state, news.settled, news.exit_code, news.truncated), ("ended", true, None, true));
        assert_eq!((news.stdout.as_deref(), news.stderr), (Some(b"hi".as_slice()), None));
        let news = done(word(Failed, Some(&"disk_full ".repeat(20)), Value::Null));
        assert_eq!((news.state, news.settled, news.refused.map(|w| w.len())), ("failed", true, Some(64)));
        assert!(!done(word(Running, None, Value::Null)).settled);
    }

    #[test]
    fn the_ends_of_those_that_ran_on() {
        let (sandbox, id) = (Uuid::now_v7(), Uuid::now_v7());
        let of = |said: Value| {
            let ends = ends(sandbox, &json!({ "disk_full": true, "commands": said }));
            assert!(ends.iter().all(|of| of.sandbox_id == sandbox && of.disk_full));
            ends.into_iter().map(|of| (of.id, of.exit_code, of.problem)).collect::<Vec<_>>()
        };
        assert_eq!(of(json!([{ "id": id, "exit_code": 143, "problem": null }])), [(id, Some(143), None)]);
        for (said, problem) in [
            (json!({ "id": id, "exit_code": null, "problem": "timed_out" }), "timed_out"),
            (json!({ "id": id, "exit_code": 0, "problem": "too_many_processes" }), "too_many_processes"),
            (json!({ "id": id, "exit_code": 0, "problem": "<b>pay here</b>" }), "unknown_end"),
            (json!({ "id": id, "exit_code": 1_u64 << 40 }), "unknown_end"),
            (json!({ "id": id }), "unknown_end"),
        ] {
            assert_eq!(of(json!([said])), [(id, None, Some(problem))], "{said}");
        }
        assert!(of(json!([{ "id": "x", "exit_code": 0 }, 7, null])).is_empty());
        assert!(of(json!("all of them")).is_empty() && ends(sandbox, &Value::Null).is_empty());
        assert_eq!(of(json!(vec![json!({ "id": id, "exit_code": 0 }); 30])).len(), ENDS_MAX);
    }

    /// What a server gets of a command in a service is what it has always been.
    #[test]
    fn what_a_server_gets_of_one() {
        let instance_id = Uuid::now_v7();
        let open = |kind, in_sandbox, params: Value| OpenCommand {
            id: Uuid::nil(),
            kind,
            instance_id,
            in_sandbox,
            params,
            fresh: true,
            handed: false,
            stream: false,
            deadline: OffsetDateTime::UNIX_EPOCH,
        };
        let get = |c: &OpenCommand, fresh| order(c, fresh).unwrap_or_else(|e| panic!("{e}"));
        let plain = json!({ "command": ["ls", "-l"], "timeout_s": 60 });
        let mut order = json!({
            "instance_id": instance_id, "command": ["ls", "-l"], "env": {}, "stdin": null, "terminal": null,
            "timeout_s": 60, "stream": false,
        });
        let of_a_service = open(CommandKind::Exec, false, plain.clone());
        assert_eq!([get(&of_a_service, true), get(&of_a_service, false)], [order.clone(), order.clone()]);
        assert_eq!(get(&open(CommandKind::Exec, true, plain), true), order);

        let sandbox = json!({ "folder": "/srv", "detach": true });
        let of = json!({ "command": ["ls", "-l"], "timeout_s": 60, "sandbox": sandbox });
        let in_a_sandbox = open(CommandKind::Exec, true, of);
        order["folder"] = json!("/srv");
        order["detach"] = json!(true);
        assert_eq!(get(&in_a_sandbox, true), order);
        order["command"] = json!([]);
        assert_eq!(get(&in_a_sandbox, false), order);

        let look = open(CommandKind::Control, true, json!({ "command_id": instance_id, "do": "look" }));
        let order = json!({ "instance_id": instance_id, "command_id": instance_id, "do": "look" });
        assert_eq!([get(&look, true), get(&look, false)], [order.clone(), order]);
        let file = open(CommandKind::File, true, json!({ "path": "a.txt", "bytes": 7, "do": "put" }));
        let mut order = json!({ "instance_id": instance_id, "path": "a.txt", "bytes": 7, "do": "put" });
        assert_eq!(get(&file, true), order);
        order["path"] = json!("");
        assert_eq!(get(&file, false), order);
    }

    #[test]
    fn the_end_of_much_output_is_kept() {
        let printed: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        let news = heard(
            ReportedOperationState::Succeeded,
            None,
            json!({ "exit_code": 0, "stdout": BASE64.encode(&printed) }),
            true,
        );
        assert!(news.truncated);
        assert_eq!(news.stdout.as_deref(), Some(&printed[printed.len() - OUTPUT_MAX..]));
        assert_eq!(heard(ReportedOperationState::Succeeded, None, json!({ "stdout": "?" }), true).stdout, None);
    }

    #[test]
    fn only_those_who_wait_are_kept() {
        let exec = Exec::default();
        let (a, b) = (Uuid::now_v7(), Uuid::now_v7());
        let mut waiting: Vec<_> = (0..WAITING_MAX).map(|_| exec.follow(a).unwrap()).collect();
        assert!(exec.follow(a).is_none(), "one too many");
        exec.news(&[a, b]);
        assert!(waiting.iter().all(|news| news.has_changed().unwrap()));
        waiting.clear();
        assert!(exec.follow(b).is_some());
        assert_eq!(exec.lock().len(), 1, "nobody waits for the first any more");
    }
}
