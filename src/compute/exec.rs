//! Commands in running containers (contract exec.md), between the console and the servers: what a server gets of them
//! with its desired state, what its reports say of them, and the calls that wait for that. Terminals are among them;
//! what goes through one is [`crate::compute::terminal`]'s.
//!
//! Each command is an operation of its server, but in a table of its own ([`repo::commands`]): the operators' view of a
//! server lists the others, and what somebody runs in a container is not for them.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use data_encoding::BASE64;
use serde_json::{Map, Value, json};
use sqlx::PgConnection;
use sqlx::types::Json;
use time::OffsetDateTime;
use tokio::sync::watch;
use tokio::time::Instant;
use uuid::Uuid;

use crate::compute::terminal::Terminals;
use crate::crypto::{Aad, Sealed};
use crate::domain::Actor;
use crate::effects::Effects;
use crate::error::{AppError, AppResult};
use crate::fleet::model::{DesiredOperation, OperationReport, ReportedOperationState};
use crate::http::inflight::Slot;
use crate::repo::audit::Resource;
use crate::repo::commands::{Changed, CommandRow, News, OpenCommand, START_S, Secret};
use crate::repo::{self};
use crate::service::AuditCtx;
use crate::state::AppState;

const KIND: &str = "instance.exec";
/// What is kept of what a command prints: the end of each of its two streams.
const OUTPUT_MAX: usize = 64 * 1024;
/// So many calls wait for one command. One more is answered with what is known.
const WAITING_MAX: usize = 8;
/// A call that waits looks for itself so often: a wake-up can get lost.
pub const LOOK_AGAIN: Duration = Duration::from_secs(3);
/// The word for an end that nobody can say more of.
pub const UNKNOWN_END: &str = "unknown_end";

/// The commands that calls of this process wait for, and its terminals.
#[derive(Default)]
pub struct Exec {
    waiting: Mutex<HashMap<Uuid, watch::Sender<()>>>,
    pub terminals: Terminals,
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

// ------------------------------------------------------------------ to the server

/// Seals what is secret of a command as its server gets it.
pub fn seal(state: &AppState, id: Uuid, env: &BTreeMap<String, String>, stdin: Option<&str>) -> AppResult<Sealed> {
    let secret = json!({ "env": env, "stdin": stdin.map(|text| BASE64.encode(text.as_bytes())) });
    let mut plain = serde_json::to_vec(&secret).map_err(AppError::internal)?;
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
    for OpenCommand { id, instance_id, params: Json(params), handed, stream, created_at, .. } in commands {
        let secret = given.remove(&id);
        if secret.is_none() && !handed {
            continue;
        }
        let mut deadline = OffsetDateTime::UNIX_EPOCH;
        let mut params = json!({
            "instance_id": instance_id,
            "command": params.command,
            "env": {},
            "stdin": null,
            "terminal": params.terminal,
            "timeout_s": params.timeout_s,
            "stream": stream,
        });
        match secret.map(|secret| open(state, &secret)) {
            Some(Ok(secret)) => {
                deadline = created_at + time::Duration::seconds(START_S.into());
                if let Some(params) = params.as_object_mut() {
                    params.extend(secret);
                }
            }
            // It ends as one that did not start.
            Some(Err(err)) => tracing::error!(command = %id, error = ?err, "what is secret of a command is unreadable"),
            None => {}
        }
        operations.push(DesiredOperation { id, kind: KIND.to_owned(), params, deadline });
    }
    Ok(operations)
}

// ------------------------------------------------------------------ from the server

/// What a report has told of commands.
#[derive(Debug, Default)]
pub struct Heard {
    /// Those with something new.
    pub of: Vec<Uuid>,
    /// One of them has ended: the node need not have it any longer.
    pub ended: bool,
}

/// Takes the commands out of the operations that a node reports, and writes down what is new of them.
pub async fn heard(conn: &mut PgConnection, node_id: Uuid, operations: &mut Vec<OperationReport>) -> AppResult<Heard> {
    if operations.is_empty() {
        return Ok(Heard::default());
    }
    let ids: Vec<Uuid> = operations.iter().map(|o| o.id).collect();
    let open: HashMap<Uuid, bool> = repo::commands::reported(&mut *conn, node_id, &ids).await?.into_iter().collect();
    if open.is_empty() {
        return Ok(Heard::default());
    }
    let mut news = Vec::with_capacity(open.len());
    for operation in std::mem::take(operations) {
        match open.get(&operation.id) {
            Some(ran) => news.push(said(operation, *ran)),
            None => operations.push(operation),
        }
    }
    let changed = repo::commands::record(&mut *conn, &news).await?;
    follow_up(conn, &changed).await?;
    Ok(Heard { ended: changed.iter().any(|c| c.ended_at.is_some()), of: changed.iter().map(|c| c.id).collect() })
}

/// What a node's word of a command means. `ran`: it has said before that it is at work on the command.
fn said(OperationReport { id, state, message, result }: OperationReport, ran: bool) -> News {
    let result = result.unwrap_or_default();
    let exit_code = result.get("exit_code").and_then(Value::as_i64).and_then(|code| i32::try_from(code).ok());
    let failed = |problem| News { id, state: "failed", problem: Some(problem), ..News::default() };
    let mut news = match (state, exit_code, message.as_deref().unwrap_or_default()) {
        (ReportedOperationState::Running, ..) => return News { id, state: "running", ..News::default() },
        (ReportedOperationState::Succeeded, Some(_), _) => News { id, state: "ended", exit_code, ..News::default() },
        (_, _, "not_found") => failed("not_found"),
        (_, _, "timed_out") => failed("timed_out"),
        (_, _, "container_ended") => failed("container_ended"),
        (_, _, word) if REFUSALS.contains(&word) || (!ran && does_not_know(word)) => {
            News { refused: Some(word.chars().take(64).collect()), ..failed("not_started") }
        }
        _ => failed(UNKNOWN_END),
    };
    let (stdout, more_out) = output(&result, "stdout");
    let (stderr, more_err) = output(&result, "stderr");
    // A node that was started anew since then has no output any more, and what is not here was in front of it.
    let has_run = news.state == "ended" || matches!(news.problem, Some("timed_out" | "container_ended"));
    let lost = has_run && stdout.is_none() && stderr.is_none();
    let truncated = result.get("truncated").and_then(Value::as_bool).unwrap_or(false);
    news.truncated = truncated || more_out || more_err || lost;
    News { stdout, stderr, ..news }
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
/// not run has not used up its approval.
async fn follow_up(conn: &mut PgConnection, changed: &[Changed]) -> Result<(), sqlx::Error> {
    if changed.is_empty() {
        return Ok(());
    }
    for c in changed {
        let Some(ended_at) = c.ended_at.filter(|_| !c.again) else { continue };
        let by = Actor::from_columns(&c.created_by_type, c.created_by_id, c.created_by_name.clone());
        // Not whoever made the console look: they have nothing to do with it.
        let audit = AuditCtx { actor: by, ip: None, reason: None };
        let event = audit
            .event(Some(c.workspace_id), if c.stream { "service.terminal_closed" } else { "service.exec_ended" })
            .resource(Resource::new("service", c.service_id, &c.service_name))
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
    give_up(state, Some(id)).await?;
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

async fn give_up(state: &AppState, only: Option<Uuid>) -> AppResult<()> {
    let mut tx = state.db.begin().await?;
    let changed = repo::commands::give_up(&mut *tx, only).await?;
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
    if !changed.is_empty() && problem != Some(UNKNOWN_END) {
        effects.bumped = repo::fleet::bump_generations(&mut tx, &[node_id], false).await?;
    }
    effects.commit(state, tx).await
}

/// Every minute ([`crate::compute::maintenance`]).
pub async fn maintenance(state: &AppState) {
    let swept = async {
        give_up(state, None).await?;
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

    fn heard(state: ReportedOperationState, message: Option<&str>, result: Value, ran: bool) -> News {
        said(OperationReport { id: Uuid::nil(), state, message: message.map(str::to_owned), result: Some(result) }, ran)
    }

    #[test]
    fn what_a_server_says() {
        use ReportedOperationState::{Failed, Running, Succeeded};
        let news = heard(Running, None, Value::Null, false);
        assert_eq!((news.state, news.problem), ("running", None));
        let news = heard(Succeeded, None, json!({ "exit_code": 137, "stdout": "aGk=", "stderr": "" }), true);
        assert_eq!((news.state, news.exit_code, news.problem), ("ended", Some(137), None));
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
