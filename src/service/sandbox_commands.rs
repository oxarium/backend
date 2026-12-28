//! Commands in sandboxes (contract sandboxes.md "Commands"): what one has to look like, how it gets to the sandbox's
//! server, and what came of it. Who may go into a sandbox is in [`super::sandboxes`], the way there and back in
//! [`crate::compute::exec`], and what a terminal is beside that in [`super::terminals`].

use std::collections::BTreeMap;
use std::time::Duration;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};
use sqlx::PgConnection;
use time::OffsetDateTime;
use tokio::time::Instant;
use uuid::Uuid;

use crate::compute::exec;
use crate::compute::model::{MAX_WORDS, StartTerminal};
use crate::crypto::Sealed;
use crate::domain::{Actor, CommandKind};
use crate::effects::Effects;
use crate::error::{AppError, AppResult, ErrorCode};
use crate::http::first;
use crate::http::inflight::Slot;
use crate::repo;
use crate::repo::commands::{CommandRow, InSandbox, NewCommand, Params, Place, START_S};
use crate::repo::compute::EnvRow;
use crate::repo::sandboxes::SandboxRow;
use crate::sandboxes;
use crate::sandboxes::numbers::{LIFETIME_S, WAITING_BYTES_MAX};
use crate::service::AuditCtx;
use crate::service::commands::{STDIN_MAX_BYTES, TIMEOUT_S, TOO_LATE, WAIT_S, check_env, printed, whole, wrong_with};
use crate::service::sandboxes::{Found, NAMES_MAX, Who, ended, enter, folder, names, reach};
use crate::state::AppState;
use crate::validation::Validator;

/// So many commands may run in one sandbox at once, terminals among them, and so many files may be on their way.
const AT_ONCE: i64 = 8;
/// A server has so long to say what a command has printed.
const ANSWERS_WITHIN: Duration = Duration::from_secs(5);
/// The word that a command is to end is there for its server for as long as any sandbox lives.
const END_WAITS_S: i32 = 86_400;

fn words<'de, D: Deserializer<'de>>(from: D) -> Result<Option<Vec<String>>, D::Error> {
    first::list(from, MAX_WORDS)
}

/// `POST …/commands`. Not `Debug`: what `env` and `stdin` say is secret.
#[derive(Default, Deserialize)]
pub struct CreateRequest {
    #[serde(default, deserialize_with = "words")]
    pub command: Option<Vec<String>>,
    #[serde(default, deserialize_with = "names")]
    pub env: Option<BTreeMap<String, String>>,
    pub stdin: Option<String>,
    pub folder: Option<String>,
    pub timeout_s: Option<i64>,
    pub detach: Option<bool>,
    pub wait_s: Option<i64>,
}

/// A command in a sandbox and what came of it. Not `Debug`: a program may print what is secret.
#[derive(Clone, Serialize)]
pub struct SandboxCommand {
    pub id: Uuid,
    pub sandbox_id: Uuid,
    pub command: Vec<String>,
    pub detached: bool,
    /// `waiting`, `running`, `ended` or `failed`.
    pub state: String,
    pub exit_code: Option<i32>,
    pub problem: Option<String>,
    pub disk_full: bool,
    pub stdout: String,
    pub stderr: String,
    /// There was more in front of what is here.
    pub truncated: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub started_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub ended_at: Option<OffsetDateTime>,
}

fn view(sandbox_id: Uuid, c: CommandRow) -> SandboxCommand {
    SandboxCommand {
        id: c.id,
        sandbox_id,
        detached: c.detached(),
        command: c.params.0.command.unwrap_or_default(),
        state: c.state,
        exit_code: c.exit_code,
        problem: c.problem,
        disk_full: c.disk_full,
        stdout: printed(&c.stdout.unwrap_or_default(), c.truncated),
        stderr: printed(&c.stderr.unwrap_or_default(), c.truncated),
        truncated: c.truncated,
        created_at: c.created_at,
        started_at: c.started_at,
        ended_at: c.ended_at,
    }
}

/// What somebody wants to run, checked. Not `Debug`: what `env` and `stdin` say is secret.
struct Asked {
    params: Params,
    env: BTreeMap<String, String>,
    stdin: Option<String>,
}

impl Asked {
    /// A command, and how long its caller waits for the end of it, or for its beginning when it is to run on.
    fn of(request: CreateRequest) -> AppResult<(Self, Duration)> {
        let mut v = Validator::new();
        let command = request.command.unwrap_or_default();
        if let Some(code) = wrong_with(&command) {
            v.error("command", code);
        }
        let env = request.env.unwrap_or_default();
        check_env(&mut v, &env, NAMES_MAX);
        let detach = request.detach.unwrap_or(false);
        match &request.stdin {
            // Nobody is there to feed it.
            Some(_) if detach => v.error("stdin", "conflict"),
            Some(stdin) if stdin.len() > STDIN_MAX_BYTES => v.error("stdin", "too_long"),
            _ => {}
        }
        let folder = request.folder.as_deref().map(|given| folder(&mut v, Some(given)));
        let timeout_s = match (request.timeout_s, detach) {
            (None, true) => None,
            (given, true) => Some(whole(&mut v, "timeout_s", given, 1..=*LIFETIME_S.end(), 0)),
            (given, false) => Some(whole(&mut v, "timeout_s", given, TIMEOUT_S, 60)),
        };
        let wait_s = whole(&mut v, "wait_s", request.wait_s, WAIT_S, 20);
        v.finish()?;
        let timeout_s = timeout_s.map(i32::try_from).transpose().map_err(AppError::internal)?;
        let sandbox = InSandbox { folder, detach, ..InSandbox::default() };
        let params = Params { command: Some(command), timeout_s, terminal: None, sandbox: Some(sandbox) };
        Ok((Self { params, env, stdin: request.stdin }, Duration::from_secs(wait_s.unsigned_abs())))
    }

    /// A terminal, or a program with its input and output.
    fn terminal(start: StartTerminal) -> AppResult<Self> {
        let mut v = Validator::new();
        if let Some(code) = start.command.as_deref().and_then(wrong_with) {
            v.error("command", code);
        }
        let env = start.env.unwrap_or_default();
        check_env(&mut v, &env, NAMES_MAX);
        if start.terminal.is_some_and(|window| !window.fits()) {
            v.error("terminal", "out_of_range");
        }
        let folder = start.folder.as_deref().map(|given| folder(&mut v, Some(given)));
        v.finish()?;
        let sandbox = InSandbox { folder, ..InSandbox::default() };
        let params =
            Params { command: start.command, timeout_s: None, terminal: start.terminal, sandbox: Some(sandbox) };
        Ok(Self { params, env, stdin: None })
    }
}

// ------------------------------------------------------------------ to its server

/// Something that is to be done in a sandbox.
pub(super) struct Order<'a> {
    pub id: Uuid,
    pub kind: CommandKind,
    /// `None`: the project's own code asks for it.
    pub by: Option<&'a Actor>,
    /// The process of the console that has the other end of its stream.
    pub console_id: Option<Uuid>,
    pub params: Value,
    pub secret: Sealed,
}

fn too_many() -> AppError {
    AppError::conflict(ErrorCode::TooManyCommands, format!("{AT_ONCE} commands run in this sandbox already."))
}

/// The sandbox as it is now. The caller has its server locked, so it stays so.
pub(super) async fn alive(conn: &mut PgConnection, id: Uuid) -> AppResult<SandboxRow> {
    let sandbox = repo::sandboxes::get(conn, id).await?.ok_or_else(AppError::not_found)?;
    if sandbox.state == "ended" || sandbox.overdue { Err(ended(&sandbox)) } else { Ok(sandbox) }
}

/// Puts it on the list of the sandbox's server, which the caller has locked and lets know of it.
pub(super) async fn put(
    conn: &mut PgConnection,
    env: &EnvRow,
    sandbox: &SandboxRow,
    order: &Order<'_>,
    start_s: i32,
) -> Result<CommandRow, sqlx::Error> {
    let new = NewCommand {
        id: order.id,
        kind: order.kind,
        workspace_id: env.workspace_id,
        project_id: env.project_id,
        environment_id: env.id,
        place: Place::Sandbox(sandbox.id),
        node_id: sandbox.node_id,
        by: order.by,
        by_name: order.by.map_or(&env.project_name, |by| &by.name),
        approval_id: None,
        console_id: order.console_id,
        params: &order.params,
        secret: &order.secret,
        start_s,
    };
    repo::commands::insert(conn, &new).await
}

/// How long the server of a sandbox may start something in it: when that does not run yet, it waits there.
pub(super) fn start_s(sandbox: &SandboxRow) -> i32 {
    if sandbox.state == "starting" { repo::sandboxes::START_S } else { START_S }
}

/// Sends it there, if the sandbox still lives and has a place for one more.
pub(super) async fn send(state: &AppState, of: &Found, order: Order<'_>) -> AppResult<CommandRow> {
    let node = [of.sandbox.node_id];
    let mut tx = state.db.begin().await?;
    repo::fleet::lock_nodes(&mut tx, &node).await?;
    let sandbox = alive(&mut tx, of.sandbox.id).await?;
    if repo::commands::busy_with(&mut *tx, sandbox.id, order.kind).await? >= AT_ONCE {
        return Err(match order.kind {
            CommandKind::Exec => too_many(),
            CommandKind::Control => AppError::rate_limited(1),
            CommandKind::File => AppError::rate_limited(1)
                .with_detail(format!("{AT_ONCE} files are on their way into this sandbox, or out of it, already.")),
        });
    }
    if repo::sandboxes::waiting_on(&mut *tx, node[0]).await? > WAITING_BYTES_MAX {
        return Err(AppError::overloaded());
    }
    let command = put(&mut tx, &of.env, &sandbox, &order, start_s(&sandbox)).await?;
    let bumped = repo::fleet::bump_generations(&mut tx, &node, false).await?;
    Effects { bumped, ..Effects::default() }.commit(state, tx).await?;
    Ok(command)
}

/// What the caller hears when a server has not taken something, if there is more to say than that it has not started.
pub(super) fn refused(word: &str) -> Option<AppError> {
    match word {
        "too_many" => Some(too_many()),
        // Its server knows it first.
        "not_running" | "not_an_app" => {
            Some(AppError::conflict(ErrorCode::SandboxEnded, "This sandbox has just ended."))
        }
        _ => None,
    }
}

/// The same, with the reason for its end if there is one by now.
pub(super) async fn refusal(state: &AppState, sandbox_id: Uuid, word: &str) -> Option<AppError> {
    let refused = refused(word)?;
    if refused.code() != ErrorCode::SandboxEnded {
        return Some(refused);
    }
    Some(match sandboxes::look(state, sandbox_id).await {
        Ok(Some(sandbox)) if sandbox.state == "ended" => ended(&sandbox),
        Ok(None) => AppError::not_found(),
        _ => refused,
    })
}

/// Of what its caller has heard the end of nothing is kept.
async fn forget(state: &AppState, id: Uuid) {
    if let Err(err) = repo::commands::delete(&state.db, id).await {
        tracing::warn!(command = %id, error = ?err, "deleting a command of a sandbox failed");
    }
}

// ------------------------------------------------------------------ the calls

/// `POST /v1/sandboxes/{sandbox_id}/commands`: starts one and waits a little for its end, or for its beginning when it
/// is to run on.
pub async fn create(
    state: &AppState,
    who: &Who,
    sandbox_id: Uuid,
    request: CreateRequest,
    slot: Option<&Slot>,
) -> AppResult<SandboxCommand> {
    let begun = Instant::now();
    let of = enter(state, who, sandbox_id).await?;
    let (asked, wait) = Asked::of(request)?;
    let audit = who.audit();
    of.entered(state, audit.as_ref()).await?;
    if begun.elapsed() > TOO_LATE {
        return Err(AppError::overloaded());
    }
    let id = Uuid::now_v7();
    let order = Order {
        id,
        kind: CommandKind::Exec,
        by: audit.as_ref().map(|audit| &audit.actor),
        console_id: None,
        params: serde_json::to_value(&asked.params).map_err(AppError::internal)?,
        secret: exec::seal(state, id, &asked.env, asked.stdin.as_deref())?,
    };
    drop(asked);
    let command = send(state, &of, order).await?;

    // It may run from here on, so nothing that goes wrong is an error of this call any more: somebody would run it
    // again. Only what its server has not taken is one.
    let done = |c: &CommandRow| c.settled || c.ended_at.is_some();
    let command = exec::news_of(state, id, command, done, || exec::look(state, id), begun + wait, slot).await;
    if let Some(word) = &command.refused
        && let Some(refusal) = refusal(state, sandbox_id, word).await
    {
        forget(state, id).await;
        return Err(refusal);
    }
    Ok(view(sandbox_id, command))
}

/// Sends a terminal, or a program with its input and output, to the sandbox's server. Whoever has its client waits for
/// the stream already.
pub(super) async fn open(
    state: &AppState,
    of: &Found,
    audit: Option<&AuditCtx>,
    id: Uuid,
    start: StartTerminal,
) -> AppResult<()> {
    let asked = Asked::terminal(start)?;
    of.entered(state, audit).await?;
    let order = Order {
        id,
        kind: CommandKind::Exec,
        by: audit.map(|audit| &audit.actor),
        console_id: Some(state.compute.exec.terminals.console),
        params: serde_json::to_value(&asked.params).map_err(AppError::internal)?,
        secret: exec::seal(state, id, &asked.env, None)?,
    };
    send(state, of, order).await.map(|_| ())
}

/// One of the sandbox's commands, whoever has started it.
async fn one(state: &AppState, sandbox_id: Uuid, command_id: Uuid) -> AppResult<CommandRow> {
    let command = exec::look(state, command_id).await?;
    let command = command.filter(|c| c.sandbox_id == Some(sandbox_id) && c.kind == CommandKind::Exec);
    command.ok_or_else(AppError::not_found)
}

/// `GET …/commands/{command_id}`: as long as it is kept, also after the end of its sandbox. Of one that runs on, or has,
/// what it has printed lies in the sandbox, so it is asked for there.
pub async fn get(
    state: &AppState,
    who: &Who,
    (sandbox_id, command_id): (Uuid, Uuid),
    wait: Duration,
    slot: Option<&Slot>,
) -> AppResult<SandboxCommand> {
    let until = Instant::now() + wait;
    let of = reach(state, who, sandbox_id).await?;
    let mut command = one(state, sandbox_id, command_id).await?;
    let audit = who.audit();
    of.entered(state, audit.as_ref()).await?;
    if !wait.is_zero() && command.ended_at.is_none() {
        command = exec::ended(state, command, until, slot).await;
    }
    if command.detached() && command.started_at.is_some() {
        let told = so_far(state, &of, command_id, audit.as_ref().map(|audit| &audit.actor), slot).await?;
        // With its sandbox it is gone.
        command.truncated = told.as_ref().is_none_or(|told| told.truncated);
        (command.stdout, command.stderr) = told.map(|told| (told.stdout, told.stderr)).unwrap_or_default();
    }
    Ok(view(sandbox_id, command))
}

/// What a command has printed so far, from its server. `None`: that can say nothing of it.
async fn so_far(
    state: &AppState,
    of: &Found,
    command_id: Uuid,
    by: Option<&Actor>,
    slot: Option<&Slot>,
) -> AppResult<Option<CommandRow>> {
    if of.sandbox.state == "ended" {
        return Ok(None);
    }
    let id = Uuid::now_v7();
    let order = Order {
        id,
        kind: CommandKind::Control,
        by,
        console_id: None,
        params: json!({ "command_id": command_id, "do": "look" }),
        secret: exec::seal_nothing(state, id)?,
    };
    let sent = match send(state, of, order).await {
        Err(err) if err.code() == ErrorCode::SandboxEnded => return Ok(None),
        sent => sent?,
    };
    let told = exec::ended(state, sent, Instant::now() + ANSWERS_WITHIN, slot).await;
    forget(state, id).await;
    Ok((told.state == "ended").then_some(told))
}

/// `DELETE …/commands/{command_id}`: its server ends it, politely first. One that no server has been given yet never
/// runs.
pub async fn end(state: &AppState, who: &Who, (sandbox_id, command_id): (Uuid, Uuid)) -> AppResult<()> {
    let of = reach(state, who, sandbox_id).await?;
    let command = one(state, sandbox_id, command_id).await?;
    if command.ended_at.is_some() {
        return Ok(());
    }
    let audit = who.audit();
    of.entered(state, audit.as_ref()).await?;
    let id = Uuid::now_v7();
    let order = Order {
        id,
        kind: CommandKind::Control,
        by: audit.as_ref().map(|audit| &audit.actor),
        console_id: None,
        params: json!({ "command_id": command_id, "do": "end" }),
        secret: exec::seal_nothing(state, id)?,
    };
    let node = [of.sandbox.node_id];
    let mut effects = Effects::default();
    let mut tx = state.db.begin().await?;
    repo::fleet::lock_nodes(&mut tx, &node).await?;
    if exec::withdraw(&mut tx, command_id).await? {
        effects.commands.push(command_id);
    } else if !repo::commands::is_ending(&mut *tx, sandbox_id, command_id).await? {
        let sandbox = match alive(&mut tx, sandbox_id).await {
            // And the command with it.
            Err(err) if err.code() == ErrorCode::SandboxEnded => return Ok(()),
            alive => alive?,
        };
        put(&mut tx, &of.env, &sandbox, &order, END_WAITS_S).await?;
        effects.bumped = repo::fleet::bump_generations(&mut tx, &node, false).await?;
    }
    effects.commit(state, tx).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asked(request: Value) -> Result<(Params, u64), String> {
        let request: CreateRequest = serde_json::from_value(request).unwrap_or_else(|e| panic!("{e}"));
        let problem = |e: AppError| {
            let problem: Value = serde_json::from_slice(&e.to_json("")).unwrap_or_default();
            let word = |of: &Value| of.as_str().unwrap_or_default().to_owned();
            let errors = problem["errors"].as_array().cloned().unwrap_or_default();
            let errors = errors.iter().map(|e| format!("{}: {}", word(&e["field"]), word(&e["code"])));
            errors.collect::<Vec<_>>().join(", ")
        };
        Asked::of(request).map(|(asked, wait)| (asked.params, wait.as_secs())).map_err(problem)
    }

    #[test]
    fn a_command_has_an_end_unless_it_is_to_run_on() {
        let of = |request: Value| {
            let (params, wait) = asked(request).unwrap_or_else(|e| panic!("{e}"));
            let of = params.sandbox.unwrap_or_default();
            (params.timeout_s, of.detach, of.folder, wait)
        };
        assert_eq!(of(json!({ "command": ["ls"] })), (Some(60), false, None, 20));
        let all = json!({ "command": ["ls"], "timeout_s": 3600, "folder": "/srv/", "stdin": "", "wait_s": 0 });
        assert_eq!(of(all), (Some(3600), false, Some("/srv".to_owned()), 0));
        assert_eq!(of(json!({ "command": ["ls"], "detach": true })), (None, true, None, 20));
        assert_eq!(
            of(json!({ "command": ["ls"], "detach": true, "timeout_s": 86400 })),
            (Some(86_400), true, None, 20)
        );
    }

    #[test]
    fn a_terminal_has_no_time_and_a_folder_if_somebody_says_one() {
        let of = |start: Value| {
            let start: StartTerminal = serde_json::from_value(start).unwrap_or_else(|e| panic!("{e}"));
            Asked::terminal(start).ok().map(|asked| asked.params)
        };
        let sandbox =
            |folder: Option<&str>| Some(InSandbox { folder: folder.map(str::to_owned), ..InSandbox::default() });
        assert_eq!(of(json!({})), Some(Params { sandbox: sandbox(None), ..Params::default() }));
        let sized = json!({ "command": ["top"], "folder": "/srv/", "terminal": { "cols": 80, "rows": 24 } });
        let params = of(sized).unwrap_or_default();
        assert_eq!((params.command, params.timeout_s), (Some(vec!["top".to_owned()]), None));
        assert!(params.terminal.is_some() && params.sandbox == sandbox(Some("/srv")));
        for wrong in [
            json!({ "folder": "srv" }),
            json!({ "command": [] }),
            json!({ "terminal": { "cols": 0, "rows": 24 } }),
            json!({ "env": { "": "a" } }),
        ] {
            assert_eq!(of(wrong.clone()), None, "{wrong}");
        }
    }

    #[test]
    fn what_is_wrong_with_one_is_said_at_once() {
        let wrong = |request: Value| asked(request).err().unwrap_or_default();
        assert_eq!(wrong(json!({})), "command: required");
        assert_eq!(wrong(json!({ "command": ["ls"], "timeout_s": 3601 })), "timeout_s: out_of_range");
        assert_eq!(wrong(json!({ "command": ["ls"], "timeout_s": 86401, "detach": true })), "timeout_s: out_of_range");
        assert_eq!(wrong(json!({ "command": ["ls"], "timeout_s": 0, "detach": true })), "timeout_s: out_of_range");
        assert_eq!(wrong(json!({ "command": ["ls"], "stdin": "a", "detach": true })), "stdin: conflict");
        assert_eq!(wrong(json!({ "command": ["ls"], "stdin": "a".repeat(65_537) })), "stdin: too_long");
        assert_eq!(
            wrong(json!({ "command": ["ls"], "folder": "srv", "wait_s": 26 })),
            "folder: invalid_format, wait_s: out_of_range"
        );
        let many: BTreeMap<String, &str> = (0..65).map(|n| (format!("K{n}"), "v")).collect();
        assert_eq!(wrong(json!({ "command": ["ls"], "env": many })), "env: too_many");
    }
}
