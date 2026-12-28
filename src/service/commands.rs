//! Commands in the running containers of a service (contract exec.md): who may run one, what it has to look like, and
//! what came of it. The way to the server and back is [`crate::compute::exec`]. Terminals ([`super::terminals`]) go to
//! their servers from here as well.

use std::collections::BTreeMap;
use std::ops::RangeInclusive;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::time::Instant;
use uuid::Uuid;

use crate::compute::config::ServiceConfig;
use crate::compute::model::{CreateCommandRequest, MAX_NAMES, MAX_WORDS, ServiceCommand, StartTerminal};
use crate::compute::{controller, ensure_enabled, exec, spec};
use crate::domain::{ApprovalAction, CommandKind, EnvironmentKind, ServiceKind};
use crate::effects::Effects;
use crate::error::{AppError, AppResult, ErrorCode};
use crate::fleet::{EXEC_SINCE, agent_knows};
use crate::http::inflight::Slot;
use crate::policy::{Access, Action};
use crate::principal::Caller;
use crate::repo::audit::Resource;
use crate::repo::commands::{CommandRow, NewCommand, Params, Place, START_S, Target};
use crate::repo::compute::{EnvRow, RuntimeRow};
use crate::repo::{self};
use crate::service::AuditCtx;
use crate::service::compute::{Ask, compute_access, hold, token_on_production};
use crate::service::variables::Outcome;
use crate::state::AppState;
use crate::text;
use crate::validation::{Validator, is_variable_key, parse_uuid};

const COMMAND_MAX_BYTES: usize = 8 * 1024;
/// All values of `env` together: as much as one variable may have.
const ENV_MAX_BYTES: usize = 32 * 1024;
pub(super) const STDIN_MAX_BYTES: usize = 64 * 1024;
pub(super) const TIMEOUT_S: RangeInclusive<i64> = 1..=3600;
pub(super) const WAIT_S: RangeInclusive<i64> = 0..=25;
/// Processes at once, in one instance and on one server: half of the server's places are one workspace's at most.
const PER_INSTANCE: i64 = 8;
const PER_WORKSPACE: i64 = 16;
const PER_SERVER: i64 = 32;
/// What waits at once for one server: an agent takes a desired state of 8 MiB at most.
const WAITING_MAX_BYTES: i64 = 2 * 1024 * 1024;
/// So many characters of a command stand in the audit log.
const AUDIT_CHARS: usize = 1000;
/// Nothing is started any more for a call that has waited so long: it may take 75 s ([`crate::http`]), and then its
/// caller would hear of a failure while the command runs.
pub(super) const TOO_LATE: Duration = Duration::from_secs(45);

fn not_running(why: impl Into<String>) -> AppError {
    AppError::conflict(ErrorCode::ServiceNotRunning, why)
}

fn too_many(why: impl Into<String>) -> AppError {
    AppError::conflict(ErrorCode::TooManyCommands, why)
}

fn server_is_full() -> AppError {
    too_many("The server of this service has as many commands as it can take at the moment.")
}

fn outdated() -> AppError {
    let (major, minor, _) = EXEC_SINCE;
    AppError::conflict(
        ErrorCode::AgentOutdated,
        format!(
            "The server of this service runs an agent from before {major}.{minor}, which knows no commands. Update it."
        ),
    )
}

/// What a caller asks for, checked. Not `Debug`: what `env` and `stdin` say is secret.
pub(super) struct Asked {
    params: Params,
    env: BTreeMap<String, String>,
    stdin: Option<String>,
    pub instance_id: Option<Uuid>,
}

impl Asked {
    /// A command, and how long its caller waits for the end of it.
    fn of(request: CreateCommandRequest) -> AppResult<(Self, Duration)> {
        let mut v = Validator::new();
        let command = request.command.unwrap_or_default();
        if let Some(code) = wrong_with(&command) {
            v.error("command", code);
        }
        let env = request.env.unwrap_or_default();
        check_env(&mut v, &env, MAX_NAMES);
        if request.stdin.as_ref().is_some_and(|stdin| stdin.len() > STDIN_MAX_BYTES) {
            v.error("stdin", "too_long");
        }
        let timeout_s = whole(&mut v, "timeout_s", request.timeout_s, TIMEOUT_S, 60);
        let wait_s = whole(&mut v, "wait_s", request.wait_s, WAIT_S, 20);
        let instance_id = instance(&mut v, request.instance_id.as_deref());
        v.finish()?;
        let timeout_s = Some(i32::try_from(timeout_s).map_err(AppError::internal)?);
        let params = Params { command: Some(command), timeout_s, ..Params::default() };
        let wait = Duration::from_secs(wait_s.unsigned_abs());
        Ok((Self { params, env, stdin: request.stdin, instance_id }, wait))
    }

    /// A terminal, or a program with its input and output.
    pub fn terminal(start: StartTerminal) -> AppResult<Self> {
        let mut v = Validator::new();
        if let Some(code) = start.command.as_deref().and_then(wrong_with) {
            v.error("command", code);
        }
        let env = start.env.unwrap_or_default();
        check_env(&mut v, &env, MAX_NAMES);
        if start.terminal.is_some_and(|window| !window.fits()) {
            v.error("terminal", "out_of_range");
        }
        let instance_id = instance(&mut v, start.instance_id.as_deref());
        v.finish()?;
        let params = Params { command: start.command, terminal: start.terminal, ..Params::default() };
        Ok(Self { params, env, stdin: None, instance_id })
    }

    /// What a person's yes fits: this service, and all of this but the instance and how long the caller waits.
    fn mac(&self, state: &AppState, env: &EnvRow, service_id: Uuid) -> [u8; 32] {
        let count = |n: usize| (n as u64).to_be_bytes();
        let command = self.params.command.as_deref().unwrap_or_default();
        let (words, names) = (count(command.len()), count(self.env.len()));
        let timeout_s = self.params.timeout_s.unwrap_or_default().to_be_bytes();
        let mut parts: Vec<&[u8]> = vec![env.id.as_bytes(), service_id.as_bytes(), &timeout_s, &words];
        parts.extend(command.iter().map(String::as_bytes));
        parts.push(&names);
        for (name, value) in &self.env {
            parts.extend([name.as_bytes(), value.as_bytes()]);
        }
        parts.extend(self.stdin.as_ref().map(String::as_bytes));
        state.keyring.command_mac(parts)
    }

    /// As people read it.
    fn line(&self) -> Option<String> {
        self.params.command.as_deref().map(text::command_line)
    }
}

fn instance(v: &mut Validator, given: Option<&str>) -> Option<Uuid> {
    let id = parse_uuid(given?);
    if id.is_none() {
        v.error("instance_id", "invalid_format");
    }
    id
}

pub(super) fn whole(v: &mut Validator, field: &str, given: Option<i64>, may: RangeInclusive<i64>, else_: i64) -> i64 {
    let number = given.unwrap_or(else_);
    if !may.contains(&number) {
        v.error(field, "out_of_range");
    }
    number
}

pub(super) fn wrong_with(command: &[String]) -> Option<&'static str> {
    let program = command.first().map(String::as_str);
    match program {
        None => Some("required"),
        Some(_) if command.len() > MAX_WORDS => Some("too_many"),
        Some(_) if command.iter().map(String::len).sum::<usize>() > COMMAND_MAX_BYTES => Some("too_long"),
        Some("") => Some("invalid_value"),
        Some(_) if command.iter().any(|word| word.contains('\0')) => Some("invalid_value"),
        Some(_) => None,
    }
}

pub(super) fn check_env(v: &mut Validator, env: &BTreeMap<String, String>, most: usize) {
    if env.len() > most {
        return v.error("env", "too_many");
    }
    if env.values().map(String::len).sum::<usize>() > ENV_MAX_BYTES {
        v.error("env", "too_long");
    }
    for (name, value) in env {
        if !is_variable_key(name) {
            // The name is not said: it may be a value at the wrong place.
            v.error("env", "invalid_format");
        } else if value.contains('\0') {
            v.error(&format!("env.{name}"), "invalid_value");
        }
    }
}

/// How long a call may wait, as it stands in an address.
pub fn wait_of(given: Option<&str>) -> AppResult<Duration> {
    let Some(given) = given else { return Ok(Duration::ZERO) };
    let seconds = given.parse::<i64>().ok().filter(|s| WAIT_S.contains(s));
    let seconds = seconds.ok_or_else(|| AppError::field("wait_s", "out_of_range"))?;
    Ok(Duration::from_secs(seconds.unsigned_abs()))
}

/// Who may run a command here. A token on production may ask for it: a person decides then.
pub(super) fn admit(caller: &Caller, env: &EnvRow, access: &Access) -> AppResult<()> {
    access.require_in_project(Action::CommandRun, env.project_id)?;
    if env.kind == EnvironmentKind::Production && !caller.principal.is_token() {
        access.require_in_project(Action::CommandRunProduction, env.project_id)?;
    }
    Ok(())
}

/// The service, if something of it can run at any moment.
pub(super) async fn service_of(state: &AppState, env: &EnvRow, service_id: Uuid) -> AppResult<RuntimeRow> {
    let rt = repo::compute::runtime(&state.db, env.id, service_id).await?.ok_or_else(AppError::not_found)?;
    if rt.runtime.as_deref() == Some(spec::STATIC_RUNTIME) {
        return Err(AppError::unprocessable(
            ErrorCode::NotSupported,
            "A static site has no container that a command could run in.",
        ));
    }
    let config = ServiceConfig::from_stored(&rt.config);
    let why = if rt.kind == ServiceKind::Cron {
        "A cron service has a container only while it is its turn."
    } else if config.job() {
        "This service does its work once with each deployment and has no container afterwards."
    } else if controller::has_ended(&rt, &config, &[]) {
        "This service has done its work and ended. Restart it to have a container again."
    } else if rt.deployment_id.is_none() {
        "The service is not deployed in this environment."
    } else if rt.paused_at.is_some() {
        "The service is paused. Resume it first."
    } else if rt.replicas == 0 {
        "The service has 0 instances. Give it one first."
    } else {
        return Ok(rt);
    };
    Err(not_running(why))
}

/// The instance that a command goes to: the one that was named, or the best.
pub(super) async fn target_of(
    state: &AppState,
    env: &EnvRow,
    rt: &RuntimeRow,
    named: Option<Uuid>,
) -> AppResult<Target> {
    let targets = repo::commands::targets(&state.db, env.id, rt.service_id, rt.deployment_id).await?;
    let mut run = targets.into_iter().filter(|t| t.runs && named.is_none_or(|id| t.id == id)).peekable();
    if run.peek().is_none() {
        return Err(not_running(match named {
            Some(_) => "This instance of the service does not run.",
            None => "No instance of the service runs at the moment.",
        }));
    }
    run.find(|t| agent_knows(t.agent_version.as_deref(), EXEC_SINCE)).ok_or_else(outdated)
}

/// A command, or a terminal, that may go to its server now.
pub(super) struct Going<'a> {
    pub id: Uuid,
    pub audit: &'a AuditCtx,
    pub env: &'a EnvRow,
    pub rt: &'a RuntimeRow,
    pub target: &'a Target,
    pub asked: &'a Asked,
    /// What a person has said yes to, and what that fits.
    pub approval: Option<(Uuid, [u8; 32])>,
    /// The process of the console that has the client of a terminal.
    pub console_id: Option<Uuid>,
}

/// Sends it there, if its instance and its server have a place for one more. The audit log has it from then on.
pub(super) async fn send(state: &AppState, going: Going<'_>) -> AppResult<CommandRow> {
    let Going { id, audit, env, rt, target, asked, approval, console_id } = going;
    let secret = exec::seal(state, id, &asked.env, asked.stdin.as_deref())?;
    let params = serde_json::to_value(&asked.params).map_err(AppError::internal)?;
    let mut tx = state.db.begin().await?;
    if let Some((approval, mac)) = &approval {
        let (action, of) = (ApprovalAction::ServiceExec, rt.service_id);
        if !repo::approvals::consume_retry(&mut *tx, *approval, action, of, mac, &audit.actor).await? {
            return Err(AppError::approval_invalid());
        }
    }
    repo::fleet::lock_nodes(&mut tx, &[target.node_id]).await?;
    let busy = repo::commands::busy(&mut *tx, target.node_id, target.id, env.workspace_id).await?;
    if busy.in_instance >= PER_INSTANCE {
        return Err(too_many(format!("{PER_INSTANCE} commands run in this instance already.")));
    }
    if busy.of_workspace >= PER_WORKSPACE {
        return Err(too_many(format!("{PER_WORKSPACE} commands of this workspace run on this server already.")));
    }
    if busy.on_node >= PER_SERVER || busy.bytes > WAITING_MAX_BYTES {
        return Err(server_is_full());
    }
    let new = NewCommand {
        id,
        kind: CommandKind::Exec,
        workspace_id: env.workspace_id,
        project_id: env.project_id,
        environment_id: env.id,
        place: Place::Service { id: rt.service_id, instance_id: target.id },
        node_id: target.node_id,
        by: Some(&audit.actor),
        by_name: &audit.actor.name,
        approval_id: approval.map(|(id, _)| id),
        console_id,
        params: &params,
        secret: &secret,
        start_s: START_S,
    };
    let command = repo::commands::insert(&mut *tx, &new).await?;
    let mut said = json!({
        "environment_id": env.id,
        "environment_name": env.name,
        "command_id": id,
        "instance_id": target.id,
        "command": asked.line().as_deref().map(|line| text::beginning(line, AUDIT_CHARS)),
        "env": asked.env.keys().collect::<Vec<_>>(),
    });
    let more = match console_id {
        Some(_) => json!({ "terminal": asked.params.terminal.is_some() }),
        None => json!({
            "stdin_bytes": asked.stdin.as_ref().map(String::len),
            "timeout_s": asked.params.timeout_s,
            "approval_id": new.approval_id,
        }),
    };
    if let (Some(said), Value::Object(more)) = (said.as_object_mut(), more) {
        said.extend(more);
    }
    let event = audit
        .event(Some(env.workspace_id), if console_id.is_some() { "service.terminal_opened" } else { "service.exec" })
        .resource(Resource::new("service", rt.service_id, &rt.service_name))
        .project(env.project_id)
        .meta(said);
    repo::audit::insert(&mut *tx, &event).await?;
    let bumped = repo::fleet::bump_generations(&mut tx, &[target.node_id], false).await?;
    Effects { bumped, ..Effects::default() }.commit(state, tx).await?;
    Ok(command)
}

/// `POST …/services/{service_id}/commands`: starts one and waits a little for its end. `approval_id`: a person has said
/// yes to this very call.
pub async fn run(
    state: &AppState,
    caller: &Caller,
    (environment_id, service_id): (Uuid, Uuid),
    approval_id: Option<Uuid>,
    request: CreateCommandRequest,
    slot: Option<&Slot>,
) -> AppResult<Outcome<ServiceCommand>> {
    let begun = Instant::now();
    let (env, access) = compute_access(state, caller, environment_id, Some(service_id)).await?;
    admit(caller, &env, &access)?;
    ensure_enabled(state)?;
    let (asked, wait) = Asked::of(request)?;
    state.limits.commands_workspace.check(&env.workspace_id)?;
    let rt = service_of(state, &env, service_id).await?;
    let target = target_of(state, &env, &rt, asked.instance_id).await?;

    let audit = AuditCtx::from_caller(caller);
    let approval = match (token_on_production(caller, env.kind), approval_id) {
        (false, _) => None,
        (true, Some(id)) => Some((id, asked.mac(state, &env, service_id))),
        (true, None) => {
            let ask = Ask {
                detail: format!("{}: {}", rt.service_name, asked.line().unwrap_or_default()),
                params: json!({
                    "command": asked.params.command,
                    "env": asked.env.keys().collect::<Vec<_>>(),
                    "stdin_bytes": asked.stdin.as_ref().map(String::len),
                    "timeout_s": asked.params.timeout_s,
                }),
                fingerprint: Some(asked.mac(state, &env, service_id)),
            };
            let approval = hold(state, &audit, &env, ApprovalAction::ServiceExec, &rt, ask).await?;
            return Ok(Outcome::HeldForApproval(Box::new(approval)));
        }
    };

    if begun.elapsed() > TOO_LATE {
        return Err(AppError::overloaded());
    }
    let id = Uuid::now_v7();
    let (audit, env, rt, target) = (&audit, &env, &rt, &target);
    let command = send(state, Going { id, audit, env, rt, target, asked: &asked, approval, console_id: None }).await?;
    drop(asked);

    // It may run from here on, so nothing that goes wrong is an error of this call any more: somebody would run it
    // again. Only what its server has not taken is one.
    let command = exec::ended(state, command, begun + wait, slot).await;
    if let Some(refusal) = command.refused.as_deref().and_then(refusal) {
        if let Err(err) = repo::commands::delete(&state.db, id).await {
            tracing::warn!(command = %id, error = ?err, "deleting a command that was refused failed");
        }
        return Err(refusal);
    }
    Ok(Outcome::Applied(view(service_id, command)))
}

/// What the caller hears when a server has not taken a command, if there is more to say than that it has not started.
pub(super) fn refusal(word: &str) -> Option<AppError> {
    match word {
        "too_many" => Some(server_is_full()),
        "not_running" | "not_an_app" => Some(not_running("The instance of the service has just stopped running.")),
        "unsupported_operation" => Some(outdated()),
        _ => None,
    }
}

/// `GET …/commands/{command_id}`: for whoever started it, and for admins.
pub async fn get(
    state: &AppState,
    caller: &Caller,
    (environment_id, service_id): (Uuid, Uuid),
    command_id: Uuid,
    wait: Duration,
    slot: Option<&Slot>,
) -> AppResult<ServiceCommand> {
    let until = Instant::now() + wait;
    let (env, access) = compute_access(state, caller, environment_id, Some(service_id)).await?;
    admit(caller, &env, &access)?;
    ensure_enabled(state)?;
    let command = exec::look(state, command_id).await?;
    let command = command.filter(|c| c.environment_id == env.id && c.service_id == Some(service_id));
    let command = command.ok_or_else(AppError::not_found)?;
    if !command.is_by(&caller.actor()) {
        if caller.principal.is_token() {
            return Err(AppError::forbidden());
        }
        access.require_in_project(Action::CommandRunProduction, env.project_id)?;
    }
    if wait.is_zero() || command.ended_at.is_some() {
        return Ok(view(service_id, command));
    }
    Ok(view(service_id, exec::ended(state, command, until, slot).await))
}

fn view(service_id: Uuid, c: CommandRow) -> ServiceCommand {
    ServiceCommand {
        id: c.id,
        service_id,
        instance_id: Some(c.instance_id),
        command: c.params.0.command.unwrap_or_default(),
        state: c.state,
        exit_code: c.exit_code,
        problem: c.problem,
        stdout: printed(&c.stdout.unwrap_or_default(), c.truncated),
        stderr: printed(&c.stderr.unwrap_or_default(), c.truncated),
        truncated: c.truncated,
        created_at: c.created_at,
        started_at: c.started_at,
        ended_at: c.ended_at,
    }
}

/// What a program has printed, as text. Where the beginning is missing the cut may be within a character: the rest of
/// that one is left out.
pub(super) fn printed(bytes: &[u8], cut: bool) -> String {
    let rest = if cut { bytes.iter().take(3).take_while(|b| **b & 0xc0 == 0x80).count() } else { 0 };
    String::from_utf8_lossy(&bytes[rest..]).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_command_is_a_program_and_its_words() {
        let of = |words: &[&str]| wrong_with(&words.iter().map(|w| (*w).to_owned()).collect::<Vec<_>>());
        assert_eq!(of(&["sh", "-c", "echo 'a b'\nexit 3", ""]), None);
        assert_eq!(of(&[]), Some("required"));
        assert_eq!(of(&["", "a"]), Some("invalid_value"));
        assert_eq!(of(&["cat", "a\0b"]), Some("invalid_value"));
        assert_eq!(of(&["a"; 64]), None);
        assert_eq!(of(&["a"; 65]), Some("too_many"));
        assert_eq!(of(&[&"a".repeat(8192)]), None);
        assert_eq!(of(&["b", &"é".repeat(4096)]), Some("too_long"));
    }

    #[test]
    fn values_stand_in_no_error() {
        let check = |env: &[(&str, &str)]| {
            let mut v = Validator::new();
            let env = env.iter().map(|(n, s)| ((*n).to_owned(), (*s).to_owned())).collect();
            check_env(&mut v, &env, MAX_NAMES);
            v.finish().err().map(|e| format!("{e:?}")).unwrap_or_default()
        };
        assert_eq!(check(&[("OC_PASS", "a secret\n"), ("lower_1", "")]), "");
        for wrong in [check(&[("a secret=1", "x")]), check(&[("NAME", "a secret\0")])] {
            assert!(wrong.contains("\"env") && !wrong.contains("secret"), "{wrong}");
        }
        assert!(check(&[("A", &"a".repeat(20_000)), ("B", &"b".repeat(20_000))]).contains("too_long"));
    }

    #[test]
    fn a_character_that_was_cut_is_left_out() {
        assert_eq!(printed("né".as_bytes(), true), "né");
        assert_eq!(printed(&"é!".as_bytes()[1..], true), "!");
        assert_eq!(printed(&"é!".as_bytes()[1..], false), "\u{fffd}!");
        assert_eq!(printed(b"\xff\x00a", true), "\u{fffd}\0a");
    }
}
