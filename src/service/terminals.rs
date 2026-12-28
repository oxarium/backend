//! Terminals in the running containers of a service (contract exec.md) and in sandboxes (sandboxes.md "Commands"): who may
//! have one and for how long, how it comes about, and what is written down of it. What goes through one is
//! [`crate::compute::terminal`]'s.
//!
//! What a person has to read is said after the upgrade: a browser tells its page nothing of an answer before it.

use std::time::Duration;

use axum::extract::ws::WebSocket;
use tokio::sync::watch;
use tokio::time::{Instant, sleep, sleep_until, timeout};
use uuid::Uuid;

use crate::compute::model::StartTerminal;
use crate::compute::terminal::{Client, End, Expected, LAST_OUTPUT, LAST_WORD, Stream, join};
use crate::compute::{ensure_enabled, exec};
use crate::db::tunnel::{PER_ACTOR, Slot};
use crate::error::{AppError, AppResult};
use crate::http::to_end;
use crate::principal::{Caller, Principal};
use crate::repo;
use crate::repo::compute::EnvRow;
use crate::service::commands::{Asked, Going, admit, refusal, send, service_of, target_of};
use crate::service::compute::{compute_access, token_on_production};
use crate::service::{AuditCtx, auth, sandbox_commands, sandboxes};
use crate::state::AppState;

/// A server that has just asked for the stream has it by then.
const UPGRADES_WITHIN: Duration = Duration::from_secs(5);
/// While this process stops, a client hears of it, but is not waited for.
const STOPS_WITHIN: Duration = Duration::from_secs(2);
/// So many looks in a row may fail before nobody may have a terminal any longer: the database is away for a moment when
/// it is updated.
const BLIND_LOOKS: u32 = 10;

/// What a terminal is in.
#[derive(Clone, Copy, Debug)]
pub enum At {
    /// An instance of this service.
    Service {
        environment_id: Uuid,
        service_id: Uuid,
    },
    Sandbox(Uuid),
}

/// A client that has asked for a terminal.
pub struct Opening {
    pub caller: Caller,
    pub audit: AuditCtx,
    pub at: At,
    /// `Err`: this person or token has as many open as they may, and a place to read that.
    pub place: Result<Slot, Slot>,
    pub request_id: String,
}

/// Whether the caller can see this service or this sandbox at all.
pub async fn visible(state: &AppState, caller: &Caller, at: At) -> AppResult<()> {
    match at {
        At::Service { environment_id, service_id } => {
            let (env, _) = compute_access(state, caller, environment_id, Some(service_id)).await?;
            let there = repo::compute::runtime(&state.db, env.id, service_id).await?;
            there.map(|_| ()).ok_or_else(AppError::not_found)
        }
        At::Sandbox(id) => sandboxes::visible(state, caller, id).await,
    }
}

/// Whether the caller may have a terminal there. That is asked again as long as it is open.
async fn allowed(state: &AppState, caller: &Caller, at: At) -> AppResult<()> {
    match at {
        At::Service { environment_id, service_id } => {
            allowed_in(state, caller, environment_id, service_id).await.map(|_| ())
        }
        At::Sandbox(id) => {
            has_second_factor(caller)?;
            sandboxes::admitted(state, caller, id).await.map(|_| ())
        }
    }
}

/// The request is a `GET`, which every person may make without one.
fn has_second_factor(caller: &Caller) -> AppResult<()> {
    match &caller.principal {
        Principal::Account(account) if account.mfa_required => Err(AppError::mfa_setup_required()),
        _ => Ok(()),
    }
}

async fn allowed_in(state: &AppState, caller: &Caller, environment_id: Uuid, service_id: Uuid) -> AppResult<EnvRow> {
    let (env, access) = compute_access(state, caller, environment_id, Some(service_id)).await?;
    has_second_factor(caller)?;
    admit(caller, &env, &access)?;
    if token_on_production(caller, env.kind) {
        return Err(AppError::forbidden().with_detail(
            "An API token opens no terminal on production. It can run a command there, once a person agrees.",
        ));
    }
    Ok(env)
}

/// A terminal of which its server knows.
struct Open {
    id: Uuid,
    node_id: Uuid,
    instance_id: Uuid,
    expected: Expected,
    /// Its server has reported something of it.
    news: Option<watch::Receiver<()>>,
    until: Instant,
}

/// Everything from the first message of the client to its last one.
pub async fn serve(state: AppState, opening: Opening, socket: WebSocket) {
    let counted = to_end::counted();
    let mut client = Client::new(socket);
    let mut open = match open(&state, &opening, &mut client).await {
        Some(Ok(open)) => open,
        Some(Err(refusal)) => {
            drop(counted);
            return refuse(&state, client, &refusal, &opening.request_id).await;
        }
        None => return,
    };
    let (end, ran) = match stream(&state, opening.at, &mut open, &mut client).await {
        Ok(stream) => {
            let pace = state.compute.exec.terminals.pace();
            let over = over(&state, &opening, &open, pace.look);
            join(&mut client, stream, open.instance_id, pace, over).await
        }
        Err(end) => {
            // From now on its server asks in vain, and starts nothing.
            open.expected.give_up();
            (end, false)
        }
    };
    let (exit_code, problem, refusal) = said(opening.at, &end, ran);
    if let Err(err) = exec::close(&state, (open.id, open.node_id), ran, exit_code, problem).await {
        // Its server tells the end of it as well.
        tracing::warn!(command = %open.id, error = ?err, "writing down the end of a terminal failed");
    }
    let within = match end {
        End::Client => return,
        End::Console => STOPS_WITHIN,
        _ if ran => LAST_OUTPUT,
        _ => LAST_WORD,
    };
    // A stop does not wait for a client that takes its time.
    let _counted = (end == End::Console).then_some(counted);
    match refusal {
        Some(refusal) => refuse(&state, client, &refusal, &opening.request_id).await,
        None => client.ended(exit_code, problem, within).await,
    }
}

async fn refuse(state: &AppState, client: Client, refusal: &AppError, request_id: &str) {
    if state.config.access_log {
        tracing::info!(status = refusal.status().as_u16(), code = refusal.code().as_str(), "terminal refused");
    }
    client.refuse(refusal, request_id).await;
}

/// `None`: the client has gone.
async fn open(state: &AppState, opening: &Opening, client: &mut Client) -> Option<AppResult<Open>> {
    if opening.place.is_err() {
        let why = format!("At most {PER_ACTOR} terminals may be open at once.");
        return Some(Err(AppError::rate_limited(60).with_detail(why)));
    }
    let start = tokio::select! {
        start = client.start() => start?,
        // Nothing has been asked for yet, and a stop does not wait for that.
        () = stops(state) => return Some(Err(AppError::overloaded())),
    };
    Some(match start {
        Ok(start) => place(state, opening, start).await,
        Err(refusal) => Err(refusal),
    })
}

/// Waits for the stream of a terminal, of which its server is only told afterwards: that may ask for it at once.
fn expect(state: &AppState, instance_id: Uuid, node_id: Uuid) -> Open {
    let (id, exec) = (Uuid::now_v7(), &state.compute.exec);
    let (expected, news) = (exec.terminals.expect(id, node_id), exec.follow(id));
    Open { id, node_id, instance_id, expected, news, until: Instant::now() + exec.terminals.pace().begin }
}

/// Sends it to its server.
async fn place(state: &AppState, opening: &Opening, start: StartTerminal) -> AppResult<Open> {
    let (environment_id, service_id) = match opening.at {
        At::Service { environment_id, service_id } => (environment_id, service_id),
        At::Sandbox(id) => {
            has_second_factor(&opening.caller)?;
            let of = sandboxes::enter(state, &opening.caller, id).await?;
            let open = expect(state, id, of.sandbox.node_id);
            sandbox_commands::open(state, &of, &opening.audit, open.id, start).await?;
            return Ok(open);
        }
    };
    let env = allowed_in(state, &opening.caller, environment_id, service_id).await?;
    ensure_enabled(state)?;
    let asked = Asked::terminal(start)?;
    state.limits.commands_workspace.check(&env.workspace_id)?;
    let rt = service_of(state, &env, service_id).await?;
    let target = target_of(state, &env, &rt, asked.instance_id).await?;
    let open = expect(state, target.id, target.node_id);
    let going = Going {
        id: open.id,
        audit: &opening.audit,
        env: &env,
        rt: &rt,
        target: &target,
        asked: &asked,
        approval: None,
        console_id: Some(state.compute.exec.terminals.console),
    };
    send(state, going).await?;
    Ok(open)
}

/// The stream of its server, or why there is none.
async fn stream(state: &AppState, at: At, open: &mut Open, client: &mut Client) -> Result<Stream, End> {
    let word = |word: String| End::Process { exit_code: None, problem: Some(word) };
    loop {
        let now = Instant::now();
        if now >= open.until {
            // A server asks for the stream before it starts anything, and from now on it asks in vain.
            if open.expected.give_up() {
                return Err(word("not_started".to_owned()));
            }
            return match timeout(UPGRADES_WITHIN, &mut open.expected.stream).await {
                Ok(Ok(stream)) => Ok(stream),
                _ => Err(End::Lost),
            };
        }
        let news = open.news.as_mut();
        let news = async move {
            match news {
                Some(news) => news.changed().await.is_ok(),
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            stream = &mut open.expected.stream => return stream.map_err(|_| End::Lost),
            () = client.gone() => return Err(End::Client),
            () = stops(state) => return Err(End::Console),
            _ = news => {}
            () = sleep_until(open.until.min(now + exec::LOOK_AGAIN)) => {}
        }
        match repo::commands::told(&state.db, open.id).await {
            Ok(Some(told)) if !told.ended => {}
            // Its service is deleted, and it with that.
            Ok(None) => return Err(word("container_ended".to_owned())),
            Ok(Some(told)) => {
                let refused = told.refused.filter(|said| known(at, said).is_some() || refusal_in(at, said).is_some());
                return Err(word(refused.or(told.problem).unwrap_or_default()));
            }
            Err(err) => tracing::warn!(command = %open.id, error = %err, "looking at a terminal failed"),
        }
    }
}

/// This process of the console stops.
async fn stops(state: &AppState) {
    let mut stops = state.fleet.shutdown.subscribe();
    let _ = stops.wait_for(|stops| *stops).await;
}

/// What ends a terminal beside its client and its server: whoever opened it may not have it any longer, its server is
/// gone, or this process stops.
async fn over(state: &AppState, opening: &Opening, open: &Open, every: Duration) -> End {
    let looks = async {
        let (mut written, mut blind) = (false, 0);
        loop {
            if !written {
                // What was secret goes with that, so it is tried until it works.
                match repo::commands::joined(&state.db, open.id).await {
                    Ok(()) => written = true,
                    Err(err) => tracing::warn!(command = %open.id, error = %err, "writing down a terminal failed"),
                }
            }
            sleep(every).await;
            match look(state, opening, open.node_id).await {
                Ok(true) => blind = 0,
                Ok(false) => return End::Lost,
                Err(err) if err.status().is_server_error() && blind < BLIND_LOOKS => {
                    tracing::warn!(command = %open.id, error = ?err, "looking at who has a terminal failed");
                    blind += 1;
                }
                Err(_) => return End::Access,
            }
        }
    };
    tokio::select! {
        end = looks => end,
        () = stops(state) => End::Console,
    }
}

/// Whether its server is there. An error: the caller may not have the terminal any longer, or nobody knows.
async fn look(state: &AppState, opening: &Opening, node_id: Uuid) -> AppResult<bool> {
    let caller = auth::renewed(state, &opening.caller).await?;
    allowed(state, &caller, opening.at).await?;
    Ok(repo::commands::answers(&state.db, node_id).await?)
}

/// The words for an end that a server has and a person may read. Any other one says nothing.
const WORDS: [&str; 4] = ["not_found", "no_shell", "not_started", "container_ended"];
/// In a sandbox these as well.
const WORDS_OF_SANDBOXES: [&str; 2] = ["out_of_memory", "too_many_processes"];

fn known(at: At, word: &str) -> Option<&'static str> {
    let more = WORDS_OF_SANDBOXES.into_iter().filter(|_| matches!(at, At::Sandbox(_)));
    WORDS.into_iter().chain(more).find(|known| *known == word)
}

/// What the client hears when its server has not taken it, if there is more to say than that it has not started.
fn refusal_in(at: At, word: &str) -> Option<AppError> {
    match at {
        At::Service { .. } => refusal(word),
        At::Sandbox(_) => sandbox_commands::refused(word),
    }
}

/// The exit code or the problem, as the client hears it and the audit log keeps it, or what is refused. `ran`: the
/// process had started.
fn said(at: At, end: &End, ran: bool) -> (Option<i32>, Option<&'static str>, Option<AppError>) {
    let problem = match end {
        End::Process { exit_code: Some(code), .. } => return (Some(*code), None, None),
        End::Process { problem, .. } => {
            let word = problem.as_deref().unwrap_or_default();
            if let Some(refusal) = refusal_in(at, word).filter(|_| !ran) {
                return (None, Some("not_started"), Some(refusal));
            }
            known(at, word).unwrap_or(exec::UNKNOWN_END)
        }
        End::Lost | End::Console => exec::UNKNOWN_END,
        End::Idle => "idle",
        End::Access => "access_ended",
        End::Client => "client_gone",
        End::Unreadable => {
            return (None, Some("invalid_message"), Some(AppError::field("message", "invalid_format")));
        }
    };
    (None, Some(problem), None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn word(word: &str) -> End {
        End::Process { exit_code: None, problem: Some(word.to_owned()) }
    }

    #[test]
    fn what_an_end_is_called() {
        let of = |end: End, ran: bool| {
            let at = At::Service { environment_id: Uuid::nil(), service_id: Uuid::nil() };
            let (exit_code, problem, refusal) = said(at, &end, ran);
            (exit_code, problem, refusal.map(|r| r.code().as_str()))
        };
        assert_eq!(of(End::Process { exit_code: Some(137), problem: None }, true), (Some(137), None, None));
        for known in WORDS {
            assert_eq!(of(word(known), false), (None, Some(known), None));
        }
        assert_eq!(of(word("too_many"), false), (None, Some("not_started"), Some("too_many_commands")));
        assert_eq!(of(word("not_running"), false), (None, Some("not_started"), Some("service_not_running")));
        assert_eq!(of(word("unsupported_operation"), false), (None, Some("not_started"), Some("agent_outdated")));
        // Once it has run it was not refused, and what somebody makes up is said to nobody.
        assert_eq!(of(word("too_many"), true), (None, Some("unknown_end"), None));
        assert_eq!(of(word("out_of_memory"), true), (None, Some("unknown_end"), None));
        assert_eq!(of(word("<b>pay here</b>"), false), (None, Some("unknown_end"), None));
        assert_eq!(of(End::Process { exit_code: None, problem: None }, true), (None, Some("unknown_end"), None));
        assert_eq!(of(End::Access, true), (None, Some("access_ended"), None));
        assert_eq!(of(End::Unreadable, true), (None, Some("invalid_message"), Some("validation_failed")));
    }

    #[test]
    fn a_sandbox_has_words_of_its_own_for_it() {
        let of = |word: End, ran: bool| {
            let (_, problem, refusal) = said(At::Sandbox(Uuid::nil()), &word, ran);
            (problem, refusal.map(|r| r.code().as_str()))
        };
        for known in WORDS.into_iter().chain(WORDS_OF_SANDBOXES) {
            assert_eq!(of(word(known), true), (Some(known), None));
        }
        assert_eq!(of(word("too_many"), false), (Some("not_started"), Some("too_many_commands")));
        assert_eq!(of(word("not_running"), false), (Some("not_started"), Some("sandbox_ended")));
        assert_eq!(of(word("not_running"), true), (Some("unknown_end"), None));
    }
}
