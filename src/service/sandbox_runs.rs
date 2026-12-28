//! One command in a sandbox, with the files that it needs and those that come of it (contract sandboxes.md "One call for
//! most of it").
//!
//! What can be refused is refused first. Then the answer begins, and gets a blank every now and then until there is
//! something to say: nobody on the way hangs up. Whatever goes wrong from there on stands in the answer. A command
//! never starts before its server has all of its files, so until then it is certain that it has not run.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::ops::RangeInclusive;
use std::time::Duration;

use axum::Extension;
use axum::body::{Body, Bytes};
use axum::response::{IntoResponse, Response};
use data_encoding::BASE64;
use http::HeaderValue;
use http::header::{CACHE_CONTROL, CONTENT_TYPE};
use serde::de::value::MapAccessDeserializer;
use serde::de::{MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};
use sqlx::PgConnection;
use time::OffsetDateTime;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use tokio::time::{Instant, Interval, MissedTickBehavior, interval, timeout, timeout_at};
use uuid::Uuid;

use crate::compute::exec::{self, Coming};
use crate::compute::model::MAX_WORDS;
use crate::domain::{Actor, CommandKind};
use crate::error::{AppError, AppResult};
use crate::http::answers::{InPieces, Place};
use crate::http::first;
use crate::http::inflight::Slot;
use crate::http::to_end;
use crate::policy::Action;
use crate::repo;
use crate::repo::commands::{InSandbox, Params};
use crate::repo::compute::EnvRow;
use crate::repo::sandboxes::{SandboxRow, Which};
use crate::sandboxes;
use crate::sandboxes::numbers::{DISK_MB, DISK_USUAL_MB};
use crate::sandboxes::talk::{self, Ended, Hears, Lost, SILENCE, Said, Says, is_path};
use crate::service::commands::{STDIN_MAX_BYTES, check_env, printed, whole, wrong_with};
use crate::service::sandbox_commands::{self as commands, Order, send, start_s};
use crate::service::sandboxes::{
    self as service, NAMES_MAX, ROOM_WITHIN, Who, Whose, check_image, ends_later, enter, environment_of, folder,
    labels, make, marked, memory, names, offered, processors, why_ended,
};
use crate::state::AppState;
use crate::validation::Validator;

/// Nothing goes out for so long at most, or a proxy hangs up.
const BLANK_EVERY: Duration = Duration::from_secs(10);
/// A client has given up when it has taken nothing for so long.
const QUIET: Duration = Duration::from_secs(30);
/// A sandbox runs within so long, or never.
const STARTS_WITHIN: Duration = Duration::from_secs(600);
/// What a server has said before it went is there by then.
const LAST_WORD: Duration = Duration::from_secs(5);
/// Why a sandbox has ended its server says with its next report, a moment after the last word of the command in it.
const REPORTS_WITHIN: Duration = Duration::from_secs(5);
/// That one runs too: a quick command is over before. A server reports every ten seconds at the latest.
const RUNS_WITHIN: Duration = Duration::from_secs(15);
/// Its caller waits all this time.
const TIMEOUT_S: RangeInclusive<i64> = 1..=600;
/// A new sandbox lives for so long beyond the time of its command.
const SPARE_S: i64 = 60;
const KEEP_S: RangeInclusive<i64> = 0..=86_400;
/// Files that a command gets, and patterns for those that come back.
const FILES_MAX: usize = 100;
const PATTERNS_MAX: usize = 16;
/// What a server sends at most. One that says more is not believed.
const COLLECTED_MAX: usize = 100;
const EACH_MAX: u64 = 1024 * 1024;
const TOGETHER_MAX: u64 = 8 * 1024 * 1024;
const PRINTED_MAX: usize = 64 * 1024;
/// The answer goes out in pieces of about so much.
const PIECE: usize = 48 * 1024;

fn words<'de, D: Deserializer<'de>>(from: D) -> Result<Option<Vec<String>>, D::Error> {
    first::list(from, MAX_WORDS)
}

fn patterns<'de, D: Deserializer<'de>>(from: D) -> Result<Option<Vec<String>>, D::Error> {
    first::list(from, PATTERNS_MAX)
}

fn files<'de, D: Deserializer<'de>>(from: D) -> Result<Option<BTreeMap<String, Content>>, D::Error> {
    first::by_name(from, FILES_MAX)
}

/// `POST …/sandboxes/run`. Not `Debug`: what `env`, `stdin` and the files say is secret.
#[derive(Default, Deserialize)]
pub struct RunRequest {
    pub image: Option<String>,
    pub sandbox_id: Option<String>,
    #[serde(default, deserialize_with = "files")]
    pub files: Option<BTreeMap<String, Content>>,
    #[serde(default, deserialize_with = "words")]
    pub command: Option<Vec<String>>,
    pub stdin: Option<String>,
    #[serde(default, deserialize_with = "names")]
    pub env: Option<BTreeMap<String, String>>,
    pub folder: Option<String>,
    pub timeout_s: Option<i64>,
    pub memory_mb: Option<i64>,
    pub cpus: Option<f64>,
    pub disk_mb: Option<i64>,
    pub internet: Option<bool>,
    #[serde(default, deserialize_with = "labels")]
    pub labels: Option<BTreeMap<String, String>>,
    #[serde(default, deserialize_with = "patterns")]
    pub collect: Option<Vec<String>>,
    pub keep_s: Option<i64>,
}

// ------------------------------------------------------------------ a file for it

/// What is to be in a file: text, or bytes as base64. Not `Debug`: it may be secret.
pub enum Content {
    Text(String),
    Base64(String),
}

/// So much of base64 becomes bytes at once. Four characters are three bytes.
const IN_BASE64: usize = 64 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InBase64 {
    base64: String,
}

struct OfFile;

impl<'de> Visitor<'de> for OfFile {
    type Value = Content;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a text, or an object with `base64`")
    }

    fn visit_str<E: serde::de::Error>(self, text: &str) -> Result<Content, E> {
        Ok(Content::Text(text.to_owned()))
    }

    fn visit_string<E: serde::de::Error>(self, text: String) -> Result<Content, E> {
        Ok(Content::Text(text))
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Content, A::Error> {
        InBase64::deserialize(MapAccessDeserializer::new(map)).map(|of| Content::Base64(of.base64))
    }
}

impl<'de> Deserialize<'de> for Content {
    fn deserialize<D: Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
        from.deserialize_any(OfFile)
    }
}

impl Content {
    /// So many bytes it has. `None`: this is no base64.
    fn length(&self) -> Option<u64> {
        let text = match self {
            Self::Text(text) => return Some(text.len() as u64),
            Self::Base64(text) => text,
        };
        let plain = text.trim_end_matches('=');
        let padding = text.len() - plain.len();
        if text.len() % 4 != 0 || padding > 2 || plain.contains('=') {
            return None;
        }
        text.as_bytes().chunks(IN_BASE64).all(|part| BASE64.decode(part).is_ok()).then_some(())?;
        Some((text.len() / 4 * 3 - padding) as u64)
    }

    async fn goes(&self, to: &mut Says<impl AsyncRead + AsyncWrite>) -> Result<(), Lost> {
        match self {
            Self::Text(text) => to.bytes(text.as_bytes()).await,
            Self::Base64(text) => {
                for part in text.as_bytes().chunks(IN_BASE64) {
                    to.bytes(&BASE64.decode(part).map_err(|_| Lost)?).await?;
                }
                Ok(())
            }
        }
    }
}

// ------------------------------------------------------------------ what is wanted

/// A command with its files, checked. Not `Debug`: what `env`, `stdin` and the files say is secret.
pub(super) struct Runs {
    params: Params,
    env: BTreeMap<String, String>,
    stdin: Option<String>,
    files: BTreeMap<String, Content>,
    /// Its own time.
    timeout_s: u32,
    /// So long its sandbox lives on.
    keep_s: i32,
}

/// Where it is to run.
enum In {
    New(service::Asked),
    There(Uuid),
}

fn asked(request: RunRequest) -> AppResult<(Runs, In)> {
    let mut v = Validator::new();
    let command = request.command.unwrap_or_default();
    if let Some(code) = wrong_with(&command) {
        v.error("command", code);
    }
    let env = request.env.unwrap_or_default();
    check_env(&mut v, &env, NAMES_MAX);
    if request.stdin.as_ref().is_some_and(|stdin| stdin.len() > STDIN_MAX_BYTES) {
        v.error("stdin", "too_long");
    }
    let files = request.files.unwrap_or_default();
    if files.len() > FILES_MAX {
        v.error("files", "too_many");
    } else if !files.keys().all(|path| is_path(path)) {
        v.error("files", "invalid_format");
    } else {
        for (path, _) in files.iter().filter(|(_, content)| content.length().is_none()) {
            v.error(&format!("files.{path}"), "invalid_value");
        }
    }
    let collect = request.collect.unwrap_or_default();
    if collect.len() > PATTERNS_MAX {
        v.error("collect", "too_many");
    } else if !collect.iter().all(|pattern| is_path(pattern)) {
        v.error("collect", "invalid_format");
    }
    let timeout_s = whole(&mut v, "timeout_s", request.timeout_s, TIMEOUT_S, 60);
    let keep_s = whole(&mut v, "keep_s", request.keep_s, KEEP_S, 0);
    let given = request.folder.is_some();
    let folder = folder(&mut v, request.folder.as_deref());

    let place = match request.sandbox_id.as_deref() {
        Some(id) => {
            // These are of a new one.
            let of_new = [
                ("image", request.image.is_some()),
                ("memory_mb", request.memory_mb.is_some()),
                ("cpus", request.cpus.is_some()),
                ("disk_mb", request.disk_mb.is_some()),
                ("internet", request.internet.is_some()),
                ("labels", request.labels.is_some()),
            ];
            of_new.iter().filter(|(_, is_there)| *is_there).for_each(|(field, _)| v.error(field, "conflict"));
            let id = Uuid::parse_str(id).ok();
            if id.is_none() {
                v.error("sandbox_id", "invalid_format");
            }
            In::There(id.unwrap_or_default())
        }
        None => {
            check_image(&mut v, request.image.as_deref());
            In::New(service::Asked {
                memory_mb: memory(&mut v, request.memory_mb),
                cpu_millis: processors(&mut v, request.cpus),
                disk_mb: whole(&mut v, "disk_mb", request.disk_mb, DISK_MB, DISK_USUAL_MB),
                lifetime_s: timeout_s.saturating_add(SPARE_S),
                // Only the command has them.
                env: BTreeMap::new(),
                folder: folder.clone(),
                // The caller sees at once when what it runs wants more.
                internet: request.internet.unwrap_or(false),
                labels: marked(&mut v, request.labels),
                of_one_call: keep_s == 0,
                image: request.image,
            })
        }
    };
    v.finish()?;

    let is_new = matches!(place, In::New(_));
    let sandbox = InSandbox {
        // A new one has it as its own.
        folder: (given && !is_new).then_some(folder),
        detach: false,
        // Also when there are none: it starts at our word.
        takes_files: true,
        collect,
        then_end: is_new && keep_s == 0,
    };
    let small = |number: i64| i32::try_from(number).map_err(AppError::internal);
    let params =
        Params { command: Some(command), timeout_s: Some(small(timeout_s)?), terminal: None, sandbox: Some(sandbox) };
    let (timeout_s, keep_s) = (small(timeout_s)?.unsigned_abs(), small(keep_s)?);
    Ok((Runs { params, env, stdin: request.stdin, files, timeout_s, keep_s }, place))
}

impl Runs {
    fn order<'a>(&self, state: &AppState, id: Uuid, by: Option<&'a Actor>) -> AppResult<Order<'a>> {
        Ok(Order {
            id,
            kind: CommandKind::Exec,
            by,
            console_id: Some(state.compute.exec.terminals.console),
            params: serde_json::to_value(&self.params).map_err(AppError::internal)?,
            secret: exec::seal(state, id, &self.env, self.stdin.as_deref())?,
        })
    }

    /// Puts it on the list of a new sandbox's server together with that sandbox: there is never one without the other.
    /// The caller has the server locked, and lets it know.
    pub(super) async fn put(
        &self,
        state: &AppState,
        conn: &mut PgConnection,
        env: &EnvRow,
        sandbox: &SandboxRow,
        by: Option<&Actor>,
    ) -> AppResult<Coming> {
        let coming = Coming::new(state, sandbox.node_id, Instant::now() + STARTS_WITHIN);
        let order = self.order(state, coming.id, by)?;
        commands::put(conn, env, sandbox, &order, start_s(sandbox)).await?;
        Ok(coming)
    }
}

// ------------------------------------------------------------------ the call

/// `POST /v1/environments/{environment_id}/sandboxes/run`: files in, one command, files out. An app names no
/// environment.
pub async fn run(
    state: &AppState,
    who: &Who,
    environment_id: Option<Uuid>,
    request: RunRequest,
    slot: Option<&Slot>,
) -> AppResult<Response> {
    let begun = Instant::now();
    let (env, own_images) = environment_of(state, who, environment_id, Action::SandboxRun).await?;
    let audit = who.audit();
    let (runs, place) = asked(request)?;
    let is_new = matches!(place, In::New(_));
    let (sandbox, coming) = match place {
        In::New(asked) => {
            let whose = Whose { env: &env, audit: audit.as_ref(), own_images };
            let offered = offered(state, &whose).await?;
            make(state, &whose, &asked, offered, (begun, ROOM_WITHIN), Some(&runs)).await?
        }
        In::There(id) => {
            let of = enter(state, who, id).await?;
            if of.sandbox.environment_id != env.id {
                return Err(AppError::not_found());
            }
            of.entered(state, audit.as_ref()).await?;
            let coming = Coming::new(state, of.sandbox.node_id, Instant::now() + STARTS_WITHIN);
            let by = audit.as_ref().map(|audit| &audit.actor);
            send(state, &of, runs.order(state, coming.id, by)?).await?;
            (of.sandbox, Some(coming))
        }
    };
    // Each of the two ways has one.
    let Some(coming) = coming else { return Err(AppError::overloaded()) };

    let room = slot.and_then(|slot| slot.answers().map(|answers| answers.begin(slot.person())));
    let call = Call {
        state: state.clone(),
        sandbox_id: sandbox.id,
        node_id: sandbox.node_id,
        id: coming.id,
        is_new,
        timeout_s: runs.timeout_s,
        keep_s: runs.keep_s,
    };
    // It may take long, and is none of the calls that this process works on. The place of its body stays until its
    // server has the files.
    if let Some(slot) = slot {
        slot.release();
    }
    let (to, pieces) = mpsc::channel(1);
    tokio::spawn(call.goes(runs.files, coming, slot.cloned(), Out::new(sandbox.id, to, room)));
    let pieces = futures_util::stream::unfold(pieces, |mut pieces| async move {
        let piece: Result<Bytes, Infallible> = Ok(pieces.recv().await?);
        Some((piece, pieces))
    });
    let headers = [
        (CONTENT_TYPE, HeaderValue::from_static("application/json")),
        // Nobody on the way may gather it up.
        (CACHE_CONTROL, HeaderValue::from_static("no-store, no-transform")),
    ];
    Ok((headers, Extension(InPieces), Body::from_stream(pieces)).into_response())
}

/// How it went, as the answer says it.
#[derive(Default)]
struct How {
    exit_code: Option<i32>,
    problem: Option<&'static str>,
    detail: Option<String>,
    disk_full: bool,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    truncated: bool,
    files_truncated: bool,
}

/// Whoever has asked for it is gone.
struct Gone;

/// A call whose answer has begun.
struct Call {
    state: AppState,
    sandbox_id: Uuid,
    node_id: Uuid,
    /// Of its command.
    id: Uuid,
    is_new: bool,
    timeout_s: u32,
    keep_s: i32,
}

impl Call {
    async fn goes(self, files: BTreeMap<String, Content>, coming: Coming, slot: Option<Slot>, mut out: Out) {
        let _counted = to_end::counted();
        // With the end of this its server has lost the caller, and ends what still runs.
        let how = self.through(files, coming, slot, &mut out).await;
        let (exit_code, problem) = match &how {
            Ok(how) => (how.exit_code, how.problem),
            Err(Gone) => (None, Some(exec::UNKNOWN_END)),
        };
        let ran = problem != Some("not_started");
        if let Err(err) = exec::close(&self.state, (self.id, self.node_id), ran, exit_code, problem).await {
            // Its server tells the end of it as well.
            tracing::warn!(command = %self.id, error = ?err, "writing down the end of a command failed");
        }
        let ends_at = self.leaves(ran).await.unwrap_or_else(|err| {
            // It ends by itself, a minute after the time of its command.
            tracing::warn!(sandbox = %self.sandbox_id, error = ?err, "ending the sandbox of a call failed");
            None
        });
        if let Ok(how) = how {
            let _ = out.last(how, ends_at).await;
        }
    }

    /// What becomes of the sandbox. Answers how long it lives, if it does. `ran`: its command, for all that is known.
    async fn leaves(&self, ran: bool) -> AppResult<Option<OffsetDateTime>> {
        let mut stays = !self.is_new || self.keep_s > 0;
        if stays {
            // Until then nobody knows how long it lives.
            let now = self.sandbox_once(|sandbox| sandbox.state != "starting", RUNS_WITHIN).await;
            // Nobody waits any longer for a new one that does not start.
            stays = !self.is_new || ran || now.is_none_or(|sandbox| sandbox.state != "starting");
        }
        if !stays {
            let mut tx = self.state.db.begin().await?;
            let effects = sandboxes::end(&mut tx, Which::One(self.sandbox_id), "ended", None, None).await?;
            effects.commit(&self.state, tx).await?;
            return Ok(None);
        }
        if self.keep_s > 0 {
            // From the end of its command on. A new one has lived only for that.
            ends_later(&self.state, (self.sandbox_id, self.node_id), self.keep_s, self.is_new).await?;
        }
        let sandbox = sandboxes::look(&self.state, self.sandbox_id).await?;
        Ok(sandbox.filter(|sandbox| sandbox.state != "ended").and_then(|sandbox| sandbox.ends_at))
    }

    /// From the first word to the last one.
    async fn through(
        &self,
        files: BTreeMap<String, Content>,
        mut coming: Coming,
        slot: Option<Slot>,
        out: &mut Out,
    ) -> Result<How, Gone> {
        let opened = out.meanwhile(coming.opened(&self.state)).await?;
        let (mut says, mut hears) = match opened {
            Ok(stream) => talk::ends_of(stream),
            // It has not begun, whatever the reason: it would have had to hear from here first.
            Err(_) => {
                coming.give_up();
                return Ok(self.not_started(None).await);
            }
        };
        // Its server has all of it now. What was secret goes with that.
        if let Err(err) = repo::commands::joined(&self.state.db, self.id).await {
            tracing::warn!(command = %self.id, error = %err, "writing down that a command was handed over failed");
        }
        // Its server takes nothing before the sandbox runs.
        says.waits(STARTS_WITHIN + SILENCE);
        let sent = out.meanwhile(async {
            tokio::select! {
                biased;
                // It has ended before it has all of them.
                ended = hears.ended() => Err(ended),
                sent = bring(&mut says, files) => Ok(sent),
            }
        });
        let before = match sent.await? {
            Ok(Ok(())) => None,
            Ok(Err(Lost)) => Some(out.meanwhile(timeout(LAST_WORD, hears.ended())).await?.unwrap_or(Err(Lost))),
            Err(ended) => Some(ended),
        };
        drop(slot);
        if let Some(ended) = before {
            return Ok(self.not_started(ended.ok().as_ref()).await);
        }
        let mut how = How::default();
        // From here on it may run.
        if out.meanwhile(says.go()).await?.is_ok()
            && let Ok(ended) = self.follow(&mut hears, &mut how, out).await?
        {
            return Ok(self.over(how, ended).await);
        }
        // What it has printed may be there, and some of its files.
        how.problem = Some(exec::UNKNOWN_END);
        how.detail = Some(sentence(exec::UNKNOWN_END, self.timeout_s));
        how.files_truncated = true;
        Ok(how)
    }

    /// Takes what comes of it, up to its end.
    async fn follow(
        &self,
        hears: &mut Hears<impl AsyncRead + AsyncWrite>,
        how: &mut How,
        out: &mut Out,
    ) -> Result<Result<Ended, Lost>, Gone> {
        let mut until = Instant::now() + STARTS_WITHIN + SILENCE;
        let (mut count, mut together) = (0, 0);
        loop {
            let said = out.meanwhile(timeout_at(until, hears.next())).await?.unwrap_or(Err(Lost));
            until = until.max(Instant::now() + SILENCE);
            match said {
                Ok(Said::Started) => {
                    until = Instant::now() + Duration::from_secs(self.timeout_s.into()) + SILENCE;
                }
                Ok(Said::Printed { to_stderr, bytes }) => {
                    let all = if to_stderr { &mut how.stderr } else { &mut how.stdout };
                    if all.len() + bytes.len() > PRINTED_MAX {
                        return Ok(Err(Lost));
                    }
                    all.extend_from_slice(&bytes);
                }
                Ok(Said::File { path, bytes, left_out }) => {
                    count += 1;
                    if count > COLLECTED_MAX {
                        return Ok(Err(Lost));
                    }
                    if left_out {
                        out.file(&path, bytes, None).await?;
                        continue;
                    }
                    together += bytes;
                    if bytes > EACH_MAX || together > TOGETHER_MAX {
                        return Ok(Err(Lost));
                    }
                    let Ok(content) = out.whole(hears, bytes).await? else { return Ok(Err(Lost)) };
                    match content {
                        Some(content) => out.file(&path, content.len() as u64, Some(&content)).await?,
                        None => how.files_truncated = true,
                    }
                    out.has_read();
                }
                Ok(Said::Ended(ended)) => return Ok(Ok(ended)),
                Ok(Said::Folder | Said::Bytes(_)) | Err(Lost) => return Ok(Err(Lost)),
            }
        }
    }

    async fn over(&self, how: How, ended: Ended) -> How {
        let Some(word) = ended.problem.as_deref() else {
            let How { stdout, stderr, files_truncated, .. } = how;
            return How {
                exit_code: ended.exit_code,
                // Neither a code nor a word is none of both.
                problem: ended.exit_code.is_none().then_some(exec::UNKNOWN_END),
                detail: ended.exit_code.is_none().then(|| sentence(exec::UNKNOWN_END, self.timeout_s)),
                disk_full: ended.disk_full,
                truncated: ended.truncated,
                files_truncated: files_truncated || ended.files_truncated,
                stdout,
                stderr,
            };
        };
        let problem = match word {
            "not_started" => return self.not_started(Some(&ended)).await,
            "not_found" => "not_found",
            "timed_out" => "timed_out",
            "out_of_memory" => "out_of_memory",
            "too_many_processes" => "too_many_processes",
            "container_ended" => "container_ended",
            _ => exec::UNKNOWN_END,
        };
        let detail = match problem {
            "container_ended" => self.why_it_ended(REPORTS_WITHIN).await,
            _ => None,
        };
        How {
            exit_code: None,
            problem: Some(problem),
            detail: Some(detail.unwrap_or_else(|| sentence(problem, self.timeout_s))),
            disk_full: ended.disk_full,
            truncated: ended.truncated,
            files_truncated: how.files_truncated || ended.files_truncated,
            ..how
        }
    }

    /// It has not run and never will. `said`: the last word of its server, if there was one.
    async fn not_started(&self, said: Option<&Ended>) -> How {
        let file = said.and_then(|said| said.file.as_ref());
        let detail = match file {
            Some(file) => {
                let why = match file.problem.as_str() {
                    "disk_full" => "the disk of the sandbox is full",
                    "not_allowed" => "the user of the image may not write there",
                    "not_a_file" => "something else is there",
                    _ => "it did not get there",
                };
                Some(format!("{} could not be written: {why}.", file.path))
            }
            None => self.why_it_ended(if said.is_some() { REPORTS_WITHIN } else { Duration::ZERO }).await,
        };
        How {
            problem: Some("not_started"),
            detail: Some(detail.unwrap_or_else(|| sentence("not_started", self.timeout_s))),
            disk_full: said.is_some_and(|said| said.disk_full) || file.is_some_and(|file| file.problem == "disk_full"),
            ..How::default()
        }
    }

    /// Why its sandbox has ended, if it has, or does `within` so long.
    async fn why_it_ended(&self, within: Duration) -> Option<String> {
        let over = |sandbox: &SandboxRow| sandbox.state == "ended";
        let sandbox = self.sandbox_once(over, within).await?;
        let why = over(&sandbox).then(|| why_ended(&sandbox).to_owned())?;
        Some(sandbox.detail.filter(|_| sandbox.ended_as.as_deref() == Some("failed")).unwrap_or(why))
    }

    /// Its sandbox as soon as it is `so`, or as it is after `within`.
    async fn sandbox_once(&self, so: fn(&SandboxRow) -> bool, within: Duration) -> Option<SandboxRow> {
        let (state, id) = (&self.state, self.sandbox_id);
        let (now, until) = (sandboxes::look(state, id).await.ok()??, Instant::now() + within);
        if so(&now) {
            return Some(now);
        }
        Some(exec::news_of(state, id, now, so, || sandboxes::look(state, id), until, None).await)
    }
}

/// All files go there, one after the other.
async fn bring(to: &mut Says<impl AsyncRead + AsyncWrite>, files: BTreeMap<String, Content>) -> Result<(), Lost> {
    for (path, content) in files {
        to.file(&path, content.length().ok_or(Lost)?).await?;
        content.goes(to).await?;
        to.whole().await?;
    }
    Ok(())
}

fn sentence(problem: &str, timeout_s: u32) -> String {
    match problem {
        "not_found" => "The sandbox has no such program, or none that can be started.",
        "timed_out" => return format!("It took longer than its {timeout_s} s."),
        "out_of_memory" => "What ran in the sandbox wanted more memory than it had.",
        "too_many_processes" => "What ran in the sandbox had too many processes.",
        "container_ended" => "The sandbox ended while it ran.",
        "not_started" => "Its server did not start it.",
        _ => "No word came from its server. It may have run.",
    }
    .to_owned()
}

// ------------------------------------------------------------------ the answer

/// The answer while it is written: its JSON in pieces, and blanks for as long as there is none.
struct Out {
    sandbox_id: Uuid,
    to: mpsc::Sender<Bytes>,
    blanks: Interval,
    /// What has not gone out yet.
    json: Vec<u8>,
    /// So many files stand in it. `None`: it has not begun.
    files: Option<usize>,
    /// Where large answers are counted.
    room: Option<Place>,
}

impl Out {
    fn new(sandbox_id: Uuid, to: mpsc::Sender<Bytes>, room: Option<Place>) -> Self {
        // The first one is due at once.
        let mut blanks = interval(BLANK_EVERY);
        blanks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        Self { sandbox_id, to, blanks, json: Vec::new(), files: None, room }
    }

    /// What comes of `work`. Whoever waits for the answer gets a blank every now and then, and nothing goes on once they
    /// are gone.
    async fn meanwhile<T>(&mut self, work: impl Future<Output = T>) -> Result<T, Gone> {
        tokio::pin!(work);
        loop {
            tokio::select! {
                biased;
                () = self.to.closed() => return Err(Gone),
                done = &mut work => return Ok(done),
                _ = self.blanks.tick() => {}
            }
            self.json.push(b' ');
            self.flush().await?;
        }
    }

    async fn flush(&mut self) -> Result<(), Gone> {
        let piece = Bytes::from(std::mem::take(&mut self.json));
        self.blanks.reset();
        match timeout(QUIET, self.to.send(piece)).await {
            Ok(Ok(())) => Ok(()),
            _ => Err(Gone),
        }
    }

    async fn write(&mut self, json: &str) -> Result<(), Gone> {
        self.json.extend_from_slice(json.as_bytes());
        if self.json.len() >= PIECE { self.flush().await } else { Ok(()) }
    }

    /// A text, however long, as JSON.
    async fn text(&mut self, text: &str) -> Result<(), Gone> {
        self.write("\"").await?;
        let mut rest = text;
        while !rest.is_empty() {
            let (some, after) = rest.split_at(rest.floor_char_boundary(PIECE / 4));
            let quoted = Value::from(some).to_string();
            self.write(quoted.get(1..quoted.len() - 1).unwrap_or_default()).await?;
            rest = after;
        }
        self.write("\"").await
    }

    async fn begin(&mut self) -> Result<usize, Gone> {
        if let Some(files) = self.files {
            return Ok(files);
        }
        self.files = Some(0);
        self.write(&format!("{{\"sandbox_id\":\"{}\",\"files\":[", self.sandbox_id)).await?;
        Ok(0)
    }

    /// The whole content of a file that has begun. `None`: this process has no room for it now.
    async fn whole(
        &mut self,
        from: &mut Hears<impl AsyncRead + AsyncWrite>,
        bytes: u64,
    ) -> Result<Result<Option<Vec<u8>>, Lost>, Gone> {
        let room = self.room.clone();
        let takes = async {
            let has_room = || room.as_ref().is_none_or(|room| room.grow(usize::try_from(bytes).unwrap_or(usize::MAX)));
            let waits = async {
                while !has_room() {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            };
            let mut all = timeout(QUIET, waits).await.is_ok().then(Vec::new);
            loop {
                match from.soon().await? {
                    Said::Bytes(some) if some.is_empty() => return Ok(all),
                    Said::Bytes(some) => all.iter_mut().for_each(|all| all.extend_from_slice(&some)),
                    _ => return Err(Lost),
                }
            }
        };
        self.meanwhile(takes).await
    }

    /// A file is written, and its room is somebody else's.
    fn has_read(&self) {
        if let Some(room) = &self.room {
            room.leave();
        }
    }

    /// `None`: it is only named.
    async fn file(&mut self, path: &str, bytes: u64, content: Option<&[u8]>) -> Result<(), Gone> {
        let before = self.begin().await?;
        self.files = Some(before + 1);
        self.write(if before == 0 { "{\"path\":" } else { ",{\"path\":" }).await?;
        self.text(path).await?;
        let left_out = if content.is_none() { "\"too_large\"" } else { "null" };
        self.write(&format!(",\"bytes\":{bytes},\"left_out\":{left_out}")).await?;
        let text = content.and_then(|content| std::str::from_utf8(content).ok());
        match (content, text.filter(|text| !text.contains('\0'))) {
            (None, _) => self.write(",\"text\":null,\"base64\":null}").await,
            (Some(_), Some(text)) => {
                self.write(",\"base64\":null,\"text\":").await?;
                self.text(text).await?;
                self.write("}").await
            }
            (Some(content), None) => {
                self.write(",\"text\":null,\"base64\":\"").await?;
                for some in content.chunks(PIECE / 4 * 3) {
                    self.write(&BASE64.encode(some)).await?;
                }
                self.write("\"}").await
            }
        }
    }

    /// The rest of it.
    async fn last(mut self, how: How, ends_at: Option<OffsetDateTime>) -> Result<(), Gone> {
        self.begin().await?;
        let ends_at = ends_at.and_then(|at| at.format(&time::format_description::well_known::Rfc3339).ok());
        let How { exit_code, problem, detail, disk_full, stdout, stderr, truncated, files_truncated } = how;
        let rest = json!({
            "files_truncated": files_truncated, "ends_at": ends_at, "exit_code": exit_code, "problem": problem,
            "detail": detail, "disk_full": disk_full, "truncated": truncated,
        });
        // What it has printed is written by itself, it may be long.
        let rest = rest.to_string();
        let rest = rest.strip_prefix('{').and_then(|rest| rest.strip_suffix('}')).unwrap_or_default();
        self.write(&format!("],{rest}")).await?;
        for (name, bytes) in [("stdout", stdout), ("stderr", stderr)] {
            self.write(&format!(",\"{name}\":")).await?;
            self.text(&printed(&bytes, truncated)).await?;
        }
        self.write("}").await?;
        self.flush().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(request: Value) -> AppResult<(Runs, In)> {
        asked(serde_json::from_value(request).unwrap_or_else(|e| panic!("{e}")))
    }

    /// Each field with what is wrong with it.
    fn wrong(request: Value) -> Vec<String> {
        let Err(error) = of(request) else { return Vec::new() };
        let problem: Value = serde_json::from_slice(&error.to_json("")).unwrap_or_default();
        let word = |of: &Value| of.as_str().unwrap_or_default().to_owned();
        let errors = problem["errors"].as_array().cloned().unwrap_or_default();
        errors.iter().map(|e| format!("{}: {}", word(&e["field"]), word(&e["code"]))).collect()
    }

    #[test]
    fn a_command_is_all_that_has_to_be_said() {
        let Ok((runs, In::New(new))) = of(json!({ "command": ["ls"] })) else { panic!("it is right") };
        assert_eq!((new.image, new.memory_mb, new.cpu_millis, new.disk_mb), (None, None, 1000, 1024));
        assert_eq!((new.lifetime_s, new.internet, new.of_one_call, new.folder.as_str()), (120, false, true, "/work"));
        let sandbox = InSandbox { takes_files: true, then_end: true, ..InSandbox::default() };
        assert_eq!((runs.timeout_s, runs.keep_s, runs.params.sandbox), (60, 0, Some(sandbox)));

        let longer = json!({ "command": ["ls"], "timeout_s": 600, "keep_s": 5, "folder": "/srv/", "internet": true });
        let Ok((runs, In::New(new))) = of(longer) else { panic!("it is right") };
        assert_eq!((new.lifetime_s, new.internet, new.of_one_call, new.folder.as_str()), (660, true, false, "/srv"));
        let sandbox = InSandbox { takes_files: true, ..InSandbox::default() };
        assert_eq!((runs.keep_s, runs.params.sandbox), (5, Some(sandbox)));

        let id = Uuid::now_v7();
        let there = json!({ "command": ["ls"], "sandbox_id": id, "folder": "/srv/", "collect": ["out/**"] });
        let Ok((runs, In::There(there))) = of(there) else { panic!("it is right") };
        let (folder, collect) = (Some("/srv".to_owned()), vec!["out/**".to_owned()]);
        let sandbox = InSandbox { folder, collect, takes_files: true, ..InSandbox::default() };
        assert_eq!((there, runs.params.sandbox), (id, Some(sandbox)));
    }

    #[test]
    fn what_is_wrong_is_said_at_once() {
        let more = |field: &str, value: Value| {
            let mut request = json!({ "command": ["ls"] });
            request[field] = value;
            wrong(request)
        };
        assert_eq!(wrong(json!({})), ["command: required"]);
        for (field, value) in [("timeout_s", json!(601)), ("keep_s", json!(86_401)), ("memory_mb", json!(1))] {
            assert_eq!(more(field, value), [format!("{field}: out_of_range")]);
        }
        assert_eq!(more("stdin", json!("a".repeat(STDIN_MAX_BYTES + 1))), ["stdin: too_long"]);
        assert_eq!(more("collect", json!(vec!["a"; 17])), ["collect: too_many"]);
        assert_eq!(more("collect", json!(["a", ""])), ["collect: invalid_format"]);
        assert_eq!(more("sandbox_id", json!("7")), ["sandbox_id: invalid_format"]);
        let many = |n: usize| (0..n).map(|i| (format!("f{i}"), json!(""))).collect::<serde_json::Map<_, _>>();
        assert!(more("files", json!(many(100))).is_empty());
        assert_eq!(more("files", json!(many(101))), ["files: too_many"]);
        for path in ["", "a\nb", &"a".repeat(1025)] {
            assert_eq!(more("files", json!({ path: "" })), ["files: invalid_format"], "{path:?}");
        }
        let of_new = json!({
            "command": ["ls"], "sandbox_id": Uuid::now_v7(), "image": "a", "memory_mb": 128, "cpus": 1, "disk_mb": 256,
            "internet": false, "labels": {},
        });
        let fields = ["image", "memory_mb", "cpus", "disk_mb", "internet", "labels"];
        assert_eq!(wrong(of_new), fields.map(|field| format!("{field}: conflict")));
        for neither in [json!(7), json!({}), json!({ "base64": "", "text": "" }), json!(["a"])] {
            let request = json!({ "command": ["ls"], "files": { "a": neither } });
            assert!(serde_json::from_value::<RunRequest>(request).is_err());
        }
    }

    #[test]
    fn base64_is_read_as_strictly_as_it_is_written() {
        let long = vec![7; IN_BASE64 + 1];
        for bytes in [&b""[..], b"a", b"ab", b"abc", b"\0\xff", &long] {
            let text = Content::Base64(BASE64.encode(bytes));
            assert_eq!(text.length(), Some(bytes.len() as u64));
        }
        assert_eq!(Content::Text("é".to_owned()).length(), Some(2));
        for text in ["YQ", "YQ=", "YQ==YQ==", "=", "====", "Y Q=", "YR==", "_w=="] {
            assert_eq!(Content::Base64(text.to_owned()).length(), None, "{text}");
            assert_eq!(
                wrong(json!({ "command": ["ls"], "files": { "a": { "base64": text } } })),
                ["files.a: invalid_value"]
            );
        }
    }

    /// What somebody reads of an answer that `writes` some of, and how many pieces it came in.
    async fn read(how: How, files: &[(&str, u64, Option<&[u8]>)]) -> (Value, usize) {
        let (to, mut pieces) = mpsc::channel(1);
        let mut out = Out::new(Uuid::nil(), to, None);
        let writes = async {
            // The first blank is there before anything else is.
            assert!(out.meanwhile(tokio::time::sleep(Duration::from_millis(5))).await.is_ok());
            for (path, bytes, content) in files {
                assert!(out.file(path, *bytes, *content).await.is_ok());
                assert!(out.meanwhile(async {}).await.is_ok());
            }
            assert!(out.last(how, Some(OffsetDateTime::UNIX_EPOCH)).await.is_ok());
        };
        let reads = async {
            let mut all = Vec::new();
            while let Some(piece) = pieces.recv().await {
                all.push(piece);
            }
            all
        };
        let ((), all) = tokio::join!(writes, reads);
        assert_eq!(all.first().map(|first| &first[..]), Some(&b" "[..]));
        assert!(all.iter().all(|piece| piece.len() < 8 * PIECE));
        (serde_json::from_slice(&all.concat()).unwrap_or_else(|e| panic!("{e}")), all.len())
    }

    fn file(path: &str, bytes: usize, text: Value, base64: Value, left_out: Value) -> Value {
        json!({ "path": path, "bytes": bytes, "text": text, "base64": base64, "left_out": left_out })
    }

    #[tokio::test]
    async fn an_answer_is_json_however_long_it_is() {
        let text = "\u{1}\"\\é\n".repeat(40_000);
        let bytes = vec![0xff; 100_001];
        let files: [(&str, u64, Option<&[u8]>); 5] = [
            ("a \"b\".txt", text.len() as u64, Some(text.as_bytes())),
            ("empty", 0, Some(b"")),
            ("a.bin", bytes.len() as u64, Some(&bytes)),
            ("zero", 2, Some(b"a\0")),
            ("large", 9 << 20, None),
        ];
        let how = How {
            exit_code: Some(3),
            disk_full: true,
            stdout: b"\x80out".to_vec(),
            stderr: b"}{".to_vec(),
            truncated: true,
            files_truncated: true,
            ..How::default()
        };
        let (answer, pieces) = read(how, &files).await;
        assert!(pieces > 10, "{pieces}");
        let none = Value::Null;
        let expected = json!({
            "sandbox_id": Uuid::nil(), "ends_at": "1970-01-01T00:00:00Z", "exit_code": 3, "problem": null,
            "detail": null, "disk_full": true, "stdout": "out", "stderr": "}{", "truncated": true,
            "files": [
                file("a \"b\".txt", text.len(), json!(text), none.clone(), none.clone()),
                file("empty", 0, json!(""), none.clone(), none.clone()),
                file("a.bin", bytes.len(), none.clone(), json!(BASE64.encode(&bytes)), none.clone()),
                file("zero", 2, none.clone(), json!("YQA="), none.clone()),
                file("large", 9 << 20, none.clone(), none, json!("too_large")),
            ],
            "files_truncated": true,
        });
        assert_eq!(answer, expected);

        // One without files is as whole.
        let how = How { problem: Some("not_started"), detail: Some("{}".to_owned()), ..How::default() };
        let (answer, _) = read(how, &[]).await;
        assert_eq!(
            (&answer["files"], &answer["detail"], &answer["exit_code"]),
            (&json!([]), &json!("{}"), &Value::Null)
        );
    }
}
