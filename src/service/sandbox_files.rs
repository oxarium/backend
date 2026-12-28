//! Files into sandboxes and out of them (contract sandboxes.md "Files"). They go through this process piece by piece: a
//! client or a sandbox that is slow holds up the other one and nobody else, and no file is ever held whole.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes, HttpBody as _};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use http::HeaderValue;
use http::header::{CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_TYPE, X_CONTENT_TYPE_OPTIONS};
use http_body_util::BodyExt;
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::time::{Instant, timeout, timeout_at};
use tokio_rustls::server::TlsStream;
use uuid::Uuid;

use crate::compute::exec::{self, Coming, NoStream};
use crate::db::tunnel::{PER_ACTOR, Slot as OwnPlace, TunnelSlots};
use crate::domain::CommandKind;
use crate::error::{AppError, AppResult};
use crate::http::answers::InPieces;
use crate::http::inflight::Slot;
use crate::http::to_end::{self, Clock};
use crate::principal::Caller;
use crate::sandboxes;
use crate::sandboxes::talk::{self, Ended, FILE_MAX, Hears, Lost, SILENCE, Said, Says, is_path};
use crate::service::AuditCtx;
use crate::service::sandbox_commands::{Order, refused, send};
use crate::service::sandboxes::{ended, enter, started, starting};
use crate::state::AppState;

/// So many are on their way through this process at once.
const AT_ONCE: usize = 32;
/// And so many folders are read. Of these all is held, up to 2 MiB.
const FOLDERS_AT_ONCE: usize = 4;
const ENTRIES_MAX: usize = 1000;
/// So long one waits for a sandbox that does not run yet.
const STARTS_WITHIN: Duration = Duration::from_secs(45);
/// A call has 75 s until its answer begins.
const ANSWERS_WITHIN: Duration = Duration::from_secs(60);
/// A client has given up when nothing has moved for so long.
const QUIET: Duration = Duration::from_secs(30);
/// What a server has said before it went is there by then.
const LAST_WORD: Duration = Duration::from_secs(5);

/// The words of a server for what it has not done.
const WORDS: [&str; 8] =
    ["not_found", "not_a_file", "not_allowed", "too_large", "disk_full", "too_many", "not_running", "not_started"];

/// The files that are on their way through this process.
pub struct Files {
    all: Arc<Semaphore>,
    folders: Semaphore,
    of_one: TunnelSlots,
}

impl Default for Files {
    fn default() -> Self {
        Self {
            all: Arc::new(Semaphore::new(AT_ONCE)),
            folders: Semaphore::new(FOLDERS_AT_ONCE),
            of_one: TunnelSlots::default(),
        }
    }
}

/// One of them, until this is dropped.
struct Place {
    _of_all: OwnedSemaphorePermit,
    _own: OwnPlace,
}

impl Files {
    fn place(&self, who: Uuid) -> AppResult<Place> {
        let own = self.of_one.acquire(who).ok_or_else(|| {
            AppError::rate_limited(1).with_detail(format!("At most {PER_ACTOR} files may be on their way at once."))
        })?;
        let of_all = Arc::clone(&self.all).try_acquire_owned().map_err(|_| AppError::overloaded())?;
        Ok(Place { _of_all: of_all, _own: own })
    }
}

// ------------------------------------------------------------------ to the server and back

/// One that the sandbox's server has been told of. Whatever becomes of whoever wants it, its place in the sandbox is
/// given back.
struct Known {
    state: AppState,
    sandbox_id: Uuid,
    node_id: Uuid,
    id: Uuid,
    open: bool,
}

impl Known {
    async fn over(mut self, problem: Option<&'static str>) {
        self.open = false;
        close(&self.state, (self.id, self.node_id), problem).await;
    }

    /// It was not done, for this word of its server. Answers with what the caller hears.
    async fn failed(self, word: &str) -> AppError {
        let problem = WORDS.into_iter().find(|known| *known == word).unwrap_or(exec::UNKNOWN_END);
        let (state, sandbox_id) = (self.state.clone(), self.sandbox_id);
        self.over(Some(problem)).await;
        match problem {
            "not_found" | "not_a_file" | "not_allowed" | "too_large" => AppError::field("path", problem),
            "disk_full" => AppError::disk_full("The disk of this sandbox is full."),
            "too_many" => AppError::rate_limited(1),
            _ => match sandboxes::look(&state, sandbox_id).await {
                Ok(Some(sandbox)) if sandbox.state == "ended" => ended(&sandbox),
                Ok(None) => AppError::not_found(),
                _ => refused(problem).unwrap_or_else(|| {
                    AppError::overloaded()
                        .with_detail("The server of this sandbox does not answer. Try again in a moment.")
                }),
            },
        }
    }
}

impl Drop for Known {
    fn drop(&mut self) {
        if self.open {
            let (state, of, counted) = (self.state.clone(), (self.id, self.node_id), to_end::counted());
            tokio::spawn(async move {
                close(&state, of, Some(exec::UNKNOWN_END)).await;
                drop(counted);
            });
        }
    }
}

async fn close(state: &AppState, of: (Uuid, Uuid), problem: Option<&str>) {
    if let Err(err) = exec::close(state, of, true, None, problem).await {
        // Its server tells the end of it as well.
        tracing::warn!(command = %of.0, error = ?err, "writing down the end of a file failed");
    }
}

/// One whose server has opened the stream.
struct Begun {
    known: Known,
    place: Place,
    says: Says<TlsStream<TcpStream>>,
    hears: Hears<TlsStream<TcpStream>>,
    /// The answer has to begin by then.
    until: Instant,
}

/// Everything that is the same for all three.
async fn begin(
    state: &AppState,
    caller: &Caller,
    sandbox_id: Uuid,
    does: &'static str,
    path: Option<&str>,
    slot: Option<&Slot>,
) -> AppResult<Begun> {
    let now = Instant::now();
    let mut of = enter(state, caller, sandbox_id).await?;
    let path = path.unwrap_or_default();
    if !is_path(path) {
        let why = match path.len() {
            0 => "required",
            1..=1024 => "invalid_format",
            _ => "too_long",
        };
        return Err(AppError::field("path", why));
    }
    let (audit, exec) = (AuditCtx::from_caller(caller), &state.compute.exec);
    let place = exec.files.place(audit.actor.id.unwrap_or_default())?;
    of.sandbox = started(state, of.sandbox, now + STARTS_WITHIN, slot).await;
    match of.sandbox.state.as_str() {
        "starting" => return Err(starting()),
        "ended" => return Err(ended(&of.sandbox)),
        _ => {}
    }
    of.entered(state, &audit).await?;
    let (node_id, until) = (of.sandbox.node_id, now + ANSWERS_WITHIN);
    let mut coming = Coming::new(state, node_id, until);
    let order = Order {
        id: coming.id,
        kind: CommandKind::File,
        by: Some(&audit.actor),
        console_id: Some(exec.terminals.console),
        params: json!({ "do": does, "path": path }),
        secret: exec::seal_nothing(state, coming.id)?,
    };
    send(state, &of, order).await?;
    let known = Known { state: state.clone(), sandbox_id, node_id, id: coming.id, open: true };
    // Whoever waits for a server or for bytes is not one of the calls that this process works on.
    if let Some(slot) = slot {
        slot.release();
    }
    let word = match coming.opened(state).await {
        Ok(stream) => {
            let (says, hears) = talk::ends_of(stream);
            return Ok(Begun { known, place, says, hears, until });
        }
        Err(NoStream::NotStarted) => "not_started".to_owned(),
        Err(NoStream::Ended(told)) => told.refused.or(told.problem).unwrap_or_default(),
        Err(NoStream::Gone | NoStream::Lost) => exec::UNKNOWN_END.to_owned(),
    };
    coming.give_up();
    Err(known.failed(&word).await)
}

// ------------------------------------------------------------------ into it

/// Why a body has not gone to its server as a whole.
enum Broken {
    /// By its client. `comes`: more of it may still be on its way.
    Client {
        refusal: AppError,
        comes: bool,
    },
    Server,
}

impl From<Lost> for Broken {
    fn from(_: Lost) -> Self {
        Self::Server
    }
}

/// `PUT /v1/sandboxes/{sandbox_id}/files`: the file is there whole, or it is as it was.
pub async fn put(
    state: &AppState,
    caller: &Caller,
    sandbox_id: Uuid,
    path: Option<&str>,
    mut body: Body,
    clock: Option<Clock>,
    slot: Option<&Slot>,
) -> AppResult<()> {
    let length = body.size_hint().exact();
    if length.is_some_and(|bytes| bytes > FILE_MAX) {
        return Err(AppError::payload_too_large());
    }
    // It may take as long as it likes, as long as something moves.
    let _stopped = clock.map(Clock::stop);
    let Begun { known, place: _place, mut says, mut hears, .. } =
        begin(state, caller, sandbox_id, "put", path, slot).await?;
    let sent = tokio::select! {
        biased;
        // It takes no more of it, and says why.
        ended = hears.ended() => Ok(ended),
        sent = pass_in(&mut body, path.unwrap_or_default(), length.unwrap_or(FILE_MAX), &mut says) => Err(sent),
    };
    let ended = match sent {
        Ok(ended) => ended,
        Err(Ok(())) => timeout(SILENCE, hears.ended()).await.unwrap_or(Err(Lost)),
        Err(Err(Broken::Server)) => timeout(LAST_WORD, hears.ended()).await.unwrap_or(Err(Lost)),
        Err(Err(Broken::Client { refusal, comes })) => {
            // Its server hears no end of the file.
            drop((says, hears));
            known.over(Some(exec::UNKNOWN_END)).await;
            if comes {
                rest(body).await;
            }
            return Err(refusal);
        }
    };
    let word = match ended {
        Ok(Ended { problem: None, .. }) => {
            known.over(None).await;
            return Ok(());
        }
        Ok(Ended { problem: Some(word), .. }) => word,
        Err(Lost) => exec::UNKNOWN_END.to_owned(),
    };
    let refusal = known.failed(&word).await;
    rest(body).await;
    Err(refusal)
}

async fn pass_in(
    body: &mut Body,
    path: &str,
    bytes: u64,
    to: &mut Says<impl AsyncRead + AsyncWrite>,
) -> Result<(), Broken> {
    let broken = |refusal, comes| Broken::Client { refusal, comes };
    to.file(path, bytes).await?;
    let mut left = bytes;
    loop {
        let frame = match timeout(QUIET, body.frame()).await {
            Ok(Some(Ok(frame))) => frame,
            Ok(None) => return Ok(to.whole().await?),
            Ok(Some(Err(_))) => return Err(broken(AppError::bad_request("the request body was not whole"), false)),
            Err(_) => return Err(broken(AppError::request_timeout(), false)),
        };
        if let Ok(some) = frame.into_data() {
            left = left.checked_sub(some.len() as u64).ok_or_else(|| broken(AppError::payload_too_large(), true))?;
            to.bytes(&some).await?;
        }
    }
}

/// Takes the rest of a body that nobody wants. A client that still sends when its connection closes may never read the
/// answer.
async fn rest(mut body: Body) {
    let _ = timeout(QUIET, async { while let Some(Ok(_)) = body.frame().await {} }).await;
}

// ------------------------------------------------------------------ out of it

/// What is in a folder.
#[derive(Debug, Deserialize, Serialize)]
struct Folder {
    path: String,
    entries: Vec<Entry>,
    truncated: bool,
}

#[derive(Debug, Deserialize, Serialize)]
struct Entry {
    name: String,
    kind: Kind,
    /// Of a file.
    bytes: Option<u64>,
    #[serde(with = "time::serde::rfc3339::option")]
    modified_at: Option<OffsetDateTime>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Kind {
    File,
    Folder,
    Link,
    Other,
}

impl Folder {
    /// A stranger's words, too.
    fn of(json: &[u8]) -> Result<Self, Lost> {
        let folder = serde_json::from_slice::<Self>(json).map_err(|_| Lost)?;
        let names = folder.entries.iter().all(|entry| is_path(&entry.name) && !entry.name.contains('/'));
        if names && is_path(&folder.path) && folder.entries.len() <= ENTRIES_MAX { Ok(folder) } else { Err(Lost) }
    }
}

/// `GET /v1/sandboxes/{sandbox_id}/files`: the bytes of a file, or what is in a folder.
pub async fn get(
    state: &AppState,
    caller: &Caller,
    sandbox_id: Uuid,
    path: Option<&str>,
    slot: Option<&Slot>,
) -> AppResult<Response> {
    let Begun { known, place, says, mut hears, until } = begin(state, caller, sandbox_id, "get", path, slot).await?;
    let word = match timeout_at(until, hears.next()).await.unwrap_or(Err(Lost)) {
        Ok(Said::File { left_out: false, .. }) => return Ok(file(known, place, says, hears)),
        Ok(Said::Folder) => {
            let folder = timeout_at(until, folder(&state.compute.exec.files, &mut hears)).await;
            match folder.unwrap_or(Err(Lost)) {
                Ok(folder) => {
                    known.over(None).await;
                    return Ok(Json(folder).into_response());
                }
                Err(Lost) => exec::UNKNOWN_END.to_owned(),
            }
        }
        Ok(Said::Ended(Ended { problem: Some(word), .. })) => word,
        _ => exec::UNKNOWN_END.to_owned(),
    };
    Err(known.failed(&word).await)
}

async fn folder(files: &Files, from: &mut Hears<impl AsyncRead + AsyncWrite>) -> Result<Folder, Lost> {
    let _place = files.folders.acquire().await.map_err(|_| Lost)?;
    let mut json = Vec::new();
    loop {
        match from.next().await? {
            Said::Bytes(some) if some.is_empty() => return Folder::of(&json),
            Said::Bytes(some) => json.extend_from_slice(&some),
            _ => return Err(Lost),
        }
    }
}

/// The bytes that come, as an answer. Code that nobody has read has written them: no browser may show them under this
/// address. Its server knows how many there are, and is not believed.
fn file(
    known: Known,
    place: Place,
    says: Says<TlsStream<TcpStream>>,
    mut hears: Hears<TlsStream<TcpStream>>,
) -> Response {
    let (out, pieces) = mpsc::channel(1);
    let counted = to_end::counted();
    tokio::spawn(async move {
        let _until_its_end = (place, says, counted);
        let whole = pass_out(&mut hears, &out).await;
        known.over((!whole).then_some(exec::UNKNOWN_END)).await;
    });
    let pieces = futures_util::stream::unfold(pieces, |mut pieces| async move {
        let piece: io::Result<Bytes> = pieces.recv().await?;
        Some((piece, pieces))
    });
    let headers = [
        (CONTENT_TYPE, HeaderValue::from_static("application/octet-stream")),
        (CONTENT_DISPOSITION, HeaderValue::from_static("attachment")),
        (CACHE_CONTROL, HeaderValue::from_static("private, no-store")),
        (X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")),
    ];
    (headers, Extension(InPieces), Body::from_stream(pieces)).into_response()
}

/// `false`: not all of it. The answer breaks off then, so that nobody takes what has come for the whole file.
async fn pass_out(from: &mut Hears<impl AsyncRead + AsyncWrite>, to: &mpsc::Sender<io::Result<Bytes>>) -> bool {
    loop {
        let said = tokio::select! {
            said = from.soon() => said,
            () = to.closed() => return false,
        };
        let piece = match said {
            Ok(Said::Bytes(some)) if some.is_empty() => return true,
            Ok(Said::Bytes(some)) => Ok(some),
            _ => Err(io::Error::other("the file broke off")),
        };
        let is_last = piece.is_err();
        if !matches!(timeout(QUIET, to.send(piece)).await, Ok(Ok(()))) || is_last {
            return false;
        }
    }
}

// ------------------------------------------------------------------ away

/// `DELETE /v1/sandboxes/{sandbox_id}/files`: a file, or a folder with all that is in it. Nothing is there afterwards.
pub async fn delete(
    state: &AppState,
    caller: &Caller,
    sandbox_id: Uuid,
    path: Option<&str>,
    slot: Option<&Slot>,
) -> AppResult<()> {
    let Begun { known, place: _place, says: _says, mut hears, until } =
        begin(state, caller, sandbox_id, "delete", path, slot).await?;
    let word = match timeout_at(until, hears.ended()).await.unwrap_or(Err(Lost)) {
        Ok(Ended { problem: None, .. }) => {
            known.over(None).await;
            return Ok(());
        }
        Ok(Ended { problem: Some(word), .. }) => word,
        Err(Lost) => exec::UNKNOWN_END.to_owned(),
    };
    Err(known.failed(&word).await)
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;

    #[test]
    fn what_is_in_a_folder_is_read_as_from_a_stranger() {
        let entry = |name: &str, kind: &str| json!({ "name": name, "kind": kind, "bytes": 7, "modified_at": "2026-12-28T12:00:00Z" });
        let of = |entries: Vec<Value>| {
            let all = json!({ "path": "out", "entries": entries, "truncated": false }).to_string();
            Folder::of(all.as_bytes())
        };
        let mut folder = json!({ "name": "a", "kind": "folder", "bytes": null, "modified_at": null });
        let read = of(vec![entry("b c", "file"), folder.clone()]).unwrap_or_else(|_| panic!("it is one"));
        let said = json!({ "path": "out", "entries": [entry("b c", "file"), folder.clone()], "truncated": false });
        assert_eq!(serde_json::to_value(read).unwrap_or_default(), said);
        // What else a server says does not go on to the caller.
        folder["owner"] = json!(0);
        let read = serde_json::to_value(of(vec![folder]).ok()).unwrap_or_default();
        assert_eq!(read["entries"][0].get("owner"), None);
        assert!(of(vec![entry("a", "file"); ENTRIES_MAX]).is_ok());
        for wrong in [
            vec![entry("a", "file"); ENTRIES_MAX + 1],
            vec![entry("a/b", "file")],
            vec![entry("a\nb", "file")],
            vec![entry("", "file")],
            vec![entry("a", "socket")],
        ] {
            assert_eq!(of(wrong).err(), Some(Lost));
        }
        assert!(Folder::of(b"{}").is_err() && Folder::of(b"").is_err());
    }
}
