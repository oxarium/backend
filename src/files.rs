//! Links to files for people: the dump of a backup (database.md "Retention by plan"), the files of
//! a workspace's export (leaving.md "Data export") and of an analytics export (insights.md
//! "Exports"). A bucket elsewhere is reached from everywhere, and the link is a presigned URL of
//! it. The storage on this server is not, nor one inside the operator's network: there the link is
//! `https://<console>/v1/files/<token>`, and this server passes the file on.
//!
//! The token is the whole permission, as the signature in a presigned URL is: which object, under
//! which name, until when, with a MAC. Whatever it says, it opens dumps and exports only: one made
//! by a mistake must not lead to a database's backups or to the platform's.

use std::fmt::Display;
use std::time::Duration;

use axum::Extension;
use axum::body::Body;
use axum::response::{IntoResponse, Response};
use data_encoding::BASE64URL_NOPAD;
use http::HeaderValue;
use http::header::{CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_TYPE, X_CONTENT_TYPE_OPTIONS};
use http_body_util::BodyExt;
use hyper::body::Bytes;
use time::OffsetDateTime;
use tokio::sync::{OwnedSemaphorePermit, mpsc};
use uuid::Uuid;

use crate::crypto::Keyring;
use crate::db::s3::{ChannelBody, S3Client};
use crate::error::{AppError, AppResult};
use crate::http::answers::InPieces;
use crate::state::AppState;

/// Files this process passes on at a time.
pub const AT_ONCE: usize = 4;
/// A file that has not moved for this long is given up, whoever stopped.
const STALLED: Duration = Duration::from_secs(30);
const MAC_LEN: usize = 32;
const NAME_MAX: usize = 100;
/// No token of ours is longer.
const TOKEN_MAX: usize = 512;

/// What a link opens.
#[derive(Debug, PartialEq, Eq)]
struct File {
    key: String,
    /// What a browser stores it as.
    name: String,
}

/// Makes the links to files of the storage in use.
pub struct Links<'a> {
    state: &'a AppState,
    storage: S3Client,
    /// People do not reach the storage themselves.
    inside: bool,
}

impl<'a> Links<'a> {
    /// `None`: there is no storage.
    pub async fn of(state: &'a AppState) -> AppResult<Option<Self>> {
        let Some(storage) = state.config.databases.backup.as_ref() else { return Ok(None) };
        let inside = state.config.storage_is_here() || crate::outbound::only_inside(&storage.endpoint).await;
        let storage = S3Client::new(storage, state.fleet.provider.clone()).map_err(AppError::internal)?;
        Ok(Some(Self { state, storage, inside }))
    }

    /// A link to the object at `key` that works for `valid`; the console's own gives it `name`.
    pub fn to(&self, key: &str, name: &str, valid: Duration) -> String {
        if !self.inside {
            return self.storage.presign_get(key, valid).to_string();
        }
        let token = seal(&self.state.keyring, key, name, OffsetDateTime::now_utc() + valid);
        format!("{}/v1/files/{token}", self.state.config.public_dashboard_url)
    }
}

fn is_id(text: &str) -> bool {
    Uuid::try_parse(text).is_ok_and(|id| id.hyphenated().to_string() == text)
}

/// The files that people get links to: `dumps/<database>/<download>.dump`,
/// `exports/<workspace>/<export>/workspace.json` and
/// `exports/<workspace>/analytics/<export>/env=<environment>/day=<day>/<file>`.
fn for_people(key: &str) -> bool {
    match key.split('/').collect::<Vec<_>>().as_slice() {
        ["dumps", database, file] => is_id(database) && file.strip_suffix(".dump").is_some_and(is_id),
        ["exports", workspace, export, "workspace.json"] => is_id(workspace) && is_id(export),
        ["exports", workspace, "analytics", export, env, day, file] => {
            is_id(workspace)
                && is_id(export)
                && env.strip_prefix("env=").is_some_and(is_id)
                && day.strip_prefix("day=").is_some_and(is_name)
                && is_name(file)
        }
        _ => false,
    }
}

/// A name that needs no quoting anywhere.
fn is_name(name: &str) -> bool {
    (1..=NAME_MAX).contains(&name.len())
        && !name.starts_with('.')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// The token: the end of its time, the length of the name, the name and the key, then their MAC.
fn seal(keyring: &Keyring, key: &str, name: &str, until: OffsetDateTime) -> String {
    let name = if is_name(name) { name } else { "file" };
    let mut token = until.unix_timestamp().to_be_bytes().to_vec();
    token.push(u8::try_from(name.len()).unwrap_or_default());
    token.extend_from_slice(name.as_bytes());
    token.extend_from_slice(key.as_bytes());
    token.extend_from_slice(&keyring.file_link_mac(&token));
    BASE64URL_NOPAD.encode(&token)
}

/// The file `token` opens now. Nobody hears what is wrong with one that opens none.
fn open(keyring: &Keyring, token: &str, now: OffsetDateTime) -> Option<File> {
    if token.len() > TOKEN_MAX {
        return None;
    }
    let token = BASE64URL_NOPAD.decode(token.as_bytes()).ok()?;
    let (said, mac) = token.split_at_checked(token.len().checked_sub(MAC_LEN)?)?;
    if !keyring.is_file_link_mac(said, mac) {
        return None;
    }
    let (until, rest) = said.split_first_chunk::<8>()?;
    let (len, rest) = rest.split_first()?;
    let (name, key) = std::str::from_utf8(rest).ok()?.split_at_checked(usize::from(*len))?;
    let opens = now.unix_timestamp() < i64::from_be_bytes(*until) && is_name(name) && for_people(key);
    opens.then(|| File { key: key.to_owned(), name: name.to_owned() })
}

/// Whether `host` (a request's `Host`) is the console's.
fn is_console(public_dashboard_url: &str, host: &str) -> bool {
    let name = match host.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => host,
    };
    let console = url::Url::parse(public_dashboard_url).ok();
    console.as_ref().and_then(url::Url::host_str).is_some_and(|console| console.eq_ignore_ascii_case(name))
}

/// `GET` and `HEAD /v1/files/{token}`. Every link that opens nothing is the same `404`: a changed
/// one, one whose time is over, one of another host, and one whose file is gone.
pub async fn answer(state: &AppState, host: &str, token: &str, head: bool) -> AppResult<Response> {
    let file = open(&state.keyring, token, OffsetDateTime::now_utc())
        .filter(|_| is_console(&state.config.public_dashboard_url, host))
        .ok_or_else(AppError::not_found)?;
    // A link made before a bucket took over leads to the storage of that time.
    let storages = [state.config.databases.backup.clone(), state.config.storage_left()];
    for storage in storages.iter().flatten() {
        let client = S3Client::new(storage, state.fleet.provider.clone()).map_err(AppError::internal)?;
        if head {
            if let Some(length) = client.size(&file.key).await.map_err(AppError::internal)? {
                return Ok(attachment(&file.name, length, Body::empty()));
            }
            continue;
        }
        let place = state.files.clone().try_acquire_owned().map_err(|_| AppError::overloaded())?;
        if let Some((length, body)) = client.read(&file.key).await.map_err(AppError::internal)? {
            return Ok(attachment(&file.name, length, pass_on(length, body, place, STALLED)));
        }
    }
    Err(AppError::not_found())
}

fn attachment(name: &str, length: u64, body: Body) -> Response {
    let named = HeaderValue::try_from(format!("attachment; filename=\"{name}\""));
    let headers = [
        (CONTENT_TYPE, HeaderValue::from_static("application/octet-stream")),
        (CONTENT_LENGTH, HeaderValue::from(length)),
        (CONTENT_DISPOSITION, named.unwrap_or(HeaderValue::from_static("attachment"))),
        (CACHE_CONTROL, HeaderValue::from_static("private, no-store")),
        (X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")),
    ];
    (headers, Extension(InPieces), body).into_response()
}

/// The `length` bytes of `from` as an answer: a piece is taken from the storage once there is room
/// for it on the way out, so a slow reader costs no more than a fast one. When nothing has moved
/// for `stalled` the storage's connection and `place` are given back, and the answer ends short of
/// its length.
fn pass_on<B>(length: u64, mut from: B, place: OwnedSemaphorePermit, stalled: Duration) -> Body
where
    B: hyper::body::Body<Data = Bytes> + Send + Unpin + 'static,
    B::Error: Display + Send,
{
    let (out, pieces) = mpsc::channel(1);
    tokio::spawn(async move {
        let _place = place;
        let mut left = length;
        while left > 0 {
            let piece = match tokio::time::timeout(stalled, from.frame()).await {
                Ok(Some(Ok(frame))) => frame.into_data().unwrap_or_default(),
                Ok(Some(Err(e))) => return tracing::warn!(error = %e, left, "the storage ended a file early"),
                Ok(None) | Err(_) => return tracing::warn!(left, "the storage stopped in the middle of a file"),
            };
            left = left.saturating_sub(piece.len() as u64);
            if !matches!(tokio::time::timeout(stalled, out.send(Ok(piece))).await, Ok(Ok(()))) {
                return;
            }
        }
    });
    Body::new(ChannelBody::new(pieces, length))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::convert::Infallible;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll};

    use hyper::body::Frame;
    use tokio::sync::Semaphore;

    use super::*;
    use crate::config::KeyMaterial;

    const ID: &str = "0193aaaa-bbbb-7ccc-8ddd-000000000001";
    const NOW: OffsetDateTime = OffsetDateTime::UNIX_EPOCH;
    const HOUR: Duration = Duration::from_secs(3600);

    fn dump() -> String {
        format!("dumps/{ID}/{ID}.dump")
    }

    /// The keyring of a server whose encryption keys were these, the newest first.
    fn ring(keys: &[u8]) -> Keyring {
        let keys: Vec<_> = keys.iter().map(|k| KeyMaterial { id: k.to_string(), key: [*k; 32] }).collect();
        Keyring::new(&keys[0], &keys[1..])
    }

    #[test]
    fn a_link_opens_its_file_until_its_time_is_over() {
        for key in [
            dump(),
            format!("exports/{ID}/{ID}/workspace.json"),
            format!("exports/{ID}/analytics/{ID}/env={ID}/day=2026-12-14/part-local-{}-0.parquet", "0".repeat(32)),
        ] {
            let token = seal(&ring(&[1]), &key, "shop.dump", NOW + HOUR);
            let file = Some(File { key, name: "shop.dump".to_owned() });
            for later in [ring(&[1]), ring(&[2, 1]), ring(&[3, 2, 1])] {
                assert_eq!(open(&later, &token, NOW), file);
                assert_eq!(open(&later, &token, NOW + Duration::from_secs(3599)), file);
                assert_eq!(open(&later, &token, NOW + HOUR), None);
            }
            assert_eq!(open(&ring(&[2]), &token, NOW), None, "another server's");
        }
    }

    #[test]
    fn a_changed_link_opens_nothing() {
        let ring = ring(&[1]);
        let token = seal(&ring, &dump(), "shop.dump", NOW + HOUR);
        for at in 0..token.len() {
            assert_eq!(open(&ring, &token[..at], NOW), None);
            for other in ["A", "b", "_", "/"] {
                let changed = format!("{}{other}{}", &token[..at], &token[at + 1..]);
                assert!(changed == token || open(&ring, &changed, NOW).is_none(), "{at}: {other}");
            }
        }
        for wrong in [String::new(), "é".to_owned(), format!("{token}A"), format!("{token}="), "A".repeat(4096)] {
            assert_eq!(open(&ring, &wrong, NOW), None, "{wrong}");
        }
    }

    // A token that is ours in every way, for a key that no link is made for.
    #[test]
    fn only_dumps_and_exports_open() {
        let ring = ring(&[1]);
        for key in [
            format!("databases/{ID}/basebackups_005/base_1/tar_partitions/part_001.tar.lz4"),
            "platform/20261225T000000Z.oxp".to_owned(),
            format!("logs/{ID}/1.ndjson.zst"),
            format!("dumps/{ID}/../../databases/{ID}.dump"),
            format!("dumps/{ID}/{ID}.dump/x"),
            format!("dumps/{ID}/{ID}"),
            format!("dumps/{}/{ID}.dump", ID.to_uppercase()),
            format!("/dumps/{ID}/{ID}.dump"),
            format!("exports/{ID}/analytics/{ID}.csv.gz"),
            format!("exports/{ID}/analytics/{ID}/env={ID}/day=2026-12-14/.."),
            format!("exports/{ID}/analytics/{ID}/env={ID}/day=../part-a-0-0.parquet"),
            format!("exports/{ID}/analytics/{ID}/env={ID}/day=2026-12-14/part-a-0-0.parquet/x"),
            format!("exports/{ID}/{ID}/"),
            String::new(),
        ] {
            assert_eq!(open(&ring, &seal(&ring, &key, "x", NOW + HOUR), NOW), None, "{key}");
        }
    }

    #[test]
    fn a_name_is_plain_or_none() {
        let ring = ring(&[1]);
        for name in ["", ".", "..", "a b", "a\"b", "a\r\nb", "../x", "é", &"x".repeat(NAME_MAX + 1)] {
            let token = seal(&ring, &dump(), name, NOW + HOUR);
            assert_eq!(open(&ring, &token, NOW).unwrap().name, "file", "{name}");
        }
        let answer = attachment("k3x9-shop_1.dump", 7, Body::empty());
        assert_eq!(answer.headers()[CONTENT_DISPOSITION], "attachment; filename=\"k3x9-shop_1.dump\"");
    }

    #[test]
    fn links_belong_to_the_consoles_host() {
        for (console, host, ours) in [
            ("https://console.example.com", "console.example.com", true),
            ("https://console.example.com", "Console.Example.com:443", true),
            ("https://console.example.com:8443/", "console.example.com:8443", true),
            ("http://[::1]:5180", "[::1]:5180", true),
            ("http://[::1]:5180", "[::1]", true),
            ("https://console.example.com", "shop.apps.example.com", false),
            ("https://console.example.com", "console.example.com.evil.example", false),
            ("https://console.example.com", "", false),
        ] {
            assert_eq!(is_console(console, host), ours, "{console} {host}");
        }
    }

    const PIECE: usize = 64 * 1024;

    /// `left` pieces, and how many were taken; then its end, or nothing more.
    struct Source {
        left: usize,
        ends: bool,
        taken: Arc<AtomicUsize>,
    }

    impl hyper::body::Body for Source {
        type Data = Bytes;
        type Error = Infallible;

        fn poll_frame(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
            if self.left == 0 {
                return if self.ends { Poll::Ready(None) } else { Poll::Pending };
            }
            self.left -= 1;
            self.taken.fetch_add(1, Ordering::Relaxed);
            Poll::Ready(Some(Ok(Frame::data(Bytes::from(vec![7; PIECE])))))
        }
    }

    /// `of` pieces on their way, of which the storage has `left`; the one place, and the count.
    fn passed_on(of: usize, left: usize, ends: bool, stalled: Duration) -> (Body, Arc<Semaphore>, Arc<AtomicUsize>) {
        let (places, taken) = (Arc::new(Semaphore::new(1)), Arc::new(AtomicUsize::new(0)));
        let place = places.clone().try_acquire_owned().unwrap();
        let source = Source { left, ends, taken: taken.clone() };
        (pass_on((of * PIECE) as u64, source, place, stalled), places, taken)
    }

    async fn free(places: &Semaphore) {
        tokio::time::timeout(Duration::from_secs(20), places.acquire()).await.unwrap().unwrap().forget();
    }

    #[tokio::test]
    async fn a_file_arrives_whole() {
        let (body, places, _) = passed_on(20, 20, true, HOUR);
        assert_eq!(body.collect().await.unwrap().to_bytes(), vec![7; 20 * PIECE]);
        free(&places).await;
    }

    #[tokio::test]
    async fn a_reader_that_stops_costs_three_pieces_and_then_nothing() {
        let (mut body, places, taken) = passed_on(1000, 1000, true, Duration::from_secs(1));
        assert_eq!(body.frame().await.unwrap().unwrap().into_data().unwrap().len(), PIECE);
        free(&places).await;
        assert!(taken.load(Ordering::Relaxed) <= 3, "{taken:?} pieces were taken");
        // It hears that the file is not whole.
        assert!(body.collect().await.is_err());
    }

    #[tokio::test]
    async fn a_storage_that_stops_is_no_whole_file() {
        for ends in [true, false] {
            let (body, places, _) = passed_on(20, 5, ends, Duration::from_millis(200));
            assert!(body.collect().await.is_err(), "ends: {ends}");
            free(&places).await;
        }
    }
}
