//! Files into sandboxes and out of them (contract sandboxes.md "Files"): what goes through the console, what it says when
//! something is not whole, and what it believes of what comes. The server is played: a test says what its agent says.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

#[path = "common/commands.rs"]
mod commands;
#[path = "common/sandboxes.rs"]
mod sandboxes;
#[path = "common/streams.rs"]
mod streams;

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::{Body, Bytes, HttpBody};
use commands::stands_in;
use common::{Auth, ORIGIN_OK, Resp, build, memory};
use http::header::{CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_TYPE, X_CONTENT_TYPE_OPTIONS};
use http::{Method, Request, Response, StatusCode};
use http_body_util::BodyExt;
use hyper::body::{Frame, SizeHint};
use oxarium_backend::http::extract::PeerAddr;
use sandboxes::{SECRET, Site};
use serde_json::{Value, json};
use streams::{Server, listen, soon};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tower::ServiceExt;

/// The server's allocator (`main.rs`).
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

const FILE: &str = "sandbox.file";
/// The bytes of a file, on a server's stream.
const BYTES: u8 = 4;
const OPEN: &str = "SELECT count(*) FROM service_commands WHERE ended_at IS NULL";
const MIB: usize = 1024 * 1024;

fn asks(method: Method, id: &Value, path: &str, who: &Auth) -> Request<Body> {
    let path = path.replace(' ', "%20").replace('\n', "%0A");
    build(method, &format!("/v1/sandboxes/{}/files?path={path}", id.as_str().unwrap()), who, None)
}

/// A call that goes on while its server says something.
fn goes(s: &Site, asked: Request<Body>) -> JoinHandle<Resp> {
    let app = s.server.app.clone();
    tokio::spawn(async move { app.send(asked).await })
}

/// An answer that is read piece by piece.
fn read(s: &Site, id: &Value, path: &str) -> JoinHandle<Response<Body>> {
    let mut asked = asks(Method::GET, id, path, &s.server.owner.auth);
    asked.extensions_mut().insert(PeerAddr(s.server.app.peer));
    let router = s.server.app.router.clone();
    tokio::spawn(async move { router.oneshot(asked).await.unwrap() })
}

/// A body whose length nobody knows, piece by piece.
fn in_pieces(mut asked: Request<Body>) -> (mpsc::Sender<io::Result<Bytes>>, Request<Body>) {
    let (to, mut pieces) = mpsc::channel(1);
    *asked.body_mut() = Body::from_stream(futures_util::stream::poll_fn(move |cx| pieces.poll_recv(cx)));
    (to, asked)
}

/// The server that has been given the next one, and what it was told to do.
async fn given(s: &Site) -> (Value, Server) {
    let order = s.order(FILE).await;
    let server = Server::joins(&s.server.node, &order).await;
    (order, server)
}

/// The bytes of a file up to its end, `None` when it does not come whole.
async fn whole(server: &mut Server) -> Option<Vec<u8>> {
    let mut all = Vec::new();
    loop {
        match server.hears().await? {
            (BYTES, some) if some.is_empty() => return Some(all),
            (BYTES, some) => all.extend(some),
            other => panic!("{other:?}"),
        }
    }
}

fn done(problem: Option<&str>) -> Value {
    json!({ "ended": { "exit_code": null, "problem": problem, "truncated": false, "disk_full": false,
                       "files_truncated": false } })
}

fn begins(bytes: usize) -> Value {
    json!({ "file": { "path": "a", "bytes": bytes } })
}

/// Waits until the console has noted the end of all of them.
async fn all_noted(s: &Site) {
    for _ in 0..500 {
        if s.count(OPEN).await == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("one of them stays open");
}

async fn site() -> (Site, Auth, Value) {
    let s = Site::start().await;
    let owner = s.server.owner.auth.clone();
    let id = s.running(&owner, s.prod, json!({ "memory_mb": 128 })).await["id"].clone();
    (s, owner, id)
}

#[tokio::test]
async fn a_file_goes_into_a_sandbox_and_comes_out_again() {
    let (s, owner, id) = site().await;
    let content = [SECRET.as_bytes(), &vec![7; 100_000]].concat();
    let mut asked = asks(Method::PUT, &id, "out/a b.txt", &owner);
    *asked.body_mut() = Body::from(content.clone());
    let answer = goes(&s, asked);
    let (order, mut server) = given(&s).await;
    let params = json!({ "instance_id": id, "do": "put", "path": "out/a b.txt" });
    assert_eq!(order["params"], params);
    assert_eq!(server.told().await, json!({ "file": { "path": "out/a b.txt", "bytes": content.len() } }));
    assert_eq!(whole(&mut server).await.as_deref(), Some(&content[..]));
    assert!(!answer.is_finished(), "the server has not said yet that it is written");
    server.word(done(None)).await;
    soon(answer).await.unwrap().assert(StatusCode::NO_CONTENT, "");
    assert_eq!(server.hears().await, None);
    assert_eq!(s.count(OPEN).await, 0);

    let answer = read(&s, &id, "out/a b.txt");
    let (order, mut server) = given(&s).await;
    assert_eq!((&order["params"]["do"], &order["params"]["path"]), (&json!("get"), &json!("out/a b.txt")));
    server.word(json!({ "file": { "path": "out/a b.txt", "bytes": content.len() } })).await;
    let answer = soon(answer).await.unwrap();
    assert_eq!(answer.status(), StatusCode::OK);
    let head = |name| answer.headers().get(name).map(|value| value.to_str().unwrap().to_owned());
    assert_eq!(head(CONTENT_TYPE).as_deref(), Some("application/octet-stream"));
    assert_eq!(head(CONTENT_DISPOSITION).as_deref(), Some("attachment"));
    assert_eq!(head(X_CONTENT_TYPE_OPTIONS).as_deref(), Some("nosniff"));
    assert_eq!(head(CACHE_CONTROL).as_deref(), Some("private, no-store"));
    // It has come from a sandbox: how long it is shows when it is over.
    assert_eq!(head(CONTENT_LENGTH), None);
    let says = async {
        for piece in content.chunks(30_000) {
            server.says(BYTES, piece).await;
        }
        server.says(BYTES, &[]).await;
        server.word(done(None)).await;
    };
    let (came, ()) = soon(async { tokio::join!(answer.into_body().collect(), says) }).await;
    assert_eq!(came.unwrap().to_bytes(), content);
    all_noted(&s).await;
    // It has gone through, and nothing of it is anywhere.
    let found = stands_in(&s.server.app, SECRET).await;
    assert!(found.is_empty(), "{found:?}");
    // Whoever has made it may do that without a word in the audit log.
    assert_eq!(s.audited("sandbox.entered").await.len(), 0);
}

#[tokio::test]
async fn a_folder_is_read_and_things_are_deleted() {
    let (s, owner, id) = site().await;
    let entries = json!([
        { "name": "a b.txt", "kind": "file", "bytes": 12, "modified_at": "2026-12-28T10:00:00Z" },
        { "name": "sub", "kind": "folder", "bytes": null, "modified_at": null },
    ]);
    let answer = goes(&s, asks(Method::GET, &id, ".", &owner));
    let (_, mut server) = given(&s).await;
    server.word(json!({ "folder": { "path": "." } })).await;
    let list = json!({ "path": ".", "entries": entries, "truncated": true });
    let text = list.to_string();
    let (first, second) = text.as_bytes().split_at(50);
    for piece in [first, second, &[]] {
        server.says(BYTES, piece).await;
    }
    server.word(done(None)).await;
    let answer = soon(answer).await.unwrap();
    answer.assert(StatusCode::OK, "");
    assert_eq!(answer.body, list);

    // Also while the sandbox starts: the call waits for it.
    let new = s.made(&owner, s.prod, json!({ "memory_mb": 128 })).await["id"].clone();
    let answer = goes(&s, asks(Method::DELETE, &new, "/work/old", &owner));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(s.orders().await.is_empty(), "nothing goes there yet");
    s.says(&[Site::word(&id, "running", &json!({})), Site::word(&new, "running", &json!({}))]).await;
    let (order, mut server) = given(&s).await;
    let params = json!({ "instance_id": new, "do": "delete", "path": "/work/old" });
    assert_eq!(order["params"], params);
    server.word(done(None)).await;
    soon(answer).await.unwrap().assert(StatusCode::NO_CONTENT, "");
    assert_eq!(s.count(OPEN).await, 0);
}

#[tokio::test]
async fn what_is_not_done_says_why() {
    let (s, owner, id) = site().await;
    for (path, why) in [("", "required"), ("a\nb", "invalid_format"), (&*"a".repeat(1025), "too_long")] {
        let r = s.server.app.send(asks(Method::GET, &id, path, &owner)).await;
        r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
        assert_eq!(r.body["errors"][0]["code"], why, "{}", r.text);
    }
    assert_eq!(s.count("SELECT count(*) FROM service_commands").await, 0);
    for (method, word, status, code) in [
        (Method::GET, "not_found", 422, "validation_failed"),
        (Method::GET, "not_a_file", 422, "validation_failed"),
        (Method::DELETE, "not_allowed", 422, "validation_failed"),
        (Method::GET, "too_large", 422, "validation_failed"),
        (Method::PUT, "disk_full", 507, "disk_full"),
        (Method::PUT, "too_many", 429, "rate_limited"),
        (Method::DELETE, "failed", 503, "overloaded"),
        (Method::GET, "since_a_later_version", 503, "overloaded"),
    ] {
        let answer = goes(&s, asks(method.clone(), &id, "a", &owner));
        let (_, mut server) = given(&s).await;
        server.word(done(Some(word))).await;
        let r = soon(answer).await.unwrap();
        r.assert(StatusCode::from_u16(status).unwrap(), code);
        if status == 422 {
            assert_eq!((&r.body["errors"][0]["field"], &r.body["errors"][0]["code"]), (&json!("path"), &json!(word)));
        }
        all_noted(&s).await;
    }
    // The server does not come for it at all, and says why.
    let answer = goes(&s, asks(Method::GET, &id, "a", &owner));
    s.does(FILE, "failed", Some("too_many"), Value::Null).await;
    soon(answer).await.unwrap().assert(StatusCode::TOO_MANY_REQUESTS, "rate_limited");

    // It ends meanwhile, and afterwards nobody asks its server any more.
    let answer = goes(&s, asks(Method::GET, &id, "a", &owner));
    let (_, server) = given(&s).await;
    s.is_gone(&id, "out_of_memory").await;
    drop(server);
    soon(answer).await.unwrap().assert(StatusCode::CONFLICT, "sandbox_ended");
    s.server.app.send(asks(Method::GET, &id, "a", &owner)).await.assert(StatusCode::CONFLICT, "sandbox_ended");
}

/// A body that says how long it is, and never comes.
struct Announced(u64);

impl HttpBody for Announced {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        Poll::Pending
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.0)
    }
}

#[tokio::test]
async fn a_file_that_does_not_come_whole_is_never_said_to_be() {
    let (s, owner, id) = site().await;
    let mut asked = asks(Method::PUT, &id, "a", &owner);
    *asked.body_mut() = Body::new(Announced(100 * MIB as u64 + 1));
    soon(s.server.app.send(asked)).await.assert(StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large");
    assert!(s.orders().await.is_empty());

    // Its body breaks off.
    let (pieces, asked) = in_pieces(asks(Method::PUT, &id, "a", &owner));
    let answer = goes(&s, asked);
    let (_, mut server) = given(&s).await;
    assert_eq!(server.told().await, json!({ "file": { "path": "a", "bytes": 100 * MIB } }));
    pieces.send(Ok(Bytes::from_static(b"some"))).await.unwrap();
    assert_eq!(server.hears().await, Some((BYTES, b"some".to_vec())));
    pieces.send(Err(io::Error::other("gone"))).await.unwrap();
    // The server reads no end of the file: it leaves what was there.
    assert_eq!(whole(&mut server).await, None);
    soon(answer).await.unwrap().assert(StatusCode::BAD_REQUEST, "bad_request");
    all_noted(&s).await;
    // The page of a stranger puts nothing there with the cookie of whoever looks at it.
    let Auth::Cookie(cookie) = &owner else { panic!("the owner is signed in") };
    let at = listen(&s.server.app).await;
    let begins_from = |origin: &str| {
        let path = format!("/v1/sandboxes/{}/files?path=a", id.as_str().unwrap());
        format!(
            "PUT {path} HTTP/1.1\r\nHost: localhost\r\nOrigin: {origin}\r\nCookie: sid={cookie}\r\n\
             Content-Type: application/octet-stream\r\nContent-Length: 1000000\r\n\r\nsome"
        )
    };
    let mut client = TcpStream::connect(at).await.unwrap();
    client.write_all(begins_from("https://evil.example").as_bytes()).await.unwrap();
    let mut said = [0; 12];
    soon(client.read_exact(&mut said)).await.unwrap();
    assert_eq!(&said, b"HTTP/1.1 403");
    // Its client is gone in the middle of it.
    let mut client = TcpStream::connect(at).await.unwrap();
    client.write_all(begins_from(ORIGIN_OK).as_bytes()).await.unwrap();
    let (_, mut server) = given(&s).await;
    assert_eq!(server.told().await, json!({ "file": { "path": "a", "bytes": 1_000_000 } }));
    assert_eq!(server.hears().await, Some((BYTES, b"some".to_vec())));
    drop(client);
    assert_eq!(whole(&mut server).await, None);
    all_noted(&s).await;

    // The server takes no more of it, and says so while the client still sends.
    let (pieces, asked) = in_pieces(asks(Method::PUT, &id, "a", &owner));
    let answer = goes(&s, asked);
    let (_, mut server) = given(&s).await;
    server.told().await;
    pieces.send(Ok(Bytes::from_static(b"some"))).await.unwrap();
    server.word(done(Some("disk_full"))).await;
    for _ in 0..100 {
        // What still comes is taken: a client reads its answer when it has sent all.
        soon(pieces.send(Ok(Bytes::from(vec![0; MIB])))).await.unwrap();
    }
    drop(pieces);
    soon(answer).await.unwrap().assert(StatusCode::INSUFFICIENT_STORAGE, "disk_full");

    // An answer that breaks off is none.
    let lies: [&[(u8, &[u8])]; 3] = [&[(BYTES, b"12"), (BYTES, b"34")], &[(BYTES, b"1"), (9, b"")], &[(BYTES, b"1")]];
    for lie in lies {
        let answer = read(&s, &id, "a");
        let (_, mut server) = given(&s).await;
        server.word(begins(3)).await;
        for (channel, bytes) in lie {
            server.says(*channel, bytes).await;
        }
        drop(server);
        let answer = soon(answer).await.unwrap();
        assert_eq!(answer.status(), StatusCode::OK);
        assert!(soon(answer.into_body().collect()).await.is_err());
        all_noted(&s).await;
    }
    // And one that is wrong from its first word on.
    let folder = json!({ "path": ".", "entries": [{ "name": "../a", "kind": "file", "bytes": 1, "modified_at": null }],
                         "truncated": false });
    for (first, then) in [(begins(100 * MIB + 1), None), (json!({ "folder": {} }), Some(folder.to_string()))] {
        let answer = goes(&s, asks(Method::GET, &id, "a", &owner));
        let (_, mut server) = given(&s).await;
        server.word(first).await;
        if let Some(then) = then {
            server.says(BYTES, then.as_bytes()).await;
            server.says(BYTES, &[]).await;
        }
        soon(answer).await.unwrap().assert(StatusCode::SERVICE_UNAVAILABLE, "overloaded");
        all_noted(&s).await;
    }
}

#[tokio::test]
async fn so_many_are_on_their_way_at_once() {
    let (s, owner, id) = site().await;
    // A server says at once that it is at work on one, or it would be given it again.
    let at_work = async || {
        let (order, server) = given(&s).await;
        s.did(&order, "running", None, Value::Null).await;
        server
    };
    let mut open = Vec::new();
    for _ in 0..4 {
        let answer = read(&s, &id, "a");
        let mut server = at_work().await;
        server.word(begins(3)).await;
        open.push((soon(answer).await.unwrap(), server));
    }
    let refused = || asks(Method::GET, &id, "a", &owner);
    s.server.app.send(refused()).await.assert(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    // Somebody else has places of their own, up to those of the sandbox.
    let workspace = s.server.owner.workspace_id;
    let other = s.server.app.add_member(&owner, workspace, "other@example.com", "admin").await.auth;
    let mut theirs = Vec::new();
    for _ in 0..4 {
        let (pieces, asked) = in_pieces(asks(Method::PUT, &id, "a", &other));
        let answer = goes(&s, asked);
        theirs.push((pieces, answer, at_work().await));
    }
    assert_eq!(s.audited("sandbox.entered").await.len(), 1);
    let third = s.server.app.add_member(&owner, workspace, "third@example.com", "admin").await.auth;
    let r = s.server.app.send(asks(Method::GET, &id, "a", &third)).await;
    r.assert(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    assert!(r.body["detail"].as_str().unwrap().contains("this sandbox"), "{}", r.text);

    // Whoever leaves gives the place back at once, and its server hears of it.
    let (answer, mut server) = open.remove(0);
    drop(answer);
    assert_eq!(server.hears().await, None);
    drop(open);
    for (pieces, answer, _server) in theirs {
        pieces.send(Err(io::Error::other("gone"))).await.unwrap();
        soon(answer).await.unwrap().assert(StatusCode::BAD_REQUEST, "bad_request");
    }
    all_noted(&s).await;
    let answer = goes(&s, asks(Method::DELETE, &id, "a", &owner));
    let mut server = at_work().await;
    server.word(done(None)).await;
    soon(answer).await.unwrap().assert(StatusCode::NO_CONTENT, "");
}

/// A hundred megabytes each way, and once a server and a client that take nothing for a while.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_large_file_is_never_held_whole() {
    if !memory::alone("a_large_file_is_never_held_whole") {
        return;
    }
    let (s, owner, id) = site().await;
    let piece = Bytes::from(vec![7; 64 * 1024]);
    let pieces = 100 * MIB / piece.len();
    // Everything that is made once is there before anything is measured.
    for (round, count) in [("small", 4), ("large", pieces)] {
        let (to, asked) = in_pieces(asks(Method::PUT, &id, "a", &owner));
        let answer = goes(&s, asked);
        let (_, mut server) = given(&s).await;
        server.told().await;
        let content = piece.clone();
        let up = async {
            let sends = async move {
                for _ in 0..count {
                    to.send(Ok(content.clone())).await.unwrap();
                }
            };
            let takes = async {
                tokio::time::sleep(Duration::from_millis(500)).await;
                let mut bytes = 0;
                while let Some((BYTES, some)) = server.hears().await {
                    if some.is_empty() {
                        break;
                    }
                    bytes += some.len();
                }
                bytes
            };
            tokio::join!(sends, takes).1
        };
        let (bytes, more) = memory::most(up).await;
        assert_eq!(bytes, count * piece.len());
        server.word(done(None)).await;
        soon(answer).await.unwrap().assert(StatusCode::NO_CONTENT, "");

        let answer = read(&s, &id, "a");
        let (_, mut server) = given(&s).await;
        server.word(begins(count * piece.len())).await;
        let mut body = soon(answer).await.unwrap().into_body();
        let content = piece.clone();
        let down = async {
            let says = async {
                for _ in 0..count {
                    for part in content.chunks(32 * 1024) {
                        server.says(BYTES, part).await;
                    }
                }
                server.says(BYTES, &[]).await;
            };
            let reads = async {
                tokio::time::sleep(Duration::from_millis(500)).await;
                let mut bytes = 0;
                while let Some(frame) = body.frame().await {
                    bytes += frame.unwrap().into_data().unwrap().len();
                }
                bytes
            };
            tokio::join!(says, reads).1
        };
        let (bytes, less) = memory::most(down).await;
        assert_eq!(bytes, count * piece.len());
        println!("{round}: {more} KiB more on the way in, {less} KiB on the way out");
        if round == "large" {
            assert!(more < 1024 && less < 1024, "{more} KiB and {less} KiB more");
        }
    }
    // One byte more is too many, also when nobody has said how many there are.
    let (to, asked) = in_pieces(asks(Method::PUT, &id, "a", &owner));
    let answer = goes(&s, asked);
    let (_, mut server) = given(&s).await;
    server.told().await;
    let sends = async move {
        for _ in 0..pieces {
            to.send(Ok(piece.clone())).await.unwrap();
        }
        to.send(Ok(Bytes::from_static(b"x"))).await.unwrap();
    };
    let is_whole = async {
        loop {
            match server.hears().await {
                Some((BYTES, some)) if some.is_empty() => return true,
                Some(_) => {}
                None => return false,
            }
        }
    };
    assert!(!tokio::join!(sends, is_whole).1);
    soon(answer).await.unwrap().assert(StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large");
}
