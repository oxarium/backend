//! One call that makes a sandbox, puts files into it, runs a command and brings files back (contract sandboxes.md "One
//! call for most of it"). The server is played: a test says what its agent says.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

#[path = "common/commands.rs"]
mod commands;
#[path = "common/sandboxes.rs"]
mod sandboxes;
#[path = "common/streams.rs"]
mod streams;

use std::time::Duration;

use axum::body::Body;
use commands::stands_in;
use common::{Auth, build};
use data_encoding::BASE64;
use http::header::{CACHE_CONTROL, CONTENT_TYPE};
use http::{Method, StatusCode};
use http_body_util::BodyExt;
use oxarium_backend::http::extract::PeerAddr;
use sandboxes::{SECRET, Site, deadline};
use serde_json::{Value, json};
use streams::{Server, soon};
use time::OffsetDateTime;
use tower::ServiceExt;
use uuid::Uuid;

const RUNS: &str = "instance.exec";
/// The bytes of a file, on a server's stream.
const BYTES: u8 = 4;
const OPEN: &str = "SELECT count(*) FROM service_commands WHERE ended_at IS NULL";

/// An answer that has begun, and nothing of it but a blank has come.
struct Answer(Body);

impl Answer {
    async fn of(s: &Site, who: &Auth, environment: Uuid, mut body: Value) -> Self {
        if body["image"].is_null() && body["sandbox_id"].is_null() {
            body["image"] = json!(s.image());
        }
        let path = format!("/v1/environments/{environment}/sandboxes/run");
        let mut asked = build(Method::POST, &path, who, Some(body));
        asked.extensions_mut().insert(PeerAddr(s.server.app.peer));
        let answer = soon(s.server.app.router.clone().oneshot(asked)).await.unwrap();
        assert_eq!(answer.status(), StatusCode::OK);
        assert_eq!(answer.headers()[CONTENT_TYPE], "application/json");
        assert_eq!(answer.headers()[CACHE_CONTROL], "no-store, no-transform");
        let mut body = answer.into_body();
        let first = soon(body.frame()).await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(first, " ", "whoever waits has something at once");
        Self(body)
    }

    /// All of it, once it is over.
    async fn whole(self) -> Value {
        let all = soon(self.0.collect()).await.unwrap().to_bytes();
        serde_json::from_slice(&all).unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&all)))
    }

    async fn is_refused(s: &Site, who: &Auth, environment: Uuid, body: Value) -> (StatusCode, String, Value) {
        let path = format!("/v1/environments/{environment}/sandboxes/run");
        let r = s.server.app.post(&path, who, body).await;
        (r.status, r.code().to_owned(), r.body)
    }
}

/// The server that has been given the next command, and what it was told.
async fn given(s: &Site) -> (Value, Server) {
    let order = s.order(RUNS).await;
    let server = Server::joins(&s.server.node, &order).await;
    (order, server)
}

/// The next file that comes to a server.
async fn file(server: &mut Server) -> (String, Vec<u8>) {
    let begins = server.told().await;
    let (mut all, path) = (Vec::new(), begins["file"]["path"].as_str().unwrap().to_owned());
    while let Some((BYTES, some)) = server.hears().await {
        if some.is_empty() {
            assert_eq!(begins["file"]["bytes"], all.len());
            return (path, all);
        }
        all.extend(some);
    }
    panic!("{path} is not whole");
}

/// Everything that a command without files needs to start.
async fn starts(server: &mut Server) {
    assert_eq!(server.told().await, json!({ "go": true }));
    server.word(json!({ "started": {} })).await;
}

fn ended(exit_code: Option<i32>, problem: Option<&str>) -> Value {
    json!({ "ended": { "exit_code": exit_code, "problem": problem, "truncated": false, "disk_full": false,
                       "files_truncated": false } })
}

/// A file as the answer has it.
fn came(path: &str, bytes: usize, text: Value, base64: Value, left_out: Value) -> Value {
    json!({ "path": path, "bytes": bytes, "text": text, "base64": base64, "left_out": left_out })
}

/// Waits until the console has ended this one.
async fn is_over(s: &Site, id: &Value) {
    for _ in 0..500 {
        if s.one(&s.server.owner.auth, id).await.body["state"] == "ended" {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("it lives on");
}

#[tokio::test]
async fn one_call_does_it_all() {
    let s = Site::start().await;
    let owner = &s.server.owner.auth;
    let request = json!({
        "command": ["python", "main.py"], "stdin": SECRET, "env": { "TOKEN": SECRET }, "timeout_s": 30,
        "files": { "main.py": SECRET, "logo.png": { "base64": BASE64.encode(&[0xff; 50_000]) }, "empty": "" },
        "memory_mb": 128, "collect": ["out/*"], "folder": "/srv",
    });
    let answer = Answer::of(&s, owner, s.prod, request).await;
    // Its server hears of both at once, and has the stream before the sandbox runs.
    let (order, mut server) = given(&s).await;
    let id = order["params"]["instance_id"].clone();
    let spec = s.has(&id).await.unwrap()["spec"].clone();
    let of = (&spec["network"]["internet"], &spec["lifetime_s"], &spec["folder"]);
    assert_eq!(of, (&json!(false), &json!(90), &json!("/srv")));
    assert_eq!(spec["secret_env"], json!({}), "only its command has them");
    let params = json!({
        "instance_id": id, "command": ["python", "main.py"], "env": { "TOKEN": SECRET },
        "stdin": BASE64.encode(SECRET.as_bytes()), "terminal": null, "timeout_s": 30, "stream": true,
        "takes_files": true, "collect": ["out/*"], "then_end": true,
    });
    assert_eq!(order["params"], params);
    assert!(deadline(&order) - OffsetDateTime::now_utc() > time::Duration::seconds(500));
    s.runs(&id).await;

    assert_eq!(file(&mut server).await, ("empty".to_owned(), vec![]));
    let sealed = "SELECT count(*) FROM service_commands WHERE secret_sealed IS NOT NULL";
    assert_eq!(s.count(sealed).await, 0, "its server has them, and nobody else needs them");
    assert_eq!(file(&mut server).await, ("logo.png".to_owned(), vec![0xff; 50_000]));
    assert_eq!(file(&mut server).await, ("main.py".to_owned(), SECRET.as_bytes().to_vec()));
    starts(&mut server).await;
    server.says(1, b"what it ").await;
    server.says(1, b"printed").await;
    server.says(2, b"a warning").await;
    server.word(json!({ "file": { "path": "out/a.txt", "bytes": 3 } })).await;
    server.says(BYTES, "é\n".as_bytes()).await;
    server.says(BYTES, &[]).await;
    server.word(json!({ "file": { "path": "out/b.bin", "bytes": 100 } })).await;
    server.says(BYTES, &[0; 2]).await;
    server.says(BYTES, &[]).await;
    server.word(json!({ "file": { "path": "out/c", "bytes": 9_000_000, "left_out": "too_large" } })).await;
    server.word(ended(Some(3), None)).await;

    let none = || Value::Null;
    let expected = json!({
        "sandbox_id": id, "ends_at": null, "exit_code": 3, "problem": null, "detail": null, "disk_full": false,
        "stdout": "what it printed", "stderr": "a warning", "truncated": false, "files_truncated": false,
        "files": [
            came("out/a.txt", 3, json!("é\n"), none(), none()),
            came("out/b.bin", 2, none(), json!("AAA="), none()),
            came("out/c", 9_000_000, none(), none(), json!("too_large")),
        ],
    });
    assert_eq!(answer.whole().await, expected);
    assert_eq!(server.hears().await, None);

    // The sandbox has ended with it, and its server is told so. What a call has made and ended is one line in the log.
    is_over(&s, &id).await;
    assert_eq!(s.has(&id).await.unwrap()["desired_state"], "stopped");
    assert_eq!((s.audited("sandbox.created").await.len(), s.audited("sandbox.ended").await.len()), (1, 0));
    assert_eq!(s.count(OPEN).await, 0);
    let found = stands_in(&s.server.app, SECRET).await;
    assert!(found.is_empty(), "{found:?}");
}

/// So many seconds the sandbox of an answer lives on.
fn left(answer: &Value) -> i64 {
    let at = answer["ends_at"].as_str().unwrap_or_else(|| panic!("nobody knows how long it lives: {answer}"));
    let at = OffsetDateTime::parse(at, &time::format_description::well_known::Rfc3339).unwrap();
    (at - OffsetDateTime::now_utc()).whole_seconds()
}

/// A server says that a sandbox runs with its next report, and by then a quick command in it is over.
#[tokio::test]
async fn one_is_kept_though_its_command_is_over_before_its_server_has_said_that_it_runs() {
    let s = Site::start().await;
    let owner = &s.server.owner.auth;
    let kept = json!({ "command": ["true"], "keep_s": 100, "memory_mb": 128 });
    let answer = Answer::of(&s, owner, s.prod, kept).await;
    let (order, mut server) = given(&s).await;
    let id = order["params"]["instance_id"].clone();
    starts(&mut server).await;
    server.word(ended(Some(0), None)).await;
    is_closed(&s).await;
    assert_eq!(s.one(owner, &id).await.body["state"], "starting");
    s.runs(&id).await;
    let answer = answer.whole().await;
    assert_eq!((&answer["sandbox_id"], &answer["exit_code"]), (&id, &json!(0)));
    assert!((90..=101).contains(&left(&answer)), "{answer}");

    // The same with one that was there before.
    let there = s.made(owner, s.prod, json!({ "memory_mb": 128, "timeout_s": 600, "wait_s": 0 })).await["id"].clone();
    let answer = Answer::of(&s, owner, s.prod, json!({ "command": ["true"], "sandbox_id": there })).await;
    let (_, mut server) = given(&s).await;
    starts(&mut server).await;
    server.word(ended(Some(0), None)).await;
    is_closed(&s).await;
    s.runs(&there).await;
    let answer = answer.whole().await;
    assert!((590..=600).contains(&left(&answer)), "{answer}");
}

/// Waits until the console has written down the end of the command.
async fn is_closed(s: &Site) {
    for _ in 0..500 {
        if s.count(OPEN).await == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the command goes on");
}

#[tokio::test]
async fn a_sandbox_may_be_kept_or_be_there_before() {
    let s = Site::start().await;
    let owner = &s.server.owner.auth;
    // One that is kept lives for so long from the end of its command on, and not for what that had left.
    let kept = json!({ "command": ["ls"], "timeout_s": 600, "keep_s": 100, "memory_mb": 128 });
    let answer = Answer::of(&s, owner, s.prod, kept).await;
    let (order, mut server) = given(&s).await;
    let id = order["params"]["instance_id"].clone();
    assert_eq!(order["params"].get("then_end"), None);
    s.runs(&id).await;
    starts(&mut server).await;
    server.word(ended(Some(0), None)).await;
    let answer = answer.whole().await;
    assert!((90..=101).contains(&left(&answer)), "{answer}");
    assert_eq!(s.one(owner, &id).await.body["state"], "running");

    // The next one goes there, and what belongs to a new one is refused.
    let more = json!({ "command": ["ls"], "sandbox_id": id, "disk_mb": 256 });
    let (status, _, body) = Answer::is_refused(&s, owner, s.prod, more).await;
    assert_eq!((status, &body["errors"][0]["code"]), (StatusCode::UNPROCESSABLE_ENTITY, &json!("conflict")));
    let elsewhere = json!({ "command": ["ls"], "sandbox_id": id });
    assert_eq!(Answer::is_refused(&s, owner, s.staging, elsewhere).await.0, StatusCode::NOT_FOUND);
    for (keep_s, least) in [(0, 80), (500, 490)] {
        let more = json!({ "command": ["ls"], "sandbox_id": id, "keep_s": keep_s });
        let answer = Answer::of(&s, owner, s.prod, more).await;
        let (order, mut server) = given(&s).await;
        assert_eq!((&order["params"]["instance_id"], order["params"].get("then_end")), (&id, None));
        starts(&mut server).await;
        server.word(ended(Some(0), None)).await;
        let answer = answer.whole().await;
        assert_eq!((&answer["sandbox_id"], &answer["exit_code"]), (&id, &json!(0)));
        assert!((least..=501).contains(&left(&answer)), "{answer}");
    }
    s.is_gone(&id, "time_over").await;
    let late = Answer::is_refused(&s, owner, s.prod, json!({ "command": ["ls"], "sandbox_id": id })).await;
    assert_eq!((late.0, late.1.as_str()), (StatusCode::CONFLICT, "sandbox_ended"));
}

#[tokio::test]
async fn whoever_goes_ends_it() {
    let s = Site::start().await;
    let owner = &s.server.owner.auth;
    let one = json!({ "command": ["sleep", "50"], "memory_mb": 128 });
    // While it runs.
    let answer = Answer::of(&s, owner, s.prod, one.clone()).await;
    let (order, mut server) = given(&s).await;
    let id = order["params"]["instance_id"].clone();
    s.runs(&id).await;
    starts(&mut server).await;
    drop(answer);
    assert_eq!(server.hears().await, None);
    is_over(&s, &id).await;
    // Before its server has come for it: it asks in vain.
    let answer = Answer::of(&s, owner, s.prod, one.clone()).await;
    let order = s.order(RUNS).await;
    drop(answer);
    is_over(&s, &order["params"]["instance_id"]).await;
    assert!(s.server.node.stream(order["id"].as_str().unwrap()).await.is_err());
    // One that is kept lives on.
    let mut kept = one;
    kept["keep_s"] = json!(300);
    let answer = Answer::of(&s, owner, s.prod, kept).await;
    let (order, mut server) = given(&s).await;
    let id = order["params"]["instance_id"].clone();
    s.runs(&id).await;
    starts(&mut server).await;
    drop(answer);
    assert_eq!(server.hears().await, None);
    is_closed(&s).await;
    assert_eq!(s.one(owner, &id).await.body["state"], "running");
}

#[tokio::test]
async fn what_goes_wrong_stands_in_the_answer() {
    let s = Site::start().await;
    let owner = &s.server.owner.auth;
    let one = json!({ "command": ["ls"], "memory_mb": 128, "timeout_s": 7, "files": { "in.csv": "a,b" } });
    // It has never begun: what its server says of the sandbox, or of a file, or nothing at all.
    let not_started = |answer: &Value, detail: &str| {
        let word = (answer["problem"].as_str().unwrap(), answer["detail"].as_str().unwrap());
        assert_eq!(word, ("not_started", detail), "{answer}");
        assert_eq!(
            (&answer["exit_code"], &answer["ends_at"], &answer["files"]),
            (&Value::Null, &Value::Null, &json!([]))
        );
    };
    let a_moment = || tokio::time::sleep(Duration::from_millis(300));
    let answer = Answer::of(&s, owner, s.prod, one.clone()).await;
    let (order, mut server) = given(&s).await;
    let id = order["params"]["instance_id"].clone();
    // The last word of a command comes before the report that says why.
    server.word(ended(None, Some("not_started"))).await;
    a_moment().await;
    let mut failed = Site::word(&id, "failed", &json!({ "end": "failed" }));
    failed["message"] = json!("image_too_large");
    s.says(&[failed]).await;
    let detail = s.one(owner, &id).await.body["detail"].as_str().unwrap().to_owned();
    assert!(detail.starts_with("Its image has more than"), "{detail}");
    not_started(&answer.whole().await, &detail);

    let answer = Answer::of(&s, owner, s.prod, one.clone()).await;
    let (order, mut server) = given(&s).await;
    s.runs(&order["params"]["instance_id"]).await;
    file(&mut server).await;
    let mut end = ended(None, Some("not_started"));
    end["ended"]["file"] = json!({ "path": "in.csv", "problem": "disk_full" });
    server.word(end).await;
    let answer = answer.whole().await;
    not_started(&answer, "in.csv could not be written: the disk of the sandbox is full.");
    assert_eq!(answer["disk_full"], true);

    // Its server goes before it has all of the files.
    let mut large = one.clone();
    large["files"]["in.csv"] = json!("a".repeat(5 << 20));
    let answer = Answer::of(&s, owner, s.prod, large).await;
    let (order, mut server) = given(&s).await;
    s.runs(&order["params"]["instance_id"]).await;
    server.told().await;
    drop(server);
    not_started(&answer.whole().await, "Its server did not start it.");

    // Its sandbox ends under it, and why comes a moment later here as well.
    let answer = Answer::of(&s, owner, s.prod, one.clone()).await;
    let (order, mut server) = given(&s).await;
    let id = order["params"]["instance_id"].clone();
    s.runs(&id).await;
    file(&mut server).await;
    starts(&mut server).await;
    server.word(ended(None, Some("container_ended"))).await;
    a_moment().await;
    s.is_gone(&id, "server_restarted").await;
    let answer = answer.whole().await;
    let why = "This sandbox has ended with a restart of its server.";
    assert_eq!((&answer["problem"], &answer["detail"]), (&json!("container_ended"), &json!(why)));

    // From its beginning on every word of the server is one of the contract, with a sentence.
    for (word, problem, detail) in [
        ("not_found", "not_found", "The sandbox has no such program, or none that can be started."),
        ("timed_out", "timed_out", "It took longer than its 7 s."),
        ("out_of_memory", "out_of_memory", "What ran in the sandbox wanted more memory than it had."),
        ("too_many_processes", "too_many_processes", "What ran in the sandbox had too many processes."),
        ("container_ended", "container_ended", "The sandbox ended while it ran."),
        ("since_a_later_version", "unknown_end", "No word came from its server. It may have run."),
    ] {
        let answer = Answer::of(&s, owner, s.prod, one.clone()).await;
        let (order, mut server) = given(&s).await;
        s.runs(&order["params"]["instance_id"]).await;
        file(&mut server).await;
        starts(&mut server).await;
        server.says(1, b"until then").await;
        server.word(ended(None, Some(word))).await;
        let answer = answer.whole().await;
        let of = |name: &str| answer[name].as_str().unwrap_or_default().to_owned();
        assert_eq!([of("problem"), of("detail"), of("stdout")], [problem, detail, "until then"]);
        assert_eq!(answer["exit_code"], Value::Null);
    }

    // It breaks off, or says more than it may: what has come is there, and nobody takes it for all of it.
    let large = json!({ "file": { "path": "b", "bytes": (1 << 20) + 1 } });
    for wrong in [None, Some(large), Some(json!({ "folder": {} }))] {
        let answer = Answer::of(&s, owner, s.prod, one.clone()).await;
        let (order, mut server) = given(&s).await;
        s.runs(&order["params"]["instance_id"]).await;
        file(&mut server).await;
        starts(&mut server).await;
        server.word(json!({ "file": { "path": "a", "bytes": 1 } })).await;
        server.says(BYTES, b"x").await;
        server.says(BYTES, &[]).await;
        match wrong {
            Some(word) => server.word(word).await,
            None => drop(server),
        }
        let answer = answer.whole().await;
        assert_eq!((&answer["problem"], &answer["files_truncated"]), (&json!("unknown_end"), &json!(true)), "{answer}");
        assert_eq!((&answer["files"][0]["text"], answer["files"].as_array().unwrap().len()), (&json!("x"), 1));
    }
    assert_eq!(s.count(OPEN).await, 0);
}

#[tokio::test]
async fn what_can_be_refused_is_refused_first() {
    let s = Site::start().await;
    let owner = &s.server.owner.auth;
    let path = format!("/v1/environments/{}/sandboxes/run", s.prod);
    let r = s.server.app.post(&path, owner, json!({ "command": [], "timeout_s": 0 })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    let mut fields: Vec<&str> =
        r.body["errors"].as_array().unwrap().iter().map(|e| e["field"].as_str().unwrap()).collect();
    fields.sort_unstable();
    assert_eq!(fields, ["command", "timeout_s"]);
    let much = json!({ "command": ["ls"], "image": s.image(), "memory_mb": 8192 });
    s.server.app.post(&path, owner, much).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    let viewer = s.server.app.add_member(owner, s.server.owner.workspace_id, "v@example.com", "viewer").await.auth;
    s.server.app.post(&path, &viewer, json!({ "command": ["ls"] })).await.assert(StatusCode::FORBIDDEN, "forbidden");
    s.sets(owner, "off").await.ok();
    s.server.app.post(&path, owner, json!({ "command": ["ls"] })).await.assert(StatusCode::FORBIDDEN, "forbidden");
    assert_eq!(s.count("SELECT count(*) FROM sandboxes").await, 0);
}
