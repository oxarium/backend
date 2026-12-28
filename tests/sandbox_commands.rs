//! Commands and terminals in sandboxes (contract sandboxes.md "Commands"): how one gets to the sandbox's server, what
//! its caller hears of it, and how it ends. The server is played: a test says what its agent says.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

#[path = "common/commands.rs"]
mod commands;
#[path = "common/sandboxes.rs"]
mod sandboxes;
#[path = "common/streams.rs"]
mod streams;

use std::time::Duration;

use commands::{logs, stands_in};
use common::Auth;
use data_encoding::BASE64;
use http::StatusCode;
use oxarium_backend::compute::{self, terminal::Pace};
use sandboxes::{SECRET, Site, deadline};
use serde_json::{Value, json};
use streams::{PROTOCOL, Person, Said, Server, asks, ended, listen};
use time::OffsetDateTime;
use tokio_tungstenite::connect_async;
use uuid::Uuid;

const RUNS: &str = "instance.exec";
const LOOKS: &str = "sandbox.command";
const KEPT: &str = "SELECT count(*) FROM service_commands";
const SEALED: &str = "SELECT count(*) FROM service_commands WHERE secret_sealed IS NOT NULL";

/// What a server says of a command that has printed something.
fn printed(exit_code: i32, stdout: &str, stderr: &str) -> Value {
    let [stdout, stderr] = [stdout, stderr].map(|text| BASE64.encode(text.as_bytes()));
    json!({ "exit_code": exit_code, "stdout": stdout, "stderr": stderr, "truncated": false })
}

/// How a command has ended, as somebody reads it: its state, its exit code, and the word when it has none.
fn end(of: &Value) -> (String, Value, Value) {
    (of["state"].as_str().unwrap().to_owned(), of["exit_code"].clone(), of["problem"].clone())
}

fn failed(problem: &str) -> (String, Value, Value) {
    ("failed".to_owned(), Value::Null, json!(problem))
}

// ------------------------------------------------------------------ one that its caller waits for

#[tokio::test]
async fn a_command_runs_once_and_answers_with_its_end() {
    let logs = logs();
    let s = Site::start().await;
    let owner = &s.server.owner.auth;
    let sandbox = s.running(owner, s.staging, json!({ "env": { "API_KEY": SECRET } })).await;
    let id = &sandbox["id"];
    let words = ["python3", "-c", "print(input())"];
    let input = format!("{SECRET}\n");
    let body = json!({
        "command": words, "env": { "TOKEN": SECRET }, "stdin": input, "folder": "/srv/app/", "timeout_s": 90,
    });
    let server = async {
        let given = s.order(RUNS).await;
        let params = json!({
            "instance_id": id, "command": words, "env": { "TOKEN": SECRET }, "stdin": BASE64.encode(input.as_bytes()),
            "folder": "/srv/app", "terminal": null, "timeout_s": 90, "stream": false,
        });
        assert_eq!(given["params"], params);
        let left = deadline(&given) - OffsetDateTime::now_utc();
        assert!(left.whole_seconds() > 15 && left <= time::Duration::seconds(30), "{left}");
        assert_eq!(s.count(SEALED).await, 1);

        // It is at work. Nothing secret is left, and what is still on its list cannot be started once more.
        s.did(&given, "running", None, Value::Null).await;
        assert_eq!(s.count(SEALED).await, 0);
        let orders = s.orders().await;
        assert_eq!((orders.len(), &orders[0]["id"]), (1, &given["id"]));
        let left = &orders[0]["params"];
        assert_eq!([&left["command"], &left["env"], &left["stdin"]], [&json!([]), &json!({}), &Value::Null]);
        assert_eq!(deadline(&orders[0]), OffsetDateTime::UNIX_EPOCH);

        let mut result = printed(3, "it is\n", "é");
        result["disk_full"] = json!(true);
        s.did(&given, "succeeded", None, result).await;
        given
    };
    let (answer, given) = tokio::join!(s.run(owner, id, body), server);
    answer.assert(StatusCode::CREATED, "");
    let told = &answer.body;
    let known = json!({
        "id": given["id"], "sandbox_id": id, "command": words, "detached": false, "state": "ended", "exit_code": 3,
        "problem": null, "disk_full": true, "stdout": "it is\n", "stderr": "é", "truncated": false,
        "created_at": told["created_at"], "started_at": told["started_at"], "ended_at": told["ended_at"],
    });
    assert_eq!(told, &known);
    assert!(told["started_at"].is_string() && told["ended_at"].is_string(), "{told}");

    // The server need not have it any longer, and it can be read once more.
    assert!(s.orders().await.is_empty());
    let again = s.command(owner, id, &given["id"]).await;
    again.assert(StatusCode::OK, "");
    assert_eq!(&again.body, told);

    // It is no command of a service, so the audit log has nothing of it, and what was secret stands nowhere.
    let of_services =
        "SELECT count(*) FROM audit_events WHERE action LIKE 'service.exec%' OR action = 'sandbox.entered'";
    assert_eq!(s.count(of_services).await, 0);
    assert!(!stands_in(&s.server.app, "print(input())").await.is_empty(), "the search finds nothing at all");
    let found = stands_in(&s.server.app, SECRET).await;
    assert!(found.is_empty(), "{found:?}");
    let logged = logs.text();
    assert!(logged.len() > 10_000);
    assert!(!logged.contains(SECRET) && !logged.contains(&BASE64.encode(input.as_bytes())));
}

#[tokio::test]
async fn what_its_server_has_not_taken_is_an_error_and_what_it_says_of_the_rest_an_answer() {
    let s = Site::start().await;
    let owner = &s.server.owner.auth;
    let id = s.running(owner, s.staging, json!({})).await["id"].clone();
    let says = async |message: &str, result: Value| {
        let server = s.does(RUNS, "failed", Some(message), result);
        tokio::join!(s.run(owner, &id, json!({ "command": ["make"] })), server).0
    };
    says("too_many", Value::Null).await.assert(StatusCode::CONFLICT, "too_many_commands");
    // Its server knows it first.
    let gone = says("not_running", Value::Null).await;
    gone.assert(StatusCode::CONFLICT, "sandbox_ended");
    assert_eq!(gone.body["detail"], "This sandbox has just ended.");
    // Nobody can read them, so nothing is kept of them.
    assert_eq!(s.count(KEPT).await, 0);

    let mut late = printed(0, "so far", "");
    late["exit_code"] = Value::Null;
    for (message, result, problem, stdout, truncated) in [
        ("not_started", Value::Null, "not_started", "", false),
        ("not_found", Value::Null, "not_found", "", false),
        ("timed_out", late.clone(), "timed_out", "so far", false),
        ("out_of_memory", Value::Null, "out_of_memory", "", true),
        ("too_many_processes", Value::Null, "too_many_processes", "", true),
        ("container_ended", Value::Null, "container_ended", "", true),
        ("a word of tomorrow", late, "unknown_end", "so far", false),
    ] {
        let r = says(message, result).await;
        r.assert(StatusCode::CREATED, "");
        assert_eq!(end(&r.body), failed(problem), "{message}");
        assert_eq!((&r.body["stdout"], &r.body["truncated"]), (&json!(stdout), &json!(truncated)), "{message}");
    }
}

// ------------------------------------------------------------------ one that runs on

#[tokio::test]
async fn one_that_runs_on_is_read_and_ended() {
    let s = Site::start().await;
    let (app, owner) = (&s.server.app, &s.server.owner.auth);
    let id = &s.running(owner, s.staging, json!({ "timeout_s": 7200 })).await["id"].clone();
    let body = json!({ "command": ["python3", "-m", "http.server"], "detach": true });
    let server = s.does(RUNS, "succeeded", None, json!({ "started": true }));
    let (begun, given) = tokio::join!(s.run(owner, id, body), server);
    begun.assert(StatusCode::CREATED, "");
    assert_eq!((&given["params"]["detach"], &given["params"]["timeout_s"]), (&json!(true), &Value::Null));
    assert_eq!(end(&begun.body), ("running".to_owned(), Value::Null, Value::Null));
    assert_eq!((&begun.body["detached"], &begun.body["ended_at"]), (&json!(true), &Value::Null));
    assert!(begun.body["started_at"].is_string(), "{}", begun.text);
    assert!(s.orders().await.is_empty(), "its server has said all that it can of it");
    let command = &begun.body["id"];

    // What it has printed lies in the sandbox. Nothing of the question is kept.
    let mut so_far = printed(0, "Serving", " on port 8000");
    (so_far["running"], so_far["exit_code"], so_far["truncated"]) = (json!(true), Value::Null, json!(true));
    let server = s.does(LOOKS, "succeeded", None, so_far);
    let (read, asked) = tokio::join!(s.command(owner, id, command), server);
    assert_eq!(asked["params"], json!({ "instance_id": id, "command_id": command, "do": "look" }));
    read.assert(StatusCode::OK, "");
    let of = |r: &Value| [r["state"].clone(), r["stdout"].clone(), r["stderr"].clone(), r["truncated"].clone()];
    assert_eq!(of(&read.body), [json!("running"), json!("Serving"), json!(" on port 8000"), json!(true)]);
    assert_eq!(s.count(KEPT).await, 1);

    // Somebody else ends it. Twice is the same as once.
    let other = app.add_member(owner, s.server.owner.workspace_id, "other@example.com", "developer").await.auth;
    for _ in 0..2 {
        s.end_command(&other, id, command).await.assert(StatusCode::NO_CONTENT, "");
    }
    assert_eq!(s.audited("sandbox.entered").await.len(), 1);
    let orders = s.orders().await;
    assert_eq!((orders.len(), &orders[0]["kind"]), (1, &json!(LOOKS)), "{orders:?}");
    assert_eq!(orders[0]["params"], json!({ "instance_id": id, "command_id": command, "do": "end" }));
    assert!(deadline(&orders[0]) - OffsetDateTime::now_utc() > time::Duration::hours(1));
    // Its server says how it ended with the sandbox.
    let server = async {
        s.did(&orders[0], "succeeded", None, Value::Null).await;
        let ends = json!([{ "id": command, "exit_code": 143, "problem": null }]);
        s.says(&[Site::word(id, "running", &json!({ "commands": ends, "disk_full": true }))]).await;
        s.does(LOOKS, "succeeded", None, printed(143, "Serving", " on port 8000")).await;
    };
    let path = format!("/v1/sandboxes/{}/commands/{}?wait_s=25", id.as_str().unwrap(), command.as_str().unwrap());
    let waits = tokio::time::timeout(Duration::from_secs(20), app.get(&path, owner));
    let (read, ()) = tokio::join!(waits, server);
    let read = read.expect("the call hears of the end");
    assert_eq!(end(&read.body), ("ended".to_owned(), json!(143), Value::Null));
    assert_eq!((&read.body["stdout"], &read.body["disk_full"]), (&json!("Serving"), &json!(true)));
    // Nothing is to be ended any more.
    s.end_command(owner, id, command).await.assert(StatusCode::NO_CONTENT, "");
    assert!(s.orders().await.is_empty());

    // What it had printed is gone with its sandbox, how it ended is not.
    s.is_gone(id, "ended").await;
    let read = s.command(owner, id, command).await;
    read.assert(StatusCode::OK, "");
    assert_eq!(of(&read.body), [json!("ended"), json!(""), json!(""), json!(true)]);
    s.later(3600).await;
    s.command(owner, id, command).await.assert(StatusCode::NOT_FOUND, "not_found");
}

// ------------------------------------------------------------------ with the sandbox

#[tokio::test]
async fn a_command_waits_for_its_sandbox_and_ends_with_it() {
    let s = Site::start().await;
    let owner = &s.server.owner.auth;
    let small = || json!({ "memory_mb": 128, "timeout_s": 3600 });
    let make = || json!({ "command": ["make"], "timeout_s": 3600 });

    // One that its server has not been given yet never runs.
    let id = s.made(owner, s.staging, small()).await["id"].clone();
    let never = s.sent(owner, &id, make()).await;
    s.end_command(owner, &id, &never).await.assert(StatusCode::NO_CONTENT, "");
    assert!(s.orders().await.is_empty());
    assert_eq!(end(&s.command(owner, &id, &never).await.body), failed("not_started"));
    // Another one waits there as long as a sandbox may take to start, and has not started when that fails.
    let waits = s.sent(owner, &id, make()).await;
    let order = s.order(RUNS).await;
    let left = deadline(&order) - OffsetDateTime::now_utc();
    assert!(left > time::Duration::seconds(500) && left <= time::Duration::seconds(600), "{left}");
    let said = json!([{ "id": waits, "state": "failed", "message": "not_started", "result": null }]);
    s.says_all(&[Site::word(&id, "failed", &json!({ "end": "failed" }))], said).await;
    assert_eq!(end(&s.command(owner, &id, &waits).await.body), failed("not_started"));

    // What runs ends with its sandbox: what runs on at once, and the rest when its server has had time to say how.
    let id = s.running(owner, s.staging, small()).await["id"].clone();
    let [runs, given, runs_on] = [
        s.sent(owner, &id, make()).await,
        s.sent(owner, &id, make()).await,
        s.sent(owner, &id, json!({ "command": ["serve"], "detach": true })).await,
    ];
    s.orders().await;
    let running = Site::word(&id, "running", &json!({}));
    let said = json!([
        { "id": runs, "state": "running", "message": null, "result": null },
        { "id": runs_on, "state": "succeeded", "message": null, "result": { "started": true } },
    ]);
    s.says_all(&[running], said).await;
    s.is_gone(&id, "out_of_memory").await;
    let of = async |command: &Value| s.command(owner, &id, command).await.body;
    assert_eq!(end(&of(&runs_on).await), failed("out_of_memory"));
    assert_eq!([of(&runs).await["state"].clone(), of(&given).await["state"].clone()], ["running", "waiting"]);
    s.later(61).await;
    assert_eq!(end(&of(&runs).await), failed("out_of_memory"));
    assert_eq!(end(&of(&given).await), failed("unknown_end"));

    // Into one that has ended nothing gets any more.
    let late = s.run(owner, &id, make()).await;
    late.assert(StatusCode::CONFLICT, "sandbox_ended");
    assert_eq!(late.body["detail"], "This sandbox has ended: what ran in it wanted more memory than it had.");
}

// ------------------------------------------------------------------ a terminal

fn terminal(id: &Value) -> String {
    format!("/v1/sandboxes/{}/terminal", id.as_str().unwrap())
}

#[tokio::test]
async fn a_terminal_waits_for_its_sandbox_and_ends_with_it() {
    let s = Site::start().await;
    let at = listen(&s.server.app).await;
    let owner = &s.server.owner.auth;
    let id = s.made(owner, s.prod, json!({ "memory_mb": 128 })).await["id"].clone();
    let window = json!({ "cols": 80, "rows": 24 });
    let start = json!({ "env": { "TOKEN": SECRET }, "terminal": window, "folder": "/srv/" });
    let mut person = Person::opens(at, &terminal(&id), owner, start).await;
    let given = s.order(RUNS).await;
    let params = json!({
        "instance_id": id, "command": null, "env": { "TOKEN": SECRET }, "stdin": null, "terminal": window,
        "timeout_s": null, "stream": true, "folder": "/srv",
    });
    assert_eq!(given["params"], params);
    assert!(deadline(&given) - OffsetDateTime::now_utc() > time::Duration::seconds(500));

    // Its server has the stream at once, and starts the shell when the sandbox runs.
    let mut server = Server::joins(&s.server.node, &given).await;
    s.runs(&id).await;
    server.word(json!({ "started": {} })).await;
    assert_eq!(person.hears().await, Said::Word(json!({ "started": { "instance_id": id } })));
    person.types(0, b"ls\r").await;
    assert_eq!(server.hears().await, Some((0, b"ls\r".to_vec())));
    server.says(1, b"nothing").await;
    assert_eq!(person.hears().await, Said::Bytes(1, b"nothing".to_vec()));
    // It is one of the commands that may run at once, and nobody reads it as one.
    assert_eq!(s.count("SELECT count(*) FROM service_commands WHERE ended_at IS NULL").await, 1);
    s.command(owner, &id, &given["id"]).await.assert(StatusCode::NOT_FOUND, "not_found");

    server.word(json!({ "ended": { "exit_code": null, "problem": "out_of_memory" } })).await;
    assert_eq!(person.ends().await, ended(None, Some("out_of_memory")));
    assert_eq!(server.hears().await, None);
    assert_eq!(s.count("SELECT count(*) FROM audit_events WHERE action LIKE 'service.%'").await, 0);
    let found = stands_in(&s.server.app, SECRET).await;
    assert!(found.is_empty(), "{found:?}");
}

#[tokio::test]
async fn whoever_may_not_have_a_terminal_reads_why() {
    let s = Site::start().await;
    let (app, owner, ws) = (&s.server.app, &s.server.owner.auth, s.server.owner.workspace_id);
    let quick = Pace { look: Duration::from_millis(100), ..Pace::default() };
    assert!(app.state.compute.exec.terminals.pace.set(quick).is_ok(), "too late");
    let at = listen(app).await;
    let developer = app.add_member(owner, ws, "one@example.com", "developer").await;
    let viewer = app.add_member(owner, ws, "viewer@example.com", "viewer").await.auth;
    let (_, agent) = app.create_token(owner, ws, &["sandboxes:run"], Some(s.project)).await;
    let staging = s.running(owner, s.staging, json!({ "memory_mb": 128 })).await["id"].clone();
    let of_token = s.running(&agent, s.prod, json!({ "memory_mb": 128 })).await["id"].clone();

    // Before the upgrade only what a program has to know: here is none for it.
    for (who, id) in [(&agent, staging.clone()), (owner, json!(Uuid::now_v7()))] {
        let origin = matches!(who, Auth::Cookie(_)).then_some(common::ORIGIN_OK);
        let refused = connect_async(asks(at, &terminal(&id), who, origin, Some(PROTOCOL))).await;
        let Err(tokio_tungstenite::tungstenite::Error::Http(refused)) = refused else { panic!("it is open") };
        assert_eq!(refused.status().as_u16(), 404);
    }
    // The rest is said to the person.
    for (who, id, start, code) in [
        (&viewer, &staging, json!({}), "forbidden"),
        (&developer.auth, &of_token, json!({}), "forbidden"),
        (owner, &staging, json!({ "folder": "srv" }), "validation_failed"),
    ] {
        assert_eq!(Person::opens(at, &terminal(id), who, start).await.refused().await.0, code);
    }
    for (word, code) in [("too_many", "too_many_commands"), ("not_running", "sandbox_ended")] {
        let person = Person::opens(at, &terminal(&staging), owner, json!({})).await;
        s.does(RUNS, "failed", Some(word), Value::Null).await;
        assert_eq!(person.refused().await.0, code);
    }

    // A token has one in its own sandbox on production too. Whoever may not go in any longer does not stay in there.
    let mut open = Vec::new();
    for (who, id) in [(&agent, &of_token), (&developer.auth, &staging)] {
        let person = Person::opens(at, &terminal(id), who, json!({ "command": ["bash"] })).await;
        let given = s.order(RUNS).await;
        let mut server = Server::joins(&s.server.node, &given).await;
        server.word(json!({ "started": {} })).await;
        // Its server hears that it cannot begin with it again.
        while s.orders().await.iter().any(|order| deadline(order) > OffsetDateTime::now_utc()) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        open.push((person, server));
    }
    let member = format!("/v1/workspaces/{ws}/members/{}", developer.account_id);
    app.patch(&member, owner, json!({ "role": "viewer" })).await.assert(StatusCode::OK, "");
    let (mut lowered, mut its_server) = open.pop().unwrap();
    assert!(matches!(lowered.hears().await, Said::Word(started) if started["started"].is_object()));
    assert_eq!(lowered.ends().await, ended(None, Some("access_ended")));
    assert_eq!(its_server.hears().await, None);
    let entered = s.audited("sandbox.entered").await;
    assert_eq!((entered.len(), &entered[0]["resource"]["id"]), (1, &staging));

    // Into one that has ended nobody gets any more.
    s.is_gone(&staging, "time_over").await;
    let (code, refused) = Person::opens(at, &terminal(&staging), owner, json!({})).await.refused().await;
    assert_eq!((code.as_str(), &refused["detail"]), ("sandbox_ended", &json!("The time of this sandbox is over.")));
}

// ------------------------------------------------------------------ who, and how many

#[tokio::test]
async fn only_those_who_may_get_into_one() {
    let s = Site::start().await;
    let (app, owner, ws) = (&s.server.app, &s.server.owner.auth, s.server.owner.workspace_id);
    let viewer = app.add_member(owner, ws, "viewer@example.com", "viewer").await.auth;
    let developer = app.add_member(owner, ws, "one@example.com", "developer").await.auth;
    let (_, agent) = app.create_token(owner, ws, &["sandboxes:run"], Some(s.project)).await;
    let [staging, mine, of_token] = [
        s.running(owner, s.staging, json!({ "memory_mb": 128 })).await["id"].clone(),
        s.running(owner, s.prod, json!({ "memory_mb": 128 })).await["id"].clone(),
        s.running(&agent, s.prod, json!({ "memory_mb": 128 })).await["id"].clone(),
    ];
    let make = json!({ "command": ["make"] });
    let all = async |who: &Auth, id: &Value, command: &Value| {
        [s.run(who, id, make.clone()).await, s.command(who, id, command).await, s.end_command(who, id, command).await]
    };
    let command = s.sent(owner, &staging, make.clone()).await;
    let other = s.sent(owner, &mine, make.clone()).await;
    for (who, id, status) in [
        (&viewer, &staging, StatusCode::FORBIDDEN),
        (&developer, &mine, StatusCode::FORBIDDEN),
        (&agent, &staging, StatusCode::NOT_FOUND),
        (&agent, &mine, StatusCode::NOT_FOUND),
        (&Auth::None, &staging, StatusCode::UNAUTHORIZED),
    ] {
        for r in all(who, id, if id == &mine { &other } else { &command }).await {
            assert_eq!(r.status, status, "{}", r.text);
        }
    }
    // A command belongs to its sandbox: in another one nobody finds it.
    for r in [s.command(owner, &staging, &other).await, s.end_command(owner, &staging, &other).await] {
        r.assert(StatusCode::NOT_FOUND, "not_found");
    }
    assert_eq!(s.count(KEPT).await, 2, "nobody else has sent anything");
    assert!(s.audited("sandbox.entered").await.is_empty(), "or got in");

    // Away from production those who may deploy get into each other's, and an admin everywhere.
    s.command(&developer, &staging, &command).await.assert(StatusCode::OK, "");
    s.sent(&developer, &staging, make.clone()).await;
    s.sent(owner, &of_token, make.clone()).await;
    let entered = s.audited("sandbox.entered").await;
    let whose: Vec<&Value> = entered.iter().map(|e| &e["resource"]["id"]).collect();
    assert_eq!(whose, [&of_token, &staging], "once for each of them");
}

#[tokio::test]
async fn what_goes_on_in_one_at_once_is_bounded() {
    let s = Site::start().await;
    let owner = &s.server.owner.auth;
    let id = s.running(owner, s.staging, json!({})).await["id"].clone();
    for _ in 0..7 {
        s.sent(owner, &id, json!({ "command": ["make"] })).await;
    }
    // One that runs on has its place until it ends.
    let runs_on = s.sent(owner, &id, json!({ "command": ["serve"], "detach": true })).await;
    let full = async || s.run(owner, &id, json!({ "command": ["true"], "wait_s": 0 })).await;
    full().await.assert(StatusCode::CONFLICT, "too_many_commands");
    s.did(&s.orders().await[7], "succeeded", None, json!({ "started": true })).await;
    full().await.assert(StatusCode::CONFLICT, "too_many_commands");
    // What is asked about them does not count.
    s.end_command(owner, &id, &runs_on).await.assert(StatusCode::NO_CONTENT, "");
    let ends = json!([{ "id": runs_on, "exit_code": 0, "problem": null }]);
    s.says(&[Site::word(&id, "running", &json!({ "commands": ends }))]).await;
    full().await.assert(StatusCode::CREATED, "");

    // So much may wait for a server, for all its sandboxes. Each of these characters becomes six on its way there.
    let small = json!({ "memory_mb": 128 });
    let two = [s.running(owner, s.staging, small.clone()).await, s.running(owner, s.staging, small).await];
    let long = json!({ "command": ["cat"], "env": { "LONG": "\u{1}".repeat(32 << 10) }, "wait_s": 0 });
    let mut sent = 0;
    let full = loop {
        let r = s.run(owner, &two[sent / 6]["id"], long.clone()).await;
        if r.status != StatusCode::CREATED {
            break r;
        }
        sent += 1;
    };
    full.assert(StatusCode::SERVICE_UNAVAILABLE, "overloaded");
    assert_eq!(sent, 11, "each has 196 KB, and 2 MiB may wait");
}

#[tokio::test]
async fn what_is_kept_of_them_is_bounded() {
    let s = Site::start().await;
    let owner = &s.server.owner.auth;
    let id = s.running(owner, s.staging, json!({})).await["id"].clone();
    let server = s.does(RUNS, "succeeded", None, printed(0, &"a".repeat(4096), ""));
    let first = tokio::join!(s.run(owner, &id, json!({ "command": ["cat"] })), server).0.body["id"].clone();
    // As if there had been ten thousand and fifty more, each a little earlier than the one before.
    let more = "INSERT INTO service_commands \
                SELECT (r).* FROM ( \
                    SELECT jsonb_populate_record(c, jsonb_build_object( \
                               'id', uuidv7(), 'ended_at', c.ended_at - n * interval '10 ms')) AS r \
                    FROM service_commands c, generate_series(1, 10050) n OFFSET 0) made";
    sqlx::query(more).execute(&s.server.app.owner_db).await.unwrap();
    compute::maintenance(&s.server.app.state).await;
    assert_eq!(s.count(KEPT).await, 10_000);
    // The newest 32 MiB of what they have printed.
    assert_eq!(s.count("SELECT count(*) FROM service_commands WHERE stdout IS NOT NULL").await, 8192);
    let lost = "SELECT count(*) FROM service_commands WHERE stdout IS NULL AND truncated AND exit_code = 0";
    assert_eq!(s.count(lost).await, 10_000 - 8192);
    assert_eq!(s.command(owner, &id, &first).await.body["stdout"].as_str().unwrap().len(), 4096);

    // Three hundred calls into one sandbox at once, and then five a second.
    let mut calls = 0;
    let refused = loop {
        let r = s.command(owner, &id, &first).await;
        if r.status != StatusCode::OK {
            break r;
        }
        calls += 1;
    };
    refused.assert(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    assert!((290..600).contains(&calls), "{calls}");
}
