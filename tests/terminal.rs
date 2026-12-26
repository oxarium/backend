//! Terminals in the running containers of a service (contract exec.md): a person's WebSocket at the console, a server's
//! stream at the agents' listener, and what comes through between them. Both ends are played here, over real
//! connections.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

#[path = "common/commands.rs"]
mod commands;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use commands::{SECRET, Site, deadline, logs, stands_in};
use common::{Auth, ORIGIN_OK, TestApp, memory};
use data_encoding::BASE64;
use futures_util::{SinkExt, StreamExt};
use http::StatusCode;
use oxarium_backend::compute::{self, terminal::Pace};
use oxarium_backend::config::Config;
use oxarium_backend::password::PasswordService;
use oxarium_backend::state::AppState;
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::{Error, Message};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};
use uuid::Uuid;

/// The server's allocator (`main.rs`).
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

const PROTOCOL: &str = "oxarium-exec.v1";
/// Whatever is to come is there by then.
const SOON: Duration = Duration::from_secs(20);

async fn soon<T>(what: impl Future<Output = T>) -> T {
    tokio::time::timeout(SOON, what).await.expect("this never comes")
}

// ------------------------------------------------------------------ a person

struct Person {
    ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
    request_id: String,
}

/// What a client gets.
#[derive(Debug, PartialEq)]
enum Said {
    Word(Value),
    Bytes(u8, Vec<u8>),
    Closed(u16),
}

/// The console at an address of its own: an upgrade needs a connection.
async fn listen(app: &TestApp) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(oxarium_backend::server::serve(listener, app.router.clone(), std::future::pending()));
    addr
}

fn asks(at: SocketAddr, path: &str, who: &Auth, origin: Option<&str>, protocol: Option<&str>) -> http::Request<()> {
    let mut request = format!("ws://{at}{path}").into_client_request().unwrap();
    let headers = request.headers_mut();
    match who {
        Auth::None => {}
        Auth::Cookie(value) => drop(headers.insert("cookie", format!("sid={value}").parse().unwrap())),
        Auth::Bearer(token) => drop(headers.insert("authorization", format!("Bearer {token}").parse().unwrap())),
    }
    for (name, value) in [("origin", origin), ("sec-websocket-protocol", protocol)] {
        if let Some(value) = value {
            headers.insert(name, value.parse().unwrap());
        }
    }
    request
}

impl Person {
    /// The upgrade, and nothing else yet.
    async fn comes(at: SocketAddr, path: &str, who: &Auth) -> Self {
        let origin = matches!(who, Auth::Cookie(_)).then_some(ORIGIN_OK);
        let (ws, answer) = connect_async(asks(at, path, who, origin, Some(PROTOCOL))).await.unwrap();
        assert_eq!(answer.headers()["sec-websocket-protocol"], PROTOCOL);
        Self { ws, request_id: answer.headers()["x-request-id"].to_str().unwrap().to_owned() }
    }

    async fn opens(at: SocketAddr, path: &str, who: &Auth, start: Value) -> Self {
        let mut person = Self::comes(at, path, who).await;
        person.says(json!({ "start": start })).await;
        person
    }

    async fn says(&mut self, word: Value) {
        self.ws.send(Message::Text(word.to_string().into())).await.unwrap();
    }

    async fn types(&mut self, channel: u8, bytes: &[u8]) {
        self.ws.send(Message::Binary([&[channel], bytes].concat().into())).await.unwrap();
    }

    /// The next message, but for those that only keep the connection open.
    async fn hears(&mut self) -> Said {
        loop {
            match soon(self.ws.next()).await.expect("a close comes first").unwrap() {
                Message::Text(text) => return Said::Word(serde_json::from_str(&text).unwrap()),
                Message::Binary(bytes) => return Said::Bytes(bytes[0], bytes[1..].to_vec()),
                Message::Close(frame) => return Said::Closed(frame.unwrap().code.into()),
                _ => {}
            }
        }
    }

    /// The last word of a terminal, and the code of its close.
    async fn ends(mut self) -> (Value, u16) {
        let Said::Word(word) = self.hears().await else { panic!("no word") };
        let Said::Closed(code) = self.hears().await else { panic!("not the last word: {word}") };
        assert!(soon(self.ws.next()).await.is_none());
        (word, code)
    }

    /// The code of the refusal, and all of it.
    async fn refused(self) -> (String, Value) {
        let request_id = self.request_id.clone();
        let (word, code) = self.ends().await;
        let refused = word["refused"].clone();
        assert_eq!((code, &refused["request_id"]), (1008, &json!(request_id)), "{word}");
        (refused["code"].as_str().unwrap().to_owned(), refused)
    }
}

fn ended(exit_code: Option<i32>, problem: Option<&str>) -> (Value, u16) {
    (json!({ "ended": { "exit_code": exit_code, "problem": problem } }), 1000)
}

// ------------------------------------------------------------------ a server

struct Server {
    stream: TlsStream<TcpStream>,
}

impl Server {
    async fn joins(site: &Site, given: &Value) -> Self {
        let stream = site.node.stream(given["id"].as_str().unwrap()).await;
        Self { stream: stream.unwrap_or_else(|refused| panic!("{refused:?}")) }
    }

    async fn says(&mut self, channel: u8, content: &[u8]) {
        let piece = [&[channel], &(content.len() as u32).to_be_bytes()[..], content].concat();
        self.stream.write_all(&piece).await.unwrap();
        self.stream.flush().await.unwrap();
    }

    async fn word(&mut self, word: Value) {
        self.says(3, word.to_string().as_bytes()).await;
    }

    /// The next piece, `None` at the end of the stream.
    async fn hears(&mut self) -> Option<(u8, Vec<u8>)> {
        soon(heard(&mut self.stream)).await
    }

    /// The next piece, which is a word.
    async fn told(&mut self) -> Value {
        let (channel, content) = self.hears().await.expect("a word");
        assert_eq!(channel, 3, "{content:?}");
        serde_json::from_slice(&content).unwrap()
    }
}

async fn heard(from: &mut (impl AsyncReadExt + Unpin)) -> Option<(u8, Vec<u8>)> {
    let channel = from.read_u8().await.ok()?;
    let mut content = vec![0; from.read_u32().await.ok()? as usize];
    from.read_exact(&mut content).await.ok()?;
    Some((channel, content))
}

// ------------------------------------------------------------------ both

/// A person at a terminal of `worker`, and its server. The program has started.
async fn joined(s: &Site, at: SocketAddr, who: &Auth, environment: Uuid) -> (Person, Server) {
    let mut person = Person::opens(at, &path(s, environment, s.worker), who, json!({})).await;
    let given = s.given().await;
    let mut server = Server::joins(s, &given).await;
    server.word(json!({ "started": {} })).await;
    let Said::Word(started) = person.hears().await else { panic!("not started") };
    assert_eq!(started["started"]["instance_id"], given["params"]["instance_id"], "{started}");
    // Its server has to be told by now that it cannot begin with it again.
    soon(async {
        while s.listed().await.iter().any(|c| deadline(c) > OffsetDateTime::now_utc()) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    (person, server)
}

fn path(s: &Site, environment: Uuid, service: Uuid) -> String {
    s.at(environment, service).replace("/commands", "/terminal")
}

/// Waits until something is so many times in the audit log, and gives the metadata of it, the newest first.
async fn audited(s: &Site, action: &str, times: usize) -> Vec<Value> {
    for _ in 0..500 {
        let entries = s.audited(action).await;
        if entries.len() >= times {
            assert_eq!(entries.len(), times, "{entries:?}");
            return entries.into_iter().map(|entry| entry["metadata"].clone()).collect();
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("{action} is never {times} times in the audit log");
}

/// One more process of the console on the same database.
async fn console(app: &TestApp, change: impl FnOnce(&mut Config)) -> AppState {
    let mut config = app.state.config.clone();
    change(&mut config);
    let passwords = PasswordService::with_params(4, 64, 1, 1).await.unwrap();
    AppState::new(config, app.db.clone(), passwords).await.unwrap()
}

fn hurry(app: &TestApp, pace: Pace) {
    assert!(app.state.compute.exec.terminals.pace.set(pace).is_ok(), "too late");
}

#[tokio::test]
async fn a_terminal_carries_both_ways_and_ends_with_its_process() {
    let logs = logs();
    let s = Site::start().await;
    let at = listen(&s.app).await;
    let (owner, instance) = (&s.owner.auth, s.instance(s.staging).await);
    let path = path(&s, s.staging, s.worker);
    let start = json!({ "command": null, "env": { "TOKEN": SECRET }, "terminal": { "cols": 80, "rows": 24 } });
    let mut person = Person::opens(at, &path, owner, start).await;
    let request_id = person.request_id.clone();

    let given = s.given().await;
    let params = json!({
        "instance_id": instance, "command": null, "env": { "TOKEN": SECRET }, "stdin": null,
        "terminal": { "cols": 80, "rows": 24 }, "timeout_s": null, "stream": true,
    });
    assert_eq!(given["params"], params);
    assert!(deadline(&given) > OffsetDateTime::now_utc());
    // The report that it is at work may come first.
    s.says(&given, "running", None, Value::Null).await;
    let mut server = Server::joins(&s, &given).await;
    server.word(json!({ "started": {} })).await;
    assert_eq!(person.hears().await, Said::Word(json!({ "started": { "instance_id": instance } })));

    // Whatever is typed and printed, in whole messages and in their order.
    person.types(0, SECRET.as_bytes()).await;
    assert_eq!(server.hears().await, Some((0, SECRET.as_bytes().to_vec())));
    server.says(1, format!("{SECRET}\r\n").as_bytes()).await;
    server.says(2, b"\xff\0").await;
    server.says(1, b"").await;
    server.says(1, &[7; 32 * 1024]).await;
    assert_eq!(person.hears().await, Said::Bytes(1, format!("{SECRET}\r\n").into_bytes()));
    assert_eq!(person.hears().await, Said::Bytes(2, b"\xff\0".to_vec()));
    assert_eq!(person.hears().await, Said::Bytes(1, vec![7; 32 * 1024]));
    person.types(0, &[9; 32 * 1024]).await;
    assert_eq!(server.hears().await, Some((0, vec![9; 32 * 1024])));

    // Its size, but none that is no size. What a newer agent says is no reason to end.
    server.word(json!({ "something": "new" })).await;
    for none in [json!({ "cols": 0, "rows": 24 }), json!({ "cols": null, "rows": null }), json!("80x24")] {
        person.says(json!({ "resize": none })).await;
    }
    person.says(json!({ "resize": { "cols": 120, "rows": 40 } })).await;
    assert_eq!(server.told().await, json!({ "resize": { "cols": 120, "rows": 40 } }));
    // The end of the input, after which there is none.
    person.says(json!({ "eof": true })).await;
    assert_eq!(server.told().await, json!({ "eof": true }));
    person.types(0, b"too late").await;
    person.says(json!({ "resize": { "cols": 80, "rows": 24 } })).await;
    assert_eq!(server.told().await, json!({ "resize": { "cols": 80, "rows": 24 } }));

    // Its server has it on the list, but cannot start it again.
    let listed = s.listed().await;
    assert_eq!((listed.len(), &listed[0]["params"]["env"]), (1, &json!({})));
    assert_eq!(deadline(&listed[0]), OffsetDateTime::UNIX_EPOCH);
    assert_eq!(s.count("SELECT count(*) FROM service_commands WHERE secret_sealed IS NOT NULL").await, 0);

    server.says(1, b"bye").await;
    server.word(json!({ "ended": { "exit_code": 130, "problem": null } })).await;
    assert_eq!(person.hears().await, Said::Bytes(1, b"bye".to_vec()));
    assert_eq!(person.ends().await, ended(Some(130), None));
    assert_eq!(server.hears().await, None);

    // The audit log has both ends of it, each once, whatever its server says later.
    let closed = audited(&s, "service.terminal_closed", 1).await;
    assert!(s.listed().await.is_empty());
    s.says(&given, "succeeded", None, json!({ "exit_code": 0 })).await;
    assert_eq!(audited(&s, "service.terminal_closed", 1).await, closed);
    let opened = audited(&s, "service.terminal_opened", 1).await;
    assert_eq!((&opened[0]["command"], &opened[0]["terminal"]), (&Value::Null, &json!(true)));
    assert_eq!((&opened[0]["env"], &opened[0]["instance_id"]), (&json!(["TOKEN"]), &instance));
    assert_eq!((&closed[0]["exit_code"], &closed[0]["problem"]), (&json!(130), &Value::Null));
    assert_eq!((&closed[0]["command_id"], &opened[0]["command_id"]), (&given["id"], &given["id"]));
    assert!(closed[0]["duration_s"].is_u64(), "{}", closed[0]);
    for entry in s.audited("service.terminal_closed").await.iter().chain(&s.audited("service.terminal_opened").await) {
        assert_eq!(entry["actor"]["id"], json!(s.owner.account_id), "{entry}");
        assert_eq!(entry["resource"]["id"], json!(s.worker), "{entry}");
    }
    assert_eq!(s.count("SELECT count(*) FROM service_commands").await, 1);
    // There is nothing to read of a terminal afterwards.
    s.command(owner, s.staging, &given["id"]).await.assert(StatusCode::NOT_FOUND, "not_found");

    // What was typed, printed and given to it stands nowhere.
    let found = stands_in(&s.app, SECRET).await;
    assert!(found.is_empty(), "{found:?}");
    let logged = logs.text();
    assert!(logged.contains(&request_id), "the log has nothing at all of it");
    assert!(!logged.contains(SECRET) && !logged.contains(&BASE64.encode(SECRET.as_bytes())));
}

#[tokio::test]
async fn whoever_may_not_have_one_reads_why() {
    let logs = logs();
    let s = Site::start().await;
    let (app, owner, ws) = (&s.app, &s.owner.auth, s.owner.workspace_id);
    let at = listen(app).await;
    let staging = path(&s, s.staging, s.worker);

    // Before the upgrade only what a program has to know.
    let status = |answer: Result<_, Error>| match answer {
        Err(Error::Http(answer)) => (answer.status().as_u16(), answer.headers().get("upgrade").cloned()),
        Err(other) => panic!("{other:?}"),
        Ok(_) => panic!("it is open"),
    };
    let (origin, protocol) = (Some(ORIGIN_OK), Some(PROTOCOL));
    let nowhere = path(&s, s.staging, Uuid::now_v7());
    let elsewhere = path(&s, Uuid::now_v7(), s.worker);
    for (path, who, origin, protocol, expected) in [
        (&staging, &Auth::None, origin, protocol, 401),
        (&staging, owner, None, protocol, 403),
        (&staging, owner, Some("https://evil.example"), protocol, 403),
        (&nowhere, owner, origin, protocol, 404),
        (&elsewhere, owner, origin, protocol, 404),
        (&staging, owner, origin, None, 426),
        (&staging, owner, origin, Some("oxarium-tunnel.v1"), 426),
    ] {
        let (answered, upgrade) = status(connect_async(asks(at, path, who, origin, protocol)).await);
        assert_eq!(answered, expected, "{path} {origin:?} {protocol:?}");
        assert_eq!(upgrade.is_some(), expected == 426);
    }

    // Everything else is said to the person, and repeats nothing of what is secret.
    let words: Vec<&str> = std::iter::repeat_n("a", 65).collect();
    let wrong = [
        (json!({ "start": { "command": [] } }), "command", "required"),
        (json!({ "start": { "command": words } }), "command", "too_many"),
        (json!({ "start": { "command": ["a\0"] } }), "command", "invalid_value"),
        (json!({ "start": { "env": { SECRET: "" } } }), "env", "invalid_format"),
        (json!({ "start": { "env": { "A": SECRET.repeat(1500) } } }), "env", "too_long"),
        (json!({ "start": { "terminal": { "cols": 0, "rows": 24 } } }), "terminal", "out_of_range"),
        (json!({ "start": { "instance_id": SECRET } }), "instance_id", "invalid_format"),
        (json!({ "start": { "env": [SECRET] } }), "start", "invalid_format"),
        (json!({ "begin": { "env": { "A": SECRET } } }), "start", "invalid_format"),
    ];
    for (first, field, code) in wrong {
        let mut person = Person::comes(at, &staging, owner).await;
        person.says(first).await;
        let (refused, problem) = person.refused().await;
        assert_eq!(refused, "validation_failed");
        let error = &problem["errors"][0];
        assert_eq!((&error["field"], &error["code"]), (&json!(field), &json!(code)), "{problem}");
        assert!(!problem.to_string().contains(SECRET), "{problem}");
    }
    let mut person = Person::comes(at, &staging, owner).await;
    person.types(0, SECRET.as_bytes()).await;
    assert_eq!(person.refused().await.1["errors"][0]["code"], "required");
    assert!(!logs.text().contains(SECRET));

    // Developers, on production admins; a token with the scope for it, and never on production.
    let viewer = app.add_member(owner, ws, "viewer@example.test", "viewer").await.auth;
    let developer = app.add_member(owner, ws, "developer@example.test", "developer").await.auth;
    let (_, other) = app.create_token(owner, ws, &["deployments:write"], None).await;
    let (_, token) = app.create_token(owner, ws, &["services:exec"], None).await;
    let production = path(&s, s.prod, s.worker);
    for (who, path) in [(&viewer, &staging), (&other, &staging), (&developer, &production), (&token, &production)] {
        let (refused, problem) = Person::opens(at, path, who, json!({})).await.refused().await;
        assert_eq!((refused.as_str(), &problem["status"]), ("forbidden", &json!(403)), "{path}");
    }
    let nightly = path(&s, s.staging, s.nightly);
    let (refused, _) = Person::opens(at, &nightly, owner, json!({})).await.refused().await;
    assert_eq!(refused, "service_not_running");
    let elsewhere = json!({ "instance_id": s.instance(s.prod).await });
    let (refused, _) = Person::opens(at, &staging, owner, elsewhere).await.refused().await;
    assert_eq!(refused, "service_not_running");
    // Where admins need a second factor, one without it reads that.
    let strict = console(app, |config| config.require_mfa = true).await;
    let strict = TestApp { router: oxarium_backend::http::router(strict.clone()), state: strict, ..app.clone() };
    let (refused, _) = Person::opens(listen(&strict).await, &staging, owner, json!({})).await.refused().await;
    assert_eq!(refused, "mfa_setup_required");
    assert!(s.audited("service.terminal_opened").await.is_empty());
    assert!(s.listed().await.is_empty());

    // Those who may, four at once each. One more hears it before it has said what it wants, and a program that goes on
    // and on before the upgrade.
    let mut open = Vec::new();
    for who in [&developer, &token] {
        for _ in 0..4 {
            open.push(joined(&s, at, who, s.staging).await);
        }
        let mut told = Vec::new();
        for _ in 0..4 {
            told.push(Person::comes(at, &staging, who).await);
        }
        assert_eq!(status(connect_async(asks(at, &staging, who, origin, protocol)).await).0, 429);
        for person in told {
            let (refused, problem) = person.refused().await;
            assert_eq!((refused.as_str(), &problem["status"]), ("rate_limited", &json!(429)));
        }
    }
    // And eight in one instance, with the commands.
    let (refused, _) = Person::opens(at, &staging, owner, json!({})).await.refused().await;
    assert_eq!(refused, "too_many_commands");
    s.run(owner, s.staging, &json!({ "command": ["true"] })).await.assert(StatusCode::CONFLICT, "too_many_commands");
    // Whoever leaves makes room.
    let (person, mut server) = open.pop().unwrap();
    drop(person);
    assert_eq!(server.hears().await, None);
    assert_eq!(audited(&s, "service.terminal_closed", 1).await[0]["problem"], "client_gone");
    drop(joined(&s, at, owner, s.staging).await);
}

#[tokio::test]
async fn nobody_keeps_a_terminal_that_they_may_not_have() {
    let _ = logs();
    let s = Site::start().await;
    let (app, owner, ws) = (&s.app, &s.owner.auth, s.owner.workspace_id);
    hurry(app, Pace { look: Duration::from_millis(100), ..Pace::default() });
    let at = listen(app).await;
    let member = |name: &'static str| app.add_member(owner, ws, name, "developer");
    let of = |account: Uuid| format!("/v1/workspaces/{ws}/members/{account}");

    let (lowered, removed) = (member("lowered@example.test").await, member("removed@example.test").await);
    let (gone, disabled) = (member("gone@example.test").await, member("disabled@example.test").await);
    let (id, token) = app.create_token(owner, ws, &["services:exec"], None).await;
    let mut open = Vec::new();
    for who in [&lowered.auth, &removed.auth, &gone.auth, &disabled.auth, &token] {
        open.push(joined(&s, at, who, s.staging).await);
    }
    let (mut stays, mut its_server) = joined(&s, at, owner, s.staging).await;
    // Several looks later they are all there still.
    tokio::time::sleep(Duration::from_millis(500)).await;
    for (n, (person, server)) in open.iter_mut().enumerate() {
        person.types(0, &[n as u8]).await;
        assert_eq!(server.hears().await, Some((0, vec![n as u8])));
    }

    app.patch(&of(lowered.account_id), owner, json!({ "role": "viewer" })).await.assert(StatusCode::OK, "");
    app.delete(&of(removed.account_id), owner).await.assert(StatusCode::NO_CONTENT, "");
    app.post_empty("/v1/auth/logout", &gone.auth).await.assert(StatusCode::NO_CONTENT, "");
    let disable = "UPDATE accounts SET disabled_at = now() WHERE id = $1";
    sqlx::query(disable).bind(disabled.account_id).execute(&app.owner_db).await.unwrap();
    app.delete(&format!("/v1/workspaces/{ws}/tokens/{id}"), owner).await.assert(StatusCode::NO_CONTENT, "");
    for (person, mut server) in open {
        assert_eq!(person.ends().await, ended(None, Some("access_ended")));
        assert_eq!(server.hears().await, None, "its process goes with it");
    }
    let closed = audited(&s, "service.terminal_closed", 5).await;
    assert!(closed.iter().all(|entry| entry["problem"] == "access_ended"), "{closed:?}");

    // Everybody else keeps theirs, until its server is gone.
    stays.types(0, b"here").await;
    assert_eq!(its_server.hears().await, Some((0, b"here".to_vec())));
    sqlx::query("UPDATE nodes SET health = 'down'").execute(&app.owner_db).await.unwrap();
    assert_eq!(stays.ends().await, ended(None, Some("unknown_end")));
}

#[tokio::test]
async fn a_quiet_terminal_ends_and_so_does_one_whose_console_stops() {
    let _ = logs();
    let s = Site::start().await;
    let (app, owner) = (&s.app, &s.owner.auth);
    let idle = Duration::from_millis(1500);
    hurry(app, Pace { idle, ping: Duration::from_millis(50), ..Pace::default() });
    let at = listen(app).await;

    let (mut person, mut server) = joined(&s, at, owner, s.staging).await;
    // Whatever goes one way or the other keeps it open.
    let since = Instant::now();
    for _ in 0..4 {
        tokio::time::sleep(idle / 3).await;
        server.says(1, b".").await;
        assert_eq!(person.hears().await, Said::Bytes(1, b".".to_vec()));
        tokio::time::sleep(idle / 3).await;
        person.types(0, b".").await;
        assert_eq!(server.hears().await, Some((0, b".".to_vec())));
    }
    assert!(since.elapsed() > idle);
    // A ping does not.
    let since = Instant::now();
    let mut pings = 0;
    let last = loop {
        match soon(person.ws.next()).await.unwrap().unwrap() {
            Message::Ping(_) => pings += 1,
            other => break other,
        }
    };
    assert_eq!(serde_json::from_str::<Value>(last.to_text().unwrap()).unwrap(), ended(None, Some("idle")).0);
    assert!(pings > 5 && since.elapsed() >= idle - Duration::from_millis(100), "{pings} {:?}", since.elapsed());
    assert_eq!(person.hears().await, Said::Closed(1000));
    assert_eq!(server.hears().await, None);
    assert_eq!(audited(&s, "service.terminal_closed", 1).await[0]["problem"], "idle");

    // One that is open, one whose server has not come yet, and one that has not said what it wants, when the console
    // stops.
    let (person, mut server) = joined(&s, at, owner, s.staging).await;
    let waits = Person::opens(at, &path(&s, s.staging, s.worker), owner, json!({})).await;
    s.given().await;
    let quiet = Person::comes(at, &path(&s, s.staging, s.worker), owner).await;
    app.state.fleet.begin_shutdown();
    assert_eq!(person.ends().await, ended(None, Some("unknown_end")));
    assert_eq!(waits.ends().await, ended(None, Some("unknown_end")));
    assert_eq!(quiet.refused().await.0, "overloaded");
    assert_eq!(server.hears().await, None);
    audited(&s, "service.terminal_closed", 3).await;
    soon(oxarium_backend::http::to_end::drained()).await;
}

#[tokio::test]
async fn a_server_can_refuse_or_break_off_or_never_come() {
    let _ = logs();
    let s = Site::start().await;
    let (app, owner) = (&s.app, &s.owner.auth);
    hurry(app, Pace { begin: Duration::from_secs(4), ..Pace::default() });
    let at = listen(app).await;
    let path = path(&s, s.staging, s.worker);
    let opens = || Person::opens(at, &path, owner, json!({ "command": ["nothing"] }));

    // By its report, before there is a stream.
    for (word, code) in [("too_many", "too_many_commands"), ("not_running", "service_not_running")] {
        let person = opens().await;
        s.does("failed", Some(word), Value::Null).await;
        assert_eq!(person.refused().await.0, code);
    }
    for word in ["no_shell", "not_found", "not_started"] {
        let person = opens().await;
        s.does("failed", Some(word), Value::Null).await;
        assert_eq!(person.ends().await, ended(None, Some(word)));
    }
    // And by the stream.
    let person = opens().await;
    let mut server = Server::joins(&s, &s.given().await).await;
    server.word(json!({ "ended": { "exit_code": null, "problem": "too_many" } })).await;
    assert_eq!(person.refused().await.0, "too_many_commands");
    let person = opens().await;
    let mut server = Server::joins(&s, &s.given().await).await;
    server.word(json!({ "ended": { "exit_code": null, "problem": "not_found" } })).await;
    assert_eq!(person.ends().await, ended(None, Some("not_found")));
    assert_eq!(server.hears().await, None);
    let closed = audited(&s, "service.terminal_closed", 7).await;
    assert!(closed.iter().all(|entry| entry["duration_s"].is_null() && entry["exit_code"].is_null()), "{closed:?}");

    // It breaks off. Nobody knows how the program ended, until its server says so after all.
    let (person, server) = joined(&s, at, owner, s.staging).await;
    let given = s.listed().await[0].clone();
    drop(server);
    assert_eq!(person.ends().await, ended(None, Some("unknown_end")));
    assert_eq!(audited(&s, "service.terminal_closed", 8).await[0]["problem"], "unknown_end");
    s.says(&given, "succeeded", None, json!({ "exit_code": 0 })).await;
    let closed = audited(&s, "service.terminal_closed", 9).await;
    assert_eq!((&closed[0]["exit_code"], &closed[0]["problem"]), (&json!(0), &Value::Null));
    assert!(s.listed().await.is_empty());
    // When it knows no more than that either, there is nothing new to write down.
    let (person, server) = joined(&s, at, owner, s.staging).await;
    let given = s.listed().await[0].clone();
    drop(server);
    assert_eq!(person.ends().await, ended(None, Some("unknown_end")));
    let closed = audited(&s, "service.terminal_closed", 10).await;
    s.says(&given, "failed", Some("unknown_end"), Value::Null).await;
    assert!(s.listed().await.is_empty());
    assert_eq!(audited(&s, "service.terminal_closed", 10).await, closed);

    // It ends before the console has written down that it runs.
    let mut person = opens().await;
    let given = s.given().await;
    let mut busy = app.owner_db.begin().await.unwrap();
    let ours = "SELECT id FROM service_commands WHERE NOT settled FOR UPDATE";
    assert_eq!(sqlx::query(ours).fetch_all(&mut *busy).await.unwrap().len(), 1);
    let mut server = Server::joins(&s, &given).await;
    server.word(json!({ "started": {} })).await;
    server.word(json!({ "ended": { "exit_code": 0, "problem": null } })).await;
    assert_eq!(server.hears().await, None);
    busy.rollback().await.unwrap();
    let Said::Word(started) = person.hears().await else { panic!("not started") };
    assert!(started["started"]["instance_id"].is_string(), "{started}");
    assert_eq!(person.ends().await, ended(Some(0), None));
    let closed = audited(&s, "service.terminal_closed", 11).await;
    assert!(closed[0]["duration_s"].is_u64(), "{}", closed[0]);

    // What is no piece ends it as well, and what is no message.
    let (person, mut server) = joined(&s, at, owner, s.staging).await;
    server.stream.write_all(&[1, 0, 0, 0x80, 1]).await.unwrap();
    assert_eq!(person.ends().await, ended(None, Some("unknown_end")));
    for wrong in
        [Message::Text("hi".into()), Message::Binary(vec![1, 1].into()), Message::Binary(vec![0; 32_770].into())]
    {
        let (mut person, mut server) = joined(&s, at, owner, s.staging).await;
        person.ws.send(wrong).await.unwrap();
        assert_eq!(person.refused().await.0, "validation_failed");
        assert_eq!(server.hears().await, None);
    }

    // Its client has left before it comes, or it never comes. Then nothing starts any more, however late it asks.
    let person = opens().await;
    let given = s.given().await;
    let before = s.audited("service.terminal_closed").await.len();
    drop(person);
    assert_eq!(audited(&s, "service.terminal_closed", before + 1).await[0]["problem"], "client_gone");
    s.node.stream(given["id"].as_str().unwrap()).await.unwrap_err().assert(404, "not_found");
    let person = opens().await;
    let given = s.given().await;
    let since = Instant::now();
    assert_eq!(person.ends().await, ended(None, Some("not_started")));
    assert!(since.elapsed() > Duration::from_secs(3), "{:?}", since.elapsed());
    let late = s.node.stream(given["id"].as_str().unwrap()).await.unwrap_err();
    late.assert(404, "not_found");
    assert!(s.listed().await.iter().all(|listed| listed["id"] != given["id"]));
}

#[tokio::test]
async fn what_runs_on_a_server_ends_when_that_is_taken_away() {
    let _ = logs();
    let s = Site::start().await;
    let (app, owner) = (&s.app, &s.owner.auth);
    hurry(app, Pace { look: Duration::from_millis(100), ..Pace::default() });
    let at = listen(app).await;
    let (person, mut server) = joined(&s, at, owner, s.staging).await;
    // The server has heard of one command, and not of the other.
    let body = json!({ "command": ["sleep", "60"], "wait_s": 0 });
    s.run(owner, s.staging, &body).await.assert(StatusCode::CREATED, "");
    s.given().await;
    s.run(owner, s.staging, &body).await.assert(StatusCode::CREATED, "");

    for drained in ["DELETE FROM instances", "UPDATE nodes SET status = 'draining'"] {
        sqlx::query(drained).execute(&app.owner_db).await.unwrap();
    }
    let node: Uuid = sqlx::query_scalar("SELECT id FROM nodes").fetch_one(&app.owner_db).await.unwrap();
    let path = format!("/v1/admin/nodes/{node}");
    app.delete_json(&path, owner, json!({ "confirm_name": "compute-1" })).await.assert(StatusCode::NO_CONTENT, "");
    assert_eq!(person.ends().await, ended(None, Some("unknown_end")));
    assert_eq!(server.hears().await, None);
    assert_eq!(audited(&s, "service.terminal_closed", 1).await[0]["problem"], "unknown_end");
    let ends: Vec<Value> =
        audited(&s, "service.exec_ended", 2).await.into_iter().map(|entry| entry["problem"].clone()).collect();
    assert!(ends.contains(&json!("unknown_end")) && ends.contains(&json!("not_started")), "{ends:?}");
    assert_eq!(s.count("SELECT count(*) FROM service_commands WHERE NOT settled").await, 0);
}

/// Nobody is left who could say how it ended, and the next minute gives it up.
#[tokio::test]
async fn nothing_secret_stays_of_a_terminal_whose_console_is_gone() {
    let _ = logs();
    let s = Site::start().await;
    let at = listen(&s.app).await;
    let start = json!({ "env": { "TOKEN": SECRET } });
    let sealed = "SELECT count(*) FROM service_commands WHERE secret_sealed IS NOT NULL";
    // No server has heard of the first one. The second one's has, and has said nothing since.
    for (handed, seconds, word) in [(false, 40, "not_started"), (true, 100, "unknown_end")] {
        let person = Person::opens(at, &path(&s, s.staging, s.worker), &s.owner.auth, start.clone()).await;
        soon(async {
            while s.count(sealed).await == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        if handed {
            s.given().await;
        }
        s.later(seconds).await;
        compute::maintenance(&s.app.state).await;
        assert_eq!(s.count(sealed).await, 0);
        // It is no difference to a client that is there after all.
        assert_eq!(person.ends().await, ended(None, Some(word)));
        assert_eq!(s.audited("service.terminal_closed").await[0]["metadata"]["problem"], word);
    }
    assert_eq!(s.audited("service.terminal_closed").await.len(), 2);
}

#[tokio::test]
async fn a_stream_is_only_for_its_own_server_and_its_own_console() {
    let _ = logs();
    let s = Site::start().await;
    let (app, owner) = (&s.app, &s.owner.auth);
    let at = listen(app).await;
    let mut person = Person::opens(at, &path(&s, s.staging, s.worker), owner, json!({})).await;
    let given = s.given().await;
    let id = given["id"].as_str().unwrap();

    // Another server, one that nobody waits for, and what is no stream.
    let fleet = app.start_fleet().await;
    let other = app.ready_node(&fleet, owner, "compute", "compute-2").await;
    other.stream(id).await.unwrap_err().assert(404, "not_found");
    s.node.stream(&Uuid::now_v7().to_string()).await.unwrap_err().assert(404, "not_found");
    s.node.stream("me").await.unwrap_err().assert(404, "not_found");
    let path = format!("/agent/v1/streams/{id}");
    s.node.call("GET", &path, None).await.assert(426, "");

    // Another process of the console, with the same database.
    let console = console(app, |_| {}).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (first, second) = (s.node.addr, listener.local_addr().unwrap());
    tokio::spawn(oxarium_backend::fleet::listener::serve(listener, console, std::future::pending()));
    let mut node = s.node;
    node.addr = second;
    node.stream(id).await.unwrap_err().assert(409, "other_console");
    // It asks again, and comes to the one that has the client.
    node.addr = first;
    let mut server = Server { stream: node.stream(id).await.unwrap_or_else(|refused| panic!("{refused:?}")) };
    server.word(json!({ "started": {} })).await;
    let Said::Word(started) = person.hears().await else { panic!("not started") };
    assert!(started["started"]["instance_id"].is_string());
    // There is one stream of it, not two.
    node.stream(id).await.unwrap_err().assert(404, "not_found");
    person.types(0, b"hi").await;
    assert_eq!(server.hears().await, Some((0, b"hi".to_vec())));
}

#[tokio::test]
async fn a_pause_holds_the_output_but_never_both_ways() {
    let _ = logs();
    let s = Site::start().await;
    let at = listen(&s.app).await;
    let (mut person, mut server) = joined(&s, at, &s.owner.auth, s.staging).await;

    // Whoever hears the size knows that the console has heard of the pause before it.
    person.says(json!({ "pause": true })).await;
    person.says(json!({ "resize": { "cols": 1, "rows": 1 } })).await;
    server.told().await;
    server.says(1, b"held").await;
    assert!(tokio::time::timeout(Duration::from_millis(500), person.hears()).await.is_err(), "it is not held");
    person.says(json!({ "pause": false })).await;
    assert_eq!(person.hears().await, Said::Bytes(1, b"held".to_vec()));

    // The program does not read, and nobody takes its output: then neither would ever go on.
    person.says(json!({ "pause": true })).await;
    let (mut types, mut hears) = person.ws.split();
    const MESSAGES: usize = 1200;
    let typing = tokio::spawn(async move {
        let much = Message::Binary([&[0], &[5; 32 * 1024][..]].concat().into());
        for _ in 0..MESSAGES {
            types.send(much.clone()).await.unwrap();
        }
        types
    });
    server.says(2, b"go on").await;
    let came = loop {
        match soon(hears.next()).await.unwrap().unwrap() {
            Message::Ping(_) => {}
            other => break other,
        }
    };
    assert_eq!(came, Message::Binary(b"\x02go on".to_vec().into()));
    assert!(!typing.is_finished(), "all of it was taken: nothing was stuck");
    for _ in 0..MESSAGES {
        assert_eq!(server.hears().await.unwrap().1.len(), 32 * 1024);
    }
    drop(soon(typing).await.unwrap());
}

/// More has been typed than anybody keeps on the way, the program has read nothing of it, and then the person leaves.
#[tokio::test]
async fn a_server_hears_of_the_end_before_it_has_read_everything() {
    let _ = logs();
    let s = Site::start().await;
    hurry(&s.app, Pace { stuck: Duration::from_millis(100), ..Pace::default() });
    let at = listen(&s.app).await;
    let (mut person, server) = joined(&s, at, &s.owner.auth, s.staging).await;
    let much = Message::Binary([&[0], &[5; 32 * 1024][..]].concat().into());
    while let Ok(sent) = tokio::time::timeout(Duration::from_secs(1), person.ws.send(much.clone())).await {
        sent.unwrap();
    }
    drop(person);
    let (tcp, _) = server.stream.get_ref();
    soon(async {
        while tcp.take_error().unwrap().is_none() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert_eq!(audited(&s, "service.terminal_closed", 1).await[0]["problem"], "client_gone");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_reader_slows_the_program_down_and_nothing_piles_up() {
    if !memory::alone("a_slow_reader_slows_the_program_down_and_nothing_piles_up") {
        return;
    }
    const PIECE: usize = 32 * 1024;
    const PIECES: usize = 100 * 1024 * 1024 / PIECE;
    const PINGS: usize = 600;
    let s = Site::start().await;
    let at = listen(&s.app).await;
    let (mut person, server) = joined(&s, at, &s.owner.auth, s.staging).await;

    let (mut from, mut to) = tokio::io::split(server.stream);
    let printed = Arc::new(AtomicUsize::new(0));
    let counted = printed.clone();
    let work = async {
        let program = tokio::spawn(async move {
            let mut piece = [&[1][..], &(PIECE as u32).to_be_bytes(), &[0; PIECE]].concat();
            for n in 0..PIECES {
                // Each piece says which one it is.
                piece[5..13].copy_from_slice(&(n as u64).to_be_bytes());
                to.write_all(&piece).await.unwrap();
                counted.fetch_add(1, Ordering::Relaxed);
            }
            let ended = br#"{"ended":{"exit_code":0,"problem":null}}"#;
            to.write_all(&[&[3][..], &(ended.len() as u32).to_be_bytes(), ended].concat()).await.unwrap();
            to.flush().await.unwrap();
        });
        // Nobody reads. The program stands still once the kernels have what they take.
        let mut before = usize::MAX;
        while printed.load(Ordering::Relaxed) != before {
            before = printed.load(Ordering::Relaxed);
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        assert!(before < PIECES / 2, "{before} of {PIECES} pieces have gone somewhere");
        // What is typed gets there all the same, and pings do. Of the answers that find no room the newest is kept.
        let ping = |n: usize| format!("{n:125}").into_bytes();
        for n in 1..=PINGS {
            person.ws.feed(Message::Ping(ping(n).into())).await.unwrap();
        }
        person.types(0, b"\x03").await;
        assert_eq!(soon(heard(&mut from)).await, Some((0, b"\x03".to_vec())));

        let (mut pieces, mut pongs, mut newest) = (0, 0, Vec::new());
        while pieces < PIECES {
            match soon(person.ws.next()).await.unwrap().unwrap() {
                Message::Binary(piece) => {
                    let which = (pieces as u64).to_be_bytes();
                    assert_eq!((piece.len(), piece[0], &piece[1..9]), (1 + PIECE, 1, &which[..]));
                    pieces += 1;
                }
                Message::Pong(answer) => (pongs, newest) = (pongs + 1, answer.to_vec()),
                Message::Ping(_) => {}
                other => panic!("{other:?}"),
            }
        }
        assert!(pongs < PINGS && newest == ping(PINGS), "{pongs} of {PINGS} answers waited");
        assert_eq!(person.ends().await, ended(Some(0), None));
        program.await.unwrap();
        before
    };
    let (stood_at, most) = memory::most(work).await;
    println!("100 MiB: it stood still after {} KiB, the process took {most} KiB more", stood_at * PIECE / 1024);
    assert!(most < 16 * 1024, "{most} KiB");
}
