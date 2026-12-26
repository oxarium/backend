//! The console and the agent that servers have, with nothing played between them: commands and terminals in containers
//! that really run (contract exec.md). Two processes of the console stand behind one address, as during an update.
//! Needs root, a containerd of its own, and the agent's program.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{Auth, ORIGIN_OK, Resp, TestApp, User};
use futures_util::{SinkExt, StreamExt};
use http::StatusCode;
use oxarium_backend::password::PasswordService;
use oxarium_backend::state::AppState;
use oxarium_backend::{background, compute, fleet};
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio::task::block_in_place;
use tokio::time::{sleep, timeout};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};
use uuid::Uuid;

/// The console's allocator (`main.rs`).
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

const BUSYBOX: &str =
    "docker.io/library/busybox:1.37@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028";
/// An image with one program and nothing else.
const WHOAMI: &str =
    "docker.io/traefik/whoami:v1.11@sha256:200689790a0a0ea48ca45992e0450bc26ccab5307375b41c84dfc4f2475937ab";
const SERVICES: &str = r#"
[services.worker]
kind = "worker"
start = "trap 'exit 0' TERM; while :; do sleep 600 & wait; done"

[services.bare]
kind = "worker"
"#;
/// Whatever is to come is there by then.
const SOON: Duration = Duration::from_secs(30);

fn setting(name: &str) -> PathBuf {
    std::env::var_os(name).unwrap_or_else(|| panic!("no {name}")).into()
}

/// What a process has of its own, in KiB.
fn memory(pid: u32) -> u64 {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    let line = status.lines().find_map(|line| line.strip_prefix("RssAnon:"));
    line.and_then(|line| line.split_whitespace().next()?.parse().ok()).unwrap_or_default()
}

// ------------------------------------------------------------------ the console

/// One process of the console, with everything that it does beside its answers.
struct Console {
    api: SocketAddr,
    agents: SocketAddr,
}

impl Console {
    async fn starts(state: &AppState) -> Self {
        let api = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let agents = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let console = Self { api: api.local_addr().unwrap(), agents: agents.local_addr().unwrap() };
        let router = oxarium_backend::http::router(state.clone());
        tokio::spawn(oxarium_backend::server::serve(api, router, std::future::pending()));
        tokio::spawn(fleet::listener::serve(agents, state.clone(), std::future::pending()));
        drop(background::spawn(state));
        console
    }
}

/// One address for both: every connection goes to the other one than the last.
async fn in_turns(to: [SocketAddr; 2]) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap();
    tokio::spawn(async move {
        for nth in 0usize.. {
            let Ok((mut one, _)) = listener.accept().await else { return };
            let to = to[nth % 2];
            tokio::spawn(async move {
                let Ok(mut other) = TcpStream::connect(to).await else { return };
                let _ = (one.set_nodelay(true), other.set_nodelay(true));
                let _ = tokio::io::copy_bidirectional(&mut one, &mut other).await;
            });
        }
    });
    at
}

// ------------------------------------------------------------------ the server

struct Server {
    dir: PathBuf,
    agent: Option<Child>,
}

impl Server {
    fn program(&self, words: &[&str]) -> Command {
        let mut agent = Command::new(setting("OXA_REAL_AGENT"));
        agent.args(words).env("OXARIUM_NODE_CONFIG", self.dir.join("config.toml")).stdin(Stdio::null());
        agent
    }

    fn joins(at: SocketAddr, token: &str, pin: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("real-agent-{}", Uuid::now_v7()));
        for sub in ["state", "run", "log", "volumes", "builds"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        let config = format!(
            "state_dir = {:?}\nrun_dir = {:?}\nlog_dir = {:?}\nstorage_dir = {:?}\nbuild_dir = {:?}\ndisk_path = {:?}\n\
             containerd_socket = {:?}\ncontainerd_namespace = \"oxarium-real\"\nshim_search_path = [{:?}]\n\
             cni_bin_dir = {:?}\nadvertise_address = \"127.0.0.1\"\n",
            dir.join("state"),
            dir.join("run"),
            dir.join("log"),
            dir.join("volumes"),
            dir.join("builds"),
            dir,
            setting("OXA_TEST_CONTAINERD_SOCKET"),
            setting("OXA_TEST_SHIM_DIR"),
            setting("OXA_TEST_CNI_DIR"),
        );
        std::fs::write(dir.join("config.toml"), config).unwrap();
        let server = Self { dir, agent: None };
        let address = format!("https://127.0.0.1:{}", at.port());
        let joined = server.program(&["join", "--server", &address, "--token", token, "--ca-pin", pin]).output();
        let joined = joined.unwrap();
        assert!(joined.status.success(), "{}", String::from_utf8_lossy(&joined.stderr));
        server
    }

    fn starts(&mut self) {
        let log = std::fs::File::options().create(true).append(true).open(self.dir.join("agent.log")).unwrap();
        let mut agent = self.program(&["run"]);
        self.agent = Some(agent.stdout(log.try_clone().unwrap()).stderr(log).spawn().unwrap());
    }

    fn is_killed(&mut self) {
        let mut agent = self.agent.take().unwrap();
        agent.kill().unwrap();
        agent.wait().unwrap();
    }

    fn pid(&self) -> u32 {
        self.agent.as_ref().unwrap().id()
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("agent.log")).unwrap_or_default()
    }
}

// ------------------------------------------------------------------ both

struct Site {
    app: TestApp,
    owner: User,
    consoles: [Console; 2],
    server: Mutex<Server>,
    environment: Uuid,
    worker: Uuid,
    bare: Uuid,
}

impl Site {
    async fn start() -> Arc<Self> {
        let app = TestApp::spawn_with(|env| {
            common::cloud(env);
            env.insert("APPS_DOMAIN".to_owned(), "apps.example.test".to_owned());
            env.insert("HTTP_ROUTER_IMAGE".to_owned(), "registry.example/oxarium-http-router:0.4.0".to_owned());
            env.insert("COMPUTE_SANDBOX".to_owned(), setting("OXA_REAL_SANDBOX").to_string_lossy().into_owned());
        })
        .await;
        let owner = app.setup_owner().await;
        compute::startup(&app.state).await.unwrap();
        let db = oxarium_backend::connect(&app.state.config, SOON).await.unwrap();
        let passwords = PasswordService::with_params(4, 64, 1, 1).await.unwrap();
        let second = AppState::new(app.state.config.clone(), db, passwords).await.unwrap();
        let consoles = [Console::starts(&app.state).await, Console::starts(&second).await];
        let at = in_turns([consoles[0].agents, consoles[1].agents]).await;

        let token = app.join_token(&owner.auth, "compute").await.body["token"].as_str().unwrap().to_owned();
        let pin = app.state.fleet.ca.pin.clone();
        let mut server = block_in_place(|| Server::joins(at, &token, &pin));
        server.starts();

        let (project, environment) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
        let server = Mutex::new(server);
        let mut site = Self { app, owner, consoles, server, environment, worker: Uuid::nil(), bare: Uuid::nil() };
        site.deploys().await;
        let services = site.app.get(&format!("/v1/projects/{project}/services"), &site.owner.auth).await;
        for service in services.body["data"].as_array().unwrap() {
            let id = service["id"].as_str().unwrap().parse().unwrap();
            if service["name"] == "worker" { site.worker = id } else { site.bare = id }
        }
        Arc::new(site)
    }

    /// Both services anew, until the console says that they run.
    async fn deploys(&self) {
        let began = Instant::now();
        let images = json!({ "worker": BUSYBOX, "bare": WHOAMI });
        let body = json!({ "source": { "type": "images", "images": images, "config": SERVICES } });
        let path = format!("/v1/environments/{}/deployments", self.environment);
        let r = self.app.post(&path, &self.owner.auth, body).await;
        r.assert(StatusCode::CREATED, "");
        let path = format!("/v1/deployments/{}", r.id_at("/id"));
        loop {
            let deployment = self.app.get(&path, &self.owner.auth).await;
            match deployment.body["status"].as_str().unwrap() {
                "ready" => break,
                "failed" => self.fails("it failed", &deployment.text).await,
                _ if began.elapsed() > Duration::from_secs(180) => self.fails("it never runs", &deployment.text).await,
                _ => sleep(Duration::from_millis(400)).await,
            }
        }
        println!("deployed in {:?}", began.elapsed());
    }

    async fn fails(&self, why: &str, what: &str) {
        let log = self.server.lock().await.log();
        panic!("{why}: {what}\n{log}");
    }

    fn at(&self, service: Uuid, what: &str) -> String {
        format!("/v1/environments/{}/services/{service}/{what}", self.environment)
    }

    /// Asks for a command as soon as this workspace may ask for one more.
    async fn asks(&self, service: Uuid, body: &Value) -> Resp {
        loop {
            let r = self.app.post(&self.at(service, "commands"), &self.owner.auth, body.clone()).await;
            if r.status != StatusCode::TOO_MANY_REQUESTS {
                return r;
            }
            sleep(Duration::from_secs(1)).await;
        }
    }

    /// Waits for the end of a command, and gives what the console says of it.
    async fn ended(&self, service: Uuid, mut r: Resp) -> Value {
        let began = Instant::now();
        while matches!(r.body["state"].as_str(), Some("waiting" | "running")) {
            assert!(began.elapsed() < Duration::from_secs(150), "it never ends: {}", r.text);
            let path = format!("{}/{}?wait_s=20", self.at(service, "commands"), r.id_at("/id"));
            r = self.app.get(&path, &self.owner.auth).await;
        }
        r.body
    }

    async fn runs(&self, service: Uuid, body: Value) -> Value {
        let asked = self.asks(service, &body).await;
        asked.assert(StatusCode::CREATED, "");
        self.ended(service, asked).await
    }

    /// What a command prints that has to end well.
    async fn prints(&self, script: &str) -> String {
        let said = self.runs(self.worker, json!({ "command": ["sh", "-c", script] })).await;
        assert_eq!(said["exit_code"], 0, "{said}");
        said["stdout"].as_str().unwrap().to_owned()
    }

    /// Waits in the container for something that has to become true there, and says how long it took.
    async fn until(&self, what: &str) -> String {
        let looks = format!("n=0; until {what}; do n=$((n+1)); [ $n -lt 150 ] || exit 9; sleep 0.1; done; echo $n");
        format!("so after about {} tenths of a second: {what}", self.prints(&looks).await.trim())
    }

    /// Opens a terminal at one of the two consoles, as soon as this workspace may have one more.
    async fn opens(&self, console: usize, service: Uuid, start: Value) -> Person {
        loop {
            let mut person =
                Person::comes(self.consoles[console].api, &self.at(service, "terminal"), &self.owner.auth).await;
            person.says(json!({ "start": start })).await;
            person.first = person.word().await;
            if person.first["refused"]["code"] != "rate_limited" {
                return person;
            }
            sleep(Duration::from_secs(1)).await;
        }
    }

    async fn shell(&self, console: usize) -> Person {
        let size = json!({ "terminal": { "cols": 120, "rows": 40 } });
        let person = self.opens(console, self.worker, size).await;
        assert!(person.first["started"].is_object(), "{}", person.first);
        person
    }
}

// ------------------------------------------------------------------ a person

struct Person {
    ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
    said: Vec<u8>,
    erred: Vec<u8>,
    first: Value,
    asked: Instant,
}

impl Person {
    async fn comes(at: SocketAddr, path: &str, who: &Auth) -> Self {
        let Auth::Cookie(cookie) = who else { panic!("nobody") };
        let mut request = format!("ws://{at}{path}").into_client_request().unwrap();
        let headers = request.headers_mut();
        headers.insert("cookie", format!("sid={cookie}").parse().unwrap());
        headers.insert("origin", ORIGIN_OK.parse().unwrap());
        headers.insert("sec-websocket-protocol", "oxarium-exec.v1".parse().unwrap());
        let asked = Instant::now();
        let (ws, _) = connect_async(request).await.unwrap();
        Self { ws, said: Vec::new(), erred: Vec::new(), first: Value::Null, asked }
    }

    async fn says(&mut self, word: Value) {
        self.ws.send(Message::Text(word.to_string().into())).await.unwrap();
    }

    async fn types(&mut self, text: &str) {
        self.ws.send(Message::Binary([&[0u8], text.as_bytes()].concat().into())).await.unwrap();
    }

    /// The next message: what is printed is kept, a word or the code of the close is given.
    async fn hears(&mut self) -> Option<Value> {
        match timeout(SOON, self.ws.next()).await.expect("nothing comes any more") {
            Some(Ok(Message::Binary(bytes))) => {
                match bytes[0] {
                    1 => self.said.extend_from_slice(&bytes[1..]),
                    2 => self.erred.extend_from_slice(&bytes[1..]),
                    other => panic!("channel {other}"),
                }
                None
            }
            Some(Ok(Message::Text(text))) => Some(serde_json::from_str(&text).unwrap()),
            Some(Ok(Message::Close(frame))) => Some(json!({ "closed": u16::from(frame.unwrap().code) })),
            Some(Ok(_)) => None,
            other => panic!("the connection has gone: {other:?}, after {:?}", String::from_utf8_lossy(&self.said)),
        }
    }

    async fn word(&mut self) -> Value {
        loop {
            if let Some(word) = self.hears().await {
                return word;
            }
        }
    }

    /// Waits until `text` is printed, and goes on after it.
    async fn sees(&mut self, text: &str) {
        loop {
            if let Some(at) = self.said.windows(text.len()).position(|part| part == text.as_bytes()) {
                self.said.drain(..at + text.len());
                return;
            }
            if let Some(word) = self.hears().await {
                panic!("{word} instead of {text:?}, after {:?}", String::from_utf8_lossy(&self.said));
            }
        }
    }

    /// The last word, after which the console closes.
    async fn ends(&mut self) -> Value {
        let word = if self.first["ended"].is_object() { self.first.take() } else { self.word().await };
        assert_eq!(self.word().await, json!({ "closed": 1000 }), "after {word}");
        word["ended"].clone()
    }
}

fn ended(code: Option<i32>, problem: Option<&str>) -> Value {
    json!({ "exit_code": code, "problem": problem })
}

// ------------------------------------------------------------------ what is tried

async fn commands_say_how_they_ended(s: Arc<Site>) {
    let script = |text: &str| json!(["sh", "-c", text]);
    let said = s.runs(s.worker, json!({ "command": script("echo out; echo err >&2; exit 3") })).await;
    assert_eq!((&said["state"], &said["exit_code"]), (&json!("ended"), &json!(3)), "{said}");
    assert_eq!((&said["stdout"], &said["stderr"]), (&json!("out\n"), &json!("err\n")), "{said}");
    assert_eq!((&said["truncated"], &said["problem"]), (&json!(false), &Value::Null), "{said}");

    let secret = json!({ "command": script("printf %s \"$TOKEN\" | wc -c; wc -c"), "env": { "TOKEN": "twelve bytes" },
                         "stdin": "seven b" });
    assert_eq!(s.runs(s.worker, secret).await["stdout"], "12\n7\n");

    let long = json!({ "command": script("yes 0123456 | head -c 200000; echo; echo end") });
    let said = s.runs(s.worker, long).await;
    let printed = said["stdout"].as_str().unwrap();
    assert_eq!((printed.len(), printed.ends_with("\nend\n"), &said["truncated"]), (64 << 10, true, &json!(true)));

    for (service, command) in [(s.worker, "nothing-here"), (s.bare, "sh")] {
        let said = s.runs(service, json!({ "command": [command] })).await;
        assert_eq!((&said["state"], &said["problem"]), (&json!("failed"), &json!("not_found")), "{said}");
    }
    let slow = json!({ "command": script("echo begun; sleep 60"), "timeout_s": 1 });
    let said = s.runs(s.worker, slow).await;
    assert_eq!((&said["state"], &said["problem"]), (&json!("failed"), &json!("timed_out")), "{said}");
    assert_eq!((&said["exit_code"], &said["stdout"]), (&Value::Null, &json!("begun\n")), "{said}");
}

/// How long ten take, one after the other: from a person's connection to the first byte, and from the call to its answer.
async fn how_long_they_take(s: Arc<Site>) {
    let (mut streams, mut answers) = (Vec::new(), Vec::new());
    for nth in 0..10 {
        let mut person = s.opens(nth % 2, s.worker, json!({ "command": ["echo", "begun"] })).await;
        person.sees("begun\n").await;
        streams.push(person.asked.elapsed().as_millis());
        assert_eq!(person.ends().await, ended(Some(0), None));
        // What the agent writes down of the last one does not hold up the next.
        sleep(Duration::from_millis(500)).await;
    }
    for _ in 0..10 {
        sleep(Duration::from_millis(500)).await;
        let answer = loop {
            let began = Instant::now();
            let r = s.app.post(&s.at(s.worker, "commands"), &s.owner.auth, json!({ "command": ["true"] })).await;
            if r.status != StatusCode::TOO_MANY_REQUESTS {
                assert_eq!(r.body["exit_code"], 0, "{}", r.text);
                break began.elapsed().as_millis();
            }
            sleep(Duration::from_secs(1)).await;
        };
        answers.push(answer);
    }
    // The agent writes a note to the disk before each start, so: what does one take here?
    let dir = s.server.lock().await.dir.clone();
    let mut notes: Vec<u128> = (0..40)
        .map(|_| {
            let began = Instant::now();
            let mut note = std::fs::File::create(dir.join("note.new")).unwrap();
            note.write_all(&[b'x'; 600]).unwrap();
            note.sync_all().unwrap();
            std::fs::rename(dir.join("note.new"), dir.join("note")).unwrap();
            std::fs::File::open(&dir).unwrap().sync_all().unwrap();
            began.elapsed().as_millis()
        })
        .collect();
    notes.sort_unstable();
    println!("a note on this disk takes {notes:?} ms");
    streams.sort_unstable();
    answers.sort_unstable();
    println!("from the connection to the first byte {streams:?} ms, from a call to its answer {answers:?} ms");
}

async fn a_shell_follows_its_window(s: Arc<Site>) {
    for console in 0..2 {
        let mut person = s.shell(console).await;
        let sized = |rows: u16, cols: u16, word: &str| {
            format!("until [ \"$(stty size)\" = '{rows} {cols}' ]; do sleep 0.1; done; echo {word}\n")
        };
        person.types(&sized(40, 120, "as''ked")).await;
        person.sees("asked").await;
        person.types("[ -t 0 ] && [ -t 1 ] && [ -t 2 ] && echo $TERM, all th''ree\n").await;
        person.sees("xterm-256color, all three").await;
        person.types("sh -c 'trap \"echo to''ld; exit\" WINCH; echo wai''ts; while :; do sleep 0.1; done'\n").await;
        person.sees("waits").await;
        person.says(json!({ "resize": { "cols": 91, "rows": 17 } })).await;
        person.sees("told").await;
        person.types(&sized(17, 91, "resi''zed")).await;
        person.sees("resized").await;
        // It says itself that it runs: a Ctrl-C before that is the shell's.
        person.types("sh -c 'echo slee''ps; exec sleep 300'\n").await;
        person.sees("sleeps").await;
        person.types("\u{3}").await;
        person.types("echo code=$?\n").await;
        person.sees("code=130").await;
        person.types("exit 7\n").await;
        assert_eq!(person.ends().await, ended(Some(7), None));
    }
}

async fn what_has_no_shell_says_so(s: Arc<Site>) {
    let mut person = s.opens(0, s.bare, json!({ "terminal": { "cols": 80, "rows": 24 } })).await;
    assert_eq!(person.ends().await, ended(None, Some("no_shell")));
    let mut person = s.opens(1, s.bare, json!({ "command": ["/nothing"] })).await;
    assert_eq!(person.ends().await, ended(None, Some("not_found")));
}

fn byte(nth: u64) -> u8 {
    (nth.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 56) as u8
}

async fn a_hundred_megabytes_there_and_back(s: Arc<Site>) {
    const ALL: u64 = 100 << 20;
    const PIECE: u64 = 32 << 10;
    let agent = s.server.lock().await.pid();
    let me = std::process::id();
    let (before, agent_before) = (memory(me), memory(agent));
    let person = s.opens(0, s.worker, json!({ "command": ["cat"] })).await;
    assert!(person.first["started"].is_object(), "{}", person.first);
    let (mut to, mut from) = person.ws.split();
    let began = Instant::now();
    let sends = tokio::spawn(async move {
        for piece in 0..ALL / PIECE {
            let content = (piece * PIECE..(piece + 1) * PIECE).map(byte);
            let message: Vec<u8> = std::iter::once(0u8).chain(content).collect();
            to.send(Message::Binary(message.into())).await.unwrap();
        }
        to.send(Message::Text(json!({ "eof": true }).to_string().into())).await.unwrap();
        to
    });
    let hears = tokio::spawn(async move {
        let (mut there, mut last) = (0u64, Value::Null);
        while let Some(message) = timeout(SOON, from.next()).await.expect("nothing comes any more") {
            match message.unwrap() {
                Message::Binary(bytes) => {
                    assert_eq!(bytes[0], 1);
                    for got in &bytes[1..] {
                        assert_eq!(*got, byte(there), "at {there}");
                        there += 1;
                    }
                }
                Message::Text(text) => last = serde_json::from_str(&text).unwrap(),
                _ => {}
            }
        }
        (there, last)
    });
    let (mut most, mut agent_most) = (0, 0);
    while !hears.is_finished() {
        (most, agent_most) = (most.max(memory(me)), agent_most.max(memory(agent)));
        sleep(Duration::from_millis(50)).await;
    }
    let (there, last) = hears.await.unwrap();
    drop(sends.await.unwrap());
    println!(
        "{there} bytes there and back in {:?}; this process {before} KiB before and {most} at most, \
         the agent {agent_before} and {agent_most}",
        began.elapsed()
    );
    assert_eq!((there, last), (ALL, json!({ "ended": ended(Some(0), None) })));
}

async fn nobody_reads(s: Arc<Site>) {
    let agent = s.server.lock().await.pid();
    let me = std::process::id();
    let person = s.opens(1, s.worker, json!({ "command": ["yes", "for nobody"] })).await;
    sleep(Duration::from_secs(2)).await;
    let (early, agent_early) = (memory(me), memory(agent));
    sleep(Duration::from_secs(10)).await;
    println!(
        "a program that writes to nobody: this process {early} KiB after 2 s and {} after 12, the agent {agent_early} and {}",
        memory(me),
        memory(agent)
    );
    drop(person);
    println!("{}", s.until("! ps | grep -q '[f]or nobody'").await);
}

/// Much is on its way to a program that reads nothing, and its client leaves.
async fn whoever_leaves_is_missed_at_once(s: Arc<Site>) {
    let mut person = s.opens(1, s.worker, json!({ "command": ["sleep", "1234"] })).await;
    assert!(person.first["started"].is_object(), "{}", person.first);
    let mut pieces = 0;
    let piece = "x".repeat(32 << 10);
    while timeout(Duration::from_secs(3), person.types(&piece)).await.is_ok() {
        pieces += 1;
        assert!(pieces < 4096, "somebody takes it all");
    }
    println!("{pieces} pieces of 32 KiB were taken for a program that reads nothing");
    drop(person);
    println!("{}", s.until("! ps | grep -q '[s]leep 1234'").await);
}

async fn whoever_leaves_takes_the_shell_along(s: Arc<Site>) {
    let mut person = s.shell(0).await;
    person.types("trap 'echo hung up > /tmp/hup' HUP; echo rea''dy; read -r line\n").await;
    person.sees("ready").await;
    drop(person);
    println!("{}", s.until("grep -q 'hung up' /tmp/hup 2>/dev/null").await);
}

/// Two terminals at each of the two consoles, five times: the stream of a server comes to the wrong one every other time.
async fn the_stream_finds_the_console_that_waits(s: Arc<Site>) {
    let mut took = Vec::new();
    for _ in 0..5 {
        let mut open = Vec::new();
        for console in [0, 1, 1, 0] {
            let person = s.shell(console).await;
            took.push(person.asked.elapsed().as_millis());
            open.push(person);
        }
        for person in &mut open {
            person.types("exit\n").await;
            assert_eq!(person.ends().await, ended(Some(0), None));
        }
    }
    took.sort_unstable();
    println!("twenty shells at two consoles started after {took:?} ms");
}

/// The agent is killed at any moment of ten commands. The console has to say what is true.
async fn a_killed_agent_runs_nothing_twice(s: Arc<Site>) {
    s.prints("rm -f /tmp/ran").await;
    let mut said = Vec::new();
    for nth in 0u64..10 {
        let script = format!("echo {nth} >> /tmp/ran; sleep 1; echo done {nth}");
        let asked = s.asks(s.worker, &json!({ "command": ["sh", "-c", script], "wait_s": 0 })).await;
        asked.assert(StatusCode::CREATED, "");
        sleep(Duration::from_millis(nth * 13)).await;
        {
            let mut server = s.server.lock().await;
            block_in_place(|| server.is_killed());
            server.starts();
        }
        said.push(s.ended(s.worker, asked).await);
    }
    let ran = s.prints("cat /tmp/ran").await;
    for (nth, said) in said.iter().enumerate() {
        let times = ran.lines().filter(|line| *line == nth.to_string()).count();
        println!(
            "{nth}: {} {} {} {}, ran {times} times",
            said["state"], said["exit_code"], said["problem"], said["stdout"]
        );
        match (said["state"].as_str().unwrap(), said["problem"].as_str()) {
            ("ended", None) => assert_eq!((times, &said["exit_code"]), (1, &json!(0)), "{said}"),
            ("failed", Some("not_started")) => assert_eq!(times, 0, "{said}"),
            ("failed", Some("unknown_end")) => assert!(times < 2, "{said}"),
            _ => panic!("{said}"),
        }
    }
}

async fn a_terminal_ends_with_its_container(s: Arc<Site>) {
    let mut person = s.shell(1).await;
    person.types("echo rea''dy\n").await;
    person.sees("ready").await;
    let (last, ()) = tokio::join!(
        async {
            loop {
                match timeout(Duration::from_secs(180), person.ws.next()).await.expect("it stays open") {
                    Some(Ok(Message::Text(text))) => break serde_json::from_str::<Value>(&text).unwrap(),
                    Some(Ok(Message::Close(_)) | Err(_)) | None => panic!("no last word"),
                    Some(Ok(_)) => {}
                }
            }
        },
        s.deploys()
    );
    assert_eq!(last["ended"], ended(None, Some("container_ended")));
    assert_eq!(s.prints("echo the new one").await, "the new one\n");
}

async fn a_shell_waits_through_ten_quiet_minutes(s: Arc<Site>) {
    let mut open = [s.shell(0).await, s.shell(1).await];
    let until = tokio::time::Instant::now() + Duration::from_secs(10 * 60 + 20);
    for person in &mut open {
        person.types("echo rea''dy\n").await;
        person.sees("ready").await;
    }
    let [one, other] = &mut open;
    tokio::join!(one.waits(until), other.waits(until));
    for person in &mut open {
        person.types("echo aw''ake; exit 5\n").await;
        person.sees("awake").await;
        assert_eq!(person.ends().await, ended(Some(5), None));
    }
}

impl Person {
    /// Nothing but what keeps the connection open and the prompt comes until then.
    async fn waits(&mut self, until: tokio::time::Instant) {
        while let Ok(message) = tokio::time::timeout_at(until, self.ws.next()).await {
            match message {
                Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Binary(_))) => {}
                other => panic!("{other:?}"),
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root, a containerd of its own and the agent's program"]
async fn commands_and_terminals_with_a_real_agent() {
    let s = Site::start().await;
    let mut failed = Vec::new();
    macro_rules! tries {
        ($($what:ident),* $(,)?) => {$(
            println!("== {}", stringify!($what));
            let began = Instant::now();
            // A task of its own: what fails there does not keep the rest from being tried.
            match tokio::spawn($what(Arc::clone(&s))).await {
                Ok(()) => println!("ok after {:?}", began.elapsed()),
                Err(why) => {
                    println!("FAILED after {:?}: {why}", began.elapsed());
                    failed.push(stringify!($what));
                }
            }
        )*};
    }
    tries!(
        commands_say_how_they_ended,
        a_shell_follows_its_window,
        what_has_no_shell_says_so,
        a_hundred_megabytes_there_and_back,
        nobody_reads,
        whoever_leaves_is_missed_at_once,
        whoever_leaves_takes_the_shell_along,
        the_stream_finds_the_console_that_waits,
        how_long_they_take,
        a_killed_agent_runs_nothing_twice,
        a_terminal_ends_with_its_container,
        a_shell_waits_through_ten_quiet_minutes,
    );
    let mut server = s.server.lock().await;
    let log = server.log();
    println!(
        "== the agent's warnings\n{}",
        log.lines().filter(|l| l.contains("WARN") || l.contains("ERROR")).collect::<Vec<_>>().join("\n")
    );
    if !failed.is_empty() {
        let last: Vec<&str> = log.lines().rev().take(150).collect();
        println!("== the end of the agent's log\n{}", last.into_iter().rev().collect::<Vec<_>>().join("\n"));
    }
    block_in_place(|| server.is_killed());
    assert!(failed.is_empty(), "{failed:?}");
}
