//! What the bodies of requests take of the server's memory while they arrive, on every path that takes one from
//! somebody who is not signed in. The clients send in pieces, each once the server has read the one before. And what
//! large answers take until their clients have taken them.
//!
//! The server runs in a process of its own (this binary again, [`served`]), as `main` runs it: both listeners with
//! `server::serve`. That process's memory is the measure, not our own counts; what the clients hold here is not in
//! it. Each phase has a new process, so that nothing freed earlier is used again uncounted.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)]

mod common;

use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::Duration;

use common::{ORIGIN_OK, TestApp};
use http::StatusCode;
use oxarium_backend::http::answers::{BYTES_MAX, PERSON_MAX};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;

/// The server's allocator (`main.rs`): what it keeps for itself counts too.
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// What the server's unit may use (`MemoryMax`), and what the process has of it in normal use.
const UNIT_KIB: u64 = 304 << 10;
const NORMAL_KIB: u64 = 20 << 10;
/// What one request may take whose body is 64 KiB: its body, twice while it grows, and its connection's buffers.
const ONE_KIB: u64 = 1 << 10;
/// What as many requests as the server takes may use that have brought a byte of their body: 64 KiB less for each than
/// if the length they name were memory in use.
const UNNAMED_KIB: u64 = 80 << 10;
/// Requests sent at once: more than the server takes.
const MANY: usize = 1_200;
/// Large answers asked for at once: together more than the unit has.
const ANSWERS: usize = 80;
/// People who may ask for them.
const PEOPLE: usize = 12;
/// With a line this long a head is about as large as the HTTP router lets through.
const FILL: usize = 31 << 10;
/// Set for the server's process.
const SERVED: &str = "OXARIUM_TEST_SERVED";
/// What [`SERVED`] says when the server has no GitHub App, and when there is a long answer to ask for beside it.
const NO_APP: &str = "no app";
const LONG: &str = "a long answer";
/// Stands before what that process says to the test; the harness writes lines of its own.
const SAYS: &str = "server: ";
const SIGN_IN_HOST: &str = "kopi.auth.example.test";

/// A path, and what a stranger's request to it says.
#[derive(Clone, Copy)]
struct To {
    name: &'static str,
    path: &'static str,
    host: &'static str,
    headers: &'static str,
    /// The longest body it takes.
    longest: usize,
    /// Whether the server has a GitHub App.
    app: bool,
    /// Whether it can answer only once it has read the body.
    reads: bool,
}

impl To {
    /// The head of the request of a client with address `n`, as the HTTP router passes it on, with a line of `fill`
    /// bytes that nobody asked for.
    fn head(&self, n: usize, length: usize, fill: usize) -> String {
        let Self { path, host, headers, .. } = self;
        let fill = if fill > 0 { format!("x-fill: {}\r\n", "f".repeat(fill)) } else { String::new() };
        format!(
            "POST {path} HTTP/1.1\r\nhost: {host}\r\nx-forwarded-for: 198.51.{}.{}\r\n{headers}{fill}content-length: {length}\r\n\r\n",
            n / 250,
            1 + n % 250
        )
    }
}

const LOGIN: To = To {
    name: "sign-in to the console",
    path: "/v1/auth/login",
    host: "localhost:5180",
    headers: "origin: http://localhost:5180\r\ncontent-type: application/json\r\n",
    longest: 64 << 10,
    app: false,
    reads: true,
};
const GITHUB: To = To {
    name: "GitHub's notices, without an app",
    path: "/webhooks/github",
    host: "localhost:5180",
    headers: "content-type: application/json\r\nx-github-event: push\r\nx-github-delivery: 1\r\n\
              x-hub-signature-256: sha256=0000000000000000000000000000000000000000000000000000000000000000\r\n",
    longest: 1 << 20,
    app: false,
    reads: false,
};
const GITHUB_APP: To = To { name: "GitHub's notices, with an app", app: true, reads: true, ..GITHUB };
const TELEGRAM: To = To {
    name: "Telegram's notices",
    path: "/webhooks/telegram",
    host: "localhost:5180",
    headers: "content-type: application/json\r\nx-telegram-bot-api-secret-token: not-the-secret_1-01234\r\n",
    longest: 64 << 10,
    app: false,
    reads: false,
};
const CONFIRM: To = To {
    name: "the button of an alert's address",
    path: "/alerts/confirm",
    host: "localhost:5180",
    headers: "content-type: application/x-www-form-urlencoded\r\n",
    longest: 64 << 10,
    app: false,
    reads: true,
};
const SIGN_IN: To = To {
    name: "a project's sign-in page",
    path: "/signin/password",
    host: SIGN_IN_HOST,
    headers: "origin: https://kopi.auth.example.test\r\ncontent-type: application/x-www-form-urlencoded\r\n",
    longest: 64 << 10,
    app: false,
    reads: true,
};
const PATHS: [To; 6] = [LOGIN, GITHUB, GITHUB_APP, TELEGRAM, CONFIRM, SIGN_IN];

// ----------------------------------------------------------------------------------------------- the server's process

/// Serves until the test is gone.
async fn served() {
    oxarium_backend::server::raise_open_files_limit();
    let served = std::env::var(SERVED).unwrap();
    let more = |env: &mut HashMap<String, String>| {
        for (name, value) in [
            ("TELEGRAM_BOT_TOKEN", "1:test"),
            ("TELEGRAM_BOT_USERNAME", "oxa_test_bot"),
            ("TELEGRAM_WEBHOOK_SECRET", "hook-secret_1-0123456789"),
            // The router in front says each client's address.
            ("TRUSTED_PROXIES", "127.0.0.1/32"),
        ] {
            env.insert(name.to_owned(), value.to_owned());
        }
        // As the server hashes: 7 MiB, 5 passes, one for each core up to 4.
        let cores = std::thread::available_parallelism().unwrap().get().min(4);
        env.insert("TEST_ARGON2".to_owned(), format!("7168,5,{cores}"));
    };
    // For the long answers, with a database of the workspace's own people: a sign-up gets as far as its hashes.
    let (stack, alone);
    let (app, owner) = if served == LONG {
        stack = common::stack::Stack::start_with(more).await;
        (&stack.app, &stack.owner)
    } else {
        let app = TestApp::spawn_with(|env| {
            for (name, value) in [
                ("POSTGRES_IMAGE", "registry.example/postgres:18"),
                ("ROUTER_IMAGE", "registry.example/oxarium-router:0.3.0"),
                ("BACKUP_S3_ENDPOINT", "http://127.0.0.1:9"),
                ("BACKUP_S3_BUCKET", "backups"),
                ("BACKUP_S3_ACCESS_KEY_ID", "test-access-key"),
                ("BACKUP_S3_SECRET_ACCESS_KEY", "test-secret-key-0123456789"),
                ("APPS_DOMAIN", "apps.example.test"),
                ("HTTP_ROUTER_IMAGE", "registry.example/http-router:1"),
                ("AUTH_DOMAIN", "auth.example.test"),
                ("MAIL_SMTP_URL", "smtp://mail.example.test:1025?tls=none"),
                ("MAIL_FROM", "Oxarium <login@example.test>"),
            ] {
                env.insert(name.to_owned(), value.to_owned());
            }
            more(env);
        })
        .await;
        let owner = app.setup_owner().await;
        alone = (app, owner);
        (&alone.0, &alone.1)
    };
    let settings = format!("/v1/workspaces/{}/auth", owner.workspace_id);
    let on = json!({ "enabled": true, "slug": "kopi", "methods": { "password": true, "email_code": true } });
    let on = app.put(&settings, &owner.auth, on).await;
    assert_eq!(on.status, StatusCode::OK, "{}", on.text);
    if served != NO_APP {
        let app_record = json!({
            "app_id": 1, "slug": "test", "html_url": "https://github.example/apps/test", "private_key": "",
            "webhook_secret": "test", "client_id": null, "client_secret": null, "registered_at": "2026-12-25T00:00:00Z"
        });
        let aad = oxarium_backend::crypto::Aad::InstanceSecret { name: "github-app" };
        let sealed = app.state.keyring.seal(app_record.to_string().as_bytes(), aad).unwrap();
        oxarium_backend::repo::github::put_secret(&app.db, "github-app", &sealed).await.unwrap();
    }
    let mut addrs = Vec::new();
    for router in [app.router.clone(), oxarium_backend::enduser::runtime::router(app.state.clone())] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        addrs.push(listener.local_addr().unwrap().to_string());
        tokio::spawn(oxarium_backend::server::serve(listener, router, std::future::pending()));
    }
    if served == LONG {
        // 4 MiB, as the longest answer of the SQL console: the list of an environment's variables.
        let (project, environment) = app.create_project(&owner.auth, owner.workspace_id, "shop").await;
        let open =
            json!({ "redirect_uris": ["http://localhost:3000/auth/callback"], "api_auth": { "confirm_email": false } });
        let open = app.patch(&format!("/v1/projects/{project}/auth"), &owner.auth, open).await;
        assert_eq!(open.status, StatusCode::OK, "{}", open.text);
        let key = open.body["oidc"]["client_id"].as_str().unwrap();
        sqlx::query(
            "INSERT INTO variables (environment_id, key, value_key_id, value_sealed, updated_by_type, updated_by_name) \
             SELECT $1, 'LONG_' || g, 'k1', '\\x00', 'system', repeat('x', 65536) FROM generate_series(1, 64) g",
        )
        .bind(environment)
        .execute(&app.db)
        .await
        .unwrap();
        addrs.push(key.to_owned());
        addrs.push(format!("/v1/environments/{environment}/variables"));
        let mut people = vec![owner.auth.clone()];
        for n in 1..PEOPLE {
            let email = format!("{n}@example.com");
            people.push(app.add_member(&owner.auth, owner.workspace_id, &email, "developer").await.auth);
        }
        for person in people {
            let common::Auth::Cookie(session) = person else { panic!("no session") };
            addrs.push(session);
        }
    }
    println!("{SAYS}{}", addrs.join(" "));
    // Until the test has gone.
    tokio::task::spawn_blocking(|| std::io::stdin().lines().count()).await.unwrap();
}

/// The unit of a server's process: a control group with the limit in `UNIT_MAX`, under the one in `UNITS`.
struct Unit(std::path::PathBuf);

impl Unit {
    fn new() -> Self {
        static NUMBER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let number = NUMBER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::path::PathBuf::from(std::env::var("UNITS").unwrap()).join(number.to_string());
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("memory.max"), std::env::var("UNIT_MAX").unwrap()).unwrap();
        std::fs::write(dir.join("memory.swap.max"), "0").unwrap();
        Self(dir)
    }

    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.0.join(name)).unwrap()
    }

    /// KiB that cannot be taken back from it: the process's own memory, its sockets' and the rest of the kernel's.
    fn kib(&self) -> [u64; 3] {
        let stat = self.read("memory.stat");
        ["anon ", "sock ", "kernel "]
            .map(|name| stat.lines().find_map(|line| line.strip_prefix(name)).unwrap().parse::<u64>().unwrap() / 1024)
    }

    fn says(&self) -> String {
        let peak = self.read("memory.peak").trim().parse::<u64>().unwrap() >> 10;
        let events = self.read("memory.events").replace('\n', ", ");
        format!("with pages of files {:.1} MiB at most, {events}", peak as f64 / 1024.0)
    }
}

/// The server in its process.
struct Server {
    unit: Unit,
    process: Child,
    api: SocketAddr,
    sign_in: SocketAddr,
    /// The publishable key of a project whose sign-up is open.
    key: Option<String>,
    /// The address of the long answer, and a session of each person who may ask for it.
    long: Option<(String, Vec<String>)>,
}

impl Server {
    async fn start(app: bool) -> Self {
        Self::start_with(if app { "app" } else { NO_APP }).await
    }

    async fn start_with(served: &'static str) -> Self {
        tokio::task::spawn_blocking(move || {
            let unit = Unit::new();
            let mut process = Command::new("sh")
                .args(["-c", "echo $$ > \"$0/cgroup.procs\" && exec \"$@\""])
                .arg(&unit.0)
                .args(["taskset", "--cpu-list", &std::env::var("UNIT_CORES").unwrap()])
                .arg(std::env::current_exe().unwrap())
                .args(["--exact", "a_body_takes_its_own_length", "--nocapture"])
                .env(SERVED, served)
                // As its unit and its image have it.
                .env("MIMALLOC_PURGE_DELAY", "0")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut says = BufReader::new(process.stdout.take().unwrap());
            let line = next_line(&mut says);
            std::thread::spawn(move || says.lines().count());
            let mut said = line.split(' ').map(str::to_owned);
            let [api, sign_in] = [said.next(), said.next()].map(|addr| addr.unwrap().parse().unwrap());
            let key = said.next();
            Self { unit, process, api, sign_in, key, long: said.next().map(|path| (path, said.collect())) }
        })
        .await
        .unwrap()
    }

    fn addr(&self, to: &To) -> SocketAddr {
        if to.host == SIGN_IN_HOST { self.sign_in } else { self.api }
    }

    fn ports(&self) -> [u16; 2] {
        [self.api.port(), self.sign_in.port()]
    }

    /// The process's own memory now (without the pages of its files).
    fn kib(&self) -> u64 {
        let status = std::fs::read_to_string(format!("/proc/{}/status", self.process.id())).unwrap();
        let line = status.lines().find(|l| l.starts_with("RssAnon:"));
        let line = line.unwrap_or_else(|| panic!("the server is gone: {}", self.unit.says()));
        line.split_whitespace().nth(1).unwrap().parse().unwrap()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// The process's next line for the test.
fn next_line(says: &mut BufReader<ChildStdout>) -> String {
    loop {
        let mut line = String::new();
        assert!(says.read_line(&mut line).unwrap() > 0, "the server's process has ended");
        if let Some((_, said)) = line.trim_end().split_once(SAYS) {
            return said.to_owned();
        }
    }
}

// ----------------------------------------------------------------------------------------------------------- clients

/// Bytes in the kernel's queues of all connections to `ports`, from its own list: what waits at the server's ends to
/// be sent and to be read, and at the clients' ends.
fn queued(ports: &[u16]) -> [u64; 4] {
    let list = std::fs::read_to_string("/proc/net/tcp").unwrap();
    let mut sums = [0; 4];
    for line in list.lines().skip(1) {
        let fields: Vec<_> = line.split_whitespace().take(5).collect();
        let [_, local, remote, _, queues] = fields[..] else { continue };
        let of_server = |addr: &str| {
            let port = addr.rsplit_once(':').and_then(|(_, p)| u16::from_str_radix(p, 16).ok());
            port.is_some_and(|p| ports.contains(&p))
        };
        let end = if of_server(local) {
            0
        } else if of_server(remote) {
            2
        } else {
            continue;
        };
        let (send, read) = queues.split_once(':').unwrap();
        sums[end] += u64::from_str_radix(send, 16).unwrap();
        sums[end + 1] += u64::from_str_radix(read, 16).unwrap();
    }
    sums
}

/// Until the server has read all that was sent to it.
async fn read_by(server: &Server, at_most: Duration) {
    let by = Instant::now() + at_most;
    while queued(&server.ports())[1] > 0 && Instant::now() < by {
        tokio::task::yield_now().await;
    }
}

/// What the kernel holds for all TCP connections of the machine, the clients' ends too: the unit pays for the
/// server's ends of them beside the process.
fn sockets_kib() -> u64 {
    let stat = std::fs::read_to_string("/proc/net/sockstat").unwrap();
    let tcp = stat.lines().find(|l| l.starts_with("TCP:")).unwrap();
    let pages: u64 = tcp.split_whitespace().skip_while(|w| *w != "mem").nth(1).unwrap().parse().unwrap();
    pages * 4
}

/// What a phase showed.
#[derive(Default)]
struct Took {
    /// KiB over what the process had before it, at the most.
    most: u64,
    /// KiB of the whole unit at the most ([`Unit::kib`]).
    unit: [u64; 3],
    /// KiB of the machine's TCP connections at the most, and what was in their queues then ([`queued`]).
    sockets: u64,
    queued: [u64; 4],
    /// Requests whose body was still being taken at the end.
    held: usize,
    answered: BTreeMap<u16, usize>,
}

impl Took {
    fn look(&mut self, server: &Server, before: u64) {
        self.most = self.most.max(server.kib().saturating_sub(before));
        let unit = server.unit.kib();
        if unit.iter().sum::<u64>() > self.unit.iter().sum::<u64>() {
            self.unit = unit;
        }
        let sockets = sockets_kib();
        if sockets > self.sockets + 1_024 {
            (self.sockets, self.queued) = (sockets, queued(&server.ports()));
        }
    }
}

/// `many` requests at once to each of `to`: `pieces` pieces of a byte, one after the other, then the rest of the
/// longest body but its last byte; `fill` as [`To::head`] has it. Ends early once the process has more than its unit.
async fn send(server: &Server, to: &[To], many: usize, pieces: usize, rest: bool, fill: usize) -> Took {
    send_each(server, &to.iter().map(|to| (*to, many)).collect::<Vec<_>>(), pieces, rest, fill).await
}

/// [`send`] with a number of requests for each path.
async fn send_each(server: &Server, to: &[(To, usize)], pieces: usize, rest: bool, fill: usize) -> Took {
    let (before, mut took) = (server.kib(), Took::default());
    let mut clients = put(server, to, (pieces, Duration::from_secs(10)), rest, fill, before, &mut took).await;
    count(&mut clients, &mut took).await;
    took
}

/// Sends as [`send_each`] says, and waits at most so long after each piece until the server has read it; the clients.
async fn put(
    server: &Server,
    to: &[(To, usize)],
    (pieces, read): (usize, Duration),
    rest: bool,
    fill: usize,
    before: u64,
    took: &mut Took,
) -> Vec<TcpStream> {
    let mut clients = Vec::new();
    for (to, many) in to {
        for n in 0..*many {
            let mut client = TcpStream::connect(server.addr(to)).await.unwrap();
            client.set_nodelay(true).unwrap();
            client.write_all(to.head(n, to.longest, fill).as_bytes()).await.unwrap();
            clients.push((to, client));
        }
    }
    read_by(server, read).await;
    took.look(server, before);
    for _ in 0..pieces {
        for (_, client) in &mut clients {
            // One that was refused has its answer, and its connection may be closed.
            let _ = client.write_all(b" ").await;
        }
        read_by(server, read).await;
        took.look(server, before);
    }
    if rest {
        for (to, client) in &mut clients {
            let left = vec![b' '; to.longest - pieces - 1];
            let _ = tokio::time::timeout(Duration::from_millis(200), client.write_all(&left)).await;
            took.look(server, before);
        }
        look_for(server, before, took, Duration::from_secs(1)).await;
    }
    clients.into_iter().map(|(_, client)| client).collect()
}

/// Looks at the server for so long.
async fn look_for(server: &Server, before: u64, took: &mut Took, long: Duration) {
    let by = Instant::now() + long;
    while Instant::now() < by {
        tokio::time::sleep(Duration::from_millis(10)).await;
        took.look(server, before);
    }
}

/// How many of these requests are still held, and what the others were answered.
async fn count(clients: &mut [TcpStream], took: &mut Took) {
    for client in clients {
        let mut answer = [0u8; 12];
        match tokio::time::timeout(Duration::from_millis(1), client.read_exact(&mut answer)).await {
            Ok(Ok(_)) => {
                let status = std::str::from_utf8(&answer[9..]).unwrap().parse().unwrap();
                *took.answered.entry(status).or_insert(0) += 1;
            }
            Ok(Err(_)) => *took.answered.entry(0).or_insert(0) += 1,
            Err(_) => took.held += 1,
        }
    }
}

/// The head of a request with this body from the person with this number.
fn long_head(server: &Server, person: usize, n: usize, body: &[u8]) -> String {
    let (path, sessions) = server.long.as_ref().unwrap();
    format!(
        "POST {} HTTP/1.1\r\nhost: {}\r\nx-forwarded-for: 198.51.200.{n}\r\n{}cookie: sid={}\r\ncontent-length: {}\r\n\r\n",
        path.replace("variables", "deployments"),
        LOGIN.host,
        LOGIN.headers,
        sessions[person % sessions.len()],
        body.len()
    )
}

/// The longest body of a deployment, a text with an escape: it is written twice while it is parsed.
fn long_body() -> Vec<u8> {
    let start = br#"{"source":{"seed":"\n"#;
    let mut body = vec![b'a'; 6 << 20];
    body[..start.len()].copy_from_slice(start);
    body[(6 << 20) - 3..].copy_from_slice(br#""}}"#);
    body
}

/// `many` requests with a long body at once, each with as much of it sent as is taken in a moment, but its last byte.
async fn send_long(server: &Server, many: usize) -> Vec<TcpStream> {
    let body = long_body();
    let body = body.as_slice();
    let one = |n: usize| async move {
        let mut client = TcpStream::connect(server.api).await.unwrap();
        client.write_all(long_head(server, n, 1 + n, body).as_bytes()).await.unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(1), client.write_all(&body[..body.len() - 1])).await;
        client
    };
    futures_util::future::join_all((0..many).map(one)).await
}

/// How many of these requests have an answer already.
async fn answered(clients: &mut [TcpStream]) -> usize {
    let mut answered = 0;
    for client in clients {
        answered += usize::from(tokio::time::timeout(Duration::from_millis(1), client.peek(&mut [0; 1])).await.is_ok());
    }
    answered
}

/// Requests that come whole, some at once all the time; and how many of them were answered as they should be.
struct Loop(Vec<tokio::task::JoinHandle<()>>, std::sync::Arc<std::sync::atomic::AtomicUsize>);

impl Loop {
    /// Long deployments of [`PEOPLE`] people who are signed in, refused once they were read.
    fn deployments(server: &Server, at_once: usize) -> Self {
        let made = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let body = std::sync::Arc::new(long_body());
        let addr = server.api;
        let one = |task: usize| {
            let (made, body, head) = (made.clone(), body.clone(), long_head(server, task, 1 + task, &body));
            tokio::spawn(async move {
                loop {
                    let mut client = TcpStream::connect(addr).await.unwrap();
                    let mut answer = [0u8; 12];
                    let sent = async {
                        client.write_all(head.as_bytes()).await?;
                        client.write_all(&body).await?;
                        client.read_exact(&mut answer).await
                    };
                    let sent = sent.await;
                    if sent.is_ok() && &answer[9..] != b"503" {
                        made.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    } else {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                }
            })
        };
        Self((0..at_once).map(one).collect(), made)
    }

    /// Sign-ins with a wrong password, each of an address and a name of its own: answered after a hash.
    fn sign_ins(server: &Server, at_once: usize) -> Self {
        let made = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let addr = server.api;
        let one = |task: usize| {
            let made = made.clone();
            tokio::spawn(async move {
                for turn in 0.. {
                    let n = 2_000 + (turn * at_once + task) % 60_000;
                    let body = format!("{{\"email\":\"{n}@example.com\",\"password\":\"not this one\"}}");
                    let mut client = TcpStream::connect(addr).await.unwrap();
                    client.write_all(LOGIN.head(n, body.len(), 0).as_bytes()).await.unwrap();
                    client.write_all(body.as_bytes()).await.unwrap();
                    let mut answer = [0u8; 12];
                    if client.read_exact(&mut answer).await.is_ok() && &answer[9..] == b"401" {
                        made.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    } else {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                }
            })
        };
        Self((0..at_once).map(one).collect(), made)
    }

    fn made(&self) -> usize {
        self.1.load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// So many objects, up to a hundred in each other: no other JSON takes as much memory for its length once it is parsed.
fn nested(objects: usize) -> String {
    let nest = |many: usize| format!("{}0{},", "{\"\":".repeat(many), "}".repeat(many));
    format!("[{}{}0]", nest(100).repeat(objects / 100), nest(objects % 100))
}

impl Loop {
    /// Sign-ups at a project's address, each of an address and a person of its own, with so many small objects as free
    /// data ([`nested`], kept until the hashes are made), and with a line of so many bytes in the head that nobody asked
    /// for.
    fn sign_ups(server: &Server, (at_once, objects, fill): (usize, usize, usize)) -> Self {
        let made = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let addr = server.sign_in;
        let key = server.key.clone().unwrap_or_default();
        let data = std::sync::Arc::new(nested(objects));
        let one = |task: usize| {
            let (made, key, data) = (made.clone(), key.clone(), data.clone());
            tokio::spawn(async move {
                for turn in 0.. {
                    let n = 100_000 + turn * at_once + task;
                    let body = format!(
                        "{{\"email\":\"{n}@example.com\",\"password\":\"a long and unusual pass\",\"data\":{{\"x\":{data}}}}}"
                    );
                    let head = format!(
                        "POST /auth/v1/signup HTTP/1.1\r\nhost: {}\r\nx-forwarded-for: 10.{}.{}.{}\r\napikey: {key}\r\n\
                         x-fill: {}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n",
                        common::stack::api_host(&key),
                        n / 62_500,
                        n / 250 % 250,
                        1 + n % 250,
                        "f".repeat(fill),
                        body.len()
                    );
                    let mut client = TcpStream::connect(addr).await.unwrap();
                    let mut answer = [0u8; 12];
                    let sent = async {
                        client.write_all(head.as_bytes()).await?;
                        client.write_all(body.as_bytes()).await?;
                        client.read_exact(&mut answer).await
                    };
                    let sent = sent.await;
                    if sent.is_ok() && &answer[9..] == b"200" {
                        made.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    } else {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                }
            })
        };
        Self((0..at_once).map(one).collect(), made)
    }
}

impl Drop for Loop {
    fn drop(&mut self) {
        self.0.iter().for_each(tokio::task::JoinHandle::abort);
    }
}

/// The status of a whole request to `to`.
async fn asked(server: &Server, to: &To) -> u16 {
    let mut client = TcpStream::connect(server.addr(to)).await.unwrap();
    client.write_all(to.head(0, 2, 0).as_bytes()).await.unwrap();
    client.write_all(b"{}").await.unwrap();
    let mut answer = [0u8; 12];
    client.read_exact(&mut answer).await.unwrap();
    std::str::from_utf8(&answer[9..]).unwrap().parse().unwrap()
}

/// A request for the long answer from the person with this number, at the address `n`.
async fn ask_long(server: &Server, person: usize, n: usize, small: bool) -> TcpStream {
    let (path, sessions) = server.long.as_ref().unwrap();
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    if small {
        socket.set_recv_buffer_size(4_096).unwrap();
    }
    let mut client = socket.connect(server.api).await.unwrap();
    let head = format!(
        "GET {path} HTTP/1.1\r\nhost: {}\r\nx-forwarded-for: 198.51.100.{n}\r\ncookie: sid={}\r\n\r\n",
        LOGIN.host, sessions[person]
    );
    client.write_all(head.as_bytes()).await.unwrap();
    client
}

/// The status of an answer and, when it is read to its end, how long its body is.
async fn answer(client: &mut TcpStream, to_its_end: bool) -> (u16, usize) {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(client.read_u8().await.unwrap());
    }
    let head = String::from_utf8(head).unwrap().to_ascii_lowercase();
    let length = head.lines().find_map(|l| l.strip_prefix("content-length: ")).map_or(0, |n| n.parse().unwrap());
    if to_its_end {
        let mut body = vec![0; length];
        client.read_exact(&mut body).await.unwrap();
        assert!(body.starts_with(b"{") && body.ends_with(b"}"));
    }
    (head[9..12].parse().unwrap(), length)
}

/// [`ANSWERS`] clients of the first `people` people, each at an address of its own, that ask for the long answer at once
/// and take no more of it than its head: what the process and the kernel at the server's ends had for them, and the
/// clients.
async fn leave(server: &Server, people: usize) -> (Took, Vec<TcpStream>) {
    let before = server.kib();
    let mut took = Took::default();
    let mut clients = Vec::new();
    for n in 0..ANSWERS {
        clients.push(ask_long(server, n % people, 1 + n, true).await);
    }
    let by = Instant::now() + Duration::from_secs(60);
    for client in &mut clients {
        // The head of each answer comes once it is made.
        while tokio::time::timeout(Duration::from_millis(20), client.peek(&mut [0; 12])).await.is_err() {
            took.look(server, before);
            assert!(Instant::now() < by, "no answer");
        }
        took.look(server, before);
        let (status, _) = answer(client, false).await;
        *took.answered.entry(status).or_insert(0) += 1;
    }
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        took.look(server, before);
        took.most = took.most.max(server.kib().saturating_sub(before) + queued(&server.ports())[0] / 1024);
    }
    (took, clients)
}

/// One test, its phases in turn: the server's process runs it too.
#[tokio::test(flavor = "multi_thread")]
async fn a_body_takes_its_own_length() {
    if std::env::var_os(SERVED).is_some() {
        return served().await;
    }
    oxarium_backend::server::raise_open_files_limit();
    assert!(LOGIN.headers.contains(ORIGIN_OK));
    let mut wrong = Vec::new();
    let mut say = |phase: String, took: &Took, limit: u64| {
        let fine = took.most <= limit;
        println!(
            "{phase}: {:.1} MiB, at most {:.0} (sockets {:.1}, queued {:?} KiB); {} bodies held, answers {:?}{}",
            took.most as f64 / 1024.0,
            limit as f64 / 1024.0,
            took.sockets as f64 / 1024.0,
            took.queued.map(|bytes| bytes / 1024),
            took.held,
            took.answered,
            if fine { "" } else { " - TOO MUCH" }
        );
        if !fine {
            wrong.push(phase);
        }
    };
    let whole = |server: &Server, took: &Took| {
        let [anon, sock, kernel] = took.unit.map(|kib| kib as f64 / 1024.0);
        let sum = anon + sock + kernel;
        println!(
            "unit: {sum:.1} MiB at most (its own {anon:.1}, sockets {sock:.1}, kernel {kernel:.1}); {}",
            server.unit.says()
        );
    };
    {
        // What the process has without anything to do, and the first requests' share.
        let server = Server::start_with(LONG).await;
        send(&server, &[LOGIN, GITHUB_APP, SIGN_IN], 1, 1, false, 0).await;
        println!("quiet: {:?} KiB of its own, sockets, kernel", server.unit.kib());
    }
    let server = Server::start(true).await;
    let took = send(&server, &[LOGIN, GITHUB_APP, SIGN_IN], MANY, 16, true, FILL).await;
    let all = format!("{MANY} requests each to the console, a notice and a sign-in page, with the largest heads");
    say(all, &took, UNIT_KIB - NORMAL_KIB);
    whole(&server, &took);
    // Their clients are gone: others are served.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let after = [asked(&server, &LOGIN).await, asked(&server, &GITHUB_APP).await, asked(&server, &SIGN_IN).await];
    println!("afterwards: {} MiB, answers {after:?}", server.kib() / 1024);
    assert!(after.iter().all(|status| (200..500).contains(status)), "{after:?}");
    for (people, most) in [(1, PERSON_MAX), (PEOPLE, BYTES_MAX)] {
        let server = Server::start_with(LONG).await;
        let (took, clients) = leave(&server, people).await;
        say(format!("{ANSWERS} answers of 4 MiB that {people} people do not take"), &took, UNIT_KIB - NORMAL_KIB);
        whole(&server, &took);
        // Who got none may ask again.
        assert!(took.answered.keys().all(|status| [200, 503].contains(status)), "{:?}", took.answered);
        assert!(took.answered[&200] * (4 << 20) <= most, "{:?}", took.answered);
        if people == 1 {
            // Another person notices nothing.
            let other = answer(&mut ask_long(&server, 1, 200, false).await, true).await;
            assert!(other.0 == 200 && other.1 > 4 << 20, "{other:?}");
        }
        // Once the clients are gone, so are their answers.
        drop(clients);
        tokio::time::sleep(Duration::from_secs(1)).await;
        for _ in 0..20 {
            let next = answer(&mut ask_long(&server, 0, 1, false).await, true).await;
            assert!(next.0 == 200 && next.1 > 4 << 20, "{next:?}");
        }
        println!("afterwards: {} MiB", server.kib() / 1024);
    }
    // All of it at the same time, in the order in which it takes the most: first what is held, by people who are signed in
    // (answers that they do not take, long bodies on their way, such that wait for their room) and by strangers; then what
    // comes and goes beside it (sign-ins that are hashed, long bodies that are parsed). For these some places are left. In
    // the last two the strangers' room is taken by sign-ups whose free data grows when it is parsed: the largest that a
    // project takes, and many small ones.
    let small = std::env::var("SMALL_OBJECTS").unwrap().parse::<usize>().unwrap();
    for (name, answers, coming, waiting, deployments, sign_ins, sign_ups) in [
        ("answers", true, 0, 0, 0, 0, (0, 0, 0)),
        ("answers, waiting bodies, hashes", true, 0, 128, 0, 16, (0, 0, 0)),
        ("bodies on their way, waiting bodies, hashes", false, 7, 128, 0, 16, (0, 0, 0)),
        ("bodies that are parsed, hashes", false, 0, 0, 24, 16, (0, 0, 0)),
        ("answers, waiting bodies, large sign-ups", true, 0, 128, 0, 0, (400, 3_200, FILL)),
        ("answers, waiting bodies, small sign-ups", true, 0, 128, 0, 0, (1_000, small, 0)),
    ] {
        let server = Server::start_with(LONG).await;
        let (before, mut took) = (server.kib(), Took::default());
        let (left, clients) = if answers { leave(&server, PEOPLE).await } else { Default::default() };
        took.look(&server, before);
        let after_answers = server.unit.kib();
        let joined = Loop::sign_ups(&server, sign_ups);
        if sign_ups.0 > 0 {
            look_for(&server, before, &mut took, Duration::from_secs(3)).await;
        }
        let after_sign_ups = (took.unit, joined.made());
        let alone = sign_ins + deployments + waiting + sign_ups.0 == 0;
        let console = if alone { MANY } else { 420 };
        let requests = [(LOGIN, console), (GITHUB_APP, console), (SIGN_IN, MANY)];
        let read = Duration::from_millis(if alone { 10_000 } else { 200 });
        let mut strangers = put(&server, &requests, (4, read), true, FILL, before, &mut took).await;
        let after_strangers = server.unit.kib();
        let coming = send_long(&server, coming).await;
        let mut waits = send_long(&server, waiting).await;
        took.look(&server, before);
        let after_waiting = server.unit.kib();
        let hashed = Loop::sign_ins(&server, sign_ins);
        let deployed = Loop::deployments(&server, deployments);
        look_for(&server, before, &mut took, Duration::from_secs(4)).await;
        let ended = answered(&mut waits).await;
        count(&mut strangers, &mut took).await;
        say(format!("everything: {name}"), &took, UNIT_KIB - NORMAL_KIB);
        println!(
            "{} answers of 4 MiB; KiB of its own, sockets, kernel: {after_answers:?} with them, {after_sign_ups:?} at most with \
             the first sign-ups, {after_strangers:?} with the strangers, {after_waiting:?} with those that wait, {:?} at the \
             end; {} sign-ins, {} deployments, {} sign-ups, {ended} that waited are answered",
            left.answered.get(&200).copied().unwrap_or(0),
            server.unit.kib(),
            hashed.made(),
            deployed.made(),
            joined.made(),
        );
        assert!(sign_ups.0 == 0 || joined.made() > 0, "no sign-up was answered");
        whole(&server, &took);
        drop((hashed, deployed, joined, coming, waits, strangers));
        // Their clients are gone: others are served.
        drop(clients);
        tokio::time::sleep(Duration::from_secs(1)).await;
        let after = [asked(&server, &LOGIN).await, asked(&server, &GITHUB_APP).await, asked(&server, &SIGN_IN).await];
        println!("afterwards: {:?} KiB, answers {after:?}, {}", server.unit.kib(), server.unit.says());
        assert!(after.iter().all(|status| (200..500).contains(status)), "{after:?}");
    }
    assert!(wrong.is_empty(), "too much memory: {wrong:#?}");
}
