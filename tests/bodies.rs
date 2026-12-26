//! What the bodies of requests take of the server's memory while they arrive, on every path that takes one from
//! somebody who is not signed in. The clients send in pieces, each once the server has read the one before.
//!
//! The server runs in a process of its own (this binary again, [`served`]), as `main` runs it: both listeners with
//! `server::serve`. That process's memory is the measure, not our own counts; what the clients hold here is not in
//! it. Each phase has a new process, so that nothing freed earlier is used again uncounted.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)]

mod common;

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::Duration;

use common::{ORIGIN_OK, TestApp};
use http::StatusCode;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;

/// The server's allocator (`main.rs`): what it keeps for itself counts too.
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// What the server's unit may use (`MemoryMax`), and what the process has of it in normal use.
const UNIT_KIB: u64 = 256 << 10;
const NORMAL_KIB: u64 = 20 << 10;
/// What one request may take whose body is 64 KiB: its body, twice while it grows, and its connection's buffers.
const ONE_KIB: u64 = 1 << 10;
/// Requests sent at once: more than the server takes.
const MANY: usize = 1_200;
/// With a line this long a head is about as large as the HTTP router lets through.
const FILL: usize = 31 << 10;
/// Set for the server's process.
const SERVED: &str = "OXARIUM_TEST_SERVED";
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
            ("TELEGRAM_BOT_TOKEN", "1:test"),
            ("TELEGRAM_BOT_USERNAME", "oxa_test_bot"),
            ("TELEGRAM_WEBHOOK_SECRET", "hook-secret_1-0123456789"),
            // The router in front says each client's address.
            ("TRUSTED_PROXIES", "127.0.0.1/32"),
        ] {
            env.insert(name.to_owned(), value.to_owned());
        }
    })
    .await;
    let owner = app.setup_owner().await;
    let settings = format!("/v1/workspaces/{}/auth", owner.workspace_id);
    let on = app.put(&settings, &owner.auth, json!({ "enabled": true, "slug": "kopi" })).await;
    assert_eq!(on.status, StatusCode::OK, "{}", on.text);
    if std::env::var(SERVED).unwrap() == "app" {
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
    println!("{SAYS}{}", addrs.join(" "));
    // Until the test has gone.
    tokio::task::spawn_blocking(|| std::io::stdin().lines().count()).await.unwrap();
}

/// The server in its process.
struct Server {
    process: Child,
    api: SocketAddr,
    sign_in: SocketAddr,
}

impl Server {
    async fn start(app: bool) -> Self {
        tokio::task::spawn_blocking(move || {
            let mut process = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "a_body_takes_its_own_length", "--nocapture"])
                .env(SERVED, if app { "app" } else { "no app" })
                // As its unit and its image have it.
                .env("MIMALLOC_PURGE_DELAY", "0")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut says = BufReader::new(process.stdout.take().unwrap());
            let addrs = next_line(&mut says);
            std::thread::spawn(move || says.lines().count());
            let (api, sign_in) = addrs.split_once(' ').unwrap();
            Self { process, api: api.parse().unwrap(), sign_in: sign_in.parse().unwrap() }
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
        let line = status.lines().find(|l| l.starts_with("RssAnon:")).unwrap();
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
async fn read_by(server: &Server) {
    let by = Instant::now() + Duration::from_secs(10);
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
        let sockets = sockets_kib();
        if sockets > self.sockets + 1_024 {
            (self.sockets, self.queued) = (sockets, queued(&server.ports()));
        }
    }
}

/// Reads an answer to its end.
async fn whole(client: &mut TcpStream) {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(client.read_u8().await.unwrap());
    }
    let head = String::from_utf8(head).unwrap().to_ascii_lowercase();
    let length = head.lines().find_map(|l| l.strip_prefix("content-length: ")).map_or(0, |n| n.parse().unwrap());
    client.read_exact(&mut vec![0; length]).await.unwrap();
}

/// `many` requests at once to each of `to`: `pieces` pieces of a byte, one after the other, then the rest of the
/// longest body but its last byte; `fill` as [`To::head`] has it. Ends early once the process has more than its unit.
async fn send(server: &Server, to: &[To], many: usize, pieces: usize, rest: bool, fill: usize) -> Took {
    send_after(server, to, many, pieces, rest, fill, false).await
}

/// As [`send`]; `long`: each connection has brought a whole body of 64 KiB before.
async fn send_after(
    server: &Server,
    to: &[To],
    many: usize,
    pieces: usize,
    rest: bool,
    fill: usize,
    long: bool,
) -> Took {
    let before = server.kib();
    let mut took = Took::default();
    let mut clients = Vec::new();
    for to in to {
        for n in 0..many {
            let mut client = TcpStream::connect(server.addr(to)).await.unwrap();
            client.set_nodelay(true).unwrap();
            if long {
                client.write_all(to.head(n, 64 << 10, 0).as_bytes()).await.unwrap();
                client.write_all(&vec![b' '; 64 << 10]).await.unwrap();
                whole(&mut client).await;
            }
            client.write_all(to.head(n, to.longest, fill).as_bytes()).await.unwrap();
            clients.push((to, client));
        }
    }
    read_by(server).await;
    took.look(server, before);
    for _ in 0..pieces {
        for (_, client) in &mut clients {
            // One that was refused has its answer, and its connection may be closed.
            let _ = client.write_all(b" ").await;
        }
        read_by(server).await;
        took.look(server, before);
        if took.most > UNIT_KIB {
            break;
        }
    }
    if rest {
        for (to, client) in &mut clients {
            if took.most > UNIT_KIB {
                break;
            }
            let left = vec![b' '; to.longest - pieces - 1];
            let _ = tokio::time::timeout(Duration::from_millis(200), client.write_all(&left)).await;
            took.look(server, before);
        }
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            took.look(server, before);
        }
    }
    for (_, client) in &mut clients {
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
    took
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
    for to in PATHS {
        let server = Server::start(to.app).await;
        // The first request of a process makes what stays.
        send(&server, &[to], 1, 1, false, 0).await;
        let took = send(&server, &[to], 1, 4_096, false, 0).await;
        assert!(took.held == 1 || !to.reads, "{} was answered early: {:?}", to.name, took.answered);
        say(format!("one request, 4,096 bytes one by one, {}", to.name), &took, ONE_KIB);
    }
    for to in PATHS {
        let server = Server::start(to.app).await;
        let took = send(&server, &[to], MANY, 64, true, 0).await;
        say(format!("{MANY} requests, {}", to.name), &took, UNIT_KIB - NORMAL_KIB);
    }
    let server = Server::start(true).await;
    let took = send(&server, &[LOGIN, GITHUB_APP, SIGN_IN], MANY, 16, true, FILL).await;
    let all = format!("{MANY} requests each to the console, a notice and a sign-in page, with the largest heads");
    say(all, &took, UNIT_KIB - NORMAL_KIB);
    for (fill, heads) in [(0, "small heads"), (3 << 10, "heads of 3 KiB"), (FILL, "the largest heads")] {
        let server = Server::start(true).await;
        let took = send_after(&server, &[LOGIN, GITHUB_APP, SIGN_IN], MANY, 16, true, fill, true).await;
        say(
            format!("the same on connections that brought a body of 64 KiB before, with {heads}"),
            &took,
            UNIT_KIB - NORMAL_KIB,
        );
    }
    // Their clients are gone: others are served.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let after = [asked(&server, &LOGIN).await, asked(&server, &GITHUB_APP).await, asked(&server, &SIGN_IN).await];
    println!("afterwards: {} MiB, answers {after:?}", server.kib() / 1024);
    assert!(after.iter().all(|status| (200..500).contains(status)), "{after:?}");
    assert!(wrong.is_empty(), "too much memory: {wrong:#?}");
}
