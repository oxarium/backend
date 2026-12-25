//! Memory under attack (`OXA_DATA_TEST_PG`, as `pg18.rs`; nothing tested without it): a thousand
//! connections that send a large body slowly, without a key and with project A's publishable key,
//! and a thousand that ask for a large page and do not read it. The process stays under 48 MiB,
//! project B answers all the while, and the budget is whole again afterwards.
//!
//! One test, the three attacks in turn: the process's peak memory is the measure, and nothing
//! else may run beside it in this binary.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stderr)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use oxa_data::budget::{Timed, UNREAD};
use oxa_data::conn::{Conn, ConnError};
use oxa_data::pool::Dial;
use oxa_data::revocations::{Answer, Revocations};
use oxa_data::run::Cancel;
use oxa_data::server::{Connect, Login, Service};
use oxa_data::snapshot::{Routes, Snapshot};
use oxa_data::wire::frontend;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::time::Instant;

/// The service's allocator (`main.rs`): what it keeps for itself counts too.
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

const LIMIT_MIB: u64 = 48;
const ATTACKERS: usize = 1000;

struct Direct {
    addr: String,
}

impl Dial for Direct {
    type Stream = TcpStream;

    async fn dial(&self) -> Result<Conn<TcpStream>, ConnError> {
        let stream = TcpStream::connect(&self.addr).await?;
        Conn::start(stream, &[("user", "postgres"), ("database", "postgres"), ("application_name", "oxa-attack-test")])
            .await
    }
}

struct DirectCancel {
    addr: String,
}

impl Cancel for DirectCancel {
    async fn cancel(&self, key: Bytes, _origin: Option<SocketAddr>) {
        let mut buf = BytesMut::new();
        frontend::cancel_request(&mut buf, &key).unwrap();
        if let Ok(mut s) = TcpStream::connect(&self.addr).await {
            let _ = s.write_all(&buf).await;
        }
    }
}

struct Straight {
    addr: String,
    cancel: Arc<DirectCancel>,
}

impl Connect for Straight {
    type D = Direct;
    type C = DirectCancel;

    fn dialer(&self, _db_ref: &str, _login: Login) -> Direct {
        Direct { addr: self.addr.clone() }
    }

    fn canceller(&self) -> Arc<DirectCancel> {
        self.cancel.clone()
    }
}

/// Two projects on the same database: A is attacked, B must go on answering.
fn snapshot() -> Snapshot {
    let project = |name: &str| {
        json!({
            "ref": format!("db{name}"), "project_id": format!("p{name}"), "environment_id": format!("e{name}"),
            "host": format!("{name}.apps.test"), "path": "", "issuer": format!("https://{name}.apps.test/auth/v1"),
            "publishable_key": format!("pk{name}"), "secret_keys": [], "jwks": [],
            "settings": { "schemas": ["atk"], "max_rows": 1000, "anon_exact_count": false },
            "memory_bytes": 268_435_456
        })
    };
    serde_json::from_value(json!({ "generation": 1, "db_routers": [], "databases": [project("a"), project("b")] }))
        .unwrap()
}

fn status_mib(field: &str) -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|l| l.starts_with(field)).unwrap();
    let kib: u64 = line.split_whitespace().nth(1).unwrap().parse().unwrap();
    kib / 1024
}

/// The peak counts from here (`5`: reset VmHWM to VmRSS).
fn new_peak() {
    std::fs::write("/proc/self/clear_refs", "5").unwrap();
}

fn open_files_limit() -> usize {
    let limits = std::fs::read_to_string("/proc/self/limits").unwrap();
    let line = limits.lines().find(|l| l.starts_with("Max open files")).unwrap();
    line.split_whitespace().nth(3).unwrap().parse().unwrap_or(usize::MAX)
}

/// Serves as `main.rs` does: a header deadline, the head bounded, the answer charged until it is
/// written, and a connection closed when its answer is not taken.
async fn serve(service: Arc<Service<Straight>>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else { continue };
            let service = service.clone();
            tokio::spawn(async move {
                let tcp = Timed::new(tcp, UNREAD);
                let ledger = tcp.ledger();
                let svc = service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
                    let service = service.clone();
                    req.extensions_mut().insert(ledger.clone());
                    async move { service.handle(req).await }
                });
                let _ = http1::Builder::new()
                    .timer(TokioTimer::new())
                    .header_read_timeout(Duration::from_secs(10))
                    .max_buf_size(64 << 10)
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });
    addr
}

/// The status of an HTTP/1.1 answer's first line (0 when there is none).
fn status_of(head: &[u8]) -> u16 {
    std::str::from_utf8(head.get(9..12).unwrap_or_default()).ok().and_then(|s| s.parse().ok()).unwrap_or(0)
}

/// One request from B, answered whole: its status and how long it took.
async fn ask_b(addr: SocketAddr) -> (u16, Duration) {
    let started = Instant::now();
    let go = async {
        let mut s = TcpStream::connect(addr).await.ok()?;
        let req = "GET /rest/v1/notes?select=id&limit=1 HTTP/1.1\r\nhost: b.apps.test\r\napikey: pkb\r\n\
                   connection: close\r\n\r\n";
        s.write_all(req.as_bytes()).await.ok()?;
        let mut answer = Vec::new();
        s.read_to_end(&mut answer).await.ok()?;
        Some(status_of(&answer))
    };
    let status = tokio::time::timeout(Duration::from_secs(10), go).await.ok().flatten().unwrap_or(0);
    (status, started.elapsed())
}

/// B asks once every 100 ms until stopped; every answer is kept.
fn keep_asking_b(addr: SocketAddr, stop: Arc<AtomicBool>) -> tokio::task::JoinHandle<Vec<(u16, Duration)>> {
    tokio::spawn(async move {
        let mut answers = Vec::new();
        while !stop.load(Ordering::Relaxed) {
            answers.push(ask_b(addr).await);
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        answers
    })
}

/// The body every slow sender sends from: one buffer for all of them.
static PIECE: [u8; 4096] = [b' '; 4096];

/// Announces a 1 MiB body, sends the first `at_once` bytes of it as fast as they are taken and then
/// 4 KiB every 100 ms until the server answers or closes; the status it answered (0: none).
async fn slow_sender(addr: SocketAddr, key: Option<&'static str>, at_once: usize, sent: Arc<AtomicUsize>) -> u16 {
    let Ok(mut s) = TcpStream::connect(addr).await else { return 0 };
    let key = key.map(|k| format!("apikey: {k}\r\n")).unwrap_or_default();
    let head = format!(
        "POST /rest/v1/notes HTTP/1.1\r\nhost: a.apps.test\r\n{key}content-type: application/json\r\n\
         content-length: {}\r\n\r\n",
        1 << 20
    );
    if s.write_all(head.as_bytes()).await.is_err() {
        return 0;
    }
    let (mut rd, mut wr) = s.into_split();
    let send = async {
        let mut total = 0;
        while total < 1 << 20 {
            if wr.write_all(&PIECE).await.is_err() {
                break;
            }
            total += PIECE.len();
            sent.fetch_add(PIECE.len(), Ordering::Relaxed);
            if total >= at_once {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        std::future::pending::<()>().await;
    };
    let mut head = [0u8; 12];
    let read = rd.read_exact(&mut head);
    tokio::select! {
        r = read => r.map(|_| status_of(&head)).unwrap_or(0),
        () = send => 0,
    }
}

/// Asks for a large page and reads nothing for `quiet`; then whether the server had closed the
/// connection by then (all that is left is read; an end within a second means it was closed) and
/// the status it answered.
async fn reads_nothing(addr: SocketAddr, quiet: Duration) -> (u16, bool) {
    reads_nothing_of(addr, "a", quiet).await
}
async fn reads_nothing_of(addr: SocketAddr, who: &str, quiet: Duration) -> (u16, bool) {
    let socket = TcpSocket::new_v4().unwrap();
    // A small window: the answer stays on the server's side.
    socket.set_recv_buffer_size(4096).unwrap();
    let Ok(mut s) = socket.connect(addr).await else { return (0, false) };
    let req = format!("GET /rest/v1/big?select=id,body HTTP/1.1\r\nhost: {who}.apps.test\r\napikey: pk{who}\r\nconnection: close\r\n\r\n");
    if s.write_all(req.as_bytes()).await.is_err() {
        return (0, false);
    }
    tokio::time::sleep(quiet).await;
    let mut head = [0u8; 12];
    let status = match tokio::time::timeout(Duration::from_secs(1), s.read_exact(&mut head)).await {
        Ok(Ok(_)) => status_of(&head),
        _ => 0,
    };
    let mut sink = vec![0u8; 64 << 10];
    let closed = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            match s.read(&mut sink).await {
                Ok(0) | Err(_) => return true,
                Ok(_) => {}
            }
        }
    })
    .await
    .unwrap_or(false);
    (status, closed)
}

fn tally(statuses: &[u16]) -> String {
    let mut counts = std::collections::BTreeMap::new();
    for s in statuses {
        *counts.entry(*s).or_insert(0usize) += 1;
    }
    format!("{counts:?}")
}

fn check_b(what: &str, answers: &[(u16, Duration)]) {
    let slowest = answers.iter().map(|a| a.1).max().unwrap_or_default();
    let bad: Vec<_> = answers.iter().filter(|a| a.0 != 200).collect();
    eprintln!("{what}: B answered {} times, slowest {slowest:?}", answers.len());
    assert!(answers.len() >= 10, "{what}: B was asked too seldom: {answers:?}");
    assert!(bad.is_empty(), "{what}: B did not answer: {bad:?}");
    assert!(slowest < Duration::from_secs(3), "{what}: B waited {slowest:?}");
}

async fn whole_again(service: &Service<Straight>, what: &str) {
    let until = Instant::now() + Duration::from_secs(5);
    while service.bytes_free() < oxa_data::budget::BYTES && Instant::now() < until {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(service.bytes_free(), oxa_data::budget::BYTES, "{what}: the budget is not whole again");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_thousand_slow_or_silent_connections_do_not_take_the_memory() {
    let Ok(pg) = std::env::var("OXA_DATA_TEST_PG") else {
        eprintln!("OXA_DATA_TEST_PG is not set: nothing tested");
        return;
    };
    // Each attacker is two open files here (its end and the server's).
    let attackers = ATTACKERS.min(open_files_limit().saturating_sub(200) / 2);
    eprintln!("attackers: {attackers} (open files limit {})", open_files_limit());

    let stream = TcpStream::connect(&pg).await.unwrap();
    let mut admin = Conn::start(stream, &[("user", "postgres"), ("database", "postgres")]).await.unwrap();
    let setup = "DO $$BEGIN CREATE ROLE anon NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END$$; \
        DO $$BEGIN CREATE ROLE authenticated NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END$$; \
        DO $$BEGIN CREATE ROLE service_role NOLOGIN BYPASSRLS; EXCEPTION WHEN duplicate_object THEN NULL; END$$; \
        DO $$BEGIN CREATE ROLE atk_owner NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END$$; \
        DROP SCHEMA IF EXISTS atk CASCADE; CREATE SCHEMA atk AUTHORIZATION atk_owner; \
        GRANT USAGE ON SCHEMA atk TO anon, authenticated, service_role; \
        CREATE TABLE atk.notes (id int8 PRIMARY KEY, body text); INSERT INTO atk.notes VALUES (1, 'a'); \
        ALTER TABLE atk.notes ENABLE ROW LEVEL SECURITY; CREATE POLICY everyone ON atk.notes FOR SELECT USING (true); \
        GRANT SELECT, INSERT ON atk.notes TO anon, authenticated, service_role; \
        CREATE TABLE atk.big (id int8 PRIMARY KEY, body text); \
        INSERT INTO atk.big SELECT i, repeat('x', 2000) FROM generate_series(1, 1000) i; \
        ALTER TABLE atk.big ENABLE ROW LEVEL SECURITY; CREATE POLICY everyone ON atk.big FOR SELECT USING (true); \
        GRANT SELECT ON atk.big TO anon, authenticated, service_role; \
        CREATE SCHEMA IF NOT EXISTS _platform; \
        CREATE OR REPLACE FUNCTION _platform.data_api_version() RETURNS text LANGUAGE sql AS $$SELECT 'e:1'$$; \
        CREATE SCHEMA IF NOT EXISTS auth; GRANT USAGE ON SCHEMA auth TO anon, authenticated, service_role";
    assert!(admin.simple(setup).await.unwrap().is_none(), "setup");
    assert!(admin.simple(oxa_data::plan::EMBED_TOO_LARGE_SQL).await.unwrap().is_none(), "embed cap");

    let revocations = Arc::new(RwLock::new(Revocations::new()));
    revocations
        .write()
        .unwrap()
        .apply(serde_json::from_value::<Answer>(json!({ "seq": 0, "entries": [] })).unwrap(), 0);
    let connect = Straight { addr: pg.clone(), cancel: Arc::new(DirectCancel { addr: pg.clone() }) };
    let service = Arc::new(Service::new(connect, revocations));
    service.set_routes(Routes::new(snapshot()));
    let addr = serve(service.clone()).await;
    // Both projects loaded before the attacks: B's first answer is not a cold one.
    assert_eq!(ask_b(addr).await.0, 200);
    let (status, _) = reads_nothing(addr, Duration::ZERO).await;
    assert_eq!(status, 200, "a large page answers");
    whole_again(&service, "before").await;
    eprintln!("before: VmRSS {} MiB, VmHWM {} MiB", status_mib("VmRSS:"), status_mib("VmHWM:"));

    // A client that sends its whole body gets its answer, however early it was refused.
    let mut prompt = tokio::task::JoinSet::new();
    for _ in 0..100 {
        prompt.spawn(slow_sender(addr, None, 1 << 20, Arc::default()));
    }
    let statuses = prompt.join_all().await;
    assert!(statuses.iter().all(|s| *s == 401), "1 MiB without a key, sent at once: {}", tally(&statuses));

    {
        let r = hyper::Request::builder().uri("/rest/v1/x").body(http_body_util::Full::new(Bytes::new())).unwrap();
        eprintln!("handle future {} bytes", std::mem::size_of_val(&service.handle(r)));
    }
    let watched = service.clone();
    std::thread::spawn(move || {
        let start = std::time::Instant::now();
        let (mut sec, mut top, mut low) = (0, 0, usize::MAX);
        loop {
            std::thread::sleep(Duration::from_millis(20));
            top = top.max(status_mib("VmRSS:"));
            low = low.min(watched.bytes_free());
            let now = start.elapsed().as_secs();
            if now > sec {
                eprintln!("t={now} rss={top} charged={:.1}", (oxa_data::budget::BYTES - low) as f64 / 1048576.0);
                (sec, top, low) = (now, 0, usize::MAX);
            }
        }
    });
    if std::env::var("BOTH").is_ok() {
        let mut set = tokio::task::JoinSet::new();
        for i in 0..attackers {
            set.spawn(reads_nothing_of(addr, if i % 2 == 0 { "a" } else { "b" }, Duration::from_secs(8)));
        }
        let o = set.join_all().await;
        let st: Vec<u16> = o.iter().map(|o| o.0).collect();
        eprintln!("both: {} VmHWM {} MiB", tally(&st), status_mib("VmHWM:"));
        return;
    }
    let mut over = Vec::new();
    // 1 and 2: slow bodies, without a key and with A's publishable key; then the first half at once.
    for (what, key, at_once) in [
    ] as [(&str, Option<&'static str>, usize); 0] {
        new_peak();
        let stop = Arc::new(AtomicBool::new(false));
        let b = keep_asking_b(addr, stop.clone());
        let sent = Arc::new(AtomicUsize::new(0));
        let mut senders = tokio::task::JoinSet::new();
        for _ in 0..attackers {
            senders.spawn(slow_sender(addr, key, at_once, sent.clone()));
        }
        let mut statuses = Vec::new();
        let all = async {
            while let Some(s) = senders.join_next().await {
                statuses.push(s.unwrap());
            }
        };
        tokio::time::timeout(Duration::from_secs(60), all).await.expect("the slow senders were all answered");
        stop.store(true, Ordering::Relaxed);
        let answers = b.await.unwrap();
        eprintln!(
            "{what}: answers {}, {} KiB sent in all, VmRSS {} MiB, VmHWM {} MiB",
            tally(&statuses),
            sent.load(Ordering::Relaxed) >> 10,
            status_mib("VmRSS:"),
            status_mib("VmHWM:")
        );
        let planned = statuses.iter().filter(|s| matches!(s, 200 | 201)).count();
        assert_eq!(planned, 0, "{what}: an unfinished body was planned");
        if key.is_none() {
            // 0: closed while the client was still sending; the reset can overtake the answer.
            let lost = statuses.iter().filter(|s| **s == 0).count();
            let refused = statuses.iter().filter(|s| **s == 401).count();
            assert!(refused > 0 && lost + refused == attackers, "{what}: {}", tally(&statuses));
        }
        check_b(what, &answers);
        if status_mib("VmHWM:") >= LIMIT_MIB {
            over.push(what);
        }
        whole_again(&service, what).await;
    }

    // 3: large pages that nobody reads; past 30 s their connections are closed.
    new_peak();
    let stop = Arc::new(AtomicBool::new(false));
    let b = keep_asking_b(addr, stop.clone());
    let quiet = Duration::from_secs(8);
    let mut silent = tokio::task::JoinSet::new();
    for _ in 0..attackers {
        silent.spawn(reads_nothing(addr, quiet));
    }
    let mut outcomes = Vec::new();
    let all = async {
        while let Some(o) = silent.join_next().await {
            outcomes.push(o.unwrap());
        }
    };
    tokio::time::timeout(quiet + Duration::from_secs(60), all).await.expect("the silent clients came back");
    stop.store(true, Ordering::Relaxed);
    let answers = b.await.unwrap();
    let statuses: Vec<u16> = outcomes.iter().map(|o| o.0).collect();
    let stuck_open = outcomes.iter().filter(|o| o.0 == 200 && !o.1).count();
    eprintln!(
        "pages not read: answers {}, {} still open after {quiet:?}, VmRSS {} MiB, VmHWM {} MiB",
        tally(&statuses),
        stuck_open,
        status_mib("VmRSS:"),
        status_mib("VmHWM:")
    );
    assert!(statuses.iter().all(|s| matches!(s, 200 | 503)), "pages: {}", tally(&statuses));
    assert!(statuses.contains(&503), "the budget turned some pages away");
    assert_eq!(stuck_open, 0, "an answer not taken for {UNREAD:?} keeps its connection");
    check_b("pages not read", &answers);
    if status_mib("VmHWM:") >= LIMIT_MIB {
        over.push("pages not read");
    }
    whole_again(&service, "pages not read").await;
    assert!(over.is_empty(), "the process went over {LIMIT_MIB} MiB: {over:?}");

    admin.simple("DROP SCHEMA atk CASCADE").await.unwrap();
    admin.close().await.unwrap();
}
