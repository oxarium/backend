//! Memory under attack (`OXA_DATA_TEST_PG`, as `common`): a thousand connections at once, each phase with
//! another kind of request. Slow bodies and answers that nobody reads; then complete input: bodies of a MiB
//! made of the smallest objects, statements as long as the grammar allows, rows of many MiB, the largest
//! heads and tokens, errors without end and a schema without end. The process stays under 48 MiB, project B
//! answers all the while, and the budget is whole again afterwards.
//!
//! The service runs in a process of its own (this binary again, [`attacked`]), and that process's peak memory
//! is the measure: what the attackers hold here is not the service's. One test, the phases in turn.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stderr, clippy::print_stdout)]

mod common;

use std::future::Future;
use std::io::{BufRead, BufReader, Write};
use std::net::SocketAddr;
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use common::Signer;
use oxa_data::budget::{BYTES, UNREAD};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::time::Instant;

/// Counts what is alive, by the size asked for.
struct Counting;
static MI: mimalloc::MiMalloc = mimalloc::MiMalloc;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static BY: [AtomicUsize; 32] = [const { AtomicUsize::new(0) }; 32];
static BY_PEAK: [AtomicUsize; 32] = [const { AtomicUsize::new(0) }; 32];

fn class(n: usize) -> usize {
    (usize::BITS - n.max(1).leading_zeros()) as usize
}
fn add(n: usize) {
    let live = LIVE.fetch_add(n, Ordering::Relaxed) + n;
    BY[class(n)].fetch_add(n, Ordering::Relaxed);
    let old = PEAK.fetch_max(live, Ordering::Relaxed);
    // The peak's shape, once per 256 KiB more.
    if live > old && (live >> 18) > (old >> 18) {
        for (a, b) in BY.iter().zip(&BY_PEAK) {
            b.store(a.load(Ordering::Relaxed), Ordering::Relaxed);
        }
    }
}
fn sub(n: usize) {
    LIVE.fetch_sub(n, Ordering::Relaxed);
    BY[class(n)].fetch_sub(n, Ordering::Relaxed);
}

unsafe impl std::alloc::GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: std::alloc::Layout) -> *mut u8 {
        add(l.size());
        unsafe { MI.alloc(l) }
    }
    unsafe fn alloc_zeroed(&self, l: std::alloc::Layout) -> *mut u8 {
        add(l.size());
        unsafe { MI.alloc_zeroed(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: std::alloc::Layout) {
        sub(l.size());
        unsafe { MI.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: std::alloc::Layout, n: usize) -> *mut u8 {
        add(n);
        sub(l.size());
        unsafe { MI.realloc(p, l, n) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

fn shape(by: &[AtomicUsize]) -> String {
    let mut out = String::new();
    for (i, b) in by.iter().enumerate() {
        let kib = b.load(Ordering::Relaxed) >> 10;
        if kib >= 64 {
            out.push_str(&format!(" <{}:{kib}K", 1u64 << i));
        }
    }
    out
}

const LIMIT_MIB: u64 = 48;
/// With two projects attacked at once: what the service's container has.
const CONTAINER_MIB: u64 = 64;
const ATTACKERS: usize = 1000;
/// Connections of each project to the database.
const POOL: usize = 8;

/// Set for the service's process: the Postgres it uses.
const ATTACKED: &str = "OXA_DATA_ATTACKED";
/// Stands before what that process says to the test; the harness writes lines of its own.
const SAYS: &str = "service: ";

/// The service in its process.
struct Target {
    process: Child,
    says: BufReader<ChildStdout>,
    addr: SocketAddr,
    /// Of a signed-in user of project A, as large as a token may be.
    token: String,
}

impl Target {
    fn start(pg: &str) -> Self {
        let mut process = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "a_thousand_connections_do_not_take_the_memory", "--nocapture"])
            .env(ATTACKED, pg)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut says = BufReader::new(process.stdout.take().unwrap());
        let first = next_line(&mut says);
        let (addr, token) = first.split_once(' ').unwrap();
        Self { addr: addr.parse().unwrap(), token: token.to_owned(), process, says }
    }

    /// Bytes free in the service's budget now.
    fn bytes_free(&mut self) -> usize {
        writeln!(self.process.stdin.as_mut().unwrap(), "free").unwrap();
        next_line(&mut self.says).parse().unwrap()
    }

    fn stats(&mut self) -> (String, String) {
        writeln!(self.process.stdin.as_mut().unwrap(), "stats").unwrap();
        (next_line(&mut self.says), next_line(&mut self.says))
    }

    fn mib(&self, field: &str) -> u64 {
        let status = std::fs::read_to_string(format!("/proc/{}/status", self.process.id())).unwrap();
        let line = status.lines().find(|l| l.starts_with(field)).unwrap();
        let kib: u64 = line.split_whitespace().nth(1).unwrap().parse().unwrap();
        kib / 1024
    }

    /// The peak counts from here (`5`: reset VmHWM to VmRSS).
    fn new_peak(&self) {
        std::fs::write(format!("/proc/{}/clear_refs", self.process.id()), "5").unwrap();
    }

    /// The processor time it has had, in ticks of 10 ms.
    fn ticks(&self) -> u64 {
        let stat = std::fs::read_to_string(format!("/proc/{}/stat", self.process.id())).unwrap();
        let fields: Vec<&str> = stat.rsplit_once(')').unwrap().1.split_whitespace().collect();
        fields[11].parse::<u64>().unwrap() + fields[12].parse::<u64>().unwrap()
    }
}

impl Drop for Target {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

fn next_line(says: &mut BufReader<ChildStdout>) -> String {
    loop {
        let mut line = String::new();
        assert!(says.read_line(&mut line).unwrap() > 0, "the service's process has ended");
        if let Some((_, said)) = line.trim_end().split_once(SAYS) {
            return said.to_owned();
        }
    }
}

/// The service's process: serves until the test is gone, and says how much of its budget is free when asked.
async fn attacked(pg: &str) {
    let signer = Signer::new();
    let service = common::service(pg, "atk", &["a", "b"], POOL, &signer);
    let listener = oxa_data::listen("127.0.0.1:0".parse().unwrap()).unwrap();
    let mut objects = String::from("[");
    while objects.len() < 5700 {
        objects.push_str(r#"{"a":1},"#);
    }
    objects.push_str("{}]");
    println!("{SAYS}{} {}", listener.local_addr().unwrap(), signer.token("a", &objects));
    tokio::spawn(oxa_data::listener::serve(listener, service.clone(), std::future::pending()));
    let asked = move || {
        for line in std::io::stdin().lines() {
            if line.unwrap() == "stats" {
                let (live, peak) = (LIVE.load(Ordering::Relaxed), PEAK.load(Ordering::Relaxed));
                println!("{SAYS}live {} KiB{}", live >> 10, shape(&BY));
                println!("{SAYS}peak {} KiB{}", peak >> 10, shape(&BY_PEAK));
                PEAK.store(live, Ordering::Relaxed);
                continue;
            }
            println!("{SAYS}{}", service.bytes_free());
        }
    };
    tokio::task::spawn_blocking(asked).await.unwrap();
}

fn open_files_limit() -> usize {
    let limits = std::fs::read_to_string("/proc/self/limits").unwrap();
    let line = limits.lines().find(|l| l.starts_with("Max open files")).unwrap();
    line.split_whitespace().nth(3).unwrap().parse().unwrap_or(usize::MAX)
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

/// 31 KiB of a header's value: with it a head is as large as the HTTP router lets through.
fn filler() -> &'static str {
    static FILLER: OnceLock<String> = OnceLock::new();
    FILLER.get_or_init(|| "f".repeat(31 << 10))
}

/// Announces a 1 MiB body, sends the first `at_once` bytes of it as fast as they are taken and then
/// 4 KiB every 100 ms until the server answers or closes; the status it answered (0: none).
async fn slow_sender(
    addr: SocketAddr,
    key: Option<&'static str>,
    at_once: usize,
    large_head: bool,
    sent: Arc<AtomicUsize>,
) -> u16 {
    let Ok(mut s) = TcpStream::connect(addr).await else { return 0 };
    let key = key.map(|k| format!("apikey: {k}\r\n")).unwrap_or_default();
    let head = format!(
        "POST /rest/v1/notes HTTP/1.1\r\nhost: a.apps.test\r\n{key}content-type: application/json\r\n\
         content-length: {}\r\nx-fill: ",
        1 << 20
    );
    let fill = if large_head { filler() } else { "" };
    for part in [head.as_bytes(), fill.as_bytes(), b"\r\n\r\n"] {
        if s.write_all(part).await.is_err() {
            return 0;
        }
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

/// Asks project `who` for a large page and reads nothing for `quiet`; then whether the server had closed the
/// connection by then (all that is left is read; an end within a second means it was closed) and
/// the status it answered.
async fn reads_nothing(addr: SocketAddr, who: &'static str, quiet: Duration) -> (u16, bool) {
    let socket = TcpSocket::new_v4().unwrap();
    // A small window: the answer stays on the server's side.
    socket.set_recv_buffer_size(4096).unwrap();
    let Ok(mut s) = socket.connect(addr).await else { return (0, false) };
    let req = format!(
        "GET /rest/v1/big?select=id,body HTTP/1.1\r\nhost: {who}.apps.test\r\napikey: pk{who}\r\n\
         connection: close\r\n\r\n"
    );
    if s.write_all(req.as_bytes()).await.is_err() {
        return (0, false);
    }
    tokio::time::sleep(quiet).await;
    let mut head = [0u8; 12];
    let status = match tokio::time::timeout(Duration::from_secs(1), s.read_exact(&mut head)).await {
        Ok(Ok(_)) => status_of(&head),
        _ => 0,
    };
    let mut sink = [0u8; 2048];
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

/// Sends a request to project `who` as fast as it is taken, `head` (the request line and headers of its own)
/// and then `body`, and reads its answer to the end: the status (0: none).
async fn asks(addr: SocketAddr, who: &'static str, head: String, body: &'static [u8]) -> u16 {
    let Ok(mut s) = TcpStream::connect(addr).await else { return 0 };
    let (mut rd, mut wr) = s.split();
    let start = format!(
        "{head}host: {who}.apps.test\r\napikey: pk{who}\r\nconnection: close\r\ncontent-length: {}\r\n\r\n",
        body.len()
    );
    drop(head);
    let send = async move {
        if wr.write_all(start.as_bytes()).await.is_ok() {
            drop(start);
            let _ = wr.write_all(body).await;
        }
        std::future::pending::<()>().await;
    };
    let read = async {
        let mut first = [0u8; 12];
        if rd.read_exact(&mut first).await.is_err() {
            return 0;
        }
        let mut sink = [0u8; 4096];
        while rd.read(&mut sink).await.is_ok_and(|n| n > 0) {}
        status_of(&first)
    };
    tokio::select! {
        status = read => status,
        () = send => 0,
    }
}

/// A MiB of the same small object, over and over, as a list.
fn small_objects() -> &'static [u8] {
    static BODY: OnceLock<Vec<u8>> = OnceLock::new();
    BODY.get_or_init(|| {
        let mut b = Vec::with_capacity(1 << 20);
        b.push(b'[');
        while b.len() + 9 < 1 << 20 {
            b.extend_from_slice(br#"{"a":1},"#);
        }
        b.extend_from_slice(b"{}]");
        b
    })
}

/// A MiB of one object with as many keys as fit.
fn many_keys() -> &'static [u8] {
    static BODY: OnceLock<Vec<u8>> = OnceLock::new();
    BODY.get_or_init(|| {
        let mut b = String::with_capacity(1 << 20);
        b.push('{');
        let mut i = 0;
        while b.len() + 20 < 1 << 20 {
            b.push_str(&format!(r#""{i:x}":1,"#));
            i += 1;
        }
        b.push_str(r#""a":1}"#);
        b.into_bytes()
    })
}

/// Objects with a set of the keys `c0` to `c14` each, no two alike.
fn many_sets() -> &'static [u8] {
    static BODY: OnceLock<Vec<u8>> = OnceLock::new();
    BODY.get_or_init(|| {
        let mut b = String::with_capacity(1 << 20);
        for set in 1u32..1 << 15 {
            if b.len() + 200 > 1 << 20 {
                break;
            }
            b.push_str(if set == 1 { "[{" } else { ",{" });
            let mut first = true;
            for i in (0..15).filter(|i| (set >> i) & 1 == 1) {
                b.push_str(&format!(r#"{}"c{i}":1"#, if first { "" } else { "," }));
                first = false;
            }
            b.push('}');
        }
        b.push(']');
        b.into_bytes()
    })
}

fn tally(statuses: &[u16]) -> String {
    let mut counts = std::collections::BTreeMap::new();
    for s in statuses {
        *counts.entry(*s).or_insert(0usize) += 1;
    }
    format!("{counts:?}")
}

/// The service under attack and what the phases found.
struct Range {
    addr: SocketAddr,
    target: Target,
    attackers: usize,
    /// What was not as it should be, of every phase.
    found: Vec<String>,
}

impl Range {
    fn expect(&mut self, holds: bool, otherwise: String) {
        if !holds {
            eprintln!("NOT AS IT SHOULD BE: {otherwise}");
            self.found.push(otherwise);
        }
    }

    async fn whole_again(&mut self, what: &str) {
        let until = Instant::now() + Duration::from_secs(5);
        while self.target.bytes_free() < BYTES && Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let free = self.target.bytes_free();
        self.expect(free == BYTES, format!("{what}: {free} of {BYTES} bytes are free afterwards"));
    }

    /// Runs `client(i)` for every attacker at once, to the last one's end: their answers. The peak of it
    /// must stay under `limit`, and B (where it is not attacked itself) must be answered all the while.
    async fn phase<F, T>(&mut self, what: &str, limit: u64, b_too: bool, client: impl Fn(usize) -> F) -> Vec<T>
    where
        F: Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        self.target.new_peak();
        self.target.stats();
        let ticks = self.target.ticks();
        let stop = Arc::new(AtomicBool::new(false));
        let b = b_too.then(|| keep_asking_b(self.addr, stop.clone()));
        let mut clients = tokio::task::JoinSet::new();
        for i in 0..self.attackers {
            clients.spawn(client(i));
        }
        let mut answers = Vec::with_capacity(self.attackers);
        let all = async {
            while let Some(a) = clients.join_next().await {
                answers.push(a.unwrap());
            }
        };
        tokio::time::timeout(Duration::from_secs(120), all).await.expect("every client came back");
        stop.store(true, Ordering::Relaxed);
        let asked = match b {
            Some(b) => Some(b.await.unwrap()),
            None => None,
        };
        let peak = self.target.mib("VmHWM:");
        let ticks = self.target.ticks() - ticks;
        self.whole_again(what).await;
        let rss = self.target.mib("VmRSS:");
        eprintln!("{what}: VmHWM {peak} MiB, VmRSS {rss} MiB afterwards, {} ms of the processor", ticks * 10);
        let (live, top) = self.target.stats();
        eprintln!("{what}: DIAG {top}\n{what}: DIAG afterwards {live}");
        self.expect(peak < limit, format!("{what}: a peak of {peak} MiB"));
        if let Some(asked) = asked {
            let slowest = asked.iter().map(|a| a.1).max().unwrap_or_default();
            let bad: Vec<_> = asked.iter().filter(|a| a.0 != 200).collect();
            eprintln!("{what}: B answered {} times, slowest {slowest:?}", asked.len());
            self.expect(!asked.is_empty() && bad.is_empty(), format!("{what}: B was not answered: {bad:?}"));
            self.expect(slowest < Duration::from_secs(3), format!("{what}: B waited {slowest:?}"));
        }
        answers
    }
}

const SETUP: &str = "CREATE TABLE notes (id int8 PRIMARY KEY, body text); INSERT INTO notes VALUES (1, 'a'); \
    CREATE TABLE big (id int8 PRIMARY KEY, body text); \
    INSERT INTO big SELECT i, repeat('x', 2000) FROM generate_series(1, 1000) i; \
    CREATE TABLE pictures (id int8 PRIMARY KEY, body text); \
    INSERT INTO pictures SELECT i, repeat('x', 5000000 + i * 400000) FROM generate_series(0, 7) i; \
    CREATE TABLE wide (c0 int, c1 int, c2 int, c3 int, c4 int, c5 int, c6 int, c7 int, c8 int, c9 int, c10 int, \
      c11 int, c12 int, c13 int, c14 int, v text); \
    CREATE FUNCTION add(a int) RETURNS int LANGUAGE sql AS $$SELECT a$$; \
    CREATE FUNCTION nap() RETURNS int LANGUAGE sql STABLE AS $$SELECT 1 FROM pg_sleep(0.1)$$; \
    CREATE FUNCTION boom() RETURNS int LANGUAGE plpgsql STABLE AS $$BEGIN \
      RAISE EXCEPTION '%', repeat('m', 5000000) USING DETAIL = repeat('d', 5000000), HINT = repeat('h', 5000000); END$$; \
    GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA atk TO anon, authenticated, service_role";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_thousand_connections_do_not_take_the_memory() {
    if let Ok(pg) = std::env::var(ATTACKED) {
        return attacked(&pg).await;
    }
    let Some(pg) = common::pg() else { return };
    // An attacker is an open file on each side.
    let attackers = ATTACKERS.min(open_files_limit().saturating_sub(200));
    eprintln!("attackers: {attackers} (open files limit {})", open_files_limit());

    let mut admin = common::admin(&pg).await;
    common::platform(&mut admin).await;
    common::schema(&mut admin, "atk").await;
    common::run_sql(&mut admin, &format!("SET search_path = atk; {SETUP}; RESET search_path")).await;
    for table in ["notes", "big", "pictures", "wide"] {
        let open = format!(
            "ALTER TABLE atk.{table} ENABLE ROW LEVEL SECURITY; CREATE POLICY everyone ON atk.{table} USING (true); \
             GRANT SELECT, INSERT ON atk.{table} TO anon, authenticated, service_role"
        );
        common::run_sql(&mut admin, &open).await;
    }

    let target = Target::start(&pg);
    let addr = target.addr;
    // Both projects loaded before the attacks: B's first answer is not a cold one.
    assert_eq!(ask_b(addr).await.0, 200);
    let (status, _) = reads_nothing(addr, "a", Duration::ZERO).await;
    assert_eq!(status, 200, "a large page answers");
    let mut range = Range { addr, target, attackers, found: Vec::new() };
    range.whole_again("before").await;
    eprintln!("before: VmRSS {} MiB, VmHWM {} MiB", range.target.mib("VmRSS:"), range.target.mib("VmHWM:"));

    // A client that sends its whole body gets its answer, however early it was refused.
    let mut prompt = tokio::task::JoinSet::new();
    for _ in 0..100 {
        prompt.spawn(slow_sender(addr, None, 1 << 20, false, Arc::default()));
    }
    let statuses = prompt.join_all().await;
    assert!(statuses.iter().all(|s| *s == 401), "1 MiB without a key, sent at once: {}", tally(&statuses));

    // Slow bodies: without a key and with A's publishable key; the first half at once; behind the largest heads.
    for (what, key, at_once, large_head) in [
        ("slow bodies, no key", None, 0, false),
        ("slow bodies, A's publishable key", Some("pka"), 0, false),
        ("slow bodies, A's publishable key, half at once", Some("pka"), 512 << 10, false),
        ("slow bodies behind the largest heads, no key", None, 0, true),
        ("slow bodies behind the largest heads, A's publishable key", Some("pka"), 0, true),
    ] {
        let sent = Arc::new(AtomicUsize::new(0));
        let statuses =
            range.phase(what, LIMIT_MIB, true, |_| slow_sender(addr, key, at_once, large_head, sent.clone())).await;
        eprintln!("{what}: answers {}, {} KiB sent in all", tally(&statuses), sent.load(Ordering::Relaxed) >> 10);
        let planned = statuses.iter().filter(|s| matches!(s, 200 | 201)).count();
        range.expect(planned == 0, format!("{what}: an unfinished body was planned"));
        if key.is_none() {
            // 0: closed while the client was still sending; the reset can overtake the answer.
            let lost = statuses.iter().filter(|s| **s == 0).count();
            let refused = statuses.iter().filter(|s| **s == 401).count();
            range.expect(refused > 0 && lost + refused == attackers, format!("{what}: {}", tally(&statuses)));
        }
    }

    // Large pages that nobody reads; past 30 s their connections are closed.
    let quiet = UNREAD + Duration::from_secs(5);
    let outcomes = range.phase("pages not read", LIMIT_MIB, true, |_| reads_nothing(addr, "a", quiet)).await;
    let statuses: Vec<u16> = outcomes.iter().map(|o| o.0).collect();
    let stuck_open = outcomes.iter().filter(|o| o.0 == 200 && !o.1).count();
    eprintln!("pages not read: answers {}, {stuck_open} still open after {quiet:?}", tally(&statuses));
    // 500: a statement whose time was over while a thousand others waited.
    let odd = statuses.iter().filter(|s| !matches!(s, 200 | 503)).count();
    range.expect(odd <= attackers / 100, format!("pages: {}", tally(&statuses)));
    range.expect(statuses.contains(&503), "the budget turned no page away".to_owned());
    range.expect(stuck_open == 0, format!("{stuck_open} answers not taken for {UNREAD:?} keep their connections"));

    // Both projects at once, the whole budget: it stays below what the container has.
    let who = |i: usize| if i.is_multiple_of(2) { "a" } else { "b" };
    let outcomes = range
        .phase("pages not read, two projects", CONTAINER_MIB, false, |i| {
            reads_nothing(addr, who(i), Duration::from_secs(5))
        })
        .await;
    eprintln!("pages not read, two projects: {}", tally(&outcomes.iter().map(|o| o.0).collect::<Vec<_>>()));

    // Complete input, as fast as it is taken.
    let post = |target: &str| format!("POST /rest/v1/{target} HTTP/1.1\r\n");
    let sets = "wide?columns=c0,c1,c2,c3,c4,c5,c6,c7,c8,c9,c10,c11,c12,c13,c14";
    for (what, targets, body) in [
        ("a MiB of small objects to a table", ["notes", "wide?columns=c0,nope"], small_objects()),
        ("a MiB of small objects to a function", ["rpc/add", "rpc/nobody"], small_objects()),
        ("a MiB of keys", ["notes", "rpc/add"], many_keys()),
        ("many sets of keys", [sets, sets], many_sets()),
    ] {
        let prefer = if targets[0] == sets { "prefer: missing=default\r\n" } else { "" };
        let statuses = range
            .phase(what, LIMIT_MIB, true, |i| asks(addr, "a", format!("{}{prefer}", post(targets[i % 2])), body))
            .await;
        eprintln!("{what}: answers {}", tally(&statuses));
        let as_told = statuses.iter().all(|s| matches!(s, 400 | 404 | 503));
        range.expect(as_told, format!("{what}: {}", tally(&statuses)));
    }

    // Statements as long as the grammar allows, each its own text: ten choices of a column, then all of them
    // over and over. What the connections keep of them shows in the memory afterwards.
    let statements = |i: usize, stars: usize| {
        let mut select: Vec<String> = (0..10).map(|k| format!("c{}", 2 * k % 14 + ((i >> k) & 1))).collect();
        select.extend(std::iter::repeat_n("*".to_owned(), stars));
        format!("GET /rest/v1/wide?select={} HTTP/1.1\r\n", select.join(","))
    };
    for (what, stars) in [("statements of 4,000 values", 249), ("statements of 1,600 values", 99)] {
        let statuses = range.phase(what, LIMIT_MIB, true, |i| asks(addr, "a", statements(i, stars), b"")).await;
        eprintln!("{what}: answers {}", tally(&statuses));
        let as_told = statuses.iter().all(|s| matches!(s, 200 | 400 | 503));
        range.expect(as_told, format!("{what}: {}", tally(&statuses)));
    }

    // Rows of 5 to 8 MiB on every connection: of one project, then of two.
    let picture = |i: usize| format!("GET /rest/v1/pictures?id=eq.{}&select=body HTTP/1.1\r\n", i / 2 % 8);
    for (what, limit, two) in
        [("rows of 5 to 8 MiB", LIMIT_MIB, false), ("rows of 5 to 8 MiB, two projects", CONTAINER_MIB, true)]
    {
        let statuses =
            range.phase(what, limit, !two, |i| asks(addr, if two { who(i) } else { "a" }, picture(i), b"")).await;
        eprintln!("{what}: answers {}", tally(&statuses));
        let as_told = statuses.iter().all(|s| matches!(s, 200 | 500 | 503));
        range.expect(as_told, format!("{what}: {}", tally(&statuses)));
        range.expect(statuses.contains(&200), format!("{what}: none is answered"));
    }

    // Errors of 15 MB, all of it text of the project's own function.
    let boom = |_| asks(addr, "a", "GET /rest/v1/rpc/boom HTTP/1.1\r\n".to_owned(), b"");
    let statuses = range.phase("errors of 15 MB", LIMIT_MIB, true, boom).await;
    eprintln!("errors of 15 MB: answers {}", tally(&statuses));

    // Signed-in users with the largest tokens, full of small objects, all waiting for a connection.
    let token = range.target.token.clone();
    assert!(token.len() <= oxa_data::jws::MAX_JWT_LEN, "{}", token.len());
    let token: &'static str = Box::leak(token.into_boxed_str());
    let user = |_| {
        let head = format!("GET /rest/v1/rpc/nap HTTP/1.1\r\nauthorization: Bearer {token}\r\n");
        asks(addr, "a", head, b"")
    };
    let statuses = range.phase("the largest tokens", LIMIT_MIB, true, user).await;
    eprintln!("the largest tokens: answers {}", tally(&statuses));
    range.expect(statuses.contains(&200), format!("the largest tokens: none is answered: {}", tally(&statuses)));

    assert!(range.found.is_empty(), "{:#?}", range.found);
    drop(range);
    common::run_sql(&mut admin, "DROP SCHEMA atk CASCADE").await;
    admin.close().await.unwrap();
}
