//! Memory under attack (`OXA_DATA_TEST_PG`, as `common`): a thousand connections at once, each phase with
//! another kind of request. Slow bodies and answers that nobody reads; then complete input: bodies of a MiB
//! made of the smallest objects, statements as long as the grammar allows, rows of many MiB, the largest
//! heads and tokens, errors without end and a schema without end. The process stays under 48 MiB, project B
//! answers all the while, and the budget is whole again afterwards.
//!
//! The service runs in a process of its own (this binary again, [`attacked`]), and that process's peak memory
//! is the measure: what the attackers hold here is not the service's. Where the test may make a group of the
//! kernel's (`OXA_DATA_TEST_CGROUP`), the process has one, and what the kernel holds for it is counted too: its
//! sockets' buffers most of all. One test, the phases in turn.

#![allow(dead_code, unused, clippy::unwrap_used, clippy::expect_used, clippy::print_stderr, clippy::print_stdout)]

mod common;

use std::future::Future;
use std::io::{BufRead, BufReader, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use common::Signer;
use oxa_data::budget::{BYTES, UNREAD};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::Barrier;
use tokio::time::Instant;

/// The service's allocator (`main.rs`), with what is live counted by size.
#[global_allocator]
static GLOBAL: Counting = Counting;

struct Counting;

const CLASSES: usize = 168;
static BYTES_LIVE: [AtomicI64; CLASSES] = [const { AtomicI64::new(0) }; CLASSES];
static MANY_LIVE: [AtomicI64; CLASSES] = [const { AtomicI64::new(0) }; CLASSES];

fn class(size: usize) -> usize {
    if size < 1024 {
        return size / 64;
    }
    let log = size.ilog2() as usize;
    (16 + (log - 10) * 8 + ((size >> (log - 3)) & 7)).min(CLASSES - 1)
}

fn least(class: usize) -> usize {
    if class < 16 {
        return class * 64;
    }
    let log = 10 + (class - 16) / 8;
    (1 << log) + (((class - 16) % 8) << (log - 3))
}

fn count(size: usize, many: i64) {
    let class = class(size);
    BYTES_LIVE[class].fetch_add(size as i64 * many, Ordering::Relaxed);
    MANY_LIVE[class].fetch_add(many, Ordering::Relaxed);
}

unsafe impl std::alloc::GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: std::alloc::Layout) -> *mut u8 {
        count(layout.size(), 1);
        unsafe { mimalloc::MiMalloc.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: std::alloc::Layout) -> *mut u8 {
        count(layout.size(), 1);
        unsafe { mimalloc::MiMalloc.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: std::alloc::Layout) {
        count(layout.size(), -1);
        unsafe { mimalloc::MiMalloc.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: std::alloc::Layout, new: usize) -> *mut u8 {
        count(layout.size(), -1);
        count(new, 1);
        unsafe { mimalloc::MiMalloc.realloc(ptr, layout, new) }
    }
}

/// What the service holds at the moment of its largest resident size.
#[derive(Default)]
struct Peak {
    started: Option<Instant>,
    after: Duration,
    rss: i64,
    free: usize,
    tasks: usize,
    live: Vec<(usize, i64, i64)>,
    line: Vec<(u128, i64, i64, usize, usize)>,
}

fn rss_kib() -> i64 {
    let statm = std::fs::read_to_string("/proc/self/statm").unwrap();
    statm.split(' ').nth(1).unwrap().parse::<i64>().unwrap() * 4
}

fn live_kib() -> i64 {
    BYTES_LIVE.iter().map(|b| b.load(Ordering::Relaxed)).sum::<i64>() >> 10
}

impl Peak {
    fn look(&mut self, free: usize, tasks: usize) {
        let started = *self.started.get_or_insert_with(Instant::now);
        let (rss, after) = (rss_kib(), started.elapsed());
        if self.line.last().is_none_or(|l| after.as_millis() >= l.0 + 25) && self.line.len() < 8_000 {
            self.line.push((after.as_millis(), rss, live_kib(), free, tasks));
        }
        if rss > self.rss + 256 {
            (self.rss, self.after, self.free, self.tasks) = (rss, after, free, tasks);
            self.live.clear();
            for class in 0..CLASSES {
                let (bytes, many) =
                    (BYTES_LIVE[class].load(Ordering::Relaxed), MANY_LIVE[class].load(Ordering::Relaxed));
                if bytes >= 128 << 10 {
                    self.live.push((least(class), many, bytes));
                }
            }
        }
    }

    fn say(&self) {
        let live: i64 = self.live.iter().map(|l| l.2).sum();
        eprintln!(
            "  peak after {:?}: {} KiB resident, {} KiB live in the sizes below, {} KiB of the budget in use, {} tasks",
            self.after,
            self.rss,
            live >> 10,
            BYTES.saturating_sub(self.free) >> 10,
            self.tasks
        );
        for (size, many, bytes) in &self.live {
            eprintln!("    from {size:>8} bytes: {many:>6} pieces, {:>6} KiB", bytes >> 10);
        }
        let at = self.line.iter().position(|l| l.0 >= self.after.as_millis()).unwrap_or(0);
        for (ms, rss, live, free, tasks) in self.line.iter().skip(at.saturating_sub(12)).take(24) {
            eprintln!(
                "    {ms:>6} ms: resident {rss:>6} KiB, live {live:>6} KiB, budget {:>6} KiB, {tasks} tasks",
                BYTES.saturating_sub(*free) >> 10
            );
        }
    }
}

const LIMIT_MIB: u64 = 48;
/// With two projects attacked at once: what the service's container has.
const CONTAINER_MIB: u64 = 64;
const ATTACKERS: usize = 1000;
/// Connections of each project to the database.
const POOL: usize = 8;

/// Set for the service's process: the Postgres it uses, and the schema that its projects expose.
const ATTACKED: &str = "OXA_DATA_ATTACKED";
/// Stands before what that process says to the test; the harness writes lines of its own.
const SAYS: &str = "service: ";

/// The variables of the allocator, as the image sets them (`Dockerfile`).
fn allocator() -> Vec<(&'static str, &'static str)> {
    let words = include_str!("../Dockerfile").lines().filter(|l| !l.starts_with('#')).flat_map(str::split_whitespace);
    let set: Vec<_> = words.filter(|w| w.starts_with("MIMALLOC_")).filter_map(|w| w.split_once('=')).collect();
    assert!(!set.is_empty());
    set
}

/// The service in its process.
struct Target {
    process: Child,
    says: BufReader<ChildStdout>,
    addr: SocketAddr,
    /// Of a signed-in user of project A, as large as a token may be.
    token: String,
    /// The kernel's group that the process has for itself.
    group: Option<PathBuf>,
}

impl Target {
    fn start(pg: &str, schema: &str) -> Self {
        let exe = std::env::current_exe().unwrap();
        let group = std::env::var_os("OXA_DATA_TEST_CGROUP").map(|all| Path::new(&all).join(schema));
        let mut command = match &group {
            Some(group) => {
                std::fs::create_dir(group).unwrap();
                // It enters the group before it is the service: all its memory is counted there.
                let mut sh = Command::new("sh");
                sh.args(["-c", r#"echo $$ > "$0/cgroup.procs" && exec "$@""#]).arg(group).arg(exe);
                sh
            }
            None => Command::new(exe),
        };
        let mut process = command
            .args(["--exact", "a_thousand_connections_do_not_take_the_memory", "--nocapture"])
            .env(ATTACKED, format!("{pg} {schema}"))
            .envs(allocator())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut says = BufReader::new(process.stdout.take().unwrap());
        let first = next_line(&mut says);
        let (addr, token) = first.split_once(' ').unwrap();
        Self { addr: addr.parse().unwrap(), token: token.to_owned(), process, says, group }
    }

    /// Bytes free in the service's budget now, and the fewest since it was asked last.
    fn free(&mut self) -> (usize, usize) {
        writeln!(self.process.stdin.as_mut().unwrap(), "free").unwrap();
        let said = next_line(&mut self.says);
        let (now, fewest) = said.split_once(' ').unwrap();
        (now.parse().unwrap(), fewest.parse().unwrap())
    }

    fn bytes_free(&mut self) -> usize {
        self.free().0
    }

    /// `peak`: it says what it held at its peak; `forget`: the peak counts from here.
    fn ask(&mut self, what: &str) {
        writeln!(self.process.stdin.as_mut().unwrap(), "{what}").unwrap();
        next_line(&mut self.says);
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
        if let Some(group) = &self.group {
            let _ = std::fs::remove_dir(group);
        }
    }
}

/// What a group of the kernel's holds, in KiB.
#[derive(Clone, Copy, Default)]
struct Held {
    all: u64,
    /// The buffers of its sockets.
    sockets: u64,
    anon: u64,
    files: u64,
}

impl Held {
    fn now(group: &Path) -> Option<Self> {
        let all = std::fs::read_to_string(group.join("memory.current")).ok()?.trim().parse::<u64>().ok()?;
        let stat = std::fs::read_to_string(group.join("memory.stat")).ok()?;
        let of = |name: &str| {
            let line = stat.lines().find_map(|l| l.strip_prefix(name)?.strip_prefix(' '));
            line.and_then(|n| n.parse::<u64>().ok()).unwrap_or(0) >> 10
        };
        Some(Self { all: all >> 10, sockets: of("sock"), anon: of("anon"), files: of("file") })
    }
}

impl std::fmt::Display for Held {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mib = |kib: u64| kib as f64 / 1024.0;
        let rest = self.all.saturating_sub(self.sockets + self.anon + self.files);
        write!(
            f,
            "{:.1} MiB ({:.1} of the process, {:.1} of files, {:.1} in sockets, {:.1} of the kernel's other)",
            mib(self.all),
            mib(self.anon),
            mib(self.files),
            mib(self.sockets),
            mib(rest)
        )
    }
}

/// Looks at a group every 10 ms.
struct Watch {
    stop: Arc<AtomicBool>,
    /// The most it held in all, the most in its sockets and the most without them, each with the rest of
    /// that moment.
    seen: std::thread::JoinHandle<[Held; 3]>,
}

impl Watch {
    fn start(group: PathBuf) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let until = stop.clone();
        let seen = std::thread::spawn(move || {
            let mut most = [Held::default(); 3];
            let by: [fn(&Held) -> u64; 3] = [|h| h.all, |h| h.sockets, |h| h.all - h.sockets.min(h.all)];
            while !until.load(Ordering::Relaxed) {
                if let Some(now) = Held::now(&group) {
                    for (most, by) in most.iter_mut().zip(by) {
                        if by(&now) > by(most) {
                            *most = now;
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            most
        });
        Self { stop, seen }
    }

    fn end(self) -> [Held; 3] {
        self.stop.store(true, Ordering::Relaxed);
        self.seen.join().unwrap()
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

/// The service's process: serves until the test is gone, and says how much of its budget is free when asked, and
/// how little was since the last time.
async fn attacked(what: &str) {
    let (pg, schema) = what.split_once(' ').unwrap();
    let signer = Signer::new();
    let service = common::service(pg, schema, &["a", "b"], POOL, &signer);
    let listener = oxa_data::listen("127.0.0.1:0".parse().unwrap()).unwrap();
    let mut objects = String::from("[");
    while objects.len() < 5700 {
        objects.push_str(r#"{"a":1},"#);
    }
    objects.push_str("{}]");
    println!("{SAYS}{} {}", listener.local_addr().unwrap(), signer.token("a", &objects));
    tokio::spawn(oxa_data::listener::serve(listener, service.clone(), std::future::pending()));
    let fewest = Arc::new(AtomicUsize::new(usize::MAX));
    let (looks, looked) = (service.clone(), fewest.clone());
    let peak = Arc::new(Mutex::new(Peak::default()));
    let (seen, runtime) = (peak.clone(), tokio::runtime::Handle::current());
    std::thread::spawn(move || {
        loop {
            let free = looks.bytes_free();
            looked.fetch_min(free, Ordering::Relaxed);
            seen.lock().unwrap().look(free, runtime.metrics().num_alive_tasks());
            std::thread::sleep(Duration::from_millis(1));
        }
    });
    let asked = move || {
        for line in std::io::stdin().lines() {
            let line = line.unwrap();
            if line == "peak" {
                peak.lock().unwrap().say();
            }
            if line != "free" {
                *peak.lock().unwrap() = Peak::default();
            }
            let now = service.bytes_free();
            println!("{SAYS}{now} {}", fewest.swap(usize::MAX, Ordering::Relaxed).min(now));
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

/// A header line with 31 KiB of value: with it a head is as large as the HTTP router lets through.
fn filler() -> &'static str {
    static FILLER: OnceLock<String> = OnceLock::new();
    FILLER.get_or_init(|| format!("x-fill: {}\r\n", "f".repeat(31 << 10)))
}

/// The same with a value of one byte and all the rest before it.
fn padding() -> &'static str {
    static PADDING: OnceLock<String> = OnceLock::new();
    PADDING.get_or_init(|| format!("x-fill:{}1\r\n", " ".repeat(31 << 10)))
}

/// As many header lines as a request may have beside its own.
fn many_lines() -> &'static str {
    static LINES: OnceLock<String> = OnceLock::new();
    LINES.get_or_init(|| (0..94).map(|i| format!("x-{i}: {i}\r\n")).collect())
}

/// Announces a 1 MiB body, sends the first `at_once` bytes of it as fast as they are taken and then
/// 4 KiB every 100 ms until the server answers or closes; the status it answered (0: none). `lines` stand in
/// its head beside those it needs.
async fn slow_sender(
    addr: SocketAddr,
    key: Option<&'static str>,
    at_once: usize,
    lines: &'static str,
    sent: Arc<AtomicUsize>,
) -> u16 {
    let Ok(mut s) = TcpStream::connect(addr).await else { return 0 };
    let key = key.map(|k| format!("apikey: {k}\r\n")).unwrap_or_default();
    let head = format!(
        "POST /rest/v1/notes HTTP/1.1\r\nhost: a.apps.test\r\n{key}content-type: application/json\r\n\
         content-length: {}\r\n",
        1 << 20
    );
    for part in [head.as_bytes(), lines.as_bytes(), b"\r\n"] {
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

/// Waits for all of a phase's clients.
async fn together(gate: &Barrier) {
    let _ = tokio::time::timeout(Duration::from_secs(20), gate.wait()).await;
}

/// Sends `first`, which is no whole request, and nothing more for `quiet`.
async fn begins(addr: SocketAddr, first: &'static str, quiet: Duration) {
    let Ok(mut s) = TcpStream::connect(addr).await else { return };
    let _ = s.write_all(first.as_bytes()).await;
    tokio::time::sleep(quiet).await;
}

/// Sends a request with the largest head to project `who` but for the head's last byte, and that one when all
/// have come so far: the status it is answered (0: none).
async fn finishes_with_all(addr: SocketAddr, who: &'static str, key: bool, gate: Arc<Barrier>) -> u16 {
    let key = if key { format!("apikey: pk{who}\r\n") } else { String::new() };
    let head = format!("GET /rest/v1/big?select=id&limit=1 HTTP/1.1\r\nhost: {who}.apps.test\r\n{key}");
    let begins = async {
        let mut s = TcpStream::connect(addr).await.ok()?;
        for part in [head.as_bytes(), filler().as_bytes(), b"connection: close\r\n\r"] {
            s.write_all(part).await.ok()?;
        }
        Some(s)
    };
    let begun = begins.await;
    together(&gate).await;
    // The service has read by now what it reads.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let ends = async {
        let mut s = begun?;
        s.write_all(b"\n").await.ok()?;
        let mut answer = Vec::new();
        s.read_to_end(&mut answer).await.ok()?;
        Some(status_of(&answer))
    };
    let status = tokio::time::timeout(Duration::from_secs(20), ends).await.ok().flatten().unwrap_or(0);
    together(&gate).await;
    status
}

/// Asks project `who` for a page of `rows` large rows and reads nothing of it while the others of the phase
/// finish: the status it is answered (0: none).
async fn holds_a_page(addr: SocketAddr, who: &'static str, rows: usize, gate: Arc<Barrier>) -> u16 {
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(4096).unwrap();
    let asks = async {
        let mut s = socket.connect(addr).await.ok()?;
        let req = format!(
            "GET /rest/v1/big?select=id,body&limit={rows} HTTP/1.1\r\nhost: {who}.apps.test\r\n\
             apikey: pk{who}\r\nconnection: close\r\n\r\n"
        );
        s.write_all(req.as_bytes()).await.ok()?;
        Some(s)
    };
    let asked = asks.await;
    // Its rows come from the database meanwhile.
    tokio::time::sleep(Duration::from_secs(1)).await;
    together(&gate).await;
    together(&gate).await;
    let Some(mut s) = asked else { return 0 };
    let mut head = [0u8; 12];
    let read = tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut head)).await;
    read.ok().and_then(Result::ok).map_or(0, |_| status_of(&head))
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
        self.target.free();
        self.target.ask("forget");
        let watch = self.target.group.clone().map(Watch::start);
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
        self.target.ask("peak");
        let ticks = self.target.ticks() - ticks;
        let used = (BYTES - self.target.free().1.min(BYTES)) >> 10;
        if let Some([all, sockets, own]) = watch.map(Watch::end) {
            eprintln!("{what}: the group at its most {all}; the most in sockets {sockets}; the most without {own}");
        }
        self.whole_again(what).await;
        let rss = self.target.mib("VmRSS:");
        eprintln!(
            "{what}: VmHWM {peak} MiB, VmRSS {rss} MiB afterwards, {used} KiB of the budget in use at the most, \
             {} ms of the processor",
            ticks * 10
        );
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

/// The two projects in turn.
fn who(i: usize) -> &'static str {
    if i.is_multiple_of(2) { "a" } else { "b" }
}

/// Large pages of both projects that nobody reads: the whole budget.
async fn pages_of_two(range: &mut Range, what: &str) {
    let addr = range.addr;
    let quiet = Duration::from_secs(5);
    let outcomes = range.phase(what, CONTAINER_MIB, false, |i| reads_nothing(addr, who(i), quiet)).await;
    eprintln!("{what}: answers {}", tally(&outcomes.iter().map(|o| o.0).collect::<Vec<_>>()));
}

/// Such pages have the whole budget; then all the others finish their heads in the same moment, half of them
/// without a key.
async fn heads_and_pages(range: &mut Range, what: &str) {
    const PAGES: usize = 10;
    let (addr, gate) = (range.addr, Arc::new(Barrier::new(range.attackers)));
    let client = |i: usize| {
        let (who, gate) = (who(i), gate.clone());
        async move {
            match i {
                // Four pages of 2 MB fit a project's share, and a part of another.
                0..8 => holds_a_page(addr, who, 1000, gate).await,
                8..PAGES => holds_a_page(addr, who, 600, gate).await,
                _ => finishes_with_all(addr, who, i % 4 < 2, gate).await,
            }
        }
    };
    let statuses = range.phase(what, CONTAINER_MIB, false, client).await;
    eprintln!("{what}: answers {}", tally(&statuses));
    let as_told = statuses.iter().all(|s| matches!(s, 200 | 401 | 503));
    range.expect(as_told, format!("{what}: {}", tally(&statuses)));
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

/// Two thousand tables, all but one of 30 columns, not the same ones for any two roles, so that none share a schema.
const MANY_TABLES: &str = "CREATE TABLE atk_many.big (id int8 PRIMARY KEY, body text); \
    INSERT INTO atk_many.big SELECT i, repeat('x', 2000) FROM generate_series(1, 1000) i; \
    ALTER TABLE atk_many.big ENABLE ROW LEVEL SECURITY; CREATE POLICY everyone ON atk_many.big USING (true); \
    DO $$BEGIN FOR t IN 1..1999 LOOP \
      EXECUTE format('CREATE TABLE atk_many.a_table_%s (%s)', t, \
        (SELECT string_agg(format('a_column_name_%s int', c), ', ') FROM generate_series(1, 30) c)); \
      EXECUTE format('ALTER TABLE atk_many.a_table_%s ENABLE ROW LEVEL SECURITY', t); END LOOP; END$$; \
    GRANT SELECT ON ALL TABLES IN SCHEMA atk_many TO anon, authenticated, service_role; \
    REVOKE SELECT ON atk_many.a_table_1 FROM anon; REVOKE SELECT ON atk_many.a_table_2 FROM authenticated";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_thousand_connections_do_not_take_the_memory() {
    if let Ok(what) = std::env::var(ATTACKED) {
        return attacked(&what).await;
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

    let target = Target::start(&pg, "atk");
    let addr = target.addr;
    // Both projects loaded before the attacks: B's first answer is not a cold one.
    assert_eq!(ask_b(addr).await.0, 200);
    let (status, _) = reads_nothing(addr, "a", Duration::ZERO).await;
    assert_eq!(status, 200, "a large page answers");
    let mut range = Range { addr, target, attackers, found: Vec::new() };
    range.whole_again("before").await;
    eprintln!("before: VmRSS {} MiB, VmHWM {} MiB", range.target.mib("VmRSS:"), range.target.mib("VmHWM:"));

    // What a connection takes: one that says nothing, one with half a head, and one whose request waits.
    let quiet = Duration::from_secs(2);
    for (what, first) in [("connections alone", ""), ("half a head", "GET /rest/v1/notes HTTP/1.1\r\nhost: ")] {
        range.phase(what, LIMIT_MIB, true, |_| begins(addr, first, quiet)).await;
    }
    let what = "requests that wait for a connection";
    let nap = |_| asks(addr, "a", "GET /rest/v1/rpc/nap HTTP/1.1\r\n".to_owned(), b"");
    let statuses = range.phase(what, LIMIT_MIB, true, nap).await;
    eprintln!("{what}: answers {}", tally(&statuses));

    // A client that sends its whole body gets its answer, however early it was refused.
    let mut prompt = tokio::task::JoinSet::new();
    for _ in 0..100 {
        prompt.spawn(slow_sender(addr, None, 1 << 20, "", Arc::default()));
    }
    let statuses = prompt.join_all().await;
    assert!(statuses.iter().all(|s| *s == 401), "1 MiB without a key, sent at once: {}", tally(&statuses));

    // Slow bodies: without a key and with A's publishable key; the first half at once; behind the largest heads,
    // and behind as many lines as a head may have.
    for (what, key, at_once, lines) in [
        ("slow bodies, no key", None, 0, ""),
        ("slow bodies, A's publishable key", Some("pka"), 0, ""),
        ("slow bodies, A's publishable key, half at once", Some("pka"), 512 << 10, ""),
        ("slow bodies behind the largest heads, no key", None, 0, filler()),
        ("slow bodies behind the largest heads, A's publishable key", Some("pka"), 0, filler()),
        ("slow bodies behind the largest heads of spaces, A's publishable key", Some("pka"), 0, padding()),
        ("slow bodies behind a hundred lines, A's publishable key", Some("pka"), 0, many_lines()),
    ] {
        let sent = Arc::new(AtomicUsize::new(0));
        let statuses =
            range.phase(what, LIMIT_MIB, true, |_| slow_sender(addr, key, at_once, lines, sent.clone())).await;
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
    pages_of_two(&mut range, "pages not read, two projects").await;
    heads_and_pages(&mut range, "the largest heads, all finished at once").await;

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

    // What is kept of the largest schema that is served, for each project. The other service is gone by then.
    let Range { target, mut found, .. } = range;
    drop(target);
    common::schema(&mut admin, "atk_many").await;
    common::run_sql(&mut admin, MANY_TABLES).await;
    let target = Target::start(&pg, "atk_many");
    let mut range = Range { addr: target.addr, target, attackers, found: Vec::new() };
    eprintln!("no schema yet: VmRSS {} MiB", range.target.mib("VmRSS:"));
    for who in ["a", "b"] {
        let started = Instant::now();
        let status = asks(range.addr, who, "GET /rest/v1/a_table_7?limit=1 HTTP/1.1\r\n".to_owned(), b"").await;
        let took = started.elapsed();
        let (now, peak) = (range.target.mib("VmRSS:"), range.target.mib("VmHWM:"));
        eprintln!(
            "project {who} with 2,000 tables of 30 columns: VmRSS {now} MiB, VmHWM {peak} MiB, loaded in {took:?}"
        );
        range.expect(status == 200, format!("a project with 2,000 tables: {status}"));
        range.expect(peak < LIMIT_MIB, format!("a project with 2,000 tables: a peak of {peak} MiB"));
    }
    // The most that there can be at once: both of them, and the budget and the connections in use.
    pages_of_two(&mut range, "pages not read, two projects of 2,000 tables").await;
    heads_and_pages(&mut range, "the largest heads, two projects of 2,000 tables").await;

    found.append(&mut range.found);
    assert!(found.is_empty(), "{found:#?}");
    drop(range);
    common::run_sql(&mut admin, "DROP SCHEMA atk CASCADE; DROP SCHEMA atk_many CASCADE").await;
    admin.close().await.unwrap();
}
