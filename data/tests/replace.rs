//! Instances that replace each other while requests keep coming (`OXA_DATA_TEST_PG`, as `common`): the old one
//! still answers what was on its way to it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stderr)]

mod common;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::Signer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

struct Instance {
    addr: SocketAddr,
    stop: oneshot::Sender<()>,
    ended: JoinHandle<()>,
}

async fn start(pg: &str) -> Instance {
    let service = common::service(pg, "replace_test", &["a"], 4, &Signer::new());
    let listener = oxa_data::listen("127.0.0.1:0".parse().unwrap(), oxa_data::Receive::Little).unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let ended = tokio::spawn(oxa_data::listener::serve(listener, service, async move {
        let _ = stopped.await;
    }));
    // Its schema cache is loaded before it gets requests, as behind a readiness check.
    assert!(matches!(one(addr, Duration::ZERO).await, Some(200)), "a new instance answers");
    Instance { addr, stop, ended }
}

const ASK: &str = "GET /rest/v1/notes?select=id&limit=1 HTTP/1.1\r\nhost: a.apps.test\r\napikey: pka\r\n";

/// One request on a connection of its own, sent `later` than it was opened: the status, or `None` when nobody
/// answered.
async fn one(addr: SocketAddr, later: Duration) -> Option<u16> {
    let mut s = TcpStream::connect(addr).await.ok()?;
    if !later.is_zero() {
        tokio::time::sleep(later).await;
    }
    s.write_all(format!("{ASK}connection: close\r\n\r\n").as_bytes()).await.ok()?;
    let mut answer = Vec::new();
    s.read_to_end(&mut answer).await.ok()?;
    std::str::from_utf8(answer.get(9..12)?).ok()?.parse().ok()
}

/// The next answer on a connection that stays open: its status, and whether the server ends the connection.
async fn next(s: &mut TcpStream) -> Option<(u16, bool)> {
    s.write_all(format!("{ASK}\r\n").as_bytes()).await.ok()?;
    let mut answer = Vec::new();
    let mut part = [0u8; 1024];
    loop {
        let n = s.read(&mut part).await.ok().filter(|n| *n > 0)?;
        answer.extend_from_slice(&part[..n]);
        let text = String::from_utf8_lossy(&answer).to_ascii_lowercase();
        let Some((head, body)) = text.split_once("\r\n\r\n") else { continue };
        let length = head.lines().find_map(|l| l.strip_prefix("content-length: "))?.parse::<usize>().ok()?;
        if body.len() >= length {
            return Some((head.get(9..12)?.parse().ok()?, head.contains("connection: close")));
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn instances_replace_each_other_and_every_request_is_answered() {
    let Some(pg) = common::pg() else { return };
    let mut admin = common::admin(&pg).await;
    common::platform(&mut admin).await;
    common::schema(&mut admin, "replace_test").await;
    let table = "CREATE TABLE replace_test.notes (id int8 PRIMARY KEY); INSERT INTO replace_test.notes VALUES (1); \
        ALTER TABLE replace_test.notes ENABLE ROW LEVEL SECURITY; \
        CREATE POLICY everyone ON replace_test.notes USING (true); GRANT SELECT ON replace_test.notes TO anon";
    common::run_sql(&mut admin, table).await;

    let mut old = start(&pg).await;
    let current = Arc::new(Mutex::new(old.addr));
    let stop = Arc::new(AtomicBool::new(false));
    let (answered, lost) = (Arc::new(AtomicUsize::new(0)), Arc::new(Mutex::new(Vec::new())));
    let mut clients = tokio::task::JoinSet::new();
    for i in 0..32u64 {
        let (current, stop, answered, lost) = (current.clone(), stop.clone(), answered.clone(), lost.clone());
        clients.spawn(async move {
            let mut kept: Option<TcpStream> = None;
            while !stop.load(Ordering::Relaxed) {
                let addr = *current.lock().unwrap();
                // Three of four open a connection for each request and send it a little later; one keeps its own.
                let (kind, status) = if i % 4 < 3 {
                    (["at once", "after 5 ms", "after 50 ms"][i as usize % 4], {
                        one(addr, Duration::from_millis([0, 5, 50][i as usize % 4])).await
                    })
                } else {
                    let mut s = match kept.take() {
                        Some(s) => s,
                        None => TcpStream::connect(addr).await.unwrap(),
                    };
                    let got = next(&mut s).await;
                    if let Some((_, false)) = got {
                        kept = Some(s);
                    }
                    ("kept open", got.map(|g| g.0))
                };
                match status {
                    Some(200) => {
                        answered.fetch_add(1, Ordering::Relaxed);
                    }
                    other => lost.lock().unwrap().push((kind, other)),
                }
            }
        });
    }
    for _ in 0..10 {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let new = start(&pg).await;
        *current.lock().unwrap() = new.addr;
        let replaced = std::mem::replace(&mut old, new);
        let _ = replaced.stop.send(());
        tokio::time::timeout(Duration::from_secs(12), replaced.ended).await.expect("it ends").unwrap();
    }
    stop.store(true, Ordering::Relaxed);
    while let Some(client) = clients.join_next().await {
        client.unwrap();
    }
    let lost = std::mem::take(&mut *lost.lock().unwrap());
    eprintln!("ten replacements: {} answered, {} not", answered.load(Ordering::Relaxed), lost.len());
    assert!(answered.load(Ordering::Relaxed) > 500, "requests came all the time");
    assert!(lost.is_empty(), "unanswered: {:?}", &lost[..lost.len().min(20)]);
    let _ = old.stop.send(());
    common::run_sql(&mut admin, "DROP SCHEMA replace_test CASCADE").await;
}
