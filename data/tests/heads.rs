//! What a request's head takes, through the service's own listener (`OXA_DATA_TEST_PG`, as `common`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stderr)]

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use oxa_data::budget::{BYTES, HEADS, READER};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Instant, sleep, timeout};

const NOTES: &str = "CREATE TABLE notes (id int8 PRIMARY KEY, body text); \
    ALTER TABLE notes ENABLE ROW LEVEL SECURITY; CREATE POLICY everyone ON notes USING (true); \
    GRANT SELECT, INSERT ON notes TO anon";

/// The head of a request to `notes` with `lines` beside those it needs.
fn head(method: &str, lines: &str) -> String {
    format!("{method} /rest/v1/notes?select=id HTTP/1.1\r\nhost: a.apps.test\r\napikey: pka\r\n{lines}\r\n")
}

async fn sends(addr: SocketAddr, text: &str) -> TcpStream {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(text.as_bytes()).await.unwrap();
    s
}

/// The status of the next answer, when it comes `within` that time.
async fn status(s: &mut TcpStream, within: Duration) -> Option<u16> {
    let mut first = [0u8; 12];
    timeout(within, s.read_exact(&mut first)).await.ok()?.unwrap();
    std::str::from_utf8(&first[9..]).unwrap().parse().ok()
}

/// A head takes the buffer it was read into, whatever stands in it.
#[tokio::test]
async fn a_head_is_charged_for_what_was_read_of_it() {
    let Some((_admin, service)) = common::project("heads_weight", NOTES, 2).await else { return };
    let listener = oxa_data::listen("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(oxa_data::listener::serve(listener, service.clone(), std::future::pending()));
    let used = async |expected: usize| {
        let until = Instant::now() + Duration::from_secs(5);
        while BYTES - service.bytes_free() != expected && Instant::now() < until {
            sleep(Duration::from_millis(5)).await;
        }
        BYTES - service.bytes_free()
    };
    let body = r#"{"id":1}"#;
    let mut id = 0;
    for (fill, takes) in [(10, 0), (12 << 10, 32 << 10), (31 << 10, 64 << 10)] {
        for value in ["f".repeat(fill), format!("{}f", " ".repeat(fill))] {
            id += 1;
            let lines =
                format!("content-type: application/json\r\ncontent-length: {}\r\nx-fill:{value}\r\n", body.len());
            let mut s = sends(addr, &head("POST", &lines)).await;
            // It waits for its body now.
            let held = takes + READER;
            assert_eq!(used(held).await, held, "{fill} bytes, {:?} first", &value[..1]);
            s.write_all(body.replace('1', &id.to_string()).as_bytes()).await.unwrap();
            assert_eq!(status(&mut s, Duration::from_secs(5)).await, Some(201));
            assert_eq!(used(0).await, 0, "answered");
        }
    }
}

/// So many larger heads are read at a time. One more waits for its turn, and nothing else does.
#[tokio::test]
async fn larger_heads_take_turns() {
    let Some((_admin, service)) = common::project("heads_turns", NOTES, 2).await else { return };
    let listener = oxa_data::listen("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(oxa_data::listener::serve(listener, service.clone(), std::future::pending()));
    let (soon, moment) = (Duration::from_secs(5), Duration::from_millis(300));
    let large = head("GET", &format!("x-fill: {}\r\n", "f".repeat(31 << 10)));
    let (begin, last) = large.split_at(large.len() - 1);
    let mut open = Vec::new();
    for _ in 0..HEADS {
        open.push(sends(addr, begin).await);
    }
    sleep(moment).await;
    let mut next = sends(addr, &large).await;
    assert_eq!(status(&mut next, moment).await, None, "one more waits");

    assert_eq!(status(&mut sends(addr, &head("GET", "")).await, soon).await, Some(200), "an ordinary one does not");
    let rows: Vec<String> = (1..=3000).map(|i| format!(r#"{{"id":{i},"body":"a text"}}"#)).collect();
    let body = format!("[{}]", rows.join(","));
    let lines = format!("content-type: application/json\r\ncontent-length: {}\r\n", body.len());
    let mut writes = sends(addr, &(head("POST", &lines) + &body)).await;
    assert_eq!(status(&mut writes, soon).await, Some(201), "nor one with a large body");

    // One comes to its end, and then one goes away.
    let mut first = open.remove(0);
    first.write_all(last.as_bytes()).await.unwrap();
    assert_eq!(status(&mut first, soon).await, Some(200));
    assert_eq!(status(&mut next, soon).await, Some(200));
    open.push(sends(addr, begin).await);
    sleep(moment).await;
    let mut next = sends(addr, &large).await;
    assert_eq!(status(&mut next, moment).await, None);
    drop(open.pop());
    assert_eq!(status(&mut next, soon).await, Some(200));
}
