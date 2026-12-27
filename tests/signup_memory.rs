//! Many sign-ups at once whose `data` takes a hundred times its length once it is parsed (`http/weight.rs`), at a
//! project's API as it is: what the process takes of memory meanwhile. Alone in its file, because the memory is that of
//! the whole process.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;
#[path = "common/two_projects.rs"]
mod two_projects;

use std::collections::BTreeMap;
use std::io::Write;

use common::stack::api_host;
use futures_util::future::join_all;
use http::{Method, StatusCode};
use oxarium_backend::http::bodies::{BYTES_MAX, UNCOUNTED_MAX};
use oxarium_backend::http::weight;
use serde_json::{Value, json};
use two_projects::{PASSWORD, Site, site};

/// The server's allocator (`main.rs`).
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// So many at once, four of an address.
const AT_ONCE: usize = 200;

fn kib(what: &str) -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|line| line.starts_with(what)).unwrap();
    line.split_whitespace().nth(1).unwrap().parse().unwrap()
}

/// The most that the process has from here on; where that is not allowed, from its start.
fn from_here() {
    let _ = std::fs::write("/proc/self/clear_refs", "5");
}

fn body(name: &str, data: &str) -> String {
    format!(r#"{{"email":"{name}@example.test","password":"{PASSWORD}","data":{data}}}"#)
}

/// What the test keeps of an answer. All of them parsed would be the test's own memory, and it would count that as the
/// server's.
struct Said {
    status: StatusCode,
    /// It says when to come again.
    later: bool,
    text: String,
}

async fn sign_up(site: &Site, from: usize, body: String) -> Said {
    let (host, peer) = (api_host(&site.a), format!("198.51.100.{}:40000", from + 1));
    let key = [("apikey", site.a.as_str())];
    let answer = site.call_from(&peer, &host, Method::POST, "/auth/v1/signup", &key, Some(body)).await;
    let later = answer.headers.contains_key("retry-after");
    Said { status: answer.status, later, text: answer.text.chars().take(300).collect() }
}

/// What came of so many at once.
struct Round {
    /// Let in.
    entered: usize,
    /// No room, and when to come again.
    refused: usize,
    /// The most that the process had meanwhile (MiB).
    most: usize,
    /// How many answers there were of each status, and the first text of each.
    said: String,
}

async fn at_once(site: &Site, round: &str, data: &str) -> Round {
    from_here();
    let answers = join_all((0..AT_ONCE).map(|n| sign_up(site, n / 4, body(&format!("{round}{n}"), data)))).await;
    let most = kib("VmHWM:") >> 10;
    let entered = answers.iter().filter(|answer| answer.status == StatusCode::OK).count();
    let refused = answers.iter().filter(|answer| answer.status == StatusCode::SERVICE_UNAVAILABLE && answer.later);
    let refused = refused.count();
    let mut kinds: BTreeMap<u16, (usize, &str)> = BTreeMap::new();
    for answer in &answers {
        kinds.entry(answer.status.as_u16()).or_insert((0, &answer.text)).0 += 1;
    }
    let said = |(status, (n, text)): (&u16, &(usize, &str))| format!("{n} x {status}: {text}\n");
    Round { entered, refused, most, said: kinds.iter().map(said).collect() }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_sign_ups_with_much_data_stay_within_their_room() {
    // Shown when the test is red: why nobody was let in.
    let _ = tracing_subscriber::fmt().with_max_level(tracing::Level::WARN).with_test_writer().try_init();
    let site = site().await;
    let bodies = &site.stack.app.state.enduser.bodies;
    // Objects in objects, as many as 16 KiB of `data` hold: that is as much as an account may have.
    let within = format!("{}0{},", r#"{"":"#.repeat(100), "}".repeat(100));
    let worst = format!(r#"{{"a":[{}0]}}"#, within.repeat(32));
    let much = weight::parsed(worst.as_bytes(), |takes| takes.values > 2 << 20);
    assert!(worst.len() <= 16 * 1024 && much.is_some(), "{} bytes: {much:?}", worst.len());

    // What so many take in any case: their hashes, connections, mails.
    let few = at_once(&site, "few", r#"{"name":"Ana"}"#).await;
    assert!(few.entered > 0, "none of {AT_ONCE} was let in:\n{}", few.said);
    let ordinary = few.most;
    let Round { entered, refused, most, said } = at_once(&site, "many", &worst).await;
    assert_eq!(bodies.arriving(), (0, 0));
    // While they are there somebody else signs up as always.
    let (other, _) = tokio::join!(
        async {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            sign_up(&site, 100, body("other", r#"{"name":"Budi"}"#)).await
        },
        at_once(&site, "again", &worst)
    );
    assert_eq!(other.status, StatusCode::OK, "{}", other.text);

    // And what they would take.
    from_here();
    let all: Vec<Value> = (0..AT_ONCE).map(|_| serde_json::from_str(&worst).unwrap()).collect();
    let uncounted = kib("VmHWM:") >> 10;
    assert_eq!((all.len(), &all[0]["a"][32]), (AT_ONCE, &json!(0)));
    let room = (BYTES_MAX + AT_ONCE * UNCOUNTED_MAX) >> 20;
    let line = format!(
        "{AT_ONCE} sign-ups at once: {ordinary} MiB with ordinary data, {most} with much ({entered} let in, {refused} \
         refused), room for {room} more; {uncounted} if all of them were parsed\n"
    );
    // Not through `print!`: the harness shows that of a red test only.
    std::io::stderr().write_all(line.as_bytes()).unwrap();
    // How many there is room for depends on how fast the ones before them are done.
    assert!(entered > 0 && refused > 0 && entered + refused == AT_ONCE, "{line}{said}");
    // Eight more for what the allocator keeps.
    assert!(most <= ordinary + room + 8, "{line}");
    assert!(uncounted > ordinary + 2 * room, "the test proves nothing: {line}");
    drop(all);
    site.stack.teardown().await;
}
