//! What bodies take of memory (`http/uploads.rs`, `http/weight.rs`).
//!
//! A long one once it is parsed: it counts by its length, so its values must not take many times that. Each route that
//! takes long ones, at the worst that fits into its limit, in a process of its own (this binary again), whose memory is
//! the measure, so that nothing freed earlier is used again uncounted.
//!
//! A short one once it is parsed: its values may take a hundred times its length, and never more than is counted for
//! them.
//!
//! While it waits for room: nobody reads it, so the kernel holds what has come of it, and counts that to the server.
//!
//! What it took stands in the log of a run that is green, too.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)]

use std::any::Any;
use std::collections::BTreeMap;
use std::io::Write;
use std::process::Command;
use std::time::Duration;

use axum::Router;
use axum::extract::{DefaultBodyLimit, Request};
use axum::middleware::from_fn_with_state;
use axum::routing::post;
use oxarium_backend::compute::model::{CreateDeploymentRequest, MigrationFileInput};
use oxarium_backend::db::model::{MigrationFilesRequest, PutAccessRequest, QueryRequest};
use oxarium_backend::error::AppResult;
use oxarium_backend::http::answers::{Answers, BYTES_MAX};
use oxarium_backend::http::extract::{parse_json, read_body};
use oxarium_backend::http::inflight::{InFlight, Slot, limit};
use oxarium_backend::http::uploads::WAITING_MAX;
use oxarium_backend::http::weight;
use oxarium_backend::http::{DEPLOYMENT_BODY_LIMIT, QUERY_BODY_LIMIT, VARIABLE_BODY_LIMIT};
use oxarium_backend::service::alerts::RulesUpdate;
use oxarium_backend::service::enduser_auth::WorkspaceAuthUpdate;
use oxarium_backend::service::tokens::CreateTokenRequest;
use oxarium_backend::service::variables::SetVariableRequest;
use serde::de::DeserializeOwned;
use serde_json::Value;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

/// The server's allocator (`main.rs`).
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// Set for the process of a case: its number.
const CASE: &str = "OXARIUM_TEST_CASE";
/// Stands before what that process says; the harness writes lines of its own.
const SAYS: &str = "took: ";

struct Case {
    name: &'static str,
    longest: usize,
    /// The body: a start, a piece as often as there is room for it, and an end.
    parts: [&'static str; 3],
    parse: fn(&[u8]) -> Box<dyn Any>,
    /// `false`: not a type of ours, but one that keeps every entry, for comparison.
    ours: bool,
}

fn parsed<T: DeserializeOwned + 'static>(body: &[u8]) -> Box<dyn Any> {
    let Ok(value) = parse_json::<T>(body) else { panic!("not a request") };
    Box::new(value)
}

/// `#` in a piece is its number, so that names differ.
static CASES: [Case; 11] = [
    Case {
        name: "a deployment's migrations",
        longest: DEPLOYMENT_BODY_LIMIT,
        parts: [r#"{"source":{"migrations":["#, "{},", "{}]}}"],
        parse: parsed::<CreateDeploymentRequest>,
        ours: true,
    },
    Case {
        name: "a deployment's images",
        longest: DEPLOYMENT_BODY_LIMIT,
        parts: [r#"{"source":{"images":{"#, "\"#\":\"\",", "\"last\":\"\"}}}"],
        parse: parsed::<CreateDeploymentRequest>,
        ours: true,
    },
    Case {
        name: "a deployment's preview",
        longest: DEPLOYMENT_BODY_LIMIT,
        parts: [r#"{"preview":{"else":["#, r#"{"":0},"#, "0]}}"],
        parse: parsed::<CreateDeploymentRequest>,
        ours: true,
    },
    Case {
        name: "a deployment's seed",
        longest: DEPLOYMENT_BODY_LIMIT,
        parts: [r#"{"source":{"seed":"\n"#, "a", "\"}}"],
        parse: parsed::<CreateDeploymentRequest>,
        ours: true,
    },
    Case {
        name: "the files of migrations",
        longest: DEPLOYMENT_BODY_LIMIT,
        parts: [r#"{"files":["#, "{},", "{}]}"],
        parse: parsed::<MigrationFilesRequest>,
        ours: true,
    },
    Case {
        name: "a query",
        longest: QUERY_BODY_LIMIT,
        parts: [r#"{"sql":"\n"#, "a", "\"}"],
        parse: parsed::<QueryRequest>,
        ours: true,
    },
    Case {
        name: "a variable",
        longest: VARIABLE_BODY_LIMIT,
        parts: [r#"{"value":"\n"#, "a", "\"}"],
        parse: parsed::<SetVariableRequest>,
        ours: true,
    },
    Case {
        name: "every file of a list",
        longest: DEPLOYMENT_BODY_LIMIT,
        parts: ["[", "{},", "{}]"],
        parse: parsed::<Vec<MigrationFileInput>>,
        ours: false,
    },
    Case {
        name: "every image",
        longest: DEPLOYMENT_BODY_LIMIT,
        parts: ["{", "\"#\":\"\",", "\"last\":\"\"}"],
        parse: parsed::<BTreeMap<String, String>>,
        ours: false,
    },
    Case {
        name: "any JSON",
        longest: DEPLOYMENT_BODY_LIMIT,
        parts: ["[", r#"{"":0},"#, "0]"],
        parse: parsed::<Value>,
        ours: false,
    },
    Case {
        name: "any JSON of 64 KiB",
        longest: 64 << 10,
        parts: ["[", r#"{"":0},"#, "0]"],
        parse: parsed::<Value>,
        ours: false,
    },
];

/// A body of `longest` bytes at the most: a start, a piece as often as there is room for it, and an end.
fn filled([start, piece, end]: [&str; 3], longest: usize) -> Vec<u8> {
    let mut body = Vec::with_capacity(longest);
    body.extend_from_slice(start.as_bytes());
    for n in 0.. {
        let numbered = piece.contains('#').then(|| piece.replace('#', &n.to_string()));
        let piece = numbered.as_deref().unwrap_or(piece);
        if body.len() + piece.len() + end.len() > longest {
            break;
        }
        body.extend_from_slice(piece.as_bytes());
    }
    body.extend_from_slice(end.as_bytes());
    body
}

/// Parses the longest body `copies` times and keeps all of them: KiB beside the body at the most, and once they are
/// parsed.
fn measure(parts: [&str; 3], longest: usize, copies: usize, parse: fn(&[u8]) -> Box<dyn Any>) {
    // What the first one of a process makes stays.
    drop(parse(&filled(parts, 1_000)));
    let body = filled(parts, longest);
    let mut values = Vec::with_capacity(copies);
    // The peak counts from here; where that is not allowed, from the start: there was no higher one.
    let _ = std::fs::write("/proc/self/clear_refs", "5");
    let before = kib("VmRSS:");
    values.extend((0..copies).map(|_| parse(&body)));
    let (most, then) = (kib("VmHWM:"), kib("VmRSS:"));
    println!("{SAYS}{} {}", most.saturating_sub(before), then.saturating_sub(before));
    drop((values, body));
}

/// What `cases` processes say, each of which runs the test `name` for one of them ([`measure`]).
fn processes(name: &str, cases: usize) -> Vec<[usize; 2]> {
    std::thread::scope(|threads| {
        let processes: Vec<_> = (0..cases)
            .map(|case| {
                threads.spawn(move || {
                    let said = Command::new(std::env::current_exe().unwrap())
                        .args(["--exact", name, "--nocapture"])
                        .env(CASE, case.to_string())
                        // As the server's unit and its image have it.
                        .env("MIMALLOC_PURGE_DELAY", "0")
                        .output()
                        .unwrap();
                    let said = String::from_utf8(said.stdout).unwrap();
                    let (_, took) = said.split_once(SAYS).unwrap_or_else(|| panic!("case {case}: {said}"));
                    let mut took = took.split_whitespace().map(|kib| kib.parse::<usize>().unwrap());
                    [took.next().unwrap(), took.next().unwrap()]
                })
            })
            .collect();
        processes.into_iter().map(|process| process.join().unwrap()).collect()
    })
}

/// The case that this process is started for, if it is.
fn case() -> Option<usize> {
    std::env::var(CASE).ok().map(|case| case.parse().unwrap())
}

fn kib(what: &str) -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|line| line.starts_with(what)).unwrap();
    line.split_whitespace().nth(1).unwrap().parse().unwrap()
}

/// Not through `print!`: the harness shows that of a red test only.
fn say(line: &str) {
    std::io::stderr().write_all(line.as_bytes()).unwrap();
}

#[test]
fn a_parsed_body_is_about_as_long_as_it_was() {
    if let Some(case) = case() {
        let Case { longest, parts, parse, .. } = &CASES[case];
        return measure(*parts, *longest, 1, *parse);
    }
    let took = processes("a_parsed_body_is_about_as_long_as_it_was", CASES.len());
    let mut wrong = Vec::new();
    for (case, [most, then]) in CASES.iter().zip(took) {
        let body = case.longest >> 10;
        let mib = |kib: usize| kib as f64 / 1024.0;
        let line = format!(
            "{}{}, {} KiB: {:.1} MiB beside it while it is parsed, {:.1} MiB then\n",
            case.name,
            if case.ours { "" } else { " (for comparison)" },
            body,
            mib(most),
            mib(then)
        );
        say(&line);
        // A text with an escape is written once on its way and once where it stays.
        if case.ours && (most > 2 * body + 2_048 || then > body + 1_024) {
            wrong.push(line);
        }
    }
    assert!(wrong.is_empty(), "too much memory: {wrong:#?}");
}

/// What a request's JSON may look like at its worst: a name, its parts, and what it is parsed into.
type Shape = (&'static str, [String; 3], fn(&[u8]) -> Box<dyn Any>);

/// Our own types stand here where one has a list of them: such an entry is as large as the type.
fn shapes() -> [Shape; 15] {
    let any = parsed::<Value>;
    let list = |piece: &str| ["[".to_owned(), piece.to_owned(), "0]".to_owned()];
    let within = |open: &str, close: &str| list(&format!("{}0{},", open.repeat(100), close.repeat(100)));
    let of = |field: &str, piece: &str, end: &str| [format!("{{\"{field}\":["), piece.to_owned(), format!("{end}]}}")];
    [
        ("objects of one name", list("{\"\":0},"), any),
        ("objects in objects", within("{\"\":", "}"), any),
        ("lists of one entry", list("[0],"), any),
        ("lists in lists", within("[", "]"), any),
        ("lists of five", list("[0,0,0,0,0],"), any),
        ("numbers", list("0,"), any),
        ("texts of one letter", list("\"a\","), any),
        ("texts", list(&format!("\"{}\",", "a".repeat(65))), any),
        ("empty objects", list("{},"), any),
        ("names in one object", ["{".into(), "\"#\":0,".into(), "\"last\":0}".into()], any),
        ("names with texts", ["{".into(), "\"#\":\"a\",".into(), "\"last\":0}".into()], any),
        ("rules of alerts", of("data", "{},", "{}"), parsed::<RulesUpdate>),
        ("grants", of("grants", "{},", "{}"), parsed::<PutAccessRequest>),
        ("scopes", of("scopes", "\"\",", "\"\""), parsed::<CreateTokenRequest>),
        ("providers", of("providers", "{\"key\":\"\"},", "{\"key\":\"\"}"), parsed::<WorkspaceAuthUpdate>),
    ]
}

/// The longest that a stranger may send to a project's sign-in, and the longest short one anywhere.
const SHORT: [usize; 2] = [24 << 10, 64 << 10];
/// So many at once: more than what the allocator takes for its own.
const COPIES: usize = 8;

#[test]
fn no_values_take_more_than_is_counted_for_them() {
    let shapes = shapes();
    if let Some(case) = case() {
        let (_, [start, piece, end], parse) = &shapes[case / SHORT.len()];
        return measure([start, piece, end], SHORT[case % SHORT.len()], COPIES, *parse);
    }
    let took = processes("no_values_take_more_than_is_counted_for_them", shapes.len() * SHORT.len());
    let mut wrong = Vec::new();
    for (case, [most, then]) in took.into_iter().enumerate() {
        let (name, [start, piece, end], _) = &shapes[case / SHORT.len()];
        let body = filled([start, piece, end], SHORT[case % SHORT.len()]);
        // The body itself is counted with them, and is not in the measure.
        let counted = (weight::parsed(&body, |_| true).unwrap().all - body.len()) >> 10;
        let (most, then) = (most / COPIES, then / COPIES);
        let line = format!(
            "{name}, {} KiB: {counted} KiB counted, {most} beside it while it is parsed, {then} then\n",
            body.len() >> 10
        );
        say(&line);
        if most > counted {
            wrong.push(line);
        }
    }
    assert!(wrong.is_empty(), "more than is counted: {wrong:#?}");
}

/// Answers how long the body was.
async fn read(req: Request) -> AppResult<String> {
    if let (Some(slot), Some(name)) = (req.extensions().get::<Slot>(), req.headers().get("x-person")) {
        slot.note_person(Uuid::from_bytes([name.as_bytes()[0]; 16]));
    }
    Ok(read_body(req).await?.len().to_string())
}

/// KiB that the kernel holds for each connection of the server at `port`: what has come and nobody has read, and what
/// it keeps ready for more. `None` where there is no `ss`.
fn in_the_kernel(port: u16) -> Option<Vec<usize>> {
    let said = Command::new("ss").args(["-tmnH", "sport", "=", &format!(":{port}")]).output().ok()?;
    let said = String::from_utf8(said.stdout).unwrap();
    let held = said.split("skmem:(").skip(1).map(|rest| {
        let numbers = rest.split(')').next().unwrap();
        let bytes = |name| -> usize {
            numbers.split(',').find_map(|number| number.strip_prefix(name)?.parse().ok()).unwrap_or(0)
        };
        (bytes("r") + bytes("f") + bytes("w")) >> 10
    });
    Some(held.collect())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn bodies_that_wait_for_room_take_little() {
    let answers = Answers::default();
    let in_flight = InFlight::new("test", "/", 1_024).with_answers(answers.clone());
    let app = Router::new()
        .route("/", post(read))
        .layer(DefaultBodyLimit::max(DEPLOYMENT_BODY_LIMIT))
        .layer(from_fn_with_state(in_flight.clone(), limit));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(oxarium_backend::server::serve(listener, app, std::future::pending()));
    let until = async |waiting: usize| {
        // One that has found room gives its slot back before that.
        while in_flight.in_flight() != waiting || (waiting == 0 && answers.held() > 0) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    // As many as may wait, and few where a connection takes a while; the bytes that each sends at once.
    for (clients, piece) in [(WAITING_MAX, 1 << 20), (WAITING_MAX, 1_448), (8, 100), (8, 1)] {
        let room = answers.begin(None);
        assert!(room.grow(BYTES_MAX));
        let before = kib("VmRSS:");
        let mut waiting = Vec::new();
        for n in 0..clients {
            let mut client = TcpStream::connect(addr).await.unwrap();
            client.set_nodelay(true).unwrap();
            let name = ["a", "b", "c", "d"][n * 4 / clients];
            let head = format!(
                "POST / HTTP/1.1\r\nhost: a\r\nx-person: {name}\r\ncontent-length: {DEPLOYMENT_BODY_LIMIT}\r\n\r\n"
            );
            client.write_all(head.as_bytes()).await.unwrap();
            waiting.push(client);
        }
        until(clients).await;
        let sends = vec![b'a'; piece];
        for client in &mut waiting {
            // As much as the kernel takes; what this side's own holds counts to the client.
            for _ in 0..(1 << 20) / piece.max(8) {
                let sent = tokio::time::timeout(Duration::from_millis(20), client.write(&sends)).await;
                if !sent.is_ok_and(|sent| sent.is_ok()) {
                    break;
                }
            }
        }
        let process = kib("VmRSS:").saturating_sub(before) / clients;
        let Some(held) = in_the_kernel(addr.port()) else { return say("no `ss` here: not measured\n") };
        assert_eq!((held.len(), in_flight.in_flight()), (clients, clients));
        let (most, sum) = (held.iter().max().unwrap(), held.iter().sum::<usize>());
        say(&format!(
            "a body that waits, sent {piece} bytes at a time: {most} KiB of the kernel at the most, {} on average, and \
             {process} KiB of the process\n",
            sum / clients
        ));
        // As much as a socket may hold that nobody has read, 10 MiB of all that may wait. What comes byte by byte is
        // only said: each byte has a buffer of its own, and how many a connection may have is up to the machine.
        assert!(piece == 1 || (*most <= 192 && sum / clients * WAITING_MAX <= 12 << 10), "{held:?}");
        drop((waiting, room));
        until(0).await;
    }
}
