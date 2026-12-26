//! What a long body of somebody who is signed in takes of memory once it is parsed: it counts by its length
//! (`http/uploads.rs`), so its values must not take many times that. Each route that takes long ones, at the worst that
//! fits into its limit.
//!
//! Each case has a process of its own (this binary again), whose memory is the measure, so that nothing freed earlier
//! is used again uncounted. What it took stands in the log of a run that is green, too.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)]

use std::any::Any;
use std::collections::BTreeMap;
use std::io::Write;
use std::process::Command;

use oxarium_backend::compute::model::{CreateDeploymentRequest, MigrationFileInput};
use oxarium_backend::db::model::{MigrationFilesRequest, QueryRequest};
use oxarium_backend::http::extract::parse_json;
use oxarium_backend::http::{DEPLOYMENT_BODY_LIMIT, QUERY_BODY_LIMIT, VARIABLE_BODY_LIMIT};
use oxarium_backend::service::variables::SetVariableRequest;
use serde::de::DeserializeOwned;
use serde_json::Value;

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

impl Case {
    fn body(&self, longest: usize) -> Vec<u8> {
        let [start, piece, end] = self.parts;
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

    /// Parses the longest body: KiB beside the body at the most, and once it is parsed.
    fn measure(&self) {
        // What the first one of a process makes stays.
        drop((self.parse)(&self.body(1_000)));
        let body = self.body(self.longest);
        // The peak counts from here; where that is not allowed, from the start: there was no higher one.
        let _ = std::fs::write("/proc/self/clear_refs", "5");
        let before = kib("VmRSS:");
        let value = (self.parse)(&body);
        let (most, then) = (kib("VmHWM:"), kib("VmRSS:"));
        println!("{SAYS}{} {}", most.saturating_sub(before), then.saturating_sub(before));
        drop((value, body));
    }
}

fn kib(what: &str) -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|line| line.starts_with(what)).unwrap();
    line.split_whitespace().nth(1).unwrap().parse().unwrap()
}

#[test]
fn a_parsed_body_is_about_as_long_as_it_was() {
    if let Ok(case) = std::env::var(CASE) {
        return CASES[case.parse::<usize>().unwrap()].measure();
    }
    let took = std::thread::scope(|threads| {
        let processes: Vec<_> = (0..CASES.len())
            .map(|case| {
                threads.spawn(move || {
                    let said = Command::new(std::env::current_exe().unwrap())
                        .args(["--exact", "a_parsed_body_is_about_as_long_as_it_was", "--nocapture"])
                        .env(CASE, case.to_string())
                        // As the server's unit and its image have it.
                        .env("MIMALLOC_PURGE_DELAY", "0")
                        .output()
                        .unwrap();
                    let said = String::from_utf8(said.stdout).unwrap();
                    let (_, took) = said.split_once(SAYS).unwrap_or_else(|| panic!("{}: {said}", CASES[case].name));
                    let mut took = took.split_whitespace().map(|kib| kib.parse::<usize>().unwrap());
                    [took.next().unwrap(), took.next().unwrap()]
                })
            })
            .collect();
        processes.into_iter().map(|process| process.join().unwrap()).collect::<Vec<_>>()
    });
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
        // Not through `print!`: the harness shows that of a red test only.
        std::io::stderr().write_all(line.as_bytes()).unwrap();
        // A text with an escape is written once on its way and once where it stays.
        if case.ours && (most > 2 * body + 2_048 || then > body + 1_024) {
            wrong.push(line);
        }
    }
    assert!(wrong.is_empty(), "too much memory: {wrong:#?}");
}
