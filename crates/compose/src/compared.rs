//! The same files read by Docker Compose and by this crate, service by service.
//!
//! `COMPOSE_BIN` is the `docker-compose` binary to ask. `COMPOSE_FILES` is a folder with one folder
//! an app and a `docker-compose.yml` in each; without it only the files below are compared. Each
//! file is read twice: with a value for every name, and without any.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{Map, Value as Json, json};

use crate::file::File;
use crate::finding::{Code, Finding};
use crate::interpolate::How;
use crate::plan::{Given, Plan, Question, Reason};
use crate::service::{Condition, Service, Start};
use crate::units::{self, Port};
use crate::yaml::Tree;

/// What the collection may not have: the corners of the format, each behind a line `### name`.
const CORNERS: &str = include_str!("../tests/corners.yml");

/// Every name in a text, whether it is used or not.
fn names(text: &str) -> Vec<String> {
    let mut all = Vec::new();
    for part in text.split('$').skip(1) {
        let part = part.strip_prefix('{').unwrap_or(part);
        let name: String = part.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
        let fits = !name.starts_with(|c: char| c.is_ascii_digit()) && !name.is_empty();
        // These steer Compose itself.
        if fits && !name.starts_with("COMPOSE_") && !name.starts_with("DOCKER_") && !all.contains(&name) {
            all.push(name);
        }
    }
    all
}

struct Compose {
    bin: PathBuf,
    folder: PathBuf,
}

impl Compose {
    /// What Compose says about a file: its services and what they share, or why it refuses it.
    fn ask(&self, text: &str, values: &BTreeMap<String, String>) -> Result<Json, String> {
        let write = |name: &str, text: &str| {
            std::fs::write(self.folder.join(name), text).unwrap_or_else(|e| panic!("{name}: {e}"));
        };
        write("docker-compose.yml", text);
        let lines: Vec<String> = values.iter().map(|(name, value)| format!("{name}={value}\n")).collect();
        write("values.env", &lines.concat());
        let output = Command::new(&self.bin)
            .args(["--project-name", "p", "--env-file", "values.env", "-f", "docker-compose.yml", "config"])
            .args(["--format", "json", "--no-env-resolution"])
            .current_dir(&self.folder)
            .env_clear()
            .env("DOCKER_CONFIG", &self.folder)
            .output()
            .unwrap_or_else(|e| panic!("{}: {e}", self.bin.display()));
        let said = String::from_utf8_lossy(&output.stderr);
        if !output.status.success() {
            return Err(said.lines().filter(|l| !l.contains("level=warning")).collect::<Vec<_>>().join(" "));
        }
        let text = String::from_utf8_lossy(&output.stdout).replace("$$", "$");
        serde_json::from_str(&text).map_err(|e| format!("no JSON: {e}"))
    }
}

/// Compose's service in the words of [`ours`].
fn theirs(service: &Json, all: &Json) -> Map<String, Json> {
    let mut out = Map::new();
    let mut put = |key: &str, value: Json| {
        let empty = match &value {
            Json::Null => true,
            Json::Array(list) => list.is_empty() && !matches!(key, "command" | "entrypoint"),
            Json::Object(map) => map.is_empty(),
            _ => false,
        };
        if !empty {
            out.insert(key.to_owned(), value);
        }
    };
    for key in [
        "image",
        "command",
        "entrypoint",
        "user",
        "working_dir",
        "stop_signal",
        "stop_grace_period",
        "shm_size",
        "hostname",
        "environment",
        "restart",
    ] {
        put(key, service[key].clone());
    }
    let resources = &service["deploy"]["resources"];
    let limits = &resources["limits"];
    let first = |one: &Json, other: &Json| if one.is_null() { other.clone() } else { one.clone() };
    put("memory", first(&service["mem_limit"], &limits["memory"]));
    put("reserved", first(&service["mem_reservation"], &resources["reservations"]["memory"]));
    put("cpus", first(&service["cpus"], &limits["cpus"]).as_f64().into());
    let list = |key: &str| service[key].as_array().cloned().unwrap_or_default();
    let kind = |volume: &Json| volume["type"].as_str().unwrap_or_default().to_owned();
    let volumes: Vec<Json> = list("volumes")
        .iter()
        .filter(|v| kind(v) == "volume" && v["target"].as_str().is_some_and(|t| t.starts_with('/')))
        .map(|v| json!([v["source"], v["target"], v["read_only"] == true]))
        .collect();
    put("volumes", volumes.into());
    let of_the_server = list("volumes").iter().filter(|v| kind(v) == "bind").count();
    put("paths of the server", if of_the_server == 0 { Json::Null } else { of_the_server.into() });
    let long = |v: &Json| {
        let size = v["tmpfs"]["size"].as_str().and_then(|s| s.parse::<i64>().ok());
        json!([v["target"], size])
    };
    let mut tmpfs: Vec<Json> = list("volumes").iter().filter(|v| kind(v) == "tmpfs").map(long).collect();
    tmpfs.extend(list("tmpfs").iter().filter_map(Json::as_str).map(|text| {
        let (path, options) = text.split_once(':').unwrap_or((text, ""));
        let size = options.split(',').find_map(|o| o.strip_prefix("size=")).and_then(units::bytes);
        json!([units::clean(path), size])
    }));
    put("tmpfs", sorted(tmpfs));
    let mut files = Vec::new();
    for (key, folder) in [("configs", "/"), ("secrets", "/run/secrets/")] {
        files.extend(list(key).iter().map(|f| {
            let (source, target) = (f["source"].as_str().unwrap_or_default(), f["target"].as_str());
            let target = target.map_or_else(|| format!("{folder}{source}"), str::to_owned);
            let target = if target.starts_with('/') { target } else { format!("{folder}{target}") };
            json!([target, f["mode"], all[key][source]["content"]])
        }));
    }
    put("files", sorted(files));
    let ports: Vec<Json> =
        list("ports").iter().map(|p| json!([p["host_ip"], p["published"], p["target"], p["protocol"]])).collect();
    put("ports", sorted(ports));
    let expose = list("expose");
    let expose = expose.iter().filter_map(Json::as_str).filter(|e| !e.is_empty());
    put("expose", expose.map(|e| Json::from(e.trim_end_matches("/tcp"))).collect::<Vec<_>>().into());
    let depends_on: Map<String, Json> = service["depends_on"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(name, d)| (name.clone(), json!([d["condition"], d["required"]])))
        .collect();
    put("depends_on", depends_on.into());
    let mut health = service["healthcheck"].clone();
    if health["test"] == json!(["NONE"]) {
        health = json!({"disable": true});
    }
    put("healthcheck", health);
    let networks = service["networks"].as_object();
    let own = service["network_mode"].is_null();
    put("networks", networks.filter(|_| own).map_or(Json::Null, |n| n.keys().cloned().collect()));
    let mut names: Vec<Json> = service["container_name"].as_str().map(Json::from).into_iter().collect();
    for network in networks.into_iter().flat_map(Map::values) {
        names.extend(network["aliases"].as_array().cloned().unwrap_or_default());
    }
    put("names", sorted(names));
    out
}

/// In one order, each once: Compose sorts what it prints from a map.
fn sorted(mut list: Vec<Json>) -> Json {
    list.sort_by_key(ToString::to_string);
    list.dedup();
    list.into()
}

/// `1h0m0s`, as Go writes a time.
fn time(ns: i64) -> String {
    let (sign, ns) = (if ns < 0 { "-" } else { "" }, ns.unsigned_abs());
    let unit = |ns: u64, of: u64, unit: &str| {
        let text = format!("{}.{:09}", ns / of, (ns % of) * (1_000_000_000 / of));
        format!("{sign}{}{unit}", text.trim_end_matches('0').trim_end_matches('.'))
    };
    match ns {
        0 => "0s".into(),
        1..1_000 => unit(ns, 1, "ns"),
        1_000..1_000_000 => unit(ns, 1_000, "µs"),
        1_000_000..1_000_000_000 => unit(ns, 1_000_000, "ms"),
        _ => {
            let s = ns / 1_000_000_000;
            let part = ns % 1_000_000_000;
            let part = format!(".{part:09}");
            let seconds = format!("{}{}s", s % 60, part.trim_end_matches('0').trim_end_matches('.'));
            match (s / 3600, s / 60 % 60) {
                (0, 0) => format!("{sign}{seconds}"),
                (0, minutes) => format!("{sign}{minutes}m{seconds}"),
                (hours, minutes) => format!("{sign}{hours}h{minutes}m{seconds}"),
            }
        }
    }
}

fn each_port(port: &Port) -> Vec<Json> {
    let ip = port.ip.map(|ip| ip.to_string());
    let (first, last) = port.container;
    (first..=last)
        .map(|target| {
            let published = port.host.map(|(from, to)| match first == last && from != to {
                true => format!("{from}-{to}"),
                false => (from + (target - first)).to_string(),
            });
            json!([ip, published, target, port.protocol])
        })
        .collect()
}

/// A number of CPUs as Compose has it: with the digits of a small float.
fn small(number: f64) -> Json {
    (number as f32).to_string().parse::<f64>().map_or(Json::Null, |n| if n == 0.0 { Json::Null } else { n.into() })
}

fn ours(service: &Service) -> Map<String, Json> {
    let mut out = Map::new();
    let mut put = |key: &str, value: Json| {
        let empty = match &value {
            Json::Null => true,
            Json::Array(list) => list.is_empty() && !matches!(key, "command" | "entrypoint"),
            Json::Object(map) => map.is_empty(),
            _ => false,
        };
        if !empty {
            out.insert(key.to_owned(), value);
        }
    };
    let text = |text: &Option<Arc<str>>| text.as_deref().map_or(Json::Null, Json::from);
    let words = |words: &Option<Vec<Arc<str>>>| {
        words.as_ref().map_or(Json::Null, |w| w.iter().map(|w| Json::from(&**w)).collect::<Vec<_>>().into())
    };
    let size = |bytes: Option<i64>| bytes.filter(|b| *b != 0).map_or(Json::Null, |b| b.to_string().into());
    put("image", service.image.as_ref().map_or(Json::Null, |(image, _)| (&**image).into()));
    put("command", words(&service.command));
    put("entrypoint", words(&service.entrypoint));
    put("user", text(&service.user));
    put("working_dir", text(&service.working_dir));
    put("stop_signal", text(&service.stop_signal));
    put("stop_grace_period", service.stop_grace_period.map_or(Json::Null, |t| time(t).into()));
    put("shm_size", size(service.shm_size));
    put("memory", size(service.memory));
    put("reserved", size(service.reserved));
    put("cpus", service.cpus.map_or(Json::Null, small));
    put("hostname", text(&service.hostname));
    put("restart", service.restart.as_deref().filter(|r| !r.is_empty()).map_or(Json::Null, Json::from));
    let environment: Map<String, Json> = service
        .environment
        .iter()
        .map(|v| (v.name.to_string(), v.value.as_deref().map_or(Json::Null, Json::from)))
        .collect();
    put("environment", environment.into());
    put("tmpfs", sorted(service.tmpfs.iter().map(|t| json!([t.path, t.bytes])).collect()));
    let (folders, volumes): (Vec<_>, Vec<_>) = service.mounts.iter().partition(|m| m.folder().is_some());
    put("volumes", volumes.iter().map(|m| json!([m.volume, m.path, m.read_only])).collect::<Vec<_>>().into());
    let of_the_server = service.notes.iter().chain(&service.errors).filter(|f| server_path(f)).count();
    let of_the_server = of_the_server + folders.len();
    put("paths of the server", if of_the_server == 0 { Json::Null } else { of_the_server.into() });
    let files = service.files.iter().map(|f| json!([f.path, f.mode.map(|m| format!("0{m:o}")), &*f.content]));
    put("files", sorted(files.collect()));
    put("ports", sorted(service.ports.iter().flat_map(|(port, _)| each_port(port)).collect()));
    let expose = service.expose.iter().map(|(port, _)| {
        let (first, last) = port.container;
        let ports = if first == last { first.to_string() } else { format!("{first}-{last}") };
        Json::from(if port.protocol == "tcp" { ports } else { format!("{ports}/{}", port.protocol) })
    });
    put("expose", expose.collect::<Vec<_>>().into());
    let condition = |c: Condition| match c {
        Condition::Started => "service_started",
        Condition::Healthy => "service_healthy",
        Condition::Completed => "service_completed_successfully",
    };
    let depends_on: Map<String, Json> = service
        .depends_on
        .iter()
        .map(|d| (d.service.to_string(), json!([condition(d.condition), d.required])))
        .collect();
    put("depends_on", depends_on.into());
    if let Some(health) = &service.health {
        let mut all = Map::new();
        let mut put = |key: &str, value: Option<Json>| value.map(|v| all.insert(key.to_owned(), v));
        let written = |t: &Option<i64>| t.map(|t| Json::from(time(t)));
        put("test", health.test.as_ref().map(|t| t.iter().map(|w| Json::from(&**w)).collect::<Vec<_>>().into()));
        put("interval", written(&health.interval));
        put("timeout", written(&health.timeout));
        put("start_period", written(&health.start_period));
        put("start_interval", written(&health.start_interval));
        put("retries", health.retries.map(Json::from));
        put("disable", health.off.then_some(Json::Bool(true)));
        all.retain(|_, v| !v.is_null());
        // The key stands there and says nothing.
        out.insert("healthcheck".into(), all.into());
        if out["healthcheck"].as_object().is_some_and(Map::is_empty) {
            out.remove("healthcheck");
        }
    }
    let mut networks: Vec<Json> = service.networks.iter().map(|n| Json::from(&**n)).collect();
    if networks.is_empty() {
        networks.push("default".into());
    }
    out.insert("networks".into(), sorted(networks));
    if !service.names.is_empty() {
        out.insert("names".into(), sorted(service.names.iter().map(|n| Json::from(&**n)).collect()));
    }
    out
}

/// A finding about a path of the server among the volumes.
fn server_path(finding: &Finding) -> bool {
    let volume = finding.key.as_deref().is_some_and(|k| k.starts_with("volumes[") && k.ends_with(']'));
    let path = matches!(finding.code, Code::HostPath | Code::DockerSocket | Code::FileNotHere);
    volume && (path || finding.message.contains("time zone"))
}

/// What Compose says about files that it refuses and that are read here.
const TAKEN: [&str; 7] = [
    "pull_policy",
    "refers to undefined volume",
    "exclude_from_hc",
    "'content'",
    "volumes.[].content",
    "'is_directory'",
    "'isDirectory'",
];

#[derive(Default)]
struct Counts {
    same: usize,
    both_refuse: usize,
    /// Compose refuses it for want of a value, and we ask for that value.
    asked: usize,
    /// One of [`TAKEN`].
    taken: usize,
    services: usize,
    differences: Vec<String>,
    by_key: BTreeMap<String, usize>,
}

fn compare(compose: &Compose, name: &str, text: &str, with_values: bool, counts: &Mutex<Counts>) {
    let names = names(text);
    let values: BTreeMap<String, String> = match with_values {
        true => names.iter().enumerate().map(|(n, name)| (name.clone(), (2000 + n).to_string())).collect(),
        false => BTreeMap::new(),
    };
    let look = |name: &str| match name {
        "COMPOSE_PROJECT_NAME" => Some("p".into()),
        name => values.get(name).map(|value| Arc::from(value.as_str())),
    };
    let asked = compose.ask(text, &values);
    let read = Tree::read(text).and_then(|tree| File::read(&tree, &look, None));
    let mut counts = counts.lock().unwrap_or_else(|e| panic!("{e}"));
    let mode = if with_values { "with values" } else { "without" };
    let mut differs = |key: &str, line: String| {
        *counts.by_key.entry(key.to_owned()).or_default() += 1;
        counts.differences.push(format!("{name} ({mode}): {line}"));
    };
    let (theirs_all, file) = match (asked, read) {
        (Err(_), Err(_)) => return counts.both_refuse += 1,
        (Ok(_), Err(e)) => return differs("we refuse", format!("Compose reads it, and we do not: {e}")),
        // Without an image it is an error of ours, with a code of its own.
        (Err(e), Ok(file)) if e.contains("neither an image") && file.services.iter().any(|s| s.image.is_none()) => {
            return counts.both_refuse += 1;
        }
        // What is taken here all the same: how an image is loaded is not followed, a volume that nobody
        // lists is made, and Coolify's own keys are known.
        (Err(e), Ok(_)) if TAKEN.iter().any(|t| e.contains(t)) => return counts.taken += 1,
        (Err(e), Ok(file)) => {
            let waits = |how: &How| matches!(how, How::Missing | How::Required(_) | How::Secret);
            let missing = |s: &Service| s.uses.iter().any(|u| waits(&u.how));
            let elsewhere = |s: &Service| s.environment.iter().flat_map(|v| &v.uses).any(|u| waits(&u.how));
            if file.services.iter().any(|s| missing(s) || elsewhere(s)) {
                return counts.asked += 1;
            }
            return differs("we read", format!("Compose refuses it, and we do not: {e}"));
        }
        (Ok(theirs), Ok(file)) => (theirs, file),
    };
    let read = file.services.iter().filter(|s| s.start != Start::Profile);
    let read: BTreeMap<&str, &Service> = read.map(|s| (&*s.name, s)).collect();
    let mut same = true;
    let none = Map::new();
    let services = theirs_all["services"].as_object().unwrap_or(&none);
    let left: Vec<&String> = services.keys().filter(|name| !read.contains_key(name.as_str())).collect();
    let more: Vec<&&str> = read.keys().filter(|name| !services.contains_key(**name)).collect();
    if !left.is_empty() || !more.is_empty() {
        differs("services", format!("services: only theirs {left:?}, only ours {more:?}"));
        same = false;
    }
    let mut compared = 0;
    for (service, theirs_one) in services {
        let Some(ours_one) = read.get(service.as_str()) else { continue };
        compared += 1;
        let (mut one, mut other) = (theirs(theirs_one, &theirs_all), ours(ours_one));
        // `network_mode`, `pid` and `volumes_from` are refused here. In Compose they also give an order.
        let errors = |key: &str| ours_one.errors.iter().any(|e| e.key.as_deref().is_some_and(|k| k.starts_with(key)));
        if !theirs_one["network_mode"].is_null() {
            other.remove("networks");
        }
        if ["network_mode", "pid", "ipc", "volumes_from"].into_iter().any(errors) {
            one.remove("depends_on");
            other.remove("depends_on");
        }
        let mut keys: Vec<&String> = one.keys().chain(other.keys()).collect();
        keys.sort();
        keys.dedup();
        for key in keys {
            let (one, other) = (one.get(key), other.get(key));
            // The text of a secret is not printed.
            let files = |f: &Json| f.as_array().into_iter().flatten().map(|f| (f[0].clone(), f[1].clone())).collect();
            let silent = |f: &Json| f.as_array().into_iter().flatten().any(|f| f[2].is_null());
            let secrets = |one: &Json, other: &Json| {
                let (one_files, other_files): (Vec<_>, Vec<_>) = (files(one), files(other));
                key == "files" && silent(one) && one_files == other_files
            };
            if one != other && !one.zip(other).is_some_and(|(one, other)| secrets(one, other)) {
                let show = |v: Option<&Json>| v.map_or("nothing".into(), |v| v.to_string().chars().take(400).collect());
                let (one, other): (String, String) = (show(one), show(other));
                differs(key, format!("{service}.{key}\n    theirs {one}\n    ours   {other}"));
                same = false;
            }
        }
    }
    counts.services += compared;
    counts.same += usize::from(same);
}

fn report(what: &str, counts: Mutex<Counts>) -> usize {
    let counts = counts.into_inner().unwrap_or_else(|e| panic!("{e}"));
    println!(
        "{what}: {} the same, {} refused by both, {} asked for, {} taken here only, {} services compared, \
         {} differences {:?}",
        counts.same,
        counts.both_refuse,
        counts.asked,
        counts.taken,
        counts.services,
        counts.differences.len(),
        counts.by_key
    );
    for line in counts.differences.iter().take(150) {
        println!("- {line}");
    }
    counts.differences.len()
}

fn folder(name: &str) -> PathBuf {
    let folder = std::env::temp_dir().join(format!("oxa-compose-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap_or_else(|e| panic!("{e}"));
    folder
}

#[test]
fn as_docker_compose_reads_them() {
    let Some(bin) = std::env::var_os("COMPOSE_BIN").map(PathBuf::from) else {
        println!("COMPOSE_BIN is not set: nothing is compared");
        return;
    };
    let corners = Mutex::new(Counts::default());
    let compose = Compose { bin: bin.clone(), folder: folder("corners") };
    let mut refused = 0;
    for corner in CORNERS.split("\n### ").skip(1) {
        let (name, text) = corner.split_once('\n').unwrap_or_default();
        refused += 2 * usize::from(name.starts_with("refused: "));
        compare(&compose, name, text, true, &corners);
        compare(&compose, name, text, false, &corners);
    }
    let both = corners.lock().map(|c| c.both_refuse).unwrap_or_default();
    let mut differences = report("corners", corners);
    assert_eq!(both, refused, "a corner that both should refuse");

    let folders = std::env::var_os("COMPOSE_FILES").unwrap_or_default();
    for files in std::env::split_paths(&folders).filter(|f| !f.as_os_str().is_empty()) {
        differences += collection(&bin, &files);
    }
    assert_eq!(differences, 0);
}

/// Every compose file of a folder: `<name>/docker-compose.yml`, or `<name>.yaml`.
fn collection(bin: &Path, files: &Path) -> usize {
    let entries = std::fs::read_dir(files).unwrap_or_else(|e| panic!("{}: {e}", files.display()));
    let mut all: Vec<(String, PathBuf)> = entries
        .filter_map(|entry| {
            let path = entry.ok()?.path();
            let name = path.file_stem()?.to_string_lossy().into_owned();
            Some((name, if path.is_dir() { path.join("docker-compose.yml") } else { path }))
        })
        .filter(|(_, path)| path.is_file() && path.extension().is_some_and(|e| e == "yml" || e == "yaml"))
        .collect();
    all.sort();
    let counts = Mutex::new(Counts::default());
    let next = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for thread in 0..std::thread::available_parallelism().map_or(2, usize::from) {
            let (all, counts, next) = (&all, &counts, &next);
            scope.spawn(move || {
                let compose = Compose { bin: bin.into(), folder: folder(&thread.to_string()) };
                while let Some((name, path)) = all.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
                    compare(&compose, name, &text, true, counts);
                    compare(&compose, name, &text, false, counts);
                }
            });
        }
    });
    let mut stopped: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    let mut about: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for (name, path) in &all {
        let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let (stops, more) = found(&text);
        let fits = stops.is_empty();
        stops.into_iter().for_each(|reason| stopped.entry(reason).or_default().push(name));
        more.into_iter().filter(|_| fits).for_each(|one| about.entry(one).or_default().push(name));
    }
    let names: BTreeSet<&str> = stopped.values().flatten().copied().collect();
    println!("{}: {} files, {} fit, {} do not", files.display(), all.len(), all.len() - names.len(), names.len());
    for (reason, names) in &stopped {
        println!("  {reason}: {} ({})", names.len(), names.iter().take(12).copied().collect::<Vec<_>>().join(", "));
    }
    println!(" of those that fit:");
    for (one, names) in &about {
        println!("  {one}: {} ({})", names.len(), names.iter().take(12).copied().collect::<Vec<_>>().join(", "));
    }
    report(&format!("{} files", all.len()), counts)
}

/// What stands in the way of a file here, and what is made of it: each thing once, and nothing with a
/// value of the file in it.
fn found(text: &str) -> (BTreeSet<String>, BTreeSet<String>) {
    let plan = match Plan::of(text, &Given::default()) {
        Ok(plan) => plan,
        Err(e) => return (BTreeSet::from([format!("{}, {}", e.code.as_str(), e.message)]), BTreeSet::new()),
    };
    let first = |key: &Option<String>| {
        let key = key.as_deref().unwrap_or_default();
        key.split(['[', '.']).next().unwrap_or_default().to_owned()
    };
    let words = |finding: &Finding| format!("{}, {}", finding.code.as_str(), first(&finding.key));
    let (open, stops): (Vec<&Finding>, Vec<&Finding>) = plan.errors.iter().partition(|e| e.code == Code::NeedsAnswer);
    let mut about: BTreeSet<String> = open.into_iter().chain(&plan.notes).map(words).collect();
    let addresses = match plan.web.len() {
        0 => "none",
        1 => "one",
        _ => "several",
    };
    about.insert(format!("address: {addresses}"));
    for database in &plan.databases {
        about.insert(format!("postgres: {}", database.reason.map_or("provided", Reason::as_str)));
    }
    for question in &plan.questions {
        let kind = match question {
            Question { generated: true, .. } => "made when it is empty",
            Question { optional: true, .. } => "may stay empty",
            Question { default: Some(_), .. } => "has a default",
            _ => "has to be answered",
        };
        about.insert(format!("question: {kind}"));
    }
    if plan.services.iter().any(|s| s.job) {
        about.insert("job".into());
    }
    (stops.into_iter().map(words).collect(), about)
}
