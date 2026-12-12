//! Database scale simulation: `SIM_DB_NODES` simulated `db-free` nodes and
//! `SIM_ROUTERS` edge nodes running simulated DB routers (service
//! certificates, routes long-poll, reports every 10 s) against a running
//! control plane, while `SIM_DATABASES` databases are created through the
//! public API, placed, reported running and published to the routers.
//! Then temporary logins are created one by one and timed until every
//! router's long-poll has them (fan-out).
//!
//! Driven by `scripts/db-scaletest.sh`; configuration via environment:
//!   SIM_API_ADDR      127.0.0.1:8485   public API (plain HTTP)
//!   SIM_AGENT_ADDR    127.0.0.1:8495   agent listener (TLS)
//!   SIM_COOKIE        session cookie value of an operator (`sid`)
//!   SIM_ORIGIN        allowed origin for cookie requests
//!   SIM_DATABASES     5000
//!   SIM_DB_NODES      25    (64 CPUs, 64 GiB each: 256 free databases fit by CPU)
//!   SIM_ROUTERS       3     (the server's ROUTER_REPLICAS)
//!   SIM_STEADY_SECS   60
//!   SIM_FANOUT_ROUNDS 30
//!
//! Prints a JSON summary on the last line (exit 1 on any error).

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../tests/common/agent.rs"]
mod agent;
mod common;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use agent::{AgentError, AgentResp, Conn, SimAgent, connector, csr_pem, new_key};
use common::{Api, env, fetch_ca, summary, unix_now};
use serde_json::{Value, json};
use tokio::sync::{Notify, watch};
use tokio_rustls::TlsConnector;

#[derive(Default)]
struct Metrics {
    reports: Mutex<Vec<Duration>>,
    creates: Mutex<Vec<Duration>>,
    snapshot_full: Mutex<Vec<Duration>>,
    router_reports: Mutex<Vec<Duration>>,
    fanout_from_request: Mutex<Vec<Duration>>,
    fanout_from_commit: Mutex<Vec<Duration>>,
    snapshot_bytes: AtomicUsize,
    snapshot_databases: AtomicUsize,
    errors: AtomicU64,
    error_samples: Mutex<Vec<String>>,
}

impl Metrics {
    fn error(&self, what: String) {
        self.errors.fetch_add(1, Ordering::Relaxed);
        let mut samples = self.error_samples.lock().unwrap();
        if samples.len() < 20 {
            samples.push(what);
        }
    }
}

async fn send(
    conn: &mut Option<Conn>,
    connect: impl AsyncFnOnce() -> Result<Conn, AgentError>,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Result<AgentResp, AgentError> {
    if conn.as_ref().is_none_or(Conn::is_closed) {
        *conn = Some(connect().await?);
    }
    let result = conn.as_mut().unwrap().send(method, path, body).await;
    if result.is_err() {
        *conn = None;
    }
    result
}

// ---------------------------------------------------------------- nodes

struct Node {
    agent: SimAgent,
    latest: Mutex<Value>,
    changed: Notify,
}

fn instance_reports(desired: &Value, index: usize) -> Vec<Value> {
    let Some(list) = desired["instances"].as_array() else { return Vec::new() };
    list.iter()
        .enumerate()
        .map(|(i, inst)| {
            let mut report = json!({
                "id": inst["id"], "generation": inst["generation"], "state": "running", "healthy": true,
                "restarts": 0, "started_at": "2026-12-01T00:00:00Z",
                "address": format!("10.96.{}.{}", index % 250, (i % 250) + 2),
            });
            if inst["kind"] == "postgres" {
                report["postgres"] = json!({
                    "size_bytes": 9_000_000, "connections": 0, "last_active_at": "2026-12-01T00:00:00Z",
                    "backups": [{ "name": "base_000000010000000000000002", "started_at": "2026-12-01T00:00:00Z",
                                  "finished_at": "2026-12-01T00:01:00Z", "size_bytes": 4_000_000 }],
                });
            }
            report
        })
        .collect()
}

async fn poll_loop(node: Arc<Node>, metrics: Arc<Metrics>, stop: watch::Receiver<bool>) {
    let mut conn = None;
    let mut since = 0_i64;
    while !*stop.borrow() {
        let path = format!("/agent/v1/desired?since={since}&wait=55");
        match send(&mut conn, || node.agent.conn(), "GET", &path, None).await {
            Ok(r) if r.status == 200 => {
                since = r.body["generation"].as_i64().unwrap_or(since);
                *node.latest.lock().unwrap() = r.body;
                node.changed.notify_one();
            }
            Ok(r) if r.status == 204 => {}
            Ok(r) => {
                metrics.error(format!("desired {}: {}", r.status, r.text));
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            Err(e) => {
                metrics.error(format!("desired transport: {e:?}"));
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

/// Reports every 10 s, and soon after the desired state changed (a real
/// agent reports state changes promptly).
async fn report_loop(node: Arc<Node>, index: usize, metrics: Arc<Metrics>, mut stop: watch::Receiver<bool>) {
    let mut conn = None;
    tokio::time::sleep(Duration::from_millis((index as u64 * 397) % 10_000)).await;
    loop {
        tokio::select! {
            () = tokio::time::sleep(Duration::from_secs(10)) => {}
            () = node.changed.notified() => tokio::time::sleep(Duration::from_millis(300)).await,
            _ = stop.changed() => return,
        }
        let desired = node.latest.lock().unwrap().clone();
        let instances = instance_reports(&desired, index);
        let body =
            SimAgent::report_body(desired["generation"].as_i64().unwrap_or(0), Value::Array(instances), json!([]));
        match send(&mut conn, || node.agent.conn(), "POST", "/agent/v1/report", Some(&body)).await {
            Ok(r) if r.status == 200 => metrics.reports.lock().unwrap().push(r.elapsed),
            Ok(r) if r.status == 429 => {}
            Ok(r) => metrics.error(format!("report {}: {}", r.status, r.text)),
            Err(e) => metrics.error(format!("report transport: {e:?}")),
        }
    }
}

// ---------------------------------------------------------------- routers

struct Router {
    addr: SocketAddr,
    connector: TlsConnector,
    generation: AtomicI64,
    body: Mutex<Arc<Vec<u8>>>,
    /// Shared by every router: signalled on any snapshot change.
    updated: Arc<Notify>,
}

impl Router {
    async fn conn(&self) -> Result<Conn, AgentError> {
        Conn::open(self.addr, &self.connector).await
    }

    fn has(&self, needle: &[u8]) -> bool {
        let body = self.body.lock().unwrap().clone();
        body.windows(needle.len()).any(|w| w == needle)
    }
}

async fn router_poll(router: Arc<Router>, metrics: Arc<Metrics>, stop: watch::Receiver<bool>) {
    let mut conn = None;
    while !*stop.borrow() {
        let since = router.generation.load(Ordering::Relaxed);
        let path = format!("/agent/v1/router/routes?since={since}&wait=55");
        match send(&mut conn, || router.conn(), "GET", &path, None).await {
            Ok(r) if r.status == 200 => {
                let generation = r.body["generation"].as_i64().unwrap_or(since);
                let databases = r.body["databases"].as_array().map(Vec::len).unwrap_or(0);
                metrics.snapshot_databases.store(databases, Ordering::Relaxed);
                metrics.snapshot_bytes.store(r.text.len(), Ordering::Relaxed);
                *router.body.lock().unwrap() = Arc::new(r.text.into_bytes());
                router.generation.store(generation, Ordering::Relaxed);
                router.updated.notify_waiters();
            }
            Ok(r) if r.status == 204 => {}
            Ok(r) => {
                metrics.error(format!("routes {}: {}", r.status, r.text.chars().take(200).collect::<String>()));
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            Err(e) => {
                metrics.error(format!("routes transport: {e:?}"));
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

/// Reports per-database statistics for every database it routes, every 10 s.
async fn router_report(router: Arc<Router>, metrics: Arc<Metrics>, mut stop: watch::Receiver<bool>) {
    let mut conn = None;
    loop {
        tokio::select! {
            () = tokio::time::sleep(Duration::from_secs(10)) => {}
            _ = stop.changed() => return,
        }
        let body = router.body.lock().unwrap().clone();
        let snapshot: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        let databases: Vec<Value> = snapshot["databases"]
            .as_array()
            .map(|list| {
                list.iter()
                    .map(|d| {
                        json!({ "ref": d["ref"], "clients": 1, "server_connections": 1, "waiting": 0,
                                "wakes": { "count": 0, "p50_ms": 0, "p95_ms": 0, "max_ms": 0 }, "errors": 0 })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let report = json!({ "router_version": "0.3.0-sim", "databases": databases });
        match send(&mut conn, || router.conn(), "POST", "/agent/v1/router/report", Some(&report)).await {
            Ok(r) if r.status / 100 == 2 => metrics.router_reports.lock().unwrap().push(r.elapsed),
            Ok(r) => metrics.error(format!("router report {}: {}", r.status, r.text)),
            Err(e) => metrics.error(format!("router report transport: {e:?}")),
        }
    }
}

// ---------------------------------------------------------------- main

async fn join_nodes(
    api: &Api,
    agent_addr: SocketAddr,
    pool: &str,
    count: usize,
    metrics: &Metrics,
) -> (Vec<SimAgent>, rustls::pki_types::CertificateDer<'static>) {
    let mut tokens = Vec::new();
    let mut pin = String::new();
    for _ in 0..count {
        let (status, body) =
            api.call("POST", "/v1/admin/join-tokens", Some(json!({ "pool": pool, "expires_in_minutes": 60 }))).await;
        assert_eq!(status, 201, "create join token: {body}");
        pin = body["command"].as_str().unwrap().rsplit("--ca-pin ").next().unwrap().trim().to_owned();
        tokens.push(body["token"].as_str().unwrap().to_owned());
    }
    let ca = fetch_ca(agent_addr, &pin).await;
    let mut nodes = Vec::new();
    for (i, token) in tokens.iter().enumerate() {
        let mut node = SimAgent::new(agent_addr, ca.clone());
        let mut body = node.join_body(token, &format!("{pool}-{i}"));
        body["capacity"] = json!({ "cpu_millis": 64_000, "memory_bytes": 64_i64 << 30, "disk_bytes": 2_i64 << 40 });
        let r = node.join_with(&body).await;
        if r.status != 201 {
            metrics.error(format!("join {}: {}", r.status, r.text));
            continue;
        }
        nodes.push(node);
    }
    (nodes, ca)
}

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    let api = Arc::new(Api {
        addr: env("SIM_API_ADDR", "127.0.0.1:8485").parse().unwrap(),
        cookie: std::env::var("SIM_COOKIE").expect("SIM_COOKIE"),
        origin: env("SIM_ORIGIN", "http://localhost:5180"),
    });
    let agent_addr: SocketAddr = env("SIM_AGENT_ADDR", "127.0.0.1:8495").parse().unwrap();
    let wanted: usize = env("SIM_DATABASES", "5000").parse().unwrap();
    let db_nodes: usize = env("SIM_DB_NODES", "25").parse().unwrap();
    let routers_wanted: usize = env("SIM_ROUTERS", "3").parse().unwrap();
    let steady = Duration::from_secs(env("SIM_STEADY_SECS", "60").parse().unwrap());
    let rounds: usize = env("SIM_FANOUT_ROUNDS", "30").parse().unwrap();
    let metrics = Arc::new(Metrics::default());
    let (stop_tx, stop) = watch::channel(false);

    // Nodes: db-free for databases, edge for routers.
    let (db_agents, ca) = join_nodes(&api, agent_addr, "db-free", db_nodes, &metrics).await;
    let (edge_agents, _) = join_nodes(&api, agent_addr, "edge", routers_wanted, &metrics).await;
    eprintln!("{} db nodes and {} edge nodes joined", db_agents.len(), edge_agents.len());
    let mut handles = Vec::new();
    let mut edges = Vec::new();
    let db_joined = db_agents.len();
    for (i, agent) in db_agents.into_iter().chain(edge_agents).enumerate() {
        let edge = i >= db_joined;
        let node = Arc::new(Node { agent, latest: Mutex::new(Value::Null), changed: Notify::new() });
        handles.push(tokio::spawn(poll_loop(node.clone(), metrics.clone(), stop.clone())));
        handles.push(tokio::spawn(report_loop(node.clone(), i, metrics.clone(), stop.clone())));
        if edge {
            edges.push(node);
        }
    }

    // Routers: wait for each edge node's router instance, get its service
    // certificate through the node, then long-poll routes and report.
    let mut routers = Vec::new();
    let updated = Arc::new(Notify::new());
    for node in &edges {
        let deadline = Instant::now() + Duration::from_secs(60);
        let instance = loop {
            let found = node.latest.lock().unwrap()["instances"]
                .as_array()
                .and_then(|l| l.iter().find(|i| i["spec"]["identity"] == "db-router").cloned());
            if let Some(found) = found {
                break found;
            }
            assert!(Instant::now() < deadline, "no router instance on {:?}", node.agent.node_id);
            tokio::time::sleep(Duration::from_millis(200)).await;
        };
        let key = new_key();
        let path = format!("/agent/v1/instances/{}/certificate", instance["id"].as_str().unwrap());
        let r = node.agent.call("POST", &path, Some(&json!({ "csr_pem": csr_pem(&key) }))).await;
        assert_eq!(r.status, 200, "instance certificate: {}", r.text);
        let cert = r.body["certificate_pem"].as_str().unwrap().to_owned();
        let router = Arc::new(Router {
            addr: agent_addr,
            connector: connector(&ca, Some((&cert, &key))),
            generation: AtomicI64::new(0),
            body: Mutex::new(Arc::new(Vec::new())),
            updated: updated.clone(),
        });
        handles.push(tokio::spawn(router_poll(router.clone(), metrics.clone(), stop.clone())));
        handles.push(tokio::spawn(router_report(router.clone(), metrics.clone(), stop.clone())));
        routers.push(router);
    }
    eprintln!("{} routers polling", routers.len());

    // Databases: one per environment, five environments per project.
    let (_, workspaces) = api.call("GET", "/v1/workspaces", None).await;
    let workspace = workspaces["data"][0]["id"].as_str().unwrap().to_owned();
    let create_from = unix_now();
    let created_at = Instant::now();
    let projects = wanted.div_ceil(5);
    let next = Arc::new(AtomicUsize::new(0));
    let refs = Arc::new(Mutex::new(Vec::new()));
    let mut workers = Vec::new();
    for _ in 0..16 {
        let (api, metrics, next, refs, workspace) =
            (api.clone(), metrics.clone(), next.clone(), refs.clone(), workspace.clone());
        workers.push(tokio::spawn(async move {
            loop {
                let p = next.fetch_add(1, Ordering::Relaxed);
                if p >= projects {
                    return;
                }
                let (status, project) = api
                    .call(
                        "POST",
                        &format!("/v1/workspaces/{workspace}/projects"),
                        Some(json!({ "name": format!("p{p}") })),
                    )
                    .await;
                if status != 201 {
                    metrics.error(format!("project {status}: {project}"));
                    continue;
                }
                let project_id = project["id"].as_str().unwrap().to_owned();
                let (status, envs) = api.call("GET", &format!("/v1/projects/{project_id}/environments"), None).await;
                let Some(listed) = envs["data"].as_array().filter(|_| status == 200) else {
                    metrics.error(format!("environments {status}: {envs}"));
                    continue;
                };
                let mut env_ids: Vec<String> =
                    listed.iter().filter_map(|e| e["id"].as_str().map(str::to_owned)).collect();
                for e in 0..4 {
                    if p * 5 + env_ids.len() >= wanted {
                        break;
                    }
                    let (status, env) = api
                        .call(
                            "POST",
                            &format!("/v1/projects/{project_id}/environments"),
                            Some(json!({ "name": format!("e{e}") })),
                        )
                        .await;
                    if status == 201 {
                        env_ids.push(env["id"].as_str().unwrap().to_owned());
                    } else {
                        metrics.error(format!("environment {status}: {env}"));
                    }
                }
                for env in env_ids {
                    let started = Instant::now();
                    let (status, db) = api.call("POST", &format!("/v1/environments/{env}/database"), None).await;
                    metrics.creates.lock().unwrap().push(started.elapsed());
                    if status == 201 {
                        refs.lock()
                            .unwrap()
                            .push((db["id"].as_str().unwrap().to_owned(), db["ref"].as_str().unwrap().to_owned()));
                    } else {
                        metrics.error(format!("database {status}: {db}"));
                    }
                }
            }
        }));
    }
    for w in workers {
        w.await.unwrap();
    }
    let created = refs.lock().unwrap().len();
    let create_secs = created_at.elapsed().as_secs_f64();
    eprintln!("{created} databases created in {create_secs:.1}s");

    // Every router has every database ready.
    let ready_needle = b"\"status\":\"ready\"";
    let deadline = Instant::now() + Duration::from_secs(900);
    let all_ready_secs = loop {
        let ready: Vec<usize> = routers
            .iter()
            .map(|r| {
                let body = r.body.lock().unwrap().clone();
                body.windows(ready_needle.len()).filter(|w| *w == ready_needle).count()
            })
            .collect();
        if ready.iter().all(|n| *n >= created) {
            break created_at.elapsed().as_secs_f64();
        }
        if Instant::now() > deadline {
            metrics.error(format!("not all ready after 900 s: {ready:?} of {created}"));
            break f64::NAN;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    };
    eprintln!("all {created} databases ready on {} routers after {all_ready_secs:.1}s", routers.len());

    // Steady state: reports, router reports, held long-polls.
    let steady_from = unix_now();
    tokio::time::sleep(steady).await;

    // Full snapshot fetches (what a restarting router does).
    for router in &routers {
        for _ in 0..5 {
            match router.conn().await {
                Ok(mut conn) => match conn.send("GET", "/agent/v1/router/routes?since=0&wait=0", None).await {
                    Ok(r) if r.status == 200 => metrics.snapshot_full.lock().unwrap().push(r.elapsed),
                    Ok(r) => metrics.error(format!("full routes {}", r.status)),
                    Err(e) => metrics.error(format!("full routes transport: {e:?}")),
                },
                Err(e) => metrics.error(format!("full routes connect: {e:?}")),
            }
        }
    }

    // Fan-out: a temporary login appears on every router.
    let fanout_from = unix_now();
    let ids: Vec<(String, String)> = refs.lock().unwrap().clone();
    for round in 0..rounds {
        let (id, _) = &ids[(round * 7919) % ids.len()];
        let started = Instant::now();
        let (status, session) = api
            .call("POST", &format!("/v1/databases/{id}/sessions"), Some(json!({ "role": "readonly", "ttl_s": 600 })))
            .await;
        let committed = Instant::now();
        if status != 201 {
            metrics.error(format!("session {status}: {session}"));
            continue;
        }
        let login = session["username"].as_str().unwrap().split('.').next().unwrap().to_owned();
        let needle = format!("\"user\":\"{login}\"").into_bytes();
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            // Created before the check: `notify_waiters` reaches it from now on.
            let changed = updated.notified();
            if routers.iter().all(|r| r.has(&needle)) {
                let now = Instant::now();
                metrics.fanout_from_request.lock().unwrap().push(now - started);
                metrics.fanout_from_commit.lock().unwrap().push(now.saturating_duration_since(committed));
                break;
            }
            if Instant::now() > deadline {
                metrics.error(format!("login {login} not on every router after 30 s"));
                break;
            }
            let _ = tokio::time::timeout(Duration::from_millis(500), changed).await;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    stop_tx.send(true).ok();
    for h in handles {
        h.abort();
    }
    let result = json!({
        "databases": created,
        "db_nodes": db_joined,
        "routers": routers.len(),
        "create_seconds": (create_secs * 10.0).round() / 10.0,
        "all_ready_seconds": (all_ready_secs * 10.0).round() / 10.0,
        "create_from_unix": create_from,
        "steady_from_unix": steady_from,
        "fanout_from_unix": fanout_from,
        "create": summary(&metrics.creates),
        "report": summary(&metrics.reports),
        "router_report": summary(&metrics.router_reports),
        "snapshot_bytes": metrics.snapshot_bytes.load(Ordering::Relaxed),
        "snapshot_databases": metrics.snapshot_databases.load(Ordering::Relaxed),
        "snapshot_full_fetch": summary(&metrics.snapshot_full),
        "fanout_from_request": summary(&metrics.fanout_from_request),
        "fanout_from_commit": summary(&metrics.fanout_from_commit),
        "errors": metrics.errors.load(Ordering::Relaxed),
        "error_samples": *metrics.error_samples.lock().unwrap(),
    });
    println!("{result}");
    if metrics.errors.load(Ordering::Relaxed) > 0 {
        std::process::exit(1);
    }
}
