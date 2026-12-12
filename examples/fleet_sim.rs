//! Fleet scale simulation: N simulated node agents (real TLS 1.3 + client
//! certificates) join a running control plane, hold desired-state
//! long-polls and report every 10 s. Measures report / desired latency,
//! wake latency (operator change → node sees it) and scheduler fan-out.
//!
//! Driven by `scripts/fleet-scaletest.sh`; configuration via environment:
//!   SIM_API_ADDR    127.0.0.1:8484   public API (plain HTTP)
//!   SIM_AGENT_ADDR  127.0.0.1:8494   agent listener (TLS)
//!   SIM_COOKIE      session cookie value of an operator (`sid`)
//!   SIM_ORIGIN      allowed origin for cookie requests
//!   SIM_NODES       500
//!   SIM_STEADY_SECS 120   steady-state phase length
//!   SIM_POOL        compute
//!
//! `503 overloaded` answers (load shedding, e.g. during a Postgres stall)
//! are counted as `shed`, not as errors: the simulated agents back off for
//! the `Retry-After` delay, as the node agent does.
//!
//! Prints a JSON summary on the last line (exit 1 on any error).

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../tests/common/agent.rs"]
mod agent;
mod common;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use agent::{AgentError, AgentResp, Conn, SimAgent};
use common::{Api, env, fetch_ca, summary, unix_now};
use serde_json::{Value, json};
use uuid::Uuid;

// ---------------------------------------------------------------- metrics

#[derive(Default)]
struct Metrics {
    reports: Mutex<Vec<Duration>>,
    desired_immediate: Mutex<Vec<Duration>>,
    wakes: Mutex<Vec<Duration>>,
    operator_calls: Mutex<Vec<Duration>>,
    fanout: Mutex<Vec<Duration>>,
    polls_held: AtomicU64,
    timeouts_204: AtomicU64,
    shed: AtomicU64,
    errors: AtomicU64,
    error_samples: Mutex<Vec<String>>,
    /// node → (change time, expected node status) for wake measurements.
    pending_wake: Mutex<HashMap<Uuid, (Instant, &'static str)>>,
    fanout_started: Mutex<Option<Instant>>,
}

impl Metrics {
    /// A `503 overloaded`: counted, then the caller waits `Retry-After`.
    fn shed(&self, r: &AgentResp) -> Option<Duration> {
        (r.status == 503 && r.code() == "overloaded").then(|| {
            self.shed.fetch_add(1, Ordering::Relaxed);
            Duration::from_secs(r.retry_after.unwrap_or(1))
        })
    }

    fn error(&self, what: String) {
        self.errors.fetch_add(1, Ordering::Relaxed);
        let mut samples = self.error_samples.lock().unwrap();
        if samples.len() < 20 {
            samples.push(what);
        }
    }
}

// ---------------------------------------------------------------- node behaviour

async fn send(
    conn: &mut Option<Conn>,
    node: &SimAgent,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Result<AgentResp, AgentError> {
    let reused = conn.as_ref().is_some_and(|c| !c.is_closed());
    if !reused {
        *conn = Some(node.conn().await?);
    }
    let mut result = conn.as_mut().unwrap().send(method, path, body).await;
    // The server closed the idle connection (5 s) as we reused it: the
    // request was never sent, so send it again on a new one (as the agent).
    if reused && matches!(&result, Err(AgentError::Http(e)) if e.is_canceled() || e.is_incomplete_message()) {
        *conn = Some(node.conn().await?);
        result = conn.as_mut().unwrap().send(method, path, body).await;
    }
    if result.is_err() {
        *conn = None;
    }
    result
}

async fn poll_loop(node: Arc<SimAgent>, latest: Arc<Mutex<Value>>, metrics: Arc<Metrics>, stop: Instant) {
    let node_id = node.node_id.unwrap();
    let mut conn = None;
    let mut since = 0_i64;
    let mut got_instance = false;
    while Instant::now() < stop {
        let path = format!("/agent/v1/desired?since={since}&wait=55");
        metrics.polls_held.fetch_add(1, Ordering::Relaxed);
        let result = send(&mut conn, &node, "GET", &path, None).await;
        metrics.polls_held.fetch_sub(1, Ordering::Relaxed);
        match result {
            Ok(r) if r.status == 200 => {
                if since == 0 {
                    metrics.desired_immediate.lock().unwrap().push(r.elapsed);
                }
                since = r.body["generation"].as_i64().unwrap_or(since);
                let status = r.body["node"]["status"].as_str().unwrap_or("").to_owned();
                let pending = metrics.pending_wake.lock().unwrap().get(&node_id).copied();
                if let Some((at, expected)) = pending
                    && status == expected
                {
                    metrics.wakes.lock().unwrap().push(at.elapsed());
                    metrics.pending_wake.lock().unwrap().remove(&node_id);
                }
                if !got_instance && r.body["instances"].as_array().is_some_and(|a| !a.is_empty()) {
                    got_instance = true;
                    let started = *metrics.fanout_started.lock().unwrap();
                    if let Some(started) = started {
                        metrics.fanout.lock().unwrap().push(started.elapsed());
                    }
                }
                *latest.lock().unwrap() = r.body;
            }
            Ok(r) if r.status == 204 => {
                metrics.timeouts_204.fetch_add(1, Ordering::Relaxed);
            }
            Ok(r) => {
                if let Some(wait) = metrics.shed(&r) {
                    tokio::time::sleep(wait).await;
                    continue;
                }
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

async fn report_loop(
    node: Arc<SimAgent>,
    latest: Arc<Mutex<Value>>,
    metrics: Arc<Metrics>,
    stop: Instant,
    offset: Duration,
) {
    tokio::time::sleep(offset).await;
    let mut conn = None;
    let mut ticker = tokio::time::interval(Duration::from_secs(10));
    while Instant::now() < stop {
        ticker.tick().await;
        let desired = latest.lock().unwrap().clone();
        let instances: Vec<Value> = desired["instances"]
            .as_array()
            .map(|list| {
                list.iter()
                    .map(|i| json!({ "id": i["id"], "generation": i["generation"], "state": "running", "healthy": true }))
                    .collect()
            })
            .unwrap_or_default();
        let body =
            SimAgent::report_body(desired["generation"].as_i64().unwrap_or(0), Value::Array(instances), json!([]));
        match send(&mut conn, &node, "POST", "/agent/v1/report", Some(&body)).await {
            Ok(r) if r.status == 200 => metrics.reports.lock().unwrap().push(r.elapsed),
            // The next report is due on the next tick (>= Retry-After here).
            Ok(r) if metrics.shed(&r).is_some() => {}
            Ok(r) => metrics.error(format!("report {}: {}", r.status, r.text)),
            Err(e) => metrics.error(format!("report transport: {e:?}")),
        }
    }
}

// ---------------------------------------------------------------- main

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    let api = Arc::new(Api {
        addr: env("SIM_API_ADDR", "127.0.0.1:8484").parse().unwrap(),
        cookie: std::env::var("SIM_COOKIE").expect("SIM_COOKIE"),
        origin: env("SIM_ORIGIN", "http://localhost:5180"),
    });
    let agent_addr: SocketAddr = env("SIM_AGENT_ADDR", "127.0.0.1:8494").parse().unwrap();
    let nodes_wanted: usize = env("SIM_NODES", "500").parse().unwrap();
    let steady = Duration::from_secs(env("SIM_STEADY_SECS", "120").parse().unwrap());
    let pool = env("SIM_POOL", "compute");
    let metrics = Arc::new(Metrics::default());

    // Join tokens (one per node) through the operator API.
    let started = Instant::now();
    let mut tokens = Vec::with_capacity(nodes_wanted);
    let mut pin = String::new();
    for _ in 0..nodes_wanted {
        let (status, body) =
            api.call("POST", "/v1/admin/join-tokens", Some(json!({ "pool": pool, "expires_in_minutes": 60 }))).await;
        assert_eq!(status, 201, "create join token: {body}");
        if pin.is_empty() {
            let command = body["command"].as_str().unwrap();
            pin = command.rsplit("--ca-pin ").next().unwrap().trim().to_owned();
        }
        tokens.push(body["token"].as_str().unwrap().to_owned());
    }
    let ca = fetch_ca(agent_addr, &pin).await;
    eprintln!("{} join tokens in {:.1}s; CA pinned ({pin})", tokens.len(), started.elapsed().as_secs_f64());

    // Join, 50 at a time.
    let join_started = Instant::now();
    let joins = Arc::new(Mutex::new(Vec::new()));
    let mut joined: Vec<Arc<SimAgent>> = Vec::new();
    for chunk in tokens.chunks(50) {
        let mut tasks = Vec::new();
        for token in chunk {
            let token = token.clone();
            let ca = ca.clone();
            let joins = joins.clone();
            let metrics = metrics.clone();
            tasks.push(tokio::spawn(async move {
                let mut node = SimAgent::new(agent_addr, ca);
                let hostname = format!("sim-{}", &token[4..14]);
                let r = node.join(&token, &hostname).await;
                joins.lock().unwrap().push(r.elapsed);
                if r.status == 201 {
                    Some(node)
                } else {
                    metrics.error(format!("join {}: {}", r.status, r.text));
                    None
                }
            }));
        }
        for task in tasks {
            if let Some(node) = task.await.unwrap() {
                joined.push(Arc::new(node));
            }
        }
    }
    let join_secs = join_started.elapsed().as_secs_f64();
    eprintln!("{} nodes joined in {join_secs:.1}s", joined.len());

    // Long-polls and reports.
    let loops_from = unix_now();
    let total = steady + Duration::from_secs(45);
    let stop = Instant::now() + total;
    let mut handles = Vec::new();
    let mut ids = Vec::new();
    for (i, node) in joined.iter().enumerate() {
        let latest = Arc::new(Mutex::new(Value::Null));
        ids.push(node.node_id.unwrap());
        handles.push(tokio::spawn(poll_loop(node.clone(), latest.clone(), metrics.clone(), stop)));
        let offset = Duration::from_millis((i as u64 * 10_000) / joined.len().max(1) as u64);
        handles.push(tokio::spawn(report_loop(node.clone(), latest, metrics.clone(), stop, offset)));
    }

    // Steady state with periodic operator changes: cordon / uncordon a few
    // nodes every 5 s and time how long until each node sees it.
    let steady_end = Instant::now() + steady;
    let mut round = 0_usize;
    tokio::time::sleep(Duration::from_secs(10)).await;
    while Instant::now() < steady_end {
        for (action, expected) in [("cordon", "cordoned"), ("uncordon", "ready")] {
            for k in 0..5 {
                let id = ids[(round * 5 + k) % ids.len()];
                // Armed before the request: the node may see the change before
                // the API response reaches us. Measured from the request start,
                // so this includes the operator call itself (upper bound).
                metrics.pending_wake.lock().unwrap().insert(id, (Instant::now(), expected));
                let started = Instant::now();
                let (status, body) = api.call("POST", &format!("/v1/admin/nodes/{id}/{action}"), None).await;
                metrics.operator_calls.lock().unwrap().push(started.elapsed());
                if status != 200 {
                    metrics.pending_wake.lock().unwrap().remove(&id);
                    if status == 503 && body["code"] == "overloaded" {
                        metrics.shed.fetch_add(1, Ordering::Relaxed);
                    } else {
                        metrics.error(format!("{action} {status}: {body}"));
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(2500)).await;
        }
        round += 1;
    }

    // Fan-out: one replica per node, end to end (API → scheduler → wake →
    // node), as workloads of at most 100 replicas (the API's limit).
    let fanout_from = unix_now();
    *metrics.fanout_started.lock().unwrap() = Some(Instant::now());
    let mut remaining = joined.len();
    let mut n = 0;
    while remaining > 0 {
        let replicas = remaining.min(100);
        remaining -= replicas;
        n += 1;
        let (status, body) = api
            .call(
                "POST",
                "/v1/admin/workloads",
                Some(json!({
                    "name": format!("sim-fanout-{n}"), "pool": pool, "replicas": replicas,
                    "spec": { "image": "registry.example/sim:1", "resources": { "cpu_millis": 10, "memory_bytes": 16 << 20 } },
                })),
            )
            .await;
        if status != 201 {
            metrics.error(format!("create workload {status}: {body}"));
        }
    }
    for handle in handles {
        let _ = handle.await;
    }
    let missed_wakes = metrics.pending_wake.lock().unwrap().len();

    let result = json!({
        "nodes": joined.len(),
        "join_seconds": (join_secs * 10.0).round() / 10.0,
        "loops_from_unix": loops_from,
        "fanout_from_unix": fanout_from,
        "join": summary(&joins),
        "report": summary(&metrics.reports),
        "desired_initial": summary(&metrics.desired_immediate),
        "wake": summary(&metrics.wakes),
        "wake_missed": missed_wakes,
        "operator_call": summary(&metrics.operator_calls),
        "fanout": summary(&metrics.fanout),
        "poll_timeouts_204": metrics.timeouts_204.load(Ordering::Relaxed),
        "shed": metrics.shed.load(Ordering::Relaxed),
        "errors": metrics.errors.load(Ordering::Relaxed),
        "error_samples": *metrics.error_samples.lock().unwrap(),
    });
    println!("{result}");
    if metrics.errors.load(Ordering::Relaxed) > 0 || missed_wakes > 0 {
        std::process::exit(1);
    }
}
