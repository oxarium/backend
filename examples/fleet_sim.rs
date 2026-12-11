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
//! Prints a JSON summary on the last line (exit 1 on any error).

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../tests/common/agent.rs"]
mod agent;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use agent::{AgentError, AgentResp, Conn, SimAgent};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde_json::{Value, json};
use tokio::net::TcpStream;
use uuid::Uuid;

fn env(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_owned())
}

// ---------------------------------------------------------------- public API client

struct Api {
    addr: SocketAddr,
    cookie: String,
    origin: String,
}

impl Api {
    async fn call(&self, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
        match tokio::time::timeout(Duration::from_secs(30), self.call_inner(method, path, body)).await {
            Ok(result) => result,
            Err(_) => (0, json!({ "error": "timed out after 30 s" })),
        }
    }

    async fn call_inner(&self, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
        let tcp = TcpStream::connect(self.addr).await.expect("API reachable");
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await.unwrap();
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let mut req = hyper::Request::builder()
            .method(method)
            .uri(path)
            .header("host", "localhost")
            .header("cookie", format!("sid={}", self.cookie))
            .header("origin", &self.origin);
        let payload = match body {
            Some(v) => {
                req = req.header("content-type", "application/json");
                Bytes::from(serde_json::to_vec(&v).unwrap())
            }
            None => Bytes::new(),
        };
        let resp = sender.send_request(req.body(Full::new(payload)).unwrap()).await.unwrap();
        let status = resp.status().as_u16();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }
}

// ---------------------------------------------------------------- CA bootstrap by pin

/// Accepts any chain but records it; the CA is then picked by its pin (what
/// the real agent does on first contact).
#[derive(Debug)]
struct CaptureChain {
    seen: Mutex<Vec<CertificateDer<'static>>>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for CaptureChain {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let mut seen = self.seen.lock().unwrap();
        seen.push(end_entity.clone().into_owned());
        seen.extend(intermediates.iter().map(|c| c.clone().into_owned()));
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

async fn fetch_ca(addr: SocketAddr, pin: &str) -> CertificateDer<'static> {
    let provider = oxarium_backend::fleet::tls::provider();
    let capture = Arc::new(CaptureChain { seen: Mutex::new(Vec::new()), provider: provider.clone() });
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(capture.clone())
        .with_no_client_auth();
    let tcp = TcpStream::connect(addr).await.expect("agent listener reachable");
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let _ = connector.connect(ServerName::try_from("localhost").unwrap(), tcp).await.expect("TLS");
    let seen = capture.seen.lock().unwrap().clone();
    seen.into_iter()
        .find(|c| oxarium_backend::fleet::pki::spki_pin(c).as_deref() == Some(pin))
        .expect("no certificate in the server chain matches the CA pin")
}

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
    errors: AtomicU64,
    error_samples: Mutex<Vec<String>>,
    /// node → (change time, expected node status) for wake measurements.
    pending_wake: Mutex<HashMap<Uuid, (Instant, &'static str)>>,
    fanout_started: Mutex<Option<Instant>>,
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

fn unix_now() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

fn pct(samples: &mut [Duration], p: f64) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    samples.sort();
    let idx = ((samples.len() as f64 * p).ceil() as usize).clamp(1, samples.len()) - 1;
    samples[idx].as_secs_f64() * 1000.0
}

fn summary(samples: &Mutex<Vec<Duration>>) -> Value {
    let mut s = samples.lock().unwrap().clone();
    json!({
        "count": s.len(),
        "p50_ms": (pct(&mut s, 0.50) * 100.0).round() / 100.0,
        "p99_ms": (pct(&mut s, 0.99) * 100.0).round() / 100.0,
        "max_ms": (pct(&mut s, 1.0) * 100.0).round() / 100.0,
    })
}

// ---------------------------------------------------------------- node behaviour

async fn send(
    conn: &mut Option<Conn>,
    node: &SimAgent,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Result<AgentResp, AgentError> {
    if conn.as_ref().is_none_or(Conn::is_closed) {
        *conn = Some(node.conn().await?);
    }
    let result = conn.as_mut().unwrap().send(method, path, body).await;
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
                    metrics.error(format!("{action} {status}: {body}"));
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
        "errors": metrics.errors.load(Ordering::Relaxed),
        "error_samples": *metrics.error_samples.lock().unwrap(),
    });
    println!("{result}");
    if metrics.errors.load(Ordering::Relaxed) > 0 || missed_wakes > 0 {
        std::process::exit(1);
    }
}
