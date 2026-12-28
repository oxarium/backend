//! Compute and deploy (iteration 4, slice 1): deployments of pre-built
//! images released onto a simulated compute node and routed by a simulated
//! HTTP router (`common::http_router`), with rollback, promote, cancel,
//! approvals, tier limits, cron runs, permissions and the project summary.
//!
//! The controller does not run on its own here: tests call
//! `scheduler::run_pass` (system workloads) and
//! `compute::controller::run_pass` (deployments), and the simulated node
//! reports what it "runs".

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::HashMap;
use std::io::Write;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use common::agent::SimAgent;
use common::http_router::{HttpRouterSim, Routes};
use common::{Auth, Fleet, Resp, TestApp, User};
use http::StatusCode;
use oxarium_backend::compute::controller;
use oxarium_backend::config::Config;
use oxarium_backend::fleet::scheduler;
use oxarium_backend::http::answers::BYTES_MAX;
use oxarium_backend::names;
use serde_json::{Value, json};
use tracing_subscriber::fmt::MakeWriter;
use uuid::Uuid;

const APPS_DOMAIN: &str = "apps.example.test";
const ROUTER_IMAGE: &str = "registry.example/oxarium-http-router:0.4.0";

/// All log output of this test binary, at TRACE level.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Captured {
    type Writer = Captured;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

fn logs() -> &'static Captured {
    static LOGS: OnceLock<Captured> = OnceLock::new();
    LOGS.get_or_init(|| {
        let captured = Captured::default();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(captured.clone())
            .finish();
        tracing::subscriber::set_global_default(subscriber).unwrap();
        captured
    })
}

/// `registry.example/acme/<name>@sha256:<n repeated>`.
fn image(name: &str, n: u8) -> String {
    format!("registry.example/acme/{name}@sha256:{}", format!("{n:02x}").repeat(32))
}

fn uuid_at(value: &Value, pointer: &str) -> Uuid {
    value.pointer(pointer).and_then(Value::as_str).unwrap_or_else(|| panic!("no {pointer} in {value}")).parse().unwrap()
}

fn instances(desired: &Value) -> Vec<Value> {
    desired["instances"].as_array().cloned().unwrap_or_default()
}

/// App instances of `desired` that belong to the service called `name`.
fn of_service(desired: &Value, name: &str) -> Vec<Value> {
    instances(desired).into_iter().filter(|i| i["spec"]["env"]["OXARIUM_SERVICE"] == name).collect()
}

const WEB_API_JOBS: &str = r#"
[services.web]
kind = "web"
port = 3000
health = { path = "/healthz" }

[services.api]
kind = "api"
public = false

[services.jobs]
kind = "worker"
start = "node worker.js"
"#;

const WEB_ONLY: &str = "[services.web]\nkind = \"web\"\n";

struct Cluster {
    app: TestApp,
    fleet: Fleet,
    owner: User,
    edge: SimAgent,
    node: SimAgent,
    router: HttpRouterSim,
    /// Overlay address of the edge node (where instances reach the router).
    router_overlay: String,
    /// What the simulated node says about an instance (by id) instead of
    /// "running and healthy".
    faults: Mutex<HashMap<String, Fault>>,
}

#[derive(Clone)]
struct Fault {
    state: &'static str,
    healthy: Option<bool>,
    message: &'static str,
    /// It has a start time, as every container that runs.
    runs: bool,
}

impl Cluster {
    async fn start() -> Self {
        Self::start_with(|_| {}).await
    }

    async fn start_with(customize: impl FnOnce(&mut HashMap<String, String>)) -> Self {
        Self::build(customize, 4000).await
    }

    /// `node_cpu`: CPU capacity of the compute node (CPU is never overcommitted).
    async fn build(customize: impl FnOnce(&mut HashMap<String, String>), node_cpu: i64) -> Self {
        let app = TestApp::spawn_with(|env| {
            common::cloud(env);
            env.insert("APPS_DOMAIN".to_owned(), APPS_DOMAIN.to_owned());
            env.insert("HTTP_ROUTER_IMAGE".to_owned(), ROUTER_IMAGE.to_owned());
            customize(env);
        })
        .await;
        let owner = app.setup_owner().await;
        let fleet = app.start_fleet().await;
        oxarium_backend::compute::startup(&app.state).await.unwrap();
        // With managed databases configured the edge node runs a DB router too.
        oxarium_backend::db::ensure_router_workload(&app.state).await.unwrap();

        let edge = app.ready_node(&fleet, &owner.auth, "edge", "edge-1").await;
        let token = app.join_token(&owner.auth, "compute").await.body["token"].as_str().unwrap().to_owned();
        let mut node = app.agent(&fleet);
        let mut body = node.join_body(&token, "compute-1");
        body["capacity"]["cpu_millis"] = json!(node_cpu);
        node.join_with(&body).await.assert(201, "");
        node.report(0, json!([]), json!([])).await.assert(200, "");
        schedule(&app).await;
        let desired = edge.desired(0, 0).await.body;
        let routers: Vec<&Value> = desired["instances"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|i| i["spec"]["identity"] == "http-router")
            .collect();
        assert_eq!(routers.len(), 1, "{desired}");
        let spec = &routers[0]["spec"];
        assert_eq!(spec["image"], ROUTER_IMAGE);
        assert_eq!(spec["network"], "host");
        // Everything else the router learns from its snapshot.
        assert_eq!(spec["env"], json!({ "OXARIUM_HTTP_ROUTER_MEMORY_BYTES": (256_i64 << 20).to_string() }), "{spec}");
        let ports: Vec<(i64, &str)> = spec["host_ports"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| (p["port"].as_i64().unwrap(), p["interface"].as_str().unwrap()))
            .collect();
        assert!(ports.contains(&(443, "advertise")) && ports.contains(&(80, "advertise")), "{spec}");
        assert!(ports.contains(&(80, "overlay")), "{spec}");
        edge.report_running(&desired).await.assert(200, "");
        let router = HttpRouterSim::start(&edge, uuid_at(routers[0], "/id")).await;
        let router_overlay = edge.join["overlay_address"].as_str().expect("overlay address").to_owned();

        let cluster =
            Self { app, fleet, owner, edge, node, router, router_overlay, faults: Mutex::new(HashMap::new()) };
        cluster.settle().await;
        cluster
    }

    /// The control plane starts again with `config`; the nodes and the router run on.
    async fn start_again(&mut self, config: Config) {
        let passwords = oxarium_backend::password::PasswordService::with_params(4, 64, 1, 1).await.unwrap();
        let state = oxarium_backend::state::AppState::new(config, self.app.db.clone(), passwords).await.unwrap();
        self.app.router = oxarium_backend::http::router(state.clone());
        self.app.state = state;
        self.fleet = self.app.start_fleet().await;
        for addr in [&mut self.edge.addr, &mut self.node.addr, &mut self.router.addr] {
            *addr = self.fleet.addr;
        }
    }

    /// Controller passes until nothing is due right now.
    async fn settle(&self) {
        for _ in 0..20 {
            if !controller::run_pass(&self.app.state).await.unwrap().more {
                return;
            }
        }
        panic!("the deployment controller never settles");
    }

    async fn desired(&self, node: &SimAgent) -> Value {
        let r = node.desired(0, 0).await;
        r.assert(200, "");
        r.body
    }

    /// The node reports every app instance it was asked to run: running and
    /// healthy (or what `faults` says), stopped when asked to stop.
    async fn run(&self, node: &SimAgent) -> Value {
        let desired = self.desired(node).await;
        let faults = self.faults.lock().unwrap().clone();
        let reports: Vec<Value> = instances(&desired)
            .iter()
            .map(|inst| {
                let id = inst["id"].as_str().unwrap();
                let stopped = inst["desired_state"] == "stopped";
                let cron = inst["spec"]["service"]["kind"] == "cron";
                let (state, healthy, message, runs) = match faults.get(id) {
                    Some(fault) => (fault.state, fault.healthy, Some(fault.message), fault.runs),
                    None if stopped || cron => ("stopped", None, None, false),
                    None => ("running", Some(true), None, true),
                };
                json!({
                    "id": id, "generation": inst["generation"], "state": state, "restarts": 0,
                    "healthy": healthy, "message": message, "started_at": runs.then_some("2026-01-01T00:00:00Z"),
                    "address": address_of(id),
                    "app": { "connections": 0, "memory_bytes": 64 << 20, "cpu_millis": 5 },
                })
            })
            .collect();
        node.report(desired["generation"].as_i64().unwrap(), Value::Array(reports), json!([])).await.assert(200, "");
        desired
    }

    /// (A container has a health only while it runs.)
    fn fault(&self, id: &Value, state: &'static str, healthy: Option<bool>, message: &'static str) {
        let runs = state == "running" || healthy.is_some();
        self.faults.lock().unwrap().insert(id.as_str().unwrap().to_owned(), Fault { state, healthy, message, runs });
    }

    /// It has failed five times in ten minutes, and is `failed` until it has run for a minute, also while it runs.
    fn loops(&self, id: &Value, runs: bool, healthy: Option<bool>) {
        let message = "crash_loop: exited with code 1 (5 failures in 10 minutes, threshold 5); restarting in 1s";
        let fault = Fault { state: "failed", healthy, message, runs };
        self.faults.lock().unwrap().insert(id.as_str().unwrap().to_owned(), fault);
    }

    fn fail_instance(&self, id: &Value, message: &'static str) {
        self.fault(id, "failed", Some(false), message);
    }

    async fn deploy(&self, auth: &Auth, environment_id: Uuid, images: Value, config: Option<&str>) -> Resp {
        let mut source = json!({ "type": "images", "images": images });
        if let Some(config) = config {
            source["config"] = json!(config);
        }
        self.app
            .post(&format!("/v1/environments/{environment_id}/deployments"), auth, json!({ "source": source }))
            .await
    }

    async fn deployment(&self, id: Uuid) -> Value {
        let r = self.app.get(&format!("/v1/deployments/{id}"), &self.owner.auth).await;
        r.assert(StatusCode::OK, "");
        r.body
    }

    /// Drives a deployment to its end: the controller acts, the node runs
    /// what it is asked to, until the status no longer moves.
    async fn finish(&self, id: Uuid) -> Value {
        for _ in 0..12 {
            self.settle().await;
            let d = self.deployment(id).await;
            if matches!(d["status"].as_str().unwrap(), "ready" | "failed" | "canceled" | "superseded") {
                return d;
            }
            if d["status"] == "awaiting_approval" {
                return d;
            }
            self.run(&self.node).await;
        }
        panic!("deployment {id} never finished: {}", self.deployment(id).await);
    }

    /// Deploys and expects `ready`.
    async fn released(&self, environment_id: Uuid, images: Value, config: Option<&str>) -> Value {
        let r = self.deploy(&self.owner.auth, environment_id, images, config).await;
        r.assert(StatusCode::CREATED, "");
        let d = self.finish(uuid_at(&r.body, "/id")).await;
        assert_eq!(d["status"], "ready", "{d}");
        d
    }

    /// Old instances past their drain: stop them, let the node confirm.
    async fn drain_out(&self) {
        sqlx::query(
            "UPDATE instances SET draining_since = draining_since - interval '1 hour' WHERE draining_since IS NOT NULL",
        )
        .execute(&self.app.owner_db)
        .await
        .unwrap();
        let envs: Vec<Uuid> =
            sqlx::query_scalar("SELECT DISTINCT environment_id FROM instances WHERE draining_since IS NOT NULL")
                .fetch_all(&self.app.owner_db)
                .await
                .unwrap();
        oxarium_backend::compute::attention(&self.app.state, &envs).await;
        self.settle().await;
    }

    async fn runtimes(&self, environment_id: Uuid) -> Vec<Value> {
        let r = self.app.get(&format!("/v1/environments/{environment_id}/services"), &self.owner.auth).await;
        r.assert(StatusCode::OK, "");
        r.body["data"].as_array().unwrap().clone()
    }

    async fn runtime(&self, environment_id: Uuid, name: &str) -> Value {
        self.runtimes(environment_id)
            .await
            .into_iter()
            .find(|r| r["service_name"] == name)
            .unwrap_or_else(|| panic!("no service {name}"))
    }

    async fn project_ref(&self, project_id: Uuid) -> String {
        let r = self.app.get(&format!("/v1/projects/{project_id}"), &self.owner.auth).await;
        r.assert(StatusCode::OK, "");
        r.body["ref"].as_str().expect("project ref").to_owned()
    }
}

/// A stable address per instance (what the agent would assign).
fn address_of(instance_id: &str) -> String {
    let n = Uuid::parse_str(instance_id).unwrap().as_u128();
    format!("10.90.{}.{}", (n >> 8) & 0xff, n & 0xff)
}

async fn schedule(app: &TestApp) {
    for _ in 0..100 {
        if !scheduler::run_pass(&app.state, true).await.unwrap().skipped {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("scheduler lock never free");
}

// ---------------------------------------------------------------------------

/// Deployments of 6 MiB, as long as they may be: those of one person share a room, wait for it and get their answer,
/// and nobody else notices.
#[tokio::test]
async fn long_deployments_of_one_person_wait_for_each_other() {
    use oxarium_backend::http::DEPLOYMENT_BODY_LIMIT as LONG;
    use oxarium_backend::http::uploads::WAITING_MAX;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    let c = Cluster::start().await;
    let (_, prod) = c.app.create_project(&c.owner.auth, c.owner.workspace_id, "shop").await;
    let other = c.app.add_member(&c.owner.auth, c.owner.workspace_id, "other@example.com", "admin").await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(oxarium_backend::server::serve(listener, c.app.router.clone(), std::future::pending()));
    let source = json!({ "type": "images", "images": { "web": image("web", 1) }, "config": WEB_ONLY });
    let mut body = json!({ "source": source }).to_string().into_bytes();
    body.resize(LONG, b' ');
    let send = async |auth: &Auth, bytes: usize| {
        let Auth::Cookie(session) = auth else { panic!("no session") };
        let head = format!(
            "POST /v1/environments/{prod}/deployments HTTP/1.1\r\nhost: localhost:5180\r\norigin: {}\r\n\
             cookie: sid={session}\r\ncontent-type: application/json\r\ncontent-length: {LONG}\r\n\r\n",
            common::ORIGIN_OK
        );
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(head.as_bytes()).await.unwrap();
        client.write_all(&body[..bytes]).await.unwrap();
        client
    };
    let status = async |client: &mut TcpStream| {
        let mut start = [0; 12];
        client.read_exact(&mut start).await.unwrap();
        String::from_utf8(start[9..].to_vec()).unwrap()
    };
    // One that waits has its place in flight, one that is on its way has only its room.
    let until = async |held: usize, waiting: usize| {
        let now = || (c.app.state.answers.held(), c.app.state.api_in_flight.in_flight());
        for _ in 0..3_000 {
            if now() == (held, waiting) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("{:?}, not {:?}", now(), (held, waiting));
    };

    // Forty left open: two of them are on their way, as many as may wait unread do so, and the others are refused.
    let mut left = Vec::new();
    for _ in 0..40 {
        left.push(send(&c.owner.auth, 10_000).await);
    }
    until(2 * LONG, WAITING_MAX / 4).await;
    assert_eq!(status(&mut send(&other.auth, LONG).await).await, "201", "somebody else deploys meanwhile");
    until(2 * LONG, WAITING_MAX / 4).await;
    drop(left);
    until(0, 0).await;

    // A third one is answered once there is room.
    let two = [send(&c.owner.auth, 1).await, send(&c.owner.auth, 1).await];
    until(2 * LONG, 0).await;
    let mut third = send(&c.owner.auth, 1_000).await;
    let early = tokio::time::timeout(Duration::from_millis(500), third.readable()).await;
    assert!(early.is_err(), "it waits");
    drop(two);
    third.write_all(&body[1_000..]).await.unwrap();
    assert_eq!(status(&mut third).await, "201");
    until(0, 0).await;
    assert_eq!(deployments(&c.app).await, 2);
}

/// Deploy pre-built images, release them rank by rank, route them, replace
/// them make-before-break, survive a bad deployment, roll back. And no
/// secret in any answer, audit row or log line on the way.
#[tokio::test]
async fn deploy_release_route_and_roll_back() {
    let logs = logs();
    let c = Cluster::start().await;
    let (app, owner) = (&c.app, &c.owner.auth);
    let (project, prod) = app.create_project(owner, c.owner.workspace_id, "Shop").await;
    let project_ref = c.project_ref(project).await;
    let secret = "s3cr3t-value-9d41c7f2";
    app.put(&format!("/v1/environments/{prod}/variables/API_KEY"), owner, json!({ "value": secret }))
        .await
        .assert(StatusCode::OK, "");
    let mut answers: Vec<String> = Vec::new();

    // Nothing to roll back to yet.
    app.post_empty(&format!("/v1/environments/{prod}/rollback"), owner)
        .await
        .assert(StatusCode::CONFLICT, "no_rollback_target");

    // --- deployment 1 -------------------------------------------------------
    let images = json!({ "web": image("web", 1), "api": image("api", 1), "jobs": image("jobs", 1) });
    let created = c.deploy(owner, prod, images, Some(WEB_API_JOBS)).await;
    created.assert(StatusCode::CREATED, "");
    answers.push(created.text.clone());
    let d1 = uuid_at(&created.body, "/id");
    assert_eq!(created.body["status"], "queued");
    assert_eq!(created.body["number"], 1);
    assert_eq!(created.body["source"]["type"], "images");
    assert_eq!(created.body["trigger"], "api");
    assert_eq!(created.body["migrations"], Value::Null);
    assert_eq!(created.body["builds"].as_array().unwrap().len(), 3);
    assert!(created.body["upload"].is_null());

    // The services were created from the file.
    let services = app.get(&format!("/v1/projects/{project}/services"), owner).await;
    services.assert(StatusCode::OK, "");
    let names: Vec<&str> =
        services.body["data"].as_array().unwrap().iter().map(|s| s["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["api", "jobs", "web"]);
    let web_service = services.body["data"].as_array().unwrap().iter().find(|s| s["name"] == "web").unwrap().clone();
    assert_eq!(web_service["config"]["port"], 3000);
    assert_eq!(web_service["config_keys_from_file"], json!(["health", "port"]));

    // Rank 1: the worker, alone.
    c.settle().await;
    assert_eq!(c.deployment(d1).await["status"], "releasing");
    let desired = c.desired(&c.node).await;
    assert_eq!(instances(&desired).len(), 1, "{desired}");
    let jobs = &of_service(&desired, "jobs")[0];
    assert_eq!(jobs["kind"], "container");
    assert_eq!(jobs["desired_state"], "running");
    let spec = &jobs["spec"];
    assert_eq!(spec["image"], image("jobs", 1));
    assert_eq!(spec["sandbox"], "gvisor");
    assert_eq!(spec["command"], json!(["/bin/sh", "-c", "node worker.js"]));
    assert_eq!(spec["restart"], "always");
    assert_eq!(spec["resources"], json!({ "cpu_millis": 250, "memory_bytes": 256 << 20 }));
    assert_eq!(spec["ports"], json!([]));
    assert_eq!(spec["health"], Value::Null);
    assert_eq!(spec["sleep_after_s"], Value::Null, "workers never sleep");
    assert_eq!(spec["schedule"], Value::Null);
    assert_eq!(spec["service"]["kind"], "worker");
    assert_eq!(spec["service"]["environment_id"], prod.to_string());
    assert_eq!(spec["service"]["deployment_id"], d1.to_string());
    assert_eq!(spec["env"]["OXARIUM_ENVIRONMENT"], "production");
    assert_eq!(spec["env"]["OXARIUM_ENVIRONMENT_KIND"], "production");
    assert_eq!(spec["env"]["OXARIUM_PROJECT_ID"], project.to_string());
    assert_eq!(spec["env"]["OXARIUM_DEPLOYMENT_ID"], d1.to_string());
    // The environment's variables travel as secret_env, never as env.
    assert_eq!(spec["secret_env"], json!({ "API_KEY": secret }));
    assert!(!spec["env"].to_string().contains(secret));
    // One isolation group per environment; only the routers may talk to it.
    assert_eq!(spec["isolation"]["group"], prod.to_string());
    assert_eq!(spec["isolation"]["ingress_from"], json!([format!("{}/32", c.router_overlay)]));
    assert_eq!(spec["isolation"]["egress_routers"], json!([c.router_overlay]));
    assert_eq!(spec["hosts"], json!({ "api.internal": c.router_overlay, "web.internal": c.router_overlay }));

    // Rank 2 (api) only starts once rank 1 is healthy, rank 3 (web) after it.
    c.settle().await;
    assert_eq!(instances(&c.desired(&c.node).await).len(), 1, "the api waits for the worker");
    c.run(&c.node).await;
    c.settle().await;
    let desired = c.desired(&c.node).await;
    assert_eq!(instances(&desired).len(), 2, "{desired}");
    let api = &of_service(&desired, "api")[0]["spec"];
    assert_eq!(api["ports"], json!([{ "name": "http", "container_port": 8080, "protocol": "tcp" }]));
    assert_eq!(api["health"]["http_path"], Value::Null, "no path: a TCP accept on the port");
    assert_eq!(api["sleep_after_s"], 1800, "free services sleep after 30 minutes");
    assert_eq!(api["env"]["PORT"], "8080");
    assert!(api.get("command").is_none(), "no start command: the image's own");
    c.run(&c.node).await;
    c.settle().await;
    let desired = c.desired(&c.node).await;
    assert_eq!(instances(&desired).len(), 3, "{desired}");
    let web1 = of_service(&desired, "web")[0].clone();
    let host = format!("web-{project_ref}.{APPS_DOMAIN}");
    assert_eq!(web1["spec"]["env"]["OXARIUM_URL"], format!("https://{host}"));
    assert_eq!(web1["spec"]["env"]["PORT"], "3000");
    assert_eq!(
        web1["spec"]["health"],
        json!({ "http_path": "/healthz", "port": 3000, "interval_s": 10, "timeout_s": 2, "failure_threshold": 3,
                "start_timeout_s": 60 })
    );

    // Not routed before the switch: the web instance is healthy on the node
    // but the deployment has not been switched to.
    c.run(&c.node).await;
    let before = c.router.snapshot().await;
    assert!(before.service_for(&host).is_none_or(|s| Routes::upstreams(s).is_empty()), "{before:?}");
    assert_eq!(c.runtime(prod, "web").await["status"], "not_deployed");

    c.settle().await;
    let d = c.deployment(d1).await;
    answers.push(d.to_string());
    assert_eq!(d["status"], "ready", "{d}");
    assert!(d["finished_at"].is_string() && d["started_at"].is_string());

    // The routes: host -> service -> upstream.
    let routes = c.router.snapshot().await;
    answers.push(routes.0.to_string());
    assert!(routes.generation() > before.generation());
    assert_eq!(routes.0["apps_domain"], APPS_DOMAIN);
    let entry = routes.host(&host).unwrap_or_else(|| panic!("no host {host}: {routes:?}"));
    assert_eq!(entry["certificate_id"], Value::Null, "no operator certificate configured");
    let service = routes.service_for(&host).unwrap();
    assert_eq!(service["name"], "web");
    assert_eq!(service["environment_id"], prod.to_string());
    assert_eq!(service["status"], "active");
    assert_eq!(service["port"], 3000);
    assert_eq!(
        service["limits"],
        json!({ "max_requests": 200, "max_body_bytes": 100 * 1024 * 1024, "response_head_timeout_s": 60 })
    );
    let upstream = &service["upstreams"][0];
    assert_eq!(upstream["instance_id"], web1["id"]);
    assert_eq!(upstream["node_id"], c.node.node_id.unwrap().to_string());
    assert_eq!(upstream["address"], address_of(web1["id"].as_str().unwrap()));
    assert_eq!(upstream["port"], 3000);
    assert_eq!(upstream["state"], "running");
    assert!(
        upstream["wake_url"]
            .as_str()
            .unwrap()
            .ends_with(&format!("/node/v1/instances/{}/wake", web1["id"].as_str().unwrap()))
    );
    // The private api has no hostname, only its internal name.
    assert!(routes.host(&format!("api-{project_ref}.{APPS_DOMAIN}")).is_none());
    let api_route = routes.internal(prod, "api").expect("api.internal");
    assert_eq!(Routes::upstreams(api_route).len(), 1);
    // Workers are not routed at all.
    assert!(routes.internal(prod, "jobs").is_none());
    // Tenant containers run on compute nodes; the edge node keeps to its router.
    let on_edge = instances(&c.desired(&c.edge).await);
    assert!(on_edge.iter().all(|i| i["spec"]["identity"] == "http-router"), "{on_edge:?}");
    // Only this environment's instances may use its internal names.
    let mut sources = routes.sources(prod);
    sources.sort();
    let mut expected: Vec<String> = instances(&desired).iter().map(|i| address_of(i["id"].as_str().unwrap())).collect();
    expected.sort();
    assert_eq!(sources, expected);

    // What the API says about the running services.
    let listed = app.get(&format!("/v1/environments/{prod}/services"), owner).await;
    answers.push(listed.text.clone());
    let web = c.runtime(prod, "web").await;
    assert_eq!(web["status"], "running", "{web}");
    assert_eq!(web["url"], format!("https://{host}"));
    assert_eq!(web["internal_host"], "web.internal");
    assert_eq!(web["deployment_id"], d1.to_string());
    assert_eq!(web["image"], image("web", 1));
    assert_eq!(web["tier"], "free");
    assert_eq!(web["replicas"], 1);
    assert_eq!(web["public"], true);
    assert_eq!(web["config_stale"], false);
    assert_eq!(web["instances"].as_array().unwrap().len(), 1);
    assert_eq!(web["instances"][0]["state"], "running");
    assert!(web["instances"][0].get("node_id").is_none() && web["instances"][0].get("address").is_none());
    let api = c.runtime(prod, "api").await;
    assert_eq!((&api["url"], &api["public"]), (&Value::Null, &json!(false)));
    assert_eq!(api["internal_host"], "api.internal");
    let jobs = c.runtime(prod, "jobs").await;
    assert_eq!(
        (&jobs["status"], &jobs["url"], &jobs["internal_host"]),
        (&json!("running"), &Value::Null, &Value::Null)
    );

    // The router's counters reach the service.
    let report = c
        .router
        .report(json!([{ "id": service["id"], "requests": 12, "status_2xx": 11, "status_5xx": 1,
        "bytes_in": 100, "bytes_out": 9000, "latency_p50_ms": 4, "latency_p95_ms": 20 }]))
        .await;
    report.assert(204, "");
    assert!(c.runtime(prod, "web").await["last_request_at"].is_string());

    // A variable changed after the release: the services run with stale values.
    app.put(&format!("/v1/environments/{prod}/variables/FEATURE"), owner, json!({ "value": "on" }))
        .await
        .assert(StatusCode::OK, "");
    assert_eq!(c.runtime(prod, "web").await["config_stale"], true);

    // --- deployment 2: make before break ------------------------------------
    let images = json!({ "web": image("web", 2), "api": image("api", 2), "jobs": image("jobs", 2) });
    let created = c.deploy(owner, prod, images, Some(WEB_API_JOBS)).await;
    created.assert(StatusCode::CREATED, "");
    let d2 = uuid_at(&created.body, "/id");
    assert_eq!(created.body["number"], 2);
    c.settle().await;
    // The new worker runs next to the old one; the old web keeps serving.
    let desired = c.desired(&c.node).await;
    assert_eq!(of_service(&desired, "jobs").len(), 2, "{desired}");
    let serving = c.router.snapshot().await;
    assert_eq!(
        Routes::upstreams(serving.service_for(&host).unwrap()),
        [(web1["id"].as_str().unwrap().to_owned(), "running".to_owned())]
    );
    c.run(&c.node).await;
    c.settle().await;
    c.run(&c.node).await;
    c.settle().await;
    let desired = c.desired(&c.node).await;
    let webs = of_service(&desired, "web");
    assert_eq!(webs.len(), 2, "old and new web side by side: {desired}");
    let web2 = webs.iter().find(|i| i["id"] != web1["id"]).unwrap().clone();
    assert_eq!(web2["spec"]["image"], image("web", 2));
    assert_eq!(web2["spec"]["secret_env"], json!({ "API_KEY": secret, "FEATURE": "on" }));
    assert_eq!(web1["spec"]["secret_env"], json!({ "API_KEY": secret }), "a release keeps the values it took");
    let d = c.finish(d2).await;
    assert_eq!(d["status"], "ready", "{d}");

    // After the switch: the new instance takes the requests, the old one drains.
    let routes = c.router.snapshot().await;
    let mut expected = vec![
        (web1["id"].as_str().unwrap().to_owned(), "draining".to_owned()),
        (web2["id"].as_str().unwrap().to_owned(), "running".to_owned()),
    ];
    expected.sort();
    assert_eq!(Routes::upstreams(routes.service_for(&host).unwrap()), expected);
    // The old worker has no requests in flight: it is asked to stop at once.
    let desired = c.desired(&c.node).await;
    let old_job = of_service(&desired, "jobs").into_iter().find(|i| i["spec"]["image"] == image("jobs", 1));
    assert!(old_job.is_none_or(|i| i["desired_state"] == "stopped"), "{desired}");
    let web = c.runtime(prod, "web").await;
    assert_eq!((&web["deployment_id"], &web["image"]), (&json!(d2.to_string()), &json!(image("web", 2))));
    assert_eq!(web["config_stale"], false);
    // Both are listed while the old one drains, each with its deployment.
    let listed: Vec<&str> =
        web["instances"].as_array().unwrap().iter().map(|i| i["deployment_id"].as_str().unwrap()).collect();
    assert_eq!(listed.len(), 2, "{web}");
    assert!(listed.contains(&d1.to_string().as_str()) && listed.contains(&d2.to_string().as_str()), "{web}");

    // 30 s later the old instances are stopped and then gone.
    c.drain_out().await;
    let routes = c.router.snapshot().await;
    assert_eq!(
        Routes::upstreams(routes.service_for(&host).unwrap()),
        [(web2["id"].as_str().unwrap().to_owned(), "running".to_owned())]
    );
    let desired = c.desired(&c.node).await;
    let old: Vec<&Value> = desired["instances"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|i| i["spec"]["service"]["deployment_id"] == d1.to_string())
        .collect();
    assert!(old.iter().all(|i| i["desired_state"] == "stopped"), "{desired}");
    c.run(&c.node).await;
    c.settle().await;
    let desired = c.desired(&c.node).await;
    assert_eq!(instances(&desired).len(), 3, "the old set is gone: {desired}");
    assert!(instances(&desired).iter().all(|i| i["spec"]["service"]["deployment_id"] == d2.to_string()));

    // --- deployment 3 never becomes healthy ----------------------------------
    let images = json!({ "web": image("web", 3), "api": image("api", 3), "jobs": image("jobs", 3) });
    let created = c.deploy(owner, prod, images, Some(WEB_API_JOBS)).await;
    created.assert(StatusCode::CREATED, "");
    let d3 = uuid_at(&created.body, "/id");
    for _ in 0..2 {
        c.settle().await;
        c.run(&c.node).await;
    }
    c.settle().await;
    let desired = c.desired(&c.node).await;
    let web3 =
        of_service(&desired, "web").into_iter().find(|i| i["spec"]["image"] == image("web", 3)).expect("new web");
    c.fail_instance(&web3["id"], "container exited with code 1");
    let d = c.finish(d3).await;
    assert_eq!(d["status"], "failed", "{d}");
    assert_eq!(d["status_message"], "unhealthy");
    assert!(d["status_detail"].as_str().unwrap().contains("web"), "{d}");
    // Every instance of the failed deployment is removed, the previous one serves.
    let desired = c.desired(&c.node).await;
    assert_eq!(instances(&desired).len(), 3, "{desired}");
    assert!(instances(&desired).iter().all(|i| i["spec"]["service"]["deployment_id"] == d2.to_string()));
    let routes = c.router.snapshot().await;
    assert_eq!(
        Routes::upstreams(routes.service_for(&host).unwrap()),
        [(web2["id"].as_str().unwrap().to_owned(), "running".to_owned())]
    );
    assert_eq!(routes.service_for(&host).unwrap()["status"], "active");
    let web = c.runtime(prod, "web").await;
    assert_eq!((&web["status"], &web["deployment_id"]), (&json!("running"), &json!(d2.to_string())));

    // --- rollback -----------------------------------------------------------
    let rolled = app.post_empty(&format!("/v1/environments/{prod}/rollback"), owner).await;
    rolled.assert(StatusCode::CREATED, "");
    answers.push(rolled.text.clone());
    assert_eq!(
        rolled.body["source"],
        json!({ "type": "deployment", "deployment_id": d1, "kind": "rollback", "compose_file": null })
    );
    assert_eq!(rolled.body["number"], 4);
    let d4 = uuid_at(&rolled.body, "/id");
    let d = c.finish(d4).await;
    assert_eq!(d["status"], "ready", "{d}");
    assert!(d["builds"].as_array().unwrap().iter().all(|b| b["reused"] == true), "{d}");
    let web = c.runtime(prod, "web").await;
    assert_eq!((&web["deployment_id"], &web["image"]), (&json!(d4.to_string()), &json!(image("web", 1))));
    // A chosen target must be an earlier ready deployment of this environment.
    app.post(&format!("/v1/environments/{prod}/rollback"), owner, json!({ "deployment_id": d3 }))
        .await
        .assert(StatusCode::CONFLICT, "no_rollback_target");
    app.post(&format!("/v1/environments/{prod}/rollback"), owner, json!({ "deployment_id": Uuid::now_v7() }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");

    // The history, newest first, paged and filtered.
    let list = app.get(&format!("/v1/environments/{prod}/deployments?limit=3"), owner).await;
    list.assert(StatusCode::OK, "");
    answers.push(list.text.clone());
    let numbers: Vec<i64> =
        list.body["data"].as_array().unwrap().iter().map(|d| d["number"].as_i64().unwrap()).collect();
    assert_eq!(numbers, [4, 3, 2]);
    let cursor = list.body["next_cursor"].as_str().expect("a second page");
    let rest = app.get(&format!("/v1/environments/{prod}/deployments?limit=3&cursor={cursor}"), owner).await;
    assert_eq!(rest.body["data"].as_array().unwrap().len(), 1);
    assert_eq!(rest.body["next_cursor"], Value::Null);
    let failed = app.get(&format!("/v1/environments/{prod}/deployments?status=failed"), owner).await;
    assert_eq!(failed.body["data"].as_array().unwrap().len(), 1);
    assert_eq!(failed.body["data"][0]["id"], d3.to_string());
    app.get(&format!("/v1/environments/{prod}/deployments?status=nope"), owner)
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");

    // The audit trail.
    let audit = app.get(&format!("/v1/workspaces/{}/audit?limit=100", c.owner.workspace_id), owner).await;
    audit.assert(StatusCode::OK, "");
    answers.push(audit.text.clone());
    let actions: Vec<&str> =
        audit.body["data"].as_array().unwrap().iter().map(|e| e["action"].as_str().unwrap()).collect();
    for expected in
        ["service.created", "deployment.created", "deployment.ready", "deployment.failed", "deployment.rolled_back"]
    {
        assert!(actions.contains(&expected), "no {expected} in {actions:?}");
    }

    // The secret: in the node's desired state only.
    for answer in &answers {
        assert!(!answer.contains(secret), "secret in an API answer: {answer}");
    }
    let rows: Vec<String> =
        sqlx::query_scalar("SELECT metadata::text FROM audit_events").fetch_all(&app.owner_db).await.unwrap();
    assert!(rows.iter().all(|m| !m.contains(secret)), "secret in the audit log");
    let stored: Vec<String> =
        sqlx::query_scalar("SELECT spec::text FROM instances").fetch_all(&app.owner_db).await.unwrap();
    assert!(stored.iter().all(|s| !s.contains(secret)), "secret stored in clear in an instance spec");
    let captured = String::from_utf8_lossy(&logs.0.lock().unwrap()).into_owned();
    assert!(captured.contains("request completed"), "log capture is not working");
    assert!(!captured.contains(secret), "secret in the logs");
}

/// Promote a ready deployment to production with the same images; cancel
/// only until the release starts; a newer deployment supersedes the ones
/// that still wait.
#[tokio::test]
async fn promote_cancel_and_supersede() {
    let c = Cluster::start().await;
    let (app, owner) = (&c.app, &c.owner.auth);
    let (project, prod) = app.create_project(owner, c.owner.workspace_id, "Shop").await;
    let staging = app.create_environment(owner, project, "staging").await;
    let project_ref = c.project_ref(project).await;

    let a = c.released(staging, json!({ "web": image("web", 1) }), Some(WEB_ONLY)).await;
    let a_id = uuid_at(&a, "/id");
    // Preview hostnames carry the environment's name.
    let staging_host = format!("web-staging-{project_ref}.{APPS_DOMAIN}");
    assert_eq!(c.runtime(staging, "web").await["url"], format!("https://{staging_host}"));
    assert!(c.router.snapshot().await.service_for(&staging_host).is_some());

    // Only a ready deployment can be promoted, and not into its own environment.
    let b = c.deploy(owner, staging, json!({ "web": image("web", 2) }), None).await;
    b.assert(StatusCode::CREATED, "");
    let b_id = uuid_at(&b.body, "/id");
    app.post_empty(&format!("/v1/deployments/{b_id}/promote"), owner)
        .await
        .assert(StatusCode::CONFLICT, "deployment_not_promotable");
    app.post(&format!("/v1/deployments/{a_id}/promote"), owner, json!({ "environment_id": staging }))
        .await
        .assert(StatusCode::CONFLICT, "deployment_not_promotable");

    // Cancel while it waits; a finished deployment cannot be canceled again.
    let canceled = app.post_empty(&format!("/v1/deployments/{b_id}/cancel"), owner).await;
    canceled.assert(StatusCode::OK, "");
    assert_eq!(canceled.body["status"], "canceled");
    app.post_empty(&format!("/v1/deployments/{b_id}/cancel"), owner).await.assert(StatusCode::CONFLICT, "conflict");
    c.settle().await;
    assert_eq!(c.deployment(b_id).await["status"], "canceled");
    assert_eq!(c.runtime(staging, "web").await["image"], image("web", 1));

    // Promote: a new deployment in production from the same images.
    let promoted = app.post_empty(&format!("/v1/deployments/{a_id}/promote"), owner).await;
    promoted.assert(StatusCode::CREATED, "");
    assert_eq!(promoted.body["environment_id"], prod.to_string());
    assert_eq!(
        promoted.body["source"],
        json!({ "type": "deployment", "deployment_id": a_id, "kind": "promote", "compose_file": null })
    );
    let p = c.finish(uuid_at(&promoted.body, "/id")).await;
    assert_eq!(p["status"], "ready", "{p}");
    let web = c.runtime(prod, "web").await;
    assert_eq!(web["image"], image("web", 1));
    let prod_host = format!("web-{project_ref}.{APPS_DOMAIN}");
    assert_eq!(web["url"], format!("https://{prod_host}"));
    let routes = c.router.snapshot().await;
    let (in_prod, in_staging) = (routes.service_for(&prod_host).unwrap(), routes.service_for(&staging_host).unwrap());
    assert_ne!(in_prod["id"], in_staging["id"], "one routed service per environment");
    assert_eq!(Routes::upstreams(in_prod).len(), 1);
    // Environments are isolated from each other: their sources differ.
    let (prod_sources, staging_sources) = (routes.sources(prod), routes.sources(staging));
    assert_eq!((prod_sources.len(), staging_sources.len()), (1, 1));
    assert_ne!(prod_sources, staging_sources);

    // `start` is only for a deployment that waits for its upload.
    app.post_empty(&format!("/v1/deployments/{a_id}/start"), owner).await.assert(StatusCode::CONFLICT, "conflict");
    app.post_empty(&format!("/v1/deployments/{}/start", Uuid::now_v7()), owner)
        .await
        .assert(StatusCode::NOT_FOUND, "not_found");

    // A suspended environment answers 503 at the routers; so does every
    // environment of a suspended project. Resuming restores the status.
    use oxarium_backend::compute::{SuspendTarget, suspend};
    let before = c.router.snapshot().await.generation();
    assert!(suspend(&app.state, SuspendTarget::Environment(staging), true).await.unwrap());
    assert!(!suspend(&app.state, SuspendTarget::Environment(staging), true).await.unwrap(), "already suspended");
    let routes = c.router.snapshot().await;
    assert!(routes.generation() > before);
    assert_eq!(routes.service_for(&staging_host).unwrap()["status"], "suspended");
    assert_eq!(routes.service_for(&prod_host).unwrap()["status"], "active");
    assert!(suspend(&app.state, SuspendTarget::Project(project), true).await.unwrap());
    let routes = c.router.snapshot().await;
    assert_eq!(routes.service_for(&prod_host).unwrap()["status"], "suspended");
    assert!(suspend(&app.state, SuspendTarget::Environment(staging), false).await.unwrap());
    assert_eq!(c.router.snapshot().await.service_for(&staging_host).unwrap()["status"], "suspended", "the project");
    assert!(suspend(&app.state, SuspendTarget::Project(project), false).await.unwrap());
    let routes = c.router.snapshot().await;
    assert_eq!(routes.service_for(&staging_host).unwrap()["status"], "active");
    assert_eq!(routes.service_for(&prod_host).unwrap()["status"], "active");

    // A newer deployment supersedes one that still waits.
    let first = c.deploy(owner, staging, json!({ "web": image("web", 3) }), None).await;
    let second = c.deploy(owner, staging, json!({ "web": image("web", 4) }), None).await;
    let (first, second) = (uuid_at(&first.body, "/id"), uuid_at(&second.body, "/id"));
    assert_eq!(c.deployment(first).await["status"], "superseded");
    // Once it releases it can no longer be canceled, and newer ones wait.
    c.settle().await;
    assert_eq!(c.deployment(second).await["status"], "releasing");
    app.post_empty(&format!("/v1/deployments/{second}/cancel"), owner)
        .await
        .assert(StatusCode::CONFLICT, "deployment_in_progress");
    let third = c.deploy(owner, staging, json!({ "web": image("web", 5) }), None).await;
    let third = uuid_at(&third.body, "/id");
    c.settle().await;
    assert_eq!(c.deployment(third).await["status"], "queued", "one deployment at a time per environment");
    let fourth = c.deploy(owner, staging, json!({ "web": image("web", 6) }), None).await;
    let fourth = uuid_at(&fourth.body, "/id");
    assert_eq!(c.deployment(third).await["status"], "superseded");
    assert_eq!(c.deployment(second).await["status"], "releasing", "a release in progress is never superseded");
    assert_eq!(c.finish(second).await["status"], "ready");
    assert_eq!(c.finish(fourth).await["status"], "ready");
    assert_eq!(c.runtime(staging, "web").await["image"], image("web", 6));
    // Production was not touched by any of it.
    assert_eq!(c.runtime(prod, "web").await["image"], image("web", 1));
}

/// A token that deploys, promotes or changes a service on production is
/// held for a human; rollback and restart never are.
#[tokio::test]
async fn tokens_on_production_wait_for_approval() {
    let c = Cluster::start().await;
    let (app, owner) = (&c.app, &c.owner.auth);
    let ws = c.owner.workspace_id;
    let (project, prod) = app.create_project(owner, ws, "Shop").await;
    let staging = app.create_environment(owner, project, "staging").await;
    let (_, token) =
        app.create_token(owner, ws, &["deployments:read", "deployments:write", "approvals:read"], None).await;

    // On a preview environment a token deploys directly.
    let r = c.deploy(&token, staging, json!({ "web": image("web", 1) }), Some(WEB_ONLY)).await;
    r.assert(StatusCode::CREATED, "");
    let staged = c.finish(uuid_at(&r.body, "/id")).await;
    assert_eq!(staged["status"], "ready", "{staged}");
    assert_eq!(staged["approval_id"], Value::Null);
    assert_eq!(staged["created_by"]["type"], "token");

    // On production the deployment waits before anything changes.
    let r = c.deploy(&token, prod, json!({ "web": image("web", 1) }), None).await;
    r.assert(StatusCode::CREATED, "");
    let d1 = uuid_at(&r.body, "/id");
    let d = c.finish(d1).await;
    assert_eq!(d["status"], "awaiting_approval", "{d}");
    let approval_id = uuid_at(&d, "/approval_id");
    assert!(
        instances(&c.desired(&c.node).await).iter().all(|i| i["spec"]["service"]["environment_id"] != prod.to_string())
    );
    let approval = app.get(&format!("/v1/approvals/{approval_id}"), &token).await;
    approval.assert(StatusCode::OK, "");
    assert_eq!(approval.body["action"], "deployment.release");
    assert_eq!(approval.body["status"], "pending");
    assert_eq!(approval.body["resource"]["deployment_id"], d1.to_string());
    assert_eq!(approval.body["resource"]["environment_id"], prod.to_string());
    // Tokens never approve.
    let refused = app.post_empty(&format!("/v1/approvals/{approval_id}/approve"), &token).await;
    assert!(refused.status == StatusCode::FORBIDDEN || refused.status == StatusCode::UNAUTHORIZED, "{}", refused.text);
    c.settle().await;
    assert_eq!(c.deployment(d1).await["status"], "awaiting_approval");

    // Approved by a human: it continues.
    app.post_empty(&format!("/v1/approvals/{approval_id}/approve"), owner).await.assert(StatusCode::OK, "");
    let d = c.finish(d1).await;
    assert_eq!(d["status"], "ready", "{d}");
    assert_eq!(c.runtime(prod, "web").await["image"], image("web", 1));

    // Rejected: the deployment fails, production keeps serving.
    let r = c.deploy(&token, prod, json!({ "web": image("web", 2) }), None).await;
    let d2 = uuid_at(&r.body, "/id");
    let approval_id = uuid_at(&c.finish(d2).await, "/approval_id");
    app.post(&format!("/v1/approvals/{approval_id}/reject"), owner, json!({ "note": "not on a Friday" }))
        .await
        .assert(StatusCode::OK, "");
    let d = c.finish(d2).await;
    assert_eq!((&d["status"], &d["status_message"]), (&json!("failed"), &json!("approval_rejected")), "{d}");
    assert_eq!(c.runtime(prod, "web").await["image"], image("web", 1));

    // Canceled while it waits: the approval is closed with it.
    let r = c.deploy(&token, prod, json!({ "web": image("web", 3) }), None).await;
    let d3 = uuid_at(&r.body, "/id");
    let approval_id = uuid_at(&c.finish(d3).await, "/approval_id");
    app.post_empty(&format!("/v1/deployments/{d3}/cancel"), &token).await.assert(StatusCode::OK, "");
    assert_ne!(app.get(&format!("/v1/approvals/{approval_id}"), owner).await.body["status"], "pending");
    app.post_empty(&format!("/v1/approvals/{approval_id}/approve"), owner).await.assert(StatusCode::CONFLICT, "");

    // Superseded while it waits: the same.
    let r = c.deploy(&token, prod, json!({ "web": image("web", 4) }), None).await;
    let d4 = uuid_at(&r.body, "/id");
    let approval_id = uuid_at(&c.finish(d4).await, "/approval_id");
    let d5 = c.released(prod, json!({ "web": image("web", 5) }), None).await;
    assert_eq!(c.deployment(d4).await["status"], "superseded");
    assert_ne!(app.get(&format!("/v1/approvals/{approval_id}"), owner).await.body["status"], "pending");

    // Expired while it waits: the deployment fails and says so.
    let r = c.deploy(&token, prod, json!({ "web": image("web", 6) }), None).await;
    let d6 = uuid_at(&r.body, "/id");
    let approval_id = uuid_at(&c.finish(d6).await, "/approval_id");
    sqlx::query("UPDATE approvals SET expires_at = now() - interval '1 minute' WHERE id = $1")
        .bind(approval_id)
        .execute(&app.owner_db)
        .await
        .unwrap();
    oxarium_backend::compute::maintenance(&app.state).await;
    let d = c.deployment(d6).await;
    assert_eq!((&d["status"], &d["status_message"]), (&json!("failed"), &json!("approval_expired")), "{d}");
    // The same maintenance asks nodes with app instances to prune images,
    // keeping the digests they still run; once per node and week.
    oxarium_backend::compute::maintenance(&app.state).await;
    let desired = c.desired(&c.node).await;
    let prunes: Vec<&Value> =
        desired["operations"].as_array().unwrap().iter().filter(|o| o["kind"] == "image.prune").collect();
    assert_eq!(prunes.len(), 1, "{desired}");
    let keep = prunes[0]["params"]["keep"].as_array().unwrap();
    assert!(keep.contains(&json!(format!("sha256:{}", "05".repeat(32)))), "{keep:?}");
    assert!(keep.iter().all(|d| d.as_str().unwrap().starts_with("sha256:")), "{keep:?}");
    let done = json!([{ "id": prunes[0]["id"], "state": "succeeded", "result": { "bytes_freed": 1024 } }]);
    c.node.report(desired["generation"].as_i64().unwrap(), json!([]), done).await.assert(200, "");
    assert!(c.desired(&c.node).await["operations"].as_array().unwrap().is_empty());
    c.settle().await;
    assert_eq!(c.runtime(prod, "web").await["image"], image("web", 5));

    // Promote to production by a token: held too.
    let r = app.post_empty(&format!("/v1/deployments/{}/promote", uuid_at(&staged, "/id")), &token).await;
    r.assert(StatusCode::CREATED, "");
    let promoted = c.finish(uuid_at(&r.body, "/id")).await;
    assert_eq!(promoted["status"], "awaiting_approval", "{promoted}");
    app.post_empty(&format!("/v1/deployments/{}/cancel", uuid_at(&promoted, "/id")), owner)
        .await
        .assert(StatusCode::OK, "");

    // Rollback and restart by a token on production: no approval.
    let r = app.post_empty(&format!("/v1/environments/{prod}/rollback"), &token).await;
    r.assert(StatusCode::CREATED, "");
    assert_eq!(r.body["source"]["deployment_id"], d1.to_string());
    let rolled = c.finish(uuid_at(&r.body, "/id")).await;
    assert_eq!((&rolled["status"], &rolled["approval_id"]), (&json!("ready"), &Value::Null), "{rolled}");
    assert_eq!(c.runtime(prod, "web").await["image"], image("web", 1));
    app.post_empty(&format!("/v1/environments/{prod}/restart"), &token).await.assert(StatusCode::NO_CONTENT, "");
    // One at a time: a second restart while the first runs is refused.
    app.post_empty(&format!("/v1/environments/{prod}/restart"), &token)
        .await
        .assert(StatusCode::CONFLICT, "deployment_in_progress");
    let latest = app.get(&format!("/v1/environments/{prod}/deployments?limit=1"), owner).await;
    let restart = latest.body["data"][0].clone();
    assert_eq!(restart["source"]["kind"], "restart");
    assert_eq!(c.finish(uuid_at(&restart, "/id")).await["status"], "ready");
    let _ = d5;

    // A service change by a token on production is held (`service.update`) and
    // applied when approved.
    let web = c.runtime(prod, "web").await;
    let service_id = uuid_at(&web, "/service_id");
    let path = format!("/v1/environments/{prod}/services/{service_id}");
    let held = app.patch(&path, &token, json!({ "sleep_after_s": 120 })).await;
    held.assert(StatusCode::ACCEPTED, "");
    assert_eq!(held.body["action"], "service.update");
    assert_eq!(held.body["resource"]["service_id"], service_id.to_string());
    assert_eq!(c.runtime(prod, "web").await["sleep_after_s"], 1800);
    let approved = app.post_empty(&format!("/v1/approvals/{}/approve", uuid_at(&held.body, "/id")), owner).await;
    approved.assert(StatusCode::OK, "");
    assert_eq!(c.runtime(prod, "web").await["sleep_after_s"], 120);
    // The same change on staging is applied at once.
    let staging_path = format!("/v1/environments/{staging}/services/{service_id}");
    let applied = app.patch(&staging_path, &token, json!({ "sleep_after_s": 60 })).await;
    applied.assert(StatusCode::OK, "");
    assert_eq!(applied.body["sleep_after_s"], 60);
    // In-place: the running instance gets the new idle time, no restart.
    c.settle().await;
    let desired = c.desired(&c.node).await;
    let staged_web: Vec<Value> = of_service(&desired, "web")
        .into_iter()
        .filter(|i| i["spec"]["service"]["environment_id"] == staging.to_string())
        .collect();
    assert_eq!(staged_web.len(), 1);
    assert_eq!(staged_web[0]["spec"]["sleep_after_s"], 60);
}

/// When the new instances do not fit next to the old ones, or the service
/// asks for it, the release recreates: the router holds the requests while
/// the old set goes and the new one starts.
/// One that listens on a port of its own is told at once. One that may only be slow has its time.
#[tokio::test]
async fn why_an_app_never_got_ready() {
    let c = Cluster::start().await;
    let (_, prod) = c.app.create_project(&c.owner.auth, c.owner.workspace_id, "Shop").await;
    let tried = async |version: u8, message: &'static str| {
        let r = c.deploy(&c.owner.auth, prod, json!({ "web": image("web", version) }), Some(WEB_ONLY)).await;
        r.assert(StatusCode::CREATED, "");
        c.settle().await;
        let desired = c.desired(&c.node).await;
        c.fault(&instances(&desired)[0]["id"], "starting", None, message);
        c.run(&c.node).await;
        c.settle().await;
        uuid_at(&r.body, "/id")
    };
    let ended = async |id: Uuid, why: &str| {
        let d = c.deployment(id).await;
        assert_eq!((&d["status"], &d["status_message"]), (&json!("failed"), &json!("unhealthy")), "{d}");
        assert_eq!(d["status_detail"], why);
    };
    let elsewhere = "start_timeout: not ready within 60s: nothing listens on port 8080, but on 3000; restarting in 1s";
    let d1 = tried(1, elsewhere).await;
    ended(d1, "service `web`: not ready within 60s: nothing listens on port 8080, but on 3000").await;

    let d2 = tried(2, "start_timeout: not ready within 60s: nothing listens on port 8080").await;
    assert_eq!(c.deployment(d2).await["status"], "releasing");
    for later in [
        "UPDATE deployment_services SET phase_since = phase_since - interval '181 seconds' WHERE phase = 'starting'",
        "UPDATE compute_attention SET due_at = now()",
    ] {
        sqlx::query(later).execute(&c.app.owner_db).await.unwrap();
    }
    c.settle().await;
    ended(d2, "service `web` was not ready within 60s: nothing listens on port 8080").await;
}

#[tokio::test]
async fn recreate_when_the_new_set_does_not_fit() {
    // Room for one free instance (250 m), not for two.
    let c = Cluster::build(|_| {}, 400).await;
    let (app, owner) = (&c.app, &c.owner.auth);
    let (project, prod) = app.create_project(owner, c.owner.workspace_id, "Shop").await;
    let host = format!("web-{}.{APPS_DOMAIN}", c.project_ref(project).await);

    let d1 = c.released(prod, json!({ "web": image("web", 1) }), Some(WEB_ONLY)).await;
    assert_eq!(d1["builds"][0]["strategy"], "rolling");

    let r = c.deploy(owner, prod, json!({ "web": image("web", 2) }), None).await;
    r.assert(StatusCode::CREATED, "");
    let d2 = uuid_at(&r.body, "/id");
    c.settle().await;
    let d = c.deployment(d2).await;
    assert_eq!(d["status"], "releasing", "{d}");
    assert_eq!(d["builds"][0]["strategy"], "recreate");
    // The old instance is gone, the new one is starting: requests are held.
    let desired = c.desired(&c.node).await;
    assert_eq!(instances(&desired).len(), 1, "{desired}");
    assert_eq!(instances(&desired)[0]["spec"]["image"], image("web", 2));
    let routes = c.router.snapshot().await;
    let service = routes.service_for(&host).unwrap();
    assert_eq!(service["status"], "releasing");
    assert!(Routes::upstreams(service).is_empty());
    assert_eq!(c.finish(d2).await["status"], "ready");
    let routes = c.router.snapshot().await;
    let service = routes.service_for(&host).unwrap();
    assert_eq!(service["status"], "active");
    assert_eq!(Routes::upstreams(service).len(), 1);

    // A failed recreate leaves nothing serving, but the requests are no longer held.
    let r = c.deploy(owner, prod, json!({ "web": image("web", 3) }), None).await;
    let d3 = uuid_at(&r.body, "/id");
    c.settle().await;
    let desired = c.desired(&c.node).await;
    c.fail_instance(&instances(&desired)[0]["id"], "failed to pull image: manifest unknown");
    let d = c.finish(d3).await;
    assert_eq!((&d["status"], &d["status_message"]), (&json!("failed"), &json!("image_pull_failed")), "{d}");
    c.settle().await;
    assert_eq!(c.router.snapshot().await.service_for(&host).unwrap()["status"], "active");
    // The service converges back to the deployment it serves.
    c.run(&c.node).await;
    c.settle().await;
    c.run(&c.node).await;
    c.settle().await;
    let web = c.runtime(prod, "web").await;
    assert_eq!(
        (&web["status"], &web["image"]),
        (&json!("running"), &json!(image("web", 2))),
        "{web}\n{}",
        c.desired(&c.node).await
    );

    // A second service does not fit at all: the deployment fails and says so.
    let two = "[services.web]\nkind = \"web\"\n[services.api]\nkind = \"api\"\n";
    let r = c.deploy(owner, prod, json!({ "web": image("web", 2), "api": image("api", 1) }), Some(two)).await;
    let d = c.finish(uuid_at(&r.body, "/id")).await;
    assert_eq!((&d["status"], &d["status_message"]), (&json!("failed"), &json!("insufficient_capacity")), "{d}");
    assert_eq!(c.runtime(prod, "web").await["status"], "running");

    // `deploy.strategy = "recreate"` asks for it even when there is room.
    let roomy = Cluster::start().await;
    let (app, owner) = (&roomy.app, &roomy.owner.auth);
    let (_, prod) = app.create_project(owner, roomy.owner.workspace_id, "Shop").await;
    let asks = "[services.web]\nkind = \"web\"\ndeploy = { strategy = \"recreate\" }\n";
    roomy.released(prod, json!({ "web": image("web", 1) }), Some(asks)).await;
    let d = roomy.released(prod, json!({ "web": image("web", 2) }), Some(asks)).await;
    assert_eq!(d["builds"][0]["strategy"], "recreate");
    assert_eq!(instances(&roomy.desired(&roomy.node).await).len(), 1);
}

/// Who reads that a deployment is ready can open its page at once: the router has the new version by then.
#[tokio::test]
async fn ready_is_said_once_the_router_knows() {
    let c = Cluster::start().await;
    let (app, owner) = (&c.app, &c.owner.auth);
    let (project, prod) = app.create_project(owner, c.owner.workspace_id, "Shop").await;
    let host = format!("web-{}.{APPS_DOMAIN}", c.project_ref(project).await);
    c.released(prod, json!({ "web": image("web", 1) }), Some(WEB_ONLY)).await;
    let has = Mutex::new(c.router.snapshot().await);
    // As a router does: it takes what is new, then asks for what comes after that.
    let router = async {
        loop {
            let since = has.lock().unwrap().generation();
            let r = c.router.routes(since, 5).await;
            if r.status == 200 {
                *has.lock().unwrap() = Routes(r.body);
            }
        }
    };
    let releases = async {
        for n in 2..6 {
            let r = c.deploy(owner, prod, json!({ "web": image("web", n) }), None).await;
            assert_eq!(c.finish(uuid_at(&r.body, "/id")).await["status"], "ready");
            let routes = has.lock().unwrap().clone();
            let desired = c.desired(&c.node).await;
            let new = of_service(&desired, "web").into_iter().find(|i| i["spec"]["image"] == image("web", n)).unwrap();
            let upstreams = Routes::upstreams(routes.service_for(&host).unwrap());
            let new = (new["id"].as_str().unwrap().to_owned(), "running".to_owned());
            assert!(upstreams.contains(&new), "version {n} is not there yet: {upstreams:?}");
        }
    };
    tokio::select! {
        () = router => unreachable!("it goes on asking"),
        () = releases => {}
    }
}

/// An old container that ends by itself after the switch answers nobody any more: it does not start again beside the
/// version that serves now, whose own container does.
#[tokio::test]
async fn an_old_container_that_has_ended_does_not_start_again() {
    let c = Cluster::start().await;
    let (app, owner) = (&c.app, &c.owner.auth);
    let (_, prod) = app.create_project(owner, c.owner.workspace_id, "Shop").await;
    c.released(prod, json!({ "web": image("web", 1) }), Some(WEB_ONLY)).await;
    c.released(prod, json!({ "web": image("web", 2) }), None).await;
    let desired = c.desired(&c.node).await;
    let webs = of_service(&desired, "web");
    assert_eq!(webs.len(), 2, "the old one drains: {desired}");
    let (old, new): (Vec<_>, Vec<_>) = webs.iter().partition(|i| i["spec"]["image"] == image("web", 1));
    for its in [&old[0]["id"], &new[0]["id"]] {
        c.fault(its, "starting", None, "out of memory (exit code 137); restarting in 1s");
    }
    c.run(&c.node).await;
    c.settle().await;
    let desired = c.desired(&c.node).await;
    let left = of_service(&desired, "web");
    assert_eq!(left.len(), 1, "{desired}");
    assert_eq!(left[0]["id"], new[0]["id"], "{desired}");
}

/// An app that has ended five times in ten minutes is `failed` until it has run for a minute. Visitors come to it as
/// soon as it runs again, whether it has a health check or not.
#[tokio::test]
async fn an_app_that_ends_again_and_again_is_served_while_it_runs() {
    let c = Cluster::start().await;
    let (app, owner) = (&c.app, &c.owner.auth);
    let (project, prod) = app.create_project(owner, c.owner.workspace_id, "Shop").await;
    c.released(prod, json!({ "web": image("web", 1) }), Some(WEB_ONLY)).await;
    let host = format!("web-{}.{APPS_DOMAIN}", c.project_ref(project).await);
    let web = of_service(&c.desired(&c.node).await, "web")[0]["id"].clone();
    for (runs, healthy, is_served) in [
        (false, None, false),
        (true, None, true),
        (false, None, false),
        (true, Some(true), true),
        // Its health check fails.
        (true, Some(false), false),
    ] {
        c.loops(&web, runs, healthy);
        c.run(&c.node).await;
        let upstreams = Routes::upstreams(c.router.snapshot().await.service_for(&host).unwrap());
        let its = (web.as_str().unwrap().to_owned(), "running".to_owned());
        assert_eq!(upstreams, if is_served { vec![its] } else { vec![] }, "runs: {runs}, healthy: {healthy:?}");
        assert_eq!(c.runtime(prod, "web").await["status"], "failed", "and people see that something is wrong");
    }
}

/// A self-hosted server has no plan limits, only its own room: what does not fit is `422
/// does_not_fit` with the numbers a console writes its own sentence from, and nothing changes.
#[tokio::test]
async fn a_self_hosted_service_grows_as_far_as_the_server_has_room() {
    let c = Cluster::start_with(|env| {
        env.insert("OXARIUM_EDITION".to_owned(), "self_host".to_owned());
    })
    .await;
    assert!(!c.app.state.config.cloud());
    let (app, owner) = (&c.app, &c.owner.auth);
    let (_, prod) = app.create_project(owner, c.owner.workspace_id, "Shop").await;
    c.released(prod, json!({ "web": image("web", 1) }), Some(WEB_ONLY)).await;
    let web = c.runtime(prod, "web").await;
    let service_id = uuid_at(&web, "/service_id");
    let path = format!("/v1/environments/{prod}/services/{service_id}");
    let cpu = web["resources"]["cpu_millis"].as_i64().unwrap();
    let memory = web["resources"]["memory_bytes"].as_i64().unwrap();

    // More than a free plan, within what the server has: no plan says no.
    app.patch(&path, owner, json!({ "replicas": 3, "sleep_after_s": null })).await.assert(StatusCode::OK, "");
    // What the server answers when it has no room: the field to change, what is short, and the
    // largest value of that field that fits now (`limit`). The server's 8 GiB count twice for
    // services (the compute pool's overcommit): about 16 GiB, and 4 000 millicores.
    const GIB: i64 = 1 << 30;
    let no_room = |replicas: i64, memory_bytes: i64| {
        let body = json!({ "replicas": replicas, "resources": { "cpu_millis": cpu, "memory_bytes": memory_bytes } });
        let path = &path;
        async move {
            let r = app.patch(path, owner, body).await;
            r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
            let e = r.body["errors"][0].clone();
            assert_eq!(e["code"], "does_not_fit", "{}", r.text);
            assert!(e.get("needed").is_none() && e.get("free").is_none(), "{}", r.text);
            let field = e["field"].as_str().unwrap().to_owned();
            (field, e["resource"].as_str().unwrap().to_owned(), e["limit"].as_i64().unwrap())
        }
    };

    // 1. Ten of today's 256 MiB fit, ten of 8 GiB do not: the size is too big; the largest size
    //    for ten, in whole MiB, at least today's.
    let (field, resource, limit) = no_room(10, 8 * GIB).await;
    assert_eq!((field.as_str(), resource.as_str()), ("resources.memory_bytes", "memory"));
    assert!((memory..2 * GIB).contains(&limit) && limit % (1 << 20) == 0, "{limit}");

    // 2. From one of 2 GiB: one of 4 GiB fits, ten of 2 GiB do not: the number is too big; how
    //    many of 4 GiB fit.
    app.patch(&path, owner, json!({ "replicas": 1, "resources": { "cpu_millis": cpu, "memory_bytes": 2 * GIB } }))
        .await
        .assert(StatusCode::OK, "");
    let (field, resource, limit) = no_room(10, 4 * GIB).await;
    assert_eq!((field.as_str(), resource.as_str()), ("replicas", "memory"));
    assert!((1..10).contains(&limit), "{limit}");

    // 3. From three of 2 GiB: neither ten of 2 GiB nor three of 8 GiB fit: the size, for today's
    //    three; whoever takes it then hears about the number.
    app.patch(&path, owner, json!({ "replicas": 3 })).await.assert(StatusCode::OK, "");
    let (field, resource, limit) = no_room(10, 8 * GIB).await;
    assert_eq!((field.as_str(), resource.as_str()), ("resources.memory_bytes", "memory"));
    assert!((2 * GIB..8 * GIB).contains(&limit) && limit % (1 << 20) == 0, "{limit}");

    // Nothing changed by the refusals.
    let web = c.runtime(prod, "web").await;
    assert_eq!(
        (web["replicas"].as_i64(), web["resources"]["memory_bytes"].as_i64()),
        (Some(3), Some(2 * GIB)),
        "{web}"
    );
}

/// On a self-hosted server the server side of an app calls its project's API and its own public
/// services at the server's own address: by DNS these names lead to the public address, which a
/// server behind address translation does not have.
#[tokio::test]
async fn a_self_hosted_servers_own_names_lead_to_itself() {
    let c = Cluster::start_with(|env| {
        env.insert("OXARIUM_EDITION".to_owned(), "self_host".to_owned());
    })
    .await;
    let (app, owner) = (&c.app, &c.owner.auth);
    let (project, prod) = app.create_project(owner, c.owner.workspace_id, "Shop").await;
    c.released(prod, json!({ "web": image("web", 1) }), Some(WEB_ONLY)).await;
    let project = app.get(&format!("/v1/projects/{project}"), owner).await.body;
    let project_ref = project["ref"].as_str().unwrap();
    let desired = c.desired(&c.node).await;
    let hosts = &of_service(&desired, "web")[0]["spec"]["hosts"];
    // What the edge node advertises (`common/agent.rs`).
    assert_eq!(hosts[format!("{project_ref}.{APPS_DOMAIN}")], "192.0.2.10", "{hosts}");
    assert_eq!(hosts[format!("web-{project_ref}.{APPS_DOMAIN}")], "192.0.2.10", "{hosts}");
    assert_eq!(hosts["web.internal"], c.router_overlay, "{hosts}");
}

/// A self-hosted server that people reach by its address, without a domain.
fn at_an_address(env: &mut HashMap<String, String>) {
    for (key, value) in [
        ("OXARIUM_EDITION", "self_host"),
        ("PUBLIC_DASHBOARD_URL", "https://203.0.113.5"),
        ("CONSOLE_UPSTREAMS", "10.90.0.1:8080"),
        ("APPS_DOMAIN", "apps.203-0-113-5.nip.io"),
        ("AUTH_DOMAIN", "auth.203-0-113-5.nip.io"),
        ("REGISTRY_HOST", "203.0.113.5"),
    ] {
        env.insert(key.to_owned(), value.to_owned());
    }
}

/// The same server's configuration after `oxarium-install domain <domain>`.
fn at_domain(config: &Config, domain: &str) -> Config {
    let mut config = config.clone();
    config.public_dashboard_url = format!("https://console.{domain}");
    config.compute.apps_domain = Some(format!("apps.{domain}"));
    config.compute.registry_host = Some(format!("console.{domain}"));
    config.auth.domain = Some(format!("auth.{domain}"));
    config
}

/// A server gets a domain (self-host.md "Another domain"): what its database holds names the new
/// addresses, the apps start again with them, and the ones it had go on.
#[tokio::test]
async fn a_server_that_gets_a_domain_takes_its_data_and_apps_along() {
    use oxarium_backend::crypto::Aad;
    use oxarium_backend::domain::EnvironmentKind;
    use oxarium_backend::{enduser, repo};
    let mut c = Cluster::start_with(at_an_address).await;
    let by_address = c.app.state.config.clone();
    let by_domain = at_domain(&by_address, "example.com");
    assert!(names::settle(by_address.clone(), &c.app.db).await.former.is_empty(), "the first start remembers them");

    let owner = c.owner.auth.clone();
    let ws = c.owner.workspace_id;
    let (project, prod) = c.app.create_project(&owner, ws, "Shop").await;
    let project_ref = c.project_ref(project).await;
    let slug: String = sqlx::query_scalar("SELECT slug FROM workspaces WHERE id = $1")
        .bind(ws)
        .fetch_one(&c.app.owner_db)
        .await
        .unwrap();
    let preview = c.app.create_environment(&owner, project, "pr-7").await;
    let addresses = |domain: &str, below: &str| {
        [
            ("OXARIUM_API_URL", format!("https://{project_ref}.apps.{domain}{below}")),
            ("OXARIUM_AUTH_ISSUER", format!("https://{project_ref}.apps.{domain}{below}/auth/v1")),
            ("OXARIUM_SIGN_IN_URL", format!("https://{slug}.auth.{domain}")),
        ]
    };
    for (environment_id, below) in [(prod, ""), (preview, "/preview/pr-7")] {
        for (key, value) in addresses("203-0-113-5.nip.io", below) {
            let sealed = c.app.state.keyring.seal(value.as_bytes(), Aad::Variable { environment_id, key }).unwrap();
            repo::variables::upsert_managed(&c.app.owner_db, environment_id, key, &sealed).await.unwrap();
        }
    }
    let web_was = format!("web-{project_ref}.apps.203-0-113-5.nip.io");
    let web_now = format!("web-{project_ref}.apps.example.com");
    let elsewhere = "http://localhost:3000/auth/callback";
    sqlx::query(
        "INSERT INTO project_auth (project_id, workspace_id, redirect_uris, passkeys_rp_id) VALUES ($1, $2, $3, $4)",
    )
    .bind(project)
    .bind(ws)
    .bind([format!("https://{web_was}/auth/callback"), elsewhere.to_owned()])
    .bind(&web_was)
    .execute(&c.app.owner_db)
    .await
    .unwrap();
    // Not through the API: it resolves the name, and this address is on no network.
    sqlx::query("INSERT INTO webhook_endpoints (id, environment_id, url, events) VALUES ($1, $2, $3, '{*}')")
        .bind(Uuid::now_v7())
        .bind(prod)
        .bind(format!("https://{web_was}/hooks?from=oxarium"))
        .execute(&c.app.owner_db)
        .await
        .unwrap();
    let image = |host: &str| format!("{host}/{project_ref}/web@sha256:{}", "07".repeat(32));
    c.released(prod, json!({ "web": image("203.0.113.5") }), Some(WEB_ONLY)).await;
    let before = of_service(&c.desired(&c.node).await, "web")[0].clone();
    assert_eq!(before["spec"]["env"]["OXARIUM_URL"], format!("https://{web_was}"));

    // While its data cannot take the new names, nothing of it changes, and the ones it has lead here.
    for sql in [
        "CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'no'; END $$",
        "CREATE TRIGGER refuse BEFORE UPDATE OF former_names ON platform_installation \
           FOR EACH ROW EXECUTE FUNCTION refuse()",
    ] {
        sqlx::query(sql).execute(&c.app.owner_db).await.unwrap();
    }
    let refused = names::settle(by_domain.clone(), &c.app.db).await;
    assert_eq!(refused.former().map(|names| names.console.as_str()).collect::<Vec<_>>(), ["203.0.113.5"]);
    sqlx::query("DROP TRIGGER refuse ON platform_installation").execute(&c.app.owner_db).await.unwrap();

    // It starts again, with a domain. Every part of the data has the new names at once.
    let data_generation = "SELECT data_generation FROM fleet_state";
    let data_was: i64 = sqlx::query_scalar(data_generation).fetch_one(&c.app.owner_db).await.unwrap();
    let config = names::settle(by_domain.clone(), &c.app.db).await;
    let data_now: i64 = sqlx::query_scalar(data_generation).fetch_one(&c.app.owner_db).await.unwrap();
    assert!(data_now > data_was, "the Data API hears of the new names");
    assert_eq!(names::former_hosts(&config, &web_now), [web_was.as_str()], "and goes on under the old ones");
    c.start_again(config).await;
    let changes = "SELECT metadata FROM audit_events WHERE action = 'platform.names_changed' ORDER BY id";
    let told: Vec<Value> = sqlx::query_scalar(changes).fetch_all(&c.app.owner_db).await.unwrap();
    assert_eq!(told.len(), 1);
    assert_eq!(
        (&told[0]["was"]["console"], &told[0]["now"]["console"]),
        (&json!("203.0.113.5"), &json!("console.example.com"))
    );
    assert_eq!(
        (&told[0]["variables"], &told[0]["addresses"], &told[0]["environments"]),
        (&json!(2), &json!(3), &json!(1))
    );
    for (key, value) in addresses("example.com", "/preview/pr-7") {
        assert_eq!(variable(&c.app, preview, key).await, value, "{key}");
    }
    assert_eq!(c.runtime(prod, "web").await["image"], image("console.example.com"));
    let hook: String =
        sqlx::query_scalar("SELECT url FROM webhook_endpoints").fetch_one(&c.app.owner_db).await.unwrap();
    assert_eq!(hook, format!("https://{web_now}/hooks?from=oxarium"));
    let callbacks: Vec<String> =
        sqlx::query_scalar("SELECT unnest(redirect_uris) FROM project_auth WHERE project_id = $1")
            .bind(project)
            .fetch_all(&c.app.owner_db)
            .await
            .unwrap();
    assert_eq!(callbacks, [format!("https://{web_now}/auth/callback"), elsewhere.to_owned()]);
    let passkeys = "SELECT passkeys_rp_id FROM project_auth";
    let passkeys: String = sqlx::query_scalar(passkeys).fetch_one(&c.app.owner_db).await.unwrap();
    assert_eq!(passkeys, web_now);

    // The names it had lead here as before; a page opened there has its new address.
    let routes = c.router.snapshot().await;
    for (was, now) in [(web_was.as_str(), web_now.as_str()), ("203.0.113.5", "console.example.com")] {
        let (old, new) = (routes.host(was).unwrap(), routes.host(now).unwrap());
        assert_eq!(old["moved_to"], format!("https://{now}"), "{old}");
        assert_eq!(old["service_id"], new["service_id"]);
        assert!(new.get("moved_to").is_none(), "{new}");
    }
    assert_eq!(routes.0["former_apps_domains"], json!(["apps.203-0-113-5.nip.io"]));

    // An app that says its old address in a sign-in gets the answer there.
    let client = enduser::clients::find(&c.app.state, ws, &project_ref).await.unwrap().unwrap();
    for host in [&web_was, &web_now] {
        let callback = format!("https://{host}/auth/callback");
        assert_eq!(client.redirect_env(&callback), Some(EnvironmentKind::Production), "{callback}");
        assert!(client.redirect_in(&callback, None) && client.logout_allowed(&format!("https://{host}/")), "{host}");
        assert_eq!(client.redirect_env(&format!("https://{host}/other")), None);
    }

    // Until an environment's turn comes its apps run on as they were.
    c.settle().await;
    assert_eq!(of_service(&c.desired(&c.node).await, "web")[0]["id"], before["id"]);
    let state = c.app.state.clone();
    let restarts = tokio::spawn(async move { names::restart_apps(&state).await });
    while !restarts.is_finished() {
        c.settle().await;
        c.run(&c.node).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    restarts.await.unwrap().unwrap();
    c.drain_out().await;
    c.run(&c.node).await;
    c.settle().await;
    let desired = c.desired(&c.node).await;
    let after = of_service(&desired, "web");
    assert_eq!(after.len(), 1, "{desired}");
    assert_ne!(after[0]["id"], before["id"]);
    let spec = &after[0]["spec"];
    assert_eq!(spec["image"], image("console.example.com"));
    assert_eq!(spec["env"]["OXARIUM_URL"], format!("https://{web_now}"));
    for (key, value) in addresses("example.com", "") {
        assert_eq!(spec["secret_env"][key], value);
    }
    // The server's names lead to the server, also those an app may have written down.
    for name in [web_now.as_str(), &web_was, "console.example.com"] {
        assert_eq!(spec["hosts"][name], "192.0.2.10", "{name}: {spec}");
    }
    assert!(spec["hosts"].get("203.0.113.5").is_none(), "an address needs no name: {spec}");

    // The next start with the same names changes nothing; one with the old ones moves back.
    let same = names::settle(by_domain, &c.app.db).await;
    assert_eq!(same.former, c.app.state.config.former);
    let back = names::settle(by_address, &c.app.db).await;
    assert_eq!(back.former().map(|names| names.console.as_str()).collect::<Vec<_>>(), ["console.example.com"]);
    assert_eq!(c.runtime(prod, "web").await["image"], image("203.0.113.5"));
    let told: Vec<Value> = sqlx::query_scalar(changes).fetch_all(&c.app.owner_db).await.unwrap();
    assert_eq!(told.len(), 2);
}

/// A server with sign-in on, and an app `web` that is not there yet: (project, its ref, production, preview `pr-7`).
async fn with_sign_in() -> (Cluster, Uuid, String, Uuid, Uuid) {
    let c = Cluster::start_with(|env| {
        for (k, v) in [
            ("POSTGRES_IMAGE", "registry.example/postgres:18"),
            ("ROUTER_IMAGE", "registry.example/oxarium-router:0.4.0"),
            ("BACKUP_S3_ENDPOINT", "http://127.0.0.1:9"),
            ("BACKUP_S3_BUCKET", "backups"),
            ("BACKUP_S3_ACCESS_KEY_ID", "test-access-key"),
            ("BACKUP_S3_SECRET_ACCESS_KEY", "test-secret-key-0123456789"),
            ("AUTH_DOMAIN", "auth.example.test"),
            ("MAIL_SMTP_URL", "smtp://mail.example.test:1025?tls=none"),
            ("MAIL_FROM", "Oxarium <login@example.test>"),
        ] {
            env.insert(k.to_owned(), v.to_owned());
        }
    })
    .await;
    let (owner, workspace) = (&c.owner.auth, c.owner.workspace_id);
    let sign_in = json!({ "enabled": true, "slug": "kopi" });
    c.app.put(&format!("/v1/workspaces/{workspace}/auth"), owner, sign_in).await.assert(StatusCode::OK, "");
    let (project, prod) = c.app.create_project(owner, workspace, "Shop").await;
    let project_ref = c.project_ref(project).await;
    let preview = c.app.create_environment(owner, project, "pr-7").await;
    (c, project, project_ref, prod, preview)
}

/// How often each environment's variables changed.
async fn changes(app: &TestApp) -> HashMap<Uuid, i64> {
    let sql = "SELECT environment_id, variables FROM environment_versions";
    let rows: Vec<(Uuid, i64)> = sqlx::query_as(sql).fetch_all(&app.owner_db).await.unwrap();
    rows.into_iter().collect()
}

/// The addresses that a new release tells apps of (auth.md "The project's API host") reach the
/// environments of the release before, and nobody notices: no app is shown as behind or starts
/// again on their account, a release in progress neither. The next deployment has them.
#[tokio::test]
async fn an_environment_gets_its_new_addresses_unnoticed() {
    use oxarium_backend::service::enduser_auth::add_new_addresses;
    let (c, _, project_ref, prod, preview) = with_sign_in().await;
    let (app, owner) = (&c.app, &c.owner.auth);

    // As the release before left them. Somebody had written one of the names by hand.
    let new = ["OXARIUM_API_URL", "OXARIUM_PUBLISHABLE_KEY", "OXARIUM_SIGN_IN_URL"];
    sqlx::query("DELETE FROM variables WHERE key = ANY($1)").bind(new).execute(&app.owner_db).await.unwrap();
    let by_hand = "https://by-hand.example";
    app.put(&format!("/v1/environments/{preview}/variables/{}", new[2]), owner, json!({ "value": by_hand }))
        .await
        .assert(StatusCode::OK, "");
    c.released(prod, json!({ "web": image("web", 1) }), Some(WEB_ONLY)).await;
    // The next release is in progress and has taken its variables.
    let r = c.deploy(owner, prod, json!({ "web": image("web", 2) }), None).await;
    r.assert(StatusCode::CREATED, "");
    let second = r.id_at("/id");
    c.settle().await;
    let taken: Option<i64> = sqlx::query_scalar("SELECT variables_version FROM deployments WHERE id = $1")
        .bind(second)
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    assert!(taken.is_some(), "it read its variables");

    let before = changes(app).await;
    // Every start does it, and every replica.
    for _ in 0..2 {
        add_new_addresses(&app.state).await.unwrap();
        assert_eq!(changes(app).await, before, "what is measured by the count is as it was");
    }
    let api = format!("https://{project_ref}.{APPS_DOMAIN}");
    let preview_api = format!("{api}/preview/pr-7");
    for (environment_id, values) in [
        (prod, [api.as_str(), project_ref.as_str(), "https://kopi.auth.example.test"]),
        (preview, [preview_api.as_str(), project_ref.as_str(), by_hand]),
    ] {
        for (key, value) in new.into_iter().zip(values) {
            assert_eq!(variable(app, environment_id, key).await, value, "{key}");
        }
    }
    let theirs: Vec<String> =
        sqlx::query_scalar("SELECT key FROM variables WHERE NOT managed").fetch_all(&app.owner_db).await.unwrap();
    assert_eq!(theirs, [new[2]], "what somebody wrote stays theirs");

    // The release goes on with what it took, and none follows it.
    assert_eq!(c.finish(second).await["status"], "ready");
    assert_eq!(c.runtime(prod, "web").await["config_stale"], false);
    assert_eq!(deployments(app).await, 2);

    c.released(prod, json!({ "web": image("web", 3) }), None).await;
    let desired = c.desired(&c.node).await;
    let next = of_service(&desired, "web").into_iter().find(|i| i["spec"]["image"] == image("web", 3)).unwrap();
    assert_eq!(next["spec"]["secret_env"][new[0]], api);
}

/// Before 0.2.0 `OXARIUM_AUTH_ISSUER` was the sign-in host. The next start corrects it where it still is, and only
/// there: what runs is behind by it until somebody starts it again, and a later start changes nothing.
#[tokio::test]
async fn an_environment_from_before_gets_its_projects_issuer() {
    use oxarium_backend::{crypto::Aad, repo, service::enduser_auth::correct_issuers};
    const KEY: &str = "OXARIUM_AUTH_ISSUER";
    let (c, project, project_ref, prod, preview) = with_sign_in().await;
    let (app, owner) = (&c.app, &c.owner.auth);
    let made_now = app.create_environment(owner, project, "pr-8").await;
    let keyring = &app.state.keyring;
    let before = async |environment_id: Uuid, under: Uuid| {
        let aad = Aad::Variable { environment_id: under, key: KEY };
        let sealed = keyring.seal(b"https://kopi.auth.example.test", aad).unwrap();
        repo::variables::upsert_managed(&app.owner_db, environment_id, KEY, &sealed).await.unwrap();
    };
    before(prod, prod).await;
    before(preview, preview).await;
    // One that this server cannot read stays as it is, and ends nothing.
    let unread = app.create_environment(owner, project, "pr-1").await;
    before(unread, prod).await;
    c.released(prod, json!({ "web": image("web", 1) }), Some(WEB_ONLY)).await;
    assert_eq!(c.runtime(prod, "web").await["config_stale"], false);

    let at_first = changes(app).await;
    // Two replicas start at once.
    let start = || {
        let state = app.state.clone();
        tokio::spawn(async move { correct_issuers(&state).await.unwrap() })
    };
    let (one, two) = tokio::join!(start(), start());
    assert_eq!(one.unwrap() + two.unwrap(), 2, "each one once");
    let api = format!("https://{project_ref}.{APPS_DOMAIN}");
    let issuer = format!("{api}/auth/v1");
    assert_eq!(variable(app, prod, KEY).await, issuer);
    assert_eq!(variable(app, preview, KEY).await, format!("{api}/preview/pr-7/auth/v1"));
    let corrected = changes(app).await;
    for (environment, was) in &at_first {
        let more = i64::from([prod, preview].contains(environment));
        assert_eq!(corrected[environment], was + more, "{environment} of {prod}, {preview}, {made_now}, {unread}");
    }
    assert_eq!(correct_issuers(&app.state).await.unwrap(), 0, "a later start");
    assert_eq!(changes(app).await, corrected);

    // It is behind, and goes on as it was. Its next deployment has the address.
    c.settle().await;
    assert_eq!(c.runtime(prod, "web").await["config_stale"], true);
    assert_eq!(deployments(app).await, 1);
    c.released(prod, json!({ "web": image("web", 2) }), None).await;
    let desired = c.desired(&c.node).await;
    let next = of_service(&desired, "web").into_iter().find(|i| i["spec"]["image"] == image("web", 2)).unwrap();
    assert_eq!(next["spec"]["secret_env"][KEY], issuer);
    assert_eq!(c.runtime(prod, "web").await["config_stale"], false);
}

/// Of the names a server had, the last two sets lead to it, each for 90 days.
#[tokio::test]
async fn former_names_end() {
    let app = TestApp::spawn_with(at_an_address).await;
    let start = async |domain: &str| names::settle(at_domain(&app.state.config, domain), &app.db).await;
    let domains = |config: &Config| config.former().map(|names| names.apps.clone()).collect::<Vec<_>>();
    for domain in ["a.test", "b.test", "c.test"] {
        start(domain).await;
    }
    let config = start("d.test").await;
    assert_eq!(domains(&config), ["apps.c.test", "apps.b.test"]);
    let left = config.former[0].until - time::OffsetDateTime::now_utc();
    assert_eq!(left.whole_days(), 89, "{left}");
    sqlx::query("UPDATE platform_installation SET former_names = jsonb_set(former_names, '{0,until}', $1)")
        .bind(json!("2026-01-01T00:00:00Z"))
        .execute(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(domains(&start("d.test").await), ["apps.b.test"]);
}

/// The labels of default hostnames (compute.md "Hostnames, domains and TLS"), as the database makes them.
#[tokio::test]
async fn labels_of_default_hostnames() {
    const REF: &str = "p4k9x2m7qa";
    let app = TestApp::spawn().await;
    let label = async |service: &str, environment: &str, kind: &str, form: i32| -> String {
        sqlx::query_scalar("SELECT app_label($1, $2, $3, $4, $5)")
            .bind(service)
            .bind(environment)
            .bind(kind)
            .bind(REF)
            .bind(form)
            .fetch_one(&app.db)
            .await
            .unwrap()
    };
    let preview = async |service: &str, environment: &str| label(service, environment, "preview", 0).await;
    assert_eq!(label("web", "production", "production", 0).await, "web-p4k9x2m7qa");
    assert_eq!(preview("api", "pr-12").await, "api-pr-12-p4k9x2m7qa");

    // Up to 63 characters it is whole; a longer one is cut and says which with a hash.
    let service = "a-twenty-char-servic";
    assert!(preview(service, &"e".repeat(31)).await.contains(&"e".repeat(31)));
    for environment in ["e".repeat(32), format!("{}-{}", "e".repeat(23), "f".repeat(16)), "e".repeat(40)] {
        let cut = preview(service, &environment).await;
        assert!(cut.len() <= 63 && !cut.contains(&environment) && !cut.contains("--"), "{cut}");
    }
    let long = preview(service, "feature-a-very-long-branch-name-number-4").await;
    assert_eq!(long, "a-twenty-char-servic-feature-a-very-long-bran-acabfe-p4k9x2m7qa");
    assert_ne!(preview(service, "feature-a-very-long-branch-name-number-5").await, long);

    // One that somebody else has gets a longer hash each time.
    let mut forms = Vec::new();
    for form in 0..=3 {
        forms.push(label("web", "admin", "preview", form).await);
        assert!(label(service, &"e".repeat(40), "preview", form).await.len() <= 63);
    }
    let lengths: Vec<usize> = forms.iter().map(String::len).collect();
    assert_eq!(lengths, [20, 29, 33, 37], "{forms:?}");
    assert!(forms.iter().all(|f| f.starts_with("web-admin-") && f.ends_with("-p4k9x2m7qa")), "{forms:?}");

    // The API host is `<ref>.<APPS_DOMAIN>` (or a Supabase ref): no app's ever has that shape.
    let names = ["a", "web", "x1", "production", "pr-12", &"e".repeat(40), &"s".repeat(20), "abcdefghij"];
    for service in names {
        for environment in names {
            for (kind, form) in [("production", 0), ("preview", 0), ("preview", 1), ("preview", 3)] {
                let label = label(service, environment, kind, form).await;
                assert!(label.contains('-') && !oxarium_backend::enduser::is_api_label(&label), "{label}");
            }
        }
    }
    assert!(oxarium_backend::enduser::is_api_label(REF));
    assert!(oxarium_backend::enduser::is_api_label("abcdefghijklmnopqrst"));
    assert!(!oxarium_backend::enduser::is_api_label("1bcdefghij"));
    assert!(!oxarium_backend::enduser::is_api_label("abcdefghijklmnopqrs1"));
}

/// Production's service `web-admin` and the service `web` of a preview named `admin` make the same
/// label. Production's has it, whichever came first, and no address leads to two apps.
#[tokio::test]
async fn a_preview_never_answers_at_productions_address() {
    const ADMIN: &str = "[services.web]\nkind = \"web\"\n[services.web-admin]\nkind = \"web\"\n";
    let c = Cluster::start().await;
    let (app, owner) = (&c.app, &c.owner.auth);
    app.state.compute.domains.set_issuer(Arc::new(FakeIssuer::default()));
    app.state.compute.domains.set_resolver(Arc::new(Dns));
    let web = || json!({ "web": image("web", 1) });
    let both = || json!({ "web": image("web", 1), "web-admin": image("admin", 1) });
    // Which runtime each hostname leads to; no hostname is there twice.
    let leads_to = async || -> HashMap<String, Value> {
        let routes = c.router.snapshot().await;
        let hosts = routes.0["hosts"].as_array().unwrap();
        let by_name: HashMap<String, Value> =
            hosts.iter().map(|h| (h["hostname"].as_str().unwrap().to_owned(), h["service_id"].clone())).collect();
        assert_eq!(by_name.len(), hosts.len(), "{hosts:?}");
        by_name
    };
    let runtime_id = async |environment: Uuid, service: &str| -> Value {
        let id: Uuid = sqlx::query_scalar(
            "SELECT r.id FROM service_runtimes r JOIN services s ON s.id = r.service_id \
              WHERE r.environment_id = $1 AND s.name = $2",
        )
        .bind(environment)
        .bind(service)
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
        json!(id)
    };

    for production_first in [true, false] {
        let name = if production_first { "First" } else { "Second" };
        let (project, prod) = app.create_project(owner, c.owner.workspace_id, name).await;
        let project_ref = c.project_ref(project).await;
        let everyday = format!("web-admin-{project_ref}.{APPS_DOMAIN}");
        sqlx::query("INSERT INTO project_auth (project_id, workspace_id) VALUES ($1, $2)")
            .bind(project)
            .bind(c.owner.workspace_id)
            .execute(&app.owner_db)
            .await
            .unwrap();
        let (images, config) = if production_first { (both(), ADMIN) } else { (web(), WEB_ONLY) };
        c.released(prod, images, Some(config)).await;
        let preview = app.create_environment(owner, project, "admin").await;
        c.released(preview, web(), Some(WEB_ONLY)).await;
        if !production_first {
            // Nobody else wants it yet.
            assert_eq!(c.runtime(preview, "web").await["url"], format!("https://{everyday}"));
            c.released(prod, both(), Some(ADMIN)).await;
        }

        let admin = c.runtime(prod, "web-admin").await;
        assert_eq!(admin["url"], format!("https://{everyday}"), "{name}");
        let theirs = c.runtime(preview, "web").await;
        let moved = theirs["url"].as_str().unwrap().strip_prefix("https://").unwrap().to_owned();
        assert!(
            moved.starts_with("web-admin-") && moved.ends_with(&format!("-{project_ref}.{APPS_DOMAIN}")),
            "{moved}"
        );
        assert_ne!(moved, everyday);
        let hosts = leads_to().await;
        assert_eq!(hosts[&everyday], runtime_id(prod, "web-admin").await, "{name}");
        assert_eq!(hosts[&moved], runtime_id(preview, "web").await, "{name}");

        // Its domains, its sign-in and, from its next release on, the app itself know the same address.
        let domains = app.get(&format!("/v1/environments/{preview}/domains"), owner).await;
        domains.assert(StatusCode::OK, "");
        assert_eq!(domains.body["data"][0]["hostname"], moved, "{}", domains.text);
        // A service that does not run there yet says the label that it would get.
        let host = format!("{}.example.org", name.to_lowercase());
        let body = json!({ "hostname": host, "service_id": admin["service_id"] });
        let added = app.post(&format!("/v1/environments/{preview}/domains"), owner, body).await;
        added.assert(StatusCode::CREATED, "");
        let leads_there = format!("web-admin-admin-{project_ref}.{APPS_DOMAIN}");
        assert_eq!(added.body["dns_records"][1]["value"], leads_there, "{}", added.text);
        let client = oxarium_backend::enduser::clients::find(&app.state, c.owner.workspace_id, &project_ref);
        let client = client.await.unwrap().unwrap();
        for (host, kind) in [
            (&everyday, oxarium_backend::domain::EnvironmentKind::Production),
            (&moved, oxarium_backend::domain::EnvironmentKind::Preview),
        ] {
            assert_eq!(client.redirect_env(&format!("https://{host}/auth/callback")), Some(kind), "{name}: {host}");
        }
        c.released(preview, json!({ "web": image("web", 2) }), Some(WEB_ONLY)).await;
        assert_eq!(c.runtime(preview, "web").await["url"], theirs["url"], "a release keeps the address");
        let desired = c.desired(&c.node).await;
        let ran = of_service(&desired, "web")
            .into_iter()
            .find(|i| i["spec"]["image"] == image("web", 2) && i["spec"]["env"]["OXARIUM_PROJECT_ID"] == json!(project))
            .unwrap_or_else(|| panic!("the preview's app is not there: {desired}"));
        assert_eq!(ran["spec"]["env"]["OXARIUM_URL"], theirs["url"]);
    }
}

/// Two that want the same label at the same moment: the second waits for the first, and then both have one.
#[tokio::test]
async fn labels_taken_at_the_same_moment() {
    let app = TestApp::spawn().await;
    let owner = app.setup_owner().await;
    let (project, prod) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
    let mut previews = Vec::new();
    for name in ["admin", "a-b", "b"] {
        previews.push(app.create_environment(&owner.auth, project, name).await);
    }
    let mut services = HashMap::new();
    for name in ["web", "web-admin", "web-a"] {
        let id = Uuid::now_v7();
        sqlx::query("INSERT INTO services (id, project_id, workspace_id, name, kind) VALUES ($1, $2, $3, $4, 'web')")
            .bind(id)
            .bind(project)
            .bind(owner.workspace_id)
            .bind(name)
            .execute(&app.owner_db)
            .await
            .unwrap();
        services.insert(name, id);
    }
    let insert = |service: &str, environment: Uuid| {
        sqlx::query(
            "INSERT INTO service_runtimes (id, service_id, environment_id, project_id, cpu_millis, memory_bytes) \
             VALUES ($1, $2, $3, $4, 250, 268435456) ON CONFLICT (environment_id, service_id) DO NOTHING",
        )
        .bind(Uuid::now_v7())
        .bind(services[service])
        .bind(environment)
        .bind(project)
    };
    let label = async |service: &str, environment: Uuid| -> String {
        sqlx::query_scalar("SELECT label FROM service_runtimes WHERE service_id = $1 AND environment_id = $2")
            .bind(services[service])
            .bind(environment)
            .fetch_one(&app.owner_db)
            .await
            .unwrap()
    };
    let [admin, a_b, b] = previews[..] else { panic!("three previews") };
    let project_ref: String = sqlx::query_scalar("SELECT ref FROM projects WHERE id = $1")
        .bind(project)
        .fetch_one(&app.owner_db)
        .await
        .unwrap();

    // (what begins first, what comes while that is open, the label both want)
    for (first, second, wanted) in [
        (("web", admin), ("web-admin", prod), "web-admin"),
        (("web", a_b), ("web-a", b), "web-a-b"),
        // The same runtime twice, as two deployments of a new service make it: one row, the everyday label.
        (("web", b), ("web", b), "web-b"),
    ] {
        let mut begun = app.owner_db.begin().await.unwrap();
        assert_eq!(insert(first.0, first.1).execute(&mut *begun).await.unwrap().rows_affected(), 1);
        let mut other = app.owner_db.begin().await.unwrap();
        let waits = {
            let mut statement = Box::pin(insert(second.0, second.1).execute(&mut *other));
            assert!(
                tokio::time::timeout(Duration::from_millis(300), &mut statement).await.is_err(),
                "{second:?} did not wait for {first:?}"
            );
            begun.commit().await.unwrap();
            statement.await.unwrap().rows_affected()
        };
        other.commit().await.unwrap();
        assert_eq!(waits, u64::from(first != second), "{second:?}");
        let everyday = format!("{wanted}-{project_ref}");
        let has_it = if second.1 == prod { second } else { first };
        assert_eq!(label(has_it.0, has_it.1).await, everyday);
        if first != second {
            let has_not = if second.1 == prod { first } else { second };
            let moved = label(has_not.0, has_not.1).await;
            assert!(moved.starts_with(&format!("{wanted}-")) && moved.ends_with(&project_ref), "{moved}");
            assert_eq!(moved.len(), everyday.len() + 9, "{moved}");
        }
    }
}

/// What a tier allows, what an operator may change, and how resource
/// changes reach the running instances.
#[tokio::test]
async fn tier_limits_and_operator_changes() {
    let c = Cluster::start().await;
    let (app, owner) = (&c.app, &c.owner.auth);
    let (_, prod) = app.create_project(owner, c.owner.workspace_id, "Shop").await;
    c.released(prod, json!({ "web": image("web", 1) }), Some(WEB_ONLY)).await;
    let web = c.runtime(prod, "web").await;
    let service_id = uuid_at(&web, "/service_id");
    let path = format!("/v1/environments/{prod}/services/{service_id}");
    assert_eq!(app.get(&path, owner).await.body, web);

    // Free: one replica, the free size, sleeps after at most 30 minutes.
    let r = app
        .patch(
            &path,
            owner,
            json!({ "replicas": 2, "resources": { "cpu_millis": 500, "memory_bytes": 512 << 20 }, "sleep_after_s": null }),
        )
        .await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "tier_limit_exceeded");
    assert_eq!(
        r.body["errors"],
        json!([
            { "field": "replicas", "code": "tier_limit", "limit": 1 },
            { "field": "resources.cpu_millis", "code": "tier_limit", "limit": 250 },
            { "field": "resources.memory_bytes", "code": "tier_limit", "limit": 256 << 20 },
            { "field": "sleep_after_s", "code": "tier_limit", "limit": 1800 },
        ])
    );
    // Shape errors are validation errors, not tier limits.
    let r = app.patch(&path, owner, json!({ "replicas": 11, "public": false })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    let fields: Vec<&str> = r.body["errors"].as_array().unwrap().iter().map(|e| e["field"].as_str().unwrap()).collect();
    assert_eq!(fields, ["replicas", "public"], "web is always public");
    // Within the tier.
    let r = app.patch(&path, owner, json!({ "sleep_after_s": 120 })).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["sleep_after_s"], 120);
    // Sizes are the cloud plans' (compute.md "Compute sizes"): without platform billing, none.
    let r = app.patch(&path, owner, json!({ "size": "micro" })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    assert_eq!(r.body["errors"][0]["field"], "size");
    assert_eq!(r.body["size"], Value::Null);

    // Operators change the tier; tenants cannot reach the operator endpoint.
    let admin_path = format!("/v1/admin/environments/{prod}/services/{service_id}");
    let member = app.add_member(owner, c.owner.workspace_id, "admin@example.com", "admin").await;
    let refused = app.patch(&admin_path, &member.auth, json!({ "tier": "paid" })).await;
    assert!(matches!(refused.status, StatusCode::FORBIDDEN | StatusCode::NOT_FOUND), "{}", refused.text);
    app.patch(&admin_path, owner, json!({ "tier": "gold" })).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "");
    // gVisor installations never run tenant code under runc.
    app.patch(&admin_path, owner, json!({ "sandbox": "runc" }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    let r = app.patch(&admin_path, owner, json!({ "tier": "paid" })).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["tier"], "paid");
    assert_eq!(r.body["resources"], json!({ "cpu_millis": 500, "memory_bytes": 512 << 20 }));
    assert_eq!(r.body["sleep_after_s"], Value::Null, "paid services never sleep by default");

    // New resources come with a new instance, make-before-break, without a deployment.
    let old = of_service(&c.desired(&c.node).await, "web")[0].clone();
    c.settle().await;
    let desired = c.desired(&c.node).await;
    let webs = of_service(&desired, "web");
    assert_eq!(webs.len(), 2, "{desired}");
    let new = webs.iter().find(|i| i["id"] != old["id"]).unwrap().clone();
    assert_eq!(new["spec"]["resources"], json!({ "cpu_millis": 500, "memory_bytes": 512 << 20 }));
    assert_eq!(new["spec"]["sleep_after_s"], Value::Null);
    assert_eq!(new["spec"]["image"], image("web", 1));
    c.run(&c.node).await;
    c.settle().await;
    c.drain_out().await;
    c.run(&c.node).await;
    c.settle().await;
    let desired = c.desired(&c.node).await;
    assert_eq!(of_service(&desired, "web").len(), 1, "{desired}");
    assert_eq!(of_service(&desired, "web")[0]["id"], new["id"]);
    // The paid limits of the routes follow the tier.
    let routes = c.router.snapshot().await;
    let service = routes.internal(prod, "web").unwrap();
    // Paid services have no request limit: the field is left out.
    assert!(service["limits"].get("max_requests").is_none(), "{service}");
    assert_eq!(service["limits"]["max_body_bytes"], 100 * 1024 * 1024);

    // Paid: several replicas, up to the paid maximum.
    let r = app.patch(&path, owner, json!({ "replicas": 3 })).await;
    r.assert(StatusCode::OK, "");
    c.settle().await;
    assert_eq!(of_service(&c.desired(&c.node).await, "web").len(), 3);
    c.run(&c.node).await;
    c.settle().await;
    let web = c.runtime(prod, "web").await;
    assert_eq!((&web["status"], web["instances"].as_array().unwrap().len()), (&json!("running"), 3), "{web}");
    assert_eq!(Routes::upstreams(c.router.snapshot().await.internal(prod, "web").unwrap()).len(), 3);
    let r = app.patch(&path, owner, json!({ "replicas": 11 })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    let r = app.patch(&path, owner, json!({ "resources": { "cpu_millis": 4000, "memory_bytes": 9_i64 << 30 } })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    // An operator may go past the tier.
    let r =
        app.patch(&admin_path, owner, json!({ "resources": { "cpu_millis": 100, "memory_bytes": 64 << 20 } })).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["resources"], json!({ "cpu_millis": 100, "memory_bytes": 64 << 20 }));

    // Scale to zero: stopped, nothing runs, the service stays.
    let r = app.patch(&path, owner, json!({ "replicas": 0 })).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["status"], "stopped");
    c.settle().await;
    c.drain_out().await;
    c.run(&c.node).await;
    c.settle().await;
    assert!(of_service(&c.desired(&c.node).await, "web").is_empty());
    // And it cannot be placed when the node has no room: the runtime says why.
    let r =
        app.patch(&admin_path, owner, json!({ "resources": { "cpu_millis": 4000, "memory_bytes": 64 << 20 } })).await;
    r.assert(StatusCode::OK, "");
    app.patch(&path, owner, json!({ "replicas": 2 })).await.assert(StatusCode::OK, "");
    c.settle().await;
    let web = c.runtime(prod, "web").await;
    assert_eq!((&web["status"], &web["status_message"]), (&json!("failed"), &json!("unschedulable")), "{web}");
}

/// Cron services keep no container: the agent starts one per run and
/// reports the runs; "run now" is an operation for the agent.
#[tokio::test]
async fn cron_runs_are_recorded_and_run_on_demand() {
    let c = Cluster::start().await;
    let (app, owner) = (&c.app, &c.owner.auth);
    let (_, prod) = app.create_project(owner, c.owner.workspace_id, "Shop").await;
    let file = "[services.nightly]\nkind = \"cron\"\nstart = \"node nightly.js\"\nschedule = \"0 18 * * *\"\n\
                timeout_s = 600\n\n[services.web]\nkind = \"web\"\n";
    c.released(prod, json!({ "nightly": image("nightly", 1), "web": image("web", 1) }), Some(file)).await;

    let desired = c.desired(&c.node).await;
    let cron = of_service(&desired, "nightly")[0].clone();
    assert_eq!(cron["spec"]["schedule"], json!({ "cron": "0 18 * * *", "timeout_s": 600 }));
    assert_eq!(cron["spec"]["restart"], "never");
    assert_eq!(cron["spec"]["ports"], json!([]));
    assert_eq!(cron["spec"]["health"], Value::Null);
    assert_eq!(cron["spec"]["sleep_after_s"], Value::Null);
    assert_eq!(cron["spec"]["command"], json!(["/bin/sh", "-c", "node nightly.js"]));

    let nightly = c.runtime(prod, "nightly").await;
    let service_id = uuid_at(&nightly, "/service_id");
    assert_eq!(nightly["status"], "scheduled", "{nightly}");
    assert_eq!(nightly["schedule"], "0 18 * * *");
    assert!(nightly["next_run_at"].as_str().unwrap().contains("T18:00:00"), "{nightly}");
    assert_eq!(nightly["last_run"], Value::Null);
    assert_eq!((&nightly["url"], &nightly["internal_host"]), (&Value::Null, &Value::Null));
    // Other kinds have none of the cron fields.
    assert!(c.runtime(prod, "web").await.get("schedule").is_none());
    // Not routed.
    assert!(c.router.snapshot().await.internal(prod, "nightly").is_none());

    // The agent reports its runs with the instance.
    let report_runs = async |runs: Value, operations: Value| {
        let desired = c.desired(&c.node).await;
        let reports: Vec<Value> = instances(&desired)
            .iter()
            .map(|inst| {
                let cron = inst["spec"]["service"]["kind"] == "cron";
                let mut report = json!({
                    "id": inst["id"], "generation": inst["generation"], "restarts": 0,
                    "state": if cron { "stopped" } else { "running" },
                    "healthy": if cron { Value::Null } else { json!(true) },
                    "address": address_of(inst["id"].as_str().unwrap()),
                });
                if cron {
                    report["app"] = json!({ "runs": runs });
                }
                report
            })
            .collect();
        c.node.report(desired["generation"].as_i64().unwrap(), Value::Array(reports), operations).await
    };
    report_runs(
        json!([
            { "scheduled_for": "2026-01-01T18:00:00Z", "started_at": "2026-01-01T18:00:01Z",
              "finished_at": "2026-01-01T18:00:09Z", "state": "succeeded", "exit_code": 0 },
            { "scheduled_for": "2026-01-02T18:00:00Z", "started_at": "2026-01-02T18:00:01Z",
              "finished_at": "2026-01-02T18:00:03Z", "state": "failed", "exit_code": 3 },
            { "scheduled_for": "2026-01-03T18:00:00Z", "state": "skipped_overlap" },
        ]),
        json!([]),
    )
    .await
    .assert(200, "");
    let runs_path = format!("/v1/environments/{prod}/services/{service_id}/runs");
    let runs = app.get(&runs_path, owner).await;
    runs.assert(StatusCode::OK, "");
    let states: Vec<(&str, &str)> = runs.body["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (r["state"].as_str().unwrap(), r["trigger"].as_str().unwrap()))
        .collect();
    assert_eq!(states, [("skipped_overlap", "schedule"), ("failed", "schedule"), ("succeeded", "schedule")]);
    assert_eq!(runs.body["data"][1]["exit_code"], 3);
    assert_eq!(c.runtime(prod, "nightly").await["last_run"]["state"], "skipped_overlap");
    // A run is reported again when it ends: one row per scheduled time.
    report_runs(
        json!([{ "scheduled_for": "2026-01-02T18:00:00Z", "started_at": "2026-01-02T18:00:01Z",
                 "finished_at": "2026-01-02T18:00:05Z", "state": "succeeded", "exit_code": 0 }]),
        json!([]),
    )
    .await
    .assert(200, "");
    let runs = app.get(&runs_path, owner).await;
    assert_eq!(runs.body["data"].as_array().unwrap().len(), 3);
    assert_eq!(runs.body["data"][1]["state"], "succeeded");
    // An unknown run state is refused.
    report_runs(json!([{ "scheduled_for": "2026-01-04T18:00:00Z", "state": "exploded" }]), json!([]))
        .await
        .assert(422, "validation_failed");

    // Run now: an `instance.run` operation for the node that holds the instance.
    app.post_empty(&runs_path, owner).await.assert(StatusCode::NO_CONTENT, "");
    app.post_empty(&runs_path, owner).await.assert(StatusCode::CONFLICT, "conflict");
    let desired = c.desired(&c.node).await;
    let operations = desired["operations"].as_array().unwrap();
    assert_eq!(operations.len(), 1, "{desired}");
    assert_eq!(operations[0]["kind"], "instance.run");
    assert_eq!(operations[0]["params"]["instance_id"], cron["id"]);
    let now = time::OffsetDateTime::now_utc();
    let stamp = |t: time::OffsetDateTime| t.format(&time::format_description::well_known::Rfc3339).unwrap();
    report_runs(
        json!([{ "scheduled_for": stamp(now), "started_at": stamp(now), "finished_at": stamp(now),
                 "state": "succeeded", "exit_code": 0 }]),
        json!([{ "id": operations[0]["id"], "state": "succeeded" }]),
    )
    .await
    .assert(200, "");
    let runs = app.get(&runs_path, owner).await;
    assert_eq!(runs.body["data"][0]["trigger"], "manual", "{}", runs.text);
    assert!(c.desired(&c.node).await["operations"].as_array().unwrap().is_empty());
    app.post_empty(&runs_path, owner).await.assert(StatusCode::NO_CONTENT, "");

    // Only the last 100 runs of a service are kept.
    for batch in 0..6 {
        let runs: Vec<Value> = (0..20)
            .map(|i| {
                let minute = batch * 20 + i;
                json!({ "scheduled_for": format!("2026-02-01T{:02}:{:02}:00Z", minute / 60, minute % 60),
                        "state": "succeeded", "exit_code": 0 })
            })
            .collect();
        report_runs(Value::Array(runs), json!([])).await.assert(200, "");
    }
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM cron_runs").fetch_one(&app.owner_db).await.unwrap();
    assert_eq!(kept, 100);
    assert!(app.get(&runs_path, owner).await.body["data"].as_array().unwrap().len() <= 100);

    // Only cron services run on demand.
    let web = uuid_at(&c.runtime(prod, "web").await, "/service_id");
    app.post_empty(&format!("/v1/environments/{prod}/services/{web}/runs"), owner)
        .await
        .assert(StatusCode::CONFLICT, "conflict");
    // A schedule the platform cannot run fails the deployment and names the key.
    let bad = "[services.nightly]\nkind = \"cron\"\nstart = \"x\"\nschedule = \"every day\"\n";
    let r = c.deploy(owner, prod, json!({ "nightly": image("nightly", 2) }), Some(bad)).await;
    r.assert(StatusCode::CREATED, "");
    assert_eq!((&r.body["status"], &r.body["status_message"]), (&json!("failed"), &json!("config_invalid")));
    assert!(r.body["status_detail"].as_str().unwrap().contains("schedule"), "{}", r.text);
}

/// Service definitions: created by hand or by `oxarium.toml`, at most ten
/// per project, strict configuration.
#[tokio::test]
async fn service_definitions() {
    let c = Cluster::start().await;
    let (app, owner) = (&c.app, &c.owner.auth);
    let (project, prod) = app.create_project(owner, c.owner.workspace_id, "Shop").await;
    let services = format!("/v1/projects/{project}/services");

    let created = app
        .post(&services, owner, json!({ "name": "api", "kind": "api", "root": "apps/api", "config": { "port": 4000 } }))
        .await;
    created.assert(StatusCode::CREATED, "");
    let api = uuid_at(&created.body, "/id");
    assert_eq!(created.body["project_id"], project.to_string());
    assert_eq!((&created.body["kind"], &created.body["root"]), (&json!("api"), &json!("apps/api")));
    assert_eq!(created.body["config"]["port"], 4000);
    assert_eq!(created.body["config_keys_from_file"], json!([]));
    app.post(&services, owner, json!({ "name": "api", "kind": "web" }))
        .await
        .assert(StatusCode::CONFLICT, "name_taken");
    let bad = app.post(&services, owner, json!({ "name": "Bad_Name", "kind": "lambda", "root": "../up" })).await;
    bad.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    let fields: Vec<&str> =
        bad.body["errors"].as_array().unwrap().iter().map(|e| e["field"].as_str().unwrap()).collect();
    assert_eq!(fields, ["name", "kind", "root"]);
    // Unknown and misplaced keys are named.
    let bad = app.post(&services, owner, json!({ "name": "w", "kind": "worker", "config": { "prot": 1 } })).await;
    bad.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    assert_eq!(bad.body["errors"][0]["field"], "config.prot");
    let bad =
        app.post(&services, owner, json!({ "name": "n", "kind": "cron", "config": { "schedule": "every day" } })).await;
    bad.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    assert_eq!(bad.body["errors"][0]["field"], "config.schedule", "{}", bad.text);
    // Only cron services have a schedule.
    let bad =
        app.post(&services, owner, json!({ "name": "n", "kind": "web", "config": { "schedule": "0 3 * * *" } })).await;
    bad.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");

    let got = app.get(&format!("/v1/services/{api}"), owner).await;
    got.assert(StatusCode::OK, "");
    assert_eq!(got.body, created.body);
    let patched =
        app.patch(&format!("/v1/services/{api}"), owner, json!({ "config": { "start": "node api.js" } })).await;
    patched.assert(StatusCode::OK, "");
    assert_eq!(
        (&patched.body["config"]["start"], &patched.body["config"]["port"]),
        (&json!("node api.js"), &json!(4000))
    );

    // The file of what is live in production updates the definition; what the file sets stays the file's.
    let file = "[services.api]\nkind = \"api\"\nroot = \"services/api\"\nport = 5000\n";
    c.released(prod, json!({ "api": image("api", 1) }), Some(file)).await;
    let got = app.get(&format!("/v1/services/{api}"), owner).await;
    assert_eq!((&got.body["root"], &got.body["config"]["port"]), (&json!("services/api"), &json!(5000)));
    assert_eq!(got.body["config"]["start"], "node api.js", "keys the file does not set keep their value");
    assert_eq!(got.body["config_keys_from_file"], json!(["port", "root"]));
    for (change, field) in [(json!({ "config": { "port": 6000 } }), "config.port"), (json!({ "root": "api" }), "root")]
    {
        let refused = app.patch(&format!("/v1/services/{api}"), owner, change).await;
        refused.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
        assert_eq!(refused.body["errors"], json!([{ "field": field, "code": "set_by_file" }]));
    }
    app.patch(&format!("/v1/services/{api}"), owner, json!({ "root": "services/api" }))
        .await
        .assert(StatusCode::OK, "");
    // The kind of an existing service cannot change through the file.
    let other_kind = "[services.api]\nkind = \"worker\"\n";
    let r = c.deploy(owner, prod, json!({ "api": image("api", 2) }), Some(other_kind)).await;
    assert_eq!(
        (&r.body["status"], &r.body["status_message"]),
        (&json!("failed"), &json!("config_invalid")),
        "{}",
        r.text
    );

    // A strict file: the unknown key is named, nothing is released.
    let typo = "[services.api]\nkind = \"api\"\nprot = 3000\n";
    let r = c.deploy(owner, prod, json!({ "api": image("api", 2) }), Some(typo)).await;
    r.assert(StatusCode::CREATED, "");
    assert_eq!((&r.body["status"], &r.body["status_message"]), (&json!("failed"), &json!("config_invalid")));
    assert!(r.body["status_detail"].as_str().unwrap().contains("prot"), "{}", r.text);
    assert_eq!(c.runtime(prod, "api").await["image"], image("api", 1));
    // 64 KiB at most; images must be pinned by digest; services must exist.
    let big = format!("# {}\n", "x".repeat(64 * 1024));
    let r = c.deploy(owner, prod, json!({ "api": image("api", 2) }), Some(&big)).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    assert_eq!(r.body["errors"][0]["field"], "source.config");
    let r = c.deploy(owner, prod, json!({ "api": "registry.example/acme/api:latest" }), None).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    assert_eq!(r.body["errors"][0]["field"], "source.images.api");
    let r = c.deploy(owner, prod, json!({ "ghost": image("ghost", 1) }), None).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    assert_eq!(r.body["errors"], json!([{ "field": "source.images.ghost", "code": "unknown_service" }]));
    // Sources that need the build pipeline are a later slice.
    for kind in ["git", "upload"] {
        app.post(&format!("/v1/environments/{prod}/deployments"), owner, json!({ "source": { "type": kind } }))
            .await
            .assert(StatusCode::CONFLICT, "builds_unavailable");
    }
    app.post(&format!("/v1/environments/{prod}/deployments"), owner, json!({ "source": { "type": "deployment" } }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    // Migration files are accepted and recorded; the plan is not evaluated yet.
    let r = app
        .post(
            &format!("/v1/environments/{prod}/deployments"),
            owner,
            json!({
                "source": { "type": "images", "images": { "api": image("api", 3) },
                    "migrations": [{ "name": "0001_init.sql", "sql": "CREATE TABLE t (id int);" }],
                    "seed": "INSERT INTO t VALUES (1);" },
                "git": { "sha": "0123456789abcdef0123456789abcdef01234567", "branch": "main", "message": "init" },
            }),
        )
        .await;
    r.assert(StatusCode::CREATED, "");
    assert_eq!(r.body["migrations"], Value::Null);
    assert_eq!(r.body["git"]["sha"], "0123456789abcdef0123456789abcdef01234567");
    assert!(!r.text.contains("CREATE TABLE"), "migration SQL is not echoed");
    let files: i64 =
        sqlx::query_scalar("SELECT count(*) FROM deployment_files").fetch_one(&app.owner_db).await.unwrap();
    assert_eq!(files, 2);
    let d = c.finish(uuid_at(&r.body, "/id")).await;
    assert_eq!(d["status"], "ready", "{d}");
    let desired = c.desired(&c.node).await;
    let current = of_service(&desired, "api").into_iter().find(|i| i["spec"]["image"] == image("api", 3)).unwrap();
    assert_eq!(current["spec"]["env"]["OXARIUM_GIT_SHA"], "0123456789abcdef0123456789abcdef01234567");
    // Images that come without a file say nothing about their services.
    assert_eq!(current["spec"]["command"], json!(["/bin/sh", "-c", "node api.js"]));
    let got = app.get(&format!("/v1/services/{api}"), owner).await;
    assert_eq!((&got.body["root"], &got.body["config"]["port"]), (&json!("services/api"), &json!(5000)));

    // Ten services per project.
    for i in 0..9 {
        app.post(&services, owner, json!({ "name": format!("w{i}"), "kind": "worker" }))
            .await
            .assert(StatusCode::CREATED, "");
    }
    app.post(&services, owner, json!({ "name": "w9", "kind": "worker" }))
        .await
        .assert(StatusCode::CONFLICT, "conflict");
    let extra = "[services.api]\nkind = \"api\"\n[services.eleventh]\nkind = \"worker\"\n";
    let r = c.deploy(owner, prod, json!({ "api": image("api", 4), "eleventh": image("w", 1) }), Some(extra)).await;
    r.assert(StatusCode::CONFLICT, "conflict");
    assert_eq!(app.get(&services, owner).await.body["data"].as_array().unwrap().len(), 10);

    // Delete: by name, and only when no environment runs it.
    let path = format!("/v1/services/{api}");
    app.delete_json(&path, owner, json!({ "confirm_name": "nope" }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "confirmation_mismatch");
    app.delete_json(&path, owner, json!({ "confirm_name": "api" })).await.assert(StatusCode::CONFLICT, "conflict");
    // Stop running it in production: its instances leave the node and the routes.
    app.delete(&format!("/v1/environments/{prod}/services/{api}"), owner).await.assert(StatusCode::NO_CONTENT, "");
    assert!(of_service(&c.desired(&c.node).await, "api").is_empty());
    assert!(c.router.snapshot().await.internal(prod, "api").is_none());
    assert!(c.runtimes(prod).await.is_empty());
    app.delete_json(&path, owner, json!({ "confirm_name": "api" })).await.assert(StatusCode::NO_CONTENT, "");
    app.get(&path, owner).await.assert(StatusCode::NOT_FOUND, "not_found");
    c.settle().await;
}

/// A service whose first deployment came to nothing runs nowhere: it can go. Not while somebody may still say yes.
#[tokio::test]
async fn a_service_that_never_ran_can_be_deleted() {
    let c = Cluster::start().await;
    let (app, owner) = (&c.app, &c.owner.auth);
    let (project, prod) = app.create_project(owner, c.owner.workspace_id, "Shop").await;
    let (_, token) = app.create_token(owner, c.owner.workspace_id, &["deployments:write"], None).await;
    let services = format!("/v1/projects/{project}/services");
    let r = app.post(&services, owner, json!({ "name": "web", "kind": "web" })).await;
    r.assert(StatusCode::CREATED, "");
    let path = format!("/v1/services/{}", uuid_at(&r.body, "/id"));
    let gone = json!({ "confirm_name": "web" });

    let r = c.deploy(&token, prod, json!({ "web": image("web", 1) }), None).await;
    r.assert(StatusCode::CREATED, "");
    let id = uuid_at(&r.body, "/id");
    let d = c.finish(id).await;
    assert_eq!(d["status"], "awaiting_approval", "{d}");
    app.delete_json(&path, owner, gone.clone()).await.assert(StatusCode::CONFLICT, "conflict");
    let approval = format!("/v1/approvals/{}/reject", uuid_at(&d, "/approval_id"));
    app.post(&approval, owner, json!({})).await.assert(StatusCode::OK, "");
    assert_eq!(c.finish(id).await["status"], "failed");
    oxarium_backend::compute::routes::changed(&app.state).await;
    assert!(c.router.snapshot().await.internal(prod, "web").is_some());
    app.delete_json(&path, owner, gone).await.assert(StatusCode::NO_CONTENT, "");
    assert!(c.router.snapshot().await.internal(prod, "web").is_none());
    assert!(c.runtimes(prod).await.is_empty());
    // The deployment stays in the history, and says what it was.
    let d = c.deployment(id).await;
    assert_eq!((&d["status"], &d["status_message"]), (&json!("failed"), &json!("approval_rejected")), "{d}");
    c.settle().await;
}

/// In one step a service stops wherever it runs, and is no longer part of the project.
#[tokio::test]
async fn a_service_is_deleted_everywhere() {
    let c = Cluster::start().await;
    let (app, owner) = (&c.app, &c.owner.auth);
    let (project, prod) = app.create_project(owner, c.owner.workspace_id, "Shop").await;
    let staging = app.create_environment(owner, project, "staging").await;
    let images = json!({ "web": image("web", 1), "api": image("api", 1), "jobs": image("jobs", 1) });
    for environment in [prod, staging] {
        c.released(environment, images.clone(), Some(WEB_API_JOBS)).await;
    }
    let api = c.runtime(prod, "api").await["service_id"].clone();
    let path = format!("/v1/services/{}", api.as_str().unwrap());
    let everywhere = json!({ "confirm_name": "api", "everywhere": true });
    app.delete_json(&path, owner, json!({ "confirm_name": "api" })).await.assert(StatusCode::CONFLICT, "conflict");
    let wrong = json!({ "confirm_name": "web", "everywhere": true });
    app.delete_json(&path, owner, wrong).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "confirmation_mismatch");
    let (_, token) = app.create_token(owner, c.owner.workspace_id, &["deployments:write"], None).await;
    app.delete_json(&path, &token, everywhere.clone()).await.assert(StatusCode::FORBIDDEN, "");

    // Not while a deployment with it is under way: nothing stops then.
    let id = uuid_at(&c.deploy(owner, staging, images, Some(WEB_API_JOBS)).await.body, "/id");
    let r = app.delete_json(&path, owner, everywhere.clone()).await;
    r.assert(StatusCode::CONFLICT, "conflict");
    assert!(r.text.contains("A deployment with the service is under way"), "{}", r.text);
    assert_eq!((c.runtimes(prod).await.len(), c.runtimes(staging).await.len()), (3, 3));
    assert_eq!(c.finish(id).await["status"], "ready");

    app.delete_json(&path, owner, everywhere).await.assert(StatusCode::NO_CONTENT, "");
    assert!(of_service(&c.desired(&c.node).await, "api").is_empty());
    let routes = c.router.snapshot().await;
    for environment in [prod, staging] {
        let left: Vec<Value> = c.runtimes(environment).await.iter().map(|r| r["service_name"].clone()).collect();
        assert_eq!(left, ["jobs", "web"]);
        assert!(routes.internal(environment, "api").is_none() && routes.internal(environment, "web").is_some());
    }
    app.get(&path, owner).await.assert(StatusCode::NOT_FOUND, "not_found");
    let audit = app.get(&format!("/v1/workspaces/{}/audit", c.owner.workspace_id), owner).await;
    let actions: Vec<&Value> = audit.body["data"].as_array().unwrap().iter().map(|event| &event["action"]).collect();
    assert_eq!(actions[..3], ["service.deleted", "service.removed", "service.removed"]);
    c.settle().await;
}

/// The whole "Permissions and approvals" table that this slice serves.
#[tokio::test]
async fn permissions() {
    let c = Cluster::start().await;
    let (app, owner) = (&c.app, &c.owner.auth);
    let ws = c.owner.workspace_id;
    let (project, prod) = app.create_project(owner, ws, "Shop").await;
    let staging = app.create_environment(owner, project, "staging").await;
    let (other_project, other_prod) = app.create_project(owner, ws, "Other").await;
    let viewer = app.add_member(owner, ws, "viewer@example.com", "viewer").await.auth;
    let developer = app.add_member(owner, ws, "dev@example.com", "developer").await.auth;
    let admin = app.add_member(owner, ws, "admin@example.com", "admin").await.auth;
    let (_, read_token) = app.create_token(owner, ws, &["deployments:read"], None).await;
    let (_, write_token) = app.create_token(owner, ws, &["deployments:read", "deployments:write"], None).await;
    let (_, unrelated) = app.create_token(owner, ws, &["variables:read", "logs:read"], None).await;
    let (_, pinned) =
        app.create_token(owner, ws, &["deployments:read", "deployments:write"], Some(other_project)).await;
    // Someone from another workspace.
    let stranger = {
        let r = app.post("/v1/workspaces", owner, json!({ "name": "Elsewhere" })).await;
        r.assert(StatusCode::CREATED, "");
        let elsewhere = r.id_at("/id");
        app.add_member(owner, elsewhere, "stranger@example.com", "owner").await.auth
    };

    let d = c.released(staging, json!({ "web": image("web", 1), "nightly": image("nightly", 1) }),
        Some("[services.web]\nkind = \"web\"\n[services.nightly]\nkind = \"cron\"\nstart = \"x\"\nschedule = \"0 3 * * *\"\n")).await;
    let d_id = uuid_at(&d, "/id");
    let promoted = app.post_empty(&format!("/v1/deployments/{d_id}/promote"), owner).await;
    assert_eq!(c.finish(uuid_at(&promoted.body, "/id")).await["status"], "ready");
    let web = uuid_at(&c.runtime(prod, "web").await, "/service_id");
    let nightly = uuid_at(&c.runtime(prod, "nightly").await, "/service_id");

    // Reads: viewer+ and `deployments:read`.
    let reads = [
        format!("/v1/projects/{project}/services"),
        format!("/v1/services/{web}"),
        format!("/v1/environments/{prod}/services"),
        format!("/v1/environments/{prod}/services/{web}"),
        format!("/v1/environments/{prod}/services/{nightly}/runs"),
        format!("/v1/environments/{prod}/deployments"),
        format!("/v1/deployments/{d_id}"),
    ];
    for path in &reads {
        for who in [&viewer, &developer, &admin, owner, &read_token, &write_token] {
            app.get(path, who).await.assert(StatusCode::OK, "");
        }
        app.get(path, &unrelated).await.assert(StatusCode::FORBIDDEN, "forbidden");
        // Not visible at all: another workspace, a token pinned to another project.
        app.get(path, &stranger).await.assert(StatusCode::NOT_FOUND, "not_found");
        app.get(path, &pinned).await.assert(StatusCode::NOT_FOUND, "not_found");
        app.get(path, &Auth::None).await.assert(StatusCode::UNAUTHORIZED, "");
    }
    app.get(&format!("/v1/environments/{other_prod}/services"), &pinned).await.assert(StatusCode::OK, "");

    // Service definitions: developer+ and `deployments:write`; delete is admin+ and human-only.
    let services = format!("/v1/projects/{project}/services");
    let new = |name: &str| json!({ "name": name, "kind": "worker" });
    app.post(&services, &viewer, new("a")).await.assert(StatusCode::FORBIDDEN, "forbidden");
    app.post(&services, &read_token, new("a")).await.assert(StatusCode::FORBIDDEN, "forbidden");
    app.post(&services, &pinned, new("a")).await.assert(StatusCode::NOT_FOUND, "not_found");
    let a = app.post(&services, &developer, new("a")).await;
    a.assert(StatusCode::CREATED, "");
    let a = a.id_at("/id");
    app.patch(&format!("/v1/services/{a}"), &viewer, json!({ "root": "x" })).await.assert(StatusCode::FORBIDDEN, "");
    // Production is built with it from the next deployment on, so a token's waits for a yes. What is wrong with it is
    // said at once.
    app.post(&services, &write_token, new("a")).await.assert(StatusCode::CONFLICT, "name_taken");
    app.patch(&format!("/v1/services/{a}"), &write_token, json!({ "root": "../x" }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    let held = async |r: Resp, detail: &str| {
        r.assert(StatusCode::ACCEPTED, "");
        let resource = &r.body["resource"];
        assert_eq!((&r.body["action"], &resource["detail"]), (&json!("service.update"), &json!(detail)));
        assert_eq!(resource["environment_id"], json!(prod));
        format!("/v1/approvals/{}/approve", r.id_at("/id"))
    };
    let start = json!({ "name": "b", "kind": "worker", "config": { "start": "node \"b\".js" } });
    let r = app.post(&services, &write_token, start).await;
    let detail = "New worker b, from the next deployment on: start \"node \\\"b\\\".js\"";
    let approve = held(r, detail).await;
    let there = async || -> Vec<Value> {
        let r = app.get(&services, owner).await;
        r.body["data"].as_array().unwrap().iter().filter(|s| s["name"] == "b").cloned().collect()
    };
    assert_eq!(there().await, Vec::<Value>::new());
    app.post_empty(&approve, &admin).await.assert(StatusCode::OK, "");
    let b = there().await;
    assert_eq!((b.len(), &b[0]["config"]["start"]), (1, &json!("node \"b\".js")));
    let b: Uuid = b[0]["id"].as_str().unwrap().parse().unwrap();
    let change = json!({ "root": "x", "config": { "start": "node a.js", "build": null } });
    let r = app.patch(&format!("/v1/services/{a}"), &write_token, change.clone()).await;
    let approve = held(r, "a, from its next deployment on: root \"x\", start \"node a.js\"").await;
    let seen = async || app.get(&format!("/v1/services/{a}"), owner).await.body;
    assert_eq!(seen().await["root"], ".");
    app.post_empty(&approve, &admin).await.assert(StatusCode::OK, "");
    let after = seen().await;
    assert_eq!((&after["root"], &after["config"]["start"]), (&json!("x"), &json!("node a.js")));
    // Nobody has to say yes to what is so already.
    app.patch(&format!("/v1/services/{a}"), &write_token, change).await.assert(StatusCode::OK, "");
    let confirm = |name: &str| json!({ "confirm_name": name });
    app.delete_json(&format!("/v1/services/{a}"), &developer, confirm("a")).await.assert(StatusCode::FORBIDDEN, "");
    app.delete_json(&format!("/v1/services/{a}"), &write_token, confirm("a")).await.assert(StatusCode::FORBIDDEN, "");
    app.delete_json(&format!("/v1/services/{a}"), &admin, confirm("a")).await.assert(StatusCode::NO_CONTENT, "");
    app.delete_json(&format!("/v1/services/{b}"), owner, confirm("b")).await.assert(StatusCode::NO_CONTENT, "");

    // Deploy, cancel, rollback, restart: developer+ and `deployments:write`.
    let body = json!({ "source": { "type": "images", "images": { "web": image("web", 2) } } });
    let deployments = format!("/v1/environments/{staging}/deployments");
    app.post(&deployments, &viewer, body.clone()).await.assert(StatusCode::FORBIDDEN, "forbidden");
    app.post(&deployments, &read_token, body.clone()).await.assert(StatusCode::FORBIDDEN, "forbidden");
    app.post(&deployments, &stranger, body.clone()).await.assert(StatusCode::NOT_FOUND, "not_found");
    app.post(&deployments, &pinned, body.clone()).await.assert(StatusCode::NOT_FOUND, "not_found");
    let queued = app.post(&deployments, &developer, body.clone()).await;
    queued.assert(StatusCode::CREATED, "");
    let queued = queued.id_at("/id");
    app.post_empty(&format!("/v1/deployments/{queued}/cancel"), &viewer).await.assert(StatusCode::FORBIDDEN, "");
    app.post_empty(&format!("/v1/deployments/{queued}/cancel"), &read_token).await.assert(StatusCode::FORBIDDEN, "");
    app.post_empty(&format!("/v1/deployments/{queued}/cancel"), &pinned).await.assert(StatusCode::NOT_FOUND, "");
    app.post_empty(&format!("/v1/deployments/{queued}/cancel"), &developer).await.assert(StatusCode::OK, "");
    for who in [&viewer, &read_token] {
        app.post_empty(&format!("/v1/deployments/{d_id}/promote"), who).await.assert(StatusCode::FORBIDDEN, "");
        app.post_empty(&format!("/v1/environments/{prod}/rollback"), who).await.assert(StatusCode::FORBIDDEN, "");
        app.post_empty(&format!("/v1/environments/{prod}/restart"), who).await.assert(StatusCode::FORBIDDEN, "");
    }
    // A developer deploys to production without approval (a human).
    let r = app.post(&format!("/v1/environments/{prod}/deployments"), &developer, body.clone()).await;
    r.assert(StatusCode::CREATED, "");
    let by_developer = c.finish(r.id_at("/id")).await;
    assert_eq!((&by_developer["status"], &by_developer["approval_id"]), (&json!("ready"), &Value::Null));
    app.post_empty(&format!("/v1/environments/{prod}/rollback"), &developer).await.assert(StatusCode::CREATED, "");
    c.settle().await;

    // Replicas, resources, sleep, public: developer+, production admin+.
    let change = json!({ "sleep_after_s": 200 });
    let on_staging = format!("/v1/environments/{staging}/services/{web}");
    let on_prod = format!("/v1/environments/{prod}/services/{web}");
    app.patch(&on_staging, &viewer, change.clone()).await.assert(StatusCode::FORBIDDEN, "forbidden");
    app.patch(&on_staging, &read_token, change.clone()).await.assert(StatusCode::FORBIDDEN, "forbidden");
    app.patch(&on_staging, &developer, change.clone()).await.assert(StatusCode::OK, "");
    app.patch(&on_staging, &write_token, change.clone()).await.assert(StatusCode::OK, "");
    app.patch(&on_prod, &developer, change.clone()).await.assert(StatusCode::FORBIDDEN, "forbidden");
    app.patch(&on_prod, &admin, change.clone()).await.assert(StatusCode::OK, "");
    app.patch(&on_prod, &write_token, json!({ "sleep_after_s": 100 })).await.assert(StatusCode::ACCEPTED, "");

    // Run a cron service now: developer+; a token on production is held (`service.run`).
    let run_staging = format!("/v1/environments/{staging}/services/{nightly}/runs");
    let run_prod = format!("/v1/environments/{prod}/services/{nightly}/runs");
    app.post_empty(&run_staging, &viewer).await.assert(StatusCode::FORBIDDEN, "forbidden");
    app.post_empty(&run_staging, &read_token).await.assert(StatusCode::FORBIDDEN, "forbidden");
    app.post_empty(&run_staging, &write_token).await.assert(StatusCode::NO_CONTENT, "");
    let held = app.post_empty(&run_prod, &write_token).await;
    held.assert(StatusCode::ACCEPTED, "");
    assert_eq!(held.body["action"], "service.run");
    assert!(c.desired(&c.node).await["operations"].as_array().unwrap().len() == 1, "only the staging run");
    app.post_empty(&format!("/v1/approvals/{}/approve", held.id_at("/id")), &admin).await.assert(StatusCode::OK, "");
    assert_eq!(c.desired(&c.node).await["operations"].as_array().unwrap().len(), 2);
    app.post_empty(&run_prod, &developer).await.assert(StatusCode::CONFLICT, "conflict");

    // Stop running a service in an environment: admin+; a token on production is held.
    app.delete(&on_staging, &developer).await.assert(StatusCode::FORBIDDEN, "forbidden");
    let held = app.delete(&on_prod, &write_token).await;
    held.assert(StatusCode::ACCEPTED, "");
    assert_eq!(held.body["action"], "service.remove");
    app.delete(&on_staging, &admin).await.assert(StatusCode::NO_CONTENT, "");

    // The operator endpoint is for operators.
    let admin_path = format!("/v1/admin/environments/{prod}/services/{web}");
    for who in [&admin, &developer, &write_token] {
        let r = app.patch(&admin_path, who, json!({ "tier": "paid" })).await;
        assert!(
            matches!(r.status, StatusCode::FORBIDDEN | StatusCode::NOT_FOUND | StatusCode::UNAUTHORIZED),
            "{}",
            r.text
        );
    }
    assert_eq!(c.runtime(prod, "web").await["tier"], "free");

    // The new scopes exist; unknown ones do not.
    let r = app
        .post(&format!("/v1/workspaces/{ws}/tokens"), owner, json!({ "name": "x", "scopes": ["deployments:deploy"] }))
        .await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
}

/// Without `APPS_DOMAIN` and `HTTP_ROUTER_IMAGE` the compute API says so
/// and nothing else changes.
#[tokio::test]
async fn compute_not_ready_without_configuration() {
    let app = TestApp::spawn_cloud().await;
    let owner = app.setup_owner().await;
    let (project, prod) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
    let meta = app.get("/v1/meta", &Auth::None).await;
    let features: Vec<&str> = meta.body["features"].as_array().unwrap().iter().map(|f| f.as_str().unwrap()).collect();
    assert!(!features.contains(&"compute"), "{features:?}");
    assert!(meta.body["registry_host"].is_null(), "{}", meta.text);
    // The parts of Compute that need configuration are named only when usable,
    // and their endpoints say "not on this server", not "not found".
    for part in ["domains", "logs", "deploys", "registries", "builds", "git", "compose_builds", "github"] {
        assert!(!features.contains(&part), "{features:?}");
    }
    for path in [
        format!("/v1/projects/{project}/deploy-settings"),
        format!("/v1/projects/{project}/registry-credentials"),
        format!("/v1/environments/{prod}/domains"),
        format!("/v1/environments/{prod}/logs"),
    ] {
        let r = app.get(&path, &owner.auth).await;
        r.assert(StatusCode::NOT_IMPLEMENTED, "not_supported");
        assert_eq!(r.body["status"], 501, "{}", r.text);
        app.get(&path, &Auth::None).await.assert(StatusCode::UNAUTHORIZED, "");
    }
    // No registry: no keys to hand out, and none are made.
    app.get("/v1/registry/jwks", &Auth::None).await.assert(StatusCode::NOT_IMPLEMENTED, "not_supported");
    let any = Uuid::now_v7();
    for path in [
        format!("/v1/projects/{project}/services"),
        format!("/v1/environments/{prod}/services"),
        format!("/v1/environments/{prod}/deployments"),
    ] {
        app.get(&path, &owner.auth).await.assert(StatusCode::CONFLICT, "compute_not_ready");
    }
    let body = json!({ "source": { "type": "images", "images": { "web": image("web", 1) } } });
    app.post(&format!("/v1/environments/{prod}/deployments"), &owner.auth, body)
        .await
        .assert(StatusCode::CONFLICT, "compute_not_ready");
    app.post(&format!("/v1/projects/{project}/services"), &owner.auth, json!({ "name": "web", "kind": "web" }))
        .await
        .assert(StatusCode::CONFLICT, "compute_not_ready");
    app.post_empty(&format!("/v1/environments/{prod}/rollback"), &owner.auth)
        .await
        .assert(StatusCode::CONFLICT, "compute_not_ready");
    app.post_empty(&format!("/v1/environments/{prod}/restart"), &owner.auth)
        .await
        .assert(StatusCode::CONFLICT, "compute_not_ready");
    // Not found and forbidden still come first.
    app.get(&format!("/v1/environments/{any}/services"), &owner.auth).await.assert(StatusCode::NOT_FOUND, "not_found");
    app.get(&format!("/v1/deployments/{any}"), &owner.auth).await.assert(StatusCode::NOT_FOUND, "not_found");
    let (_, token) = app.create_token(&owner.auth, owner.workspace_id, &["variables:read"], None).await;
    app.get(&format!("/v1/environments/{prod}/services"), &token).await.assert(StatusCode::FORBIDDEN, "forbidden");
    // No http-router workload is created, and the project summary has no compute part.
    oxarium_backend::compute::startup(&app.state).await.unwrap();
    let workloads: i64 = sqlx::query_scalar("SELECT count(*) FROM system_workloads WHERE name = 'http-router'")
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(workloads, 0);
    let summary = app.get(&format!("/v1/projects/{project}/summary"), &owner.auth).await;
    summary.assert(StatusCode::OK, "");
    assert_eq!(summary.body["compute"], Value::Null);

    // With the configuration the feature is announced.
    let c = Cluster::start().await;
    let meta = c.app.get("/v1/meta", &Auth::None).await;
    assert!(meta.body["features"].as_array().unwrap().contains(&json!("compute")), "{}", meta.text);
    let features: Vec<&str> = meta.body["features"].as_array().unwrap().iter().map(|f| f.as_str().unwrap()).collect();
    assert!(features.contains(&"deploys") && features.contains(&"registries"), "{features:?}");
    // No object storage and no certificate issuer on this instance.
    assert!(!features.contains(&"logs") && !features.contains(&"domains"), "{features:?}");
    let (project, prod) = c.app.create_project(&c.owner.auth, c.owner.workspace_id, "Shop").await;
    c.app.get(&format!("/v1/projects/{project}/deploy-settings"), &c.owner.auth).await.assert(StatusCode::OK, "");
    // Compute without `REGISTRY_HOST` has no registry either.
    c.app.get("/v1/registry/jwks", &Auth::None).await.assert(StatusCode::NOT_IMPLEMENTED, "not_supported");
    let keys: i64 = sqlx::query_scalar("SELECT count(*) FROM instance_secrets WHERE name = 'registry-signing-key'")
        .fetch_one(&c.app.owner_db)
        .await
        .unwrap();
    assert_eq!(keys, 0);
    for path in [format!("/v1/environments/{prod}/logs"), format!("/v1/environments/{prod}/domains")] {
        c.app.get(&path, &c.owner.auth).await.assert(StatusCode::NOT_IMPLEMENTED, "not_supported");
    }
}

/// The project Overview in one request, and approvals filtered by project.
#[tokio::test]
async fn project_summary_and_approvals_filter() {
    let c = Cluster::start().await;
    let (app, owner) = (&c.app, &c.owner.auth);
    let ws = c.owner.workspace_id;
    let (project, prod) = app.create_project(owner, ws, "Shop").await;
    let staging = app.create_environment(owner, project, "staging").await;
    let (other_project, other_prod) = app.create_project(owner, ws, "Other").await;
    let project_ref = c.project_ref(project).await;
    let path = format!("/v1/projects/{project}/summary");

    // An empty project.
    let empty = app.get(&path, owner).await;
    empty.assert(StatusCode::OK, "");
    assert_eq!(empty.headers.get("cache-control").unwrap(), "private, max-age=5");
    assert_eq!(empty.body["project_id"], project.to_string());
    assert_eq!(empty.body["environment_id"], prod.to_string(), "production by default");
    assert_eq!(empty.body["database"], Value::Null);
    assert_eq!(empty.body["databases"], json!([]));
    assert_eq!(
        empty.body["compute"],
        json!({ "services": 0, "running": 0, "sleeping": 0, "failed": 0, "active_deployment": null,
                "latest_deployment": null, "url": null, "disks": 0 })
    );
    assert_eq!(
        (&empty.body["auth"], &empty.body["billing"], &empty.body["analytics"]),
        (&Value::Null, &Value::Null, &Value::Null)
    );
    assert_eq!(empty.body["approvals"], json!({ "pending": 0 }));
    assert_eq!(empty.body["last_activity"]["action"], "environment.created");

    let two = "[services.web]\nkind = \"web\"\n[services.jobs]\nkind = \"worker\"\n";
    let d1 = app
        .post(
            &format!("/v1/environments/{prod}/deployments"),
            owner,
            json!({ "source": { "type": "images", "images": { "web": image("web", 1), "jobs": image("jobs", 1) }, "config": two },
                    "git": { "sha": "89abcdef0123456789abcdef0123456789abcdef", "message": "first release\n\nbody" } }),
        )
        .await;
    d1.assert(StatusCode::CREATED, "");
    let d1 = d1.id_at("/id");
    assert_eq!(c.finish(d1).await["status"], "ready");
    // A later deployment that failed is the latest, not the active one.
    let r = c
        .deploy(owner, prod, json!({ "web": image("web", 2) }), Some("[services.web]\nkind = \"web\"\nnope = 1\n"))
        .await;
    let d2 = r.id_at("/id");
    let (_, token) =
        app.create_token(owner, ws, &["deployments:read", "deployments:write", "approvals:read"], None).await;
    // Pending approvals: two in this project, one in another.
    let web = uuid_at(&c.runtime(prod, "web").await, "/service_id");
    let held =
        app.patch(&format!("/v1/environments/{prod}/services/{web}"), &token, json!({ "sleep_after_s": 90 })).await;
    held.assert(StatusCode::ACCEPTED, "");
    app.put(&format!("/v1/environments/{prod}/variables/FLAG"), &token, json!({ "value": "1" })).await;
    let (_, vars_token) = app.create_token(owner, ws, &["variables:write", "approvals:read"], None).await;
    app.put(&format!("/v1/environments/{prod}/variables/FLAG"), &vars_token, json!({ "value": "1" }))
        .await
        .assert(StatusCode::ACCEPTED, "");
    app.put(&format!("/v1/environments/{other_prod}/variables/FLAG"), &vars_token, json!({ "value": "1" }))
        .await
        .assert(StatusCode::ACCEPTED, "");

    let summary = app.get(&path, owner).await;
    summary.assert(StatusCode::OK, "");
    let compute = &summary.body["compute"];
    assert_eq!(
        (&compute["services"], &compute["running"], &compute["failed"]),
        (&json!(2), &json!(2), &json!(0)),
        "{compute}"
    );
    assert_eq!(compute["url"], format!("https://web-{project_ref}.{APPS_DOMAIN}"));
    assert_eq!(compute["active_deployment"]["id"], d1.to_string());
    assert_eq!(compute["active_deployment"]["number"], 1);
    assert_eq!(compute["active_deployment"]["status"], "ready");
    assert_eq!(compute["active_deployment"]["git_sha"], "89abcdef0123456789abcdef0123456789abcdef");
    assert_eq!(compute["active_deployment"]["git_message"], "first release\n\nbody");
    assert_eq!(compute["latest_deployment"]["id"], d2.to_string());
    assert_eq!(compute["latest_deployment"]["status"], "failed");
    assert!(compute["latest_deployment"]["status_message"].is_string(), "{compute}");
    assert_eq!(compute["active_deployment"]["status_message"], Value::Null);
    assert_eq!(summary.body["approvals"], json!({ "pending": 2 }));
    assert_eq!(summary.body["last_activity"]["action"], "approval.requested");
    assert_eq!(summary.body["last_activity"]["actor"]["type"], "token");
    // Another environment of the project; one of another project is not found.
    let staged = app.get(&format!("{path}?environment_id={staging}"), owner).await;
    staged.assert(StatusCode::OK, "");
    assert_eq!(staged.body["environment_id"], staging.to_string());
    assert_eq!(staged.body["compute"]["services"], 0);
    app.get(&format!("{path}?environment_id={other_prod}"), owner).await.assert(StatusCode::NOT_FOUND, "not_found");
    app.get(&format!("{path}?environment_id=nope"), owner)
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    // What the caller may not read is left out, not refused.
    let (_, narrow) = app.create_token(owner, ws, &["projects:read"], None).await;
    let narrow_summary = app.get(&path, &narrow).await;
    narrow_summary.assert(StatusCode::OK, "");
    assert_eq!(narrow_summary.body["compute"], Value::Null);
    assert_eq!(narrow_summary.body["approvals"], json!({ "pending": 0 }));
    assert_eq!(narrow_summary.body["last_activity"], Value::Null);
    let (_, elsewhere) = app.create_token(owner, ws, &["deployments:read"], Some(other_project)).await;
    app.get(&path, &elsewhere).await.assert(StatusCode::NOT_FOUND, "not_found");
    app.get(&path, &Auth::None).await.assert(StatusCode::UNAUTHORIZED, "");

    // Approvals of one project, filtered on the server, paged correctly.
    let approvals = format!("/v1/workspaces/{ws}/approvals");
    let all = app.get(&approvals, owner).await;
    assert_eq!(all.body["data"].as_array().unwrap().len(), 3);
    let mine = app.get(&format!("{approvals}?project_id={project}"), owner).await;
    mine.assert(StatusCode::OK, "");
    assert_eq!(mine.body["data"].as_array().unwrap().len(), 2);
    assert!(mine.body["data"].as_array().unwrap().iter().all(|a| a["resource"]["project_id"] == project.to_string()));
    let page = app.get(&format!("{approvals}?project_id={project}&limit=1"), owner).await;
    assert_eq!(page.body["data"].as_array().unwrap().len(), 1);
    let cursor = page.body["next_cursor"].as_str().expect("a second page");
    let rest = app.get(&format!("{approvals}?project_id={project}&limit=1&cursor={cursor}"), owner).await;
    assert_eq!(rest.body["data"].as_array().unwrap().len(), 1);
    assert_ne!(rest.body["data"][0]["id"], page.body["data"][0]["id"]);
    assert_eq!(rest.body["next_cursor"], Value::Null);
    let theirs = app.get(&format!("{approvals}?project_id={other_project}&status=pending"), owner).await;
    assert_eq!(theirs.body["data"].as_array().unwrap().len(), 1);
    assert_eq!(app.get(&format!("{approvals}?project_id={}", Uuid::now_v7()), owner).await.body["data"], json!([]));
    app.get(&format!("{approvals}?project_id=nope"), owner)
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    // A token pinned to one project sees nothing of another.
    let (_, pinned) = app.create_token(owner, ws, &["approvals:read"], Some(other_project)).await;
    assert_eq!(app.get(&approvals, &pinned).await.body["data"].as_array().unwrap().len(), 1);
    assert_eq!(app.get(&format!("{approvals}?project_id={project}"), &pinned).await.body["data"], json!([]));
}

/// The `http-router` identity, the operator's wildcard certificate, the
/// routes long-poll and router reports.
#[tokio::test]
async fn http_router_endpoints_and_operator_certificate() {
    // A certificate for *.<APPS_DOMAIN> as the operator would supply it.
    let key = common::agent::new_key();
    let cert = rcgen::CertificateParams::new(vec![format!("*.{APPS_DOMAIN}")]).unwrap().self_signed(&key).unwrap();
    let dir = std::env::temp_dir().join(format!("oxarium-test-{}", Uuid::now_v7().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let (cert_file, key_file) = (dir.join("apps.crt"), dir.join("apps.key"));
    std::fs::write(&cert_file, cert.pem()).unwrap();
    std::fs::write(&key_file, key.serialize_pem()).unwrap();
    let c = Cluster::start_with(|env| {
        env.insert("APPS_TLS_CERT_FILE".to_owned(), cert_file.to_str().unwrap().to_owned());
        env.insert("APPS_TLS_KEY_FILE".to_owned(), key_file.to_str().unwrap().to_owned());
        env.insert("TRUSTED_PROXIES".to_owned(), "203.0.113.0/24".to_owned());
    })
    .await;
    let (app, owner) = (&c.app, &c.owner.auth);
    let (project, prod) = app.create_project(owner, c.owner.workspace_id, "Shop").await;
    let host = format!("web-{}.{APPS_DOMAIN}", c.project_ref(project).await);

    // Identities: a node is not a router, a router is not a node, and the
    // http-router certificate opens nothing but its own endpoints.
    c.node.call("GET", "/agent/v1/http-router/routes?since=0&wait=0", None).await.assert(403, "");
    c.node
        .call("POST", "/agent/v1/http-router/report", Some(&json!({ "router_version": "x", "services": [] })))
        .await
        .assert(403, "");
    for path in ["/agent/v1/desired?since=0&wait=0", "/agent/v1/router/routes?since=0&wait=0"] {
        let r = c.router.call("GET", path, None).await;
        assert!(matches!(r.status, 401 | 403 | 409), "{path}: {} {}", r.status, r.text);
        assert!(r.body.get("instances").is_none() && r.body.get("databases").is_none(), "{path}: {}", r.text);
    }
    let r = c.router.call("POST", "/agent/v1/report", Some(&SimAgent::report_body(0, json!([]), json!([])))).await;
    assert!(matches!(r.status, 401 | 403), "{}", r.text);

    // The snapshot before anything is deployed.
    let first = c.router.snapshot().await;
    assert_eq!(first.0["apps_domain"], APPS_DOMAIN);
    assert_eq!(first.0["trusted_proxies"], json!(["203.0.113.0/24"]));
    assert_eq!(first.0["acme_challenges"], json!([]));
    assert_eq!(
        (&first.0["services"], &first.0["hosts"], &first.0["environments"]),
        (&json!([]), &json!([]), &json!([]))
    );
    let certificates = first.0["certificates"].as_array().unwrap();
    assert_eq!(certificates.len(), 1, "{:?}", first.0);
    assert_eq!(certificates[0]["names"], json!([format!("*.{APPS_DOMAIN}")]));
    assert_eq!(certificates[0]["chain_pem"], cert.pem());
    assert_eq!(certificates[0]["key_pem"], key.serialize_pem());
    assert!(certificates[0]["not_after"].is_string());
    // The key is stored sealed.
    let stored: Vec<Vec<u8>> =
        sqlx::query_scalar("SELECT key_sealed FROM certificates").fetch_all(&app.owner_db).await.unwrap();
    assert_eq!(stored.len(), 1);
    assert!(!String::from_utf8_lossy(&stored[0]).contains("PRIVATE KEY"));
    // Loading it again (another replica, a restart) keeps the one row.
    oxarium_backend::compute::startup(&app.state).await.unwrap();
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM certificates").fetch_one(&app.owner_db).await.unwrap();
    assert_eq!(rows, 1);
    std::fs::remove_dir_all(&dir).ok();

    // Unchanged: 204 at once with wait=0; a waiting router is woken by a change.
    let generation = first.generation();
    c.router.routes(generation, 0).await.assert(204, "");
    let waiting = {
        let sim = HttpRouterSim {
            addr: c.router.addr,
            connector: c.router.connector.clone(),
            instance_id: c.router.instance_id,
            cert_pem: c.router.cert_pem.clone(),
        };
        tokio::spawn(async move { sim.routes(generation, 20).await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    let d = c.released(prod, json!({ "web": image("web", 1) }), Some(WEB_ONLY)).await;
    let woken = waiting.await.unwrap();
    woken.assert(200, "");
    assert!(woken.elapsed < Duration::from_secs(15), "woken by the change, not the timeout: {:?}", woken.elapsed);
    assert!(woken.body["generation"].as_i64().unwrap() > generation);

    // The wildcard certificate covers the default hostname.
    let routes = c.router.snapshot().await;
    assert_eq!(routes.host(&host).unwrap()["certificate_id"], certificates[0]["id"]);
    assert_eq!(routes.host(&host).unwrap()["redirect_to"], Value::Null);
    let service = routes.service_for(&host).unwrap().clone();

    // Reports: counters add up per service; unknown services are ignored.
    let stats = |n: u64| {
        json!([{ "id": service["id"], "requests": n, "status_2xx": n, "bytes_in": 10, "bytes_out": 20,
        "latency_p50_ms": 3, "latency_p95_ms": 9, "wakes": { "count": 1, "p50_ms": 300, "p95_ms": 300, "max_ms": 300 } },
        { "id": Uuid::now_v7(), "requests": 5 }])
    };
    c.router.report(stats(4)).await.assert(204, "");
    c.router.report(stats(6)).await.assert(204, "");
    let (requests, wakes): (i64, i64) =
        sqlx::query_as("SELECT requests, wakes FROM http_service_stats").fetch_one(&app.owner_db).await.unwrap();
    assert_eq!((requests, wakes), (10, 2));
    c.router
        .call("POST", "/agent/v1/http-router/report", Some(&json!({ "services": [] })))
        .await
        .assert(422, "validation_failed");

    // A sleeping instance stays an upstream (the router wakes it through the node).
    let web = of_service(&c.desired(&c.node).await, "web")[0].clone();
    c.fault(&web["id"], "sleeping", None, "");
    c.run(&c.node).await;
    let routes = c.router.snapshot().await;
    assert_eq!(
        Routes::upstreams(routes.service_for(&host).unwrap()),
        [(web["id"].as_str().unwrap().to_owned(), "sleeping".to_owned())]
    );
    assert_eq!(c.runtime(prod, "web").await["status"], "sleeping");
    // An unhealthy one is not.
    c.fault(&web["id"], "running", Some(false), "health check failed");
    c.run(&c.node).await;
    assert!(Routes::upstreams(c.router.snapshot().await.service_for(&host).unwrap()).is_empty());
    let rt = c.runtime(prod, "web").await;
    assert_eq!((&rt["status"], &rt["status_message"]), (&json!("failed"), &json!("unhealthy")), "{rt}");
    let _ = d;
}

/// Instances follow their nodes: a node that goes down loses them to
/// another node, a drained node gives them up make-before-break, and a
/// deleted environment takes its instances with it.
#[tokio::test]
async fn nodes_come_and_go_and_environments_are_deleted() {
    let c = Cluster::start().await;
    let (app, owner) = (&c.app, &c.owner.auth);
    let (project, prod) = app.create_project(owner, c.owner.workspace_id, "Shop").await;
    let staging = app.create_environment(owner, project, "staging").await;
    let project_ref = c.project_ref(project).await;
    let host = format!("web-{project_ref}.{APPS_DOMAIN}");
    c.released(prod, json!({ "web": image("web", 1) }), Some(WEB_ONLY)).await;
    c.released(staging, json!({ "web": image("web", 1) }), None).await;
    assert_eq!(instances(&c.desired(&c.node).await).len(), 2);

    // Drain the node: replacements start on the second node first.
    let second = c.app.ready_node(&c.fleet, owner, "compute", "compute-2").await;
    let first_id = c.node.node_id.unwrap();
    app.post(&format!("/v1/admin/nodes/{first_id}/drain"), owner, json!({})).await.ok();
    schedule(app).await;
    c.settle().await;
    assert_eq!(instances(&c.desired(&second).await).len(), 2, "replacements placed");
    assert_eq!(instances(&c.desired(&c.node).await).len(), 2, "the old ones still serve");
    let routes = c.router.snapshot().await;
    assert_eq!(Routes::upstreams(routes.service_for(&host).unwrap()).len(), 1);
    assert_eq!(routes.service_for(&host).unwrap()["upstreams"][0]["node_id"], first_id.to_string());
    c.run(&second).await;
    c.settle().await;
    c.drain_out().await;
    c.run(&c.node).await;
    c.settle().await;
    assert!(instances(&c.desired(&c.node).await).is_empty(), "the drained node is empty");
    let routes = c.router.snapshot().await;
    let upstreams = routes.service_for(&host).unwrap()["upstreams"].as_array().unwrap().clone();
    assert_eq!(upstreams.len(), 1);
    assert_eq!(upstreams[0]["node_id"], second.node_id.unwrap().to_string());
    assert_eq!(c.runtime(prod, "web").await["status"], "running");

    // The node of the only instance is suspect: the router is told to hold
    // requests (`releasing`), and the upstream stays.
    sqlx::query("UPDATE nodes SET last_report_at = now() - interval '40 seconds' WHERE id = $1")
        .bind(second.node_id.unwrap())
        .execute(&app.owner_db)
        .await
        .unwrap();
    let before = c.router.snapshot().await;
    assert_eq!(before.service_for(&host).unwrap()["status"], "active");
    oxarium_backend::fleet::health::run_once(&app.state).await.unwrap();
    let held = c.router.snapshot().await;
    assert!(held.0["generation"].as_i64() > before.0["generation"].as_i64());
    assert_eq!(held.service_for(&host).unwrap()["status"], "releasing");
    assert_eq!(Routes::upstreams(held.service_for(&host).unwrap()).len(), 1);

    // The node goes down: its instances are placed again elsewhere.
    let third = c.app.ready_node(&c.fleet, owner, "compute", "compute-3").await;
    sqlx::query("UPDATE nodes SET last_report_at = now() - interval '10 minutes' WHERE id = $1")
        .bind(second.node_id.unwrap())
        .execute(&app.owner_db)
        .await
        .unwrap();
    oxarium_backend::fleet::health::run_once(&app.state).await.unwrap();
    assert!(
        Routes::upstreams(c.router.snapshot().await.service_for(&host).unwrap()).is_empty(),
        "a down node serves nothing"
    );
    c.settle().await;
    let desired = c.desired(&third).await;
    assert_eq!(instances(&desired).len(), 2, "{desired}");
    assert_eq!(c.runtime(prod, "web").await["status"], "starting");
    c.run(&third).await;
    c.settle().await;
    assert_eq!(c.runtime(prod, "web").await["status"], "running");
    let routes = c.router.snapshot().await;
    assert_eq!(routes.service_for(&host).unwrap()["upstreams"][0]["node_id"], third.node_id.unwrap().to_string());
    assert_eq!(routes.service_for(&host).unwrap()["status"], "active");

    // Deleting an environment removes what it runs, from the node and the routes.
    app.delete(&format!("/v1/environments/{staging}"), owner).await.assert(StatusCode::NO_CONTENT, "");
    let desired = c.desired(&third).await;
    assert_eq!(instances(&desired).len(), 1, "{desired}");
    assert_eq!(instances(&desired)[0]["spec"]["service"]["environment_id"], prod.to_string());
    let routes = c.router.snapshot().await;
    assert!(routes.host(&format!("web-staging-{project_ref}.{APPS_DOMAIN}")).is_none());
    assert!(routes.sources(staging).is_empty());
    c.settle().await;
    // And so does deleting the project.
    app.delete_json(&format!("/v1/projects/{project}"), owner, json!({ "confirm_name": "Shop" }))
        .await
        .assert(StatusCode::NO_CONTENT, "");
    assert!(instances(&c.desired(&third).await).is_empty());
    assert_eq!(c.router.snapshot().await.0["services"], json!([]));
    c.settle().await;
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM deployments").fetch_one(&app.owner_db).await.unwrap();
    assert_eq!(left, 0);
}

/// What runs on it may well go on running, and there is no other server for it.
#[tokio::test]
async fn the_only_server_keeps_its_apps_and_their_routes_while_it_is_silent() {
    let c = Cluster::start().await;
    let (app, owner) = (&c.app, &c.owner.auth);
    let (_, prod) = app.create_project(owner, c.owner.workspace_id, "Shop").await;
    c.released(prod, json!({ "web": image("web", 1) }), Some(WEB_ONLY)).await;
    let had = instances(&c.desired(&c.node).await);
    assert_eq!(had.len(), 1);
    let server = c.node.node_id.unwrap();
    let routed_as = async || -> Option<String> {
        use futures_util::TryStreamExt;
        let mut conn = app.owner_db.acquire().await.unwrap();
        let first = oxarium_backend::repo::compute::route_rows(&mut conn).try_next().await.unwrap();
        first.unwrap().node_health
    };

    sqlx::query("UPDATE nodes SET last_report_at = now() - interval '10 minutes' WHERE id = $1")
        .bind(server)
        .execute(&app.owner_db)
        .await
        .unwrap();
    oxarium_backend::fleet::health::run_once(&app.state).await.unwrap();
    assert_eq!(routed_as().await.as_deref(), Some("down"), "there is another server");
    sqlx::query("UPDATE nodes SET status = 'removed' WHERE id <> $1")
        .bind(server)
        .execute(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(routed_as().await.as_deref(), Some("suspect"), "its routes stay");
    c.settle().await;
    let has = instances(&c.desired(&c.node).await);
    assert_eq!(has.iter().map(|i| &i["id"]).collect::<Vec<_>>(), [&had[0]["id"]]);
}

/// Managed variables reach the instances, and rotating a database password
/// restarts the services that use it.
#[tokio::test]
async fn managed_variables_and_rotation_restart() {
    let s3 = common::s3::FakeS3::start().await;
    let endpoint = s3.endpoint.clone();
    let c = Cluster::start_with(|env| {
        for (k, v) in [
            ("POSTGRES_IMAGE", "registry.example/oxarium-postgres:18.1-1".to_owned()),
            ("ROUTER_IMAGE", "registry.example/oxarium-router:0.3.0".to_owned()),
            ("BACKUP_S3_ENDPOINT", endpoint),
            ("BACKUP_S3_BUCKET", common::s3::BUCKET.to_owned()),
            ("BACKUP_S3_ACCESS_KEY_ID", "test-access-key".to_owned()),
            ("BACKUP_S3_SECRET_ACCESS_KEY", "test-secret-key-0123456789".to_owned()),
        ] {
            env.insert(k.to_owned(), v);
        }
    })
    .await;
    let (app, owner) = (&c.app, &c.owner.auth);
    let (_, prod) = app.create_project(owner, c.owner.workspace_id, "Shop").await;
    let db = app.post_empty(&format!("/v1/environments/{prod}/database"), owner).await;
    db.assert(StatusCode::CREATED, "");
    let db_id = db.id_at("/id");

    let d1 = c.released(prod, json!({ "web": image("web", 1) }), Some(WEB_ONLY)).await;
    let desired = c.desired(&c.node).await;
    let web = of_service(&desired, "web")[0].clone();
    let url = web["spec"]["secret_env"]["DATABASE_URL"].as_str().expect("DATABASE_URL").to_owned();
    assert!(url.starts_with("postgres://app."), "the app role's URL");
    assert!(web["spec"]["secret_env"]["DATABASE_MIGRATION_URL"].is_string());
    // The database is reached through a DB router, by name.
    assert_eq!(web["spec"]["hosts"]["db.oxarium.internal"], c.router_overlay);
    assert_eq!(web["spec"]["isolation"]["egress_routers"], json!([c.router_overlay]));
    assert_eq!(c.runtime(prod, "web").await["config_stale"], false);

    // Rotation: a restart deployment by the system, with the new value.
    app.post(&format!("/v1/databases/{db_id}/credentials/rotate"), owner, json!({ "role": "app" }))
        .await
        .assert(StatusCode::NO_CONTENT, "");
    let latest = app.get(&format!("/v1/environments/{prod}/deployments?limit=1"), owner).await;
    let restart = latest.body["data"][0].clone();
    assert_ne!(restart["id"], d1["id"], "{}", latest.text);
    assert_eq!(
        restart["source"],
        json!({ "type": "deployment", "deployment_id": d1["id"], "kind": "restart", "compose_file": null })
    );
    assert_eq!(restart["created_by"]["type"], "system");
    assert_eq!(c.runtime(prod, "web").await["config_stale"], true);
    let done = c.finish(uuid_at(&restart, "/id")).await;
    assert_eq!(done["status"], "ready", "{done}");
    let desired = c.desired(&c.node).await;
    let new = of_service(&desired, "web").into_iter().find(|i| i["id"] != web["id"]).expect("a new instance");
    let rotated = new["spec"]["secret_env"]["DATABASE_URL"].as_str().unwrap();
    assert_ne!(rotated, url);
    assert_eq!(new["spec"]["image"], image("web", 1));
    assert_eq!(c.runtime(prod, "web").await["config_stale"], false);
    // Neither value is in an API answer or the audit log.
    let password = |u: &str| u.split('@').next().unwrap().rsplit(':').next().unwrap().to_owned();
    let answers = [
        app.get(&format!("/v1/environments/{prod}/deployments"), owner).await.text,
        app.get(&format!("/v1/environments/{prod}/services"), owner).await.text,
        app.get(&format!("/v1/workspaces/{}/audit?limit=100", c.owner.workspace_id), owner).await.text,
    ];
    for answer in &answers {
        assert!(!answer.contains(&password(&url)) && !answer.contains(&password(rotated)), "{answer}");
    }
    assert!(answers[2].contains("service.restarted"), "{}", answers[2]);
    // A deployment that is only queued keeps its place: the serving release
    // restarts now with the new value, and the queued one takes it too.
    let r = c.deploy(owner, prod, json!({ "web": image("web", 2) }), None).await;
    r.assert(StatusCode::CREATED, "");
    // One rotation at a time: the first one's old password still works.
    app.post(&format!("/v1/databases/{db_id}/credentials/rotate"), owner, json!({ "role": "app" }))
        .await
        .assert(StatusCode::CONFLICT, "rotation_in_progress");
    app.post(
        &format!("/v1/databases/{db_id}/credentials/rotate"),
        owner,
        json!({ "role": "app", "immediately": true }),
    )
    .await
    .assert(StatusCode::NO_CONTENT, "");
    let list = app.get(&format!("/v1/environments/{prod}/deployments"), owner).await;
    assert_eq!(list.body["data"].as_array().unwrap().len(), 4, "{}", list.text);
    let again = list.body["data"][0].clone();
    assert_eq!(again["source"]["kind"], "restart", "{}", list.text);
    assert_eq!(again["created_by"]["type"], "system");
    assert_eq!(c.finish(uuid_at(&again, "/id")).await["status"], "ready");
    assert_eq!(c.finish(r.id_at("/id")).await["status"], "ready");
    assert_eq!(c.runtime(prod, "web").await["config_stale"], false, "the release took the rotated value");
    let desired = c.desired(&c.node).await;
    let serving = of_service(&desired, "web").into_iter().find(|i| i["spec"]["image"] == image("web", 2));
    let serving = serving.expect("the queued release serves");
    let second = serving["spec"]["secret_env"]["DATABASE_URL"].as_str().unwrap();
    assert!(second != url && second != rotated, "served with the second rotation's value");
}

async fn deployments(app: &TestApp) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM deployments").fetch_one(&app.owner_db).await.unwrap()
}

/// A rotation while a deployment starts, after it read its variables: the rotation restarts
/// nothing then, so the deployment restarts once it is ready, and the running instances end up
/// with the new value.
#[tokio::test]
async fn a_rotation_during_a_deployment_restarts_it_when_ready() {
    let s3 = common::s3::FakeS3::start().await;
    let endpoint = s3.endpoint.clone();
    let c = Cluster::start_with(|env| {
        for (k, v) in [
            ("POSTGRES_IMAGE", "registry.example/oxarium-postgres:18.1-1".to_owned()),
            ("ROUTER_IMAGE", "registry.example/oxarium-router:0.3.0".to_owned()),
            ("BACKUP_S3_ENDPOINT", endpoint),
            ("BACKUP_S3_BUCKET", common::s3::BUCKET.to_owned()),
            ("BACKUP_S3_ACCESS_KEY_ID", "test-access-key".to_owned()),
            ("BACKUP_S3_SECRET_ACCESS_KEY", "test-secret-key-0123456789".to_owned()),
        ] {
            env.insert(k.to_owned(), v);
        }
    })
    .await;
    let (app, owner) = (&c.app, &c.owner.auth);
    let (_, prod) = app.create_project(owner, c.owner.workspace_id, "Shop").await;
    let db = app.post_empty(&format!("/v1/environments/{prod}/database"), owner).await;
    db.assert(StatusCode::CREATED, "");
    let db_id = db.id_at("/id");
    c.released(prod, json!({ "web": image("web", 1) }), Some(WEB_ONLY)).await;

    // The next deployment takes its variables and starts its instances.
    let r = c.deploy(owner, prod, json!({ "web": image("web", 2) }), None).await;
    r.assert(StatusCode::CREATED, "");
    let d2 = r.id_at("/id");
    c.settle().await;
    let taken: Option<i64> = sqlx::query_scalar("SELECT variables_version FROM deployments WHERE id = $1")
        .bind(d2)
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    assert!(taken.is_some(), "the deployment read its variables");
    assert_ne!(c.deployment(d2).await["status"], "ready");

    // Rotated now: nothing restarts while the deployment is in progress.
    app.post(&format!("/v1/databases/{db_id}/credentials/rotate"), owner, json!({ "role": "app" }))
        .await
        .assert(StatusCode::NO_CONTENT, "");
    assert_eq!(deployments(app).await, 2);

    // Ready with the old value: restarted at once, by the system, with the same cause.
    assert_eq!(c.finish(d2).await["status"], "ready");
    assert_eq!(deployments(app).await, 3);
    let latest = app.get(&format!("/v1/environments/{prod}/deployments?limit=1"), owner).await;
    let restart = latest.body["data"][0].clone();
    assert_eq!(
        restart["source"],
        json!({ "type": "deployment", "deployment_id": d2, "kind": "restart", "compose_file": null })
    );
    assert_eq!(restart["created_by"]["type"], "system");
    let causes: Vec<String> = sqlx::query_scalar(
        "SELECT metadata->>'cause' FROM audit_events WHERE action = 'service.restarted' ORDER BY id DESC LIMIT 1",
    )
    .fetch_all(&app.owner_db)
    .await
    .unwrap();
    assert_eq!(causes, ["managed_variable_rotated"]);
    assert_eq!(c.finish(uuid_at(&restart, "/id")).await["status"], "ready");
    c.drain_out().await;
    c.run(&c.node).await;
    c.settle().await;

    let (key_id, blob): (String, Vec<u8>) = sqlx::query_as(
        "SELECT value_key_id, value_sealed FROM variables WHERE environment_id = $1 AND key = 'DATABASE_URL'",
    )
    .bind(prod)
    .fetch_one(&app.owner_db)
    .await
    .unwrap();
    let aad = oxarium_backend::crypto::Aad::Variable { environment_id: prod, key: "DATABASE_URL" };
    let now = String::from_utf8(app.state.keyring.open(&key_id, &blob, aad).unwrap()).unwrap();
    let desired = c.desired(&c.node).await;
    let running: Vec<Value> =
        of_service(&desired, "web").into_iter().filter(|i| i["desired_state"] != "stopped").collect();
    assert!(!running.is_empty());
    for inst in &running {
        assert_eq!(inst["spec"]["secret_env"]["DATABASE_URL"], now, "{}", inst["id"]);
    }
    // Once: the restart took the value, so it is not restarted again.
    assert_eq!(deployments(app).await, 3);
}

/// A cluster whose production has a project database and a released `web` (`DATABASE_URL`).
async fn with_database() -> (Cluster, common::s3::FakeS3, Uuid, Uuid) {
    let s3 = common::s3::FakeS3::start().await;
    let endpoint = s3.endpoint.clone();
    let c = Cluster::start_with(|env| {
        for (k, v) in [
            ("POSTGRES_IMAGE", "registry.example/oxarium-postgres:18.1-1".to_owned()),
            ("ROUTER_IMAGE", "registry.example/oxarium-router:0.3.0".to_owned()),
            ("BACKUP_S3_ENDPOINT", endpoint),
            ("BACKUP_S3_BUCKET", common::s3::BUCKET.to_owned()),
            ("BACKUP_S3_ACCESS_KEY_ID", "test-access-key".to_owned()),
            ("BACKUP_S3_SECRET_ACCESS_KEY", "test-secret-key-0123456789".to_owned()),
        ] {
            env.insert(k.to_owned(), v);
        }
    })
    .await;
    let (_, prod) = c.app.create_project(&c.owner.auth, c.owner.workspace_id, "Shop").await;
    let db = c.app.post_empty(&format!("/v1/environments/{prod}/database"), &c.owner.auth).await;
    db.assert(StatusCode::CREATED, "");
    let db_id = db.id_at("/id");
    c.released(prod, json!({ "web": image("web", 1) }), Some(WEB_ONLY)).await;
    (c, s3, prod, db_id)
}

/// The environment's `DATABASE_URL` as stored now.
async fn database_url(app: &TestApp, environment_id: Uuid) -> String {
    variable(app, environment_id, "DATABASE_URL").await
}

/// The value of an environment's variable as stored now.
async fn variable(app: &TestApp, environment_id: Uuid, key: &str) -> String {
    let (key_id, blob): (String, Vec<u8>) =
        sqlx::query_as("SELECT value_key_id, value_sealed FROM variables WHERE environment_id = $1 AND key = $2")
            .bind(environment_id)
            .bind(key)
            .fetch_one(&app.owner_db)
            .await
            .unwrap();
    let aad = oxarium_backend::crypto::Aad::Variable { environment_id, key };
    String::from_utf8(app.state.keyring.open(&key_id, &blob, aad).unwrap()).unwrap()
}

/// After the drains: the deployment and `DATABASE_URL` of each `web` instance that runs.
async fn serving_web(c: &Cluster) -> Vec<(Value, Value)> {
    c.drain_out().await;
    c.run(&c.node).await;
    c.settle().await;
    let desired = c.desired(&c.node).await;
    let serving: Vec<(Value, Value)> = of_service(&desired, "web")
        .into_iter()
        .filter(|i| i["desired_state"] != "stopped")
        .map(|i| (i["spec"]["service"]["deployment_id"].clone(), i["spec"]["secret_env"]["DATABASE_URL"].clone()))
        .collect();
    assert!(!serving.is_empty(), "{desired}");
    serving
}

/// A deployment that waits for its approval (it may wait for days) does not hold up a rotation:
/// the serving release restarts now, and the waiting one keeps its place and its approval.
#[tokio::test]
async fn a_rotation_restarts_the_serving_release_while_a_deployment_awaits_approval() {
    let (c, _s3, prod, db_id) = with_database().await;
    let (app, owner) = (&c.app, &c.owner.auth);
    let (_, token) = app
        .create_token(owner, c.owner.workspace_id, &["deployments:read", "deployments:write", "approvals:read"], None)
        .await;
    let r = c.deploy(&token, prod, json!({ "web": image("web", 2) }), None).await;
    r.assert(StatusCode::CREATED, "");
    let held = r.id_at("/id");
    let approval_id = uuid_at(&c.finish(held).await, "/approval_id");

    app.post(&format!("/v1/databases/{db_id}/credentials/rotate"), owner, json!({ "role": "app" }))
        .await
        .assert(StatusCode::NO_CONTENT, "");
    let latest = app.get(&format!("/v1/environments/{prod}/deployments?limit=1"), owner).await;
    let restart = latest.body["data"][0].clone();
    assert_eq!(restart["source"]["kind"], "restart", "{}", latest.text);
    assert_eq!(restart["created_by"]["type"], "system");
    assert_eq!(c.finish(uuid_at(&restart, "/id")).await["status"], "ready");
    let now = database_url(app, prod).await;
    for (deployment, url) in serving_web(&c).await {
        assert_eq!((&deployment, &url), (&restart["id"], &json!(now)));
    }
    // The waiting deployment kept its place and its approval.
    assert_eq!(c.deployment(held).await["status"], "awaiting_approval");
    let approval = app.get(&format!("/v1/approvals/{approval_id}"), owner).await;
    assert_eq!(approval.body["status"], "pending", "{}", approval.text);
    app.post_empty(&format!("/v1/approvals/{approval_id}/approve"), owner).await.assert(StatusCode::OK, "");
    assert_eq!(c.finish(held).await["status"], "ready");
    for (deployment, url) in serving_web(&c).await {
        assert_eq!((&deployment, &url), (&json!(held), &json!(now)));
    }
}

/// A rotation while a deployment releases, which then fails: the release that still serves
/// restarts with the new value.
#[tokio::test]
async fn a_rotation_during_a_failing_deployment_restarts_the_old_release() {
    let (c, _s3, prod, db_id) = with_database().await;
    let (app, owner) = (&c.app, &c.owner.auth);
    let first =
        app.get(&format!("/v1/environments/{prod}/deployments?limit=1"), owner).await.body["data"][0]["id"].clone();
    let r = c.deploy(owner, prod, json!({ "web": image("web", 2) }), None).await;
    r.assert(StatusCode::CREATED, "");
    let failing = r.id_at("/id");
    c.settle().await;
    let status = c.deployment(failing).await["status"].clone();
    assert!(status == "migrating" || status == "releasing", "{status}");
    app.post(&format!("/v1/databases/{db_id}/credentials/rotate"), owner, json!({ "role": "app" }))
        .await
        .assert(StatusCode::NO_CONTENT, "");
    assert_eq!(deployments(app).await, 2, "nothing restarts while it releases");

    let desired = c.desired(&c.node).await;
    let new = of_service(&desired, "web").into_iter().find(|i| i["spec"]["image"] == image("web", 2)).expect("new web");
    c.fail_instance(&new["id"], "container exited with code 1");
    assert_eq!(c.finish(failing).await["status"], "failed");
    assert_eq!(deployments(app).await, 3);
    let latest = app.get(&format!("/v1/environments/{prod}/deployments?limit=1"), owner).await;
    let restart = latest.body["data"][0].clone();
    assert_eq!(
        restart["source"],
        json!({ "type": "deployment", "deployment_id": first, "kind": "restart", "compose_file": null })
    );
    assert_eq!(c.finish(uuid_at(&restart, "/id")).await["status"], "ready");
    let now = database_url(app, prod).await;
    for (deployment, url) in serving_web(&c).await {
        assert_eq!((&deployment, &url), (&restart["id"], &json!(now)));
    }
    assert_eq!(c.runtime(prod, "web").await["image"], image("web", 1));
}

/// A deployment fails while the environment has a managed variable that the release that serves
/// never took: that one goes on. It would come up again for nothing, because an app takes a new
/// variable with its next deployment.
#[tokio::test]
async fn a_new_managed_variable_starts_no_release_again() {
    let (c, _s3, prod, _) = with_database().await;
    let (app, owner) = (&c.app, &c.owner.auth);
    let aad = oxarium_backend::crypto::Aad::Variable { environment_id: prod, key: "OXARIUM_NEW" };
    let sealed = app.state.keyring.seal(b"value", aad).unwrap();
    oxarium_backend::repo::variables::upsert_managed(&app.owner_db, prod, "OXARIUM_NEW", &sealed).await.unwrap();
    let r = c.deploy(owner, prod, json!({ "web": image("web", 2) }), None).await;
    r.assert(StatusCode::CREATED, "");
    c.settle().await;
    let desired = c.desired(&c.node).await;
    let new = of_service(&desired, "web").into_iter().find(|i| i["spec"]["image"] == image("web", 2)).expect("new web");
    c.fail_instance(&new["id"], "container exited with code 1");
    assert_eq!(c.finish(r.id_at("/id")).await["status"], "failed");
    assert_eq!(deployments(app).await, 2, "nothing starts again");
    let web = c.runtime(prod, "web").await;
    assert_eq!((&web["image"], &web["config_stale"]), (&json!(image("web", 1)), &json!(true)));
}

// ---------------------------------------------------------------------------

const REGISTRY_HOST: &str = "registry.example.test";

fn basic_auth(user: &str, password: &str) -> String {
    format!("Basic {}", data_encoding::BASE64.encode(format!("{user}:{password}").as_bytes()))
}

fn jwt_claims(token: &str) -> Value {
    let part = token.split('.').nth(1).expect("a JWT");
    serde_json::from_slice(&data_encoding::BASE64URL_NOPAD.decode(part.as_bytes()).unwrap()).unwrap()
}

async fn registry_token(app: &TestApp, authorization: Option<&str>, query: &str) -> Resp {
    let mut req = common::build(http::Method::GET, &format!("/v1/registry/token?{query}"), &Auth::None, None);
    if let Some(value) = authorization {
        req.headers_mut().insert(http::header::AUTHORIZATION, value.parse().unwrap());
    }
    app.send(req).await
}

/// The registry token service, pull tokens in instance specs, and the
/// project's credentials for external registries.
#[tokio::test]
async fn registry_tokens_and_pull_credentials() {
    let _ = logs();
    let external = common::web::FakeWeb::start().await;
    let ext_host = external.host.clone();
    let c = Cluster::start_with(|env| {
        env.insert("REGISTRY_HOST".to_owned(), REGISTRY_HOST.to_owned());
        env.insert("OUTBOUND_ALLOW_HOSTS".to_owned(), ext_host.clone());
    })
    .await;
    let app = &c.app;
    let owner = &c.owner.auth;
    let ws = c.owner.workspace_id;
    // Clients learn where to push from the meta document.
    assert_eq!(app.get("/v1/meta", &Auth::None).await.body["registry_host"], REGISTRY_HOST);
    let (project, _prod) = app.create_project(owner, ws, "shop").await;
    let staging = app.create_environment(owner, project, "staging").await;
    let (other_project, _) = app.create_project(owner, ws, "blog").await;
    let project_ref = c.project_ref(project).await;
    let other_ref = c.project_ref(other_project).await;
    let elsewhere_ref = {
        let r = app.post("/v1/workspaces", owner, json!({ "name": "Elsewhere" })).await;
        let (p, _) = app.create_project(owner, r.id_at("/id"), "theirs").await;
        c.project_ref(p).await
    };
    let token_of = |auth: &Auth| match auth {
        Auth::Bearer(t) => t.clone(),
        _ => panic!("a bearer token"),
    };
    let (_, write) = app.create_token(owner, ws, &["deployments:read", "deployments:write"], None).await;
    let (_, read) = app.create_token(owner, ws, &["deployments:read", "variables:write"], None).await;
    let (_, pinned) = app.create_token(owner, ws, &["deployments:write"], Some(other_project)).await;
    let service = format!("service={REGISTRY_HOST}");
    let scope = |repo: &str, actions: &str| format!("{service}&scope=repository:{repo}:{actions}");

    // Nothing is public.
    let anonymous = registry_token(app, None, &scope(&format!("{project_ref}/web"), "pull")).await;
    anonymous.assert(StatusCode::UNAUTHORIZED, "unauthenticated");
    assert_eq!(anonymous.headers["www-authenticate"], "Basic realm=\"oxarium registry\"");
    for bad in [
        basic_auth("oxa", "oxt_not-a-token"),
        basic_auth("someone", &token_of(&write)),
        basic_auth("oxa-build", &token_of(&write)),
        basic_auth("oxa-build", "oxb_AAAA.BBBB"),
        format!("Bearer {}", token_of(&write)),
        "Basic !!!".to_owned(),
    ] {
        registry_token(app, Some(&bad), &service).await.assert(StatusCode::UNAUTHORIZED, "unauthenticated");
    }

    // The OAuth2 form docker and BuildKit try first: `404` whoever asks and
    // wherever from (never a CSRF refusal), so that they use the GET.
    let form = "grant_type=password&service=registry.example&scope=repository%3Ashop%2Fweb%3Apull&client_id=docker";
    for authorization in [None, Some(basic_auth("oxa", &token_of(&write))), Some(basic_auth("oxa", "oxt_not-a-token"))]
    {
        for origin in [None, Some(common::ORIGIN_OK), Some("https://evil.example")] {
            for body in [Some(form), None] {
                let mut req = http::Request::builder().method(http::Method::POST).uri("/v1/registry/token");
                if let Some(value) = &authorization {
                    req = req.header(http::header::AUTHORIZATION, value);
                }
                if let Some(origin) = origin {
                    req = req.header(http::header::ORIGIN, origin);
                }
                if body.is_some() {
                    req = req.header(http::header::CONTENT_TYPE, "application/x-www-form-urlencoded");
                }
                let req = req.body(axum::body::Body::from(body.unwrap_or_default())).unwrap();
                let answer = app.send(req).await;
                answer.assert(StatusCode::NOT_FOUND, "not_found");
                assert_eq!(answer.headers["content-type"], "application/problem+json");
            }
        }
    }

    // `deployments:write`: push and pull in the workspace's repositories.
    let auth = basic_auth("oxa", &token_of(&write));
    let query = format!(
        "{}&scope=repository:{other_ref}/api:pull&scope=repository:{elsewhere_ref}/web:pull,push&scope=registry:catalog:*",
        scope(&format!("{project_ref}/web"), "pull,push,delete")
    );
    let granted = registry_token(app, Some(&auth), &query).await;
    granted.assert(StatusCode::OK, "");
    assert_eq!(granted.headers["cache-control"], "no-store");
    assert_eq!(granted.body["expires_in"], 300);
    assert_eq!(granted.body["token"], granted.body["access_token"]);
    assert!(granted.body["issued_at"].is_string());
    let claims = jwt_claims(granted.body["token"].as_str().unwrap());
    assert_eq!(claims["aud"], REGISTRY_HOST);
    assert_eq!(claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(), 300);
    assert_eq!(
        claims["access"],
        json!([
            { "type": "repository", "name": format!("{project_ref}/web"), "actions": ["pull", "push"] },
            { "type": "repository", "name": format!("{other_ref}/api"), "actions": ["pull"] },
        ]),
        "another workspace's repository and the catalog are left out"
    );
    assert!(!claims.to_string().contains("oxt_"));
    // Without the scope, and pinned to another project: a token for nothing.
    for limited in [&read, &pinned] {
        let auth = basic_auth("oxa", &token_of(limited));
        let r = registry_token(app, Some(&auth), &scope(&format!("{project_ref}/web"), "pull,push")).await;
        r.assert(StatusCode::OK, "");
        assert_eq!(jwt_claims(r.body["token"].as_str().unwrap())["access"], json!([]));
    }
    let auth_pinned = basic_auth("oxa", &token_of(&pinned));
    let r = registry_token(app, Some(&auth_pinned), &scope(&format!("{other_ref}/api"), "push")).await;
    assert_eq!(jwt_claims(r.body["token"].as_str().unwrap())["access"][0]["actions"], json!(["push"]));
    // Another service, malformed scopes.
    registry_token(app, Some(&auth), "service=elsewhere.example").await.assert(StatusCode::UNPROCESSABLE_ENTITY, "");
    registry_token(app, Some(&auth), &format!("{service}&scope=repository"))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");

    // A build's password: push and pull in its project only, pull of the shared base images.
    let signer = oxarium_backend::compute::registry::signer(&app.state).await.unwrap();
    let build = basic_auth("oxa-build", &signer.build_password(project, Duration::from_secs(3600)).unwrap());
    let query = format!(
        "{}&scope=repository:{other_ref}/api:pull,push&scope=repository:oxarium/static:pull,push",
        scope(&format!("{project_ref}/web"), "pull,push")
    );
    let r = registry_token(app, Some(&build), &query).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(
        jwt_claims(r.body["token"].as_str().unwrap())["access"],
        json!([
            { "type": "repository", "name": format!("{project_ref}/web"), "actions": ["pull", "push"] },
            { "type": "repository", "name": "oxarium/static", "actions": ["pull"] },
        ])
    );
    assert_eq!(signer.jwks()["keys"][0]["kid"], signer.kid);

    // The registry's JWKS: public, cacheable, the key the tokens name, and
    // nothing but the public half of it.
    for auth in [&Auth::None, owner] {
        let jwks = app.get("/v1/registry/jwks", auth).await;
        jwks.assert(StatusCode::OK, "");
        assert_eq!(jwks.headers["cache-control"], "public, max-age=300");
        assert!(jwks.headers["content-type"].to_str().unwrap().starts_with("application/json"));
        assert_eq!(jwks.body, signer.jwks());
        let keys = jwks.body["keys"].as_array().unwrap();
        assert_eq!(keys.len(), 1);
        let key = keys[0].as_object().unwrap();
        let mut members: Vec<&str> = key.keys().map(String::as_str).collect();
        members.sort_unstable();
        assert_eq!(members, ["alg", "crv", "kid", "kty", "use", "x", "y"], "public members only (no `d`)");
        assert_eq!(
            (key["kty"].as_str(), key["crv"].as_str(), key["alg"].as_str()),
            (Some("EC"), Some("P-256"), Some("ES256"))
        );
        for coordinate in ["x", "y"] {
            let raw = data_encoding::BASE64URL_NOPAD.decode(key[coordinate].as_str().unwrap().as_bytes()).unwrap();
            assert_eq!(raw.len(), 32);
        }
        let header = granted.body["token"].as_str().unwrap().split('.').next().unwrap();
        let header: Value =
            serde_json::from_slice(&data_encoding::BASE64URL_NOPAD.decode(header.as_bytes()).unwrap()).unwrap();
        assert_eq!(header["kid"], key["kid"]);
    }
    // The private key appears nowhere in the answer: neither its DER nor its scalar.
    let jwks_text = app.get("/v1/registry/jwks", &Auth::None).await.text;
    assert!(!jwks_text.contains("\"d\"") && !jwks_text.contains("PRIVATE"), "{jwks_text}");
    app.call(http::Method::POST, "/v1/registry/jwks", owner, None).await.assert(StatusCode::METHOD_NOT_ALLOWED, "");
    // The signing key is stored sealed.
    let (sealed,): (Vec<u8>,) =
        sqlx::query_as("SELECT sealed FROM instance_secrets WHERE name = 'registry-signing-key'")
            .fetch_one(&app.owner_db)
            .await
            .unwrap();
    assert!(sealed.len() > 100);

    // Nodes get a pull token for exactly the image of the spec.
    let digest = "ab".repeat(32);
    let own = format!("{REGISTRY_HOST}/{project_ref}/web:d-1@sha256:{digest}");
    c.released(staging, json!({ "web": own }), Some(WEB_ONLY)).await;
    let desired = c.node.desired(0, 0).await.body;
    let spec = of_service(&desired, "web")[0]["spec"].clone();
    assert_eq!(spec["image_pull"]["registry"], REGISTRY_HOST);
    let claims = jwt_claims(spec["image_pull"]["token"].as_str().unwrap());
    assert_eq!(
        claims["access"],
        json!([{ "type": "repository", "name": format!("{project_ref}/web"), "actions": ["pull"] }])
    );
    assert_eq!(claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(), 3600);

    // Registry credentials: admins, humans only; the password never comes back.
    let creds = format!("/v1/projects/{project}/registry-credentials");
    let at = |host: &str| format!("{creds}/{host}");
    let developer = app.add_member(owner, ws, "dev@example.com", "developer").await.auth;
    let viewer = app.add_member(owner, ws, "viewer@example.com", "viewer").await.auth;
    let admin = app.add_member(owner, ws, "admin@example.com", "admin").await.auth;
    let body = json!({ "username": "robot", "password": "s3cret-pull-password" });
    app.put(&at(&ext_host), &developer, body.clone()).await.assert(StatusCode::FORBIDDEN, "forbidden");
    app.put(&at(&ext_host), &write, body.clone()).await.assert(StatusCode::FORBIDDEN, "forbidden");
    app.delete(&at(&ext_host), &write).await.assert(StatusCode::FORBIDDEN, "forbidden");
    app.put(&at(&ext_host), &Auth::None, body.clone()).await.assert(StatusCode::UNAUTHORIZED, "unauthenticated");
    let stranger = {
        let r = app.post("/v1/workspaces", owner, json!({ "name": "Third" })).await;
        app.add_member(owner, r.id_at("/id"), "stranger@example.com", "owner").await.auth
    };
    app.put(&at(&ext_host), &stranger, body.clone()).await.assert(StatusCode::NOT_FOUND, "not_found");
    app.get(&creds, &stranger).await.assert(StatusCode::NOT_FOUND, "not_found");
    for (host, payload) in [
        ("Not_A_Host", body.clone()),
        (REGISTRY_HOST, body.clone()),
        ("ghcr.io", json!({ "username": "robot" })),
        ("ghcr.io", json!({ "username": "a:b", "password": "x" })),
        ("ghcr.io", json!({ "username": "robot", "password": "x".repeat(8193) })),
        ("ghcr.io", json!({ "username": "robot", "password": "line\nbreak" })),
    ] {
        app.put(&at(host), &admin, payload).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    }
    app.put(&at(&ext_host), &admin, body.clone()).await.assert(StatusCode::NO_CONTENT, "");
    app.put(&at("10.0.0.1:5000"), &admin, body.clone()).await.assert(StatusCode::NO_CONTENT, "");
    let listed = app.get(&creds, &viewer).await;
    listed.assert(StatusCode::OK, "");
    assert_eq!(listed.body["data"].as_array().unwrap().len(), 2);
    assert_eq!(listed.body["data"][1]["host"], ext_host);
    assert_eq!(listed.body["data"][1]["username"], "robot");
    assert!(listed.body["data"][1]["updated_at"].is_string());
    assert!(!listed.text.contains("password") && !listed.text.contains("s3cret"), "{}", listed.text);
    let (sealed,): (Vec<u8>,) = sqlx::query_as("SELECT password_sealed FROM registry_credentials WHERE host = $1")
        .bind(&ext_host)
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    assert!(!String::from_utf8_lossy(&sealed).contains("s3cret"));

    // An image on that registry: the control plane does the token exchange
    // with the stored credential and hands the node the bearer token.
    let realm = external.url("/token");
    external.on(move |seen| match seen.path.as_str() {
        "/v2/" => common::web::Answer::empty(401)
            .header("www-authenticate", format!("Bearer realm=\"{realm}\",service=\"ext-registry\"")),
        "/token" if seen.header("authorization") == Some(&basic_auth("robot", "s3cret-pull-password")) => {
            common::web::Answer::json(200, json!({ "token": "ext-pull-token-1", "expires_in": 300 }))
        }
        _ => common::web::Answer::empty(401),
    });
    let ext_image = format!("{ext_host}/acme/web@sha256:{digest}");
    let blocked_image = format!("10.0.0.1:5000/acme/api@sha256:{digest}");
    c.released(
        staging,
        json!({ "web": ext_image, "api": blocked_image, "jobs": image("jobs", 1) }),
        Some(WEB_API_JOBS),
    )
    .await;
    let desired = c.node.desired(0, 0).await.body;
    let web = of_service(&desired, "web").into_iter().find(|i| i["spec"]["image"] == ext_image).expect("the new web");
    assert_eq!(web["spec"]["image_pull"], json!({ "registry": ext_host, "token": "ext-pull-token-1" }));
    let seen = external.requests();
    let token_request = seen.iter().find(|s| s.path == "/token").expect("a token request");
    assert_eq!(token_request.param("service").as_deref(), Some("ext-registry"));
    assert_eq!(token_request.param("scope").as_deref(), Some("repository:acme/web:pull"));
    assert!(seen.iter().all(|s| s.header("user-agent") == Some("oxarium-control-plane")));
    // Handed out again within a minute without asking again.
    let before = external.requests().len();
    c.node.desired(0, 0).await;
    assert_eq!(external.requests().len(), before);
    // A private address that the operator did not list is never called; an
    // image without a credential is pulled anonymously.
    let api = of_service(&desired, "api");
    assert_eq!(api[0]["spec"]["image_pull"], Value::Null, "{}", api[0]["spec"]);
    assert_eq!(of_service(&desired, "jobs")[0]["spec"]["image_pull"], Value::Null);
    // A registry that names a realm on a private address gets no credential.
    app.put(&at(&ext_host), &admin, json!({ "username": "robot", "password": "s3cret-pull-password" }))
        .await
        .assert(StatusCode::NO_CONTENT, "");
    external.clear();
    external.on(|seen| match seen.path.as_str() {
        "/v2/" => common::web::Answer::empty(401)
            .header("www-authenticate", "Bearer realm=\"http://169.254.169.254/latest/meta-data\",service=\"x\""),
        _ => common::web::Answer::empty(500),
    });
    let desired = c.node.desired(0, 0).await.body;
    let web = of_service(&desired, "web").into_iter().find(|i| i["spec"]["image"] == ext_image).expect("web");
    assert_eq!(web["spec"]["image_pull"], Value::Null);
    assert_eq!(external.requests().len(), 1, "only the probe: {:?}", external.requests());

    app.delete(&at(&ext_host), &admin).await.assert(StatusCode::NO_CONTENT, "");
    app.delete(&at(&ext_host), &admin).await.assert(StatusCode::NOT_FOUND, "not_found");
    let audited = app.get(&format!("/v1/workspaces/{ws}/audit?action=registry_credential&limit=100"), owner).await;
    audited.assert(StatusCode::OK, "");
    let actions: Vec<&str> =
        audited.body["data"].as_array().unwrap().iter().map(|e| e["action"].as_str().unwrap()).collect();
    assert_eq!(actions.iter().filter(|a| **a == "registry_credential.set").count(), 3);
    assert_eq!(actions.iter().filter(|a| **a == "registry_credential.deleted").count(), 1);
    assert!(!audited.text.contains("s3cret"));
    let logged = String::from_utf8_lossy(&logs().0.lock().unwrap()).into_owned();
    assert!(!logged.contains("s3cret-pull-password") && !logged.contains("ext-pull-token-1"));
    assert!(!logged.contains(&basic_auth("robot", "s3cret-pull-password")));
}

/// The registry on a self-hosted server (self-host.md "The registry on the
/// server"): the console's host sends `/v2` to it, retention deletes over its
/// loopback address, and no push is let in while the server's disk is almost
/// full.
#[tokio::test]
async fn the_registry_on_the_server() {
    const CONSOLE: &str = "console.example.test";
    let _ = logs();
    let registry = common::web::FakeWeb::start().await;
    let internal = registry.host.clone();
    let c = Cluster::start_with(|env| {
        for (k, v) in [
            ("PUBLIC_DASHBOARD_URL", format!("https://{CONSOLE}")),
            ("CONSOLE_UPSTREAMS", "10.90.0.1:8080".to_owned()),
            ("REGISTRY_HOST", CONSOLE.to_owned()),
            ("REGISTRY_INTERNAL_URL", format!("http://{internal}")),
            ("IMAGE_RETENTION", "1".to_owned()),
        ] {
            env.insert(k.to_owned(), v);
        }
    })
    .await;
    let app = &c.app;
    let owner = &c.owner.auth;
    let ws = c.owner.workspace_id;
    assert_eq!(app.get("/v1/meta", &Auth::None).await.body["registry_host"], CONSOLE);

    // The routes: a platform service `registry` on the loopback address, at `/v2` of the console's host.
    let snapshot = c.router.snapshot().await;
    let service = snapshot.0["services"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["platform"] == "registry")
        .unwrap_or_else(|| panic!("no registry service: {snapshot:?}"))
        .clone();
    let port: u16 = internal.rsplit_once(':').unwrap().1.parse().unwrap();
    assert_eq!(
        service["upstreams"],
        json!([{ "address": "127.0.0.1", "port": port, "state": "running", "wake_url": null }])
    );
    assert_eq!(service["limits"]["max_body_bytes"], json!(1_u64 << 40), "a layer is often over 100 MiB");
    assert_eq!(service["limits"]["max_requests"], json!(192), "a quarter of its places is the server's own");
    let console = snapshot.host(CONSOLE).unwrap_or_else(|| panic!("no console host: {snapshot:?}"));
    assert_eq!(console["paths"], json!([{ "prefix": "/v2", "service_id": service["id"] }]));

    // Retention deletes over the loopback address, with the public name as Host and a delete token.
    let (project, _prod) = app.create_project(owner, ws, "shop").await;
    let staging = app.create_environment(owner, project, "staging").await;
    let project_ref = c.project_ref(project).await;
    let web = |n: u8| format!("{CONSOLE}/{project_ref}/web@sha256:{}", format!("{n:02x}").repeat(32));
    for n in 1..=3 {
        c.released(staging, json!({ "web": web(n) }), Some(WEB_ONLY)).await;
    }
    registry.on(|seen| {
        if seen.method == "DELETE" { common::web::Answer::empty(202) } else { common::web::Answer::empty(404) }
    });
    let ran = oxarium_backend::compute::retention::run(&app.state).await.unwrap();
    assert_eq!(ran, (2, 2), "#1 and #2 are past retention");
    let mut deletes = registry.requests();
    deletes.sort_by(|a, b| a.path.cmp(&b.path));
    let paths: Vec<&str> = deletes.iter().map(|d| d.path.as_str()).collect();
    assert_eq!(
        paths,
        [
            format!("/v2/{project_ref}/web/manifests/sha256:{}", "01".repeat(32)),
            format!("/v2/{project_ref}/web/manifests/sha256:{}", "02".repeat(32)),
        ]
    );
    for delete in &deletes {
        assert_eq!(delete.header("host"), Some(CONSOLE), "{delete:?}");
        let bearer = delete.header("authorization").unwrap().strip_prefix("Bearer ").unwrap();
        assert_eq!(jwt_claims(bearer)["aud"], CONSOLE);
    }

    // A disk almost full: `507 disk_full` for a push scope; pulls go on.
    let server = app.ready_node(&c.fleet, owner, "system", "server-1").await;
    let (_, write) = app.create_token(owner, ws, &["deployments:write"], None).await;
    let Auth::Bearer(write) = write else { panic!("a bearer token") };
    let auth = basic_auth("oxa", &write);
    let scope = |actions: &str| format!("service={CONSOLE}&scope=repository:{project_ref}/web:{actions}");
    let disk_high = |on: bool| {
        let db = app.owner_db.clone();
        let id = server.node_id.unwrap();
        async move {
            sqlx::query("UPDATE nodes SET disk_high = $2 WHERE id = $1").bind(id).bind(on).execute(&db).await.unwrap();
        }
    };
    disk_high(true).await;
    registry_token(app, Some(&auth), &scope("pull,push")).await.assert(StatusCode::INSUFFICIENT_STORAGE, "disk_full");
    let pull = registry_token(app, Some(&auth), &scope("pull")).await;
    pull.assert(StatusCode::OK, "");
    assert_eq!(jwt_claims(pull.body["token"].as_str().unwrap())["access"][0]["actions"], json!(["pull"]));
    disk_high(false).await;
    let push = registry_token(app, Some(&auth), &scope("pull,push")).await;
    push.assert(StatusCode::OK, "");
    assert_eq!(jwt_claims(push.body["token"].as_str().unwrap())["access"][0]["actions"], json!(["pull", "push"]));
}

/// Deploy settings (admins, humans only), approval before production
/// deployments, and image retention on the instance's registry.
#[tokio::test]
async fn deploy_settings_and_image_retention() {
    let _ = logs();
    let registry = common::web::FakeWeb::start().await;
    let host = registry.host.clone();
    let c = Cluster::start_with(|env| {
        env.insert("REGISTRY_HOST".to_owned(), host.clone());
        env.insert("OUTBOUND_ALLOW_HOSTS".to_owned(), host.clone());
        env.insert("IMAGE_RETENTION".to_owned(), "2".to_owned());
    })
    .await;
    let app = &c.app;
    let owner = &c.owner.auth;
    let ws = c.owner.workspace_id;
    let (project, prod) = app.create_project(owner, ws, "shop").await;
    let staging = app.create_environment(owner, project, "staging").await;
    let (_, other_prod) = app.create_project(owner, ws, "blog").await;
    let developer = app.add_member(owner, ws, "dev@example.com", "developer").await.auth;
    let viewer = app.add_member(owner, ws, "viewer@example.com", "viewer").await.auth;
    let admin = app.add_member(owner, ws, "admin@example.com", "admin").await.auth;
    let (_, token) =
        app.create_token(owner, ws, &["deployments:read", "deployments:write", "projects:write"], None).await;
    let settings = format!("/v1/projects/{project}/deploy-settings");

    let defaults = app.get(&settings, &viewer).await;
    defaults.assert(StatusCode::OK, "");
    assert_eq!(
        defaults.body,
        json!({
            "production_deploys": "auto", "preview_variables_from": null, "preview_ttl_days": 7, "preview_limit": 10,
            "sandboxes": "people",
        })
    );
    app.get(&settings, &token).await.assert(StatusCode::OK, "");
    let change = json!({ "production_deploys": "approval" });
    app.patch(&settings, &developer, change.clone()).await.assert(StatusCode::FORBIDDEN, "forbidden");
    app.patch(&settings, &token, change.clone()).await.assert(StatusCode::FORBIDDEN, "forbidden");
    for bad in [
        json!({ "production_deploys": "sometimes" }),
        json!({ "preview_ttl_days": 0 }),
        json!({ "preview_ttl_days": 91 }),
        json!({ "preview_variables_from": other_prod }),
        json!({ "preview_variables_from": "nope" }),
        json!({ "preview_variables_from": 7 }),
    ] {
        app.patch(&settings, &admin, bad).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    }
    let changed = app
        .patch(
            &settings,
            &admin,
            json!({ "production_deploys": "approval", "preview_ttl_days": 30, "preview_variables_from": staging }),
        )
        .await;
    changed.assert(StatusCode::OK, "");
    assert_eq!(changed.body["preview_variables_from"], staging.to_string());
    assert_eq!(changed.body["preview_ttl_days"], 30);
    // Absent keys stay; null clears.
    let cleared = app.patch(&settings, &admin, json!({ "preview_variables_from": null })).await;
    assert_eq!(cleared.body["preview_variables_from"], Value::Null);
    assert_eq!(cleared.body["production_deploys"], "approval");
    assert_eq!(app.patch(&settings, &admin, json!({})).await.body["preview_ttl_days"], 30);
    let audited = app.get(&format!("/v1/workspaces/{ws}/audit?action=deploy_settings&limit=100"), owner).await;
    assert_eq!(audited.body["data"].as_array().unwrap().len(), 2, "only real changes: {}", audited.text);

    // `approval`: every production deployment waits for an admin, also a
    // human's; other environments and rollbacks do not.
    let project_ref = c.project_ref(project).await;
    let web = |n: u8| format!("{host}/{project_ref}/web@sha256:{}", format!("{n:02x}").repeat(32));
    let first = c.released(staging, json!({ "web": web(1) }), Some(WEB_ONLY)).await;
    let r = c.deploy(owner, prod, json!({ "web": web(1) }), Some(WEB_ONLY)).await;
    r.assert(StatusCode::CREATED, "");
    let held = c.finish(uuid_at(&r.body, "/id")).await;
    assert_eq!(held["status"], "awaiting_approval", "{held}");
    app.post_empty(&format!("/v1/approvals/{}/approve", uuid_at(&held, "/approval_id")), &admin)
        .await
        .assert(StatusCode::OK, "");
    assert_eq!(c.finish(uuid_at(&held, "/id")).await["status"], "ready");
    let promoted = app.post_empty(&format!("/v1/deployments/{}/promote", uuid_at(&first, "/id")), owner).await;
    promoted.assert(StatusCode::CREATED, "");
    assert_eq!(c.finish(uuid_at(&promoted.body, "/id")).await["status"], "awaiting_approval");
    app.post_empty(&format!("/v1/deployments/{}/cancel", uuid_at(&promoted.body, "/id")), owner).await;
    app.patch(&settings, &admin, json!({ "production_deploys": "auto" })).await.assert(StatusCode::OK, "");
    let r = c.deploy(owner, prod, json!({ "web": web(2) }), Some(WEB_ONLY)).await;
    assert_eq!(c.finish(uuid_at(&r.body, "/id")).await["status"], "ready");

    // Retention (2 here): older ready deployments stop being rollback and
    // promote sources; their manifests are deleted unless a kept deployment
    // still names the image.
    let second = c.released(staging, json!({ "web": web(2) }), Some(WEB_ONLY)).await;
    let third = c.released(staging, json!({ "web": web(3) }), Some(WEB_ONLY)).await;
    c.released(staging, json!({ "web": web(4) }), Some(WEB_ONLY)).await;
    c.released(staging, json!({ "web": image("web", 9) }), Some(WEB_ONLY)).await;
    registry.on(|seen| {
        if seen.method == "DELETE" { common::web::Answer::empty(500) } else { common::web::Answer::empty(404) }
    });
    let ran = oxarium_backend::compute::retention::run(&app.state).await.unwrap();
    assert_eq!(ran, (3, 0), "staging #1, #2, #3 are past retention; the registry failed");
    registry.clear();
    registry.on(|seen| {
        if seen.method == "DELETE" { common::web::Answer::empty(202) } else { common::web::Answer::empty(404) }
    });
    let ran = oxarium_backend::compute::retention::run(&app.state).await.unwrap();
    assert_eq!(ran, (0, 1), "retried; web(1) and web(2) are still production's");
    let deletes = registry.requests();
    assert_eq!(deletes.len(), 1, "{deletes:?}");
    assert_eq!(deletes[0].path, format!("/v2/{project_ref}/web/manifests/sha256:{}", "03".repeat(32)));
    let bearer = deletes[0].header("authorization").unwrap().strip_prefix("Bearer ").unwrap().to_owned();
    assert_eq!(
        jwt_claims(&bearer)["access"],
        json!([{ "type": "repository", "name": format!("{project_ref}/web"), "actions": ["delete"] }])
    );
    assert_eq!(oxarium_backend::compute::retention::run(&app.state).await.unwrap(), (0, 0));
    for pruned in [&first, &second, &third] {
        let id = uuid_at(pruned, "/id");
        app.post(&format!("/v1/environments/{staging}/rollback"), owner, json!({ "deployment_id": id }))
            .await
            .assert(StatusCode::CONFLICT, "no_rollback_target");
        app.post_empty(&format!("/v1/deployments/{id}/promote"), owner)
            .await
            .assert(StatusCode::CONFLICT, "deployment_not_promotable");
    }
    // The default target is the newest deployment that is still kept.
    let back = app.post(&format!("/v1/environments/{staging}/rollback"), owner, json!({})).await;
    back.assert(StatusCode::CREATED, "");
    assert_eq!(c.finish(uuid_at(&back.body, "/id")).await["status"], "ready");
    assert_eq!(c.runtime(staging, "web").await["image"], web(4));
}

// ---------------------------------------------------------------------------

/// An ACME issuer double: the first call for a hostname hands out an
/// HTTP-01 challenge, the next one a self-signed certificate. Hostnames
/// starting with `caa.` are refused.
#[derive(Default)]
struct FakeIssuer {
    asked: Mutex<HashMap<String, u32>>,
    revoked: Mutex<Vec<String>>,
    /// The CA still knows every name from an order before: an order has no challenge.
    known: std::sync::atomic::AtomicBool,
}

impl oxarium_backend::compute::domains::Issuer for FakeIssuer {
    fn issue<'a>(
        &'a self,
        _: &'a oxarium_backend::state::AppState,
        hostname: &'a str,
    ) -> oxarium_backend::compute::domains::BoxFut<'a, oxarium_backend::compute::domains::Issued> {
        use oxarium_backend::compute::domains::{Challenge, Issued};
        Box::pin(async move {
            if hostname.starts_with("caa.") {
                return Issued::Failed("caa_forbids", "CAA record forbids issuance".into());
            }
            let mut asked = self.asked.lock().unwrap();
            let n = asked.entry(hostname.to_owned()).or_default();
            *n += 1;
            if *n % 2 == 1 {
                if self.known.load(std::sync::atomic::Ordering::Relaxed) {
                    return Issued::Pending(Vec::new());
                }
                return Issued::Pending(vec![Challenge {
                    hostname: hostname.to_owned(),
                    token: format!("tok-{hostname}-{n}"),
                    key_authorization: format!("tok-{hostname}-{n}.thumbprint"),
                }]);
            }
            let made = rcgen::generate_simple_self_signed(vec![hostname.to_owned()]).unwrap();
            Issued::Ready {
                chain_pem: made.cert.pem(),
                key_pem: made.signing_key.serialize_pem(),
                not_after: time::OffsetDateTime::now_utc() + time::Duration::days(90),
            }
        })
    }

    fn revoke<'a>(
        &'a self,
        _: &'a oxarium_backend::state::AppState,
        chain_pem: &'a str,
    ) -> oxarium_backend::compute::domains::BoxFut<'a, ()> {
        Box::pin(async move { self.revoked.lock().unwrap().push(chain_pem.to_owned()) })
    }
}

/// A name server that knows the console's name and no other.
struct Dns;

impl oxarium_backend::compute::domains::Resolver for Dns {
    fn lookup<'a>(
        &'a self,
        _: &'a oxarium_backend::state::AppState,
        name: &'a str,
        kind: &'static str,
    ) -> oxarium_backend::compute::domains::BoxFut<'a, Result<Vec<String>, String>> {
        let known = (name, kind) == ("console.example.test", "A");
        Box::pin(async move { if known { Ok(vec!["198.51.100.7".to_owned()]) } else { Err("SERVFAIL".to_owned()) } })
    }
}

/// A server that knows only a private address (192.0.2.10 stands for one): an apex domain points
/// where the console's name leads, or at the console's address.
#[tokio::test]
async fn behind_address_translation_an_apex_points_where_the_console_does() {
    use oxarium_backend::compute::domains::edge_addresses;

    for (console, leads_to) in [
        ("console.example.test", "198.51.100.7"),
        ("203.0.113.5", "203.0.113.5"),
        ("console.unknown.test", "192.0.2.10"),
    ] {
        let c = Cluster::start_with(|env| {
            env.insert("PUBLIC_DASHBOARD_URL".to_owned(), format!("https://{console}"));
            env.insert("CONSOLE_UPSTREAMS".to_owned(), "10.90.0.1:8080".to_owned());
        })
        .await;
        c.app.state.compute.domains.set_resolver(Arc::new(Dns));
        assert_eq!(edge_addresses(&c.app.state).await.unwrap(), [leads_to], "{console}");
    }
}

/// (name, type) → record values.
type DnsRecords = HashMap<(String, String), Vec<String>>;

/// Custom domains: ownership (TXT), DNS, certificate, routes; who may add
/// them; one environment per hostname on the instance.
#[tokio::test]
async fn custom_domains_verify_issue_and_route() {
    let _ = logs();
    // DNS over HTTPS, answered from this map: (name, type) → values.
    let dns = common::web::FakeWeb::start().await;
    let records: Arc<Mutex<DnsRecords>> = Arc::default();
    {
        let records = records.clone();
        dns.on(move |seen| {
            let key = (seen.param("name").unwrap_or_default(), seen.param("type").unwrap_or_default());
            let number = match key.1.as_str() {
                "A" => 1,
                "CNAME" => 5,
                "TXT" => 16,
                _ => 28,
            };
            let answers: Vec<Value> = records
                .lock()
                .unwrap()
                .get(&key)
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .map(|data| json!({ "name": key.0, "type": number, "TTL": 60, "data": data }))
                .collect();
            if seen.header("accept") != Some("application/dns-json") {
                return common::web::Answer::empty(400);
            }
            common::web::Answer::json(200, json!({ "Status": 0, "Answer": answers }))
        });
    }
    let set = |name: &str, kind: &str, values: &[&str]| {
        records
            .lock()
            .unwrap()
            .insert((name.to_owned(), kind.to_owned()), values.iter().map(|v| (*v).to_owned()).collect());
    };
    let dns_host = dns.host.clone();
    let c = Cluster::start_with(|env| {
        env.insert("DNS_RESOLVER_URL".to_owned(), format!("http://{dns_host}/dns-query"));
        env.insert("OUTBOUND_ALLOW_HOSTS".to_owned(), dns_host.clone());
    })
    .await;
    let app = &c.app;
    let issuer = Arc::new(FakeIssuer::default());
    app.state.compute.domains.set_issuer(issuer.clone());
    let owner = &c.owner.auth;
    let ws = c.owner.workspace_id;
    let (project, prod) = app.create_project(owner, ws, "shop").await;
    let staging = app.create_environment(owner, project, "staging").await;
    let project_ref = c.project_ref(project).await;
    c.released(prod, json!({ "web": image("web", 1), "jobs": image("jobs", 1) }), Some(WEB_API_JOBS)).await;
    c.released(staging, json!({ "web": image("web", 1) }), Some(WEB_ONLY)).await;
    let web = uuid_at(&c.runtime(prod, "web").await, "/service_id");
    let jobs = uuid_at(&c.runtime(prod, "jobs").await, "/service_id");
    let default_host = format!("web-{project_ref}.{APPS_DOMAIN}");
    let admin = app.add_member(owner, ws, "admin@example.com", "admin").await.auth;
    let developer = app.add_member(owner, ws, "dev@example.com", "developer").await.auth;
    let (_, token) = app.create_token(owner, ws, &["deployments:read", "deployments:write"], None).await;
    let domains = format!("/v1/environments/{prod}/domains");
    let advance = |id: Uuid| oxarium_backend::compute::domains::advance(&app.state, id);

    // The default hostname is listed and cannot be removed.
    let listed = app.get(&domains, &developer).await;
    listed.assert(StatusCode::OK, "");
    assert_eq!(listed.body["data"].as_array().unwrap().len(), 1);
    assert_eq!(listed.body["data"][0]["kind"], "default");
    assert_eq!(listed.body["data"][0]["hostname"], default_host);
    assert_eq!(listed.body["data"][0]["status"], "active");
    app.delete(&format!("/v1/domains/{}", uuid_at(&listed.body, "/data/0/id")), &admin)
        .await
        .assert(StatusCode::NOT_FOUND, "not_found");

    // Admins; on production humans only.
    let body = json!({ "hostname": "www.example.org", "service_id": web });
    app.post(&domains, &developer, body.clone()).await.assert(StatusCode::FORBIDDEN, "forbidden");
    app.post(&domains, &token, body.clone()).await.assert(StatusCode::FORBIDDEN, "forbidden");
    for bad in [
        json!({ "service_id": web }),
        json!({ "hostname": "www.example.org" }),
        json!({ "hostname": "WWW.example.org", "service_id": web }),
        json!({ "hostname": "*.example.org", "service_id": web }),
        json!({ "hostname": "localhost", "service_id": web }),
        json!({ "hostname": "203.0.113.7", "service_id": web }),
        json!({ "hostname": format!("mine.{APPS_DOMAIN}"), "service_id": web }),
        json!({ "hostname": APPS_DOMAIN, "service_id": web }),
        json!({ "hostname": "www.example.org", "service_id": jobs }),
        json!({ "hostname": "www.example.org", "service_id": Uuid::now_v7() }),
        json!({ "hostname": "www.example.org", "service_id": web, "redirect_to": "elsewhere.example.org" }),
    ] {
        app.post(&domains, &admin, bad.clone()).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    }
    let created = app.post(&domains, &admin, body.clone()).await;
    created.assert(StatusCode::CREATED, "");
    let id = uuid_at(&created.body, "/id");
    assert_eq!(created.body["status"], "pending_verification");
    assert_eq!(created.body["kind"], "custom");
    assert_eq!(created.body["certificate_expires_at"], Value::Null);
    let records_of = created.body["dns_records"].as_array().unwrap().clone();
    assert_eq!(records_of.len(), 2, "{}", created.text);
    assert_eq!(records_of[0]["type"], "TXT");
    assert_eq!(records_of[0]["name"], "_oxarium.www.example.org");
    assert_eq!(records_of[0]["purpose"], "ownership");
    let txt = records_of[0]["value"].as_str().unwrap().to_owned();
    assert!(txt.starts_with("oxarium-verify=") && txt.len() > 40, "{txt}");
    assert_eq!(
        records_of[1],
        json!({ "type": "CNAME", "name": "www.example.org", "value": default_host, "purpose": "routing", "found": false })
    );

    // One environment per hostname on the whole instance, whoever asks.
    app.post(&domains, &admin, body.clone()).await.assert(StatusCode::CONFLICT, "domain_taken");
    let elsewhere = {
        let r = app.post("/v1/workspaces", owner, json!({ "name": "Elsewhere" })).await;
        let (_, their_prod) = app.create_project(owner, r.id_at("/id"), "theirs").await;
        let stranger = app.add_member(owner, r.id_at("/id"), "stranger@example.com", "owner").await.auth;
        c.released(their_prod, json!({ "web": image("web", 1) }), Some(WEB_ONLY)).await;
        let their_web = uuid_at(&c.runtime(their_prod, "web").await, "/service_id");
        let taken = json!({ "hostname": "www.example.org", "service_id": their_web });
        app.post(&format!("/v1/environments/{their_prod}/domains"), &stranger, taken)
            .await
            .assert(StatusCode::CONFLICT, "domain_taken");
        // A service of another project is not found.
        let foreign = json!({ "hostname": "other.example.org", "service_id": web });
        app.post(&format!("/v1/environments/{their_prod}/domains"), &stranger, foreign)
            .await
            .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
        stranger
    };
    app.get(&format!("/v1/domains/{id}"), &elsewhere).await.assert(StatusCode::NOT_FOUND, "not_found");
    app.post_empty(&format!("/v1/domains/{id}/verify"), &elsewhere).await.assert(StatusCode::NOT_FOUND, "not_found");
    app.delete(&format!("/v1/domains/{id}"), &elsewhere).await.assert(StatusCode::NOT_FOUND, "not_found");

    // Ownership first: without the TXT record nothing moves, also when the
    // name already points here.
    set("www.example.org", "CNAME", &[&format!("{default_host}.")]);
    app.post_empty(&format!("/v1/domains/{id}/verify"), &developer).await.assert(StatusCode::FORBIDDEN, "forbidden");
    let checked = app.post_empty(&format!("/v1/domains/{id}/verify"), &admin).await;
    checked.assert(StatusCode::OK, "");
    assert_eq!(checked.body["status"], "pending_verification");
    assert!(checked.body["checked_at"].is_string());
    let again = app.post_empty(&format!("/v1/domains/{id}/verify"), &admin).await;
    again.assert(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    assert!(again.headers.contains_key("retry-after"));
    set("_oxarium.www.example.org", "TXT", &["\"oxarium-verify=someone-elses-token\""]);
    assert_eq!(advance(id).await.unwrap().unwrap().status, "pending_verification");
    // The right token, but the name points elsewhere.
    set("_oxarium.www.example.org", "TXT", &["\"v=spf1 -all\"", &format!("\"{txt}\"")]);
    set("www.example.org", "CNAME", &["somewhere-else.example.net."]);
    let d = advance(id).await.unwrap().unwrap();
    assert_eq!((d.status.as_str(), d.txt_found, d.routing_found), ("pending_dns", true, false));
    assert!(
        c.router.snapshot().await.0["hosts"].as_array().unwrap().iter().all(|h| h["hostname"] != "www.example.org")
    );
    // Now it points at the service: the certificate is asked for; the
    // routers get the HTTP-01 challenge, then the certificate.
    set("www.example.org", "CNAME", &[&format!("{default_host}.")]);
    let d = advance(id).await.unwrap().unwrap();
    assert_eq!(d.status, "issuing");
    let snapshot = c.router.snapshot().await.0;
    assert_eq!(
        snapshot["acme_challenges"],
        json!([{ "hostname": "www.example.org", "token": "tok-www.example.org-1",
                 "key_authorization": "tok-www.example.org-1.thumbprint" }])
    );
    let runtime: Uuid =
        sqlx::query_scalar("SELECT id FROM service_runtimes WHERE environment_id = $1 AND service_id = $2")
            .bind(prod)
            .bind(web)
            .fetch_one(&app.owner_db)
            .await
            .unwrap();
    let host =
        snapshot["hosts"].as_array().unwrap().iter().find(|h| h["hostname"] == "www.example.org").unwrap().clone();
    assert_eq!(
        host,
        json!({ "hostname": "www.example.org", "service_id": runtime, "certificate_id": null, "redirect_to": null })
    );
    let d = advance(id).await.unwrap().unwrap();
    assert_eq!(d.status, "active");
    let snapshot = c.router.snapshot().await.0;
    assert_eq!(snapshot["acme_challenges"], json!([]));
    let host =
        snapshot["hosts"].as_array().unwrap().iter().find(|h| h["hostname"] == "www.example.org").unwrap().clone();
    let certificate = snapshot["certificates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|cert| cert["id"] == host["certificate_id"])
        .expect("the domain's certificate")
        .clone();
    assert_eq!(certificate["names"], json!(["www.example.org"]));
    assert!(certificate["key_pem"].as_str().unwrap().contains("PRIVATE KEY"));
    let (sealed,): (Vec<u8>,) = sqlx::query_as("SELECT key_sealed FROM certificates WHERE origin = 'acme'")
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    assert!(!String::from_utf8_lossy(&sealed).contains("PRIVATE KEY"));
    let shown = app.get(&format!("/v1/domains/{id}"), &developer).await;
    shown.assert(StatusCode::OK, "");
    assert_eq!(shown.body["status"], "active");
    assert!(shown.body["certificate_expires_at"].is_string());
    assert!(shown.body["dns_records"].as_array().unwrap().iter().all(|r| r["found"] == true));
    assert!(!shown.text.contains("PRIVATE KEY"));

    // An apex points at the edge addresses, and may redirect to another
    // hostname of the same service.
    let apex = app
        .post(
            &domains,
            &admin,
            json!({ "hostname": "example.org", "service_id": web, "redirect_to": "www.example.org" }),
        )
        .await;
    apex.assert(StatusCode::CREATED, "");
    let apex_id = uuid_at(&apex.body, "/id");
    let routing: Vec<Value> =
        apex.body["dns_records"].as_array().unwrap().iter().filter(|r| r["purpose"] == "routing").cloned().collect();
    assert_eq!(
        routing,
        [json!({ "type": "A", "name": "example.org", "value": "192.0.2.10", "purpose": "routing", "found": false })]
    );
    set("_oxarium.example.org", "TXT", &[&format!("\"{}\"", apex.body["dns_records"][0]["value"].as_str().unwrap())]);
    set("example.org", "A", &["192.0.2.10", "198.51.100.9"]);
    assert_eq!(advance(apex_id).await.unwrap().unwrap().status, "pending_dns", "one address points elsewhere");
    set("example.org", "A", &["192.0.2.10"]);
    assert_eq!(advance(apex_id).await.unwrap().unwrap().status, "issuing");
    assert_eq!(advance(apex_id).await.unwrap().unwrap().status, "active");
    let snapshot = c.router.snapshot().await.0;
    let host = snapshot["hosts"].as_array().unwrap().iter().find(|h| h["hostname"] == "example.org").unwrap().clone();
    assert_eq!(host["redirect_to"], "www.example.org");
    assert!(host["certificate_id"].is_string());

    // What the CA refuses fails with its reason; 72 hours without the
    // records fail too. A failed domain is checked again on request.
    let refused = app.post(&domains, &admin, json!({ "hostname": "caa.example.org", "service_id": web })).await;
    let refused_id = uuid_at(&refused.body, "/id");
    set("_oxarium.caa.example.org", "TXT", &[refused.body["dns_records"][0]["value"].as_str().unwrap()]);
    set("caa.example.org", "CNAME", &[&default_host]);
    let d = advance(refused_id).await.unwrap().unwrap();
    assert_eq!((d.status.as_str(), d.status_message.as_deref()), ("failed", Some("caa_forbids")));
    // One account serves every tenant: after the CA's failure `/verify` starts again at most hourly.
    let again = app.post_empty(&format!("/v1/domains/{refused_id}/verify"), &admin).await;
    again.assert(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    assert!(again.headers.contains_key("retry-after"));

    // `/verify` checks DNS only: the certificate step (a call to the CA) is the sweep's.
    let queued = app.post(&domains, &admin, json!({ "hostname": "queued.example.org", "service_id": web })).await;
    let queued_id = uuid_at(&queued.body, "/id");
    set("_oxarium.queued.example.org", "TXT", &[queued.body["dns_records"][0]["value"].as_str().unwrap()]);
    set("queued.example.org", "CNAME", &[&default_host]);
    let checked = app.post_empty(&format!("/v1/domains/{queued_id}/verify"), &admin).await;
    checked.assert(StatusCode::OK, "");
    assert_eq!(checked.body["status"], "issuing");
    assert!(!issuer.asked.lock().unwrap().contains_key("queued.example.org"), "the CA is not called inline");
    let due_now: bool = sqlx::query_scalar("SELECT next_check_at <= now() FROM domains WHERE id = $1")
        .bind(queued_id)
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    assert!(due_now, "the sweep takes it within the minute");
    // Removing it drops an order under way, sealed key and all.
    sqlx::query(
        "INSERT INTO acme_orders (hostname, directory_url, order_url, finalize_url, challenges, key_key_id, key_sealed) \
         VALUES ('queued.example.org', 'https://ca.example/dir', 'o', 'f', '[]', 'k1', '\\x00')",
    )
    .execute(&app.owner_db)
    .await
    .unwrap();
    app.delete(&format!("/v1/domains/{queued_id}"), &admin).await.assert(StatusCode::NO_CONTENT, "");
    let orders: i64 = sqlx::query_scalar("SELECT count(*) FROM acme_orders").fetch_one(&app.owner_db).await.unwrap();
    assert_eq!(orders, 0);
    let late = app.post(&domains, &admin, json!({ "hostname": "late.example.org", "service_id": web })).await;
    let late_id = uuid_at(&late.body, "/id");
    sqlx::query("UPDATE domains SET created_at = created_at - interval '73 hours' WHERE id = $1")
        .bind(late_id)
        .execute(&app.owner_db)
        .await
        .unwrap();
    let d = advance(late_id).await.unwrap().unwrap();
    assert_eq!((d.status.as_str(), d.status_message.as_deref()), ("failed", Some("verification_timeout")));
    let due: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM domains WHERE next_check_at IS NOT NULL")
        .fetch_all(&app.owner_db)
        .await
        .unwrap();
    assert!(!due.contains(&late_id) && !due.contains(&refused_id), "failed domains are not checked on their own");

    // Previews: also tokens of admins with `deployments:write`.
    let staging_web = uuid_at(&c.runtime(staging, "web").await, "/service_id");
    let preview_domains = format!("/v1/environments/{staging}/domains");
    let preview_body = json!({ "hostname": "staging.example.org", "service_id": staging_web });
    app.post(&preview_domains, &developer, preview_body.clone()).await.assert(StatusCode::FORBIDDEN, "forbidden");
    let (_, read_token) = app.create_token(owner, ws, &["deployments:read"], None).await;
    app.post(&preview_domains, &read_token, preview_body.clone()).await.assert(StatusCode::FORBIDDEN, "forbidden");
    let made = app.post(&preview_domains, &token, preview_body).await;
    made.assert(StatusCode::CREATED, "");
    app.delete(&format!("/v1/domains/{}", uuid_at(&made.body, "/id")), &token).await.assert(StatusCode::NO_CONTENT, "");

    // Removing a domain deletes and revokes its certificate and frees the name.
    app.delete(&format!("/v1/domains/{id}"), &developer).await.assert(StatusCode::FORBIDDEN, "forbidden");
    app.delete(&format!("/v1/domains/{id}"), &token).await.assert(StatusCode::FORBIDDEN, "forbidden");
    app.delete(&format!("/v1/domains/{id}"), &admin).await.assert(StatusCode::NO_CONTENT, "");
    app.get(&format!("/v1/domains/{id}"), &admin).await.assert(StatusCode::NOT_FOUND, "not_found");
    assert_eq!(issuer.revoked.lock().unwrap().len(), 1);
    let snapshot = c.router.snapshot().await.0;
    assert!(snapshot["hosts"].as_array().unwrap().iter().all(|h| h["hostname"] != "www.example.org"));
    assert_eq!(
        snapshot["certificates"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|cert| cert["names"][0] == "www.example.org")
            .count(),
        0
    );
    app.post(&domains, &admin, body).await.assert(StatusCode::CREATED, "");
    let audited = app.get(&format!("/v1/workspaces/{ws}/audit?action=domain&limit=100"), owner).await;
    let actions: Vec<&str> =
        audited.body["data"].as_array().unwrap().iter().map(|e| e["action"].as_str().unwrap()).collect();
    for action in ["domain.added", "domain.removed", "domain.certificate_issued"] {
        assert!(actions.contains(&action), "{action}: {actions:?}");
    }
    assert!(!audited.text.contains("oxarium-verify="), "the ownership token is not audited");
}

// ---------------------------------------------------------------------------

fn log_chunk(lines: &[(&str, &str, &str)]) -> Vec<u8> {
    let mut text = Vec::new();
    for (ts, stream, line) in lines {
        serde_json::to_writer(&mut text, &json!({ "ts": ts, "stream": stream, "line": line })).unwrap();
        text.push(b'\n');
    }
    ruzstd::encoding::compress_to_vec(text.as_slice(), ruzstd::encoding::CompressionLevel::Fastest)
}

fn stamp(at: time::OffsetDateTime) -> String {
    at.format(&time::format_description::well_known::Rfc3339).unwrap()
}

/// Logs: a node uploads chunks through presigned URLs, confirmed chunks are
/// searched within the caller's rights, live lines reach subscribers, and
/// retention deletes objects and index rows.
#[tokio::test]
async fn logs_are_stored_searched_tailed_and_pruned() {
    let _ = logs();
    let s3 = common::s3::FakeS3::start().await;
    let endpoint = s3.endpoint.clone();
    let c = Cluster::start_with(|env| {
        for (k, v) in [
            ("BACKUP_S3_ENDPOINT", endpoint),
            ("BACKUP_S3_BUCKET", common::s3::BUCKET.to_owned()),
            ("BACKUP_S3_ACCESS_KEY_ID", "test-access-key".to_owned()),
            ("BACKUP_S3_SECRET_ACCESS_KEY", "test-secret-key-0123456789".to_owned()),
        ] {
            env.insert(k.to_owned(), v);
        }
    })
    .await;
    let app = &c.app;
    let owner = &c.owner.auth;
    let ws = c.owner.workspace_id;
    let (project, prod) = app.create_project(owner, ws, "shop").await;
    let deployment = uuid_at(&c.released(prod, json!({ "web": image("web", 1) }), Some(WEB_ONLY)).await, "/id");
    let runtime = c.runtime(prod, "web").await;
    let (web, instance) = (uuid_at(&runtime, "/service_id"), uuid_at(&runtime, "/instances/0/id"));
    let developer = app.add_member(owner, ws, "dev@example.com", "developer").await.auth;
    let viewer = app.add_member(owner, ws, "viewer@example.com", "viewer").await.auth;
    let (_, logs_token) = app.create_token(owner, ws, &["logs:read"], None).await;
    let (_, deploy_token) = app.create_token(owner, ws, &["deployments:read", "deployments:write"], None).await;
    let search = format!("/v1/environments/{prod}/logs");
    let now = time::OffsetDateTime::now_utc();
    let at = |seconds_ago: i64| stamp(now - time::Duration::seconds(seconds_ago));

    // A node gets an upload URL only for instances it runs.
    let upload = |instance_id: Uuid, lines: Vec<(String, &'static str, &'static str)>| {
        let (node, s3) = (&c.node, &s3);
        async move {
            let refs: Vec<(&str, &str, &str)> = lines.iter().map(|(ts, s, l)| (ts.as_str(), *s, *l)).collect();
            let packed = log_chunk(&refs);
            let asked = node
                .call(
                    "POST",
                    "/agent/v1/logs/chunks",
                    Some(&json!({
                        "instance_id": instance_id, "first_ts": lines[0].0, "last_ts": lines[lines.len() - 1].0,
                        "lines": lines.len(), "bytes": packed.len(), "dropped_lines": 0
                    })),
                )
                .await;
            asked.assert(200, "");
            let url: url::Url = asked.body["upload_url"].as_str().unwrap().parse().unwrap();
            assert!(url.query().unwrap().contains("X-Amz-Signature="), "{url}");
            assert!(url.query().unwrap().contains("content-length"), "the length is signed: {url}");
            // The agent's PUT, straight into the store.
            let key = url.path().trim_start_matches(&format!("/{}/", common::s3::BUCKET)).to_owned();
            s3.bodies.lock().unwrap().insert(key.clone(), packed);
            s3.put(&key);
            (asked.body["chunk_id"].as_str().unwrap().to_owned(), key)
        }
    };
    c.node
        .call(
            "POST",
            "/agent/v1/logs/chunks",
            Some(
                &json!({ "instance_id": Uuid::now_v7(), "first_ts": at(5), "last_ts": at(4), "lines": 1, "bytes": 10 }),
            ),
        )
        .await
        .assert(404, "not_found");
    for bad in [
        json!({ "instance_id": "x", "first_ts": at(5), "last_ts": at(4), "lines": 1, "bytes": 10 }),
        json!({ "instance_id": instance, "first_ts": at(4), "last_ts": at(5), "lines": 1, "bytes": 10 }),
        json!({ "instance_id": instance, "first_ts": at(5), "last_ts": at(-3600), "lines": 1, "bytes": 10 }),
        json!({ "instance_id": instance, "first_ts": at(5), "last_ts": at(4), "lines": 1, "bytes": 0 }),
    ] {
        c.node.call("POST", "/agent/v1/logs/chunks", Some(&bad)).await.assert(422, "validation_failed");
    }
    c.node
        .call(
            "POST",
            "/agent/v1/logs/chunks",
            Some(
                &json!({ "instance_id": instance, "first_ts": at(5), "last_ts": at(4), "lines": 1, "bytes": 64 << 20 }),
            ),
        )
        .await
        .assert(413, "payload_too_large");

    let (first, first_key) = upload(
        instance,
        vec![
            (at(300), "stdout", "listening on :3000"),
            (at(240), "stdout", "GET / 200"),
            (at(180), "stderr", "Error: upstream timed out"),
        ],
    )
    .await;
    let (second, _) = upload(
        instance,
        vec![
            (at(120), "stdout", "GET /cart 200"),
            (at(60), "stderr", "ERROR payment declined"),
            (at(30), "system", "slept"),
        ],
    )
    .await;
    assert!(first_key.starts_with(&format!("logs/{prod}/{web}/")), "{first_key}");

    // Unconfirmed chunks are not read; the report confirms them. Another
    // node cannot confirm them.
    let empty = app.get(&search, &developer).await;
    empty.assert(StatusCode::OK, "");
    assert_eq!(empty.body, json!({ "data": [], "next_cursor": null, "complete": true }));
    let desired = c.node.desired(0, 0).await.body;
    let running: Vec<Value> = instances(&desired)
        .iter()
        .map(|i| json!({ "id": i["id"], "generation": i["generation"], "state": "running", "restarts": 0, "healthy": true, "started_at": "2026-01-01T00:00:00Z" }))
        .collect();
    let mut report =
        common::agent::SimAgent::report_body(desired["generation"].as_i64().unwrap(), json!(running), json!([]));
    report["log_chunks"] = json!([first, second, "not-a-chunk"]);
    c.node.call("POST", "/agent/v1/report", Some(&report)).await.assert(200, "");

    // Who may read: developers and `logs:read` tokens.
    app.get(&search, &viewer).await.assert(StatusCode::FORBIDDEN, "forbidden");
    app.get(&search, &deploy_token).await.assert(StatusCode::FORBIDDEN, "forbidden");
    let outsider = {
        let r = app.post("/v1/workspaces", owner, json!({ "name": "Elsewhere" })).await;
        app.add_member(owner, r.id_at("/id"), "stranger@example.com", "owner").await.auth
    };
    app.get(&search, &outsider).await.assert(StatusCode::NOT_FOUND, "not_found");
    app.get(&format!("/v1/deployments/{deployment}/logs"), &outsider).await.assert(StatusCode::NOT_FOUND, "not_found");
    app.get(&format!("{search}/stream"), &viewer).await.assert(StatusCode::FORBIDDEN, "forbidden");

    // Newest first by default, with what each line belongs to.
    let all = app.get(&search, &logs_token).await;
    all.assert(StatusCode::OK, "");
    let texts = |r: &common::Resp| -> Vec<String> {
        r.body["data"].as_array().unwrap().iter().map(|l| l["line"].as_str().unwrap().to_owned()).collect()
    };
    assert_eq!(
        texts(&all),
        [
            "slept",
            "ERROR payment declined",
            "GET /cart 200",
            "Error: upstream timed out",
            "GET / 200",
            "listening on :3000"
        ]
    );
    assert_eq!((all.body["complete"].clone(), all.body["next_cursor"].clone()), (json!(true), Value::Null));
    let line = &all.body["data"][1];
    assert_eq!(line["stream"], "stderr");
    assert_eq!(line["service_id"], json!(web));
    assert_eq!(line["service_name"], "web");
    assert_eq!(line["instance_id"], json!(instance));
    assert_eq!(line["deployment_id"], json!(deployment));
    assert_eq!(line["ts"], at(60));

    // Paging in both directions across chunks.
    let mut seen = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..10 {
        let path = match &cursor {
            Some(c) => format!("{search}?limit=2&cursor={c}"),
            None => format!("{search}?limit=2"),
        };
        let page = app.get(&path, &developer).await;
        page.assert(StatusCode::OK, "");
        assert!(page.body["data"].as_array().unwrap().len() <= 2);
        seen.extend(texts(&page));
        cursor = page.body["next_cursor"].as_str().map(str::to_owned);
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(seen, texts(&all));
    let forward = app.get(&format!("{search}?direction=forward&limit=4"), &developer).await;
    assert_eq!(texts(&forward), ["listening on :3000", "GET / 200", "Error: upstream timed out", "GET /cart 200"]);
    let rest = app
        .get(
            &format!("{search}?direction=forward&limit=4&cursor={}", forward.body["next_cursor"].as_str().unwrap()),
            &developer,
        )
        .await;
    assert_eq!(texts(&rest), ["ERROR payment declined", "slept"]);

    // Filters.
    let errors = app.get(&format!("{search}?q=error"), &developer).await;
    assert_eq!(texts(&errors), ["ERROR payment declined", "Error: upstream timed out"]);
    assert_eq!(texts(&app.get(&format!("{search}?stream=system"), &developer).await), ["slept"]);
    let window = format!("{search}?since={}&until={}", at(250).replace('+', "%2B"), at(100).replace('+', "%2B"));
    assert_eq!(texts(&app.get(&window, &developer).await), ["GET /cart 200", "Error: upstream timed out", "GET / 200"]);
    assert_eq!(
        texts(
            &app.get(
                &format!("{search}?service_id={web}&instance_id={instance}&deployment_id={deployment}&limit=1"),
                &developer
            )
            .await
        ),
        ["slept"]
    );
    assert!(texts(&app.get(&format!("{search}?service_id={}", Uuid::now_v7()), &developer).await).is_empty());
    for bad in [
        "limit=0",
        "limit=1001",
        "stream=nope",
        "direction=up",
        "cursor=zzz",
        "since=yesterday",
        "service_id=x",
        &format!("q={}", "x".repeat(201)),
        &format!("since={}&until={}", at(10).replace('+', "%2B"), at(20).replace('+', "%2B")),
    ] {
        app.get(&format!("{search}?{bad}"), &developer)
            .await
            .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    }

    // Live tail: a subscriber puts the instance into its node's desired
    // state; the lines the agent posts reach it. Four streams per account.
    assert!(c.node.desired(0, 0).await.body.get("log_tails").is_none());
    let account = Uuid::now_v7();
    let mut subscription = oxarium_backend::compute::logs::subscribe(&app.state, prod, account).unwrap();
    let tails = c.node.desired(0, 0).await.body["log_tails"].clone();
    assert_eq!(tails.as_array().unwrap().len(), 1, "{tails}");
    assert_eq!(tails[0]["instance_id"], json!(instance));
    assert!(tails[0]["until"].as_str().unwrap() > stamp(now).as_str());
    c.node
        .call(
            "POST",
            "/agent/v1/logs/tail",
            Some(&json!({ "instance_id": instance, "ts": at(0), "stream": "stdout", "line": "live!" })),
        )
        .await
        .assert(204, "");
    c.node
        .call(
            "POST",
            "/agent/v1/logs/tail",
            Some(&json!({ "instance_id": Uuid::now_v7(), "ts": at(0), "stream": "stdout", "line": "not mine" })),
        )
        .await
        .assert(204, "");
    let live = subscription.rx.try_recv().unwrap();
    assert_eq!((live.line.as_str(), live.instance_id, live.service_id), ("live!", instance, Some(web)));
    assert!(subscription.rx.try_recv().is_err(), "lines of unknown instances are dropped");
    let more: Vec<_> =
        (0..3).map(|_| oxarium_backend::compute::logs::subscribe(&app.state, prod, account).unwrap()).collect();
    assert!(oxarium_backend::compute::logs::subscribe(&app.state, prod, account).is_err());
    drop((subscription, more));
    assert!(c.node.desired(0, 0).await.body.get("log_tails").is_none(), "no subscriber, no tail");
    // Through the API the limit answers 429.
    let me: Uuid = sqlx::query_scalar("SELECT id FROM accounts WHERE email = 'dev@example.com'")
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    let held: Vec<_> =
        (0..4).map(|_| oxarium_backend::compute::logs::subscribe(&app.state, prod, me).unwrap()).collect();
    app.get(&format!("{search}/stream"), &developer).await.assert(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    drop(held);

    // A deployment's own output is read through the deployment; runtime
    // lines are not part of it.
    oxarium_backend::compute::logs::write(
        &app.state,
        prod,
        deployment,
        "migration",
        &["applied 0001_init.sql".to_owned(), "1 of 1 applied".to_owned()],
    )
    .await
    .unwrap();
    let own = app.get(&format!("/v1/deployments/{deployment}/logs"), &logs_token).await;
    own.assert(StatusCode::OK, "");
    assert_eq!(texts(&own), ["applied 0001_init.sql", "1 of 1 applied"]);
    assert_eq!(own.body["data"][0]["stream"], "system");
    // From its end, although both lines are of the same moment.
    let from_its_end = format!("/v1/deployments/{deployment}/logs?direction=backward");
    assert_eq!(texts(&app.get(&from_its_end, &logs_token).await), ["1 of 1 applied", "applied 0001_init.sql"]);
    app.get(&format!("/v1/deployments/{deployment}/logs"), &viewer).await.assert(StatusCode::FORBIDDEN, "forbidden");
    assert_eq!(texts(&app.get(&search, &developer).await).len(), 6);

    // Of one that ended without serving, what its services have printed is part of it: there stands why.
    let served = "UPDATE deployments SET switched_at = CASE WHEN $2 THEN finished_at END WHERE id = $1";
    sqlx::query(served).bind(deployment).bind(false).execute(&app.owner_db).await.unwrap();
    let whole = app.get(&format!("/v1/deployments/{deployment}/logs"), &logs_token).await;
    assert_eq!(texts(&whole)[4..], ["ERROR payment declined", "slept", "applied 0001_init.sql", "1 of 1 applied"]);
    let line = &whole.body["data"][4];
    assert_eq!((line["stream"].clone(), line["service_name"].clone()), (json!("stderr"), json!("web")));
    assert_eq!(
        texts(&app.get(&from_its_end, &logs_token).await)[..3],
        ["1 of 1 applied", "applied 0001_init.sql", "slept"]
    );
    app.get(&format!("/v1/deployments/{deployment}/logs"), &viewer).await.assert(StatusCode::FORBIDDEN, "forbidden");
    sqlx::query(served).bind(deployment).bind(true).execute(&app.owner_db).await.unwrap();
    assert_eq!(texts(&app.get(&from_its_end, &logs_token).await).len(), 2);

    // Retention: runtime chunks past it lose their object and their row;
    // the deployment's output stays while the deployment exists.
    assert_eq!(oxarium_backend::compute::logs::prune(&app.state).await.unwrap(), 0);
    sqlx::query("UPDATE log_chunks SET first_ts = first_ts - interval '8 days', last_ts = last_ts - interval '8 days' WHERE id = $1")
        .bind(first.parse::<Uuid>().unwrap())
        .execute(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(oxarium_backend::compute::logs::prune(&app.state).await.unwrap(), 1);
    assert!(!s3.keys().contains(&first_key));
    assert_eq!(s3.keys().len(), 2);
    assert_eq!(texts(&app.get(&search, &developer).await), ["slept", "ERROR payment declined", "GET /cart 200"]);

    // A page ends at 2 MiB of lines as they go out, however few those are, and the next one goes on after them.
    let long = |n: i64, letter: &str| {
        let line: &'static str = format!("{n:03}{}", letter.repeat(16_381)).leak();
        (stamp(now + time::Duration::milliseconds(n - 20_000)), "stdout", line)
    };
    let (third, _) = upload(instance, (0..200).map(|n| long(n, "a")).collect()).await;
    let (fourth, _) = upload(instance, (200..230).map(|n| long(n, "\u{1}")).collect()).await;
    report["log_chunks"] = json!([third, fourth]);
    c.node.call("POST", "/agent/v1/report", Some(&report)).await.assert(200, "");
    for direction in ["forward", "backward"] {
        let first = format!("{search}?direction={direction}&limit=1000&since={}", at(20).replace('+', "%2B"));
        let (mut path, mut seen) = (first.clone(), Vec::new());
        for _ in 0..10 {
            let page = app.get(&path, &developer).await;
            page.assert(StatusCode::OK, "");
            assert!(page.text.len() < (2 << 20) + 1024, "{} bytes", page.text.len());
            assert_eq!(page.body["complete"], true);
            seen.extend(texts(&page).iter().map(|line| line[..3].parse::<i64>().unwrap()));
            let Some(cursor) = page.body["next_cursor"].as_str() else { break };
            path = format!("{first}&cursor={cursor}");
        }
        if direction == "backward" {
            seen.reverse();
        }
        assert_eq!(seen, (0..230).collect::<Vec<_>>(), "{direction}: each line once");
    }
    // It is counted with the other large answers. Where they leave no room for it, it is asked for again.
    let others = app.state.answers.begin(Some(Uuid::now_v7()));
    assert!(others.grow(BYTES_MAX));
    let refused = app.get(&search, &developer).await;
    refused.assert(StatusCode::SERVICE_UNAVAILABLE, "overloaded");
    assert!(refused.headers.contains_key("retry-after"));
    drop(others);
    app.get(&search, &developer).await.assert(StatusCode::OK, "");
    assert_eq!(app.state.answers.held(), 0);

    // Nothing of the lines is audited; opening a tail would be.
    let audited = app.get(&format!("/v1/workspaces/{ws}/audit?limit=100"), owner).await;
    assert!(!audited.text.contains("payment declined") && !audited.text.contains("live!"));
    let _ = project;
}

// ---------------------------------------------------------------------------

/// The object key of a presigned URL of the fake store.
fn s3_key(url: &str) -> String {
    let url: url::Url = url.parse().unwrap();
    assert!(url.query().unwrap().contains("X-Amz-Signature="), "{url}");
    url.path().trim_start_matches(&format!("/{}/", common::s3::BUCKET)).to_owned()
}

/// Build output: the builder's chunks of a `build` instance are stored with
/// the deployment and read through its logs, also after the instance is
/// gone; only the node that runs the build may send them.
#[tokio::test]
async fn build_output_is_stored_with_the_deployment() {
    let _ = logs();
    let s3 = common::s3::FakeS3::start().await;
    let endpoint = s3.endpoint.clone();
    let c = Cluster::start_with(|env| {
        for (k, v) in [
            ("BACKUP_S3_ENDPOINT", endpoint),
            ("BACKUP_S3_BUCKET", common::s3::BUCKET.to_owned()),
            ("BACKUP_S3_ACCESS_KEY_ID", "test-access-key".to_owned()),
            ("BACKUP_S3_SECRET_ACCESS_KEY", "test-secret-key-0123456789".to_owned()),
            ("REGISTRY_HOST", REGISTRY_HOST.to_owned()),
            ("BUILDER_IMAGE", "registry.example/oxarium-builder:1".to_owned()),
        ] {
            env.insert(k.to_owned(), v);
        }
    })
    .await;
    let app = &c.app;
    let owner = &c.owner.auth;
    let ws = c.owner.workspace_id;
    let (_project, prod) = app.create_project(owner, ws, "shop").await;
    let developer = app.add_member(owner, ws, "dev@example.com", "developer").await.auth;
    let viewer = app.add_member(owner, ws, "viewer@example.com", "viewer").await.auth;
    let outsider = {
        let r = app.post("/v1/workspaces", owner, json!({ "name": "Elsewhere" })).await;
        app.add_member(owner, r.id_at("/id"), "stranger@example.com", "owner").await.auth
    };
    let builder = app.ready_node(&c.fleet, owner, "builder", "builder-1").await;
    let builds = || oxarium_backend::compute::builds::run(&app.state);
    let now = time::OffsetDateTime::now_utc();
    let at = |seconds_ago: i64| stamp(now - time::Duration::seconds(seconds_ago));

    // A build that runs on the builder node.
    let sha = "c0".repeat(32);
    let created = app
        .post(
            &format!("/v1/environments/{prod}/deployments"),
            &developer,
            json!({ "source": { "type": "upload", "sha256": sha, "size_bytes": 1000 } }),
        )
        .await;
    created.assert(StatusCode::CREATED, "");
    let id = uuid_at(&created.body, "/id");
    let source_key = s3_key(created.body["upload"]["url"].as_str().unwrap());
    s3.bodies.lock().unwrap().insert(source_key.clone(), vec![7u8; 1000]);
    s3.put(&source_key);
    app.post_empty(&format!("/v1/deployments/{id}/start"), &developer).await.assert(StatusCode::OK, "");
    builds().await;
    c.settle().await;
    assert_eq!(c.deployment(id).await["status"], "building");
    let desired = builder.desired(0, 0).await.body;
    let build = instances(&desired).into_iter().find(|i| i["kind"] == "build").expect("a build instance");
    let instance = uuid_at(&build, "/id");

    async fn ask_at(
        node: &SimAgent,
        instance_id: Uuid,
        span: (String, String),
        bytes: usize,
    ) -> common::agent::AgentResp {
        let body = json!({
            "instance_id": instance_id, "first_ts": span.0, "last_ts": span.1, "lines": 2, "bytes": bytes,
            "dropped_lines": 0
        });
        node.call("POST", "/agent/v1/logs/chunks", Some(&body)).await
    }
    let ask = |node, instance_id, bytes| ask_at(node, instance_id, (at(50), at(20)), bytes);
    let store = |asked: &common::agent::AgentResp, packed: Vec<u8>| {
        let key = s3_key(asked.body["upload_url"].as_str().unwrap());
        s3.bodies.lock().unwrap().insert(key.clone(), packed);
        s3.put(&key);
        key
    };
    // What the builder reports: its build instance (while it has one) and
    // the chunks it uploaded.
    let report = |instances: Value, chunks: Value| {
        let builder = &builder;
        async move {
            let desired = builder.desired(0, 0).await.body;
            let mut body =
                common::agent::SimAgent::report_body(desired["generation"].as_i64().unwrap(), instances, json!([]));
            body["log_chunks"] = chunks;
            builder.call("POST", "/agent/v1/report", Some(&body)).await.assert(200, "");
        }
    };
    let logs_of = format!("/v1/deployments/{id}/logs");
    let texts = |r: &common::Resp| -> Vec<String> {
        r.body["data"].as_array().unwrap().iter().map(|l| l["line"].as_str().unwrap().to_owned()).collect()
    };

    // Only the node the build is placed on gets an upload URL for it.
    for other in [&c.node, &c.edge] {
        ask(other, instance, 100).await.assert(404, "not_found");
    }
    let first = log_chunk(&[(&at(50), "stdout", "#1 resolve image config"), (&at(40), "stderr", "#2 pnpm install")]);
    let asked = ask(&builder, instance, first.len()).await;
    asked.assert(200, "");
    let first_key = store(&asked, first);
    assert!(first_key.starts_with(&format!("logs/{prod}/_/")), "{first_key}");
    let first_chunk = asked.body["chunk_id"].clone();
    // Not confirmed yet: nothing is read.
    assert!(texts(&app.get(&logs_of, &developer).await).is_empty());
    let running = json!([{ "id": build["id"], "generation": build["generation"], "state": "running", "restarts": 0,
        "build": { "phase": "building", "current_service": "web", "services": [], "failure": null } }]);
    // Another node cannot confirm the chunk.
    let mut foreign = common::agent::SimAgent::report_body(0, json!([]), json!([]));
    foreign["log_chunks"] = json!([first_chunk]);
    c.node.call("POST", "/agent/v1/report", Some(&foreign)).await.assert(200, "");
    assert!(texts(&app.get(&logs_of, &developer).await).is_empty());
    report(running, json!([first_chunk])).await;

    // The deployment's output has the build's lines, attributed to it.
    let page = app.get(&logs_of, &developer).await;
    page.assert(StatusCode::OK, "");
    assert_eq!(texts(&page), ["#1 resolve image config", "#2 pnpm install"]);
    for line in page.body["data"].as_array().unwrap() {
        assert_eq!(line["stream"], "build", "{line}");
        assert_eq!(line["deployment_id"], json!(id));
        assert_eq!(line["instance_id"], json!(instance));
        assert_eq!(line["service_id"], Value::Null);
    }
    // Readers need access to the deployment's project.
    app.get(&logs_of, &viewer).await.assert(StatusCode::FORBIDDEN, "forbidden");
    app.get(&logs_of, &outsider).await.assert(StatusCode::NOT_FOUND, "not_found");
    app.get(&logs_of, &Auth::None).await.assert(StatusCode::UNAUTHORIZED, "");
    // Build output is no runtime output of the environment.
    assert!(texts(&app.get(&format!("/v1/environments/{prod}/logs"), &developer).await).is_empty());
    let (source, environment, deployment): (String, Uuid, Option<Uuid>) =
        sqlx::query_as("SELECT source, environment_id, deployment_id FROM log_chunks WHERE instance_id = $1")
            .bind(instance)
            .fetch_one(&app.owner_db)
            .await
            .unwrap();
    assert_eq!((source.as_str(), environment, deployment), ("build", prod, Some(id)));

    // The build fails and its instance goes away; what was stored stays, and
    // the builder's last chunk is still taken (from that node only).
    report(
        json!([{ "id": build["id"], "generation": build["generation"], "state": "stopped", "restarts": 0,
            "build": { "phase": "building", "services": [], "failure": "build_failed",
                       "failure_detail": "pnpm install exited with 1" } }]),
        json!([]),
    )
    .await;
    builds().await;
    assert_eq!(c.deployment(id).await["status"], "failed");
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM instances WHERE id = $1")
        .bind(instance)
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(left, 0, "the build instance is gone");
    assert_eq!(texts(&app.get(&logs_of, &developer).await), ["#1 resolve image config", "#2 pnpm install"]);
    ask(&c.node, instance, 100).await.assert(404, "not_found");
    let last = log_chunk(&[(&at(30), "stderr", "ERR_PNPM_OUTDATED_LOCKFILE"), (&at(20), "system", "exited with 1")]);
    let asked = ask(&builder, instance, last.len()).await;
    asked.assert(200, "");
    store(&asked, last);
    report(json!([]), json!([asked.body["chunk_id"]])).await;
    let page = app.get(&logs_of, &developer).await;
    assert_eq!(
        texts(&page),
        ["#1 resolve image config", "#2 pnpm install", "ERR_PNPM_OUTDATED_LOCKFILE", "exited with 1"]
    );
    assert!(page.body["data"].as_array().unwrap().iter().all(|l| l["stream"] == "build"), "{}", page.text);
    // From its end, page by page: nobody reads a long output from its beginning to see why it failed.
    let backward = format!("{logs_of}?direction=backward&limit=3");
    let newest = app.get(&backward, &developer).await;
    assert_eq!(texts(&newest), ["exited with 1", "ERR_PNPM_OUTDATED_LOCKFILE", "#2 pnpm install"]);
    let cursor = newest.body["next_cursor"].as_str().unwrap();
    let older = app.get(&format!("{backward}&cursor={cursor}"), &developer).await;
    assert_eq!(texts(&older), ["#1 resolve image config"]);
    app.get(&format!("{logs_of}?direction=up"), &developer)
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");

    // System workloads stay outside: the router's output is not taken.
    let (router,): (Uuid,) = sqlx::query_as("SELECT id FROM instances WHERE workload_id IS NOT NULL LIMIT 1")
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    ask(&c.edge, router, 100).await.assert(404, "not_found");
}

/// A server that keeps its backups itself builds nothing, with a builder image and a builder node
/// neither: `oxa deploy` builds on the laptop then. The same server with a bucket does.
#[tokio::test]
async fn builds_want_a_bucket_elsewhere() {
    let bucket = [
        ("BACKUP_S3_REGION", "garage"),
        ("BACKUP_S3_BUCKET", "oxarium-backups"),
        ("BACKUP_S3_ACCESS_KEY_ID", "GK1"),
        ("BACKUP_S3_SECRET_ACCESS_KEY", "garage-secret"),
    ];
    let garage = [&[("BACKUP_S3_ENDPOINT", "http://10.96.0.1:3900")], &bucket[..]].concat();
    let elsewhere = [&[("BACKUP_S3_ENDPOINT", "https://s3.example.net")], &bucket[..]].concat();
    let root = "5a".repeat(32);
    let own = vec![("STORAGE_LOCAL_ENDPOINT", "http://10.96.0.1:3900"), ("STORAGE_ROOT_SECRET", root.as_str())];
    for (storage, builds) in [(own, false), (garage, false), (elsewhere, true)] {
        let c = Cluster::start_with(|env| {
            let image = ("BUILDER_IMAGE", "registry.example/oxarium-builder:1");
            for (name, value) in [("REGISTRY_HOST", REGISTRY_HOST), image].into_iter().chain(storage.iter().copied()) {
                env.insert(name.to_owned(), value.to_owned());
            }
        })
        .await;
        let (app, owner) = (&c.app, &c.owner.auth);
        app.ready_node(&c.fleet, owner, "builder", "builder-1").await;
        assert!(app.state.config.databases.backup.is_some());
        let meta = app.get("/v1/meta", &Auth::None).await;
        let features = meta.body["features"].as_array().unwrap();
        assert_eq!(features.contains(&json!("builds")), builds, "{storage:?}: {}", meta.text);
        assert!(features.contains(&json!("logs")), "{storage:?}: {}", meta.text);
        let (_, prod) = app.create_project(owner, c.owner.workspace_id, "shop").await;
        let source = json!({ "source": { "type": "upload", "sha256": "c0".repeat(32), "size_bytes": 1000 } });
        let r = app.post(&format!("/v1/environments/{prod}/deployments"), owner, source).await;
        if builds {
            r.assert(StatusCode::CREATED, "");
        } else {
            r.assert(StatusCode::CONFLICT, "builds_unavailable");
        }
    }
}

/// Builds: an uploaded source is built by a simulated builder on a
/// `builder` node, its images are released; failures, the token rate limit
/// and cancellation; no secret is stored with the build instance.
#[tokio::test]
async fn uploads_are_built_and_released() {
    let _ = logs();
    let s3 = common::s3::FakeS3::start().await;
    let endpoint = s3.endpoint.clone();
    let c = Cluster::start_with(|env| {
        for (k, v) in [
            ("BACKUP_S3_ENDPOINT", endpoint),
            ("BACKUP_S3_BUCKET", common::s3::BUCKET.to_owned()),
            ("BACKUP_S3_ACCESS_KEY_ID", "test-access-key".to_owned()),
            ("BACKUP_S3_SECRET_ACCESS_KEY", "test-secret-key-0123456789".to_owned()),
            ("REGISTRY_HOST", REGISTRY_HOST.to_owned()),
            ("BUILDER_IMAGE", "registry.example/oxarium-builder:1".to_owned()),
            ("BUILD_RATE_PER_HOUR", "2".to_owned()),
        ] {
            env.insert(k.to_owned(), v);
        }
    })
    .await;
    let app = &c.app;
    let owner = &c.owner.auth;
    let ws = c.owner.workspace_id;
    let (project, prod) = app.create_project(owner, ws, "shop").await;
    let staging = app.create_environment(owner, project, "staging").await;
    let project_ref = c.project_ref(project).await;
    let developer = app.add_member(owner, ws, "dev@example.com", "developer").await.auth;
    let viewer = app.add_member(owner, ws, "viewer@example.com", "viewer").await.auth;
    let deployments = format!("/v1/environments/{prod}/deployments");
    let sha = "c0".repeat(32);
    let upload = |size: u64| json!({ "source": { "type": "upload", "sha256": sha, "size_bytes": size } });
    let builds = || oxarium_backend::compute::builds::run(&app.state);

    // Without a builder a source that needs a build is refused.
    assert!(!app.get("/v1/meta", &Auth::None).await.text.contains("\"builds\""));
    app.post(&deployments, &developer, upload(1000)).await.assert(StatusCode::CONFLICT, "builds_unavailable");
    let builder = app.ready_node(&c.fleet, owner, "builder", "builder-1").await;
    assert!(app.get("/v1/meta", &Auth::None).await.text.contains("\"builds\""));

    app.post(&deployments, &viewer, upload(1000)).await.assert(StatusCode::FORBIDDEN, "forbidden");
    for bad in [
        json!({ "source": { "type": "upload", "size_bytes": 1000 } }),
        json!({ "source": { "type": "upload", "sha256": "xyz", "size_bytes": 1000 } }),
        json!({ "source": { "type": "upload", "sha256": sha } }),
        json!({ "source": { "type": "upload", "sha256": sha, "size_bytes": 0 } }),
        json!({ "source": { "type": "upload", "sha256": sha, "size_bytes": 10, "images": { "web": image("web", 1) } } }),
    ] {
        app.post(&deployments, &developer, bad).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    }
    app.post(&deployments, &developer, upload((100 << 20) + 1))
        .await
        .assert(StatusCode::PAYLOAD_TOO_LARGE, "source_too_large");
    // No repository is linked: a git source has nothing to clone.
    app.post(&deployments, &developer, json!({ "source": { "type": "git", "branch": "main" } }))
        .await
        .assert(StatusCode::CONFLICT, "repository_not_linked");

    // The upload flow: presigned URL, then `start`.
    let archive = vec![7u8; 1000];
    let created = app.post(&deployments, &developer, upload(1000)).await;
    created.assert(StatusCode::CREATED, "");
    let id = uuid_at(&created.body, "/id");
    assert_eq!(created.body["status"], "awaiting_upload");
    assert_eq!(created.body["source"]["type"], "upload");
    assert!(created.body["upload"]["expires_at"].is_string());
    let source_url = created.body["upload"]["url"].as_str().unwrap().to_owned();
    assert!(source_url.contains("content-length"), "the size is signed: {source_url}");
    let source_key = s3_key(&source_url);
    assert_eq!(source_key, format!("sources/{id}.tar.zst"));
    let start = format!("/v1/deployments/{id}/start");
    app.post_empty(&start, &developer).await.assert(StatusCode::CONFLICT, "conflict");
    s3.bodies.lock().unwrap().insert(source_key.clone(), archive);
    s3.put(&source_key);
    app.post_empty(&start, &viewer).await.assert(StatusCode::FORBIDDEN, "forbidden");
    let started = app.post_empty(&start, &developer).await;
    started.assert(StatusCode::OK, "");
    app.post_empty(&start, &developer).await.assert(StatusCode::CONFLICT, "conflict");

    // The build instance: on the builder node, with URLs and tokens made
    // for the node and nothing secret in the stored spec.
    builds().await;
    c.settle().await;
    assert_eq!(c.deployment(id).await["status"], "building");
    let desired = builder.desired(0, 0).await.body;
    let build = instances(&desired).into_iter().find(|i| i["kind"] == "build").expect("a build instance");
    let spec = &build["spec"];
    assert_eq!(spec["image"], "registry.example/oxarium-builder:1");
    assert_eq!(spec["deployment_id"], json!(id));
    assert_eq!(spec["source"]["type"], "archive");
    assert_eq!(spec["source"]["sha256"], sha);
    assert_eq!(s3_key(spec["source"]["url"].as_str().unwrap()), source_key);
    assert_eq!(spec["push"]["registry"], REGISTRY_HOST);
    assert_eq!(spec["push"]["repository_prefix"], format!("{REGISTRY_HOST}/{project_ref}"));
    assert_eq!(spec["push"]["username"], "oxa-build");
    assert_eq!(spec["resources"]["memory_bytes"], 4096_i64 << 20);
    assert_eq!(spec["timeout_s"], 900);
    let push_token = spec["push"]["token"].as_str().unwrap().to_owned();
    let artifacts_key = s3_key(spec["artifacts_url"].as_str().unwrap());
    // The push password works at the token service for this project only.
    let scope = format!("repository:{project_ref}/web:push,pull");
    let granted = registry_token(
        app,
        Some(&basic_auth("oxa-build", &push_token)),
        &format!("service={REGISTRY_HOST}&scope={scope}"),
    )
    .await;
    granted.assert(StatusCode::OK, "");
    assert_eq!(jwt_claims(granted.body["token"].as_str().unwrap())["access"][0]["actions"], json!(["push", "pull"]));
    let (stored,): (String,) =
        sqlx::query_as("SELECT spec::text FROM instances WHERE kind = 'build'").fetch_one(&app.owner_db).await.unwrap();
    assert!(!stored.contains("X-Amz-Signature") && !stored.contains(&push_token), "{stored}");
    assert!(instances(&c.node.desired(0, 0).await.body).iter().all(|i| i["kind"] != "build"), "builds run on builders");

    // The builder works, uploads its artifacts and reports the result.
    let report = |state: &'static str, block: Value| {
        let (builder, build) = (&builder, &build);
        async move {
            let desired = builder.desired(0, 0).await.body;
            let mut body = common::agent::SimAgent::report_body(
                desired["generation"].as_i64().unwrap(),
                json!([{ "id": build["id"], "generation": build["generation"], "state": state, "restarts": 0, "build": block }]),
                json!([]),
            );
            body["log_chunks"] = json!([]);
            builder.call("POST", "/agent/v1/report", Some(&body)).await.assert(200, "");
        }
    };
    report("running", json!({ "phase": "building", "current_service": "web", "services": [], "failure": null })).await;
    builds().await;
    assert_eq!(c.deployment(id).await["status"], "building");
    let artifacts = common::s3::tar_zst(&[("oxarium.toml", WEB_ONLY.as_bytes()), ("result.json", b"{}")]);
    s3.bodies.lock().unwrap().insert(artifacts_key.clone(), artifacts);
    s3.put(&artifacts_key);
    let digest = format!("sha256:{}", "5e".repeat(32));
    let done = json!({ "phase": "done", "failure": null, "services": [
        { "name": "web", "state": "succeeded", "builder": "node", "runtime": "container", "digest": digest,
          "image_bytes": 81234567, "start": "node server.js", "duration_ms": 84211 }
    ]});
    // `done` comes before the cache export: the deployment takes the images
    // while the instance still runs, and the instance stays until it stops.
    report("running", done.clone()).await;
    builds().await;
    assert_eq!(c.deployment(id).await["status"], "queued", "the images are taken");
    builds().await;
    assert_eq!(instances(&builder.desired(0, 0).await.body).len(), 1, "the cache export goes on");
    report("stopped", done).await;
    builds().await;
    assert!(instances(&builder.desired(0, 0).await.body).is_empty(), "the build instance is gone");
    let d = c.finish(id).await;
    assert_eq!(d["status"], "ready", "{d}");
    let built = &d["builds"][0];
    assert_eq!(built["service_name"], "web");
    assert_eq!(built["location"], "platform", "not which pool");
    assert_eq!(built["builder"], "node");
    assert_eq!(built["state"], "succeeded");
    assert_eq!(built["start"], "node server.js");
    assert_eq!(built["image_bytes"], 81234567);
    assert_eq!(built["image"], format!("{REGISTRY_HOST}/{project_ref}/web@{digest}"));
    assert_eq!(c.runtime(prod, "web").await["status"], "running");
    assert!(instances(&builder.desired(0, 0).await.body).is_empty(), "the build instance is gone");
    assert!(s3.keys().is_empty(), "source and artifacts are deleted: {:?}", s3.keys());

    // A build that fails fails its deployment with the builder's reason;
    // the running version stays.
    let failing = app.post(&deployments, &developer, upload(10)).await;
    let failing_id = uuid_at(&failing.body, "/id");
    let key = s3_key(failing.body["upload"]["url"].as_str().unwrap());
    s3.bodies.lock().unwrap().insert(key.clone(), vec![1u8; 10]);
    s3.put(&key);
    app.post_empty(&format!("/v1/deployments/{failing_id}/start"), &developer).await.assert(StatusCode::OK, "");
    builds().await;
    let desired = builder.desired(0, 0).await.body;
    let build = instances(&desired).into_iter().find(|i| i["kind"] == "build").expect("a build instance");
    let mut body = common::agent::SimAgent::report_body(
        desired["generation"].as_i64().unwrap(),
        json!([{ "id": build["id"], "generation": build["generation"], "state": "stopped", "restarts": 0,
                 "build": { "phase": "building", "services": [], "failure": "build_out_of_memory",
                            "failure_detail": "next build was killed" } }]),
        json!([]),
    );
    body["log_chunks"] = json!([]);
    builder.call("POST", "/agent/v1/report", Some(&body)).await.assert(200, "");
    builds().await;
    let failed = c.deployment(failing_id).await;
    assert_eq!(
        (failed["status"].as_str(), failed["status_message"].as_str()),
        (Some("failed"), Some("build_out_of_memory"))
    );
    let detail = failed["status_detail"].as_str().unwrap_or_default();
    assert!(detail.starts_with("the build had 4096 MiB of memory and needed more: build it in "), "{detail}");
    assert!(instances(&builder.desired(0, 0).await.body).is_empty());
    assert_eq!(c.runtime(prod, "web").await["status"], "running");

    // One that ended for the others had enough: more memory for itself would not help it.
    let crowded = app.post(&deployments, &developer, upload(10)).await;
    let crowded_id = uuid_at(&crowded.body, "/id");
    let key = s3_key(crowded.body["upload"]["url"].as_str().unwrap());
    s3.bodies.lock().unwrap().insert(key.clone(), vec![1u8; 10]);
    s3.put(&key);
    app.post_empty(&format!("/v1/deployments/{crowded_id}/start"), &developer).await.assert(StatusCode::OK, "");
    builds().await;
    let desired = builder.desired(0, 0).await.body;
    let build = instances(&desired).into_iter().find(|i| i["kind"] == "build").expect("a build instance");
    let mut body = common::agent::SimAgent::report_body(
        desired["generation"].as_i64().unwrap(),
        json!([{ "id": build["id"], "generation": build["generation"], "state": "stopped", "restarts": 0,
                 "build": { "phase": "building", "services": [], "failure": "build_out_of_memory",
                            "failure_detail": "all apps and databases together had used up the server's memory" } }]),
        json!([]),
    );
    body["log_chunks"] = json!([]);
    builder.call("POST", "/agent/v1/report", Some(&body)).await.assert(200, "");
    builds().await;
    let failed = c.deployment(crowded_id).await;
    assert_eq!(failed["status_message"], "build_out_of_memory");
    let detail = failed["status_detail"].as_str().unwrap_or_default();
    assert!(detail.contains("first to end: stop an app and try again, or build it in "), "{detail}");

    // What a builder says beyond its project is not taken: an unknown
    // service fails the deployment.
    let odd = app.post(&deployments, &developer, upload(10)).await;
    let odd_id = uuid_at(&odd.body, "/id");
    let key = s3_key(odd.body["upload"]["url"].as_str().unwrap());
    s3.bodies.lock().unwrap().insert(key.clone(), vec![1u8; 10]);
    s3.put(&key);
    app.post_empty(&format!("/v1/deployments/{odd_id}/start"), &developer).await.assert(StatusCode::OK, "");
    builds().await;
    let desired = builder.desired(0, 0).await.body;
    let build = instances(&desired).into_iter().find(|i| i["kind"] == "build").expect("a build instance");
    let mut body = common::agent::SimAgent::report_body(
        desired["generation"].as_i64().unwrap(),
        json!([{ "id": build["id"], "generation": build["generation"], "state": "stopped", "restarts": 0,
                 "build": { "phase": "done", "failure": null, "services": [
                    { "name": "ghost", "state": "succeeded", "runtime": "container", "digest": digest }] } }]),
        json!([]),
    );
    body["log_chunks"] = json!([]);
    builder.call("POST", "/agent/v1/report", Some(&body)).await.assert(200, "");
    builds().await;
    let refused = c.deployment(odd_id).await;
    assert_eq!(
        (refused["status"].as_str(), refused["status_message"].as_str()),
        (Some("failed"), Some("config_invalid"))
    );

    // Cancel while building: the instance goes away.
    let canceled = app.post(&deployments, &developer, upload(10)).await;
    let canceled_id = uuid_at(&canceled.body, "/id");
    let key = s3_key(canceled.body["upload"]["url"].as_str().unwrap());
    s3.bodies.lock().unwrap().insert(key.clone(), vec![1u8; 10]);
    s3.put(&key);
    app.post_empty(&format!("/v1/deployments/{canceled_id}/start"), &developer).await.assert(StatusCode::OK, "");
    builds().await;
    assert_eq!(instances(&builder.desired(0, 0).await.body).len(), 1);
    app.post_empty(&format!("/v1/deployments/{canceled_id}/cancel"), &developer).await.assert(StatusCode::OK, "");
    builds().await;
    assert!(instances(&builder.desired(0, 0).await.body).is_empty());

    // Tokens: builds per workspace and hour are limited, people are not.
    let (_, token) = app.create_token(owner, ws, &["deployments:read", "deployments:write"], None).await;
    let preview = format!("/v1/environments/{staging}/deployments");
    app.post(&preview, &token, upload(10)).await.assert(StatusCode::CREATED, "");
    app.post(&preview, &token, upload(10)).await.assert(StatusCode::CREATED, "");
    let limited = app.post(&preview, &token, upload(10)).await;
    limited.assert(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    assert!(limited.headers.contains_key("retry-after"));
    app.post(&preview, &developer, upload(10)).await.assert(StatusCode::CREATED, "");
    // Images built elsewhere are not builds.
    c.deploy(&token, staging, json!({ "web": image("web", 2) }), None).await.assert(StatusCode::CREATED, "");
}

// ------------------------------------------------------------------ GitHub

const GITHUB_TEST_KEY: &str = include_str!("fixtures/github_app_test_key.pem");

fn github_signature(secret: &str, body: &[u8]) -> String {
    use hmac::{Hmac, KeyInit, Mac};
    let mut mac = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(body);
    format!("sha256={}", data_encoding::HEXLOWER.encode(&mac.finalize().into_bytes()))
}

async fn github_delivery(app: &TestApp, event: &str, delivery: &str, signature: Option<&str>, body: &[u8]) -> Resp {
    let mut req = http::Request::builder()
        .method(http::Method::POST)
        .uri("/webhooks/github")
        .header("content-type", "application/json")
        .header("x-github-event", event)
        .header("x-github-delivery", delivery);
    if let Some(signature) = signature {
        req = req.header("x-hub-signature-256", signature);
    }
    app.send(req.body(axum::body::Body::from(body.to_vec())).unwrap()).await
}

/// The answer to a delivery whose body never comes.
async fn github_refuses_before_the_body(app: &TestApp, signature: Option<&str>) {
    let mut req = http::Request::builder().method(http::Method::POST).uri("/webhooks/github");
    if let Some(signature) = signature {
        req = req.header("x-hub-signature-256", signature);
    }
    let answer = app.send(req.body(common::never_comes()).unwrap());
    let answer = tokio::time::timeout(Duration::from_secs(10), answer).await.expect("an answer without the body");
    answer.assert(StatusCode::UNAUTHORIZED, "unauthenticated");
}

/// The value of `state=` in a URL or page.
fn state_in(text: &str) -> String {
    let rest = text.split("state=").nth(1).expect("a state");
    rest.chars().take_while(|c| c.is_ascii_alphanumeric() || "-_.".contains(*c)).collect()
}

#[tokio::test]
async fn github_app_installations_links_and_webhooks() {
    let s3 = common::s3::FakeS3::start().await;
    let endpoint = s3.endpoint.clone();
    let github = common::web::FakeWeb::start().await;
    let (github_url, github_host) = (github.url(""), github.host.clone());
    let c = Cluster::start_with(|env| {
        for (k, v) in [
            ("BACKUP_S3_ENDPOINT", endpoint),
            ("BACKUP_S3_BUCKET", common::s3::BUCKET.to_owned()),
            ("BACKUP_S3_ACCESS_KEY_ID", "test-access-key".to_owned()),
            ("BACKUP_S3_SECRET_ACCESS_KEY", "test-secret-key-0123456789".to_owned()),
            ("REGISTRY_HOST", REGISTRY_HOST.to_owned()),
            ("BUILDER_IMAGE", "registry.example/oxarium-builder:1".to_owned()),
            ("GITHUB_URL", github_url.clone()),
            ("GITHUB_API_URL", github_url.clone()),
            ("OUTBOUND_ALLOW_HOSTS", github_host),
        ] {
            env.insert(k.to_owned(), v);
        }
    })
    .await;
    let app = &c.app;
    let owner = &c.owner.auth;
    let ws = c.owner.workspace_id;
    let (project, prod) = app.create_project(owner, ws, "shop").await;
    let developer = app.add_member(owner, ws, "dev@example.com", "developer").await.auth;
    let admin = app.add_member(owner, ws, "admin@example.com", "admin").await.auth;
    let builder = app.ready_node(&c.fleet, owner, "builder", "builder-1").await;
    let head = "ab".repeat(20);
    let head_for_github = head.clone();
    github.on(move |seen| {
        let bearer = seen.header("authorization").unwrap_or_default().to_owned();
        let as_app = bearer.starts_with("Bearer ey");
        let as_installation = bearer == "Bearer ghs_installation_token";
        match (seen.method.as_str(), seen.path.as_str()) {
            ("POST", "/app-manifests/code123/conversions") => common::web::Answer::json(
                201,
                json!({ "id": 4242, "slug": "oxarium-test", "html_url": "https://github.com/apps/oxarium-test",
                        "pem": GITHUB_TEST_KEY, "webhook_secret": "whsec-test-secret",
                        "client_id": "Iv1.abc", "client_secret": "client-secret-value" }),
            ),
            ("GET", "/app/installations/77") if as_app => common::web::Answer::json(
                200,
                json!({ "id": 77, "app_id": 4242, "account": { "login": "acme", "type": "Organization" },
                        "repository_selection": "selected", "suspended_at": null }),
            ),
            ("POST", "/app/installations/77/access_tokens") if as_app => {
                common::web::Answer::json(201, json!({ "token": "ghs_installation_token" }))
            }
            ("GET", "/installation/repositories") if as_installation => common::web::Answer::json(
                200,
                json!({ "repositories": [
                    { "full_name": "acme/shop", "private": true, "default_branch": "main" },
                    { "full_name": "acme/docs", "private": false, "default_branch": "trunk" },
                ]}),
            ),
            ("GET", "/repos/acme/shop") if as_installation => {
                common::web::Answer::json(200, json!({ "full_name": "acme/shop", "default_branch": "main" }))
            }
            ("GET", "/repos/acme/shop/commits/main") if as_installation => {
                common::web::Answer::json(200, json!({ "sha": head_for_github }))
            }
            _ => common::web::Answer::json(404, json!({ "message": "Not Found" })),
        }
    });
    let app_path = "/v1/admin/github/app";
    let installations = format!("/v1/workspaces/{ws}/github/installations");
    let repository = format!("/v1/projects/{project}/repository");

    // Nothing is registered yet.
    assert!(!app.get("/v1/meta", &Auth::None).await.text.contains("\"github\""));
    app.get(app_path, owner).await.assert(StatusCode::NOT_FOUND, "not_found");
    app.get(&installations, owner).await.assert(StatusCode::CONFLICT, "github_not_configured");
    github_delivery(app, "push", "d-0", Some("sha256=00"), b"{}")
        .await
        .assert(StatusCode::UNAUTHORIZED, "unauthenticated");
    github_refuses_before_the_body(app, Some("sha256=00")).await;

    // The hand-off page: operators only, a form post from the dashboard.
    let form = |auth: &Auth, origin: Option<&str>| {
        let mut req = http::Request::builder()
            .method(http::Method::POST)
            .uri("/v1/admin/github/app/manifest")
            .header("content-type", "application/x-www-form-urlencoded");
        if let Auth::Cookie(value) = auth {
            req = req.header("cookie", format!("sid={value}"));
        }
        if let Some(origin) = origin {
            req = req.header("origin", origin);
        }
        app.send(req.body(axum::body::Body::empty()).unwrap())
    };
    form(owner, None).await.assert(StatusCode::FORBIDDEN, "csrf_rejected");
    form(owner, Some("https://evil.example")).await.assert(StatusCode::FORBIDDEN, "csrf_rejected");
    form(&admin, Some(common::ORIGIN_OK)).await.assert(StatusCode::NOT_FOUND, "not_found");
    let page = form(owner, Some(common::ORIGIN_OK)).await;
    page.assert(StatusCode::OK, "");
    let policy = page.headers["content-security-policy"].to_str().unwrap().to_owned();
    let nonce = policy.split("'nonce-").nth(1).unwrap().split('\'').next().unwrap().to_owned();
    assert!(policy.starts_with("default-src 'none'; script-src 'nonce-"), "{policy}");
    assert!(policy.contains(&format!("form-action {}", github_url.trim_end_matches('/'))), "{policy}");
    assert!(policy.contains("frame-ancestors 'none'") && !policy.contains("unsafe"), "{policy}");
    assert_eq!(page.headers["cache-control"], "no-store");
    assert!(page.headers["content-type"].to_str().unwrap().starts_with("text/html"));
    assert!(page.text.contains(&format!("<script nonce=\"{nonce}\">")), "{}", page.text);
    assert!(page.text.contains(&format!("action=\"{github_url}/settings/apps/new?state=")), "{}", page.text);
    assert!(page.text.contains("name=\"manifest\"") && page.text.contains("/webhooks/github"), "{}", page.text);
    assert_eq!(page.text.matches("<script").count(), 1);
    let app_state = state_in(&page.text);

    // The exchange: the state is the operator's, good once.
    let register = |state: &str| {
        let body = json!({ "code": "code123", "state": state });
        async move { app.post(app_path, owner, body).await }
    };
    app.post(app_path, &admin, json!({ "code": "code123", "state": app_state }))
        .await
        .assert(StatusCode::NOT_FOUND, "");
    register("abc.def").await.assert(StatusCode::UNPROCESSABLE_ENTITY, "github_state_invalid");
    let mut forged = app_state.clone();
    forged.pop();
    register(&forged).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "github_state_invalid");
    app.post(app_path, owner, json!({ "code": "../x", "state": app_state }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    let registered = register(&app_state).await;
    registered.assert(StatusCode::OK, "");
    assert_eq!(registered.body["app_id"], 4242);
    assert_eq!(registered.body["slug"], "oxarium-test");
    register(&app_state).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "github_state_invalid");
    let shown = app.get(app_path, owner).await;
    for text in [&registered.text, &shown.text] {
        assert!(!text.contains("PRIVATE KEY") && !text.contains("whsec") && !text.contains("client-secret"), "{text}");
    }
    let (sealed,): (Vec<u8>,) = sqlx::query_as("SELECT sealed FROM instance_secrets WHERE name = 'github-app'")
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    let sealed = String::from_utf8_lossy(&sealed).into_owned();
    assert!(!sealed.contains("whsec-test-secret") && !sealed.contains("PRIVATE KEY"), "sealed at rest");
    assert!(app.get("/v1/meta", &Auth::None).await.text.contains("\"github\""));
    form(owner, Some(common::ORIGIN_OK)).await.assert(StatusCode::CONFLICT, "conflict");

    // Installations: admins, humans only; the state binds account and workspace.
    app.get(&installations, &developer).await.assert(StatusCode::FORBIDDEN, "forbidden");
    let (_, token) = app.create_token(owner, ws, &["deployments:write", "projects:read"], None).await;
    app.get(&installations, &token).await.assert(StatusCode::FORBIDDEN, "forbidden");
    let listed = app.get(&installations, &admin).await;
    listed.assert(StatusCode::OK, "");
    assert_eq!(listed.body["data"], json!([]));
    let install_url = listed.body["install_url"].as_str().unwrap().to_owned();
    assert!(
        install_url.starts_with(&format!("{github_url}/apps/oxarium-test/installations/new?state=")),
        "{install_url}"
    );
    let install_state = state_in(&install_url);
    let link = |auth: &Auth, id: i64, state: &str| {
        let (auth, body) = (auth.clone(), json!({ "installation_id": id, "state": state }));
        async move { app.post("/v1/github/installations", &auth, body).await }
    };
    link(&token, 77, &install_state).await.assert(StatusCode::FORBIDDEN, "forbidden");
    // Another account cannot use it, and that does not spend it.
    link(owner, 77, &install_state).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "github_state_invalid");
    link(&admin, 77, &app_state).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "github_state_invalid");
    let linked = link(&admin, 77, &install_state).await;
    linked.assert(StatusCode::CREATED, "");
    assert_eq!(linked.body["installation_id"], 77);
    assert_eq!(linked.body["workspace_id"], json!(ws));
    assert_eq!(linked.body["account_login"], "acme");
    assert_eq!(linked.body["account_type"], "Organization");
    assert_eq!(linked.body["repository_selection"], "selected");
    link(&admin, 77, &install_state).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "github_state_invalid");
    // An installation GitHub does not know is not linked.
    let fresh = state_in(app.get(&installations, &admin).await.body["install_url"].as_str().unwrap());
    link(&admin, 78, &fresh).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    assert_eq!(app.get(&installations, &admin).await.body["data"].as_array().unwrap().len(), 1);
    // An admin who lost the role cannot finish the flow.
    let outsider = app.add_member(owner, ws, "gone@example.com", "admin").await;
    let stale = state_in(app.get(&installations, &outsider.auth).await.body["install_url"].as_str().unwrap());
    sqlx::query("UPDATE memberships SET role = 'developer' WHERE account_id = $1")
        .bind(outsider.account_id)
        .execute(&app.owner_db)
        .await
        .unwrap();
    // Changed behind the API's back: roles are cached for a few seconds.
    oxarium_backend::policy::forget_roles();
    link(&outsider.auth, 77, &stale).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "github_state_invalid");

    let repositories = app.get(&format!("{installations}/77/repositories?q=SHOP"), &admin).await;
    repositories.assert(StatusCode::OK, "");
    assert_eq!(
        repositories.body["data"],
        json!([{ "full_name": "acme/shop", "private": true, "default_branch": "main" }])
    );
    app.get(&format!("{installations}/77/repositories"), &developer).await.assert(StatusCode::FORBIDDEN, "forbidden");
    app.get(&format!("{installations}/78/repositories"), &admin).await.assert(StatusCode::NOT_FOUND, "not_found");

    // The repository link of a project.
    let deployments = format!("/v1/environments/{prod}/deployments");
    let git = json!({ "source": { "type": "git", "branch": "main" } });
    app.get(&repository, owner).await.assert(StatusCode::NOT_FOUND, "not_found");
    app.post(&deployments, &developer, git.clone()).await.assert(StatusCode::CONFLICT, "repository_not_linked");
    let wanted = json!({ "installation_id": 77, "repository": "acme/shop" });
    app.put(&repository, &developer, wanted.clone()).await.assert(StatusCode::FORBIDDEN, "forbidden");
    app.put(&repository, &token, wanted.clone()).await.assert(StatusCode::FORBIDDEN, "forbidden");
    for bad in [
        json!({ "repository": "acme/shop" }),
        json!({ "installation_id": 77, "repository": "acme/shop/../x" }),
        json!({ "installation_id": 77, "repository": "acme/shop", "previews": "sometimes" }),
        json!({ "installation_id": 77, "repository": "acme/shop", "production_branch": "bad branch" }),
        json!({ "installation_id": 78, "repository": "acme/shop" }),
        json!({ "installation_id": 77, "repository": "acme/hidden" }),
    ] {
        app.put(&repository, &admin, bad).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    }
    let put = app.put(&repository, &admin, wanted).await;
    put.assert(StatusCode::OK, "");
    assert_eq!(put.body["provider"], "github");
    assert_eq!(put.body["repository"], "acme/shop");
    assert_eq!(put.body["production_branch"], "main");
    assert_eq!(put.body["previews"], "pull_requests");
    assert_eq!(put.body["linked_by"]["type"], "account");
    assert_eq!(app.get(&repository, &developer).await.body["installation_id"], 77);

    // A git deployment asked for through the API resolves the branch.
    let by_api = app.post(&deployments, &developer, git).await;
    by_api.assert(StatusCode::CREATED, "");
    assert_eq!(by_api.body["source"]["type"], "git");
    assert_eq!(by_api.body["trigger"], "api");
    let by_api_id = uuid_at(&by_api.body, "/id");
    oxarium_backend::compute::builds::run(&app.state).await;
    let desired = builder.desired(0, 0).await.body;
    let build = instances(&desired).into_iter().find(|i| i["kind"] == "build").expect("a build instance");
    assert_eq!(build["spec"]["source"]["type"], "git");
    assert_eq!(build["spec"]["source"]["clone_url"], format!("{github_url}/acme/shop.git"));
    assert_eq!(build["spec"]["source"]["sha"], head);
    assert_eq!(build["spec"]["source"]["token"], "ghs_installation_token");
    let scoped = github
        .requests()
        .into_iter()
        .filter(|r| r.path == "/app/installations/77/access_tokens")
        .map(|r| String::from_utf8_lossy(&r.body).into_owned())
        .any(|body| body.contains("\"repositories\":[\"shop\"]") && body.contains("\"contents\":\"read\""));
    assert!(scoped, "the clone token is for one repository, read only");
    let (stored,): (String,) =
        sqlx::query_as("SELECT spec::text FROM instances WHERE kind = 'build'").fetch_one(&app.owner_db).await.unwrap();
    assert!(!stored.contains("ghs_installation_token"), "{stored}");
    assert_eq!(c.deployment(by_api_id).await["status"], "building");

    // Webhooks: the signature is the authentication.
    let count = || async {
        let (n,): (i64,) = sqlx::query_as("SELECT count(*) FROM deployments").fetch_one(&app.owner_db).await.unwrap();
        n
    };
    let push = json!({
        "ref": "refs/heads/main", "after": "cd".repeat(20), "deleted": false,
        "repository": { "full_name": "acme/shop" }, "installation": { "id": 77 },
        "pusher": { "name": "alice" }, "head_commit": { "message": "Fix the cart" },
    })
    .to_string();
    let good = github_signature("whsec-test-secret", push.as_bytes());
    let before = count().await;
    github_delivery(app, "push", "d-1", None, push.as_bytes())
        .await
        .assert(StatusCode::UNAUTHORIZED, "unauthenticated");
    github_refuses_before_the_body(app, None).await;
    let wrong = github_signature("another-secret", push.as_bytes());
    github_delivery(app, "push", "d-1", Some(&wrong), push.as_bytes()).await.assert(StatusCode::UNAUTHORIZED, "");
    let tampered = push.replace("main", "evil");
    github_delivery(app, "push", "d-1", Some(&good), tampered.as_bytes()).await.assert(StatusCode::UNAUTHORIZED, "");
    assert_eq!(count().await, before, "an unverified delivery does nothing");
    github_delivery(app, "push", "d-1", Some(&good), push.as_bytes()).await.assert(StatusCode::NO_CONTENT, "");
    assert_eq!(count().await, before + 1);
    // A replay is answered and not handled again.
    github_delivery(app, "push", "d-1", Some(&good), push.as_bytes()).await.assert(StatusCode::NO_CONTENT, "");
    assert_eq!(count().await, before + 1);
    let list = app.get(&deployments, owner).await;
    let pushed = list.body["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["trigger"] == "github_push")
        .expect("a push deployment");
    assert_eq!(pushed["source"]["type"], "git");
    assert_eq!(pushed["git"]["sha"], "cd".repeat(20));
    assert_eq!(pushed["git"]["branch"], "main");
    assert_eq!(pushed["git"]["author"], "alice");
    assert_eq!(pushed["created_by"]["type"], "system");
    // A push to another branch makes no preview while previews follow pull requests.
    let side = push.replace("refs/heads/main", "refs/heads/feature-x");
    let signed = github_signature("whsec-test-secret", side.as_bytes());
    github_delivery(app, "push", "d-2", Some(&signed), side.as_bytes()).await.assert(StatusCode::NO_CONTENT, "");
    assert_eq!(count().await, before + 1);
    // An installation this instance does not know deploys nothing.
    let foreign = push.replace("\"id\":77", "\"id\":99");
    let signed = github_signature("whsec-test-secret", foreign.as_bytes());
    github_delivery(app, "push", "d-3", Some(&signed), foreign.as_bytes()).await.assert(StatusCode::NO_CONTENT, "");
    assert_eq!(count().await, before + 1);

    // A pull request gets a preview; closing it removes the preview.
    let pull = |action: &str, from: &str| {
        json!({
            "action": action, "number": 12,
            "pull_request": { "number": 12, "title": "Add a wishlist",
                "head": { "ref": "feature-x", "sha": "ef".repeat(20), "repo": { "full_name": from } } },
            "repository": { "full_name": "acme/shop" }, "installation": { "id": 77 }, "sender": { "login": "bob" },
        })
        .to_string()
    };
    let previews = || async {
        let envs = app.get(&format!("/v1/projects/{project}/environments"), owner).await;
        envs.body["data"].as_array().unwrap().iter().filter(|e| e["kind"] == "preview").cloned().collect::<Vec<_>>()
    };
    let fork = pull("opened", "mallory/shop");
    let signed = github_signature("whsec-test-secret", fork.as_bytes());
    github_delivery(app, "pull_request", "d-4", Some(&signed), fork.as_bytes())
        .await
        .assert(StatusCode::NO_CONTENT, "");
    assert!(previews().await.is_empty(), "a fork's code is not built");
    let opened = pull("opened", "acme/shop");
    let signed = github_signature("whsec-test-secret", opened.as_bytes());
    github_delivery(app, "pull_request", "d-5", Some(&signed), opened.as_bytes())
        .await
        .assert(StatusCode::NO_CONTENT, "");
    let made = previews().await;
    assert_eq!(made.len(), 1, "{made:?}");
    let preview = uuid_at(&made[0], "/id");
    let of_preview = app.get(&format!("/v1/environments/{preview}/deployments"), owner).await;
    let d = &of_preview.body["data"][0];
    assert_eq!(d["trigger"], "github_pull_request");
    assert_eq!(d["git"]["pull_request"], 12);
    assert_eq!(d["git"]["sha"], "ef".repeat(20));
    let closed = pull("closed", "acme/shop");
    let signed = github_signature("whsec-test-secret", closed.as_bytes());
    github_delivery(app, "pull_request", "d-6", Some(&signed), closed.as_bytes())
        .await
        .assert(StatusCode::NO_CONTENT, "");
    assert!(previews().await.is_empty(), "the preview goes with its pull request");

    // A suspended installation deploys nothing.
    let suspend = json!({ "action": "suspend", "installation": { "id": 77 } }).to_string();
    let signed = github_signature("whsec-test-secret", suspend.as_bytes());
    github_delivery(app, "installation", "d-7", Some(&signed), suspend.as_bytes())
        .await
        .assert(StatusCode::NO_CONTENT, "");
    assert_eq!(app.get(&installations, &admin).await.body["data"][0]["suspended"], true);
    let at = count().await;
    github_delivery(app, "push", "d-8", Some(&good), push.as_bytes()).await.assert(StatusCode::NO_CONTENT, "");
    assert_eq!(count().await, at);

    // Too large a body is refused before anything is read into a signature check.
    let huge = vec![b' '; (1 << 20) + 1];
    assert_eq!(github_delivery(app, "push", "d-9", Some(&good), &huge).await.status, StatusCode::PAYLOAD_TOO_LARGE);

    // Audit, unlink, removal.
    let audit = app.get(&format!("/v1/workspaces/{ws}/audit"), owner).await.text;
    for action in ["github.installation_linked", "repository.linked"] {
        assert!(audit.contains(action), "{action} in {audit}");
    }
    assert!(!audit.contains("whsec") && !audit.contains("ghs_"), "{audit}");
    app.delete(&repository, &developer).await.assert(StatusCode::FORBIDDEN, "forbidden");
    app.delete(&repository, &admin).await.assert(StatusCode::NO_CONTENT, "");
    app.get(&repository, owner).await.assert(StatusCode::NOT_FOUND, "not_found");
    app.delete(&format!("{installations}/77"), &developer).await.assert(StatusCode::FORBIDDEN, "forbidden");
    app.delete(&format!("{installations}/77"), &admin).await.assert(StatusCode::NO_CONTENT, "");
    app.delete(&format!("{installations}/77"), &admin).await.assert(StatusCode::NOT_FOUND, "not_found");
    app.delete_json(app_path, owner, json!({ "confirm_name": "wrong" }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    app.delete_json(app_path, owner, json!({ "confirm_name": "oxarium-test" }))
        .await
        .assert(StatusCode::NO_CONTENT, "");
    app.get(app_path, owner).await.assert(StatusCode::NOT_FOUND, "not_found");
    assert!(!app.get("/v1/meta", &Auth::None).await.text.contains("\"github\""));
    let _ = (s3, builder);
}

const MOUNTED: &str = r#"
[services.web]
kind = "web"

[services.api]
kind = "api"
public = false
mount = { service = "web", path = "/api" }
"#;

#[tokio::test]
async fn path_routes_sign_in_hosts_and_run_time_urls() {
    const AUTH_DOMAIN: &str = "auth.example.test";
    let key = common::agent::new_key();
    let cert = rcgen::CertificateParams::new(vec![format!("*.{AUTH_DOMAIN}")]).unwrap().self_signed(&key).unwrap();
    let dir = std::env::temp_dir().join(format!("oxarium-test-{}", Uuid::now_v7().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let (cert_file, key_file) = (dir.join("auth.crt"), dir.join("auth.key"));
    std::fs::write(&cert_file, cert.pem()).unwrap();
    std::fs::write(&key_file, key.serialize_pem()).unwrap();
    let c = Cluster::start_with(|env| {
        for (k, v) in [
            ("POSTGRES_IMAGE", "registry.example/postgres:18"),
            ("ROUTER_IMAGE", "registry.example/oxarium-router:0.4.0"),
            ("BACKUP_S3_ENDPOINT", "http://127.0.0.1:9"),
            ("BACKUP_S3_BUCKET", "backups"),
            ("BACKUP_S3_ACCESS_KEY_ID", "test-access-key"),
            ("BACKUP_S3_SECRET_ACCESS_KEY", "test-secret-key-0123456789"),
            ("AUTH_DOMAIN", AUTH_DOMAIN),
            ("AUTH_UPSTREAMS", "10.90.0.7:8081,10.90.0.8:8081"),
            ("AUTH_TLS_CERT_FILE", cert_file.to_str().unwrap()),
            ("AUTH_TLS_KEY_FILE", key_file.to_str().unwrap()),
            ("MAIL_SMTP_URL", "smtp://mail.example.test:1025?tls=none"),
            ("MAIL_FROM", "Oxarium <login@example.test>"),
        ] {
            env.insert(k.to_owned(), v.to_owned());
        }
    })
    .await;
    let (app, owner) = (&c.app, &c.owner.auth);
    let sign_in = format!("kopi.{AUTH_DOMAIN}");

    // The auth runtime is a platform service; no sign-in host before it is enabled.
    let before = c.router.snapshot().await;
    let auth = before.0["services"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["platform"] == "auth")
        .unwrap_or_else(|| panic!("no auth service: {before:?}"))
        .clone();
    assert!(auth.get("environment_id").is_none() && auth.get("internal_name").is_none(), "{auth}");
    assert_eq!(
        auth["upstreams"],
        json!([
            { "address": "10.90.0.7", "port": 8081, "state": "running", "wake_url": null },
            { "address": "10.90.0.8", "port": 8081, "state": "running", "wake_url": null },
        ])
    );
    assert!(before.host(&sign_in).is_none());
    let auth_cert = before.0["certificates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["names"] == json!([format!("*.{AUTH_DOMAIN}")]))
        .unwrap_or_else(|| panic!("no AUTH_DOMAIN certificate: {before:?}"))["id"]
        .clone();

    let r = app
        .put(
            &format!("/v1/workspaces/{}/auth", c.owner.workspace_id),
            owner,
            json!({ "enabled": true, "slug": "kopi" }),
        )
        .await;
    r.assert(StatusCode::OK, "");
    let enabled = c.router.snapshot().await;
    assert!(enabled.generation() > before.generation());
    let host = enabled.host(&sign_in).unwrap_or_else(|| panic!("no sign-in host: {enabled:?}"));
    assert_eq!(host["service_id"], auth["id"]);
    assert_eq!(host["certificate_id"], auth_cert);
    assert!(host.get("paths").is_none(), "{host}");

    // A mounted service: web serves /api from the api service.
    let (project, prod) = app.create_project(owner, c.owner.workspace_id, "Shop").await;
    let web_host = format!("web-{}.{APPS_DOMAIN}", c.project_ref(project).await);
    let created = c.deploy(owner, prod, json!({ "web": image("web", 1), "api": image("api", 1) }), Some(MOUNTED)).await;
    created.assert(StatusCode::CREATED, "");
    let d1 = uuid_at(&created.body, "/id");
    for _ in 0..6 {
        c.settle().await;
        c.run(&c.node).await;
    }
    c.settle().await;
    assert_eq!(c.deployment(d1).await["status"], "ready");
    let routes = c.router.snapshot().await;
    let api = routes.internal(prod, "api").unwrap_or_else(|| panic!("no api: {routes:?}"));
    assert!(routes.0["hosts"].as_array().unwrap().iter().all(|h| h["service_id"] != api["id"]), "api is private");
    let web = routes.host(&web_host).unwrap_or_else(|| panic!("no web host: {routes:?}"));
    assert_eq!(web["paths"], json!([{ "prefix": "/api", "service_id": api["id"] }]));
    // The project's API host is one more host of the auth runtime.
    let api_host = format!("{}.{APPS_DOMAIN}", c.project_ref(project).await);
    let api_route = routes.host(&api_host).unwrap_or_else(|| panic!("no API host: {routes:?}"));
    assert_eq!(api_route["service_id"], auth["id"]);
    assert!(api_route.get("paths").is_none(), "no Data API yet: {api_route}");
    assert!(routes.0["services"].as_array().unwrap().iter().all(|s| s["platform"] != "data"), "{routes:?}");

    // The Data API on (written straight, as the setting's PATCH would): its platform service, and
    // `/rest/v1` of the project's API host goes to it; the sign-in host stays as it was. A preview
    // without a database gets no path.
    app.create_environment(owner, project, "pr-1").await;
    let mut conn = app.owner_db.acquire().await.unwrap();
    let row = oxarium_backend::repo::data_api::DataApiRow {
        enabled: true,
        server_bypasses_rls: Some(false),
        ..oxarium_backend::repo::data_api::DataApiRow::defaults(project)
    };
    oxarium_backend::repo::data_api::put(&mut conn, &row).await.unwrap();
    drop(conn);
    let on = c.router.snapshot().await;
    assert!(on.generation() > routes.generation(), "the setting moves the HTTP routes");
    let data = on.0["services"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["platform"] == "data")
        .unwrap_or_else(|| panic!("no data service: {on:?}"))
        .clone();
    assert_eq!(data["upstreams"], json!([]), "no data instance placed here");
    assert_eq!(data["limits"]["max_body_bytes"], 1024 * 1024);
    assert_eq!(data["limits"]["response_head_timeout_s"], 90, "longer than the longest statement");
    let api_route = on.host(&api_host).unwrap_or_else(|| panic!("no API host: {on:?}"));
    assert_eq!(api_route["service_id"], auth["id"]);
    assert_eq!(api_route["paths"], json!([{ "prefix": "/rest/v1", "service_id": data["id"] }]));
    assert!(on.host(&sign_in).unwrap().get("paths").is_none());
    // Realtime is a setting of its own: its path comes and goes with it.
    let mut seen = on.generation();
    for (realtime, served) in [(true, ["/rest/v1", "/realtime/v1"].as_slice()), (false, &["/rest/v1"])] {
        let mut conn = app.owner_db.acquire().await.unwrap();
        let row = oxarium_backend::repo::data_api::DataApiRow { realtime, ..row.clone() };
        oxarium_backend::repo::data_api::put(&mut conn, &row).await.unwrap();
        drop(conn);
        let routes = c.router.snapshot().await;
        assert!(routes.generation() > seen, "it moves the HTTP routes");
        seen = routes.generation();
        let paths: Vec<Value> = served.iter().map(|path| json!({ "prefix": path, "service_id": data["id"] })).collect();
        assert_eq!(routes.host(&api_host).unwrap()["paths"], json!(paths));
    }
    let service = app.get(&format!("/v1/projects/{project}/services"), owner).await;
    let api_config =
        service.body["data"].as_array().unwrap().iter().find(|s| s["name"] == "api").unwrap()["config"].clone();
    assert_eq!(api_config["mount"], json!({ "service": "web", "path": "/api" }));

    // Run-time URLs: the environment's (web's) everywhere, the service's own when public.
    let desired = c.desired(&c.node).await;
    let web_env = &of_service(&desired, "web")[0]["spec"]["env"];
    assert_eq!(web_env["OXARIUM_URL"], format!("https://{web_host}"));
    assert_eq!(web_env["OXARIUM_SERVICE_URL"], format!("https://{web_host}"));
    let api_env = &of_service(&desired, "api")[0]["spec"]["env"];
    assert_eq!(api_env["OXARIUM_URL"], format!("https://{web_host}"));
    assert!(api_env.get("OXARIUM_SERVICE_URL").is_none(), "{api_env}");

    // A mount on a private target is refused.
    let bad = "[services.web]\nkind = \"web\"\npublic = false\n[services.api]\nkind = \"api\"\n\
               mount = { service = \"web\", path = \"/api\" }\n";
    let r = c.deploy(owner, prod, json!({ "web": image("web", 2), "api": image("api", 2) }), Some(bad)).await;
    assert!(r.status.is_client_error() || r.body["status"] == "failed", "{}", r.text);
    std::fs::remove_dir_all(&dir).ok();
}

/// Iteration 8 (RTO): a compute node holds the current image of apps placed
/// on other nodes of its pool, with the pull credential, so a reschedule
/// does not wait for a pull; never what it runs itself.
#[tokio::test]
async fn compute_nodes_prefetch_the_images_of_apps_elsewhere() {
    let c = Cluster::start().await;
    let (app, owner) = (&c.app, &c.owner.auth);
    let (_, prod) = app.create_project(owner, c.owner.workspace_id, "Shop").await;
    c.released(prod, json!({ "web": image("web", 1) }), Some(WEB_ONLY)).await;
    let mine = c.desired(&c.node).await;
    assert!(mine.get("prefetch").is_none(), "the node runs it: {mine}");

    let second = c.app.ready_node(&c.fleet, owner, "compute", "compute-2").await;
    let other = c.desired(&second).await;
    let list = other["prefetch"].as_array().cloned().unwrap_or_default();
    assert_eq!(list.len(), 1, "{other}");
    assert_eq!(list[0]["image"], image("web", 1));
    assert_eq!(list[0]["kind"], "app");
    assert!(list[0].get("secret_env").is_none(), "only the image and its pull credential");
    assert!(oxarium_backend::fleet::prefetch::refresh(&app.state).await.unwrap() >= 1);
    assert_eq!(oxarium_backend::fleet::prefetch::refresh(&app.state).await.unwrap(), 0);
}

/// OB-01: a service's series in one environment, from the HTTP router's
/// counters and the agent's app instance reports.
#[tokio::test]
async fn service_metrics_from_router_and_agent_reports() {
    let c = Cluster::start().await;
    let (app, owner) = (&c.app, &c.owner.auth);
    let (project, prod) = app.create_project(owner, c.owner.workspace_id, "Graphs").await;
    let host = format!("web-{}.{APPS_DOMAIN}", c.project_ref(project).await);
    let images = json!({ "web": image("web", 1), "api": image("api", 1), "jobs": image("jobs", 1) });
    c.deploy(owner, prod, images, Some(WEB_API_JOBS)).await.assert(StatusCode::CREATED, "");
    // Services start in order (jobs, api, web): run until web is placed and
    // has reported twice (5 millicores and 64 MiB each time).
    let mut desired = Value::Null;
    for _ in 0..5 {
        c.settle().await;
        desired = c.run(&c.node).await;
        if !of_service(&desired, "web").is_empty() {
            break;
        }
    }
    c.settle().await;
    let desired = if of_service(&desired, "web").is_empty() { desired } else { c.run(&c.node).await };
    let services = app.get(&format!("/v1/projects/{project}/services"), owner).await.body;
    let web = services["data"].as_array().unwrap().iter().find(|s| s["name"] == "web").unwrap()["id"].clone();
    let path = format!("/v1/services/{}/metrics", web.as_str().unwrap());

    app.get(&path, owner).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    app.get(&format!("{path}?environment_id={prod}&range=2h"), owner)
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    let other = Uuid::now_v7();
    app.get(&format!("{path}?environment_id={other}"), owner).await.assert(StatusCode::NOT_FOUND, "not_found");

    // A third sample: two restarts, 15 millicores, 80 MiB.
    let webs = of_service(&desired, "web");
    assert_eq!(webs.len(), 1, "{desired}");
    let inst = webs[0].clone();
    let id = inst["id"].as_str().unwrap();
    let restarted = json!([{
        "id": id, "generation": inst["generation"], "state": "running", "restarts": 2, "healthy": true,
        "started_at": "2026-01-01T00:00:00Z", "address": address_of(id),
        "app": { "connections": 0, "memory_bytes": 80 << 20, "cpu_millis": 15 },
    }]);
    c.node.report(desired["generation"].as_i64().unwrap(), restarted, json!([])).await.assert(200, "");
    // Two router reports: counts add up, latency keeps the worst.
    let runtime = c.router.snapshot().await.service_for(&host).unwrap()["id"].clone();
    for (requests, errors, p95) in [(12, 1, 20), (8, 0, 30)] {
        c.router
            .report(json!([{ "id": runtime, "requests": requests, "status_2xx": requests - errors,
                             "status_5xx": errors, "bytes_in": 100, "bytes_out": 1000, "latency_p50_ms": 4,
                             "latency_p95_ms": p95, "wakes": { "count": 1, "p50_ms": 300, "p95_ms": 400, "max_ms": 500 } }]))
            .await
            .assert(204, "");
    }

    let r = app.get(&format!("{path}?environment_id={prod}&range=1h"), owner).await;
    r.assert(StatusCode::OK, "");
    let m = &r.body;
    assert_eq!((&m["service_id"], &m["environment_id"], &m["step_s"]), (&web, &json!(prod), &json!(60)));
    assert_eq!(m["at"].as_array().unwrap().len(), 60);
    let values = |k: &str| -> Vec<i64> { m[k].as_array().unwrap().iter().filter_map(Value::as_i64).collect() };
    let sum = |k: &str| values(k).iter().sum::<i64>();
    let max = |k: &str| values(k).into_iter().max().unwrap_or(0);
    assert_eq!(sum("requests"), 20, "{m}");
    assert_eq!(sum("errors_5xx"), 1);
    assert_eq!(sum("bytes_out"), 2000);
    assert_eq!(sum("wakes"), 2);
    assert_eq!(max("latency_p95_ms"), 30);
    assert_eq!(max("latency_p50_ms"), 4);
    assert_eq!(sum("restarts"), 2);
    assert_eq!(max("memory_bytes"), 80 << 20);
    let cpu = max("cpu_millis");
    assert!((5..=15).contains(&cpu), "the mean of the samples: {m}");
    assert_eq!(m["cpu_millis"][0], Value::Null, "nothing reported an hour ago");
    let states: Vec<&str> = m["states"].as_array().unwrap().iter().map(|s| s["state"].as_str().unwrap()).collect();
    assert_eq!(states.last(), Some(&"running"), "{m}");

    // Hours: an old minute rolled up; 30d reads it, and this hour's minutes.
    sqlx::query(
        "INSERT INTO service_metrics (runtime_id, step_s, bucket, requests) \
         VALUES ($1, 60, date_trunc('hour', now()) - interval '2 hours' + interval '5 minutes', 7)",
    )
    .bind(Uuid::parse_str(runtime.as_str().unwrap()).unwrap())
    .execute(&app.db)
    .await
    .unwrap();
    let mut conn = app.db.acquire().await.unwrap();
    oxarium_backend::repo::service_metrics::roll_up(&mut conn).await.unwrap();
    drop(conn);
    let m = app.get(&format!("{path}?environment_id={prod}&range=30d"), owner).await.body;
    assert_eq!(m["step_s"], 3600);
    let n = m["at"].as_array().unwrap().len();
    assert_eq!(n, 720);
    assert_eq!(m["requests"][n - 3], 7, "the rolled-up hour: {m}");
}

/// `ACME_HOSTS=true`: the default hostname of a service gets a certificate for exactly its name
/// through the issuer (challenge first, then the certificate), and its route names it.
#[tokio::test]
async fn platform_hosts_get_their_own_certificates() {
    let _ = logs();
    let c = Cluster::start_with(|env| {
        env.insert("ACME_DIRECTORY_URL".to_owned(), "https://ca.example/directory".to_owned());
        env.insert("ACME_HOSTS".to_owned(), "true".to_owned());
    })
    .await;
    let app = &c.app;
    let issuer = Arc::new(FakeIssuer::default());
    app.state.compute.domains.set_issuer(issuer.clone());
    let owner = &c.owner.auth;
    let (project, prod) = app.create_project(owner, c.owner.workspace_id, "shop").await;
    let project_ref = c.project_ref(project).await;
    c.released(prod, json!({ "web": image("web", 1) }), Some(WEB_ONLY)).await;
    let host = format!("web-{project_ref}.{APPS_DOMAIN}");
    let sweep = || {
        oxarium_backend::compute::platform_hosts::sweep(
            &app.state,
            tokio::time::Instant::now() + std::time::Duration::from_secs(50),
        )
    };
    let due_now = || async {
        sqlx::query("UPDATE platform_hosts SET next_check_at = now()").execute(&app.owner_db).await.unwrap();
    };

    // A server whose router does not run yet: the CA is not asked, the names stay due.
    let router = |state: &'static str| async move {
        sqlx::query("UPDATE instances i SET state = $1 FROM system_workloads w WHERE w.id = i.workload_id AND w.name = 'http-router'")
            .bind(state)
            .execute(&app.owner_db)
            .await
            .unwrap();
    };
    router("pulling").await;
    sweep().await;
    assert!(issuer.asked.lock().unwrap().is_empty(), "nobody would answer the CA");
    let due: i64 = sqlx::query_scalar("SELECT count(*) FROM platform_hosts WHERE next_check_at <= now()")
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    assert!(due > 0, "taken up at the next round");
    router("running").await;

    // First sweep: the name is taken up and its challenge published for the routers.
    sweep().await;
    let (status, cert): (String, Option<Uuid>) =
        sqlx::query_as("SELECT status, certificate_id FROM platform_hosts WHERE hostname = $1")
            .bind(&host)
            .fetch_one(&app.owner_db)
            .await
            .unwrap();
    assert_eq!((status.as_str(), cert), ("issuing", None));
    let routes = c.router.snapshot().await;
    assert!(
        routes.0["acme_challenges"].as_array().unwrap().iter().any(|ch| ch["hostname"] == host.as_str()),
        "{}",
        routes.0["acme_challenges"]
    );
    assert_eq!(routes.host(&host).unwrap()["certificate_id"], Value::Null);

    // Next step: the certificate; the route names it and the challenge is gone.
    due_now().await;
    sweep().await;
    let (status, cert): (String, Option<Uuid>) =
        sqlx::query_as("SELECT status, certificate_id FROM platform_hosts WHERE hostname = $1")
            .bind(&host)
            .fetch_one(&app.owner_db)
            .await
            .unwrap();
    assert_eq!(status, "active");
    let cert = cert.expect("a certificate");
    let routes = c.router.snapshot().await;
    assert_eq!(routes.host(&host).unwrap()["certificate_id"], cert.to_string());
    assert!(!routes.0["acme_challenges"].as_array().unwrap().iter().any(|ch| ch["hostname"] == host.as_str()));
    let names: Vec<String> = sqlx::query_scalar("SELECT unnest(names) FROM certificates WHERE id = $1")
        .bind(cert)
        .fetch_all(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(names, std::slice::from_ref(&host));

    // Not due: nothing is asked again.
    let asked = issuer.asked.lock().unwrap().get(&host).copied();
    sweep().await;
    assert_eq!(issuer.asked.lock().unwrap().get(&host).copied(), asked);

    // A name that went away takes the order under way along: should it come back, it starts anew.
    let gone = format!("gone-{project_ref}.{APPS_DOMAIN}");
    for sql in [
        "INSERT INTO platform_hosts (hostname) VALUES ($1)",
        "INSERT INTO acme_orders (hostname, directory_url, order_url, finalize_url, challenges, key_key_id, key_sealed) \
         VALUES ($1, 'https://ca.example/dir', 'o', 'f', '[]', 'k1', '\\x00')",
    ] {
        sqlx::query(sql).bind(&gone).execute(&app.owner_db).await.unwrap();
    }
    sweep().await;
    let orders: i64 = sqlx::query_scalar("SELECT count(*) FROM acme_orders").fetch_one(&app.owner_db).await.unwrap();
    assert_eq!(orders, 0);
}

/// The sweep takes a step the CA is waiting on again within the same minute: one sweep takes a
/// platform host from new to active (challenge, then the certificate 5 s later), and another one
/// renews it, also when the CA still knows the name and there is no challenge to publish.
#[tokio::test]
async fn one_sweep_takes_a_certificate_through_its_steps() {
    let _ = logs();
    let c = Cluster::start_with(|env| {
        env.insert("ACME_DIRECTORY_URL".to_owned(), "https://ca.example/directory".to_owned());
        env.insert("ACME_HOSTS".to_owned(), "true".to_owned());
    })
    .await;
    let app = &c.app;
    let issuer = Arc::new(FakeIssuer::default());
    app.state.compute.domains.set_issuer(issuer.clone());
    let (project, prod) = app.create_project(&c.owner.auth, c.owner.workspace_id, "rounds").await;
    let host = format!("web-{}.{APPS_DOMAIN}", c.project_ref(project).await);
    c.released(prod, json!({ "web": image("web", 1) }), Some(WEB_ONLY)).await;
    let started = std::time::Instant::now();
    oxarium_backend::compute::domains::maintenance(&app.state).await;
    let status: String = sqlx::query_scalar("SELECT status FROM platform_hosts WHERE hostname = $1")
        .bind(&host)
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(status, "active", "one sweep, two steps");
    assert_eq!(issuer.asked.lock().unwrap().get(&host).copied(), Some(2));
    assert!(started.elapsed() < std::time::Duration::from_secs(20), "{:?}", started.elapsed());

    issuer.known.store(true, std::sync::atomic::Ordering::Relaxed);
    sqlx::query("UPDATE platform_hosts SET next_check_at = now() WHERE hostname = $1")
        .bind(&host)
        .execute(&app.owner_db)
        .await
        .unwrap();
    oxarium_backend::compute::domains::maintenance(&app.state).await;
    assert_eq!(issuer.asked.lock().unwrap().get(&host).copied(), Some(4), "one sweep renews");
}

/// A name that the CA could not reach is asked for once more after half a minute, then after a quarter
/// of an hour, then after as long as it has been known, once a day at last: a DNS record set after the
/// install is enough. Where the CA takes no more orders there is no second one after half a minute.
#[tokio::test]
async fn a_failed_platform_host_is_asked_for_again_soon_then_rarely() {
    use oxarium_backend::compute::domains::{BoxFut, Issued, Issuer};
    use oxarium_backend::state::AppState;
    struct Unreachable(Arc<std::sync::atomic::AtomicBool>);
    impl Issuer for Unreachable {
        fn issue<'a>(&'a self, _: &'a AppState, _: &'a str) -> BoxFut<'a, Issued> {
            let limited = self.0.load(std::sync::atomic::Ordering::Relaxed);
            Box::pin(async move {
                if limited {
                    return Issued::Limited("too many certificates".into());
                }
                Issued::Failed("acme_failed", "DNS problem: NXDOMAIN".into())
            })
        }
        fn revoke<'a>(&'a self, _: &'a AppState, _: &'a str) -> BoxFut<'a, ()> {
            Box::pin(async {})
        }
    }
    let c = Cluster::start_with(|env| {
        env.insert("ACME_DIRECTORY_URL".to_owned(), "https://ca.example/directory".to_owned());
        env.insert("ACME_HOSTS".to_owned(), "true".to_owned());
    })
    .await;
    let app = &c.app;
    let limited = Arc::new(std::sync::atomic::AtomicBool::new(false));
    app.state.compute.domains.set_issuer(Arc::new(Unreachable(limited.clone())));
    let (project, prod) = app.create_project(&c.owner.auth, c.owner.workspace_id, "later").await;
    let host = format!("web-{}.{APPS_DOMAIN}", c.project_ref(project).await);
    c.released(prod, json!({ "web": image("web", 1) }), Some(WEB_ONLY)).await;
    // How many minutes the name waits for its next try after a failure.
    let fails = async || {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(50);
        oxarium_backend::compute::platform_hosts::sweep(&app.state, deadline).await;
        let (status, minutes): (String, f64) = sqlx::query_as(
            "SELECT status, extract(epoch FROM next_check_at - updated_at)::float8 / 60 \
               FROM platform_hosts WHERE hostname = $1",
        )
        .bind(&host)
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
        assert_eq!(status, "failed");
        (minutes * 10.0).round() / 10.0
    };
    // The same when it has been known for `known`.
    let waits = async |known: &'static str| {
        sqlx::query("UPDATE platform_hosts SET created_at = now() - $1::interval, next_check_at = now()")
            .bind(known)
            .execute(&app.owner_db)
            .await
            .unwrap();
        fails().await
    };
    assert_eq!(fails().await, 0.5, "the first failure");
    assert_eq!(waits("40 seconds").await, 15.0, "at least a quarter of an hour");
    assert_eq!(waits("3 hours").await, 180.0, "as long as it has been known");
    assert_eq!(waits("40 days").await, 1440.0, "a day at most");

    // As a name that nothing was asked for yet.
    let anew = "UPDATE platform_hosts SET status = 'issuing', status_message = NULL";
    sqlx::query(anew).execute(&app.owner_db).await.unwrap();
    limited.store(true, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(waits("40 seconds").await, 15.0, "no second order where the CA takes none");
}

/// The status page's app routing reading: a router rolling to a new generation (its previous one
/// serves meanwhile) is no outage for 3 minutes; a failed one, or a stuck rollout, is.
#[tokio::test]
async fn a_router_rollout_is_not_an_outage_on_the_status_page() {
    let c = Cluster::start().await;
    let db = &c.app.owner_db;
    let reading = || async {
        let mut conn = db.acquire().await.unwrap();
        oxarium_backend::status::check(&mut conn, "app_routing").await.unwrap()
    };
    assert_eq!(reading().await, "operational");
    let roll = |state: &'static str, ago_s: i64| async move {
        sqlx::query(
            "UPDATE instances i SET state = $1, generation = i.generation + 1, \
                    generation_since = now() - make_interval(secs => $2) \
               FROM system_workloads w WHERE w.id = i.workload_id AND w.name = 'http-router'",
        )
        .bind(state)
        .bind(ago_s as f64)
        .execute(db)
        .await
        .unwrap();
    };
    // Placed long ago (the rollout comes after the placement).
    sqlx::query("UPDATE instances SET created_at = now() - interval '1 hour'").execute(db).await.unwrap();
    for state in ["pending", "pulling", "starting"] {
        roll(state, 5).await;
        assert_eq!(reading().await, "operational", "{state}: the previous generation serves");
    }
    roll("pulling", 200).await;
    assert_eq!(reading().await, "outage", "a rollout stuck for over 3 minutes");
    roll("failed", 5).await;
    assert_eq!(reading().await, "outage", "a failed instance is down at once");
}

/// Compute sizes follow the workspace's plan (compute.md "Compute sizes", prd.md "Cloud
/// plans"): Free keeps nano, Pro picks up to the included micro at once and keeps a larger
/// add-on size pending until it is paid.
#[tokio::test]
async fn compute_sizes_follow_the_plan() {
    let c = Cluster::start_with(|env| {
        env.insert("PLATFORM_BILLING".to_owned(), "on".to_owned());
    })
    .await;
    let (app, owner) = (&c.app, &c.owner.auth);
    let ws = c.owner.workspace_id;
    let (_, prod) = app.create_project(owner, ws, "Shop").await;
    c.released(prod, json!({ "web": image("web", 1) }), Some(WEB_ONLY)).await;
    let service_id = uuid_at(&c.runtime(prod, "web").await, "/service_id");
    let path = format!("/v1/environments/{prod}/services/{service_id}");

    // The catalog, and what each size is on Free.
    let sizes = app.get(&format!("/v1/compute/sizes?workspace_id={ws}"), owner).await;
    sizes.assert(StatusCode::OK, "");
    let row = |name: &str| sizes.body["data"].as_array().unwrap().iter().find(|s| s["name"] == name).unwrap().clone();
    assert_eq!(row("micro")["label"], "1 vCPU · 1 GB RAM");
    assert_eq!(
        (&row("nano")["availability"], &row("micro")["availability"]),
        (&json!("included"), &json!("not_allowed"))
    );
    let anyone = app.get("/v1/compute/sizes", owner).await;
    assert_eq!(anyone.body["data"][0]["availability"], Value::Null, "no workspace, no plan");

    // Free: the size is fixed; resources are the size's to set.
    let r = app.patch(&path, owner, json!({ "size": "micro" })).await;
    r.assert(StatusCode::FORBIDDEN, "plan_required");
    assert_eq!(r.body["errors"][0]["field"], "size");
    let r = app.patch(&path, owner, json!({ "resources": { "cpu_millis": 500, "memory_bytes": 512 << 20 } })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    assert_eq!(r.body["errors"][0], json!({ "field": "resources", "code": "not_supported" }));
    app.patch(&path, owner, json!({ "size": "huge" }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    let r = app.patch(&path, owner, json!({ "size": "nano" })).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["size"], "nano");
    assert_eq!(r.body["resources"], json!({ "cpu_millis": 500, "memory_bytes": 512 << 20 }));

    // Pro: micro at once, a larger size waits for its payment, micro again ends the wait.
    app.post(&format!("/v1/admin/workspaces/{ws}/plan"), owner, json!({ "plan": "pro" }))
        .await
        .assert(StatusCode::OK, "");
    let sizes = app.get(&format!("/v1/compute/sizes?workspace_id={ws}"), owner).await;
    let large = sizes.body["data"].as_array().unwrap().iter().find(|s| s["name"] == "large").unwrap().clone();
    assert_eq!((&large["availability"], &large["monthly_price"]), (&json!("add_on"), &json!(200_000)));
    let r = app.patch(&path, owner, json!({ "size": "micro" })).await;
    r.assert(StatusCode::OK, "");
    assert_eq!((&r.body["size"], &r.body["size_pending"]), (&json!("micro"), &Value::Null));
    assert_eq!(r.body["resources"], json!({ "cpu_millis": 1000, "memory_bytes": 1 << 30 }));
    let r = app.patch(&path, owner, json!({ "size": "large" })).await;
    r.assert(StatusCode::OK, "");
    assert_eq!((&r.body["size"], &r.body["size_pending"]), (&json!("micro"), &json!("large")));
    assert_eq!(r.body["resources"]["cpu_millis"], 1000, "nothing changes before the payment");
    let r = app.patch(&path, owner, json!({ "size": "micro" })).await;
    assert_eq!((&r.body["size"], &r.body["size_pending"]), (&json!("micro"), &Value::Null));

    // A paid add-on (large) to one costing no more (medium): at once, no refund.
    sqlx::query("UPDATE service_runtimes SET size = 'large', cpu_millis = 4000, memory_bytes = 8589934592")
        .execute(&app.owner_db)
        .await
        .unwrap();
    let r = app.patch(&path, owner, json!({ "size": "medium" })).await;
    r.assert(StatusCode::OK, "");
    assert_eq!((&r.body["size"], &r.body["size_pending"]), (&json!("medium"), &Value::Null), "{}", r.text);
    assert_eq!(r.body["resources"], json!({ "cpu_millis": 2000, "memory_bytes": 4_i64 << 30 }));
    let r = app.patch(&path, owner, json!({ "size": "large" })).await;
    assert_eq!((&r.body["size"], &r.body["size_pending"]), (&json!("medium"), &json!("large")), "costs more");

    // Enterprise is billed by contract: any size at once.
    app.post(&format!("/v1/admin/workspaces/{ws}/plan"), owner, json!({ "plan": "enterprise" }))
        .await
        .assert(StatusCode::OK, "");
    let r = app.patch(&path, owner, json!({ "size": "large" })).await;
    assert_eq!((&r.body["size"], &r.body["size_pending"]), (&json!("large"), &Value::Null), "{}", r.text);

    // Signed in only.
    app.get("/v1/compute/sizes", &Auth::None).await.assert(StatusCode::UNAUTHORIZED, "unauthenticated");
}

/// Admin console (admin.md): operators see every service with its node, and suspend a project:
/// its routes answer 503 and new deployments 409 until it is resumed.
#[tokio::test]
async fn operators_see_compute_and_suspend_projects() {
    let c = Cluster::start().await;
    let app = &c.app;
    let owner = &c.owner.auth;
    let (project, prod) = app.create_project(owner, c.owner.workspace_id, "Acme Shop").await;
    let r#ref = c.project_ref(project).await;
    c.released(prod, json!({ "web": image("web", 1) }), Some(WEB_ONLY)).await;
    let host = format!("web-{ref}.{APPS_DOMAIN}");
    let member = app.add_member(owner, c.owner.workspace_id, "dev@example.com", "admin").await;

    // Not an operator: 404.
    for path in
        ["/v1/admin/compute".to_owned(), "/v1/admin/projects".to_owned(), format!("/v1/admin/projects/{project}")]
    {
        app.get(&path, &member.auth).await.assert(StatusCode::NOT_FOUND, "not_found");
    }
    let suspend = format!("/v1/admin/projects/{project}/suspend");
    app.post(&suspend, &member.auth, json!({ "confirm_name": r#ref, "reason": "x" }))
        .await
        .assert(StatusCode::NOT_FOUND, "not_found");

    // Compute: the service in prod, its size and the node it runs on.
    let compute = app.get("/v1/admin/compute?kind=service&q=ACME", owner).await;
    compute.assert(StatusCode::OK, "");
    let rows = compute.body["data"].as_array().unwrap();
    let web = rows.iter().find(|r| r["name"] == "web").expect("the web service");
    assert_eq!((&web["project"]["ref"], &web["environment"]["id"]), (&json!(r#ref), &json!(prod)), "{web}");
    assert_eq!(web["status"], "running", "{web}");
    let size: Option<String> = sqlx::query_scalar("SELECT size FROM service_runtimes WHERE environment_id = $1")
        .bind(prod)
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(web["size"], json!(size), "the size the service bought: {web}");
    let node = &web["instances"][0]["node"];
    assert_eq!(node["hostname"], "compute-1", "{web}");
    let on_node = app.get(&format!("/v1/admin/compute?node_id={}", node["id"].as_str().unwrap()), owner).await;
    assert!(on_node.body["data"].as_array().unwrap().iter().any(|r| r["name"] == "web"));
    let on_other = app.get(&format!("/v1/admin/compute?node_id={}", Uuid::now_v7()), owner).await;
    assert!(on_other.body["data"].as_array().unwrap().is_empty());
    app.get("/v1/admin/compute?kind=vm", owner).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");

    // Projects: search by ref, detail with environments and compute.
    let list = app.get(&format!("/v1/admin/projects?q={ref}"), owner).await;
    assert_eq!(list.body["data"][0]["id"], json!(project));
    assert_eq!(list.body["data"][0]["services"], 1);
    let detail = app.get(&format!("/v1/admin/projects/{project}"), owner).await;
    detail.assert(StatusCode::OK, "");
    assert!(detail.body["environments_list"].as_array().unwrap().iter().any(|e| e["id"] == json!(prod)));
    assert_eq!(detail.body["compute"][0]["name"], "web");

    // Suspend: the ref typed exactly and a reason.
    app.post(&suspend, owner, json!({ "confirm_name": "acme", "reason": "abuse" }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "confirmation_mismatch");
    let done = app.post(&suspend, owner, json!({ "confirm_name": r#ref, "reason": "abuse" })).await;
    done.assert(StatusCode::OK, "");
    assert!(done.body["suspended_at"].is_string());
    app.post(&suspend, owner, json!({ "confirm_name": r#ref, "reason": "abuse" }))
        .await
        .assert(StatusCode::CONFLICT, "conflict");
    assert_eq!(c.router.snapshot().await.service_for(&host).unwrap()["status"], "suspended");
    c.deploy(owner, prod, json!({ "web": image("web", 2) }), Some(WEB_ONLY))
        .await
        .assert(StatusCode::CONFLICT, "project_suspended");
    let suspended = app.get("/v1/admin/projects?suspended=true", owner).await;
    assert_eq!(suspended.body["data"].as_array().unwrap().len(), 1);

    // Resume: routes serve again and deployments are accepted.
    let resume = format!("/v1/admin/projects/{project}/resume");
    app.post(&resume, owner, json!({ "reason": "paid" })).await.assert(StatusCode::OK, "");
    assert_eq!(c.router.snapshot().await.service_for(&host).unwrap()["status"], "active");
    c.deploy(owner, prod, json!({ "web": image("web", 2) }), Some(WEB_ONLY)).await.assert(StatusCode::CREATED, "");
    let audit = app.get("/v1/admin/audit", owner).await;
    let actions: Vec<&str> = audit.body["data"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["action"].as_str())
        .filter(|a| a.starts_with("admin.project."))
        .collect();
    assert_eq!(actions, ["admin.project.resumed", "admin.project.suspended"]);
}

/// Free-tier safety (prd.md "Cloud plans", compute.md "Plan limits"): a Free web service with
/// no request for a week is paused after a notice a day before; a request in between keeps it;
/// visits never wake it, the owner's resume does; Pro never pauses.
#[tokio::test]
async fn idle_free_services_are_paused_and_resumed_by_the_owner() {
    let c = Cluster::start_with(|env| {
        env.insert("PLATFORM_BILLING".to_owned(), "on".to_owned());
    })
    .await;
    let (app, owner) = (&c.app, &c.owner.auth);
    let ws = c.owner.workspace_id;
    let (project, prod) = app.create_project(owner, ws, "Idle").await;
    c.released(prod, json!({ "web": image("web", 1) }), Some(WEB_ONLY)).await;
    let rt = c.runtime(prod, "web").await;
    let (runtime_id, service_id) = (
        sqlx::query_scalar::<_, Uuid>("SELECT id FROM service_runtimes WHERE environment_id = $1")
            .bind(prod)
            .fetch_one(&app.owner_db)
            .await
            .unwrap(),
        uuid_at(&rt, "/service_id"),
    );
    let host = format!("web-{}.{APPS_DOMAIN}", c.project_ref(project).await);
    let idle_for = |days: &'static str| async move {
        sqlx::query("UPDATE service_runtimes SET activity_since = now() - $2::interval WHERE id = $1")
            .bind(runtime_id)
            .bind(days)
            .execute(&app.owner_db)
            .await
            .unwrap();
    };
    let sweep = || async { oxarium_backend::platform::free::pause_idle(&app.state).await.unwrap() };
    let audit = |action: &'static str| async move {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM audit_events WHERE action = $1")
            .bind(action)
            .fetch_one(&app.owner_db)
            .await
            .unwrap()
    };

    // Not idle long enough: nothing. Six days: the notice, pausing a day later.
    idle_for("5 days").await;
    assert_eq!(sweep().await, 0);
    assert_eq!(c.runtime(prod, "web").await["pause_at"], Value::Null);
    idle_for("6 days 1 hour").await;
    assert_eq!(sweep().await, 0);
    let web = c.runtime(prod, "web").await;
    let pause_at =
        time::OffsetDateTime::parse(web["pause_at"].as_str().unwrap(), &time::format_description::well_known::Rfc3339)
            .unwrap();
    let left = pause_at - time::OffsetDateTime::now_utc();
    assert!(left > time::Duration::hours(23) && left <= time::Duration::days(1), "{web}");
    assert_eq!(audit("service.pause_warning").await, 1);

    // A request after the notice keeps it running.
    sqlx::query("INSERT INTO http_service_stats (runtime_id, last_request_at) VALUES ($1, now())")
        .bind(runtime_id)
        .execute(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(sweep().await, 0);
    assert_eq!(c.runtime(prod, "web").await["pause_at"], Value::Null);
    assert_eq!(audit("service.pause_canceled").await, 1);

    // A week without requests: paused. Its instances leave and routes stop waking it.
    sqlx::query("UPDATE http_service_stats SET last_request_at = now() - interval '6 days 2 hours'")
        .execute(&app.owner_db)
        .await
        .unwrap();
    idle_for("8 days").await;
    assert_eq!(sweep().await, 0, "first the notice");
    sqlx::query("UPDATE service_runtimes SET pause_at = now() - interval '1 minute' WHERE id = $1")
        .bind(runtime_id)
        .execute(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(sweep().await, 1);
    let web = c.runtime(prod, "web").await;
    assert_eq!(web["status"], "paused", "{web}");
    assert!(web["paused_at"].is_string() && web["pause_at"].is_null(), "{web}");
    c.settle().await;
    c.drain_out().await;
    let web = c.runtime(prod, "web").await;
    assert_eq!(web["instances"].as_array().unwrap().len(), 0, "no instances while paused: {web}");
    let routes = c.router.snapshot().await;
    assert_eq!(routes.service_for(&host).unwrap()["status"], "suspended", "visits do not wake it");

    // The owner's click brings it back.
    let path = format!("/v1/environments/{prod}/services/{service_id}/resume");
    let r = app.post(&path, owner, json!({})).await;
    r.assert(StatusCode::OK, "");
    assert!(r.body["paused_at"].is_null(), "{}", r.text);
    assert_eq!(audit("service.resumed").await, 1);
    c.settle().await;
    let routes = c.router.snapshot().await;
    assert_eq!(routes.service_for(&host).unwrap()["status"], "active");
    let placed = c.desired(&c.node).await;
    assert!(!placed["instances"].as_array().unwrap().is_empty(), "the service runs again: {placed}");
    assert_eq!(sweep().await, 0, "a resumed service starts a new week");

    // Pro never pauses.
    app.post(&format!("/v1/admin/workspaces/{ws}/plan"), owner, json!({ "plan": "pro" }))
        .await
        .assert(StatusCode::OK, "");
    idle_for("30 days").await;
    sqlx::query("UPDATE http_service_stats SET last_request_at = NULL").execute(&app.owner_db).await.unwrap();
    assert_eq!(sweep().await, 0);
    assert_eq!(c.runtime(prod, "web").await["pause_at"], Value::Null, "no notice on Pro");
}

/// Migration 0094: Free services still at the old default (300 s) move to the new one; a value
/// someone chose for that environment stays.
#[tokio::test]
async fn old_free_sleep_default_moves_to_the_new_one() {
    let c = Cluster::start().await;
    let (app, owner) = (&c.app, &c.owner.auth);
    let (_, shop) = app.create_project(owner, c.owner.workspace_id, "Shop").await;
    let (_, blog) = app.create_project(owner, c.owner.workspace_id, "Blog").await;
    c.released(shop, json!({ "web": image("web", 1) }), Some(WEB_ONLY)).await;
    c.released(blog, json!({ "web": image("web", 1) }), Some(WEB_ONLY)).await;
    let (chosen, defaulted) = (c.runtime(shop, "web").await, c.runtime(blog, "web").await);
    assert_eq!(defaulted["sleep_after_s"], 1800, "the new default");
    let path = format!("/v1/environments/{shop}/services/{}", uuid_at(&chosen, "/service_id"));
    app.patch(&path, owner, json!({ "sleep_after_s": 300 })).await.assert(StatusCode::OK, "");
    sqlx::query("UPDATE service_runtimes SET sleep_after_s = 300 WHERE service_id = $1 AND environment_id = $2")
        .bind(uuid_at(&defaulted, "/service_id"))
        .bind(blog)
        .execute(&app.owner_db)
        .await
        .unwrap();

    sqlx::raw_sql(include_str!("../migrations/0094_free_sleep_defaults.sql")).execute(&app.owner_db).await.unwrap();
    assert_eq!(c.runtime(shop, "web").await["sleep_after_s"], 300, "chosen in that environment");
    assert_eq!(c.runtime(blog, "web").await["sleep_after_s"], 1800, "was the default");
}
