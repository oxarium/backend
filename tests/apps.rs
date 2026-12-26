//! Apps from docker-compose files (apps.md) on a server of somebody's own, which the test plays: its agent, its HTTP
//! router, and the registry that the images come from. An install goes the whole way here, from the text of a file to
//! an address that leads to a container.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use common::agent::SimAgent;
use common::http_router::{HttpRouterSim, Routes};
use common::web::{Answer, FakeWeb, Seen};
use common::{TestApp, User};
use http::StatusCode;
use oxarium_backend::compute::controller;
use oxarium_backend::crypto::sha256;
use oxarium_backend::fleet::scheduler;
use serde_json::{Value, json};
use uuid::Uuid;

/// A web page with a database of its own, which is set up before the page starts. `REGISTRY` is the test's.
const NOTES: &str = "
services:
  web:
    image: REGISTRY/acme/web:1
    ports: ['8080:3000']
    environment:
      DATABASE_URL: postgres://notes:${DB_PASSWORD}@db:5432/notes
      PUBLIC_URL: ${PUBLIC_URL:-http://localhost}
    volumes: [files:/files]
    depends_on:
      db: { condition: service_healthy }
      setup: { condition: service_completed_successfully }
  setup:
    image: REGISTRY/acme/web:1
    command: [migrate]
    environment:
      DATABASE_URL: postgres://notes:${DB_PASSWORD}@db:5432/notes
    depends_on:
      db: { condition: service_healthy }
  db:
    image: REGISTRY/acme/database:17
    environment:
      POSTGRES_USER: notes
      POSTGRES_PASSWORD: ${DB_PASSWORD}
    volumes: [data:/var/lib/data]
    healthcheck: { test: [CMD-SHELL, pg_isready], interval: 5s, timeout: 5s, retries: 10 }
volumes:
  data:
  files:
";

fn digest(text: &str) -> String {
    format!("sha256:{}", data_encoding::HEXLOWER.encode(&sha256(text.as_bytes())))
}

/// A registry that has every image in one version, for this platform.
fn registry(seen: &Seen) -> Answer {
    let Some(path) = seen.path.strip_prefix("/v2/") else { return Answer::empty(404) };
    let (repository, manifest) = match (path.split_once("/manifests/"), path.split_once("/blobs/")) {
        (Some((repository, _)), _) => (repository, true),
        (_, Some((repository, _))) => (repository, false),
        _ => return Answer::empty(404),
    };
    let config = json!({ "os": "linux", "architecture": "amd64", "config": { "Cmd": [repository] } }).to_string();
    let body = if manifest {
        let layers = json!([{ "digest": digest("a layer"), "size": 32_000 }]);
        let config = json!({ "digest": digest(&config), "size": 100 });
        json!({ "schemaVersion": 2, "config": config, "layers": layers }).to_string()
    } else {
        config
    };
    Answer { status: 200, headers: vec![("docker-content-digest", digest(&body))], body: body.into_bytes() }
}

/// A stable address for each container, as an agent would give it one.
fn address_of(instance_id: &str) -> String {
    let n = Uuid::parse_str(instance_id).unwrap().as_u128();
    format!("10.90.{}.{}", (n >> 8) & 0xff, n & 0xff)
}

/// What a server is asked to run of apps: the specs of the containers by their names in the file.
#[derive(Debug)]
struct Containers(Vec<(String, Value)>);

impl Containers {
    fn of(desired: &Value) -> Self {
        let instances = desired["instances"].as_array().unwrap().iter();
        let of_apps = instances.filter(|i| i["spec"]["stack"].is_object());
        let mut all: Vec<_> = of_apps.map(|i| (name_of(i), i.clone())).collect();
        all.sort_by(|a, b| a.0.cmp(&b.0));
        Self(all)
    }

    fn names(&self) -> Vec<&str> {
        self.0.iter().map(|(name, _)| name.as_str()).collect()
    }

    #[track_caller]
    fn spec(&self, name: &str) -> &Value {
        let found: Vec<_> = self.0.iter().filter(|(n, _)| n == name).collect();
        assert_eq!(found.len(), 1, "{name}: {:?}", self.names());
        &found[0].1["spec"]
    }
}

fn name_of(instance: &Value) -> String {
    instance["spec"]["stack"]["names"][0].as_str().unwrap_or_default().to_owned()
}

struct Server {
    app: TestApp,
    owner: User,
    node: SimAgent,
    router: HttpRouterSim,
    registry: FakeWeb,
    /// What the agent says of a container that does not go well, by its name in the file.
    goes: Mutex<HashMap<&'static str, Value>>,
}

impl Server {
    async fn start() -> Self {
        let web = FakeWeb::start().await;
        web.on(registry);
        let host = web.host.clone();
        let app = TestApp::spawn_with(|env| {
            env.insert("APPS_DOMAIN".to_owned(), "apps.example.test".to_owned());
            env.insert("HTTP_ROUTER_IMAGE".to_owned(), "registry.example/http-router:0.4.0".to_owned());
            env.insert("OUTBOUND_ALLOW_HOSTS".to_owned(), host);
        })
        .await;
        let owner = app.setup_owner().await;
        let fleet = app.start_fleet().await;
        oxarium_backend::compute::startup(&app.state).await.unwrap();

        let token = app.join_token(&owner.auth, "system").await.body["token"].as_str().unwrap().to_owned();
        let mut node = app.agent(&fleet);
        node.version = "0.6.0-sim".to_owned();
        node.join(&token, "server-1").await.assert(201, "");
        node.report(0, json!([]), json!([])).await.assert(200, "");
        let mut skipped = true;
        for _ in 0..100 {
            skipped = scheduler::run_pass(&app.state, true).await.unwrap().skipped;
            if !skipped {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(!skipped, "somebody else schedules all the time");
        let desired = node.desired(0, 0).await.body;
        node.report_running(&desired).await.assert(200, "");
        let instances = desired["instances"].as_array().unwrap();
        let router = instances.iter().find(|i| i["spec"]["identity"] == "http-router").expect("a router");
        let router = HttpRouterSim::start(&node, router["id"].as_str().unwrap().parse().unwrap()).await;
        Self { app, owner, node, router, registry: web, goes: Mutex::default() }
    }

    /// A file with the images of this server's registry.
    fn file(&self, text: &str) -> String {
        text.replace("REGISTRY", &self.registry.host)
    }

    /// The controller goes on until nothing is due right now.
    async fn settle(&self) {
        for _ in 0..20 {
            if !controller::run_pass(&self.app.state).await.unwrap().more {
                return;
            }
        }
        panic!("the deployment controller never settles");
    }

    async fn asked(&self) -> Containers {
        let r = self.node.desired(0, 0).await;
        r.assert(200, "");
        Containers::of(&r.body)
    }

    /// The agent does what it is asked to, and says how it goes. Answers with what it was asked.
    async fn run(&self) -> Containers {
        let r = self.node.desired(0, 0).await;
        r.assert(200, "");
        let goes = self.goes.lock().unwrap().clone();
        let report = |i: &Value| {
            let id = i["id"].as_str().unwrap();
            let mut said = json!({
                "id": id, "generation": i["generation"], "state": "running", "restarts": 0,
                "healthy": if i["spec"]["health"].is_null() { Value::Null } else { json!(true) },
                "started_at": "2026-01-01T00:00:00Z", "address": address_of(id),
            });
            let job = i["spec"]["restart"] == "never";
            if job || i["desired_state"] == "stopped" {
                said["state"] = json!("stopped");
                said["healthy"] = Value::Null;
            }
            if job {
                said["app"] = json!({ "exit_code": 0 });
            }
            if let Some(other) = goes.get(name_of(i).as_str()).and_then(Value::as_object) {
                other.iter().for_each(|(key, value)| said[key] = value.clone());
            }
            said
        };
        let reports: Vec<Value> = r.body["instances"].as_array().unwrap().iter().map(report).collect();
        let generation = r.body["generation"].as_i64().unwrap();
        self.node.report(generation, Value::Array(reports), json!([])).await.assert(200, "");
        Containers::of(&r.body)
    }

    async fn deployment(&self, id: Uuid) -> Value {
        let r = self.app.get(&format!("/v1/deployments/{id}"), &self.owner.auth).await;
        r.assert(StatusCode::OK, "");
        r.body
    }

    /// Goes on until a deployment has come to its end.
    async fn finish(&self, id: Uuid) -> Value {
        for _ in 0..12 {
            self.settle().await;
            let d = self.deployment(id).await;
            if matches!(d["status"].as_str().unwrap(), "ready" | "failed" | "canceled" | "superseded") {
                return d;
            }
            self.run().await;
        }
        panic!("deployment {id} never finished: {}", self.deployment(id).await);
    }

    /// Installs an app and answers with its project, its production environment, and its deployment.
    async fn install(&self, body: Value) -> (Uuid, Uuid, Uuid) {
        let path = format!("/v1/workspaces/{}/apps", self.owner.workspace_id);
        let r = self.app.post(&path, &self.owner.auth, body).await;
        r.assert(StatusCode::CREATED, "");
        let deployment = r.id_at("/deployment_id");
        let environment = self.deployment(deployment).await["environment_id"].as_str().unwrap().parse().unwrap();
        (r.id_at("/project/id"), environment, deployment)
    }

    async fn services(&self, environment: Uuid) -> Vec<Value> {
        let r = self.app.get(&format!("/v1/environments/{environment}/services"), &self.owner.auth).await;
        r.assert(StatusCode::OK, "");
        r.body["data"].as_array().unwrap().clone()
    }
}

/// The password that a container's address of a database has.
fn password_in(spec: &Value) -> String {
    let url = spec["secret_env"]["DATABASE_URL"].as_str().unwrap();
    let rest = url.strip_prefix("postgres://notes:").unwrap_or_else(|| panic!("{url}"));
    rest.split_once('@').unwrap().0.to_owned()
}

/// Whether a text has 16 equal letters in a row, as what stands in a plan for a password that is not made yet.
fn has_a_stand_in(text: &str) -> bool {
    text.as_bytes().windows(16).any(|letters| letters.iter().all(|letter| *letter == letters[0]))
}

#[tokio::test]
async fn a_pasted_file_becomes_a_running_app() {
    let server = Server::start().await;
    let (app, owner) = (&server.app, &server.owner);
    let file = server.file(NOTES);

    // What it would make is said before anything is made.
    let path = format!("/v1/workspaces/{}/apps/check", owner.workspace_id);
    let check = app.post(&path, &owner.auth, json!({ "compose": file })).await;
    check.assert(StatusCode::OK, "");
    assert_eq!(check.body["errors"], json!([]), "{}", check.text);
    assert_eq!(check.body["web"], json!([{ "service": "web", "port": 3000 }]), "{}", check.text);
    let volumes: Vec<&str> =
        check.body["volumes"].as_array().unwrap().iter().map(|v| v["name"].as_str().unwrap()).collect();
    assert_eq!(volumes, ["data", "files"], "{}", check.text);

    let (_, environment, deployment) = server.install(json!({ "compose": file, "name": "Notes" })).await;
    // The database first, then the job that sets it up, then the page.
    for expected in [vec!["db"], vec!["db", "setup"], vec!["db", "setup", "web"]] {
        server.settle().await;
        let asked = server.run().await;
        assert_eq!(asked.names(), expected, "{}", server.deployment(deployment).await);
    }
    let d = server.finish(deployment).await;
    assert_eq!(d["status"], "ready", "{d}");

    // The job has done its work and is gone.
    server.run().await;
    server.settle().await;
    server.run().await;
    server.settle().await;
    let asked = server.asked().await;
    assert_eq!(asked.names(), ["db", "web"]);
    let (web, db) = (asked.spec("web"), asked.spec("db"));
    let password = password_in(web);
    assert!(password.len() >= 20 && !has_a_stand_in(&password), "a password that somebody could guess");
    assert_eq!(db["secret_env"], json!({ "POSTGRES_USER": "notes", "POSTGRES_PASSWORD": password }));
    // It has the environment of its file and nothing of ours, and finds the others by their names.
    assert_eq!(db["env"], json!({}));
    assert_eq!(db["stack"], json!({ "id": environment, "names": ["db"] }));
    assert_eq!(db["health"]["command"], json!(["/bin/sh", "-c", "pg_isready"]));
    assert_eq!(db["health"]["failure_threshold"], 10);
    assert_eq!(db["volumes"][0]["path"], "/var/lib/data");
    assert_eq!(web["volumes"][0]["path"], "/files");
    assert_ne!(web["volumes"][0]["id"], db["volumes"][0]["id"]);

    // The address leads to the page.
    let services = server.services(environment).await;
    let named = |name: &str| services.iter().find(|s| s["service_name"] == name).unwrap_or_else(|| panic!("{name}"));
    assert_eq!((&named("web")["status"], &named("setup")["status"]), (&json!("running"), &json!("stopped")));
    assert_eq!((&named("web")["kind"], &named("db")["kind"]), (&json!("web"), &json!("worker")));
    assert_eq!(named("db")["max_replicas"], 1);
    let url = url::Url::parse(named("web")["url"].as_str().unwrap()).unwrap();
    let routes = server.router.snapshot().await;
    let service = routes.service_for(url.host_str().unwrap()).unwrap_or_else(|| panic!("{url}: {routes:?}"));
    assert_eq!(Routes::upstreams(service).len(), 1, "{service}");

    // The same file again is another app with passwords of its own.
    let (_, _, deployment) = server.install(json!({ "compose": file, "name": "Notes too" })).await;
    let d = server.finish(deployment).await;
    assert_eq!(d["status"], "ready", "{d}");
    let asked = server.run().await;
    let passwords: Vec<String> =
        asked.0.iter().filter(|(name, _)| name == "web").map(|(_, i)| password_in(&i["spec"])).collect();
    assert_eq!(passwords.len(), 2);
    assert_ne!(passwords[0], passwords[1]);
    for (name, instance) in &asked.0 {
        let environment = instance["spec"]["secret_env"].as_object().unwrap();
        assert!(environment.values().all(|value| !has_a_stand_in(value.as_str().unwrap())), "{name}");
    }
}
