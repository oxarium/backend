//! A server of somebody's own, which the test plays: its agent, its HTTP router, and the registry that the images come
//! from. For the tests about apps and what else is made from compose files.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use http::StatusCode;
use oxarium_backend::apps::catalogue;
use oxarium_backend::compute::controller;
use oxarium_backend::config::Config;
use oxarium_backend::crypto::sha256;
use oxarium_backend::fleet::scheduler;
use oxarium_backend::password::PasswordService;
use oxarium_backend::platform_backup::recover;
use oxarium_backend::state::AppState;
use oxarium_backend::{db, names};
use serde_json::{Map, Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

use super::agent::SimAgent;
use super::catalogue::{archive, made};
use super::http_router::HttpRouterSim;
use super::s3::{BUCKET, FakeS3};
use super::web::{Answer, FakeWeb, Seen};
use super::{Auth, PASSWORD, TestApp, User};

pub fn digest(text: &str) -> String {
    format!("sha256:{}", data_encoding::HEXLOWER.encode(&sha256(text.as_bytes())))
}

/// The manifest and the configuration of an image, the same for all of its tags.
pub fn image(repository: &str) -> (String, String) {
    let config = json!({ "os": "linux", "architecture": "amd64", "config": { "Cmd": [repository] } }).to_string();
    let layers = json!([{ "digest": digest("a layer"), "size": 32_000 }]);
    let about = json!({ "digest": digest(&config), "size": 100 });
    (json!({ "schemaVersion": 2, "config": about, "layers": layers }).to_string(), config)
}

/// A registry that has every image there can be, for this platform.
pub fn registry(seen: &Seen) -> Answer {
    let Some(path) = seen.path.strip_prefix("/v2/") else { return Answer::empty(404) };
    let body = match (path.split_once("/manifests/"), path.split_once("/blobs/")) {
        (Some((repository, _)), _) => image(repository).0,
        (_, Some((repository, _))) => image(repository).1,
        _ => return Answer::empty(404),
    };
    Answer { status: 200, headers: vec![("docker-content-digest", digest(&body))], body: body.into_bytes() }
}

/// A stable address for each container, as an agent would give it one.
pub fn address_of(instance_id: &str) -> String {
    let n = Uuid::parse_str(instance_id).unwrap().as_u128();
    format!("10.90.{}.{}", (n >> 8) & 0xff, n & 0xff)
}

/// What a server is asked to run of apps: the specs of the containers by their names in the file.
#[derive(Debug)]
pub struct Containers(pub Vec<(String, Value)>);

impl Containers {
    pub fn of(desired: &Value) -> Self {
        let instances = desired["instances"].as_array().unwrap().iter();
        let of_apps = instances.filter(|i| i["spec"]["stack"].is_object() && i["spec"]["stack"]["joins"] != true);
        let mut all: Vec<_> = of_apps.map(|i| (name_of(i), i.clone())).collect();
        all.sort_by(|a, b| a.0.cmp(&b.0));
        Self(all)
    }

    pub fn names(&self) -> Vec<&str> {
        self.0.iter().map(|(name, _)| name.as_str()).collect()
    }

    #[track_caller]
    pub fn spec(&self, name: &str) -> &Value {
        let found: Vec<_> = self.0.iter().filter(|(n, _)| n == name).collect();
        assert_eq!(found.len(), 1, "{name}: {:?}", self.names());
        &found[0].1["spec"]
    }
}

pub fn name_of(instance: &Value) -> String {
    instance["spec"]["stack"]["names"][0].as_str().unwrap_or_default().to_owned()
}

pub struct Server {
    pub app: TestApp,
    pub owner: User,
    pub node: SimAgent,
    pub router: HttpRouterSim,
    pub registry: FakeWeb,
    /// What the agent says of a container that does not go well, by its name in the file (or in oxarium.toml).
    pub goes: Mutex<HashMap<&'static str, Value>>,
    /// What it says of an image that it fetches ahead, by a part of its name: `null` while it is on its way.
    /// It holds every other one.
    pub images: Mutex<HashMap<&'static str, Value>>,
}

/// What a server needs to have databases.
pub const DATABASES: [(&str, &str); 2] = [
    ("POSTGRES_IMAGE", "registry.example/oxarium-postgres:18.7-2"),
    ("ROUTER_IMAGE", "registry.example/oxarium-router:0.6.0"),
];

/// What it needs to have backups: the way into a bucket.
pub fn storage(bucket: &FakeS3) -> [(&str, &str); 4] {
    [
        ("BACKUP_S3_ENDPOINT", &bucket.endpoint),
        ("BACKUP_S3_BUCKET", BUCKET),
        ("BACKUP_S3_ACCESS_KEY_ID", "test-access-key"),
        ("BACKUP_S3_SECRET_ACCESS_KEY", "test-secret-key-0123456789"),
    ]
}

impl Server {
    /// One that has no databases to give.
    pub async fn start() -> Self {
        Self::with(&[]).await
    }

    pub async fn with_databases() -> Self {
        Self::with(&DATABASES).await
    }

    pub async fn with(more: &[(&str, &str)]) -> Self {
        let web = FakeWeb::start().await;
        web.on(registry);
        let (host, catalogue) = (web.host.clone(), web.url("/catalog.tar.gz"));
        let app = TestApp::spawn_with(|env| {
            env.insert("APPS_DOMAIN".to_owned(), "apps.example.test".to_owned());
            env.insert("HTTP_ROUTER_IMAGE".to_owned(), "registry.example/http-router:0.4.0".to_owned());
            env.insert("OUTBOUND_ALLOW_HOSTS".to_owned(), host);
            env.insert("APPS_CATALOG_URL".to_owned(), catalogue);
            env.extend(more.iter().map(|(name, value)| ((*name).to_owned(), (*value).to_owned())));
        })
        .await;
        let owner = app.setup_owner().await;
        names::settle(app.state.config.clone(), &app.db).await;
        let (node, router) = Self::joined(&app, &owner, "server-1").await;
        Self { app, owner, node, router, registry: web, goes: Mutex::default(), images: Mutex::default() }
    }

    /// The console starts, and a server with an agent and a router joins it, as the installer leaves them.
    pub async fn joined(app: &TestApp, owner: &User, hostname: &str) -> (SimAgent, HttpRouterSim) {
        let fleet = app.start_fleet().await;
        db::ensure_router_workload(&app.state).await.unwrap();
        oxarium_backend::compute::startup(&app.state).await.unwrap();
        let token = app.join_token(&owner.auth, "system").await.body["token"].as_str().unwrap().to_owned();
        let mut node = app.agent(&fleet);
        node.version = "0.6.0-sim".to_owned();
        node.join(&token, hostname).await.assert(201, "");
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
        (node, router)
    }

    /// This server is gone, and another one got the backup of the platform: the console starts there with
    /// `config`, and goes on by itself until every app has what it needs of it.
    pub async fn restored(&mut self, config: Config) -> recover::Recovered {
        let db = self.app.db.clone();
        let done = recover::recover(&config, &db, OffsetDateTime::now_utc(), None).await.unwrap();
        let passwords = PasswordService::with_params(4, 64, 1, 1).await.unwrap();
        let state = AppState::new(config, db, passwords).await.unwrap();
        self.app.router = oxarium_backend::http::router(state.clone());
        self.app.state = state.clone();
        let restarts = tokio::spawn(async move { names::restart_apps(&state).await });

        // Nobody stays signed in on a copy.
        let r = self.app.login(&self.owner.email, PASSWORD).await;
        self.owner.auth = Auth::Cookie(r.session_cookie().expect("a session"));
        (self.node, self.router) = Self::joined(&self.app, &self.owner, "server-2").await;
        while !restarts.is_finished() {
            self.settle().await;
            self.run().await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        restarts.await.unwrap().unwrap();
        done
    }

    /// A file with the images of this server's registry.
    pub fn file(&self, text: &str) -> String {
        text.replace("REGISTRY", &self.registry.host)
    }

    /// An app as the catalogue has it: its file, and what the makers of the catalogue say about it.
    pub fn entry(&self, slug: &str, revision: &str, file: &str, settings: Value) -> Value {
        let mut images = Map::new();
        for text in file.split(|c: char| c.is_whitespace() || "'\"[],".contains(c)) {
            let Some(name) = text.strip_prefix(&format!("{}/", self.registry.host)) else { continue };
            let name = name.split_once(':').map_or(name, |(name, _)| name);
            images.insert(text.to_owned(), json!({ "digest": digest(&image(name).0), "bytes": 32_100 }));
        }
        json!({
            "slug": slug, "revision": revision, "updated_at": "2026-12-20T08:00:00Z", "compose": file,
            "settings": settings, "logo": format!("logos/{slug}.svg"), "images": images,
        })
    }

    /// From now on these are the apps of the catalogue.
    pub async fn offers(&self, apps: &[Value]) {
        let packed = archive(&made(OffsetDateTime::now_utc(), apps));
        self.registry.on(move |seen| match seen.path.as_str() {
            "/catalog.tar.gz" => Answer { body: packed.clone(), ..Answer::empty(200) },
            _ => registry(seen),
        });
        sqlx::query("UPDATE app_catalogue SET ask_at = now()").execute(&self.app.owner_db).await.unwrap();
        catalogue::ask(&self.app.state, &self.registry.url("/catalog.tar.gz")).await.unwrap();
        self.app.state.apps.catalogue.forget_unused(Duration::ZERO);
        for app in apps {
            let slug = app["slug"].as_str().unwrap();
            let entry = catalogue::get(&self.app.state, slug).await.unwrap();
            assert!(entry.is_some(), "the catalogue has no app {slug}");
        }
    }

    /// The controllers go on until nothing is due right now.
    pub async fn settle(&self) {
        for _ in 0..20 {
            if self.app.state.config.databases.enabled() {
                db::controller::run_pass(&self.app.state).await.unwrap();
                // What looks again in some seconds does it now.
                let due = "UPDATE compute_attention SET due_at = now()";
                sqlx::query(due).execute(&self.app.owner_db).await.unwrap();
            }
            if !controller::run_pass(&self.app.state).await.unwrap().more {
                return;
            }
        }
        panic!("the deployment controller never settles");
    }

    pub async fn asked(&self) -> Containers {
        let r = self.node.desired(0, 0).await;
        r.assert(200, "");
        Containers::of(&r.body)
    }

    /// The agent does what it is asked to, and says how it goes. Answers with what it was asked.
    pub async fn run(&self) -> Containers {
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
            if i["kind"] == "postgres" {
                let apps = i["spec"]["apps"].as_array().into_iter().flatten().map(|app| {
                    let state = if app["locked"] == true { "locked" } else { "ready" };
                    json!({ "name": app["name"], "state": state, "bytes_used": 8_000_000 })
                });
                let (apps, most) = (apps.collect::<Vec<_>>(), &i["spec"]["settings"]["max_connections"]);
                said["postgres"] =
                    json!({ "size_bytes": 20_000_000, "connections": 1, "apps": apps, "max_connections": most });
            }
            let own = i["spec"]["env"]["OXARIUM_SERVICE"].as_str().unwrap_or_default();
            if let Some(other) = goes.get(name_of(i).as_str()).or_else(|| goes.get(own)).and_then(Value::as_object) {
                other.iter().for_each(|(key, value)| said[key] = value.clone());
            }
            // Only a container that runs has a start time, and one that is not `running` runs when it has a health.
            if said["state"] != "running" && said["healthy"].is_null() {
                said["started_at"] = Value::Null;
            }
            said
        };
        let reports: Vec<Value> = r.body["instances"].as_array().unwrap().iter().map(report).collect();
        let generation = r.body["generation"].as_i64().unwrap();
        let mut body = SimAgent::report_body(generation, json!(reports), json!([]));
        body["agent_version"] = json!(self.node.version);
        body["capacity"] = self.node.has.lock().unwrap().clone();
        if let Some(ahead) = r.body["prefetch"].as_array() {
            let images = self.images.lock().unwrap();
            let said = |p: &Value| {
                let name = p["image"].as_str().unwrap();
                let mut said = match images.iter().find(|(part, _)| name.contains(*part)) {
                    Some((_, Value::Null)) => return None,
                    Some((_, said)) => said.clone(),
                    None => json!({ "state": "held" }),
                };
                said["image"] = json!(name);
                Some(said)
            };
            body["prefetch"] = ahead.iter().filter_map(said).collect();
        }
        // A real one reports every ten seconds. More than two in one second are too many.
        loop {
            let answer = self.node.call("POST", "/agent/v1/report", Some(&body)).await;
            if answer.status != 429 {
                answer.assert(200, "");
                return Containers::of(&r.body);
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    /// What it is to do now of this kind.
    pub async fn orders(&self, kind: &str) -> Vec<Value> {
        let r = self.node.desired(0, 0).await;
        r.assert(200, "");
        let operations = r.body["operations"].as_array().unwrap().iter();
        operations.filter(|order| order["kind"] == kind).cloned().collect()
    }

    pub async fn order(&self, kind: &str) -> Value {
        let mut orders = self.orders(kind).await;
        assert_eq!(orders.len(), 1, "{kind}: {orders:?}");
        orders.remove(0)
    }

    /// It says what came of an order.
    pub async fn says(&self, order: &Value, mut said: Value) {
        said["id"] = order["id"].clone();
        let mut body = SimAgent::report_body(0, json!([]), json!([said]));
        body["agent_version"] = json!(self.node.version);
        loop {
            let r = self.node.call("POST", "/agent/v1/report", Some(&body)).await;
            if r.status != 429 {
                return r.assert(200, "");
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    /// It has filled the disks and the databases of a restore.
    pub async fn fills(&self, order: &Value) {
        let of = &order["params"];
        let named = |what: &str| -> Value {
            of[what].as_array().into_iter().flatten().map(|one| one["name"].clone()).collect()
        };
        let result = json!({ "backup_id": of["backup_id"], "disks": named("disks"), "databases": named("databases"),
                             "files": 6, "bytes": 3000, "left_out": 0 });
        self.says(order, json!({ "state": "succeeded", "result": result })).await;
    }

    /// It has made the backup that it was told to make. The disks take so much on it.
    pub async fn saves(&self, order: &Value, disk_bytes: i64) {
        let trees = |what: &str, kind: &str, disk_bytes: i64| -> Vec<Value> {
            let tree = |of: &Value| {
                let name = &of["name"];
                json!({ "kind": kind, "name": name, "files": 3, "bytes": 1500, "disk_bytes": disk_bytes })
            };
            order["params"][what].as_array().into_iter().flatten().map(tree).collect()
        };
        let mut trees = [trees("disks", "disk", disk_bytes), trees("databases", "postgres", 8_000_000)].concat();
        trees.sort_by_key(|tree| tree["name"].to_string());
        let result = json!({ "moment": "2026-12-26T02:14:00Z", "whole": true, "trees": trees, "bytes": 3000 });
        self.says(order, json!({ "state": "succeeded", "result": result })).await;
    }

    pub async fn deployment(&self, id: Uuid) -> Value {
        let r = self.app.get(&format!("/v1/deployments/{id}"), &self.owner.auth).await;
        r.assert(StatusCode::OK, "");
        r.body
    }

    /// Goes on until a deployment has come to its end.
    pub async fn finish(&self, id: Uuid) -> Value {
        for _ in 0..24 {
            self.settle().await;
            let d = self.deployment(id).await;
            if matches!(d["status"].as_str().unwrap(), "ready" | "failed" | "awaiting_approval") {
                return d;
            }
            self.run().await;
        }
        panic!("deployment {id} never finished: {}", self.deployment(id).await);
    }

    /// Goes on until nothing changes any more: what has done its work is gone then, and what served before too.
    pub async fn rest(&self) -> Containers {
        for _ in 0..4 {
            self.run().await;
            for later in [
                "UPDATE instances SET draining_since = now() - interval '1 hour' WHERE draining_since IS NOT NULL",
                "UPDATE compute_attention SET due_at = now()",
            ] {
                sqlx::query(later).execute(&self.app.owner_db).await.unwrap();
            }
            self.settle().await;
        }
        self.asked().await
    }

    /// Changes the app of a project and answers with the deployment.
    pub async fn update(&self, project: Uuid, body: Value) -> Uuid {
        let r = self.app.post(&format!("/v1/projects/{project}/app/update"), &self.owner.auth, body).await;
        r.assert(StatusCode::CREATED, "");
        r.id_at("/deployment_id")
    }

    /// Sets a variable of an environment, or deletes it.
    pub async fn sets(&self, environment: Uuid, name: &str, value: Option<&str>) {
        let (path, auth) = (format!("/v1/environments/{environment}/variables/{name}"), &self.owner.auth);
        let r = match value {
            Some(value) => self.app.put(&path, auth, json!({ "value": value })).await,
            None => self.app.delete(&path, auth).await,
        };
        assert!(r.status.is_success(), "{}", r.text);
    }

    /// Starts containers of an environment again and answers with the deployment that does it.
    pub async fn restart(&self, environment: Uuid, body: Value) -> Uuid {
        let r = self.app.post(&format!("/v1/environments/{environment}/restart"), &self.owner.auth, body).await;
        assert!(r.status.is_success(), "{}", r.text);
        let r = self.app.get(&format!("/v1/environments/{environment}/deployments"), &self.owner.auth).await;
        r.id_at("/data/0/id")
    }

    /// The app of a project, as somebody sees it.
    pub async fn seen_by(&self, auth: &Auth, project: Uuid) -> Value {
        let r = self.app.get(&format!("/v1/projects/{project}/app"), auth).await;
        r.assert(StatusCode::OK, "");
        r.body
    }

    /// Installs an app and answers with its project, its production environment, and its deployment.
    pub async fn install(&self, body: Value) -> (Uuid, Uuid, Uuid) {
        let path = format!("/v1/workspaces/{}/apps", self.owner.workspace_id);
        let r = self.app.post(&path, &self.owner.auth, body).await;
        r.assert(StatusCode::CREATED, "");
        let deployment = r.id_at("/deployment_id");
        let environment = self.deployment(deployment).await["environment_id"].as_str().unwrap().parse().unwrap();
        (r.id_at("/project/id"), environment, deployment)
    }

    pub async fn services(&self, environment: Uuid) -> Vec<Value> {
        let r = self.app.get(&format!("/v1/environments/{environment}/services"), &self.owner.auth).await;
        r.assert(StatusCode::OK, "");
        r.body["data"].as_array().unwrap().clone()
    }
}

/// The disks of a container: `(id, path)`.
pub fn disks_of(spec: &Value) -> Vec<(&str, &str)> {
    let volumes = spec["volumes"].as_array().into_iter().flatten();
    volumes.map(|v| (v["id"].as_str().unwrap(), v["path"].as_str().unwrap())).collect()
}
