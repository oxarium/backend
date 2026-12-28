//! The disks of a project's own services (contract compute.md "Disks"), on servers that the test plays: what a service
//! keeps over its deployments, its backups, and how all of that comes back after a lost server.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::HashSet;
use std::time::Duration;

use common::agent::SimAgent;
use common::s3::FakeS3;
use common::server::{Server, disks_of, storage};
use common::{Auth, Resp};
use http::StatusCode;
use oxarium_backend::apps::backups;
use serde_json::{Map, Value, json};
use uuid::Uuid;

/// `web` keeps a folder, and `api` keeps nothing.
const FILE: &str = "
[services.web]
kind = \"web\"
disks = { data = \"/data\" }

[services.api]
kind = \"api\"
";
const DISK: &str = "disks = { data = \"/data\" }\n";

/// An app whose container has a disk.
const NOTES: &str = "
services:
  notes:
    image: REGISTRY/acme/notes:1
    ports: ['8080:3000']
    volumes: [files:/files]
volumes:
  files:
";

/// The image of a service in one of its versions.
fn image(service: &str, version: u8) -> String {
    format!("registry.example/acme/{service}@sha256:{}", format!("{version:02x}").repeat(32))
}

/// The disk of a container that has one.
#[track_caller]
fn disk(container: &Value) -> &str {
    let disks = disks_of(&container["spec"]);
    assert!(disks.len() == 1 && disks[0].1 == "/data", "{container}");
    disks[0].0
}

/// The disks that a server is to fill or to save, `(id, name)`.
fn named(order: &Value) -> Vec<(&str, &str)> {
    let disks = order["params"]["disks"].as_array().unwrap().iter();
    disks.map(|disk| (disk["volume_id"].as_str().unwrap(), disk["name"].as_str().unwrap())).collect()
}

/// A project with code of its own, on servers that have a storage for backups.
struct Shop {
    server: Server,
    /// The other servers of the installation.
    others: Vec<SimAgent>,
    _bucket: FakeS3,
    project: Uuid,
    production: Uuid,
}

impl Shop {
    async fn start() -> Self {
        Self::with(&[]).await
    }

    async fn with(more: &[(&str, &str)]) -> Self {
        let bucket = FakeS3::start().await;
        let mut server = Server::with(&[&storage(&bucket)[..], more].concat()).await;
        server.node.version = "0.8.0-sim".to_owned();
        server.run().await;
        let owner = &server.owner;
        let (project, production) = server.app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
        Self { server, others: Vec::new(), _bucket: bucket, project, production }
    }

    fn owner(&self) -> &Auth {
        &self.server.owner.auth
    }

    fn of_production(&self, what: &str) -> String {
        format!("/v1/environments/{}/{what}", self.production)
    }

    /// Somebody deploys this version of the services. `more`: what else the request says.
    async fn asks(&self, auth: &Auth, services: &[&str], version: u8, file: &str, more: Value) -> Resp {
        let images: Map<String, Value> =
            services.iter().map(|service| ((*service).to_owned(), json!(image(service, version)))).collect();
        let mut body = json!({ "source": { "type": "images", "images": images, "config": file } });
        body.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        self.server.app.post(&self.of_production("deployments"), auth, body).await
    }

    async fn begins(&self, services: &[&str], version: u8, file: &str) -> Uuid {
        let r = self.asks(self.owner(), services, version, file, json!({})).await;
        r.assert(StatusCode::CREATED, "");
        r.id_at("/id")
    }

    async fn deploys(&self, services: &[&str], version: u8, file: &str) -> Value {
        let id = self.begins(services, version, file).await;
        self.ready(id).await
    }

    /// All containers that the servers are told to have.
    async fn all(&self) -> Vec<Value> {
        let mut all = Vec::new();
        for node in std::iter::once(&self.server.node).chain(&self.others) {
            let r = node.desired(0, 0).await;
            r.assert(200, "");
            all.extend(r.body["instances"].as_array().unwrap().iter().cloned());
        }
        all
    }

    /// Those of a service in an environment.
    async fn containers_in(&self, environment: Uuid, service: &str) -> Vec<Value> {
        let mut all = self.all().await;
        all.retain(|i| {
            let spec = &i["spec"];
            spec["service"]["environment_id"] == json!(environment) && spec["env"]["OXARIUM_SERVICE"] == service
        });
        all
    }

    /// The only one of a service in production.
    async fn container(&self, service: &str) -> Value {
        let mut all = self.containers_in(self.production, service).await;
        assert_eq!(all.len(), 1, "{service}: {all:?}");
        all.remove(0)
    }

    /// Goes on until a deployment has come to its end. All the time no disk is in two containers, and what runs once
    /// before the others sees none.
    async fn ends(&self, id: Uuid) -> Value {
        for _ in 0..16 {
            self.server.settle().await;
            let mut disks = HashSet::new();
            for container in self.all().await {
                let spec = &container["spec"];
                let once = spec["restart"] == "never" && spec["schedule"].is_null();
                for (disk, _) in disks_of(spec) {
                    assert!(!once && disks.insert(disk.to_owned()), "{container}");
                }
            }
            let d = self.server.deployment(id).await;
            if matches!(d["status"].as_str().unwrap(), "ready" | "failed" | "awaiting_approval" | "superseded") {
                return d;
            }
            self.run().await;
        }
        panic!("deployment {id} never ended: {}", self.server.deployment(id).await);
    }

    /// Every server does what it is asked to, and has each image that a release waits for.
    async fn run(&self) {
        self.server.run().await;
        for node in &self.others {
            let desired = node.desired(0, 0).await;
            desired.assert(200, "");
            let each = |key: &str| desired.body[key].as_array().cloned().unwrap_or_default().into_iter();
            let runs = each("instances").map(|i| {
                json!({ "id": i["id"], "generation": i["generation"], "state": "running", "restarts": 0,
                        "healthy": true, "started_at": "2026-01-01T00:00:00Z" })
            });
            let generation = desired.body["generation"].as_i64().unwrap();
            let mut said = SimAgent::report_body(generation, runs.collect(), json!([]));
            said["agent_version"] = json!(node.version);
            said["prefetch"] = each("prefetch").map(|p| json!({ "image": p["image"], "state": "held" })).collect();
            while node.call("POST", "/agent/v1/report", Some(&said)).await.status == 429 {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
    }

    /// Goes on until it serves, and nothing is there any more of what served before.
    async fn ready(&self, id: Uuid) -> Value {
        let d = self.ends(id).await;
        assert_eq!(d["status"], "ready", "{d}");
        self.server.rest().await;
        d
    }

    /// A service as production runs it.
    async fn runtime(&self, service: &str) -> Value {
        let all = self.server.services(self.production).await;
        all.into_iter().find(|rt| rt["service_name"] == service).unwrap_or_else(|| panic!("no {service}"))
    }

    /// The disks of an environment, as somebody sees them.
    async fn disks_in(&self, environment: Uuid) -> Vec<Value> {
        let r = self.server.app.get(&format!("/v1/environments/{environment}/disks"), self.owner()).await;
        r.assert(StatusCode::OK, "");
        r.body["data"].as_array().unwrap().clone()
    }

    /// The only one in production.
    async fn disk(&self) -> Value {
        let mut all = self.disks_in(self.production).await;
        assert_eq!(all.len(), 1, "{all:?}");
        all.remove(0)
    }

    fn backups(&self, what: &str) -> String {
        format!("/v1/projects/{}/app/{what}", self.project)
    }

    async fn page(&self) -> Value {
        let r = self.server.app.get(&self.backups("backups"), self.owner()).await;
        r.assert(StatusCode::OK, "");
        r.body
    }

    /// Somebody wants a backup, and the server makes it. Answers with its id.
    async fn back_up(&self) -> String {
        self.server.app.post_empty(&self.backups("backups"), self.owner()).await.assert(StatusCode::CREATED, "");
        let order = self.server.order("disks.backup").await;
        self.server.saves(&order, 50_000_000).await;
        order["params"]["backup_id"].as_str().unwrap().to_owned()
    }

    async fn restores(&self, body: Value) -> Resp {
        self.server.app.post(&self.backups("restore"), self.owner(), body).await
    }

    /// The server is gone, and another one has the backup of the platform.
    async fn loses_its_server(&mut self, disks: usize) {
        let config = self.server.app.state.config.clone();
        let done = self.server.restored(config).await;
        assert_eq!((done.nodes.len(), done.disk_lost), (1, disks), "{done:?}");
        self.server.node.version = "0.8.0-sim".to_owned();
        self.server.rest().await;
    }

    /// The minute is over.
    async fn tick(&self) {
        backups::tick(&self.server.app.state).await;
    }

    async fn sql(&self, statement: &'static str) {
        sqlx::query(statement).execute(&self.server.app.owner_db).await.unwrap();
    }

    /// The disks that a server is told to delete.
    async fn deletes(&self) -> Vec<String> {
        self.sql("UPDATE service_volumes SET delete_after = now() WHERE deleted_at IS NOT NULL").await;
        self.server.settle().await;
        let orders = self.server.orders("volume.delete").await;
        orders.iter().map(|order| order["params"]["volume_id"].as_str().unwrap().to_owned()).collect()
    }
}

#[tokio::test]
async fn a_service_keeps_its_folders_over_its_deployments() {
    let shop = Shop::start().await;
    let (app, owner) = (&shop.server.app, shop.owner());
    // It runs twice before it keeps anything.
    shop.deploys(&["web", "api"], 1, &FILE.replace(DISK, "")).await;
    let web = shop.of_production(&format!("services/{}", shop.runtime("web").await["service_id"].as_str().unwrap()));
    app.patch(&web, owner, json!({ "replicas": 2 })).await.assert(StatusCode::OK, "");
    shop.server.rest().await;
    assert_eq!(shop.containers_in(shop.production, "web").await.len(), 2);
    assert!(shop.disks_in(shop.production).await.is_empty());

    let two = "disks = { data = \"/data\", files = \"/app/files/\" }\n";
    let file = format!("[release]\ncommand = \"migrate\"\nservice = \"web\"\n{}", FILE.replace(DISK, two));
    let d = shop.deploys(&["web", "api"], 2, &file).await;
    assert_eq!(d["release_command"]["state"], "succeeded", "{d}");
    let container = shop.container("web").await;
    let kept = container["spec"]["volumes"].clone();
    let expected = json!([
        { "id": kept[0]["id"], "path": "/data", "read_only": false, "copy": true },
        { "id": kept[1]["id"], "path": "/app/files", "read_only": false, "copy": true },
    ]);
    assert_eq!(kept, expected);
    assert_ne!(kept[0]["id"], kept[1]["id"]);
    assert!(shop.container("api").await["spec"]["volumes"].is_null());

    // One container writes to them, whatever was set before.
    let runs = shop.runtime("web").await;
    assert_eq!((&runs["replicas"], &runs["max_replicas"]), (&json!(1), &json!(1)), "{runs}");
    let r = app.patch(&web, owner, json!({ "replicas": 2 })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    assert_eq!(r.body["errors"], json!([{ "field": "replicas", "code": "out_of_range" }]));

    // The next version has the same ones, and so has what somebody starts again or goes back to.
    shop.deploys(&["web"], 3, &file).await;
    let container = shop.container("web").await["spec"].clone();
    assert_eq!((&container["image"], &container["volumes"]), (&json!(image("web", 3)), &kept));
    let r = app.post(&shop.of_production("rollback"), owner, json!({})).await;
    r.assert(StatusCode::CREATED, "");
    shop.ready(r.id_at("/id")).await;
    let container = shop.container("web").await["spec"].clone();
    assert_eq!((&container["image"], &container["volumes"]), (&json!(image("web", 2)), &kept));
    shop.ready(shop.server.restart(shop.production, json!({})).await).await;
    assert_eq!(shop.container("web").await["spec"]["volumes"], kept);

    // What they are and how much is on them stands in one list.
    let mut report = SimAgent::report_body(0, json!([]), json!([]));
    report["agent_version"] = json!(shop.server.node.version);
    report["volumes"] = json!([{ "id": kept[0]["id"], "driver": "directory", "bytes_used": 5_000_000 }]);
    while shop.server.node.call("POST", "/agent/v1/report", Some(&report)).await.status == 429 {
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let listed = shop.disks_in(shop.production).await;
    let of = |n: usize, name: &str, path: &str, bytes: Value| {
        json!({
            "id": kept[n]["id"], "name": format!("web/{name}"), "service_name": "web", "path": path, "bytes_used": bytes,
            "in_use": true, "backed_up": true, "lost_at": null, "created_at": listed[n]["created_at"],
        })
    };
    let expected = [of(0, "data", "/data", json!(5_000_000)), of(1, "files", "/app/files", Value::Null)];
    assert_eq!(listed, expected);
    let guide = app.get(&format!("/v1/projects/{}/agents.md", shop.project), owner).await.text;
    for (disk, folder) in [("data", "/data"), ("files", "/app/files")] {
        let line = format!("\n  - disk `{disk}`: what lies below `{folder}` stays over deployments\n");
        assert!(guide.contains(&line), "{guide}");
    }
}

#[tokio::test]
async fn a_disk_stays_until_a_person_deletes_it() {
    let shop = Shop::start().await;
    let (app, owner, workspace) = (&shop.server.app, shop.owner(), shop.server.owner.workspace_id);
    let bare = FILE.replace(DISK, "");
    shop.deploys(&["web", "api"], 1, &bare).await;
    let web = format!("/v1/services/{}", shop.runtime("web").await["service_id"].as_str().unwrap());
    let sets = async |disks: Value| {
        app.patch(&web, owner, json!({ "config": { "disks": disks } })).await.assert(StatusCode::OK, "");
    };
    let state = async || {
        let disk = shop.disk().await;
        (disk["in_use"] == true, disk["path"].clone())
    };
    sets(json!({ "data": "/data" })).await;
    assert!(shop.disks_in(shop.production).await.is_empty(), "no container has had it yet");
    shop.deploys(&["web"], 2, &bare).await;
    let id = shop.disk().await["id"].clone();
    assert_eq!(disk(&shop.container("web").await), id);

    // Not before the settings and what serves know it no more.
    let path = shop.of_production(&format!("disks/{}", id.as_str().unwrap()));
    let delete = async |auth: &Auth, name: &str| app.delete_json(&path, auth, json!({ "confirm_name": name })).await;
    delete(owner, "web/data").await.assert(StatusCode::CONFLICT, "volume_in_use");
    sets(Value::Null).await;
    assert_eq!(state().await, (true, json!("/data")));
    delete(owner, "web/data").await.assert(StatusCode::CONFLICT, "volume_in_use");
    shop.deploys(&["web"], 3, &bare).await;
    assert!(shop.container("web").await["spec"]["volumes"].is_null());
    assert_eq!(state().await, (false, Value::Null));

    // Whoever wants it back finds everything there.
    sets(json!({ "data": "/data" })).await;
    assert_eq!(state().await, (true, Value::Null), "the next deployment starts with it");
    delete(owner, "web/data").await.assert(StatusCode::CONFLICT, "volume_in_use");
    shop.deploys(&["web"], 4, &bare).await;
    assert_eq!(disk(&shop.container("web").await), id);

    sets(Value::Null).await;
    shop.deploys(&["web"], 5, &bare).await;
    let developer = app.add_member(owner, workspace, "dev@example.com", "developer").await;
    let scopes = ["projects:write", "deployments:write", "deployments:read"];
    let (_, token) = app.create_token(owner, workspace, &scopes, None).await;
    for nobody in [&developer.auth, &token] {
        delete(nobody, "web/data").await.assert(StatusCode::FORBIDDEN, "");
        app.get(&shop.of_production("disks"), nobody).await.assert(StatusCode::OK, "");
    }
    delete(owner, "data").await.assert(StatusCode::UNPROCESSABLE_ENTITY, "confirmation_mismatch");
    assert!(shop.deletes().await.is_empty());
    delete(owner, "web/data").await.assert(StatusCode::NO_CONTENT, "");
    delete(owner, "web/data").await.assert(StatusCode::NOT_FOUND, "not_found");
    assert!(shop.disks_in(shop.production).await.is_empty());
    let audit = app.get(&format!("/v1/workspaces/{workspace}/audit"), owner).await.text;
    assert!(audit.contains("\"disk.deleted\""), "{audit}");

    // The next one of that name is another one.
    sets(json!({ "data": "/data" })).await;
    shop.deploys(&["web"], 6, &bare).await;
    assert_ne!(disk(&shop.container("web").await), id);
    assert_eq!(shop.deletes().await, [id.as_str().unwrap()]);
}

#[tokio::test]
async fn all_disks_of_an_environment_are_on_one_server() {
    let mut shop = Shop::start().await;
    let fleet = shop.server.app.start_fleet().await;
    for name in ["server-2", "server-3"] {
        let token = shop.server.app.join_token(shop.owner(), "compute").await;
        let mut node = shop.server.app.agent(&fleet);
        node.version = "0.8.0-sim".to_owned();
        node.join(token.body["token"].as_str().unwrap(), name).await.assert(201, "");
        node.report(0, json!([]), json!([])).await.assert(200, "");
        shop.others.push(node);
    }
    // Every other service goes where there is the most room, and so to another server than the one before it.
    let more = "\n[services.jobs]\nkind = \"worker\"\ndisks = { data = \"/data\" }\n";
    let file = format!("{}{more}", FILE.replace("kind = \"api\"\n", &format!("kind = \"api\"\n{DISK}")));
    shop.deploys(&["web"], 1, FILE).await;
    shop.deploys(&["api"], 1, &file).await;
    shop.deploys(&["web", "api", "jobs"], 2, &file).await;
    let mut with = Vec::new();
    for node in std::iter::once(&shop.server.node).chain(&shop.others) {
        let r = node.desired(0, 0).await;
        with.push(r.body["instances"].as_array().unwrap().iter().filter(|i| !disks_of(&i["spec"]).is_empty()).count());
    }
    with.sort_unstable();
    assert_eq!(with, [0, 0, 3]);
    let there = "SELECT count(DISTINCT node_id) FROM service_volumes WHERE node_id IS NOT NULL";
    let there: i64 = sqlx::query_scalar(there).fetch_one(&shop.server.app.owner_db).await.unwrap();
    assert_eq!(there, 1);
}

#[tokio::test]
async fn a_schedule_with_a_disk_has_one_run_at_a_time() {
    let shop = Shop::start().await;
    let file = "[services.nightly]\nkind = \"cron\"\nstart = \"node nightly.js\"\nschedule = \"0 18 * * *\"\n";
    let file = format!("{file}{DISK}");
    shop.deploys(&["nightly"], 1, &file).await;
    let before = shop.container("nightly").await;
    let kept = disk(&before).to_owned();

    // It is in the middle of a run when a new version comes. Without a disk it would go on beside it.
    let run = json!([{ "id": before["id"], "generation": before["generation"], "state": "stopped", "restarts": 0,
                       "app": { "run_in_progress": true } }]);
    let mut report = SimAgent::report_body(0, run, json!([]));
    report["agent_version"] = json!(shop.server.node.version);
    while shop.server.node.call("POST", "/agent/v1/report", Some(&report)).await.status == 429 {
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let id = shop.begins(&["nightly"], 2, &file).await;
    assert_eq!(shop.ends(id).await["status"], "ready");
    let after = shop.container("nightly").await;
    assert_ne!(after["id"], before["id"]);
    assert_eq!((&after["spec"]["image"], disk(&after)), (&json!(image("nightly", 2)), &*kept));
}

#[tokio::test]
async fn a_compose_file_has_all_disks_of_its_project() {
    let shop = Shop::start().await;
    let (server, app, owner) = (&shop.server, &shop.server.app, shop.owner());
    shop.deploys(&["web"], 1, FILE).await;
    let source = json!({ "source": { "type": "compose", "compose": server.file(NOTES) } });
    let r = app.post(&shop.of_production("deployments"), owner, source).await;
    r.assert(StatusCode::CONFLICT, "conflict");
    assert!(r.text.contains("has disks of its own"), "{}", r.text);

    let (project, environment, deployment) =
        server.install(json!({ "compose": server.file(NOTES), "name": "Notes" })).await;
    assert_eq!(server.finish(deployment).await["status"], "ready");
    app.get(&format!("/v1/environments/{environment}/disks"), owner).await.assert(StatusCode::NOT_FOUND, "not_found");
    let services = format!("/v1/projects/{project}/services");
    let disks = json!({ "disks": { "data": "/data" } });
    let refused = json!([{ "field": "config.disks", "code": "not_allowed" }]);
    let r = app.post(&services, owner, json!({ "name": "jobs", "kind": "worker", "config": disks })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    assert_eq!(r.body["errors"], refused);
    let r = app.post(&services, owner, json!({ "name": "jobs", "kind": "worker" })).await;
    r.assert(StatusCode::CREATED, "");
    let r = app.patch(&format!("/v1/services/{}", r.id_at("/id")), owner, json!({ "config": disks })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    assert_eq!(r.body["errors"], refused);
    let file = format!("[services.jobs]\nkind = \"worker\"\n{DISK}");
    let source = json!({ "type": "images", "images": { "jobs": image("jobs", 1) }, "config": file });
    let path = format!("/v1/environments/{environment}/deployments");
    let r = app.post(&path, owner, json!({ "source": source })).await;
    r.assert(StatusCode::CREATED, "");
    assert_eq!((&r.body["status"], &r.body["status_message"]), (&json!("failed"), &json!("config_invalid")));
    assert!(r.body["status_detail"].as_str().unwrap().contains("services.jobs.disks"), "{}", r.text);
}

#[tokio::test]
async fn a_preview_has_disks_of_its_own() {
    let mut shop = Shop::start().await;
    shop.deploys(&["web", "api"], 1, FILE).await;
    let r = shop.asks(shop.owner(), &["web"], 2, FILE, json!({ "preview": { "branch": "try" } })).await;
    r.assert(StatusCode::CREATED, "");
    let preview = r.id_at("/environment_id");
    shop.ready(r.id_at("/id")).await;
    let of = async |shop: &Shop| disk(&shop.containers_in(preview, "web").await[0]).to_owned();
    let first = of(&shop).await;
    assert_ne!(first, disk(&shop.container("web").await));
    let seen = shop.disks_in(preview).await;
    assert_eq!((&seen[0]["id"], &seen[0]["backed_up"]), (&json!(first), &json!(false)), "nothing saves a preview");
    assert_eq!(shop.disk().await["backed_up"], true);

    // Nothing of it comes back, and nobody has to say that it begins empty.
    shop.back_up().await;
    shop.loses_its_server(2).await;
    let r = shop.asks(shop.owner(), &["web"], 3, FILE, json!({ "preview": { "branch": "try" } })).await;
    r.assert(StatusCode::CREATED, "");
    assert_eq!(r.id_at("/environment_id"), preview);
    shop.ready(r.id_at("/id")).await;
    assert_eq!(of(&shop).await, first);
    assert_eq!(shop.disks_in(preview).await[0]["lost_at"], Value::Null);
    assert!(shop.server.orders("disks.restore").await.is_empty());

    // It takes them along.
    let r = shop.server.app.delete(&format!("/v1/environments/{preview}"), shop.owner()).await;
    assert!(r.status.is_success(), "{}", r.text);
    shop.server.rest().await;
    assert_eq!(shop.deletes().await, [first]);
}

// ------------------------------------------------------------------ backups

#[tokio::test]
async fn what_services_keep_is_backed_up_and_comes_back() {
    let shop = Shop::start().await;
    let (server, app, owner) = (&shop.server, &shop.server.app, shop.owner());
    app.get(&shop.backups("backups"), owner).await.assert(StatusCode::NOT_FOUND, "not_found");
    shop.deploys(&["web", "api"], 1, FILE).await;
    let page = shop.page().await;
    assert_eq!((&page["data"], &page["reason"], &page["databases"]), (&json!([]), &Value::Null, &json!([])), "{page}");
    let first = shop.container("web").await;
    assert_eq!((&page["disks"][0]["id"], &page["disks"][0]["name"]), (&json!(disk(&first)), &json!("web/data")));

    let r = app.post_empty(&shop.backups("backups"), owner).await;
    r.assert(StatusCode::CREATED, "");
    let order = server.order("disks.backup").await;
    assert_eq!(named(&order), [(disk(&first), "web/data")]);
    app.post_empty(&shop.backups("backups"), owner).await.assert(StatusCode::CONFLICT, "backup_running");
    server.saves(&order, 50_000_000).await;
    let backup = order["params"]["backup_id"].clone();
    let page = shop.page().await;
    assert_eq!((&page["data"][0]["id"], &page["data"][0]["state"]), (&backup, &json!("done")));

    // People push many times a day: a deployment waits for no backup.
    let id = shop.begins(&["web", "api"], 2, FILE).await;
    for _ in 0..2 {
        server.settle().await;
        assert!(server.orders("disks.backup").await.is_empty());
        shop.run().await;
    }
    shop.ready(id).await;
    let (web, api) = (shop.container("web").await, shop.container("api").await);
    assert_eq!(disk(&web), disk(&first));

    // What ran then comes with it, and everything goes on until it is there.
    let r = shop.restores(json!({ "backup_id": backup })).await;
    r.assert(StatusCode::CREATED, "");
    assert_eq!((&r.body["kept_disks"], &r.body["empty_disks"]), (&json!([]), &json!([])));
    let order = server.order("disks.restore").await;
    let came = named(&order)[0].0.to_owned();
    assert_ne!(came, disk(&first));
    server.settle().await;
    shop.run().await;
    server.settle().await;
    assert_eq!(server.deployment(r.id_at("/deployment_id")).await["status"], "planned");
    assert_eq!(shop.container("web").await["id"], web["id"]);
    let again = shop.restores(json!({ "backup_id": backup })).await;
    again.assert(StatusCode::CONFLICT, "deployment_in_progress");
    server.fills(&order).await;
    shop.ready(r.id_at("/deployment_id")).await;
    let after = shop.container("web").await;
    assert_eq!((&after["spec"]["image"], disk(&after)), (&json!(image("web", 1)), &*came));
    assert_eq!(shop.container("api").await["spec"]["image"], image("api", 1));
    let page = shop.page().await;
    assert_eq!((&page["restore"]["state"], &page["restore"]["disks"]), (&json!("done"), &json!(["web/data"])));

    // Within a day everything can be as it was before.
    let r = app.delete(&shop.backups("restore"), owner).await;
    r.assert(StatusCode::CREATED, "");
    shop.ready(r.id_at("/deployment_id")).await;
    let after = shop.container("web").await;
    assert_eq!((&after["spec"]["image"], disk(&after)), (&json!(image("web", 2)), disk(&web)));
    assert_eq!(shop.container("api").await["spec"]["image"], image("api", 2));

    // With the version of now, only what writes to the disk starts again.
    let beside = shop.container("api").await;
    assert_ne!(beside["id"], api["id"]);
    let r = shop.restores(json!({ "backup_id": backup, "version": "now" })).await;
    r.assert(StatusCode::CREATED, "");
    let order = server.order("disks.restore").await;
    server.fills(&order).await;
    shop.ready(r.id_at("/deployment_id")).await;
    let after = shop.container("web").await;
    assert_eq!((&after["spec"]["image"], disk(&after)), (&json!(image("web", 2)), named(&order)[0].0));
    assert_eq!(shop.container("api").await["id"], beside["id"]);
}

#[tokio::test]
async fn each_night_what_services_keep_is_backed_up() {
    let shop = Shop::start().await;
    let (server, app, owner) = (&shop.server, &shop.server.app, shop.owner());
    shop.deploys(&["web", "api"], 1, FILE).await;
    shop.sql(
        "UPDATE service_volumes SET created_at = now() - interval '3 days', backed_up_since = now() - interval '3 days'",
    )
    .await;
    shop.tick().await;
    let order = server.order("disks.backup").await;
    server.saves(&order, 50_000_000).await;
    let page = shop.page().await;
    assert_eq!((&page["data"][0]["why"], &page["data"][0]["state"]), (&json!("night"), &json!("done")), "{page}");
    assert!(page["next_at"].is_string() && page["stop_app"] == false && page["check"]["on"] == true, "{page}");

    // How they are made is said as for an app, and what nobody uses any more is still saved.
    let change = json!({ "stop_app": true, "check": false });
    app.patch(&shop.backups("backups"), owner, change).await.assert(StatusCode::OK, "");
    let page = shop.page().await;
    assert!(page["stop_app"] == true && page["check"]["on"] == false, "{page}");
    shop.deploys(&["web"], 2, &FILE.replace(DISK, "")).await;
    shop.back_up().await;
    let id = page["disks"][0]["id"].clone();
    let change = json!({ "disks": [{ "id": id, "backed_up": false }] });
    app.patch(&shop.backups("backups"), owner, change).await.assert(StatusCode::OK, "");
    assert_eq!(shop.disk().await["backed_up"], false);
    assert_eq!(shop.page().await["reason"], "no_disks");
    app.post_empty(&shop.backups("backups"), owner).await.assert(StatusCode::CONFLICT, "conflict");
}

// ------------------------------------------------------------------ after a lost server

#[tokio::test]
async fn a_service_comes_back_with_its_disk() {
    let mut shop = Shop::start().await;
    shop.deploys(&["web", "api"], 1, FILE).await;
    shop.back_up().await;
    shop.loses_its_server(1).await;
    // What keeps nothing runs already.
    let api = shop.container("api").await;
    assert!(shop.containers_in(shop.production, "web").await.is_empty());
    assert_eq!(shop.runtime("web").await["status_message"], "disk_lost");
    let lost = shop.disk().await;
    assert!(lost["lost_at"].is_string() && lost["in_use"] == true, "{lost}");
    assert_eq!(shop.page().await["reason"], "disks_lost");

    // The newest backup comes back, and nobody has to do anything.
    shop.tick().await;
    let order = shop.server.order("disks.restore").await;
    assert_eq!((&order["params"]["newest"], named(&order)[0].1), (&json!(true), "web/data"));
    let restore = shop.page().await["restore"].clone();
    assert_eq!((&restore["state"], &restore["undo"]), (&json!("running"), &json!(false)));
    assert!(shop.containers_in(shop.production, "web").await.is_empty());
    shop.server.fills(&order).await;
    shop.ready(restore["deployment_id"].as_str().unwrap().parse().unwrap()).await;
    let web = shop.container("web").await;
    assert_eq!((&web["spec"]["image"], disk(&web)), (&json!(image("web", 1)), named(&order)[0].0));
    assert_eq!(shop.runtime("web").await["status_message"], Value::Null);
    let disk = shop.disk().await;
    assert_eq!((&disk["id"], &disk["lost_at"]), (&json!(named(&order)[0].0), &Value::Null));
    assert_eq!(shop.container("api").await["id"], api["id"], "it has gone on all the time");
    assert_eq!(shop.page().await["undo_until"], Value::Null, "there is nothing to go back to");
    shop.tick().await;
    assert!(shop.server.orders("disks.restore").await.is_empty());
}

#[tokio::test]
async fn a_deployment_brings_the_disks_back_with_it() {
    // The images are in the registry of this server, and went with it.
    let mut shop = Shop::with(&[("REGISTRY_HOST", "registry.example")]).await;
    shop.deploys(&["web", "api"], 1, FILE).await;
    let backup = shop.back_up().await;
    shop.loses_its_server(1).await;
    let web = shop.runtime("web").await;
    assert_eq!(web["status_message"], "image_lost", "{web}");
    shop.tick().await;
    assert!(shop.server.orders("disks.restore").await.is_empty(), "nobody could start it");
    let r = shop.restores(json!({ "backup_id": backup, "version": "now" })).await;
    r.assert(StatusCode::CONFLICT, "conflict");
    assert!(r.text.contains("Deploy the service again"), "{}", r.text);

    let first = shop.begins(&["web", "api"], 2, FILE).await;
    shop.server.settle().await;
    let order = shop.server.order("disks.restore").await;
    assert_eq!((&order["params"]["newest"], named(&order)[0].1), (&json!(true), "web/data"));
    shop.run().await;
    shop.server.settle().await;
    assert_eq!(shop.server.deployment(first).await["status"], "planned");
    // A newer one takes its place and asks for them anew.
    let second = shop.begins(&["web", "api"], 3, FILE).await;
    shop.server.settle().await;
    assert_eq!(shop.server.deployment(first).await["status"], "superseded");
    // The server is still at the first ones, which nobody waits for any more.
    assert_eq!(shop.server.order("disks.restore").await["id"], order["id"]);
    shop.server.fills(&order).await;
    shop.server.settle().await;
    assert_eq!(shop.server.deployment(second).await["status"], "planned");
    let anew = shop.server.order("disks.restore").await;
    assert_ne!((&anew["id"], named(&anew)[0].0), (&order["id"], named(&order)[0].0));
    shop.server.fills(&anew).await;
    shop.ready(second).await;
    let web = shop.container("web").await;
    assert_eq!((&web["spec"]["image"], disk(&web)), (&json!(image("web", 3)), named(&anew)[0].0));
    assert_eq!(shop.container("api").await["spec"]["image"], image("api", 3));

    // It is one like any other from now on.
    shop.deploys(&["web"], 4, FILE).await;
    assert_eq!(disk(&shop.container("web").await), named(&anew)[0].0);
}

#[tokio::test]
async fn nothing_begins_with_empty_disks_unasked() {
    let mut shop = Shop::start().await;
    shop.deploys(&["web", "api"], 1, FILE).await;
    shop.loses_its_server(1).await;
    let (server, app, owner) = (&shop.server, &shop.server.app, shop.owner());
    // There is no backup.
    shop.tick().await;
    let fails = async |id: Uuid| {
        let d = shop.ends(id).await;
        assert_eq!((&d["status"], &d["status_message"]), (&json!("failed"), &json!("restore_failed")), "{d}");
        let why = d["status_detail"].as_str().unwrap();
        assert!(why.contains("`web/data` went with a lost server") && why.contains("`empty_disks`"), "{why}");
        assert!(shop.containers_in(shop.production, "web").await.is_empty());
    };
    fails(shop.begins(&["web"], 2, FILE).await).await;
    fails(server.restart(shop.production, json!({})).await).await;
    // What does not write to it does not wait.
    shop.deploys(&["api"], 2, FILE).await;
    assert_eq!(shop.container("api").await["spec"]["image"], image("api", 2));
    assert!(shop.disk().await["lost_at"].is_string());

    // Whoever says yes for a token reads it.
    let empty = json!({ "empty_disks": true });
    let (_, token) = app.create_token(owner, shop.server.owner.workspace_id, &["deployments:write"], None).await;
    let r = shop.asks(&token, &["web"], 3, FILE, empty.clone()).await;
    r.assert(StatusCode::CREATED, "");
    let d = shop.ends(r.id_at("/id")).await;
    assert_eq!(d["status"], "awaiting_approval", "{d}");
    let approval = format!("/v1/approvals/{}", d["approval_id"].as_str().unwrap());
    let seen = app.get(&approval, owner).await;
    let words = seen.body["resource"]["detail"].as_str().unwrap();
    assert!(words.contains(": with empty disks, because its own went with a lost server; "), "{words}");
    app.post_empty(&format!("{approval}/approve"), owner).await.assert(StatusCode::OK, "");
    shop.ready(r.id_at("/id")).await;
    let web = shop.container("web").await;
    assert_eq!(web["spec"]["image"], image("web", 3));
    let now = shop.disk().await;
    assert_eq!((&now["id"], &now["lost_at"]), (&json!(disk(&web)), &Value::Null));

    // An app says it where it is updated.
    let mut source = json!({ "source": { "type": "compose", "compose": server.file(NOTES) } });
    source["empty_disks"] = json!(true);
    let r = app.post(&shop.of_production("deployments"), owner, source).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    assert_eq!(r.body["errors"], json!([{ "field": "empty_disks", "code": "not_allowed" }]));
}

#[tokio::test]
async fn whoever_starts_a_service_again_begins_empty() {
    let mut shop = Shop::start().await;
    shop.deploys(&["web", "api"], 1, FILE).await;
    shop.loses_its_server(1).await;
    let id = shop.server.restart(shop.production, json!({ "empty_disks": true })).await;
    shop.ready(id).await;
    let web = shop.container("web").await;
    let now = shop.disk().await;
    assert_eq!((&now["id"], &now["lost_at"]), (&json!(disk(&web)), &Value::Null));
    assert_eq!(shop.runtime("web").await["status_message"], Value::Null);
}

#[tokio::test]
async fn a_backup_without_the_disk_starts_nothing() {
    let mut shop = Shop::start().await;
    shop.deploys(&["web", "api"], 1, FILE).await;
    shop.back_up().await;
    shop.loses_its_server(1).await;
    let id = shop.begins(&["web"], 2, FILE).await;
    shop.server.settle().await;
    let order = shop.server.order("disks.restore").await;
    // The newest backup of its set is another one than this console knows, and does not have it.
    let result = json!({ "backup_id": order["params"]["backup_id"], "disks": [], "databases": [], "files": 0, "bytes": 0,
                         "left_out": 0 });
    shop.server.says(&order, json!({ "state": "succeeded", "result": result })).await;
    let d = shop.ends(id).await;
    assert_eq!((&d["status"], &d["status_message"]), (&json!("failed"), &json!("restore_failed")), "{d}");
    assert!(d["status_detail"].as_str().unwrap().contains("does not have the disk `web/data`"), "{d}");
    assert!(shop.containers_in(shop.production, "web").await.is_empty());
    assert!(shop.disk().await["lost_at"].is_string());

    // The storage is away, and comes back: the next deployment asks again.
    let id = shop.begins(&["web"], 3, FILE).await;
    let d = shop.ends(id).await;
    assert_eq!(d["status"], "failed", "no other set has it: {d}");
}
