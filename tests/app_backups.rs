//! Backups of the apps' disks (app-backups.md): the console decides when and with which key, and a server, which the
//! test plays, says what came of it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeSet;
use std::time::Duration;

use common::agent::SimAgent;
use common::s3::{BUCKET, FakeS3};
use common::{Auth, Fleet, TestApp, User};
use http::StatusCode;
use oxarium_backend::apps::backups;
use oxarium_backend::objects::keys::Root;
use oxarium_backend::{alerts, platform_backup};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

const ACCESS_KEY: &str = "test-access-key";
const SECRET: &str = "test-secret-key-0123456789";
const OWN_STORAGE: &str = "http://10.96.0.1:3900";

/// A console, its bucket, and a server with an agent.
struct World {
    app: TestApp,
    owner: User,
    fleet: Fleet,
    node: SimAgent,
}

/// An app with these disks. Nothing of it runs here.
struct App {
    project: Uuid,
    environment: Uuid,
    disks: Vec<Uuid>,
}

impl App {
    fn path(&self) -> String {
        format!("/v1/projects/{}/app/backups", self.project)
    }
}

/// How the console gets to a bucket.
fn bucket(endpoint: &str) -> Vec<(&'static str, String)> {
    vec![
        ("BACKUP_S3_ENDPOINT", endpoint.to_owned()),
        ("BACKUP_S3_BUCKET", BUCKET.to_owned()),
        ("BACKUP_S3_ACCESS_KEY_ID", ACCESS_KEY.to_owned()),
        ("BACKUP_S3_SECRET_ACCESS_KEY", SECRET.to_owned()),
        ("BACKUP_S3_PREFIX", "here".to_owned()),
    ]
}

impl World {
    async fn new() -> (Self, FakeS3) {
        let s3 = FakeS3::start().await;
        (Self::with(bucket(&s3.endpoint), "0.7.0-sim").await, s3)
    }

    async fn with(storage: Vec<(&'static str, String)>, agent: &str) -> Self {
        let app = TestApp::spawn_with(|env| {
            env.insert("APPS_DOMAIN".to_owned(), "apps.example.test".to_owned());
            env.insert("HTTP_ROUTER_IMAGE".to_owned(), "registry.example/http-router:0.4.0".to_owned());
            env.extend(storage.into_iter().map(|(name, value)| (name.to_owned(), value)));
        })
        .await;
        let owner = app.setup_owner().await;
        let fleet = app.start_fleet().await;
        let node = Self::server(&app, &fleet, &owner, agent, "server-1").await;
        Self { app, owner, fleet, node }
    }

    async fn server(app: &TestApp, fleet: &Fleet, owner: &User, agent: &str, hostname: &str) -> SimAgent {
        let token = app.join_token(&owner.auth, "system").await.body["token"].as_str().unwrap().to_owned();
        let mut node = app.agent(fleet);
        node.version = agent.to_owned();
        node.join(&token, hostname).await.assert(201, "");
        node.report(0, json!([]), json!([])).await.assert(200, "");
        node
    }

    async fn sql(&self, statement: &'static str) {
        sqlx::query(statement).execute(&self.app.owner_db).await.unwrap();
    }

    async fn count(&self, query: &'static str) -> i64 {
        sqlx::query_scalar(query).fetch_one(&self.app.owner_db).await.unwrap()
    }

    /// Installed three days ago.
    async fn app(&self, name: &str, disks: &[&str]) -> App {
        let (project, environment) = self.app.create_project(&self.owner.auth, self.owner.workspace_id, name).await;
        let db = &self.app.owner_db;
        let installed = "INSERT INTO project_apps (project_id, installed_by_type, installed_by_name) \
                         VALUES ($1, 'system', 'system')";
        sqlx::query(installed).bind(project).execute(db).await.unwrap();
        let mut ids = Vec::new();
        for name in disks {
            let id = Uuid::now_v7();
            let made = "INSERT INTO service_volumes (id, project_id, environment_id, key, name, node_id, created_at, \
                                                     backed_up_since) \
                        VALUES ($1, $2, $3, 'key-of-' || $4, $4, $5, now() - interval '3 days', \
                                now() - interval '3 days')";
            let made = sqlx::query(made).bind(id).bind(project).bind(environment).bind(name);
            made.bind(self.node.node_id.unwrap()).execute(db).await.unwrap();
            ids.push(id);
        }
        App { project, environment, disks: ids }
    }

    async fn tick(&self) {
        backups::tick(&self.app.state).await;
    }

    /// What a server is to do for the disks of its apps.
    async fn orders_of(&self, node: &SimAgent) -> Vec<Value> {
        let r = node.desired(0, 0).await;
        r.assert(200, "");
        let operations = r.body["operations"].as_array().unwrap().iter();
        operations.filter(|of| of["kind"].as_str().unwrap().starts_with("disks.")).cloned().collect()
    }

    async fn orders(&self) -> Vec<Value> {
        self.orders_of(&self.node).await
    }

    #[track_caller]
    fn only(mut orders: Vec<Value>) -> Value {
        assert_eq!(orders.len(), 1, "{orders:?}");
        orders.remove(0)
    }

    async fn order(&self) -> Value {
        Self::only(self.orders().await)
    }

    async fn says(&self, operations: Value, disks: Value) {
        Self::reports(&self.node, operations, disks).await;
    }

    /// A server reports. More than two in one second are too many.
    async fn reports(node: &SimAgent, operations: Value, disks: Value) {
        let mut body = SimAgent::report_body(0, json!([]), operations);
        body["agent_version"] = json!(node.version);
        body["disks"] = disks;
        loop {
            let r = node.call("POST", "/agent/v1/report", Some(&body)).await;
            if r.status != 429 {
                return r.assert(200, "");
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    }

    async fn ends(&self, order: &Value, result: Value) {
        self.says(json!([{ "id": order["id"], "state": "succeeded", "result": result }]), json!([])).await;
    }

    async fn fails(&self, order: &Value, message: &str) {
        self.says(json!([{ "id": order["id"], "state": "failed", "message": message }]), json!([])).await;
    }

    async fn page_for(&self, app: &App, auth: &Auth) -> Value {
        let r = self.app.get(&app.path(), auth).await;
        r.assert(StatusCode::OK, "");
        r.body
    }

    async fn page(&self, app: &App) -> Value {
        self.page_for(app, &self.owner.auth).await
    }

    /// As if all that has happened had been two days ago.
    async fn two_days_later(&self) {
        self.sql(
            "UPDATE app_backups SET created_at = created_at - interval '2 days', \
             finished_at = finished_at - interval '2 days'",
        )
        .await;
        self.sql("UPDATE operations SET created_at = created_at - interval '2 days'").await;
    }

    async fn a_month_later(&self) {
        self.sql(
            "UPDATE app_backup_sets SET created_at = created_at - interval '31 days', \
             checked_at = checked_at - interval '31 days'",
        )
        .await;
        self.sql("UPDATE operations SET created_at = created_at - interval '31 days'").await;
        self.two_days_later().await;
    }

    /// An app is backed up when its turn comes.
    async fn backs_up(&self) -> Value {
        let orders = self.orders().await.into_iter();
        let order = Self::only(orders.filter(|of| of["kind"] == "disks.backup").collect());
        self.ends(&order, made(&order, &[])).await;
        order
    }

    /// The newest alert of a rule, after a look: its state, and what it says.
    async fn alert(&self, rule: &str) -> Option<(String, String)> {
        alerts::pass(&self.app.state).await.unwrap();
        let newest = "SELECT status, summary FROM alerts WHERE rule = $1 ORDER BY id DESC LIMIT 1";
        sqlx::query_as(newest).bind(rule).fetch_optional(&self.app.owner_db).await.unwrap()
    }
}

/// What an agent says of a check. `damaged`: what it has found.
fn read(order: &Value, damaged: Value) -> Value {
    assert_eq!(order["kind"], "disks.check");
    json!({ "backup_id": Uuid::now_v7(), "blocks": 12, "bytes_read": 7000, "damaged": damaged })
}

fn now() -> String {
    OffsetDateTime::now_utc().replace_nanosecond(0).unwrap().format(&Rfc3339).unwrap()
}

/// How the set has a backup.
fn known(id: &Value, moment: &str) -> Value {
    json!({ "id": id, "why": "night", "moment": moment, "whole": true, "disks": ["key-of-data"], "bytes": 3000,
            "new_bytes": 1000, "deployment_id": null })
}

/// What an agent says of a good backup. `before`: the others of the set.
fn made(order: &Value, before: &[Value]) -> Value {
    let (of, at) = (&order["params"], now());
    let trees = of["disks"].as_array().unwrap().iter().enumerate().map(|(n, disk)| {
        json!({ "kind": "disk", "name": disk["name"], "volume_id": disk["volume_id"], "files": 10 + n,
                "directories": 2, "others": 0, "bytes": 1000, "left_out": n })
    });
    let mut backups = before.to_vec();
    backups.push(known(&of["backup_id"], &at));
    json!({ "id": of["backup_id"], "why": of["why"], "deployment_id": of["deployment_id"], "agent": "0.7.0",
            "started_at": at, "finished_at": at, "moment": at, "whole": true, "stood_still_ms": 612,
            "list": { "name": "lists/x", "bytes": 100, "sha256": "" }, "trees": trees.collect::<Vec<_>>(),
            "bytes": 2000, "new_bytes": 1200, "backups": backups, "stored_bytes": 5000 })
}

#[tokio::test]
async fn each_night_an_app_is_backed_up() {
    let (world, s3) = World::new().await;
    let notes = world.app("Notes", &["data", "files"]).await;
    let page = world.page(&notes).await;
    assert_eq!((&page["data"], &page["reason"], &page["key_saved"]), (&json!([]), &Value::Null, &Value::Null));
    assert!(world.orders().await.is_empty());

    world.tick().await;
    let order = world.order().await;
    let of = &order["params"];
    assert_eq!((&order["kind"], &of["why"], &of["based_on"]), (&json!("disks.backup"), &json!("night"), &Value::Null));
    let disk = |n: usize, name: &str| json!({ "name": format!("key-of-{name}"), "volume_id": notes.disks[n] });
    assert_eq!(of["disks"], json!([disk(0, "data"), disk(1, "files")]));
    assert_eq!((&of["stop_app"], &of["keep"]), (&json!(false), &json!({ "days": 7, "weeks": 4 })));
    let storage = json!({
        "endpoint": s3.endpoint, "region": "us-east-1", "bucket": BUCKET, "force_path_style": true,
        "prefix": format!("here/apps/{}/", of["set_id"].as_str().unwrap()),
        "access_key_id": ACCESS_KEY, "secret_access_key": SECRET,
    });
    assert_eq!(of["storage"], storage);
    let key = data_encoding::BASE64.decode(of["encryption_key"].as_str().unwrap().as_bytes()).unwrap();
    assert_eq!(key.len(), 32);
    let stored: Value =
        sqlx::query_scalar("SELECT params FROM operations").fetch_one(&world.app.owner_db).await.unwrap();
    assert!(stored["storage"].is_null() && stored["encryption_key"].is_null(), "{stored}");
    // It is asked for once, and stays the same as long as it goes on.
    world.tick().await;
    assert_eq!(world.order().await, order);

    let running = json!([{ "id": order["id"], "state": "running" }]);
    let point = json!({ "operation_id": order["id"], "phase": "reading", "done_bytes": 700, "bytes": 2000 });
    world.says(running, json!([point])).await;
    let row = world.page(&notes).await["data"][0].clone();
    assert_eq!((&row["state"], &row["id"]), (&json!("running"), &of["backup_id"]));
    assert_eq!(row["progress"], json!({ "phase": "reading", "done_bytes": 700, "bytes": 2000 }));

    world.ends(&order, made(&order, &[])).await;
    assert!(world.orders().await.is_empty());
    let page = world.page(&notes).await;
    let row = &page["data"][0];
    assert_eq!((&row["state"], &row["progress"], &row["problem"]), (&json!("done"), &Value::Null, &Value::Null));
    assert_eq!((&row["whole"], &row["stood_still_ms"], &row["files"]), (&json!(true), &json!(612), &json!(21)));
    assert_eq!((&row["bytes"], &row["new_bytes"], &page["bytes_stored"]), (&json!(2000), &json!(1200), &json!(5000)));
    let disks = json!([
        { "key": "key-of-data", "name": "data", "files": 10, "bytes": 1000 },
        { "key": "key-of-files", "name": "files", "files": 11, "bytes": 1000, "left_out": 1 },
    ]);
    assert_eq!(row["disks"], disks);
    assert_eq!((&page["key_saved"], &page["on_this_server"]), (&json!(false), &json!(false)));
    let next = OffsetDateTime::parse(page["next_at"].as_str().unwrap(), &Rfc3339).unwrap();
    let ahead = next - OffsetDateTime::now_utc();
    assert!(ahead.is_positive() && ahead <= time::Duration::hours(25), "{ahead}");

    // One in a night, and the next one in the next.
    world.tick().await;
    assert!(world.orders().await.is_empty());
    world.two_days_later().await;
    world.tick().await;
    let another = world.order().await;
    let with = &another["params"];
    assert_ne!(with["backup_id"], of["backup_id"]);
    assert_eq!((&with["set_id"], &with["encryption_key"]), (&of["set_id"], &of["encryption_key"]));
}

#[tokio::test]
async fn the_night_is_where_the_project_is() {
    let (world, _s3) = World::new().await;
    let mut minutes = BTreeSet::new();
    for (n, zone) in [None, Some("America/New_York"), Some("Pacific/Kiritimati"), None].into_iter().enumerate() {
        let app = world.app(&format!("App {n}"), &["data"]).await;
        if let Some(zone) = zone {
            let set = "INSERT INTO analytics_settings (project_id, time_zone) VALUES ($1, $2) \
                       ON CONFLICT (project_id) DO UPDATE SET time_zone = EXCLUDED.time_zone";
            sqlx::query(set).bind(app.project).bind(zone).execute(&world.app.owner_db).await.unwrap();
        }
        let next = world.page(&app).await["next_at"].as_str().unwrap().to_owned();
        let next = OffsetDateTime::parse(&next, &Rfc3339).unwrap();
        let there = "SELECT extract(epoch FROM ($1 AT TIME ZONE $2)::time)::bigint / 60";
        let there = sqlx::query_scalar(there).bind(next).bind(zone.unwrap_or("Asia/Jakarta"));
        let minute: i64 = there.fetch_one(&world.app.owner_db).await.unwrap();
        assert!((60..300).contains(&minute), "{zone:?}: {next}");
        minutes.insert(minute);
    }
    assert!(minutes.len() > 1, "they do not all begin at once");
}

#[tokio::test]
async fn a_night_that_fails_is_tried_again_and_said_once() {
    let (world, _s3) = World::new().await;
    let notes = world.app("Notes", &["data"]).await;
    let said = async || world.count("SELECT count(*) FROM audit_events WHERE action = 'app.backup_failed'").await;
    for n in 1..=5 {
        world.tick().await;
        let order = world.order().await;
        world.fails(&order, "storage_unreachable: the bucket does not answer").await;
        let page = world.page(&notes).await;
        assert_eq!(page["data"].as_array().unwrap().len(), n);
        assert_eq!(page["data"][0]["state"], "failed");
        assert_eq!(page["data"][0]["problem"], "storage_unreachable");
        assert_eq!(page["data"][0]["problem_detail"], "the bucket does not answer");
        assert_eq!(said().await, 1);
        world.tick().await;
        assert!(world.orders().await.is_empty(), "not at once");
        world.sql("UPDATE app_backups SET finished_at = finished_at - interval '61 minutes'").await;
    }
    world.tick().await;
    assert!(world.orders().await.is_empty(), "that is enough for one night");

    world.two_days_later().await;
    world.tick().await;
    let order = world.order().await;
    world.ends(&order, made(&order, &[])).await;
    assert_eq!(world.page(&notes).await["data"][0]["state"], "done");
    world.two_days_later().await;
    world.tick().await;
    world.fails(&world.order().await, "interrupted: the server was short of memory").await;
    assert_eq!(said().await, 2);
}

#[tokio::test]
async fn a_server_does_one_after_the_other() {
    let (world, _s3) = World::new().await;
    let (notes, shop) = (world.app("Notes", &["data"]).await, world.app("Shop", &["data"]).await);
    world.tick().await;
    let first = world.order().await;
    world.tick().await;
    assert_eq!(world.order().await["id"], first["id"]);
    // With its answer it gets the next one.
    world.ends(&first, made(&first, &[])).await;
    let second = world.order().await;
    assert_ne!(second["params"]["set_id"], first["params"]["set_id"]);
    assert_ne!(second["params"]["encryption_key"], first["params"]["encryption_key"]);
    world.fails(&second, "interrupted: its program ended too early").await;
    assert!(world.orders().await.is_empty());
    let states: BTreeSet<String> = [world.page(&notes).await, world.page(&shop).await]
        .iter()
        .map(|page| page["data"][0]["state"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(states, ["done", "failed"].map(str::to_owned).into());
    assert_eq!(world.count("SELECT count(*) FROM operations WHERE handled_at IS NOT NULL AND result IS NULL").await, 2);
}

#[tokio::test]
async fn somebody_asks_for_one() {
    let (world, _s3) = World::new().await;
    let (app, owner) = (&world.app, &world.owner);
    let (notes, shop) = (world.app("Notes", &["data"]).await, world.app("Shop", &["data"]).await);
    let developer = app.add_member(&owner.auth, owner.workspace_id, "dev@example.com", "developer").await;
    let viewer = app.add_member(&owner.auth, owner.workspace_id, "viewer@example.com", "viewer").await;
    for other in [&developer.auth, &viewer.auth] {
        app.post_empty(&notes.path(), other).await.assert(StatusCode::FORBIDDEN, "forbidden");
        assert_eq!(world.page_for(&notes, other).await["data"], json!([]));
    }

    let r = app.post_empty(&notes.path(), &owner.auth).await;
    r.assert(StatusCode::CREATED, "");
    assert_eq!((&r.body["state"], &r.body["why"]), (&json!("running"), &json!("asked")));
    let order = world.order().await;
    assert_eq!((&order["params"]["backup_id"], &order["params"]["why"]), (&r.body["id"], &json!("asked")));
    app.post_empty(&notes.path(), &owner.auth).await.assert(StatusCode::CONFLICT, "backup_running");

    // That of another app waits, once.
    let r = app.post_empty(&shop.path(), &owner.auth).await;
    r.assert(StatusCode::CREATED, "");
    assert_eq!(r.body["state"], "waiting");
    let again = app.post_empty(&shop.path(), &owner.auth).await;
    assert_eq!((&again.body["id"], &again.body["state"]), (&r.body["id"], &json!("waiting")));
    world.ends(&order, made(&order, &[])).await;
    let order = world.order().await;
    assert_eq!(order["params"]["backup_id"], r.body["id"]);
    // Every failure of one that somebody asked for is said.
    world.fails(&order, "no_room: the server's disk is full").await;
    let asked = "SELECT count(*) FROM audit_events WHERE action = 'app.backup_requested'";
    assert_eq!(world.count(asked).await, 3);
    assert_eq!(world.count("SELECT count(*) FROM audit_events WHERE action = 'app.backup_failed'").await, 1);
    // What was asked for is the night's as well.
    world.sql("UPDATE app_backups SET finished_at = finished_at - interval '61 minutes'").await;
    world.tick().await;
    assert_eq!(world.order().await["params"]["set_id"], order["params"]["set_id"]);
}

#[tokio::test]
async fn a_token_waits_for_somebody_to_agree() {
    let (world, _s3) = World::new().await;
    let (app, owner) = (&world.app, &world.owner);
    let notes = world.app("Notes", &["data", "files"]).await;
    let scopes = ["projects:read", "deployments:write"];
    let (_, token) = app.create_token(&owner.auth, owner.workspace_id, &scopes, None).await;
    let (_, reads) = app.create_token(&owner.auth, owner.workspace_id, &["projects:read"], None).await;
    app.post_empty(&notes.path(), &reads).await.assert(StatusCode::FORBIDDEN, "forbidden");

    let r = app.post_empty(&notes.path(), &token).await;
    r.assert(StatusCode::ACCEPTED, "");
    assert_eq!((&r.body["action"], &r.body["status"]), (&json!("app.backup"), &json!("pending")));
    assert_eq!(r.body["resource"]["detail"], "Back up the disks of Notes");
    assert!(world.orders().await.is_empty() && world.page_for(&notes, &token).await["data"] == json!([]));
    let approve = format!("/v1/approvals/{}/approve", r.body["id"].as_str().unwrap());
    app.post_empty(&approve, &owner.auth).await.assert(StatusCode::OK, "");
    let order = world.order().await;
    assert_eq!(world.page(&notes).await["data"][0]["id"], order["params"]["backup_id"]);

    let change = json!({ "stop_app": true, "disks": [{ "id": notes.disks[1], "backed_up": false }] });
    let r = app.patch(&notes.path(), &token, change).await;
    r.assert(StatusCode::ACCEPTED, "");
    assert_eq!(r.body["action"], "app.backup_settings");
    assert_eq!(r.body["resource"]["detail"], "Backups of Notes: the app ends for each, without files");
    assert_eq!(world.page(&notes).await["stop_app"], json!(false));
    let approve = format!("/v1/approvals/{}/approve", r.body["id"].as_str().unwrap());
    app.post_empty(&approve, &owner.auth).await.assert(StatusCode::OK, "");
    let page = world.page(&notes).await;
    assert_eq!((&page["stop_app"], &page["disks"][1]["backed_up"]), (&json!(true), &json!(false)));
}

#[tokio::test]
async fn an_app_says_what_is_backed_up_and_how() {
    let (world, _s3) = World::new().await;
    let (app, owner) = (&world.app, &world.owner);
    let notes = world.app("Notes", &["data", "files"]).await;
    let page = world.page(&notes).await;
    let disks = json!([{ "id": notes.disks[0], "key": "key-of-data", "name": "data", "backed_up": true },
                       { "id": notes.disks[1], "key": "key-of-files", "name": "files", "backed_up": true }]);
    assert_eq!((&page["disks"], &page["stop_app"]), (&disks, &json!(false)));
    assert_eq!(page["check"], json!({ "on": true, "last_at": null, "ok": null, "bytes": null }));

    let without = json!([{ "id": notes.disks[1], "backed_up": false }]);
    let change = json!({ "stop_app": true, "check": false, "disks": without });
    let r = app.patch(&notes.path(), &owner.auth, change.clone()).await;
    r.assert(StatusCode::OK, "");
    assert_eq!((&r.body["stop_app"], &r.body["check"]["on"]), (&json!(true), &json!(false)));
    assert_eq!(r.body["disks"][1]["backed_up"], json!(false));
    // The same once more changes nothing.
    app.patch(&notes.path(), &owner.auth, change).await.assert(StatusCode::OK, "");
    let changed = "SELECT count(*) FROM audit_events WHERE action = 'app.backup_settings_changed'";
    assert_eq!(world.count(changed).await, 1);
    let nobodys = json!({ "disks": [{ "id": Uuid::now_v7(), "backed_up": false }] });
    app.patch(&notes.path(), &owner.auth, nobodys).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    let developer = app.add_member(&owner.auth, owner.workspace_id, "dev@example.com", "developer").await;
    app.patch(&notes.path(), &developer.auth, json!({ "check": true }))
        .await
        .assert(StatusCode::FORBIDDEN, "forbidden");

    world.tick().await;
    let order = world.order().await;
    let data = json!([{ "name": "key-of-data", "volume_id": notes.disks[0] }]);
    assert_eq!((&order["params"]["stop_app"], &order["params"]["disks"]), (&json!(true), &data));
    world.ends(&order, made(&order, &[])).await;

    let none = json!({ "disks": [{ "id": notes.disks[0], "backed_up": false }] });
    let r = app.patch(&notes.path(), &owner.auth, none).await;
    assert_eq!((&r.body["reason"], &r.body["next_at"]), (&json!("no_disks"), &Value::Null));
    assert_eq!(r.body["data"].as_array().unwrap().len(), 1, "what there is stays");
    world.two_days_later().await;
    world.tick().await;
    assert!(world.orders().await.is_empty());
    app.post_empty(&notes.path(), &owner.auth).await.assert(StatusCode::CONFLICT, "conflict");
}

#[tokio::test]
async fn there_are_none_without_a_storage_or_with_an_agent_from_before() {
    let world = World::with(Vec::new(), "0.7.0-sim").await;
    let notes = world.app("Notes", &["data"]).await;
    assert_eq!(world.page(&notes).await["reason"], "no_storage");
    world.tick().await;
    assert!(world.orders().await.is_empty());
    let r = world.app.post_empty(&notes.path(), &world.owner.auth).await;
    r.assert(StatusCode::NOT_IMPLEMENTED, "not_supported");

    let s3 = FakeS3::start().await;
    let world = World::with(bucket(&s3.endpoint), "0.6.0-sim").await;
    let notes = world.app("Notes", &["data"]).await;
    let page = world.page(&notes).await;
    assert_eq!((&page["reason"], &page["next_at"]), (&json!("agent_too_old"), &Value::Null));
    world.tick().await;
    assert!(world.orders().await.is_empty());
    world.app.post_empty(&notes.path(), &world.owner.auth).await.assert(StatusCode::CONFLICT, "conflict");

    // A project that is no app has no such page.
    let (project, _) = world.app.create_project(&world.owner.auth, world.owner.workspace_id, "Shop").await;
    let path = format!("/v1/projects/{project}/app/backups");
    world.app.get(&path, &world.owner.auth).await.assert(StatusCode::NOT_FOUND, "not_found");
}

#[tokio::test]
async fn what_is_in_a_set_is_what_its_server_says() {
    let (world, _s3) = World::new().await;
    let notes = world.app("Notes", &["data"]).await;
    let ids = async || {
        let page = world.page(&notes).await;
        let ids = page["data"].as_array().unwrap().iter().map(|row| row["id"].as_str().unwrap().to_owned());
        ids.collect::<Vec<_>>()
    };
    // Made before this console was brought back from an older backup of its own.
    let older = [Uuid::now_v7(), Uuid::now_v7()].map(|id| known(&json!(id), "2026-12-20T18:30:00Z"));
    world.tick().await;
    let first = world.order().await;
    world.ends(&first, made(&first, &older)).await;
    let id = |of: &Value| of.as_str().unwrap().to_owned();
    let (one, two) = (id(&older[0]["id"]), id(&older[1]["id"]));
    let three = id(&first["params"]["backup_id"]);
    assert_eq!(ids().await, [three.clone(), two.clone(), one.clone()]);
    let row = world.page(&notes).await["data"][2].clone();
    assert_eq!(
        (&row["state"], &row["moment"], &row["why"]),
        (&json!("done"), &json!("2026-12-20T18:30:00Z"), &json!("night"))
    );
    assert_eq!((&row["disks"], &row["bytes"]), (&json!([{ "key": "key-of-data", "name": "data" }]), &json!(3000)));

    // The first of them is only not told of. The second has gone.
    world.two_days_later().await;
    world.tick().await;
    let order = world.order().await;
    let mut result = made(&order, &[known(&json!(three), "2026-12-21T18:30:00Z")]);
    result["not_told"] = json!(1);
    world.ends(&order, result).await;
    let four = id(&order["params"]["backup_id"]);
    assert_eq!(ids().await, [four.clone(), three.clone(), two, one]);
    world.two_days_later().await;
    world.tick().await;
    let order = world.order().await;
    world.ends(&order, made(&order, &[known(&json!(four), "2026-12-23T18:30:00Z")])).await;
    assert_eq!(ids().await, [id(&order["params"]["backup_id"]), four]);

    // A backup is there also when its answer was too long to keep.
    world.two_days_later().await;
    world.tick().await;
    let order = world.order().await;
    world.ends(&order, json!({ "much": "x".repeat(300 * 1024) })).await;
    let row = world.page(&notes).await["data"][0].clone();
    assert_eq!(
        (&row["state"], &row["moment"], &row["disks"]),
        (&json!("done"), &Value::Null, &json!([{ "key": "key-of-data", "name": "data" }]))
    );
}

#[tokio::test]
async fn another_server_or_another_bucket_begins_another_set() {
    let (world, _s3) = World::new().await;
    let notes = world.app("Notes", &["data"]).await;
    world.tick().await;
    let first = world.order().await;
    world.ends(&first, made(&first, &[])).await;

    // Its disks are on another server now.
    let other = World::server(&world.app, &world.fleet, &world.owner, "0.7.0-sim", "server-2").await;
    let moved = "UPDATE service_volumes SET node_id = $1";
    sqlx::query(moved).bind(other.node_id.unwrap()).execute(&world.app.owner_db).await.unwrap();
    world.tick().await;
    assert!(world.orders().await.is_empty());
    let second = World::only(world.orders_of(&other).await);
    let sets = [&first, &second].map(|order| order["params"]["set_id"].clone());
    let keys = [&first, &second].map(|order| order["params"]["encryption_key"].clone());
    assert!(sets[0] != sets[1] && keys[0] != keys[1]);
    let ended = "SELECT count(*) FROM app_backup_sets WHERE ended_at IS NOT NULL \
                 AND delete_after BETWEEN now() + interval '27 days' AND now() + interval '28 days'";
    assert_eq!(world.count(ended).await, 1);
    let page = world.page(&notes).await;
    let states: Vec<&Value> = page["data"].as_array().unwrap().iter().map(|row| &row["state"]).collect();
    assert_eq!(states, ["running", "done"]);
    assert!(page["data"][0]["delete_after"].is_null() && page["data"][1]["delete_after"].is_string(), "{page}");

    // The time of the first one is over, but its backup is the only good one.
    world.sql("UPDATE app_backup_sets SET delete_after = now() WHERE ended_at IS NOT NULL").await;
    for _ in 0..3 {
        world.tick().await;
    }
    assert_eq!(world.count("SELECT count(*) FROM app_backup_sets").await, 2);
    world.sql("UPDATE app_backup_sets SET delete_after = now() + interval '1 day' WHERE ended_at IS NOT NULL").await;

    // The backups go to another place from now on: what was begun comes to its end.
    let elsewhere = "UPDATE app_backup_sets SET place = jsonb_set(place, '{bucket}', '\"the-one-before\"')";
    world.sql(elsewhere).await;
    world.sql("UPDATE app_backups SET state = 'waiting', operation_id = NULL WHERE state = 'running'").await;
    world.sql("DELETE FROM operations").await;
    world.tick().await;
    let third = World::only(world.orders_of(&other).await);
    assert!(!sets.contains(&third["params"]["set_id"]));
    let page = world.page(&notes).await;
    assert_eq!(page["data"][1]["problem"], "moved");
    assert_eq!(page["data"][1]["problem_detail"], "the backups of this app go to another place now");

    // Once there is a newer good one, the sets before it go when their time is over.
    let done = json!([{ "id": third["id"], "state": "succeeded", "result": made(&third, &[]) }]);
    World::reports(&other, done, json!([])).await;
    world.sql("UPDATE app_backup_sets SET delete_after = now() WHERE ended_at IS NOT NULL").await;
    for _ in 0..3 {
        world.tick().await;
    }
    assert_eq!(world.count("SELECT count(*) FROM app_backup_sets").await, 1);
    let page = world.page(&notes).await;
    let states: Vec<&Value> = page["data"].as_array().unwrap().iter().map(|row| &row["state"]).collect();
    assert_eq!(states, ["done"]);
}

#[tokio::test]
async fn the_backups_of_an_app_that_is_gone_go_after_four_weeks() {
    let (world, s3) = World::new().await;
    let (notes, shop) = (world.app("Notes", &["data"]).await, world.app("Shop", &["data"]).await);
    let mut kept = BTreeSet::new();
    for _ in 0..2 {
        world.tick().await;
        let order = world.order().await;
        let set = order["params"]["set_id"].as_str().unwrap();
        for name in ["packs/1", "backups/1"] {
            s3.put(&format!("here/apps/{set}/{name}"));
        }
        world.ends(&order, made(&order, &[])).await;
    }
    let of = "SELECT id FROM app_backup_sets WHERE environment_id = $1";
    let of = async |app: &App| -> Uuid {
        sqlx::query_scalar(of).bind(app.environment).fetch_one(&world.app.owner_db).await.unwrap()
    };
    let (gone, stays) = (of(&notes).await, of(&shop).await);
    kept.extend(["packs/1", "backups/1"].map(|name| format!("here/apps/{stays}/{name}")));

    let project = format!("/v1/projects/{}", notes.project);
    let r = world.app.delete_json(&project, &world.owner.auth, json!({ "confirm_name": "Notes" })).await;
    assert!(r.status.is_success(), "{}", r.text);
    world.tick().await;
    let ended = "SELECT count(*) FROM app_backup_sets WHERE ended_at IS NOT NULL \
                 AND delete_after BETWEEN now() + interval '27 days' AND now() + interval '28 days'";
    assert_eq!((world.count(ended).await, s3.keys().len()), (1, 4));

    world.sql("UPDATE app_backup_sets SET delete_after = now() WHERE ended_at IS NOT NULL").await;
    world.tick().await;
    assert_eq!(s3.keys(), kept.into_iter().collect::<Vec<_>>());
    // Something came just then: nothing goes without a look that finds nothing.
    s3.put(&format!("here/apps/{gone}/packs/2"));
    world.tick().await;
    assert_eq!((world.count("SELECT count(*) FROM app_backup_sets").await, s3.keys().len()), (2, 2));
    world.tick().await;
    let left: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM app_backup_sets").fetch_all(&world.app.owner_db).await.unwrap();
    assert_eq!(left, [stays]);
    assert_eq!(world.count("SELECT count(*) FROM app_backups").await, 1);
}

#[tokio::test]
async fn in_the_servers_own_storage_a_set_has_a_key_of_its_own() {
    let root = "5a".repeat(32);
    let own = vec![("STORAGE_LOCAL_ENDPOINT", OWN_STORAGE.to_owned()), ("STORAGE_ROOT_SECRET", root.clone())];
    let world = World::with(own, "0.7.0-sim").await;
    let notes = world.app("Notes", &["data"]).await;
    world.tick().await;
    let order = world.order().await;
    let of = &order["params"];
    let key = format!("app-{}", of["set_id"].as_str().unwrap());
    assert_eq!((&of["storage"]["endpoint"], &of["storage"]["access_key_id"]), (&json!(OWN_STORAGE), &json!(key)));
    assert_eq!(of["storage"]["secret_access_key"], json!(Root::from_hex(&root).unwrap().secret_for(&key)));
    assert_eq!(of["keep"], json!({ "days": 3, "weeks": 0 }));
    assert_eq!(world.page(&notes).await["on_this_server"], json!(true));
}

#[tokio::test]
async fn once_a_month_all_of_a_backup_is_read() {
    let (world, _s3) = World::new().await;
    let (notes, shop) = (world.app("Notes", &["data"]).await, world.app("Shop", &["data"]).await);
    let never = json!({ "on": true, "last_at": null, "ok": null, "bytes": null });
    world.tick().await;
    world.backs_up().await;
    world.backs_up().await;
    assert!(world.orders().await.is_empty(), "all of it is new");

    world.a_month_later().await;
    world.tick().await;
    let first = world.order().await;
    assert_eq!(first["kind"], "disks.backup", "this night's backup goes first");
    world.ends(&first, made(&first, &[])).await;
    // It goes on beside the backup of another app.
    let orders = world.orders().await;
    let kinds: Vec<&str> = orders.iter().map(|of| of["kind"].as_str().unwrap()).collect();
    assert_eq!(kinds, ["disks.backup", "disks.check"]);
    let (check, of) = (&orders[1], &orders[1]["params"]);
    let fields: BTreeSet<&str> = of.as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(fields, ["set_id", "newest", "storage", "encryption_key"].into());
    assert_eq!(of["newest"], json!(true));
    for same in ["set_id", "storage", "encryption_key"] {
        assert_eq!(of[same], first["params"][same], "{same}");
    }
    let second = world.backs_up().await;
    assert_eq!(world.order().await["id"], check["id"], "one check at a time");
    assert_eq!((&world.page(&notes).await["check"], &world.page(&shop).await["check"]), (&never, &never));

    world.ends(check, read(check, json!([]))).await;
    let check = world.order().await;
    assert_eq!(check["params"]["set_id"], second["params"]["set_id"]);
    world.ends(&check, read(&check, json!([]))).await;
    assert!(world.orders().await.is_empty());
    for app in [&notes, &shop] {
        let check = world.page(app).await["check"].clone();
        assert_eq!((&check["on"], &check["ok"], &check["bytes"]), (&json!(true), &json!(true), &json!(7000)));
        assert!(check["last_at"].is_string(), "{check}");
    }

    // Not in the next night, only after another month, and not of an app that is never checked.
    world.two_days_later().await;
    world.tick().await;
    world.backs_up().await;
    world.backs_up().await;
    assert!(world.orders().await.is_empty());
    world.a_month_later().await;
    let r = world.app.patch(&notes.path(), &world.owner.auth, json!({ "check": false })).await;
    assert_eq!((&r.body["check"]["on"], &r.body["check"]["ok"]), (&json!(false), &json!(true)));
    world.tick().await;
    world.backs_up().await;
    world.backs_up().await;
    let check = world.order().await;
    let of = "SELECT environment_id FROM app_backup_sets WHERE id = $1::text::uuid";
    let of = sqlx::query_scalar::<_, Uuid>(of).bind(check["params"]["set_id"].as_str().unwrap());
    assert_eq!(of.fetch_one(&world.app.owner_db).await.unwrap(), shop.environment);
    world.ends(&check, read(&check, json!([]))).await;
    assert!(world.orders().await.is_empty());
}

#[tokio::test]
async fn a_check_that_comes_to_no_end_is_made_another_night() {
    let (world, _s3) = World::new().await;
    let notes = world.app("Notes", &["data"]).await;
    world.tick().await;
    world.backs_up().await;
    world.a_month_later().await;
    for _ in 0..3 {
        world.tick().await;
        world.backs_up().await;
        let check = world.order().await;
        assert_eq!(check["kind"], "disks.check");
        world.fails(&check, "storage_unreachable: the bucket does not answer").await;
        world.tick().await;
        assert!(world.orders().await.is_empty(), "not once more in the same night");
        assert_eq!(world.page(&notes).await["check"]["last_at"], Value::Null);
        world.two_days_later().await;
    }
    world.tick().await;
    world.backs_up().await;
    assert!(world.orders().await.is_empty(), "that is enough for one month");
    assert_eq!(world.count("SELECT count(*) FROM audit_events WHERE action = 'app.backup_damaged'").await, 0);
    assert_eq!(world.count("SELECT count(*) FROM app_backup_sets").await, 1);
}

#[tokio::test]
async fn what_is_damaged_is_saved_anew_at_once() {
    let (world, _s3) = World::new().await;
    let notes = world.app("Notes", &["data"]).await;
    platform_backup::console::sweep(&world.app.state).await;
    world.tick().await;
    world.backs_up().await;
    for times in 1..=2 {
        world.a_month_later().await;
        world.tick().await;
        let before = world.backs_up().await;
        assert!(world.alert("app_backup_damaged").await.is_none_or(|(status, _)| status == "resolved"));
        let check = world.order().await;
        let bytes = if times == 1 {
            world.ends(&check, read(&check, json!([{ "object": "packs/x", "place": 4711 }]))).await;
            json!(7000)
        } else {
            world.fails(&check, "damaged: lists/x is damaged at byte 52").await;
            Value::Null
        };
        // With another key, and nothing of what was there before is used for it.
        let anew = world.order().await;
        assert_eq!((&anew["kind"], &anew["params"]["why"]), (&json!("disks.backup"), &json!("night")));
        for other in ["set_id", "encryption_key"] {
            assert_ne!(anew["params"][other], before["params"][other], "{other}");
        }
        let check = world.page(&notes).await["check"].clone();
        assert_eq!((&check["ok"], &check["bytes"]), (&json!(false), &bytes));
        let text = "The backups of Notes are damaged: the storage has lost or changed a part of them. All of its disks \
                    are backed up once more.";
        assert_eq!(world.alert("app_backup_damaged").await, Some(("firing".to_owned(), text.to_owned())));
        assert_eq!(world.count("SELECT count(*) FROM audit_events WHERE action = 'app.backup_damaged'").await, times);

        world.ends(&anew, made(&anew, &[])).await;
        assert_eq!(world.alert("app_backup_damaged").await.unwrap().0, "resolved");
        assert_eq!(world.page(&notes).await["check"]["last_at"], Value::Null, "nobody has read the new one yet");
        assert!(world.orders().await.is_empty());
        let ended = "SELECT count(*) FROM app_backup_sets WHERE ended_at IS NOT NULL AND damaged IS NOT NULL";
        assert_eq!(world.count(ended).await, times);
    }
}

#[tokio::test]
async fn two_nights_without_a_good_backup_are_said() {
    let (world, _s3) = World::new().await;
    let (app, owner) = (&world.app, &world.owner);
    let notes = world.app("Notes", &["data", "files"]).await;
    let rules = app.get(&format!("/v1/workspaces/{}/alert-rules", owner.workspace_id), &owner.auth).await;
    let rules: Vec<&str> =
        rules.body["data"].as_array().unwrap().iter().map(|rule| rule["rule"].as_str().unwrap()).collect();
    assert!(rules.contains(&"app_backup_late") && rules.contains(&"app_backup_damaged"), "{rules:?}");
    let alert = async || world.alert("app_backup_late").await;
    let says = |more: &str| Some(("firing".to_owned(), format!("Notes has had no good backup for two days. {more}")));

    assert_eq!(alert().await, None);
    platform_backup::console::sweep(&app.state).await;
    assert_eq!(alert().await, None, "there is a storage since now");
    world.sql("UPDATE platform_installation SET bucket_since = now() - interval '55 hours'").await;
    // A console that has just begun waits for the backups of the nights in which it was off.
    assert!(alerts::look(&app.state, false).await.unwrap().is_empty());
    assert_eq!(alert().await, says("It has none yet."));
    world.sql("UPDATE nodes SET health = 'down'").await;
    assert_eq!(alert().await, says("It has none yet. Its server does not answer."));
    world.sql("UPDATE nodes SET health = 'healthy'").await;
    world.tick().await;
    assert_eq!(alert().await, says("It has none yet. One is on its way."));
    world.fails(&world.order().await, "storage_unreachable: the bucket does not answer").await;
    assert_eq!(alert().await, says("It has none yet. The storage does not answer."));
    world.sql("UPDATE app_backups SET finished_at = finished_at - interval '61 minutes'").await;
    world.tick().await;
    world.fails(&world.order().await, "Something nobody has a word for: 7").await;
    assert_eq!(alert().await, says("It has none yet. The last try failed."));
    world.sql("UPDATE app_backups SET finished_at = finished_at - interval '61 minutes'").await;
    world.tick().await;
    world.backs_up().await;
    assert_eq!(alert().await.unwrap().0, "resolved");

    // A lost server would take the key with it, although there are backups of the platform.
    world
        .sql("INSERT INTO platform_backups (trigger, finished_at, object_key) VALUES ('now', now(), 'platform/1')")
        .await;
    assert_eq!(alert().await, says("No backup of Oxarium itself has the key of its newest one."));
    world.sql("UPDATE app_backup_sets SET key_saved_at = now()").await;
    assert_eq!(alert().await.unwrap().0, "resolved");

    world.sql("UPDATE app_backups SET finished_at = now() - interval '53 hours' WHERE state = 'done'").await;
    assert_eq!(alert().await.unwrap().0, "resolved");
    world.sql("UPDATE app_backups SET finished_at = now() - interval '55 hours' WHERE state = 'done'").await;
    let last = "SELECT to_char(max(finished_at) AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI') FROM app_backups \
                WHERE state = 'done'";
    let last: String = sqlx::query_scalar(last).fetch_one(&app.owner_db).await.unwrap();
    assert_eq!(alert().await, says(&format!("The last one is from {last} UTC.")));
    assert!(alerts::look(&app.state, false).await.unwrap().is_empty(), "a start of the console does not end it");

    // Nothing of it is backed up any more.
    let all = |backed_up: bool| {
        let disks = notes.disks.iter().map(|id| json!({ "id": id, "backed_up": backed_up }));
        json!({ "disks": disks.collect::<Vec<_>>() })
    };
    app.patch(&notes.path(), &owner.auth, all(false)).await.assert(StatusCode::OK, "");
    let over = alerts::look(&app.state, false).await.unwrap();
    assert!(matches!(&over[..], [change] if !change.fired), "{over:?}");
    assert_eq!(alert().await.unwrap().0, "resolved");
    world.sql("DELETE FROM app_backups").await;
    app.patch(&notes.path(), &owner.auth, all(true)).await.assert(StatusCode::OK, "");
    assert_eq!(alert().await.unwrap().0, "resolved", "two nights begin anew");
    world.sql("UPDATE service_volumes SET backed_up_since = now() - interval '55 hours'").await;
    assert_eq!(alert().await, says("It has none yet."));
    // What went with a lost server cannot be backed up.
    world.sql("UPDATE service_volumes SET node_id = NULL, lost_at = now()").await;
    assert_eq!(alert().await.unwrap().0, "resolved");
}

#[tokio::test]
async fn a_server_that_is_away_for_a_day_gets_no_order_for_later() {
    let (world, _s3) = World::new().await;
    let (app, owner) = (&world.app, &world.owner);
    let notes = world.app("Notes", &["data"]).await;
    world.sql("UPDATE nodes SET health = 'down'").await;
    world.tick().await;
    assert!(world.page(&notes).await["data"] == json!([]), "a night waits for its server");
    let r = app.post_empty(&notes.path(), &owner.auth).await;
    assert_eq!(r.body["state"], "waiting");
    world.sql("UPDATE app_backups SET created_at = created_at - interval '25 hours'").await;
    world.tick().await;
    let row = world.page(&notes).await["data"][0].clone();
    assert_eq!(
        (&row["state"], &row["problem"], &row["problem_detail"]),
        (&json!("failed"), &json!("server_away"), &json!("the server has not come to it within a day"))
    );
}
