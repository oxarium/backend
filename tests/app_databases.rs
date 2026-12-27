//! One Postgres for the apps of a workspace: what a release asks for and hears, what the server is
//! told of it, and what the database routers learn. The server's agent is a simulated one.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::time::Duration;

use common::agent::SimAgent;
use common::{TestApp, User};
use data_encoding::BASE64;
use http::StatusCode;
use oxarium_backend::db::scram::ScramKeys;
use oxarium_backend::db::{controller, routes};
use oxarium_backend::effects::Effects;
use oxarium_backend::repo;
use oxarium_backend::service::app_databases::{self, Outcome, Wish};
use oxarium_backend::state::AppState;
use serde_json::{Value, json};
use uuid::Uuid;

/// The first agent that knows them.
const AGENT: &str = "0.6.0-sim";

struct Server {
    app: TestApp,
    owner: User,
    node: SimAgent,
    agent: &'static str,
    /// The disk is nearly full.
    full: bool,
}

fn wish<'a>(user: &'a str, database: &'a str, password: &'a str) -> Wish<'a> {
    Wish { user, database, password, extensions: &[] }
}

/// One pass of a release, in a transaction of its own.
async fn ask(state: &AppState, environment: Uuid, service: &str, wish: &Wish<'_>) -> Outcome {
    let mut tx = state.db.begin().await.unwrap();
    let mut effects = Effects::default();
    let outcome = app_databases::ensure(&mut tx, state, &mut effects, environment, service, wish).await.unwrap();
    effects.commit(state, tx).await.unwrap();
    outcome
}

impl Server {
    async fn start(agent: &'static str) -> Self {
        let _ = tracing_subscriber::fmt().with_max_level(tracing::Level::WARN).with_test_writer().try_init();
        let app = TestApp::spawn_with(|env| {
            for (k, v) in [
                ("POSTGRES_IMAGE", "registry.example/oxarium-postgres:18.7-2"),
                ("ROUTER_IMAGE", "registry.example/oxarium-router:0.6.0"),
            ] {
                env.insert(k.to_owned(), v.to_owned());
            }
        })
        .await;
        let owner = app.setup_owner().await;
        let fleet = app.start_fleet().await;
        let token = app.join_token(&owner.auth, "db-free").await.body["token"].as_str().unwrap().to_owned();
        let mut node = app.agent(&fleet);
        let mut body = node.join_body(&token, "db-1");
        body["agent_version"] = json!(agent);
        node.join_with(&body).await.assert(201, "");
        let server = Self { app, owner, node, agent, full: false };
        server.report(0, Vec::new(), json!([])).await;
        server
    }

    async fn report(&self, generation: i64, instances: Vec<Value>, operations: Value) {
        let mut body = SimAgent::report_body(generation, Value::Array(instances), operations);
        body["agent_version"] = json!(self.agent);
        if self.full {
            body["usage"]["disk_bytes_used"] = json!(95_i64 << 30);
            body["usage"]["disk_bytes_available"] = json!(5_i64 << 30);
        }
        self.node.call("POST", "/agent/v1/report", Some(&body)).await.assert(200, "");
    }

    async fn pass(&self) {
        controller::run_pass(&self.app.state).await.unwrap();
    }

    async fn desired(&self) -> Value {
        let desired = self.node.desired(0, 0).await;
        desired.assert(200, "");
        desired.body
    }

    /// The spec of the one Postgres that the server has.
    async fn spec(&self) -> Value {
        let desired = self.desired().await;
        let mut found = desired["instances"].as_array().unwrap().iter().filter(|i| i["kind"] == "postgres");
        let spec = found.next().unwrap_or_else(|| panic!("no Postgres in {desired}"))["spec"].clone();
        assert!(found.next().is_none(), "more than one Postgres in {desired}");
        spec
    }

    /// What an agent does with its desired state: everything runs, every app has its database or is
    /// locked, and every operation ends as `dropped` says. Returns the operations.
    async fn converge(&self, dropped: bool) -> Vec<Value> {
        let desired = self.desired().await;
        let instances = desired["instances"].as_array().unwrap().iter().map(|i| {
            let mut report = json!({
                "id": i["id"], "generation": i["generation"], "state": "running", "restarts": 0, "healthy": true,
                "started_at": "2026-01-01T00:00:00Z", "address": "127.0.0.1",
            });
            if i["kind"] == "postgres" {
                let apps = i["spec"]["apps"].as_array().unwrap().iter().map(|a| {
                    let state = if a["locked"] == true { "locked" } else { "ready" };
                    json!({ "name": a["name"], "state": state, "bytes_used": 8_000_000 })
                });
                report["postgres"] = json!({
                    "size_bytes": 20_000_000, "connections": 1, "apps": apps.collect::<Vec<_>>(),
                    "max_connections": i["spec"]["settings"]["max_connections"],
                });
            }
            report
        });
        let operations = desired["operations"].as_array().unwrap().clone();
        let ended = operations.iter().map(|o| {
            let state = if dropped { "succeeded" } else { "failed" };
            json!({ "id": o["id"], "state": state, "result": { "dropped": dropped } })
        });
        self.report(desired["generation"].as_i64().unwrap(), instances.collect(), ended.collect()).await;
        operations
    }

    async fn ask(&self, environment: Uuid, service: &str, wish: &Wish<'_>) -> Outcome {
        ask(&self.app.state, environment, service, wish).await
    }

    /// As a release does it: pass after pass until it is there.
    async fn get(&self, environment: Uuid, service: &str, wish: &Wish<'_>) {
        for _ in 0..4 {
            match self.ask(environment, service, wish).await {
                Outcome::Ready => return,
                Outcome::Pending => {}
                other => panic!("{other:?}"),
            }
            self.pass().await;
            self.converge(true).await;
            self.pass().await;
        }
        panic!("the database of {service} never came");
    }

    /// The end of a release that went through.
    async fn release(&self, environment: Uuid, keep: &[&str]) {
        let state = &self.app.state;
        let mut tx = state.db.begin().await.unwrap();
        let mut effects = Effects::default();
        app_databases::release(&mut tx, &mut effects, environment, keep).await.unwrap();
        effects.commit(state, tx).await.unwrap();
    }

    async fn project(&self, name: &str) -> (Uuid, Uuid) {
        self.app.create_project(&self.owner.auth, self.owner.workspace_id, name).await
    }

    /// The release that runs in an environment now came through just now.
    async fn deployed(&self, project: Uuid, environment: Uuid) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO deployments (id, number, workspace_id, project_id, environment_id, status, source_type, \
                                      created_by_type, created_by_name, switched_at) \
             SELECT $1, 1 + count(*), $2, $3, $4, 'ready', 'images', 'system', 'test', now() \
             FROM deployments WHERE environment_id = $4",
        )
        .bind(id)
        .bind(self.owner.workspace_id)
        .bind(project)
        .bind(environment)
        .execute(&self.app.owner_db)
        .await
        .unwrap();
        sqlx::query("UPDATE environments SET active_deployment_id = $1 WHERE id = $2")
            .bind(id)
            .bind(environment)
            .execute(&self.app.owner_db)
            .await
            .unwrap();
        id
    }

    /// What the routers have: (the shared Postgres, the apps), each null when there is none.
    async fn routes(&self) -> (Value, Value) {
        let snapshot = routes::snapshot(&self.app.state).await.unwrap();
        let body: Value = serde_json::from_slice(&snapshot.body).unwrap();
        (body["databases"][0].clone(), body["apps"].clone())
    }

    async fn shared(&self) -> Value {
        let r = self.app.get(&self.shared_path(), &self.owner.auth).await;
        r.assert(StatusCode::OK, "");
        r.body
    }

    fn shared_path(&self) -> String {
        format!("/v1/workspaces/{}/apps/database", self.owner.workspace_id)
    }

    async fn number(&self, sql: &'static str) -> i64 {
        sqlx::query_scalar(sql).fetch_one(&self.app.owner_db).await.unwrap()
    }

    async fn sql(&self, sql: &'static str) {
        sqlx::query(sql).execute(&self.app.owner_db).await.unwrap();
    }
}

/// Which of the passwords that a login takes this one is.
fn takes(login: &Value, password: &str) -> Option<&'static str> {
    let scram = &login["scram"];
    let salt = BASE64.decode(scram["salt"].as_str().unwrap().as_bytes()).unwrap();
    let keys = ScramKeys::derive(password, &salt, 4096);
    let stored = json!(BASE64.encode(&keys.stored_key));
    if scram["stored_key"] == stored {
        Some("current")
    } else if scram["previous"]["stored_key"] == stored {
        Some("previous")
    } else {
        None
    }
}

/// (user, database, login) of every way into a database that the containers of an app have.
fn ways(app: &Value) -> Vec<(String, String, String)> {
    let text = |v: &Value| v.as_str().unwrap().to_owned();
    let all = app["databases"].as_array().unwrap().iter();
    all.map(|d| (text(&d["user"]), text(&d["database"]), text(&d["login"]))).collect()
}

#[tokio::test]
async fn the_apps_of_a_workspace_share_one_postgres() {
    let server = Server::start(AGENT).await;
    let (_, n8n) = server.project("n8n").await;
    let (_, umami) = server.project("Umami").await;
    server.app.get(&server.shared_path(), &server.owner.auth).await.assert(StatusCode::NOT_FOUND, "not_found");

    let first = wish("n8n", "n8n", "one");
    assert_eq!(server.ask(n8n, "db", &first).await, Outcome::Pending);
    let shared = server.shared().await;
    assert_eq!(shared["database"]["kind"], "apps");
    assert_eq!(shared["database"]["connection"]["users"], json!({}), "nobody but the apps has a login");
    assert_eq!(shared["apps"][0]["service"], "db");
    assert_eq!(shared["apps"][0]["bytes_used"], Value::Null);
    server.pass().await;
    let spec = server.spec().await;
    assert_eq!((&spec["kind"], &spec["workspace"]), (&json!("apps"), &Value::Null));
    assert_eq!(spec["settings"]["max_connections"], 300, "{spec}");
    let app = &spec["apps"][0];
    let name = app["name"].as_str().unwrap().to_owned();
    assert!(name.len() == 10 && name.starts_with("a_"), "{name}");
    assert!(app["verifier"].as_str().unwrap().starts_with("SCRAM-SHA-256$4096:"));
    assert_eq!((&app["connections"], &app["locked"]), (&json!(100), &json!(false)));
    assert!(app.get("limit_bytes").is_none(), "only a person sets one");
    assert_eq!(server.ask(n8n, "db", &first).await, Outcome::Pending, "the server has not said that it is there");
    server.converge(true).await;
    server.pass().await;
    assert_eq!(server.ask(n8n, "db", &first).await, Outcome::Ready);

    // The second one is told to the Postgres that is there, and its report alone makes it ready.
    let second = Wish { extensions: &["vector"], ..wish("postgres", "postgres", "two") };
    assert_eq!(server.ask(umami, "postgres", &second).await, Outcome::Pending);
    server.pass().await;
    let spec = server.spec().await;
    let apps = spec["apps"].as_array().unwrap();
    assert_eq!(apps.len(), 2);
    assert_eq!(apps.iter().find(|a| a["name"] != name.as_str()).unwrap()["extensions"], json!(["vector"]));
    assert_eq!(server.ask(umami, "postgres", &second).await, Outcome::Pending);
    server.sql("DELETE FROM compute_attention").await;
    server.converge(true).await;
    let waiting = server.number("SELECT count(*) FROM compute_attention").await;
    assert_eq!(waiting, 2, "the releases that asked are looked at again at once");
    assert_eq!(server.ask(umami, "postgres", &second).await, Outcome::Ready);

    // Asking for what is there changes nothing.
    let rows = "SELECT sum(xmin::text::bigint)::bigint FROM app_databases";
    let before = server.number(rows).await;
    assert_eq!(server.ask(n8n, "db", &first).await, Outcome::Ready);
    assert_eq!(server.ask(umami, "postgres", &second).await, Outcome::Ready);
    assert_eq!(server.number(rows).await, before);
    assert_eq!(server.number("SELECT count(*) FROM databases").await, 1);

    let shared = server.shared().await;
    let apps: Vec<_> =
        shared["apps"].as_array().unwrap().iter().map(|a| (&a["project_name"], &a["bytes_used"])).collect();
    assert_eq!(apps, [(&json!("n8n"), &json!(8_000_000)), (&json!("Umami"), &json!(8_000_000))]);

    let (database, apps) = server.routes().await;
    let roles: Vec<&String> = database["roles"].as_object().unwrap().keys().collect();
    assert!(roles.len() == 2 && roles.iter().all(|r| r.starts_with("a_")), "{roles:?}");
    assert_eq!((&database["pool"]["size"], &database["pool"]["platform"]), (&json!(290), &json!(1)));
    for login in database["logins"].as_array().unwrap() {
        assert_eq!((&login["user"], &login["database"]), (&login["role"], &login["role"]));
        assert_eq!(login["mode"], "session");
        assert!(login.get("expires_at").is_none_or(Value::is_null), "{login}");
    }
    let mut seen: Vec<_> = apps.as_array().unwrap().iter().flat_map(ways).map(|w| (w.0, w.1)).collect();
    seen.sort();
    let same = |name: &str| (name.to_owned(), name.to_owned());
    assert_eq!(seen, [same("n8n"), same("postgres")]);
}

#[tokio::test]
async fn a_release_changes_the_login_and_what_runs_keeps_its_own() {
    let server = Server::start(AGENT).await;
    let (project, env) = server.project("Shop").await;
    let says = |password: &'static str| wish("app", "app", password);
    let state = async |password: &str| takes(&server.routes().await.0["logins"][0], password);
    server.get(env, "db", &says("one")).await;
    assert_eq!(state("one").await, Some("current"));

    // Nothing in Postgres changes, so it is there at once.
    assert_eq!(server.ask(env, "db", &says("two")).await, Outcome::Ready);
    assert_eq!((state("two").await, state("one").await), (Some("current"), Some("previous")));
    // That release failed: what runs still says "one", whatever the next one says.
    assert_eq!(server.ask(env, "db", &says("three")).await, Outcome::Ready);
    assert_eq!(
        (state("three").await, state("one").await, state("two").await),
        (Some("current"), Some("previous"), None)
    );
    // Back to what runs, and the release goes through.
    assert_eq!(server.ask(env, "db", &says("one")).await, Outcome::Ready);
    assert_eq!((state("one").await, state("three").await), (Some("current"), Some("previous")));
    server.release(env, &["db"]).await;
    assert_eq!((state("one").await, state("three").await), (Some("current"), None));

    // One that went through is what runs, also while the containers before it are still there.
    assert_eq!(server.ask(env, "db", &says("four")).await, Outcome::Ready);
    server.deployed(project, env).await;
    assert_eq!(server.ask(env, "db", &says("five")).await, Outcome::Ready);
    assert_eq!(
        (state("five").await, state("four").await, state("one").await),
        (Some("current"), Some("previous"), None)
    );

    // Another user and another name of the database lead to the same place.
    server.release(env, &["db"]).await;
    let (_, before) = server.routes().await;
    let login = ways(&before[0])[0].2.clone();
    assert_eq!(server.ask(env, "db", &wish("shop", "orders", "six")).await, Outcome::Ready);
    let (_, both) = server.routes().await;
    let way = |user: &str, database: &str| (user.to_owned(), database.to_owned(), login.clone());
    assert_eq!(ways(&both[0]), [way("shop", "orders"), way("app", "app")]);
    server.release(env, &["db"]).await;
    let (_, after) = server.routes().await;
    assert_eq!(ways(&after[0]), [way("shop", "orders")]);
    assert_eq!(server.spec().await["apps"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn a_service_that_goes_leaves_its_data_and_finds_it_again() {
    let server = Server::start(AGENT).await;
    let (_, env) = server.project("Shop").await;
    let app = wish("app", "app", "one");
    server.get(env, "db", &app).await;
    let name = server.spec().await["apps"][0]["name"].clone();

    // Under another name in the file it is the same one.
    assert_eq!(server.ask(env, "postgres", &app).await, Outcome::Ready);
    server.release(env, &["postgres"]).await;
    server.pass().await;
    let spec = server.spec().await;
    assert_eq!((&spec["apps"][0]["name"], &spec["apps"][0]["locked"]), (&name, &json!(false)));

    // A release without it: nobody gets in, and everything stays.
    server.release(env, &[]).await;
    server.pass().await;
    let spec = server.spec().await;
    assert_eq!((&spec["apps"][0]["name"], &spec["apps"][0]["locked"]), (&name, &json!(true)));
    let (database, apps) = server.routes().await;
    assert_eq!((&database["logins"], &database["roles"], &apps), (&json!([]), &json!({}), &Value::Null));
    assert_eq!(server.shared().await["apps"], json!([]));
    assert!(server.converge(true).await.is_empty(), "nothing is dropped");

    // Its server has to open it, so that takes a pass.
    let other = wish("app", "app", "another");
    assert_eq!(server.ask(env, "postgres", &other).await, Outcome::Pending);
    server.get(env, "postgres", &other).await;
    let spec = server.spec().await;
    assert_eq!((&spec["apps"][0]["name"], &spec["apps"][0]["locked"]), (&name, &json!(false)));
    let (database, _) = server.routes().await;
    let login = &database["logins"][0];
    assert_eq!((takes(login, "another"), takes(login, "one")), (Some("current"), None));

    // Two services of the file that runs cannot swap their logins in one release.
    server.get(env, "more", &wish("more", "more", "two")).await;
    let Outcome::Failed(why) = server.ask(env, "more", &other).await else { panic!("taken") };
    assert!(why.starts_with("more: ") && why.contains("`postgres`"), "{why}");
    let Outcome::Failed(why) = server.ask(env, "more", &wish("more", "more", "")).await else { panic!("no password") };
    assert_eq!(why, "more: It has no password.");
}

#[tokio::test]
async fn the_database_of_a_deleted_project_goes_a_day_later() {
    let server = Server::start(AGENT).await;
    let (shop, env) = server.project("Shop").await;
    let (_, other) = server.project("Other").await;
    let app = wish("app", "app", "one");
    server.get(env, "db", &app).await;
    server.get(other, "db", &app).await;
    let (_, apps) = server.routes().await;
    assert_eq!(apps.as_array().unwrap().len(), 2, "two apps may say the same");

    let project = format!("/v1/projects/{shop}");
    server.app.delete_json(&project, &server.owner.auth, json!({ "confirm_name": "Shop" })).await.ok();
    assert_eq!(server.routes().await.1.as_array().unwrap().len(), 1, "nobody gets in from now on");
    server.pass().await;
    assert!(server.converge(true).await.is_empty(), "it is kept for a day");
    let locked = |spec: &Value| {
        let mut all = spec["apps"].as_array().unwrap().iter();
        all.find(|a| a["locked"] == true).map(|a| a["name"].clone())
    };
    let name = locked(&server.spec().await).expect("locked");

    const DUE: &str =
        "UPDATE app_databases SET delete_after = now() - interval '1 second' WHERE delete_after IS NOT NULL";
    server.sql(DUE).await;
    server.pass().await;
    let asked = server.converge(false).await;
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert_eq!((&asked[0]["kind"], &asked[0]["params"]["name"]), (&json!("postgres.app_database.delete"), &name));
    server.pass().await;
    assert!(server.converge(true).await.is_empty(), "it could not: again in an hour");
    server.sql(DUE).await;
    server.pass().await;
    assert_eq!(server.converge(true).await.len(), 1);
    server.pass().await;
    let spec = server.spec().await;
    assert_eq!((spec["apps"].as_array().unwrap().len(), locked(&spec)), (1, None));
    let secrets = "SELECT count(*) FROM app_databases WHERE deleted_at IS NOT NULL AND length(client_key_sealed) + \
                   length(stored_key) + length(role_stored_key) + length(role_server_key) > 0";
    assert_eq!(server.number(secrets).await, 0);
    server.converge(true).await;
    server.pass().await;
    assert_eq!(server.ask(other, "db", &app).await, Outcome::Ready, "its neighbour noticed nothing");

    // The Postgres goes back to a time when it was there: it goes again.
    let id = server.shared().await["database"]["id"].as_str().unwrap().parse().unwrap();
    repo::app_databases::came_back(&server.app.db, id).await.unwrap();
    server.pass().await;
    assert_eq!(server.converge(true).await[0]["params"]["name"], name);
    server.pass().await;
    server.pass().await;
    assert!(server.converge(true).await.is_empty(), "once");
}

#[tokio::test]
async fn a_container_is_known_to_the_routers_with_its_address() {
    let server = Server::start(AGENT).await;
    let (project, env) = server.project("Shop").await;
    server.get(env, "db", &wish("app", "app", "one")).await;
    assert_eq!(server.routes().await.1[0]["instances"], json!([]));
    let deployment = server.deployed(project, env).await;
    let (service, instance) = (Uuid::now_v7(), Uuid::now_v7());
    sqlx::query("INSERT INTO services (id, project_id, workspace_id, name, kind) VALUES ($1, $2, $3, 'app', 'web')")
        .bind(service)
        .bind(project)
        .bind(server.owner.workspace_id)
        .execute(&server.app.owner_db)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO instances (id, node_id, kind, generation, spec, cpu_millis, memory_bytes, service_id, \
                                environment_id, deployment_id) \
         VALUES ($1, $2, 'container', 1, '{}', 100, 1048576, $3, $4, $5)",
    )
    .bind(instance)
    .bind(server.node.node_id)
    .bind(service)
    .bind(env)
    .bind(deployment)
    .execute(&server.app.owner_db)
    .await
    .unwrap();
    server.converge(true).await;
    // Its report alone tells the routers: no pass in between.
    let (_, apps) = server.routes().await;
    let known = &apps[0]["instances"][0];
    assert_eq!((&known["address"], &known["node_id"]), (&json!("127.0.0.1"), &json!(server.node.node_id)));
    let url = known["url"].as_str().unwrap();
    assert!(url.starts_with("https://") && url.ends_with(&format!(":8491/node/v1/instances/{instance}")), "{url}");
}

#[tokio::test]
async fn only_the_apps_have_something_in_their_postgres() {
    let server = Server::start(AGENT).await;
    let (_, env) = server.project("Shop").await;
    let app = wish("app", "app", "one");
    server.get(env, "db", &app).await;
    let database = server.shared().await["database"].clone();
    let path = format!("/v1/databases/{}", database["id"].as_str().unwrap());
    let auth = &server.owner.auth;
    server.app.get(&path, auth).await.assert(StatusCode::OK, "");
    server.app.get(&format!("{path}/backups"), auth).await.assert(StatusCode::OK, "");
    server.app.get(&format!("{path}/metrics"), auth).await.assert(StatusCode::OK, "");
    for path in [format!("{path}/schema"), format!("{path}/migrations")] {
        server.app.get(&path, auth).await.assert(StatusCode::NOT_FOUND, "not_found");
    }
    for (call, body) in [
        ("query", json!({ "sql": "SELECT 1" })),
        ("sessions", json!({ "role": "readonly" })),
        ("credentials/rotate", json!({ "role": "app" })),
        ("migrations/plan", json!({ "files": [] })),
    ] {
        server.app.post(&format!("{path}/{call}"), auth, body).await.assert(StatusCode::NOT_FOUND, "not_found");
    }
    let r = server.app.put(&format!("{path}/extensions/vector"), auth, json!({})).await;
    r.assert(StatusCode::NOT_FOUND, "not_found");

    // It stays while an app needs it. After that a person may delete it, and the next app gets a new one.
    let confirm = json!({ "confirm_name": database["ref"] });
    server.app.delete_json(&path, auth, confirm.clone()).await.assert(StatusCode::CONFLICT, "conflict");
    server.release(env, &[]).await;
    server.app.delete_json(&path, auth, confirm).await.ok();
    server.app.get(&server.shared_path(), auth).await.assert(StatusCode::NOT_FOUND, "not_found");
    assert_eq!(server.number("SELECT count(*) FROM app_databases").await, 0);
    assert_eq!(server.ask(env, "db", &app).await, Outcome::Pending);
    assert_ne!(server.shared().await["database"]["ref"], database["ref"]);
}

#[tokio::test]
async fn it_waits_for_a_server_that_knows_apps_and_has_room() {
    let mut server = Server::start("0.5.1-sim").await;
    let (_, env) = server.project("Shop").await;
    let app = wish("app", "app", "one");
    assert_eq!(server.ask(env, "db", &app).await, Outcome::Pending);
    server.pass().await;
    assert_eq!(server.desired().await["instances"], json!([]), "the agent would refuse it");
    assert_eq!(server.ask(env, "db", &app).await, Outcome::Pending, "agents are updated by themselves");

    (server.agent, server.full) = (AGENT, true);
    server.report(0, Vec::new(), json!([])).await;
    server.pass().await;
    let failed = |why: &str| Outcome::Failed(format!("db: {why}"));
    let full =
        "The server's disk is 95 % full. From 80 % on it takes no new database: free some space, then try again.";
    assert_eq!(server.ask(env, "db", &app).await, failed(full));
    // Its disk has room by now, and its memory has none.
    server.full = false;
    server.report(0, Vec::new(), json!([])).await;
    server.sql("UPDATE nodes SET memory_bytes = 1048576").await;
    server.pass().await;
    assert_eq!(server.ask(env, "db", &app).await, failed("No server has room for the Postgres of the apps."));
    server.sql("UPDATE nodes SET memory_bytes = 8589934592").await;
    server.pass().await;
    server.get(env, "db", &app).await;
}

#[tokio::test]
async fn it_waits_for_routers_that_know_apps() {
    let server = Server::start(AGENT).await;
    let (_, env) = server.project("Shop").await;
    let app = wish("app", "app", "one");
    server.get(env, "db", &app).await;
    oxarium_backend::db::ensure_router_workload(&server.app.state).await.unwrap();
    let router = Uuid::now_v7();
    for sql in [
        "INSERT INTO instances (id, workload_id, node_id, generation, spec, cpu_millis, memory_bytes) \
         SELECT $1, w.id, $2, 1, '{}', 100, 1048576 FROM system_workloads w WHERE w.name = 'db-router'",
        "INSERT INTO router_reports (instance_id, node_id, router_version, databases) VALUES ($1, $2, '0.5.1', 0)",
    ] {
        sqlx::query(sql).bind(router).bind(server.node.node_id).execute(&server.app.owner_db).await.unwrap();
    }
    assert_eq!(server.ask(env, "db", &app).await, Outcome::Pending, "the update is not through");
    server.sql("UPDATE router_reports SET router_version = '0.6.0'").await;
    assert_eq!(server.ask(env, "db", &app).await, Outcome::Ready);
}

#[tokio::test]
async fn two_releases_at_once_make_one_postgres() {
    let server = Server::start(AGENT).await;
    let (_, one) = server.project("One").await;
    let (_, two) = server.project("Two").await;
    let (state, app) = (&server.app.state, wish("app", "app", "one"));
    let mut first = state.db.begin().await.unwrap();
    let mut effects = Effects::default();
    let made = app_databases::ensure(&mut first, state, &mut effects, one, "db", &app).await.unwrap();
    assert_eq!(made, Outcome::Pending);
    // The other one does not wait for it.
    let other = tokio::time::timeout(Duration::from_secs(10), server.ask(two, "db", &app)).await;
    assert_eq!(other.expect("it waited"), Outcome::Pending);
    effects.commit(state, first).await.unwrap();
    server.get(two, "db", &app).await;
    assert_eq!(server.ask(one, "db", &app).await, Outcome::Ready);
    assert_eq!(server.number("SELECT count(*) FROM databases").await, 1);
}

#[tokio::test]
async fn a_server_with_many_apps_can_still_report() {
    let server = Server::start(AGENT).await;
    let (_, env) = server.project("Shop").await;
    server.get(env, "db", &wish("app", "app", "one")).await;
    let desired = server.desired().await;
    let apps: Vec<Value> = (0..256)
        .map(|n| json!({ "name": format!("a_{n:08}"), "state": "failed", "bytes_used": 1, "message": "x".repeat(400) }))
        .collect();
    let report = json!({
        "id": desired["instances"][0]["id"], "generation": desired["instances"][0]["generation"], "state": "running",
        "address": "127.0.0.1", "postgres": { "size_bytes": 1, "connections": 1, "apps": apps },
    });
    server.report(desired["generation"].as_i64().unwrap(), vec![report], json!([])).await;
    let kept = "SELECT jsonb_array_length(postgres->'apps')::bigint FROM instances WHERE kind = 'postgres'";
    assert_eq!(server.number(kept).await, 256);
    let longest = "SELECT max(length(a->>'message'))::bigint FROM instances, jsonb_array_elements(postgres->'apps') a";
    assert_eq!(server.number(longest).await, 200);
}

#[tokio::test]
async fn without_databases_an_app_keeps_its_own_container() {
    let app = TestApp::spawn().await;
    let owner = app.setup_owner().await;
    let (_, env) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
    assert!(!app_databases::available(&app.state));
    assert_eq!(ask(&app.state, env, "db", &wish("app", "app", "one")).await, Outcome::Off);
}
