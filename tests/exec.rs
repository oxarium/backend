//! Commands in the running containers of a service (contract exec.md): who may run one, what its server gets of it and
//! when, what comes of it, and that it never runs twice. The server is simulated: a test says what its agent does.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::io::Write;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use common::agent::SimAgent;
use common::{Auth, Resp, TestApp, User};
use data_encoding::{BASE64, HEXLOWER};
use http::{Method, StatusCode};
use oxarium_backend::compute::{self, controller};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tracing_subscriber::fmt::MakeWriter;
use uuid::Uuid;

/// A service that always runs, and one that has a container only while it is its turn.
const SERVICES: &str = r#"
[services.worker]
kind = "worker"
start = "node worker.js"

[services.nightly]
kind = "cron"
start = "node nightly.js"
schedule = "0 3 * * *"
"#;

/// What is given to a command and nobody else may read.
const SECRET: &str = "s3cret-4f1b-of-the-admin";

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

/// The tables in which `what` stands, as text or as bytes.
async fn stands_in(app: &TestApp, what: &str) -> Vec<String> {
    let tables: Vec<String> =
        sqlx::query_scalar("SELECT format('%I', tablename) FROM pg_tables WHERE schemaname = 'public' ORDER BY 1")
            .fetch_all(&app.owner_db)
            .await
            .unwrap();
    assert!(tables.len() > 50, "{tables:?}");
    let mut found = Vec::new();
    for table in tables {
        let there: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT EXISTS (SELECT FROM {table} t \
                            WHERE strpos(t::text, $1) > 0 OR strpos(t::text, $2) > 0 OR strpos(t::text, $3) > 0)"
        )))
        .bind(what)
        .bind(HEXLOWER.encode(what.as_bytes()))
        .bind(BASE64.encode(what.as_bytes()).trim_end_matches('='))
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
        if there {
            found.push(table);
        }
    }
    found
}

fn deadline(command: &Value) -> OffsetDateTime {
    OffsetDateTime::parse(command["deadline"].as_str().unwrap(), &Rfc3339).unwrap()
}

/// A project with production and staging, and the server on which its services run.
struct Site {
    app: TestApp,
    owner: User,
    node: SimAgent,
    prod: Uuid,
    staging: Uuid,
    worker: Uuid,
    nightly: Uuid,
}

impl Site {
    async fn start() -> Self {
        let app = TestApp::spawn_with(|env| {
            common::cloud(env);
            env.insert("APPS_DOMAIN".to_owned(), "apps.example.test".to_owned());
            env.insert("HTTP_ROUTER_IMAGE".to_owned(), "registry.example/oxarium-http-router:0.4.0".to_owned());
        })
        .await;
        let owner = app.setup_owner().await;
        let fleet = app.start_fleet().await;
        compute::startup(&app.state).await.unwrap();
        let token = app.join_token(&owner.auth, "compute").await.body["token"].as_str().unwrap().to_owned();
        let mut node = app.agent(&fleet);
        node.version = "0.7.0-sim".to_owned();
        node.join(&token, "compute-1").await.assert(201, "");
        node.report(0, json!([]), json!([])).await.assert(200, "");
        let (project, prod) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
        let staging = app.create_environment(&owner.auth, project, "staging").await;
        let mut site = Self { app, owner, node, prod, staging, worker: Uuid::nil(), nightly: Uuid::nil() };
        for environment in [prod, staging] {
            site.release(environment).await;
        }
        let services = site.app.get(&format!("/v1/projects/{project}/services"), &site.owner.auth).await;
        for service in services.body["data"].as_array().unwrap() {
            let id = service["id"].as_str().unwrap().parse().unwrap();
            if service["name"] == "worker" { site.worker = id } else { site.nightly = id }
        }
        site
    }

    async fn release(&self, environment: Uuid) {
        let image = |name: &str| format!("registry.example/acme/{name}@sha256:{}", "01".repeat(32));
        let images = json!({ "worker": image("worker"), "nightly": image("nightly") });
        let body = json!({ "source": { "type": "images", "images": images, "config": SERVICES } });
        let r = self.app.post(&format!("/v1/environments/{environment}/deployments"), &self.owner.auth, body).await;
        r.assert(StatusCode::CREATED, "");
        let path = format!("/v1/deployments/{}", r.id_at("/id"));
        for _ in 0..12 {
            for _ in 0..20 {
                if !controller::run_pass(&self.app.state).await.unwrap().more {
                    break;
                }
            }
            let deployment = self.app.get(&path, &self.owner.auth).await;
            match deployment.body["status"].as_str().unwrap() {
                "ready" => return,
                "failed" => panic!("{}", deployment.text),
                _ => self.report(json!([])).await,
            }
        }
        panic!("the service never runs");
    }

    async fn desired(&self) -> Value {
        let r = self.node.desired(0, 0).await;
        r.assert(200, "");
        r.body
    }

    /// The server says that everything runs that it has, and what it knows of `operations`.
    async fn report(&self, operations: Value) {
        let desired = self.desired().await;
        let instances: Vec<Value> = desired["instances"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| {
                let id: Uuid = i["id"].as_str().unwrap().parse().unwrap();
                let runs = i["desired_state"] != "stopped" && i["spec"]["service"]["kind"] != "cron";
                json!({
                    "id": id, "generation": i["generation"], "restarts": 0,
                    "state": if runs { "running" } else { "stopped" },
                    "healthy": if runs { json!(true) } else { Value::Null },
                    "started_at": "2026-01-01T00:00:00Z",
                    "address": format!("10.90.{}.{}", (id.as_u128() >> 8) & 0xff, id.as_u128() & 0xff),
                    "app": { "connections": 0, "memory_bytes": 64 << 20, "cpu_millis": 5 },
                })
            })
            .collect();
        let generation = desired["generation"].as_i64().unwrap();
        for _ in 0..20 {
            let r = self.node.report(generation, json!(instances), operations.clone()).await;
            if r.status != 429 {
                return r.assert(200, "");
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        panic!("the reports stay refused");
    }

    /// What the server says of a command.
    async fn says(&self, command: &Value, state: &str, message: Option<&str>, result: Value) {
        self.report(json!([{ "id": command["id"], "state": state, "message": message, "result": result }])).await;
    }

    /// The commands that the server has to do with now.
    async fn listed(&self) -> Vec<Value> {
        let operations = self.desired().await["operations"].as_array().cloned().unwrap_or_default();
        operations.into_iter().filter(|o| o["kind"] == "instance.exec").collect()
    }

    /// Waits until the server gets a command that it may start.
    async fn given(&self) -> Value {
        for _ in 0..500 {
            if let Some(command) = self.listed().await.into_iter().find(|c| deadline(c) > OffsetDateTime::now_utc()) {
                return command;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("no command came");
    }

    /// The server gets a command and says at once how it ended.
    async fn does(&self, state: &str, message: Option<&str>, result: Value) -> Value {
        let given = self.given().await;
        self.says(&given, state, message, result).await;
        given
    }

    /// The container of the service `worker` in an environment.
    async fn instance(&self, environment: Uuid) -> Value {
        let desired = self.desired().await;
        let of = desired["instances"].as_array().unwrap().iter().find(|i| {
            i["spec"]["service"]["environment_id"] == json!(environment)
                && i["spec"]["env"]["OXARIUM_SERVICE"] == "worker"
        });
        of.unwrap_or_else(|| panic!("{desired}"))["id"].clone()
    }

    fn at(&self, environment: Uuid, service: Uuid) -> String {
        format!("/v1/environments/{environment}/services/{service}/commands")
    }

    async fn run(&self, who: &Auth, environment: Uuid, body: &Value) -> Resp {
        self.app.post(&self.at(environment, self.worker), who, body.clone()).await
    }

    /// The same once more, after a person has said yes.
    async fn run_approved(&self, who: &Auth, environment: Uuid, approval: Uuid, body: &Value) -> Resp {
        let mut req = common::build(Method::POST, &self.at(environment, self.worker), who, Some(body.clone()));
        req.headers_mut().insert("x-approval-id", approval.to_string().parse().unwrap());
        self.app.send(req).await
    }

    async fn command(&self, who: &Auth, environment: Uuid, id: &Value) -> Resp {
        let path = format!("{}/{}", self.at(environment, self.worker), id.as_str().unwrap());
        self.app.get(&path, who).await
    }

    /// A token asks for `body` on production, and the owner says yes.
    async fn approved(&self, token: &Auth, body: &Value) -> Uuid {
        let held = self.run(token, self.prod, body).await;
        held.assert(StatusCode::ACCEPTED, "");
        let id = held.id_at("/id");
        self.app.post_empty(&format!("/v1/approvals/{id}/approve"), &self.owner.auth).await.assert(StatusCode::OK, "");
        id
    }

    /// The audit log's entries of one action, the newest first.
    async fn audited(&self, action: &str) -> Vec<Value> {
        let path = format!("/v1/workspaces/{}/audit?action=service&limit=100", self.owner.workspace_id);
        let r = self.app.get(&path, &self.owner.auth).await;
        r.assert(StatusCode::OK, "");
        r.body["data"].as_array().unwrap().iter().filter(|e| e["action"] == action).cloned().collect()
    }

    /// Everything about the commands was `seconds` earlier.
    async fn later(&self, seconds: i32) {
        sqlx::query(
            "UPDATE service_commands SET created_at = created_at - make_interval(secs => $1), \
                    handed_at = handed_at - make_interval(secs => $1), \
                    started_at = started_at - make_interval(secs => $1), \
                    ended_at = ended_at - make_interval(secs => $1)",
        )
        .bind(seconds)
        .execute(&self.app.owner_db)
        .await
        .unwrap();
    }

    async fn count(&self, of: &'static str) -> i64 {
        sqlx::query_scalar(of).fetch_one(&self.app.owner_db).await.unwrap()
    }
}

const SEALED: &str = "SELECT count(*) FROM service_commands WHERE secret_sealed IS NOT NULL";
const KEPT: &str = "SELECT count(*) FROM service_commands";

#[tokio::test]
async fn a_command_runs_once_and_answers_with_its_end() {
    let logs = logs();
    let s = Site::start().await;
    let owner = &s.owner.auth;
    let instance = s.instance(s.staging).await;
    let words = ["php", "occ", "user:resetpassword", "--password-from-env", "it's me"];
    let input = format!("{SECRET}\n");
    let body = json!({ "command": words, "env": { "OC_PASS": SECRET }, "stdin": input });
    let server = async {
        let given = s.given().await;
        let params = json!({
            "instance_id": instance, "command": words, "env": { "OC_PASS": SECRET },
            "stdin": BASE64.encode(input.as_bytes()), "terminal": null, "timeout_s": 60, "stream": false,
        });
        assert_eq!(given["params"], params);
        let left = deadline(&given) - OffsetDateTime::now_utc();
        assert!(left.whole_seconds() > 15 && left <= time::Duration::seconds(30), "{left}");
        assert_eq!(s.count(SEALED).await, 1);

        // It is at work. Nothing secret is left, and what is still on its list cannot be started once more.
        s.says(&given, "running", None, Value::Null).await;
        assert_eq!(s.count(SEALED).await, 0);
        let listed = s.listed().await;
        assert_eq!((listed.len(), &listed[0]["id"]), (1, &given["id"]));
        assert_eq!((&listed[0]["params"]["env"], &listed[0]["params"]["stdin"]), (&json!({}), &Value::Null));
        assert_eq!(deadline(&listed[0]), OffsetDateTime::UNIX_EPOCH);

        let result = json!({
            "exit_code": 3, "stdout": BASE64.encode(b"Successfully reset\n"), "stderr": BASE64.encode(b"\xff!"),
            "truncated": false,
        });
        s.says(&given, "succeeded", None, result).await;
        given
    };
    let (answer, given) = tokio::join!(s.run(owner, s.staging, &body), server);
    answer.assert(StatusCode::CREATED, "");
    let told = &answer.body;
    assert_eq!((&told["id"], &told["instance_id"]), (&given["id"], &instance));
    assert_eq!((&told["service_id"], &told["command"]), (&json!(s.worker), &json!(words)));
    assert_eq!((&told["state"], &told["exit_code"], &told["problem"]), (&json!("ended"), &json!(3), &Value::Null));
    assert_eq!((&told["stdout"], &told["stderr"]), (&json!("Successfully reset\n"), &json!("\u{fffd}!")));
    assert_eq!(told["truncated"], false);
    assert!(told["started_at"].is_string() && told["ended_at"].is_string(), "{told}");

    // The server need not have it any longer. What it says again, without the output by now, changes nothing.
    assert!(s.listed().await.is_empty());
    s.says(&given, "succeeded", None, json!({ "exit_code": 3 })).await;
    let again = s.command(owner, s.staging, &given["id"]).await;
    again.assert(StatusCode::OK, "");
    assert_eq!(again.body, answer.body);

    // Both ends of it stand in the audit log, each once.
    let (asked, ended) = (s.audited("service.exec").await, s.audited("service.exec_ended").await);
    assert_eq!((asked.len(), ended.len()), (1, 1));
    let said = &asked[0]["metadata"];
    assert_eq!(said["command"], r#"php occ user:resetpassword --password-from-env "it's me""#);
    assert_eq!((&said["env"], &said["stdin_bytes"]), (&json!(["OC_PASS"]), &json!(input.len())));
    assert_eq!((&said["command_id"], &said["instance_id"]), (&given["id"], &instance));
    assert_eq!((&said["timeout_s"], &said["approval_id"]), (&json!(60), &Value::Null));
    let end = &ended[0]["metadata"];
    assert_eq!((&end["command_id"], &end["exit_code"], &end["problem"]), (&given["id"], &json!(3), &Value::Null));
    assert!(end["duration_s"].is_u64(), "{end}");
    for entry in [&asked[0], &ended[0]] {
        assert_eq!(entry["actor"]["id"], json!(s.owner.account_id), "{entry}");
        assert_eq!(entry["resource"]["id"], json!(s.worker), "{entry}");
    }

    // And what was secret stands nowhere.
    assert!(!stands_in(&s.app, "user:resetpassword").await.is_empty(), "the search finds nothing at all");
    let found = stands_in(&s.app, SECRET).await;
    assert!(found.is_empty(), "{found:?}");
    let logged = String::from_utf8_lossy(&logs.0.lock().unwrap()).into_owned();
    assert!(logged.len() > 10_000);
    assert!(!logged.contains(SECRET) && !logged.contains(&BASE64.encode(input.as_bytes())));
}

#[tokio::test]
async fn only_what_is_right_is_taken_and_only_from_those_who_may() {
    let _ = logs();
    let s = Site::start().await;
    let (app, owner, ws) = (&s.app, &s.owner.auth, s.owner.workspace_id);
    let names: serde_json::Map<String, Value> = (0..17).map(|n| (format!("N{n}"), json!(SECRET))).collect();
    let words: Vec<&str> = std::iter::repeat_n("a", 65).collect();
    let wrong = [
        (json!({}), "command", "required"),
        (json!({ "command": [] }), "command", "required"),
        (json!({ "command": ["", "a"] }), "command", "invalid_value"),
        (json!({ "command": ["a", "b\0"] }), "command", "invalid_value"),
        (json!({ "command": words }), "command", "too_many"),
        (json!({ "command": ["a", "b".repeat(8192)] }), "command", "too_long"),
        (json!({ "command": ["a"], "env": names }), "env", "too_many"),
        (json!({ "command": ["a"], "env": { SECRET: "" } }), "env", "invalid_format"),
        (json!({ "command": ["a"], "env": { "A": SECRET.repeat(1500) } }), "env", "too_long"),
        (json!({ "command": ["a"], "env": { "A": format!("{SECRET}\0") } }), "env.A", "invalid_value"),
        (json!({ "command": ["a"], "stdin": SECRET.repeat(3000) }), "stdin", "too_long"),
        (json!({ "command": ["a"], "timeout_s": 0 }), "timeout_s", "out_of_range"),
        (json!({ "command": ["a"], "timeout_s": 3601 }), "timeout_s", "out_of_range"),
        (json!({ "command": ["a"], "wait_s": 26 }), "wait_s", "out_of_range"),
        (json!({ "command": ["a"], "instance_id": SECRET }), "instance_id", "invalid_format"),
    ];
    for (body, field, code) in wrong {
        let r = s.run(owner, s.staging, &body).await;
        r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
        let error = &r.body["errors"][0];
        assert_eq!((&error["field"], &error["code"]), (&json!(field), &json!(code)), "{}", r.text);
        assert!(!r.text.contains(SECRET), "{}", r.text);
    }

    // Where nothing runs.
    let body = json!({ "command": ["true"], "wait_s": 0 });
    let at = |environment, service| s.at(environment, service);
    app.post(&at(s.staging, Uuid::now_v7()), owner, body.clone()).await.assert(StatusCode::NOT_FOUND, "not_found");
    app.post(&at(Uuid::now_v7(), s.worker), owner, body.clone()).await.assert(StatusCode::NOT_FOUND, "not_found");
    let cron = app.post(&at(s.staging, s.nightly), owner, body.clone()).await;
    cron.assert(StatusCode::CONFLICT, "service_not_running");
    let mut elsewhere = body.clone();
    elsewhere["instance_id"] = s.instance(s.prod).await;
    s.run(owner, s.staging, &elsewhere).await.assert(StatusCode::CONFLICT, "service_not_running");
    for (change, back, status, code) in [
        ("SET replicas = 0", "SET replicas = 1", StatusCode::CONFLICT, "service_not_running"),
        ("SET paused_at = now()", "SET paused_at = NULL", StatusCode::CONFLICT, "service_not_running"),
        ("SET runtime = 'static'", "SET runtime = 'container'", StatusCode::UNPROCESSABLE_ENTITY, "not_supported"),
    ] {
        for (set, status, code) in [(change, status, code), (back, StatusCode::CREATED, "")] {
            sqlx::query(sqlx::AssertSqlSafe(format!("UPDATE service_runtimes {set} WHERE service_id = $1")))
                .bind(s.worker)
                .execute(&app.owner_db)
                .await
                .unwrap();
            s.run(owner, s.staging, &body).await.assert(status, code);
        }
    }
    for (change, code) in [("health = 'down'", "service_not_running"), ("agent_version = '0.6.9'", "agent_outdated")] {
        let set = format!("UPDATE nodes SET {change}");
        sqlx::query(sqlx::AssertSqlSafe(set)).execute(&app.owner_db).await.unwrap();
        s.run(owner, s.staging, &body).await.assert(StatusCode::CONFLICT, code);
        s.report(json!([])).await;
        sqlx::query("UPDATE nodes SET health = 'healthy'").execute(&app.owner_db).await.unwrap();
    }
    sqlx::query("DELETE FROM service_commands").execute(&app.owner_db).await.unwrap();

    // Developers, on production admins. A token needs the scope for it, and each may be asked for what it runs.
    let viewer = app.add_member(owner, ws, "viewer@example.test", "viewer").await.auth;
    let developer = app.add_member(owner, ws, "developer@example.test", "developer").await.auth;
    let second = app.add_member(owner, ws, "second@example.test", "developer").await.auth;
    let admin = app.add_member(owner, ws, "admin@example.test", "admin").await.auth;
    let (_, other) = app.create_token(owner, ws, &["deployments:write", "logs:read"], None).await;
    let (_, token) = app.create_token(owner, ws, &["services:exec"], None).await;
    let (another_project, _) = app.create_project(owner, ws, "Other").await;
    let (_, pinned) = app.create_token(owner, ws, &["services:exec"], Some(another_project)).await;
    for who in [&viewer, &other] {
        s.run(who, s.staging, &body).await.assert(StatusCode::FORBIDDEN, "forbidden");
    }
    s.run(&pinned, s.staging, &body).await.assert(StatusCode::NOT_FOUND, "not_found");
    s.run(&Auth::None, s.staging, &body).await.assert(StatusCode::UNAUTHORIZED, "unauthenticated");
    s.run(&developer, s.prod, &body).await.assert(StatusCode::FORBIDDEN, "forbidden");
    let on_prod = s.run(&admin, s.prod, &body).await;
    on_prod.assert(StatusCode::CREATED, "");
    let (of_person, of_token) = (s.run(&developer, s.staging, &body).await, s.run(&token, s.staging, &body).await);
    of_person.assert(StatusCode::CREATED, "");
    of_token.assert(StatusCode::CREATED, "");
    assert_eq!((&of_token.body["state"], &of_token.body["started_at"]), (&json!("waiting"), &Value::Null));

    // Whoever started one reads it, and admins.
    let id = &of_person.body["id"];
    for (who, status) in [
        (&developer, StatusCode::OK),
        (&admin, StatusCode::OK),
        (owner, StatusCode::OK),
        (&second, StatusCode::FORBIDDEN),
        (&viewer, StatusCode::FORBIDDEN),
        (&token, StatusCode::FORBIDDEN),
        (&pinned, StatusCode::NOT_FOUND),
    ] {
        s.command(who, s.staging, id).await.assert(status, "");
    }
    s.command(&token, s.staging, &of_token.body["id"]).await.assert(StatusCode::OK, "");
    s.command(&admin, s.staging, &of_token.body["id"]).await.assert(StatusCode::OK, "");
    s.command(&developer, s.prod, &on_prod.body["id"]).await.assert(StatusCode::FORBIDDEN, "forbidden");
    // Only where it runs.
    s.command(owner, s.prod, id).await.assert(StatusCode::NOT_FOUND, "not_found");
    s.command(owner, s.staging, &json!(Uuid::now_v7())).await.assert(StatusCode::NOT_FOUND, "not_found");
    let path = format!("{}/{}?wait_s=26", s.at(s.staging, s.worker), id.as_str().unwrap());
    app.get(&path, owner).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
}

/// An API token on production: whoever says yes reads all of it, and the yes fits this call only, once.
#[tokio::test]
async fn a_token_on_production_waits_for_a_person() {
    let _ = logs();
    let s = Site::start().await;
    let (app, owner, ws) = (&s.app, &s.owner.auth, s.owner.workspace_id);
    let (_, token) = app.create_token(owner, ws, &["services:exec", "approvals:read"], None).await;
    let (_, second) = app.create_token(owner, ws, &["services:exec"], None).await;
    let script = format!("php artisan migrate --force # {}", "x".repeat(400));
    let body = json!({
        "command": ["sh", "-c", script], "env": { "B": "2", "A": SECRET }, "stdin": SECRET, "timeout_s": 600,
        "wait_s": 0,
    });
    let held = s.run(&token, s.prod, &body).await;
    held.assert(StatusCode::ACCEPTED, "");
    assert_eq!((&held.body["action"], &held.body["status"]), (&json!("service.exec"), &json!("pending")));
    let whole = json!({
        "command": ["sh", "-c", script], "env": ["A", "B"], "stdin_bytes": SECRET.len(), "timeout_s": 600,
    });
    assert_eq!(held.body["resource"]["exec"], whole);
    let id = held.id_at("/id");
    let read = app.get(&format!("/v1/approvals/{id}"), owner).await;
    assert_eq!(read.body["resource"]["exec"], whole);
    // In a list stands one line, which says that it is not all.
    let listed = app.get(&format!("/v1/workspaces/{ws}/approvals"), owner).await;
    let line = &listed.body["data"][0]["resource"];
    assert_eq!((&line["exec"], &line["service_id"]), (&Value::Null, &json!(s.worker)));
    let detail = line["detail"].as_str().unwrap();
    assert!(detail.starts_with("[the first 240 of 4") && detail.contains("worker: sh -c \"php artisan"), "{detail}");
    for text in [&held.text, &read.text, &listed.text] {
        assert!(!text.contains(SECRET), "{text}");
    }

    // Before the yes nothing runs.
    s.run_approved(&token, s.prod, id, &body).await.assert(StatusCode::CONFLICT, "approval_invalid");
    let approve = format!("/v1/approvals/{id}/approve");
    let refused = app.post_empty(&approve, &token).await;
    assert!(matches!(refused.status, StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED), "{}", refused.text);
    app.post_empty(&approve, owner).await.assert(StatusCode::OK, "");
    assert_eq!(s.count(KEPT).await, 0);
    for (name, value) in [
        ("command", json!(["sh", "-c", "php artisan migrate --force"])),
        ("command", json!(["sh", "-c", format!("{script}x")])),
        ("env", json!({ "A": "another", "B": "2" })),
        ("env", json!({ "A": SECRET })),
        ("env", json!({ "A": SECRET, "B": "2", "C": "" })),
        ("stdin", json!("another")),
        ("stdin", Value::Null),
        ("timeout_s", json!(601)),
    ] {
        let mut other = body.clone();
        other[name] = value;
        s.run_approved(&token, s.prod, id, &other).await.assert(StatusCode::CONFLICT, "approval_invalid");
    }
    s.run_approved(&second, s.prod, id, &body).await.assert(StatusCode::CONFLICT, "approval_invalid");
    let unknown = s.run_approved(&token, s.prod, Uuid::now_v7(), &body).await;
    unknown.assert(StatusCode::CONFLICT, "approval_invalid");

    // Twice at the same moment, with another time to wait: one of them runs.
    let mut longer = body.clone();
    longer["wait_s"] = json!(1);
    let both = tokio::join!(s.run_approved(&token, s.prod, id, &body), s.run_approved(&token, s.prod, id, &longer));
    let mut statuses = [both.0.status.as_u16(), both.1.status.as_u16()];
    statuses.sort_unstable();
    assert_eq!(statuses, [201, 409], "{} {}", both.0.text, both.1.text);
    s.run_approved(&token, s.prod, id, &body).await.assert(StatusCode::CONFLICT, "approval_invalid");
    let listed = s.listed().await;
    assert_eq!((listed.len(), &listed[0]["params"]["env"]), (1, &json!({ "A": SECRET, "B": "2" })));
    let asked = s.audited("service.exec").await;
    assert_eq!((asked.len(), &asked[0]["metadata"]["approval_id"]), (1, &json!(id)));
    assert_eq!(asked[0]["actor"]["type"], "token");
    let found = stands_in(app, SECRET).await;
    assert!(found.is_empty(), "{found:?}");
}

/// What has certainly not run is said to have not, and its approval can be used after all.
#[tokio::test]
async fn what_did_not_start_can_be_asked_for_again() {
    let _ = logs();
    let s = Site::start().await;
    let (app, owner, ws) = (&s.app, &s.owner.auth, s.owner.workspace_id);
    let (_, token) = app.create_token(owner, ws, &["services:exec"], None).await;
    let body = json!({ "command": ["php", "artisan", "migrate"], "env": { "A": SECRET } });
    let id = s.approved(&token, &body).await;

    // Its server refuses it while the caller waits: the call says so, and nothing is kept of it.
    for (word, code) in [("too_many", "too_many_commands"), ("not_running", "service_not_running")] {
        let refuses = s.does("failed", Some(word), Value::Null);
        let (r, _) = tokio::join!(s.run_approved(&token, s.prod, id, &body), refuses);
        r.assert(StatusCode::CONFLICT, code);
        assert_eq!(s.count(KEPT).await, 0);
    }
    // It was at work on it and could not start it.
    let server = async {
        let given = s.given().await;
        s.says(&given, "running", None, Value::Null).await;
        s.says(&given, "failed", Some("not_started"), Value::Null).await;
    };
    let (r, ()) = tokio::join!(s.run_approved(&token, s.prod, id, &body), server);
    r.assert(StatusCode::CREATED, "");
    assert_eq!((&r.body["state"], &r.body["problem"]), (&json!("failed"), &json!("not_started")));
    assert_eq!((&r.body["started_at"], &r.body["exit_code"]), (&Value::Null, &Value::Null));
    assert_eq!((&r.body["truncated"], &r.body["ended_at"].is_string()), (&json!(false), &true));

    // No server takes it.
    let mut at_once = body.clone();
    at_once["wait_s"] = json!(0);
    let r = s.run_approved(&token, s.prod, id, &at_once).await;
    r.assert(StatusCode::CREATED, "");
    assert_eq!((&r.body["state"], s.count(SEALED).await), (&json!("waiting"), 1));
    let found = stands_in(app, SECRET).await;
    assert!(found.is_empty(), "{found:?}");
    s.later(31).await;
    let read = s.command(&token, s.prod, &r.body["id"]).await;
    read.assert(StatusCode::OK, "");
    assert_eq!((&read.body["state"], &read.body["problem"]), (&json!("failed"), &json!("not_started")));
    assert_eq!(s.count(SEALED).await, 0);
    assert!(s.listed().await.is_empty(), "nobody gets it any more");

    // The same of one whose caller never asks again: the next minute ends it.
    let r = s.run_approved(&token, s.prod, id, &at_once).await;
    r.assert(StatusCode::CREATED, "");
    s.later(31).await;
    compute::maintenance(&app.state).await;
    assert_eq!(s.count(SEALED).await, 0);
    assert!(s.listed().await.is_empty());

    // One that has run has used it up, however it ended.
    let runs = s.does("failed", Some("timed_out"), json!({ "exit_code": null, "stdout": BASE64.encode(b"half") }));
    let (r, _) = tokio::join!(s.run_approved(&token, s.prod, id, &body), runs);
    r.assert(StatusCode::CREATED, "");
    assert_eq!((&r.body["problem"], &r.body["stdout"]), (&json!("timed_out"), &json!("half")));
    s.run_approved(&token, s.prod, id, &body).await.assert(StatusCode::CONFLICT, "approval_invalid");
    let ends: Vec<Value> =
        s.audited("service.exec_ended").await.iter().map(|e| e["metadata"]["problem"].clone()).collect();
    assert_eq!(ends[0], "timed_out");
    assert!(ends[1..].iter().all(|problem| problem == "not_started") && ends.len() == 6, "{ends:?}");
}

/// Nobody can say how it ended: then that is what is said, until its server speaks after all. It never runs again.
#[tokio::test]
async fn a_command_that_may_have_run_is_never_sent_again() {
    let _ = logs();
    let s = Site::start().await;
    let (app, owner, ws) = (&s.app, &s.owner.auth, s.owner.workspace_id);
    let (_, token) = app.create_token(owner, ws, &["services:exec"], None).await;
    let body = json!({ "command": ["php", "artisan", "migrate"], "env": { "A": SECRET }, "wait_s": 0 });
    let id = s.approved(&token, &body).await;
    let started = s.run_approved(&token, s.prod, id, &body).await;
    started.assert(StatusCode::CREATED, "");
    let given = s.given().await;
    let state = async |id: &Value| {
        let r = s.command(owner, s.prod, id).await;
        r.assert(StatusCode::OK, "");
        [&r.body["state"], &r.body["problem"], &r.body["exit_code"]].map(Clone::clone)
    };
    s.later(60).await;
    assert_eq!(state(&given["id"]).await, [json!("waiting"), Value::Null, Value::Null]);
    s.later(31).await;
    assert_eq!(state(&given["id"]).await, [json!("failed"), json!("unknown_end"), Value::Null]);
    let listed = s.listed().await;
    assert_eq!((listed.len(), &listed[0]["params"]["env"]), (1, &json!({})), "for it to speak of");
    assert_eq!(deadline(&listed[0]), OffsetDateTime::UNIX_EPOCH);
    s.run_approved(&token, s.prod, id, &body).await.assert(StatusCode::CONFLICT, "approval_invalid");

    s.says(&given, "running", None, Value::Null).await;
    assert_eq!(state(&given["id"]).await, [json!("running"), Value::Null, Value::Null]);
    s.says(&given, "succeeded", None, json!({ "exit_code": 0, "stdout": "", "stderr": "" })).await;
    assert_eq!(state(&given["id"]).await, [json!("ended"), Value::Null, json!(0)]);
    assert!(s.listed().await.is_empty());

    // Its time is over, and a minute more.
    let body = json!({ "command": ["sleep", "200"], "timeout_s": 100, "wait_s": 0 });
    s.run(owner, s.prod, &body).await.assert(StatusCode::CREATED, "");
    let given = s.given().await;
    s.says(&given, "running", None, Value::Null).await;
    s.later(100).await;
    assert_eq!(state(&given["id"]).await[0], "running");
    s.later(61).await;
    assert_eq!(state(&given["id"]).await, [json!("failed"), json!("unknown_end"), Value::Null]);
    // That it runs is no news of it any more, only how it ended.
    s.says(&given, "running", None, Value::Null).await;
    assert_eq!(state(&given["id"]).await[0], "failed");
    // The container ended with the whole server: what it had printed is gone, and nobody takes it for nothing.
    s.says(&given, "failed", Some("container_ended"), Value::Null).await;
    let read = s.command(owner, s.prod, &given["id"]).await;
    assert_eq!((&read.body["problem"], &read.body["stdout"]), (&json!("container_ended"), &json!("")));
    assert_eq!(read.body["truncated"], true);
    let ends: Vec<Value> =
        s.audited("service.exec_ended").await.iter().map(|e| e["metadata"]["problem"].clone()).collect();
    assert_eq!(ends, [json!("container_ended"), json!("unknown_end"), Value::Null, json!("unknown_end")]);

    // An hour later nothing is left of them.
    s.later(3601).await;
    s.command(owner, s.prod, &given["id"]).await.assert(StatusCode::NOT_FOUND, "not_found");
    compute::maintenance(&app.state).await;
    assert_eq!(s.count(KEPT).await, 0);
}

#[tokio::test]
async fn much_output_is_cut_in_front_and_a_waiting_call_hears_of_the_end() {
    let _ = logs();
    let s = Site::start().await;
    let owner = &s.owner.auth;
    let body = json!({ "command": ["cat", "log"], "wait_s": 0 });
    let r = s.run(owner, s.staging, &body).await;
    r.assert(StatusCode::CREATED, "");
    // The cut is within a character: the rest of that one is left out.
    let (many, much) = (format!("{}x", "é".repeat(40_000)), vec![0xff; 64 * 1024]);
    let result = json!({
        "exit_code": 0, "stdout": BASE64.encode(many.as_bytes()), "stderr": BASE64.encode(&much), "truncated": false,
    });
    let path = format!("{}/{}?wait_s=25", s.at(s.staging, s.worker), r.body["id"].as_str().unwrap());
    let waits = tokio::time::timeout(Duration::from_secs(20), s.app.get(&path, owner));
    let (read, _) = tokio::join!(waits, s.does("succeeded", None, result));
    let read = read.expect("the call hears of the end");
    read.assert(StatusCode::OK, "");
    assert_eq!((&read.body["state"], &read.body["truncated"]), (&json!("ended"), &json!(true)));
    let shown = read.body["stdout"].as_str().unwrap();
    assert!(shown == format!("{}x", "é".repeat(32_767)), "{} bytes", shown.len());
    assert_eq!(read.body["stderr"].as_str().unwrap().chars().filter(|c| *c == '\u{fffd}').count(), 64 * 1024);
}

#[tokio::test]
async fn a_container_a_server_and_a_workspace_have_their_limits() {
    let _ = logs();
    let s = Site::start().await;
    let owner = &s.owner.auth;
    let body = json!({ "command": ["sleep", "60"], "wait_s": 0 });
    for _ in 0..8 {
        s.run(owner, s.staging, &body).await.assert(StatusCode::CREATED, "");
    }
    s.run(owner, s.staging, &body).await.assert(StatusCode::CONFLICT, "too_many_commands");
    s.run(owner, s.prod, &body).await.assert(StatusCode::CREATED, "");
    // As many as a server takes, in other containers.
    sqlx::query(
        "INSERT INTO service_commands \
         SELECT (jsonb_populate_record(NULL::service_commands, to_jsonb(c) || jsonb_build_object( \
                    'id', gen_random_uuid(), 'instance_id', gen_random_uuid()))).* \
         FROM (SELECT * FROM service_commands ORDER BY id LIMIT 1) c, generate_series(1, 23)",
    )
    .execute(&s.app.owner_db)
    .await
    .unwrap();
    assert_eq!(s.count(KEPT).await, 32);
    s.run(owner, s.prod, &body).await.assert(StatusCode::CONFLICT, "too_many_commands");
    // One that has ended makes room.
    let given = s.given().await;
    s.says(&given, "failed", Some("not_found"), Value::Null).await;
    s.run(owner, s.prod, &body).await.assert(StatusCode::CREATED, "");

    // Thirty at once in a workspace, then one more every two seconds.
    let mut asked = 12;
    let refused = loop {
        asked += 1;
        let r = s.run(owner, s.prod, &body).await;
        if r.status == StatusCode::TOO_MANY_REQUESTS {
            break r;
        }
        assert!(asked < 60, "nothing holds it up");
    };
    refused.assert(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    assert!(refused.headers.contains_key("retry-after"));
    assert!(asked > 30, "{asked}");
}
