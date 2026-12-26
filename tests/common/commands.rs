//! A site with a service that commands and terminals can go to, and the server that it runs on: a test says what the
//! agent there does (contract exec.md).

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::io::Write;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use data_encoding::{BASE64, HEXLOWER};
use http::{Method, StatusCode};
use oxarium_backend::compute::{self, controller};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tracing_subscriber::fmt::MakeWriter;
use uuid::Uuid;

use crate::common::agent::SimAgent;
use crate::common::{self, Auth, Resp, TestApp, User};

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
pub const SECRET: &str = "s3cret-4f1b-of-the-admin";

/// All log output of this test binary, at TRACE level.
#[derive(Clone, Default)]
pub struct Captured(Arc<Mutex<Vec<u8>>>);

impl Captured {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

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

pub fn logs() -> &'static Captured {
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
pub async fn stands_in(app: &TestApp, what: &str) -> Vec<String> {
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

pub fn deadline(command: &Value) -> OffsetDateTime {
    OffsetDateTime::parse(command["deadline"].as_str().unwrap(), &Rfc3339).unwrap()
}

/// A project with production and staging, and the server on which its services run.
pub struct Site {
    pub app: TestApp,
    pub owner: User,
    pub node: SimAgent,
    pub prod: Uuid,
    pub staging: Uuid,
    pub worker: Uuid,
    pub nightly: Uuid,
}

impl Site {
    pub async fn start() -> Self {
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

    pub async fn desired(&self) -> Value {
        let r = self.node.desired(0, 0).await;
        r.assert(200, "");
        r.body
    }

    /// The server says that everything runs that it has, and what it knows of `operations`.
    pub async fn report(&self, operations: Value) {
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
    pub async fn says(&self, command: &Value, state: &str, message: Option<&str>, result: Value) {
        self.report(json!([{ "id": command["id"], "state": state, "message": message, "result": result }])).await;
    }

    /// The commands that the server has to do with now.
    pub async fn listed(&self) -> Vec<Value> {
        let operations = self.desired().await["operations"].as_array().cloned().unwrap_or_default();
        operations.into_iter().filter(|o| o["kind"] == "instance.exec").collect()
    }

    /// Waits until the server gets a command that it may start.
    pub async fn given(&self) -> Value {
        for _ in 0..500 {
            if let Some(command) = self.listed().await.into_iter().find(|c| deadline(c) > OffsetDateTime::now_utc()) {
                return command;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("no command came");
    }

    /// The server gets a command and says at once how it ended.
    pub async fn does(&self, state: &str, message: Option<&str>, result: Value) -> Value {
        let given = self.given().await;
        self.says(&given, state, message, result).await;
        given
    }

    /// The container of the service `worker` in an environment.
    pub async fn instance(&self, environment: Uuid) -> Value {
        let desired = self.desired().await;
        let of = desired["instances"].as_array().unwrap().iter().find(|i| {
            i["spec"]["service"]["environment_id"] == json!(environment)
                && i["spec"]["env"]["OXARIUM_SERVICE"] == "worker"
        });
        of.unwrap_or_else(|| panic!("{desired}"))["id"].clone()
    }

    pub fn at(&self, environment: Uuid, service: Uuid) -> String {
        format!("/v1/environments/{environment}/services/{service}/commands")
    }

    pub async fn run(&self, who: &Auth, environment: Uuid, body: &Value) -> Resp {
        self.app.post(&self.at(environment, self.worker), who, body.clone()).await
    }

    /// The same once more, after a person has said yes.
    pub async fn run_approved(&self, who: &Auth, environment: Uuid, approval: Uuid, body: &Value) -> Resp {
        let mut req = common::build(Method::POST, &self.at(environment, self.worker), who, Some(body.clone()));
        req.headers_mut().insert("x-approval-id", approval.to_string().parse().unwrap());
        self.app.send(req).await
    }

    pub async fn command(&self, who: &Auth, environment: Uuid, id: &Value) -> Resp {
        let path = format!("{}/{}", self.at(environment, self.worker), id.as_str().unwrap());
        self.app.get(&path, who).await
    }

    /// A token asks for `body` on production, and the owner says yes.
    pub async fn approved(&self, token: &Auth, body: &Value) -> Uuid {
        let held = self.run(token, self.prod, body).await;
        held.assert(StatusCode::ACCEPTED, "");
        let id = held.id_at("/id");
        self.app.post_empty(&format!("/v1/approvals/{id}/approve"), &self.owner.auth).await.assert(StatusCode::OK, "");
        id
    }

    /// The audit log's entries of one action, the newest first.
    pub async fn audited(&self, action: &str) -> Vec<Value> {
        let path = format!("/v1/workspaces/{}/audit?action=service&limit=100", self.owner.workspace_id);
        let r = self.app.get(&path, &self.owner.auth).await;
        r.assert(StatusCode::OK, "");
        r.body["data"].as_array().unwrap().iter().filter(|e| e["action"] == action).cloned().collect()
    }

    /// Everything about the commands was `seconds` earlier.
    pub async fn later(&self, seconds: i32) {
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

    pub async fn count(&self, of: &'static str) -> i64 {
        sqlx::query_scalar(of).fetch_one(&self.app.owner_db).await.unwrap()
    }
}
