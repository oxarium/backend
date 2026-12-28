//! A project on a server that has sandboxes (contract sandboxes.md). The test plays that server: it says what becomes
//! of each of them.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use http::StatusCode;
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

use crate::common::server::{Server, address_of};
use crate::common::{Auth, Resp};

/// What is given to a sandbox and nobody else may read.
pub const SECRET: &str = "s3cret-9c2e-of-the-caller";

/// Until when a server may start what it was told to do.
pub fn deadline(order: &Value) -> OffsetDateTime {
    OffsetDateTime::parse(order["deadline"].as_str().unwrap(), &Rfc3339).unwrap()
}

pub struct Site {
    pub server: Server,
    pub project: Uuid,
    pub prod: Uuid,
    pub staging: Uuid,
}

impl Site {
    pub async fn start() -> Self {
        Self::with(&[]).await
    }

    pub async fn with(more: &[(&str, &str)]) -> Self {
        let mut server = Server::with(more).await;
        server.node.version = "0.10.0-sim".to_owned();
        let (auth, ws) = (server.owner.auth.clone(), server.owner.workspace_id);
        let (project, prod) = server.app.create_project(&auth, ws, "Shop").await;
        let staging = server.app.create_environment(&auth, project, "staging").await;
        let site = Self { server, project, prod, staging };
        site.says(&[]).await;
        site
    }

    /// An image that the registry has.
    pub fn image(&self) -> String {
        format!("{}/acme/python:3.14", self.server.registry.host)
    }

    // -------------------------------------------------------------- the server

    /// What it has of sandboxes in its desired state.
    pub async fn listed(&self) -> Vec<Value> {
        let desired = self.server.node.desired(0, 0).await;
        desired.assert(200, "");
        let instances = desired.body["instances"].as_array().unwrap().iter();
        instances.filter(|i| i["kind"] == "sandbox").cloned().collect()
    }

    /// One of them, if it is there still.
    pub async fn has(&self, id: &Value) -> Option<Value> {
        self.listed().await.into_iter().find(|i| i["id"] == *id)
    }

    /// Waits until it gets one that has not run yet.
    pub async fn given(&self) -> Value {
        for _ in 0..500 {
            if let Some(new) = self.listed().await.into_iter().find(|i| i["spec"]["secret_env"].is_object()) {
                return new;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("no sandbox came");
    }

    /// It has read what it is to do, and says this of its sandboxes.
    pub async fn says(&self, sandboxes: &[Value]) {
        self.says_all(sandboxes, json!([])).await;
    }

    /// And this of what it was told to do in them.
    pub async fn says_all(&self, sandboxes: &[Value], operations: Value) {
        let desired = self.server.node.desired(0, 0).await;
        desired.assert(200, "");
        let generation = desired.body["generation"].as_i64().unwrap();
        for _ in 0..40 {
            let r = self.server.node.report(generation, json!(sandboxes), operations.clone()).await;
            if r.status != 429 {
                return r.assert(200, "");
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("the reports stay refused");
    }

    /// What it may say of one: `block` goes into its `sandbox`.
    pub fn word(id: &Value, state: &str, block: &Value) -> Value {
        let mut sandbox = json!({
            "end": null, "memory_bytes": 30 << 20, "cpu_millis": 12, "disk_bytes": 4096, "disk_full": false,
            "commands": [],
        });
        block.as_object().unwrap().iter().for_each(|(key, value)| sandbox[key] = value.clone());
        let mut said = json!({ "id": id, "generation": 1, "state": state, "restarts": 0, "sandbox": sandbox });
        if matches!(state, "running" | "stopping" | "stopped") {
            said["started_at"] = json!("2026-01-01T00:00:00Z");
            said["address"] = json!(address_of(id.as_str().unwrap()));
        }
        said
    }

    pub async fn runs(&self, id: &Value) {
        self.says(&[Self::word(id, "running", &json!({}))]).await;
    }

    /// Its container is gone, for this reason.
    pub async fn is_gone(&self, id: &Value, end: &str) {
        self.says(&[Self::word(id, "stopped", &json!({ "end": end }))]).await;
    }

    /// What it has to do in its sandboxes, also what it may not start any more.
    pub async fn orders(&self) -> Vec<Value> {
        let desired = self.server.node.desired(0, 0).await;
        desired.assert(200, "");
        let operations = desired.body["operations"].as_array().cloned().unwrap_or_default();
        let kinds = ["instance.exec", "sandbox.command", "sandbox.file"];
        operations.into_iter().filter(|o| kinds.iter().any(|kind| o["kind"] == *kind)).collect()
    }

    /// Waits until it gets something of this kind that it may start.
    pub async fn order(&self, kind: &str) -> Value {
        for _ in 0..500 {
            let mut orders = self.orders().await.into_iter();
            if let Some(new) = orders.find(|o| o["kind"] == kind && deadline(o) > OffsetDateTime::now_utc()) {
                return new;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("no {kind} came");
    }

    /// It says what came of that, while the sandbox runs on.
    pub async fn did(&self, order: &Value, state: &str, message: Option<&str>, result: Value) {
        let runs = Self::word(&order["params"]["instance_id"], "running", &json!({}));
        let said = json!([{ "id": order["id"], "state": state, "message": message, "result": result }]);
        self.says_all(&[runs], said).await;
    }

    /// It gets something of this kind, and says at once what came of it.
    pub async fn does(&self, kind: &str, state: &str, message: Option<&str>, result: Value) -> Value {
        let order = self.order(kind).await;
        self.did(&order, state, message, result).await;
        order
    }

    // -------------------------------------------------------------- whoever wants one

    pub async fn create(&self, who: &Auth, environment: Uuid, mut body: Value) -> Resp {
        if body["image"].is_null() {
            body["image"] = json!(self.image());
        }
        self.server.app.post(&format!("/v1/environments/{environment}/sandboxes"), who, body).await
    }

    /// One that waits for its server.
    pub async fn made(&self, who: &Auth, environment: Uuid, mut body: Value) -> Value {
        body["wait_s"] = json!(0);
        let r = self.create(who, environment, body).await;
        r.assert(StatusCode::CREATED, "");
        assert_eq!((&r.body["state"], &r.body["started_at"]), (&json!("starting"), &Value::Null), "{}", r.text);
        r.body
    }

    /// One that runs.
    pub async fn running(&self, who: &Auth, environment: Uuid, body: Value) -> Value {
        let id = self.made(who, environment, body).await["id"].clone();
        self.runs(&id).await;
        let r = self.one(who, &id).await;
        r.assert(StatusCode::OK, "");
        assert_eq!(r.body["state"], "running", "{}", r.text);
        r.body
    }

    fn at(id: &Value) -> String {
        format!("/v1/sandboxes/{}", id.as_str().unwrap())
    }

    pub async fn one(&self, who: &Auth, id: &Value) -> Resp {
        self.server.app.get(&Self::at(id), who).await
    }

    pub async fn end(&self, who: &Auth, id: &Value) -> Resp {
        self.server.app.delete(&Self::at(id), who).await
    }

    pub async fn extend(&self, who: &Auth, id: &Value, seconds: i64) -> Resp {
        let body = json!({ "timeout_s": seconds });
        self.server.app.post(&format!("{}/extend", Self::at(id)), who, body).await
    }

    pub async fn run(&self, who: &Auth, id: &Value, body: Value) -> Resp {
        self.server.app.post(&format!("{}/commands", Self::at(id)), who, body).await
    }

    /// A command that its caller does not wait for.
    pub async fn sent(&self, who: &Auth, id: &Value, mut body: Value) -> Value {
        body["wait_s"] = json!(0);
        let r = self.run(who, id, body).await;
        r.assert(StatusCode::CREATED, "");
        assert_eq!((&r.body["state"], &r.body["sandbox_id"]), (&json!("waiting"), id), "{}", r.text);
        r.body["id"].clone()
    }

    fn at_command(id: &Value, command: &Value) -> String {
        format!("{}/commands/{}", Self::at(id), command.as_str().unwrap())
    }

    pub async fn command(&self, who: &Auth, id: &Value, command: &Value) -> Resp {
        self.server.app.get(&Self::at_command(id, command), who).await
    }

    pub async fn end_command(&self, who: &Auth, id: &Value, command: &Value) -> Resp {
        self.server.app.delete(&Self::at_command(id, command), who).await
    }

    /// The ids of a list, and the whole of it.
    pub async fn list(&self, who: &Auth, environment: Uuid, query: &str) -> (Vec<Value>, Value) {
        let r = self.server.app.get(&format!("/v1/environments/{environment}/sandboxes{query}"), who).await;
        r.assert(StatusCode::OK, "");
        (r.body["data"].as_array().unwrap().iter().map(|s| s["id"].clone()).collect(), r.body)
    }

    /// How one has ended, as its owner reads it.
    pub async fn ended_as(&self, id: &Value) -> String {
        let r = self.one(&self.server.owner.auth, id).await;
        r.assert(StatusCode::OK, "");
        assert_eq!(r.body["state"].as_str() == Some("ended"), r.body["end"].is_string(), "{}", r.text);
        r.body["end"].as_str().unwrap_or("not").to_owned()
    }

    pub async fn sets(&self, who: &Auth, switch: &str) -> Resp {
        let path = format!("/v1/projects/{}/deploy-settings", self.project);
        self.server.app.patch(&path, who, json!({ "sandboxes": switch })).await
    }

    // -------------------------------------------------------------- behind them

    /// Everything about the sandboxes and what was done in them was `seconds` earlier.
    pub async fn later(&self, seconds: i32) {
        for of in [
            "UPDATE sandboxes SET created_at = created_at - make_interval(secs => $1), \
                    started_at = started_at - make_interval(secs => $1), \
                    ended_at = ended_at - make_interval(secs => $1)",
            "UPDATE sandbox_rests SET until = until - make_interval(secs => $1)",
            "UPDATE instances SET generation_since = generation_since - make_interval(secs => $1), \
                    reported_at = reported_at - make_interval(secs => $1) WHERE kind = 'sandbox'",
            "UPDATE service_commands SET created_at = created_at - make_interval(secs => $1), \
                    handed_at = handed_at - make_interval(secs => $1), \
                    started_at = started_at - make_interval(secs => $1), \
                    ended_at = ended_at - make_interval(secs => $1)",
        ] {
            sqlx::query(of).bind(seconds).execute(&self.server.app.owner_db).await.unwrap();
        }
    }

    pub async fn count(&self, of: &'static str) -> i64 {
        sqlx::query_scalar(of).fetch_one(&self.server.app.owner_db).await.unwrap()
    }

    /// The audit log's entries of one action, the newest first.
    pub async fn audited(&self, action: &str) -> Vec<Value> {
        let path = format!("/v1/workspaces/{}/audit?action={action}&limit=100", self.server.owner.workspace_id);
        let r = self.server.app.get(&path, &self.server.owner.auth).await;
        r.assert(StatusCode::OK, "");
        r.body["data"].as_array().unwrap().clone()
    }
}
