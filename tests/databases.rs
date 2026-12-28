//! Managed databases (iteration 3): the API with its permissions and
//! approvals, the controller's state machines (create, restore and move
//! make-before-break, drain, node down, tier change, delete, volume GC,
//! system migrations), the router endpoints (service certificates, routes
//! long-poll, reports), the SQL console, temporary logins and the tunnel.
//!
//! Runs against a simulated node agent, a fake DB router (`common::router`:
//! mTLS `control` listener that logs in to the test Postgres with the
//! role's SCRAM ClientKey) and a fake S3 (`common::s3`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use common::agent::{AgentResp, Conn, SimAgent, connector, csr_pem, new_key};
use common::router::{FakeRouter, pg_database, pg_role};
use common::s3::{BUCKET, FakeS3, tar_zst};
use common::{Auth, Fleet, Resp, TestApp, User, memory};
use http::StatusCode;
use oxarium_backend::compute::builds;
use oxarium_backend::config::BackupStorage;
use oxarium_backend::db::controller;
use oxarium_backend::fleet::{health, scheduler};
use oxarium_backend::password::PasswordService;
use oxarium_backend::state::AppState;
use serde_json::{Value, json};
use sqlx::{Connection, PgConnection};
use tokio_rustls::TlsConnector;
use uuid::Uuid;

const POSTGRES_IMAGE: &str = "registry.example/oxarium-postgres:18.1-1";
const PROTOCOL: &str = "oxarium-tunnel.v1";

/// A DB router as the control plane sees it: an instance of the `db-router`
/// workload holding its service certificate.
struct RouterSim {
    addr: SocketAddr,
    connector: TlsConnector,
    instance_id: Uuid,
}

impl RouterSim {
    async fn call(&self, method: &str, path: &str, body: Option<&Value>) -> AgentResp {
        let mut conn = Conn::open(self.addr, &self.connector).await.unwrap();
        conn.send(method, path, body).await.unwrap()
    }

    async fn routes(&self, since: i64, wait: u64) -> AgentResp {
        self.call("GET", &format!("/agent/v1/router/routes?since={since}&wait={wait}"), None).await
    }
}

struct Cluster {
    app: TestApp,
    fleet: Fleet,
    owner: User,
    router: FakeRouter,
    s3: FakeS3,
    edge: SimAgent,
    db_node: SimAgent,
    sim: RouterSim,
    /// Refs already created in the test Postgres.
    provisioned: Mutex<HashSet<String>>,
    /// The `postgres` block reported for every postgres instance.
    pg_block: Mutex<Value>,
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

fn uuid_at(value: &Value, pointer: &str) -> Uuid {
    value.pointer(pointer).and_then(Value::as_str).unwrap_or_else(|| panic!("no {pointer} in {value}")).parse().unwrap()
}

impl Cluster {
    async fn start() -> Self {
        Self::start_with(|_| {}).await
    }

    async fn start_with(customize: impl FnOnce(&mut std::collections::HashMap<String, String>)) -> Self {
        let router = FakeRouter::bind().await;
        let s3 = FakeS3::start().await;
        let (port, endpoint) = (router.port, s3.endpoint.clone());
        let app = TestApp::spawn_with(|env| {
            common::cloud(env);
            for (k, v) in [
                ("POSTGRES_IMAGE", POSTGRES_IMAGE.to_owned()),
                ("ROUTER_IMAGE", "registry.example/oxarium-router:0.3.0".to_owned()),
                ("ROUTER_CONTROL_PORT", port.to_string()),
                ("BACKUP_S3_ENDPOINT", endpoint),
                ("BACKUP_S3_BUCKET", BUCKET.to_owned()),
                ("BACKUP_S3_ACCESS_KEY_ID", "test-access-key".to_owned()),
                ("BACKUP_S3_SECRET_ACCESS_KEY", "test-secret-key-0123456789".to_owned()),
            ] {
                env.insert(k.to_owned(), v);
            }
            customize(env);
        })
        .await;
        let owner = app.setup_owner().await;
        let fleet = app.start_fleet().await;
        oxarium_backend::db::ensure_router_workload(&app.state).await.unwrap();

        // The edge node runs the router; its advertise address is where the
        // fake router listens.
        let token = app.join_token(&owner.auth, "edge").await.body["token"].as_str().unwrap().to_owned();
        let mut edge = app.agent(&fleet);
        let mut body = edge.join_body(&token, "edge-1");
        body["advertise_address"] = json!("127.0.0.1");
        edge.join_with(&body).await.assert(201, "");
        edge.report(0, json!([]), json!([])).await.assert(200, "");
        let db_node = app.ready_node(&fleet, &owner.auth, "db-free", "db-1").await;

        schedule(&app).await;
        let desired = edge.desired(0, 0).await.body;
        let routers: Vec<&Value> =
            desired["instances"].as_array().unwrap().iter().filter(|i| i["spec"]["identity"] == "db-router").collect();
        assert_eq!(routers.len(), 1, "{desired}");
        let instance_id = uuid_at(routers[0], "/id");
        assert_eq!(routers[0]["spec"]["network"], "host");
        edge.report_running(&desired).await.assert(200, "");

        let key = new_key();
        let r = edge
            .call(
                "POST",
                &format!("/agent/v1/instances/{instance_id}/certificate"),
                Some(&json!({ "csr_pem": csr_pem(&key) })),
            )
            .await;
        r.assert(200, "");
        let cert = r.body["certificate_pem"].as_str().unwrap().to_owned();
        assert!(r.body["ca_pem"].as_str().unwrap().contains("BEGIN CERTIFICATE"));
        router.start(&cert, &key, &fleet.ca);
        let sim = RouterSim { addr: fleet.addr, connector: connector(&fleet.ca, Some((&cert, &key))), instance_id };

        let cluster = Self {
            app,
            fleet,
            owner,
            router,
            s3,
            edge,
            db_node,
            sim,
            provisioned: Mutex::new(HashSet::new()),
            pg_block: Mutex::new(json!({ "size_bytes": 8_000_000, "connections": 1 })),
        };
        cluster.pass().await;
        cluster
    }

    /// One controller pass.
    async fn pass(&self) {
        controller::run_pass(&self.app.state).await.unwrap();
    }

    /// The node runs what it was asked to: postgres instances are created
    /// in the test Postgres once per ref, every instance reports its desired
    /// state at its generation.
    async fn converge(&self, node: &SimAgent) -> Value {
        let desired = node.desired(0, 0).await;
        desired.assert(200, "");
        let desired = desired.body;
        let mut reports = Vec::new();
        for inst in desired["instances"].as_array().unwrap() {
            reports.push(self.instance_report(inst, None).await);
        }
        node.report(desired["generation"].as_i64().unwrap(), Value::Array(reports), json!([])).await.assert(200, "");
        desired
    }

    async fn instance_report(&self, inst: &Value, state: Option<&str>) -> Value {
        let state = state.unwrap_or(match inst["desired_state"].as_str() {
            Some("stopped") => "stopped",
            _ => "running",
        });
        let mut report = json!({
            "id": inst["id"], "generation": inst["generation"], "state": state, "restarts": 0,
            "healthy": state == "running", "started_at": "2026-01-01T00:00:00Z", "address": "127.0.0.1",
        });
        if inst["kind"] == "postgres" {
            let spec = &inst["spec"];
            let db_ref = spec["ref"].as_str().unwrap().to_owned();
            let fresh = self.provisioned.lock().unwrap().insert(db_ref.clone());
            if fresh {
                self.router.provision(spec).await;
            }
            report["postgres"] = self.pg_block.lock().unwrap().clone();
        }
        report
    }

    /// Reports one instance of `node` in `state`.
    async fn report_one(&self, node: &SimAgent, instance_id: Uuid, state: &str) {
        let desired = node.desired(0, 0).await.body;
        let inst = desired["instances"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["id"] == instance_id.to_string())
            .unwrap_or_else(|| panic!("{instance_id} not in {desired}"))
            .clone();
        let report = self.instance_report(&inst, Some(state)).await;
        node.report(desired["generation"].as_i64().unwrap(), json!([report]), json!([])).await.assert(200, "");
    }

    /// Fetches the routes snapshot as the router would and hands it to the fake router.
    async fn sync_routes(&self) -> Value {
        let r = self.sim.routes(0, 0).await;
        r.assert(200, "");
        self.router.set_routes(r.body.clone());
        r.body
    }

    /// What the node agent does through `postgres.system_migration`: the
    /// system migrations run as written (superuser, one transaction each),
    /// with this cluster's role names standing in for the per-database ones.
    async fn platform_schema(&self, db_ref: &str) {
        let rename = |sql: &str| {
            sql.replace("oxarium_admin", &format!("oxr_{db_ref}_admin"))
                .replace("oxarium_system", &format!("oxr_{db_ref}_system"))
                .replace(" TO migration", &format!(" TO {}", pg_role(db_ref, "migration")))
                .replace("AUTHORIZATION migration", &format!("AUTHORIZATION {}", pg_role(db_ref, "migration")))
        };
        let mut admin = PgConnection::connect(&self.router.pg.url_for(&pg_database(db_ref))).await.unwrap();
        for migration in oxarium_backend::db::migrations::MIGRATIONS.iter().filter(|m| !m.workspace_only) {
            let sql = format!("BEGIN;\n{}\nCOMMIT;", rename(migration.sql));
            sqlx::raw_sql(sqlx::AssertSqlSafe(sql)).execute(&mut admin).await.unwrap();
        }
        admin.close().await.ok();
    }

    /// Drops the databases and the per-database admin roles of `platform_schema`.
    async fn drop_platform(&self, db_refs: &[&str]) {
        let mut conn = PgConnection::connect(&self.router.pg.admin_url).await.unwrap();
        for db_ref in db_refs {
            let drop = format!("DROP DATABASE IF EXISTS {} WITH (FORCE)", pg_database(db_ref));
            sqlx::raw_sql(sqlx::AssertSqlSafe(drop)).execute(&mut conn).await.ok();
            for name in ["admin", "system"] {
                let drop = format!("DROP ROLE IF EXISTS oxr_{db_ref}_{name}");
                sqlx::raw_sql(sqlx::AssertSqlSafe(drop)).execute(&mut conn).await.ok();
            }
        }
        conn.close().await.ok();
    }

    /// A scalar from the database itself (as superuser).
    async fn scalar(&self, db_ref: &str, sql: &'static str) -> i64 {
        let mut conn = PgConnection::connect(&self.router.pg.url_for(&pg_database(db_ref))).await.unwrap();
        let value: i64 = sqlx::query_scalar(sql).fetch_one(&mut conn).await.unwrap();
        conn.close().await.ok();
        value
    }

    async fn create_db(&self, auth: &Auth, environment_id: Uuid) -> Value {
        let r = self.app.post_empty(&format!("/v1/environments/{environment_id}/database"), auth).await;
        r.assert(StatusCode::CREATED, "");
        r.body
    }

    /// Creates a database and drives it to `ready`; returns its body.
    async fn ready_db(&self, auth: &Auth, environment_id: Uuid) -> Value {
        let created = self.create_db(auth, environment_id).await;
        let id = uuid_at(&created, "/id");
        self.pass().await;
        self.converge(&self.db_node).await;
        self.pass().await;
        let db = self.get_db(id).await;
        assert_eq!(db["status"], "ready", "{db}");
        self.sync_routes().await;
        db
    }

    /// Planned work (#35) due now instead of at its window.
    async fn maintenance_due(&self, id: Uuid) {
        sqlx::query(
            "UPDATE databases SET maintenance = jsonb_set(maintenance, '{starts_at}', \
               to_jsonb(to_char(now() AT TIME ZONE 'UTC' - interval '1 minute', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'))) \
             WHERE id = $1 AND maintenance IS NOT NULL",
        )
        .bind(id)
        .execute(&self.app.db)
        .await
        .unwrap();
    }

    /// `backup` of the spec that the database's agent gets, without the storage's secret.
    async fn spec_backup(&self, id: Uuid) -> Value {
        sqlx::query_scalar(
            "SELECT i.spec -> 'backup' FROM databases d JOIN instances i ON i.id = d.instance_id WHERE d.id = $1",
        )
        .bind(id)
        .fetch_one(&self.app.db)
        .await
        .unwrap()
    }

    async fn get_db(&self, id: Uuid) -> Value {
        let r = self.app.get(&format!("/v1/databases/{id}"), &self.owner.auth).await;
        r.assert(StatusCode::OK, "");
        r.body
    }

    async fn query(&self, auth: &Auth, id: Uuid, body: Value) -> Resp {
        self.app.post(&format!("/v1/databases/{id}/query"), auth, body).await
    }

    async fn admin_db(&self, id: Uuid) -> Value {
        let r = self.app.get(&format!("/v1/admin/databases/{id}"), &self.owner.auth).await;
        r.assert(StatusCode::OK, "");
        r.body
    }

    /// A ready node of `pool` (reports once).
    async fn node(&self, pool: &str, hostname: &str) -> SimAgent {
        self.app.ready_node(&self.fleet, &self.owner.auth, pool, hostname).await
    }

    async fn audit_actions(&self, prefix: &str) -> Vec<Value> {
        let r = self
            .app
            .get(
                &format!("/v1/workspaces/{}/audit?action={prefix}&limit=100", self.owner.workspace_id),
                &self.owner.auth,
            )
            .await;
        r.assert(StatusCode::OK, "");
        r.body["data"].as_array().unwrap().clone()
    }

    async fn admin_audit(&self, prefix: &str) -> Vec<Value> {
        let r = self.app.get(&format!("/v1/admin/audit?action={prefix}&limit=100"), &self.owner.auth).await;
        r.assert(StatusCode::OK, "");
        r.body["data"].as_array().unwrap().clone()
    }

    async fn drop_test_databases(&self) {
        let refs: Vec<String> = self.provisioned.lock().unwrap().iter().cloned().collect();
        for db_ref in refs {
            self.router.drop_database(&db_ref).await;
        }
    }
}

fn postgres_instances(desired: &Value) -> Vec<Value> {
    desired["instances"].as_array().unwrap().iter().filter(|i| i["kind"] == "postgres").cloned().collect()
}

/// Temporary logins (`s_…`) of a database in a routes snapshot.
fn temporary(snapshot: &Value, db_ref: &str) -> Vec<Value> {
    route(snapshot, db_ref)["logins"]
        .as_array()
        .map(|l| l.iter().filter(|l| l["user"].as_str().is_some_and(|u| u.starts_with("s_"))).cloned().collect())
        .unwrap_or_default()
}

fn route<'a>(snapshot: &'a Value, db_ref: &str) -> &'a Value {
    snapshot["databases"].as_array().unwrap().iter().find(|d| d["ref"] == db_ref).unwrap_or(&Value::Null)
}

async fn variable_value(app: &TestApp, environment_id: Uuid, key: &str) -> String {
    let (key_id, blob): (String, Vec<u8>) =
        sqlx::query_as("SELECT value_key_id, value_sealed FROM variables WHERE environment_id = $1 AND key = $2")
            .bind(environment_id)
            .bind(key)
            .fetch_one(&app.owner_db)
            .await
            .unwrap();
    let plain =
        app.state.keyring.open(&key_id, &blob, oxarium_backend::crypto::Aad::Variable { environment_id, key }).unwrap();
    String::from_utf8(plain).unwrap()
}

/// `postgres://user:password@host:port/db` → (user, password).
fn url_credentials(url: &str) -> (String, String) {
    let rest = url.strip_prefix("postgres://").unwrap();
    let (userinfo, _) = rest.split_once('@').unwrap();
    let (user, password) = userinfo.split_once(':').unwrap();
    (user.to_owned(), password.to_owned())
}

// ====================================================================== lifecycle

#[tokio::test]
async fn create_to_ready_with_managed_variables_and_real_scram() {
    let c = Cluster::start().await;
    let app = &c.app;
    let (project_id, prod) = app.create_project(&c.owner.auth, c.owner.workspace_id, "shop").await;
    assert!(app.get(&format!("/v1/environments/{prod}/database"), &c.owner.auth).await.status == StatusCode::NOT_FOUND);

    let created = c.create_db(&c.owner.auth, prod).await;
    let id = uuid_at(&created, "/id");
    let db_ref = created["ref"].as_str().unwrap().to_owned();
    assert_eq!(db_ref.len(), 14);
    assert!(db_ref.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()));
    assert_eq!(created["status"], "provisioning");
    assert_eq!(created["tier"], "free");
    assert_eq!(created["kind"], "project");
    assert_eq!(created["backup"]["mode"], "daily");
    assert_eq!(created["connection"]["host"], "db.oxarium.internal");
    assert_eq!(created["connection"]["users"]["app"], format!("app.{db_ref}"));
    assert_eq!(created["connection"]["variables"], json!(["DATABASE_URL", "DATABASE_MIGRATION_URL"]));
    app.post_empty(&format!("/v1/environments/{prod}/database"), &c.owner.auth)
        .await
        .assert(StatusCode::CONFLICT, "database_exists");
    let by_env = app.get(&format!("/v1/environments/{prod}/database"), &c.owner.auth).await;
    by_env.assert(StatusCode::OK, "");
    assert_eq!(by_env.body["id"], created["id"]);
    let list = app.get(&format!("/v1/projects/{project_id}/databases"), &c.owner.auth).await;
    assert_eq!(list.body["data"].as_array().unwrap().len(), 1, "{}", list.text);

    // Managed variables exist at once and are read-only.
    let vars = app.get(&format!("/v1/environments/{prod}/variables"), &c.owner.auth).await;
    let managed: Vec<&str> = vars.body["data"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|v| v["managed"] == true)
        .map(|v| v["key"].as_str().unwrap())
        .collect();
    assert_eq!(managed, ["DATABASE_MIGRATION_URL", "DATABASE_URL"], "{}", vars.text);
    app.put(&format!("/v1/environments/{prod}/variables/DATABASE_URL"), &c.owner.auth, json!({ "value": "x" }))
        .await
        .assert(StatusCode::CONFLICT, "variable_managed");
    app.delete(&format!("/v1/environments/{prod}/variables/DATABASE_URL"), &c.owner.auth)
        .await
        .assert(StatusCode::CONFLICT, "variable_managed");

    // Placement: one postgres instance on the db-free node, spec with secrets.
    c.pass().await;
    let desired = c.db_node.desired(0, 0).await.body;
    let pg = postgres_instances(&desired);
    assert_eq!(pg.len(), 1, "{desired}");
    let spec = &pg[0]["spec"];
    assert_eq!(pg[0]["workload_id"], Value::Null);
    assert_eq!(spec["ref"], db_ref.as_str());
    assert_eq!(spec["image"], POSTGRES_IMAGE);
    assert_eq!(spec["init"]["mode"], "new");
    assert_eq!(spec["settings"]["max_connections"], 17);
    assert_eq!(spec["backup"]["storage"]["bucket"], BUCKET);
    assert_eq!(spec["backup"]["storage"]["prefix"], format!("databases/{id}/"));
    assert_eq!(spec["backup"]["storage"]["secret_access_key"], "test-secret-key-0123456789");
    assert_eq!(spec["backup"]["encryption_key"].as_str().unwrap().len(), 44);
    let edge_overlay = c.edge.join["overlay_address"].as_str().unwrap();
    assert_eq!(spec["ingress_from"], json!([format!("{edge_overlay}/32")]));
    let roles: Vec<&str> = spec["roles"].as_array().unwrap().iter().map(|r| r["name"].as_str().unwrap()).collect();
    assert_eq!(roles, ["app", "migration", "readonly"]);
    // The stored spec has no secrets.
    let stored: Value = sqlx::query_scalar("SELECT spec FROM instances WHERE kind = 'postgres'")
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    assert!(
        stored["backup"].get("encryption_key").is_none()
            && stored["backup"]["storage"].get("secret_access_key").is_none()
    );

    // Node detail lists the postgres instance.
    let node_id = c.db_node.node_id.unwrap();
    let detail = app.get(&format!("/v1/admin/nodes/{node_id}"), &c.owner.auth).await;
    detail.assert(StatusCode::OK, "");
    let listed: Vec<&Value> =
        detail.body["instances"].as_array().unwrap().iter().filter(|i| i["kind"] == "postgres").collect();
    assert_eq!(listed.len(), 1, "{}", detail.text);
    assert_eq!(listed[0]["workload_id"], Value::Null);
    assert_eq!(listed[0]["workload_name"], db_ref.as_str());
    assert_eq!(listed[0]["database_id"], id.to_string());
    let router_row = detail.body["instances"].as_array().unwrap().iter().all(|i| i["kind"] == "postgres");
    assert!(router_row);
    let edge_detail = app.get(&format!("/v1/admin/nodes/{}", c.edge.node_id.unwrap()), &c.owner.auth).await;
    let container = &edge_detail.body["instances"][0];
    assert_eq!(container["kind"], "container");
    assert_eq!(container["database_id"], Value::Null);
    assert_eq!(container["workload_name"], "db-router");

    // Running → ready; the routes generation moves.
    let before = c.sim.routes(0, 0).await.body["generation"].as_i64().unwrap();
    c.converge(&c.db_node).await;
    c.pass().await;
    let db = c.get_db(id).await;
    assert_eq!(db["status"], "ready", "{db}");
    assert_eq!(db["size_bytes"], 8_000_000);
    let snapshot = c.sync_routes().await;
    assert!(snapshot["generation"].as_i64().unwrap() > before);
    let r = route(&snapshot, &db_ref);
    assert_eq!(r["status"], "ready");
    assert_eq!(r["upstream"]["address"], "127.0.0.1");
    assert_eq!(r["upstream"]["port"], 5432);
    assert_eq!(r["pool"]["size"], 5);
    assert_eq!(r["pool"]["platform"], 4, "the platform share of a free database");
    assert_eq!(r["roles"]["app"]["client_key"].as_str().unwrap().len(), 44);
    assert!(snapshot["scram_mock_secret"].as_str().is_some_and(|s| !s.is_empty()));
    assert!(c.audit_actions("database.ready").await.len() == 1);

    // The password in DATABASE_URL logs in to real Postgres 18 with SCRAM
    // against the verifier the node received.
    let url = variable_value(app, prod, "DATABASE_URL").await;
    let (user, password) = url_credentials(&url);
    assert_eq!(user, format!("app.{db_ref}"));
    assert_eq!(password.len(), 43);
    assert!(password.bytes().all(|b| b.is_ascii_alphanumeric()));
    let target = &c.router.pg;
    let (_, rest) = target.admin_url.split_once('@').unwrap();
    let host = rest.split('/').next().unwrap();
    let direct = format!("postgres://{}:{password}@{host}/{}", pg_role(&db_ref, "app"), pg_database(&db_ref));
    let mut pgconn = PgConnection::connect(&direct).await.expect("SCRAM password login");
    let version: i32 =
        sqlx::query_scalar("SELECT current_setting('server_version_num')::int").fetch_one(&mut pgconn).await.unwrap();
    assert!(version >= 180_000, "Postgres 18 required, got {version}");
    pgconn.close().await.ok();
    let wrong = format!("postgres://{}:{}x@{host}/{}", pg_role(&db_ref, "app"), &password[1..], pg_database(&db_ref));
    assert!(PgConnection::connect(&wrong).await.is_err());

    // The console goes through the router, which logs in with the ClientKey.
    let r = c
        .query(
            &c.owner.auth,
            id,
            json!({ "sql": "SELECT 1 AS one, 2::int8 AS big, 1.5::float8 AS f, true AS b, NULL::text AS n, \
                     'x'::text AS t, 12.50::numeric AS num, DATE '2026-01-02' AS d, '\\x0102'::bytea AS raw, \
                     '{\"a\":1}'::jsonb AS doc, current_user AS who" }),
        )
        .await;
    r.assert(StatusCode::OK, "");
    let row = &r.body["rows"][0];
    assert_eq!(row[0], json!(1));
    assert_eq!(row[1], json!("2"));
    assert_eq!(row[2], json!(1.5));
    assert_eq!(row[3], json!(true));
    assert_eq!(row[4], Value::Null);
    assert_eq!(row[5], json!("x"));
    assert_eq!(row[6], json!("12.50"));
    assert_eq!(row[7], json!("2026-01-02"));
    assert_eq!(row[8], json!("\\x0102"));
    assert_eq!(row[9], json!("{\"a\": 1}"));
    assert_eq!(row[10], json!(pg_role(&db_ref, "readonly")));
    let types: Vec<&str> = r.body["columns"].as_array().unwrap().iter().map(|c| c["type"].as_str().unwrap()).collect();
    assert_eq!(&types[..4], ["int4", "int8", "float8", "bool"]);
    assert_eq!(r.body["command_tag"], "SELECT 1");
    assert_eq!(r.body["truncated"], false);
    let preamble = c.router.preambles().last().cloned().unwrap();
    assert_eq!(preamble, json!({ "mode": "trusted", "ref": db_ref, "role": "readonly" }));
    assert_eq!(c.router.startup_users().last().unwrap(), &format!("readonly.{db_ref}"));
    // Production read-only queries are audited with the statement.
    let audited = c.audit_actions("database.query").await;
    assert!(audited[0]["metadata"]["statement"].as_str().unwrap().starts_with("SELECT 1 AS one"), "{:?}", audited[0]);
    // Of a long one that is the beginning, and the entry says so.
    let long = format!("SELECT 'long' AS one, '{}' AS two", "x".repeat(1200));
    c.query(&c.owner.auth, id, json!({ "sql": long })).await.assert(StatusCode::OK, "");
    let audited = c.audit_actions("database.query").await;
    let entry = audited.iter().find(|e| e["metadata"]["statement"].as_str().unwrap().contains("'long'")).unwrap();
    let beginning = format!("[the first 940 of {} characters] SELECT 'long'", long.len());
    assert!(entry["metadata"]["statement"].as_str().unwrap().starts_with(&beginning), "{entry:?}");

    // The router report is accepted and the admin view shows placement.
    let report = json!({
        "router_version": "0.3.0",
        "databases": [{ "ref": db_ref, "clients": 3, "server_connections": 1, "waiting": 0,
                        "wakes": { "count": 1, "p50_ms": 300, "p95_ms": 400, "max_ms": 450 }, "errors": 0 }],
    });
    c.sim.call("POST", "/agent/v1/router/report", Some(&report)).await.assert(204, "");
    // #42 additions are kept (sanitized); an older report leaves them empty.
    let report = json!({
        "router_version": "0.5.0",
        "databases": [{ "ref": db_ref, "clients": 3, "server_connections": 1, "waiting": 0, "errors": 0,
                        "wakes": { "count": 0, "p50_ms": 0, "p95_ms": 0, "max_ms": 0 },
                        "transactions": { "count": 40, "p50_ms": 0.412, "p99_ms": 3.25, "p999_ms": 9.5, "max_ms": 1e300 },
                        "queue_wait": { "count": 0, "p50_ms": 0, "p99_ms": 0, "p999_ms": 0, "max_ms": 0 },
                        "bytes_to_client": 123_456 }],
    });
    c.sim.call("POST", "/agent/v1/router/report", Some(&report)).await.assert(204, "");
    let (txns, queue, bytes): (Option<Value>, Option<Value>, i64) = sqlx::query_as(
        "SELECT transactions, queue_wait, bytes_to_client FROM database_router_stats WHERE database_id = $1",
    )
    .bind(id)
    .fetch_one(&app.db)
    .await
    .unwrap();
    let txns = txns.unwrap();
    assert_eq!((txns["count"].as_i64(), txns["p99_ms"].as_f64()), (Some(40), Some(3.25)));
    assert_eq!(txns["max_ms"].as_f64(), Some(86_400_000.0), "clamped");
    assert!(queue.is_none(), "no samples, nothing stored");
    assert_eq!(bytes, 123_456);
    let admin = c.admin_db(id).await;
    assert_eq!(admin["node_id"], node_id.to_string());
    assert_eq!(admin["project_name"], "shop");
    let page = app.get(&format!("/v1/admin/databases?node_id={node_id}"), &c.owner.auth).await;
    assert_eq!(page.body["data"].as_array().unwrap().len(), 1, "{}", page.text);
    c.drop_test_databases().await;
}

// ====================================================================== console

#[tokio::test]
async fn console_writes_errors_limits_schema_and_extensions() {
    let c = Cluster::start().await;
    let app = &c.app;
    let (_, prod) = app.create_project(&c.owner.auth, c.owner.workspace_id, "shop").await;
    let db = c.ready_db(&c.owner.auth, prod).await;
    let id = uuid_at(&db, "/id");
    let db_ref = db["ref"].as_str().unwrap().to_owned();
    let auth = &c.owner.auth;

    let r = c
        .query(auth, id, json!({ "sql": "CREATE TABLE items (id int PRIMARY KEY, name text)", "read_only": false }))
        .await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["command_tag"], "CREATE TABLE");
    assert_eq!(c.router.preambles().last().unwrap()["role"], "migration");
    let r = c
        .query(
            auth,
            id,
            json!({ "sql": "INSERT INTO items SELECT g, 'n' || g FROM generate_series(1, 20) g", "read_only": false }),
        )
        .await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["row_count"], 20);
    assert_eq!(r.body["command_tag"], "INSERT 0 20");
    // VACUUM runs outside a transaction block, as in psql.
    c.query(auth, id, json!({ "sql": "VACUUM items", "read_only": false })).await.assert(StatusCode::OK, "");

    // Truncation at max_rows.
    let r = c.query(auth, id, json!({ "sql": "SELECT * FROM items ORDER BY id", "max_rows": 5 })).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["rows"].as_array().unwrap().len(), 5);
    assert_eq!(r.body["truncated"], true);
    // Read-only means read-only.
    let r = c.query(auth, id, json!({ "sql": "DELETE FROM items" })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "query_failed");
    assert_eq!(r.body["sqlstate"], "25006", "{}", r.text);
    // Syntax errors carry the position.
    let r = c.query(auth, id, json!({ "sql": "SELEC 1" })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "query_failed");
    assert_eq!(r.body["sqlstate"], "42601");
    assert_eq!(r.body["position"], 1);
    // An error that repeats a value of 8 MiB is as short as another, each byte of it six in the answer.
    let r = c.query(auth, id, json!({ "sql": "SELECT repeat(E'\\x01', 8 << 20)::int" })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "query_failed");
    assert_eq!(r.body["sqlstate"], "22P02");
    assert!(r.body["detail"].as_str().unwrap().starts_with("invalid input syntax") && r.text.len() < 32 << 10);
    // One that writes says how many rows it has written, not how many of them it answers. One that reads is not read to
    // its end for that.
    let few = |sql: &str| c.query(auth, id, json!({ "sql": sql, "read_only": false, "max_rows": 2 }));
    few("CREATE TABLE many (n int)").await.assert(StatusCode::OK, "");
    for (sql, count, tag) in [
        ("INSERT INTO many SELECT generate_series(1, 5000) RETURNING n", 5000, "INSERT 0 5000"),
        ("WITH old AS (SELECT 10 AS most) DELETE FROM many USING old WHERE n > most RETURNING n", 4990, "DELETE 4990"),
        ("SELECT n FROM many", 2, "SELECT 2"),
        ("SELECT generate_series(1, 1000000000)", 2, "SELECT 2"),
    ] {
        let r = few(sql).await;
        r.assert(StatusCode::OK, "");
        assert_eq!(r.body["rows"].as_array().unwrap().len(), 2, "{sql}");
        assert_eq!((&r.body["row_count"], &r.body["command_tag"]), (&json!(count), &json!(tag)), "{sql}");
        assert_eq!(r.body["truncated"], true, "{sql}");
    }

    // One statement only.
    let r = c.query(auth, id, json!({ "sql": "SELECT 1; SELECT 2" })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "query_failed");
    assert_eq!(r.body["sqlstate"], "42601");
    // Statement timeout.
    let started = Instant::now();
    let r = c.query(auth, id, json!({ "sql": "SELECT pg_sleep(5)", "timeout_ms": 300 })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "query_failed");
    assert_eq!(r.body["sqlstate"], "57014");
    assert!(started.elapsed() < Duration::from_secs(4));
    // Request limits.
    for body in [
        json!({ "sql": "" }),
        json!({ "sql": "SELECT 1", "max_rows": 5001 }),
        json!({ "sql": "SELECT 1", "max_rows": 0 }),
        json!({ "sql": "SELECT 1", "timeout_ms": 60_001 }),
        json!({ "sql": "SELECT 1", "timeout_ms": 99 }),
        json!({ "sql": format!("SELECT '{}'", "x".repeat(102_400)) }),
    ] {
        c.query(auth, id, body).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    }
    // The connection is not reused across requests: settings don't leak.
    let r = c.query(auth, id, json!({ "sql": "SHOW statement_timeout" })).await;
    assert_eq!(r.body["rows"][0][0], "10s", "{}", r.text);

    // Schema browser.
    let r = app.get(&format!("/v1/databases/{id}/schema"), auth).await;
    r.assert(StatusCode::OK, "");
    let schemas = r.body["schemas"].as_array().unwrap();
    let public = schemas.iter().find(|s| s["name"] == "public").unwrap_or_else(|| panic!("{}", r.text));
    assert_eq!(public["locked"], false);
    let table = public["tables"].as_array().unwrap().iter().find(|t| t["name"] == "items").unwrap();
    assert_eq!(table["kind"], "table");
    let columns = table["columns"].as_array().unwrap();
    assert_eq!(columns.len(), 2);
    assert_eq!(columns[0]["name"], "id");
    assert_eq!(columns[0]["primary_key"], true);
    assert_eq!(columns[0]["nullable"], false);
    assert_eq!(columns[1]["primary_key"], false);

    // Extensions: allowlist, add (spec), in use → 409, remove (operation).
    let r = app.put(&format!("/v1/databases/{id}/extensions/postgis"), auth, json!({})).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "extension_not_allowed");
    let r = app.put(&format!("/v1/databases/{id}/extensions/citext"), auth, json!({})).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["installed"], true);
    let desired = c.db_node.desired(0, 0).await.body;
    assert_eq!(postgres_instances(&desired)[0]["spec"]["extensions"], json!(["citext"]));
    let list = app.get(&format!("/v1/databases/{id}/extensions"), auth).await;
    let citext = list.body["data"].as_array().unwrap().iter().find(|e| e["name"] == "citext").unwrap().clone();
    assert_eq!(citext["installed"], true);
    // The agent would create it; do it here, then make something depend on it.
    let mut admin = PgConnection::connect(&c.router.pg.url_for(&pg_database(&db_ref))).await.unwrap();
    sqlx::raw_sql("CREATE EXTENSION IF NOT EXISTS citext").execute(&mut admin).await.unwrap();
    admin.close().await.ok();
    c.query(auth, id, json!({ "sql": "CREATE TABLE people (email citext)", "read_only": false }))
        .await
        .assert(StatusCode::OK, "");
    app.delete(&format!("/v1/databases/{id}/extensions/citext"), auth)
        .await
        .assert(StatusCode::CONFLICT, "extension_in_use");
    c.query(auth, id, json!({ "sql": "DROP TABLE people", "read_only": false })).await.assert(StatusCode::OK, "");
    app.delete(&format!("/v1/databases/{id}/extensions/citext"), auth).await.assert(StatusCode::NO_CONTENT, "");
    let desired = c.db_node.desired(0, 0).await.body;
    let ops: Vec<&Value> =
        desired["operations"].as_array().unwrap().iter().filter(|o| o["kind"] == "postgres.extension_drop").collect();
    assert_eq!(ops.len(), 1, "{desired}");
    assert_eq!(ops[0]["params"]["name"], "citext");
    assert_eq!(postgres_instances(&desired)[0]["spec"]["extensions"], json!([]));
    // A failed drop puts it back.
    let op_id = ops[0]["id"].clone();
    c.db_node
        .report(
            desired["generation"].as_i64().unwrap(),
            json!([]),
            json!([{ "id": op_id, "state": "failed", "message": "cannot drop extension citext" }]),
        )
        .await
        .assert(200, "");
    c.pass().await;
    assert_eq!(c.get_db(id).await["extensions"], json!(["citext"]));

    // PATCH settings: statement_timeout_ms is validated and respecs.
    app.patch(&format!("/v1/databases/{id}"), auth, json!({ "statement_timeout_ms": 999 }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    let r = app.patch(&format!("/v1/databases/{id}"), auth, json!({ "statement_timeout_ms": 5000 })).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["statement_timeout_ms"], 5000);
    let desired = c.db_node.desired(0, 0).await.body;
    assert_eq!(postgres_instances(&desired)[0]["spec"]["statement_timeout_ms"], 5000);
    c.drop_test_databases().await;
}

/// The agents of one person write in ten databases at once, two in each: none waits for room for its answer, as a fifth
/// one did while each kept 4 MiB free. And once others have all the room, a statement that wrote has still run once.
#[tokio::test]
async fn statements_that_write_wait_for_no_room() {
    let c = Cluster::start().await;
    let auth = &c.owner.auth;
    let mut ids = Vec::new();
    for n in 0..10 {
        let (_, prod) = c.app.create_project(auth, c.owner.workspace_id, &format!("shop-{n}")).await;
        ids.push(uuid_at(&c.ready_db(auth, prod).await, "/id"));
    }
    let write = |id: Uuid, sql: &str| c.query(auth, id, json!({ "sql": sql, "read_only": false }));
    let began = Instant::now();
    let sleep = "SELECT 'written' FROM pg_sleep(2)";
    let answers = futures_util::future::join_all(ids.iter().chain(&ids).map(|id| write(*id, sleep))).await;
    let took = began.elapsed();
    for answer in &answers {
        answer.assert(StatusCode::OK, "");
        assert_eq!((&answer.body["rows"], &answer.body["truncated"]), (&json!([["written"]]), &json!(false)));
    }
    println!("{} statements of 2 s at once: {took:?}", answers.len());
    assert!(took < Duration::from_secs(4), "one after the other: {took:?}");

    let others = c.app.state.answers.begin(Some(Uuid::nil()));
    assert!(others.grow(oxarium_backend::http::answers::BYTES_MAX));
    write(ids[0], "CREATE TABLE notes (text text)").await.assert(StatusCode::OK, "");
    let insert = "INSERT INTO notes SELECT repeat('x', 1000) FROM generate_series(1, 100) RETURNING text";
    let r = write(ids[0], insert).await;
    r.assert(StatusCode::OK, "");
    let rows = r.body["rows"].as_array().unwrap().len();
    assert!((1..100).contains(&rows), "{rows} rows");
    assert_eq!((&r.body["truncated"], &r.body["row_count"]), (&json!(true), &json!(100)));
    assert_eq!(r.body["command_tag"], "INSERT 0 100");
    // One that reads has no answer, and may be sent again.
    let read = || c.query(auth, ids[0], json!({ "sql": "SELECT text FROM notes" }));
    read().await.assert(StatusCode::SERVICE_UNAVAILABLE, "overloaded");
    drop(others);
    let r = read().await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["rows"].as_array().unwrap().len(), 100);
    c.drop_test_databases().await;
}

// ====================================================================== permissions

#[tokio::test]
async fn permission_rows_for_humans_and_tokens() {
    let c = Cluster::start().await;
    let app = &c.app;
    let ws = c.owner.workspace_id;
    let (project_id, prod) = app.create_project(&c.owner.auth, ws, "shop").await;
    let staging = app.create_environment(&c.owner.auth, project_id, "staging").await;
    let viewer = app.add_member(&c.owner.auth, ws, "viewer@example.com", "viewer").await;
    let dev = app.add_member(&c.owner.auth, ws, "dev@example.com", "developer").await;
    let admin = app.add_member(&c.owner.auth, ws, "admin@example.com", "admin").await;
    let (_, read_token) = app.create_token(&c.owner.auth, ws, &["databases:read"], None).await;
    let (_, write_token) = app.create_token(&c.owner.auth, ws, &["databases:write"], None).await;

    // Create: developer only outside production; admins in production;
    // tokens with databases:write outside production, approval in production.
    app.post_empty(&format!("/v1/environments/{prod}/database"), &dev.auth).await.assert(StatusCode::FORBIDDEN, "");
    app.post_empty(&format!("/v1/environments/{prod}/database"), &viewer.auth).await.assert(StatusCode::FORBIDDEN, "");
    app.post_empty(&format!("/v1/environments/{staging}/database"), &read_token)
        .await
        .assert(StatusCode::FORBIDDEN, "");
    let held = app.post_empty(&format!("/v1/environments/{prod}/database"), &write_token).await;
    held.assert(StatusCode::ACCEPTED, "");
    assert_eq!(held.body["action"], "database.create");
    assert_eq!(held.body["resource"]["environment_kind"], "production");
    let staging_db = c.create_db(&write_token, staging).await;
    let staging_id = uuid_at(&staging_db, "/id");
    let prod_db = c.ready_db(&admin.auth, prod).await;
    let prod_id = uuid_at(&prod_db, "/id");
    c.pass().await;
    c.converge(&c.db_node).await;
    c.pass().await;
    assert_eq!(c.get_db(staging_id).await["status"], "ready");
    c.sync_routes().await;

    // Reads: viewer+ and databases:read (not databases:write alone).
    for auth in [&viewer.auth, &dev.auth, &read_token] {
        app.get(&format!("/v1/databases/{prod_id}"), auth).await.assert(StatusCode::OK, "");
        app.get(&format!("/v1/databases/{prod_id}/backups"), auth).await.assert(StatusCode::OK, "");
        app.get(&format!("/v1/databases/{prod_id}/extensions"), auth).await.assert(StatusCode::OK, "");
        app.get(&format!("/v1/environments/{prod}/database"), auth).await.assert(StatusCode::OK, "");
    }
    app.get(&format!("/v1/databases/{prod_id}"), &write_token).await.assert(StatusCode::FORBIDDEN, "");
    app.get(&format!("/v1/databases/{prod_id}/schema"), &viewer.auth).await.assert(StatusCode::OK, "");

    // Read-only query and readonly sessions: developer+ and databases:read.
    let select = json!({ "sql": "SELECT 1" });
    c.query(&viewer.auth, prod_id, select.clone()).await.assert(StatusCode::FORBIDDEN, "");
    c.query(&dev.auth, prod_id, select.clone()).await.assert(StatusCode::OK, "");
    c.query(&read_token, prod_id, select.clone()).await.assert(StatusCode::OK, "");
    let readonly = json!({ "role": "readonly", "ttl_s": 600 });
    app.post(&format!("/v1/databases/{prod_id}/sessions"), &viewer.auth, readonly.clone())
        .await
        .assert(StatusCode::FORBIDDEN, "");
    app.post(&format!("/v1/databases/{prod_id}/sessions"), &dev.auth, readonly.clone())
        .await
        .assert(StatusCode::CREATED, "");
    app.post(&format!("/v1/databases/{prod_id}/sessions"), &read_token, readonly.clone())
        .await
        .assert(StatusCode::CREATED, "");

    // Write query and app/migration sessions: developer+ (prod: admin+);
    // databases:write tokens outside production, approval in production.
    let write = json!({ "sql": "CREATE TABLE IF NOT EXISTS t (id int)", "read_only": false });
    c.query(&dev.auth, prod_id, write.clone()).await.assert(StatusCode::FORBIDDEN, "");
    c.query(&admin.auth, prod_id, write.clone()).await.assert(StatusCode::OK, "");
    c.query(&dev.auth, staging_id, write.clone()).await.assert(StatusCode::OK, "");
    c.query(&read_token, staging_id, write.clone()).await.assert(StatusCode::FORBIDDEN, "");
    c.query(&write_token, staging_id, write.clone()).await.assert(StatusCode::OK, "");
    let held = c.query(&write_token, prod_id, write.clone()).await;
    held.assert(StatusCode::ACCEPTED, "");
    assert_eq!(held.body["action"], "database.query");
    let app_login = json!({ "role": "app", "ttl_s": 600 });
    app.post(&format!("/v1/databases/{prod_id}/sessions"), &dev.auth, app_login.clone())
        .await
        .assert(StatusCode::FORBIDDEN, "");
    app.post(&format!("/v1/databases/{staging_id}/sessions"), &dev.auth, app_login.clone())
        .await
        .assert(StatusCode::CREATED, "");
    app.post(&format!("/v1/databases/{prod_id}/sessions"), &write_token, app_login.clone())
        .await
        .assert(StatusCode::ACCEPTED, "");

    // Restore, rotate, extensions, backup now: developer+ (prod: admin+).
    app.post(&format!("/v1/databases/{prod_id}/credentials/rotate"), &dev.auth, json!({ "role": "app" }))
        .await
        .assert(StatusCode::FORBIDDEN, "");
    app.post(&format!("/v1/databases/{staging_id}/credentials/rotate"), &dev.auth, json!({ "role": "app" }))
        .await
        .assert(StatusCode::NO_CONTENT, "");
    app.post(&format!("/v1/databases/{staging_id}/credentials/rotate"), &dev.auth, json!({ "role": "readonly" }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    app.put(&format!("/v1/databases/{prod_id}/extensions/pg_trgm"), &dev.auth, json!({}))
        .await
        .assert(StatusCode::FORBIDDEN, "");
    app.put(&format!("/v1/databases/{staging_id}/extensions/pg_trgm"), &dev.auth, json!({}))
        .await
        .assert(StatusCode::OK, "");
    app.post_empty(&format!("/v1/databases/{prod_id}/backups"), &dev.auth).await.assert(StatusCode::FORBIDDEN, "");
    app.post_empty(&format!("/v1/databases/{prod_id}/backups"), &admin.auth).await.assert(StatusCode::NO_CONTENT, "");
    app.post_empty(&format!("/v1/databases/{prod_id}/backups"), &admin.auth)
        .await
        .assert(StatusCode::CONFLICT, "database_busy");
    let held = app.post_empty(&format!("/v1/databases/{staging_id}/backups"), &write_token).await;
    held.assert(StatusCode::NO_CONTENT, "");
    let held = app.put(&format!("/v1/databases/{prod_id}/extensions/pg_trgm"), &write_token, json!({})).await;
    held.assert(StatusCode::ACCEPTED, "");
    assert_eq!(held.body["action"], "database.extension_add");

    // PATCH settings: admin+, never tokens.
    let patch = json!({ "statement_timeout_ms": 20_000 });
    app.patch(&format!("/v1/databases/{staging_id}"), &dev.auth, patch.clone()).await.assert(StatusCode::FORBIDDEN, "");
    app.patch(&format!("/v1/databases/{staging_id}"), &write_token, patch.clone())
        .await
        .assert(StatusCode::FORBIDDEN, "");
    app.patch(&format!("/v1/databases/{staging_id}"), &admin.auth, patch.clone()).await.assert(StatusCode::OK, "");

    // Delete: admin+ with confirm_name, never tokens.
    let confirm = json!({ "confirm_name": staging_db["ref"] });
    app.delete_json(&format!("/v1/databases/{staging_id}"), &write_token, confirm.clone())
        .await
        .assert(StatusCode::FORBIDDEN, "");
    app.delete_json(&format!("/v1/databases/{staging_id}"), &dev.auth, confirm.clone())
        .await
        .assert(StatusCode::FORBIDDEN, "");
    app.delete_json(&format!("/v1/databases/{staging_id}"), &admin.auth, json!({ "confirm_name": "nope" }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "confirmation_mismatch");
    app.delete_json(&format!("/v1/databases/{staging_id}"), &admin.auth, confirm)
        .await
        .assert(StatusCode::NO_CONTENT, "");
    app.get(&format!("/v1/databases/{staging_id}"), &admin.auth).await.assert(StatusCode::NOT_FOUND, "");

    // Operator endpoints: operators only.
    app.get("/v1/admin/databases", &admin.auth).await.assert(StatusCode::NOT_FOUND, "");
    app.get("/v1/admin/databases", &write_token).await.assert(StatusCode::NOT_FOUND, "");
    app.get("/v1/admin/databases", &c.owner.auth).await.assert(StatusCode::OK, "");

    // Tokens pinned to another project do not see the database.
    let (other_project, _) = app.create_project(&c.owner.auth, ws, "other").await;
    let (_, pinned) = app.create_token(&c.owner.auth, ws, &["databases:read"], Some(other_project)).await;
    app.get(&format!("/v1/databases/{prod_id}"), &pinned).await.assert(StatusCode::NOT_FOUND, "");
    app.get(&format!("/v1/environments/{prod}/database"), &pinned).await.assert(StatusCode::NOT_FOUND, "");
    c.drop_test_databases().await;
}

/// Leaving (leaving.md): an export gives the workspace's metadata behind a link, and a purge
/// deletes its databases with their backups and WAL in storage, then the workspace.
#[tokio::test]
async fn leaving_exports_metadata_then_purges_backups() {
    use oxarium_backend::service::leaving;
    let c = Cluster::start().await;
    let app = &c.app;
    let ws = c.owner.workspace_id;
    let (_, prod) = app.create_project(&c.owner.auth, ws, "shop").await;
    let id = uuid_at(&c.create_db(&c.owner.auth, prod).await, "/id");
    c.s3.put(&format!("databases/{id}/base/0001.tar.zst"));
    c.s3.put(&format!("databases/{id}/wal/000000010000000000000001.zst"));

    // One export a day; the job writes workspace.json (no backup yet: no dump).
    let exports = format!("/v1/workspaces/{ws}/exports");
    let r = app.post_empty(&exports, &c.owner.auth).await;
    assert_eq!((r.status, &r.body["status"]), (StatusCode::ACCEPTED, &json!("preparing")), "{}", r.text);
    let export_id = r.body["id"].as_str().unwrap().to_owned();
    app.post_empty(&exports, &c.owner.auth).await.assert(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    leaving::run_exports(&app.state).await.unwrap();
    leaving::run_exports(&app.state).await.unwrap();
    let list = app.get(&exports, &c.owner.auth).await;
    let export = &list.body["data"][0];
    assert_eq!(
        (&export["status"], &export["files"][0]["name"]),
        (&json!("ready"), &json!("workspace.json")),
        "{}",
        list.text
    );
    let key = format!("exports/{ws}/{export_id}/workspace.json");
    let file = app.open_link(export["files"][0]["url"].as_str().unwrap()).await;
    assert_eq!(file.headers["content-disposition"], "attachment; filename=\"workspace.json\"");
    // One lock: a second one inside the same statement would wait on the first forever.
    let stored = c.s3.bodies.lock().unwrap().iter().find(|(k, _)| k.ends_with(&key)).map(|(_, v)| v.clone());
    let body = String::from_utf8(stored.expect("the metadata object")).unwrap();
    assert!(
        body.contains("oxarium.workspace-export.v1") && body.contains("\"shop\"") && body.contains("DATABASE_URL"),
        "{body}"
    );
    assert_eq!((file.status, &file.text), (StatusCode::OK, &body));
    assert!(!body.contains("postgres://"), "no variable value: {body}");

    // Scheduled, then past its date: the databases go first (storage included), then the rest.
    app.delete_json(&format!("/v1/workspaces/{ws}"), &c.owner.auth, json!({ "confirm_name": "Acme" }))
        .await
        .assert(StatusCode::ACCEPTED, "");
    sqlx::query("UPDATE workspaces SET purge_at = now() - interval '1 second' WHERE id = $1")
        .bind(ws)
        .execute(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(leaving::purge_due(&app.state).await.unwrap(), 0, "waits for its databases");
    let status: String = sqlx::query_scalar("SELECT status FROM databases WHERE id = $1")
        .bind(id)
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(status, "deleting");
    oxarium_backend::db::maintenance(&app.state).await;
    assert!(!c.s3.keys().iter().any(|k| k.contains(&format!("databases/{id}/"))), "{:?}", c.s3.keys());
    assert_eq!(leaving::purge_due(&app.state).await.unwrap(), 1);
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM workspaces WHERE id = $1")
        .bind(ws)
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(left, 0);
    assert!(!c.s3.keys().iter().any(|k| k.contains(&format!("exports/{ws}/"))), "{:?}", c.s3.keys());
}

#[tokio::test]
async fn workspace_database_is_production_and_human_only() {
    let c = Cluster::start().await;
    let app = &c.app;
    let ws = c.owner.workspace_id;
    let (project_id, prod) = app.create_project(&c.owner.auth, ws, "shop").await;
    let staging = app.create_environment(&c.owner.auth, project_id, "staging").await;
    let dev = app.add_member(&c.owner.auth, ws, "dev@example.com", "developer").await;
    let (_, read_token) = app.create_token(&c.owner.auth, ws, &["databases:read"], None).await;
    let (_, write_token) = app.create_token(&c.owner.auth, ws, &["databases:read", "databases:write"], None).await;

    app.get(&format!("/v1/workspaces/{ws}/database"), &c.owner.auth).await.assert(StatusCode::NOT_FOUND, "");
    app.post_empty(&format!("/v1/workspaces/{ws}/database"), &dev.auth).await.assert(StatusCode::FORBIDDEN, "");
    app.post_empty(&format!("/v1/workspaces/{ws}/database"), &write_token).await.assert(StatusCode::FORBIDDEN, "");
    let r = app.post_empty(&format!("/v1/workspaces/{ws}/database"), &c.owner.auth).await;
    r.assert(StatusCode::CREATED, "");
    assert_eq!(r.body["kind"], "workspace");
    assert_eq!(r.body["connection"]["variables"], json!(["WORKSPACE_DATABASE_URL"]));
    let id = uuid_at(&r.body, "/id");
    app.post_empty(&format!("/v1/workspaces/{ws}/database"), &c.owner.auth)
        .await
        .assert(StatusCode::CONFLICT, "database_exists");
    // Every environment of every project gets WORKSPACE_DATABASE_URL (managed),
    // including projects created later.
    let (_, later_prod) = app.create_project(&c.owner.auth, ws, "later").await;
    for env in [prod, staging, later_prod] {
        let url = variable_value(app, env, "WORKSPACE_DATABASE_URL").await;
        assert!(url.starts_with("postgres://project_"), "{url}");
        app.put(
            &format!("/v1/environments/{env}/variables/WORKSPACE_DATABASE_URL"),
            &c.owner.auth,
            json!({ "value": "x" }),
        )
        .await
        .assert(StatusCode::CONFLICT, "variable_managed");
    }
    c.pass().await;
    let desired = c.db_node.desired(0, 0).await.body;
    let spec = &postgres_instances(&desired)[0]["spec"];
    assert_eq!(spec["kind"], "workspace");
    assert_eq!(spec["workspace"]["projects"].as_array().unwrap().len(), 2, "{spec}");
    c.converge(&c.db_node).await;
    c.pass().await;
    c.sync_routes().await;
    let db = app.get(&format!("/v1/workspaces/{ws}/database"), &read_token).await;
    db.assert(StatusCode::OK, "");
    assert_eq!(db.body["status"], "ready");
    assert_eq!(db.body["connection"]["users"].as_object().unwrap().len(), 2);

    // Tokens read (metadata, schema, read-only query, readonly logins) but never write.
    c.query(&read_token, id, json!({ "sql": "SELECT 1" })).await.assert(StatusCode::OK, "");
    app.get(&format!("/v1/databases/{id}/schema"), &read_token).await.assert(StatusCode::OK, "");
    let session = app.post(&format!("/v1/databases/{id}/sessions"), &read_token, json!({ "role": "readonly" })).await;
    session.assert(StatusCode::CREATED, "");
    let write = json!({ "sql": "CREATE TABLE x (id int)", "read_only": false });
    let r = c.query(&write_token, id, write.clone()).await;
    r.assert(StatusCode::FORBIDDEN, "");
    app.post(&format!("/v1/databases/{id}/sessions"), &write_token, json!({ "role": "app" }))
        .await
        .assert(StatusCode::FORBIDDEN, "");
    app.post(&format!("/v1/databases/{id}/credentials/rotate"), &write_token, json!({ "role": "app" }))
        .await
        .assert(StatusCode::FORBIDDEN, "");
    let pending: i64 = sqlx::query_scalar("SELECT count(*) FROM approvals").fetch_one(&app.owner_db).await.unwrap();
    assert_eq!(pending, 0, "no approvals for Workspace DB writes");
    // A token revokes its own readonly login.
    let session_id = uuid_at(&session.body, "/id");
    app.delete(&format!("/v1/databases/{id}/sessions/{session_id}"), &read_token)
        .await
        .assert(StatusCode::NO_CONTENT, "");
    // Developers may read but not write; admins write.
    c.query(&dev.auth, id, json!({ "sql": "SELECT 1" })).await.assert(StatusCode::OK, "");
    c.query(&dev.auth, id, write.clone()).await.assert(StatusCode::FORBIDDEN, "");
    c.query(&c.owner.auth, id, json!({ "sql": "CREATE SCHEMA IF NOT EXISTS shared", "read_only": false }))
        .await
        .assert(StatusCode::OK, "");

    // Access grants: admin+, validated, respec.
    let path = format!("/v1/workspaces/{ws}/database/access/{project_id}");
    let grants =
        json!({ "grants": [{ "schema": "shared", "table": "customers", "privileges": ["select", "insert"] }] });
    app.put(&path, &dev.auth, grants.clone()).await.assert(StatusCode::FORBIDDEN, "");
    app.put(&path, &write_token, grants.clone()).await.assert(StatusCode::FORBIDDEN, "");
    app.put(
        &path,
        &c.owner.auth,
        json!({ "grants": [{ "schema": "auth", "table": "users", "privileges": ["select"] }] }),
    )
    .await
    .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    app.put(&path, &c.owner.auth, json!({ "grants": [{ "table": "t", "privileges": ["truncate"] }] }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    app.put(&path, &c.owner.auth, grants).await.assert(StatusCode::OK, "");
    let access = app.get(&format!("/v1/workspaces/{ws}/database/access"), &c.owner.auth).await;
    let shop = access.body["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["project_id"] == project_id.to_string())
        .unwrap()
        .clone();
    assert_eq!(shop["grants"][0]["table"], "customers");
    let desired = c.db_node.desired(0, 0).await.body;
    let projects = postgres_instances(&desired)[0]["spec"]["workspace"]["projects"].clone();
    assert!(projects.as_array().unwrap().iter().any(|p| p["grants"][0]["privileges"] == json!(["insert", "select"])));
    // Deleting the workspace needs the Workspace DB gone first.
    c.drop_test_databases().await;
}

// ====================================================================== approvals

#[tokio::test]
async fn approval_gated_retry_and_applied_approvals() {
    let c = Cluster::start().await;
    let app = &c.app;
    let ws = c.owner.workspace_id;
    let (_, prod) = app.create_project(&c.owner.auth, ws, "shop").await;
    let (_, token) = app.create_token(&c.owner.auth, ws, &["databases:read", "databases:write"], None).await;
    let (_, other_token) = app.create_token(&c.owner.auth, ws, &["databases:read", "databases:write"], None).await;

    // database.create through an approval: applied when approved.
    let held = app.post_empty(&format!("/v1/environments/{prod}/database"), &token).await;
    held.assert(StatusCode::ACCEPTED, "");
    let approval = uuid_at(&held.body, "/id");
    let approved = app.post_empty(&format!("/v1/approvals/{approval}/approve"), &c.owner.auth).await;
    approved.assert(StatusCode::OK, "");
    let db = app.get(&format!("/v1/environments/{prod}/database"), &token).await;
    db.assert(StatusCode::OK, "");
    let id = uuid_at(&db.body, "/id");
    c.pass().await;
    c.converge(&c.db_node).await;
    c.pass().await;
    c.sync_routes().await;
    assert_eq!(c.get_db(id).await["status"], "ready");

    // database.query: approval does not run anything; the retry does.
    let write = json!({ "sql": "CREATE TABLE notes (id int)", "read_only": false });
    let held = c.query(&token, id, write.clone()).await;
    held.assert(StatusCode::ACCEPTED, "");
    assert_eq!(held.body["resource"]["environment_kind"], "production");
    assert_eq!(held.body["resource"]["database_id"], id.to_string());
    let approval = uuid_at(&held.body, "/id");
    let retry = |auth: Auth, body: Value, approval: String| {
        let req = {
            let mut req = common::build(http::Method::POST, &format!("/v1/databases/{id}/query"), &auth, Some(body));
            req.headers_mut().insert("x-approval-id", approval.parse().unwrap());
            req
        };
        app.send(req)
    };
    // Not approved yet.
    retry(token.clone(), write.clone(), approval.to_string()).await.assert(StatusCode::CONFLICT, "approval_invalid");
    app.post_empty(&format!("/v1/approvals/{approval}/approve"), &c.owner.auth).await.assert(StatusCode::OK, "");
    let tables: Vec<Value> = c
        .query(&c.owner.auth, id, json!({ "sql": "SELECT count(*)::int FROM pg_tables WHERE tablename = 'notes'" }))
        .await
        .body["rows"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(tables[0][0], 0, "approving runs nothing");
    // Mismatch: other SQL, other requester, malformed id.
    retry(token.clone(), json!({ "sql": "DROP TABLE x", "read_only": false }), approval.to_string())
        .await
        .assert(StatusCode::CONFLICT, "approval_invalid");
    retry(other_token.clone(), write.clone(), approval.to_string())
        .await
        .assert(StatusCode::CONFLICT, "approval_invalid");
    retry(token.clone(), write.clone(), "not-a-uuid".into()).await.assert(StatusCode::CONFLICT, "approval_invalid");
    // Of a long statement whoever decides reads first how much of it they see.
    let long = format!("DELETE FROM notes WHERE id = 1 /* {} */ OR true", "x".repeat(400));
    let held = c.query(&token, id, json!({ "sql": long, "read_only": false })).await;
    held.assert(StatusCode::ACCEPTED, "");
    let told = held.body["resource"]["detail"].as_str().unwrap();
    assert!(told.starts_with("[the first 240 of 445 characters] DELETE FROM notes"), "{told}");
    // And then all of it, where there is one approval. A list has the beginning only.
    let asked = held.id_at("/id");
    let one = app.get(&format!("/v1/approvals/{asked}"), &c.owner.auth).await;
    assert_eq!((&held.body["resource"]["sql"], &one.body["resource"]["sql"]), (&json!(long), &json!(long)));
    let all = app.get(&format!("/v1/workspaces/{}/approvals", c.owner.workspace_id), &c.owner.auth).await;
    all.assert(StatusCode::OK, "");
    let listed = all.body["data"].as_array().unwrap().iter().find(|a| a["id"] == json!(asked)).unwrap();
    assert_eq!((&listed["resource"]["sql"], &listed["resource"]["detail"]), (&Value::Null, &json!(told)));
    app.post(&format!("/v1/approvals/{asked}/reject"), &c.owner.auth, json!({})).await.assert(StatusCode::OK, "");
    // The matching retry runs once.
    let done = retry(token.clone(), write.clone(), approval.to_string()).await;
    done.assert(StatusCode::OK, "");
    assert_eq!(done.body["command_tag"], "CREATE TABLE");
    retry(token.clone(), write.clone(), approval.to_string()).await.assert(StatusCode::CONFLICT, "approval_invalid");
    let audited = c.audit_actions("database.query").await;
    assert!(audited.iter().any(|e| e["metadata"]["approval_id"] == approval.to_string()));

    // database.session: same; the approval also must match action and target.
    let held =
        app.post(&format!("/v1/databases/{id}/sessions"), &token, json!({ "role": "migration", "ttl_s": 600 })).await;
    held.assert(StatusCode::ACCEPTED, "");
    let session_approval = uuid_at(&held.body, "/id");
    app.post_empty(&format!("/v1/approvals/{session_approval}/approve"), &c.owner.auth)
        .await
        .assert(StatusCode::OK, "");
    // Used for a query: wrong action.
    retry(token.clone(), write.clone(), session_approval.to_string())
        .await
        .assert(StatusCode::CONFLICT, "approval_invalid");
    let mut req = common::build(
        http::Method::POST,
        &format!("/v1/databases/{id}/sessions"),
        &token,
        Some(json!({ "role": "migration", "ttl_s": 600 })),
    );
    req.headers_mut().insert("x-approval-id", session_approval.to_string().parse().unwrap());
    let created = app.send(req).await;
    created.assert(StatusCode::CREATED, "");
    assert!(created.body["username"].as_str().unwrap().starts_with("s_"));
    assert_eq!(created.body["password"].as_str().unwrap().len(), 43);

    // Expired approvals (approved more than 1 h ago) are refused.
    let held = c.query(&token, id, json!({ "sql": "SELECT 2", "read_only": false })).await;
    let old = uuid_at(&held.body, "/id");
    app.post_empty(&format!("/v1/approvals/{old}/approve"), &c.owner.auth).await.assert(StatusCode::OK, "");
    sqlx::query("UPDATE approvals SET decided_at = now() - interval '61 minutes' WHERE id = $1")
        .bind(old)
        .execute(&app.owner_db)
        .await
        .unwrap();
    retry(token.clone(), json!({ "sql": "SELECT 2", "read_only": false }), old.to_string())
        .await
        .assert(StatusCode::CONFLICT, "approval_invalid");

    // Rotation through an approval is applied on approve (and audited with it).
    let before = variable_value(app, prod, "DATABASE_URL").await;
    let held = app.post(&format!("/v1/databases/{id}/credentials/rotate"), &token, json!({ "role": "app" })).await;
    held.assert(StatusCode::ACCEPTED, "");
    assert_eq!(held.body["action"], "database.credentials_rotate");
    let rotation = uuid_at(&held.body, "/id");
    let mut approve =
        common::build(http::Method::POST, &format!("/v1/approvals/{rotation}/approve"), &c.owner.auth, None);
    approve.headers_mut().insert("x-change-reason", "rotate after leak".parse().unwrap());
    app.send(approve).await.assert(StatusCode::OK, "");
    let after = variable_value(app, prod, "DATABASE_URL").await;
    assert_ne!(before, after);
    let rotated = c.audit_actions("database.credentials_rotated").await;
    assert_eq!(rotated[0]["metadata"]["approval_id"], rotation.to_string(), "{:?}", rotated[0]);
    // The node gets the new verifier; the router the new key.
    let desired = c.db_node.desired(0, 0).await.body;
    c.router.update_verifiers(&postgres_instances(&desired)[0]["spec"]).await;
    let (_, password) = url_credentials(&after);
    let (_, rest) = c.router.pg.admin_url.split_once('@').unwrap();
    let host = rest.split('/').next().unwrap();
    let db_ref = db.body["ref"].as_str().unwrap();
    let direct = format!("postgres://{}:{password}@{host}/{}", pg_role(db_ref, "app"), pg_database(db_ref));
    PgConnection::connect(&direct).await.expect("rotated password logs in").close().await.ok();

    // Restore through an approval is applied on approve.
    c.pg_block.lock().unwrap()["backups"] = json!([
        { "name": "base_000000010000000000000003", "started_at": "2026-12-01T00:00:00Z", "finished_at": "2026-12-01T00:05:00Z", "size_bytes": 1000 }
    ]);
    c.converge(&c.db_node).await;
    let held = app
        .post(
            &format!("/v1/databases/{id}/restore/in-place"),
            &token,
            json!({ "target": { "backup": "base_000000010000000000000003" }, "confirm_name": db_ref }),
        )
        .await;
    held.assert(StatusCode::ACCEPTED, "");
    let restore = uuid_at(&held.body, "/id");
    app.post_empty(&format!("/v1/approvals/{restore}/approve"), &c.owner.auth).await.assert(StatusCode::OK, "");
    assert_eq!(c.get_db(id).await["status"], "restoring");
    c.drop_test_databases().await;
}

// ====================================================================== restore and volumes

/// Restore defaults to a new database (YouTube P0 #30): a new preview
/// environment, a new ref and credentials, the source's backups and key;
/// the source keeps serving.
#[tokio::test]
async fn restore_into_a_new_database_leaves_the_source_alone() {
    let c = Cluster::start().await;
    let app = &c.app;
    let auth = &c.owner.auth;
    let (project_id, prod) = app.create_project(auth, c.owner.workspace_id, "shop").await;
    let db = c.ready_db(auth, prod).await;
    let id = uuid_at(&db, "/id");
    let source_instance = uuid_at(&c.admin_db(id).await, "/instance_id");
    c.pg_block.lock().unwrap()["backups"] = json!([
        { "name": "base_A", "started_at": "2026-12-01T00:00:00Z", "finished_at": "2026-12-01T00:05:00Z", "size_bytes": 1000 }
    ]);
    c.converge(&c.db_node).await;

    let path = format!("/v1/databases/{id}/restore");
    let restore = |body: Value| app.post(&path, auth, body);
    restore(json!({ "target": { "backup": "base_Z" } }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "restore_target_out_of_range");
    // Not a bigger tier than the source's.
    restore(json!({ "target": { "backup": "base_A" }, "tier": "paid" }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    restore(json!({ "target": { "backup": "base_A" }, "environment_name": "Not A Name!" }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");

    // No confirmation needed (nothing is lost); an older client's is ignored.
    // Its app's login is what that of the source is: here one of an older release.
    let sql = "UPDATE databases SET app_as_owner = false WHERE id = $1 AND app_as_owner";
    assert_eq!(sqlx::query(sql).bind(id).execute(&app.owner_db).await.unwrap().rows_affected(), 1);
    let r = restore(json!({ "target": { "backup": "base_A" }, "confirm_name": "ignored" })).await;
    r.assert(StatusCode::CREATED, "");
    let fork = r.body.clone();
    let fork_id = uuid_at(&fork, "/id");
    assert_ne!(fork_id, id);
    let owns = sqlx::query_scalar::<_, bool>("SELECT app_as_owner FROM databases WHERE id = $1").bind(fork_id);
    assert!(!owns.fetch_one(&app.owner_db).await.unwrap());
    assert_ne!(fork["ref"], db["ref"]);
    assert_eq!(fork["status"], "restoring", "{fork}");
    assert_eq!(fork["tier"], "free");
    assert_eq!(fork["project_id"], project_id.to_string());
    assert_eq!(fork["restored_from"], json!({ "database_id": id, "ref": db["ref"], "target": { "backup": "base_A" } }));
    let env_id = uuid_at(&fork, "/environment_id");
    assert_ne!(env_id, prod);
    let (name, kind): (String, String) = sqlx::query_as("SELECT name, kind FROM environments WHERE id = $1")
        .bind(env_id)
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(
        (name.as_str(), kind.as_str()),
        (format!("restore-{}", &fork["ref"].as_str().unwrap()[..8]).as_str(), "preview")
    );
    // Its own credentials, in its own environment's variables.
    let url: String =
        sqlx::query_scalar("SELECT count(*)::text FROM variables WHERE environment_id = $1 AND key = 'DATABASE_URL'")
            .bind(env_id)
            .fetch_one(&app.owner_db)
            .await
            .unwrap();
    assert_eq!(url, "1");

    // Its instance restores from the source's prefix with the source's key.
    c.pass().await;
    let desired = c.db_node.desired(0, 0).await.body;
    let pg = postgres_instances(&desired);
    assert_eq!(pg.len(), 2, "{desired}");
    let source = pg.iter().find(|i| i["id"] == source_instance.to_string()).unwrap();
    let new = pg.iter().find(|i| i["id"] != source_instance.to_string()).unwrap();
    assert_eq!(
        new["spec"]["init"],
        json!({ "mode": "restore", "from_prefix": format!("databases/{id}/"), "target": { "backup": "base_A" } })
    );
    assert_eq!(
        new["spec"]["backup"]["storage"]["prefix"],
        format!("databases/{fork_id}/"),
        "it backs up under its own"
    );
    assert_eq!(new["spec"]["backup"]["encryption_key"], source["spec"]["backup"]["encryption_key"]);
    c.report_one(&c.db_node, uuid_at(new, "/id"), "running").await;
    c.pass().await;
    assert_eq!(c.get_db(fork_id).await["status"], "ready");
    // The source never moved.
    let src = c.get_db(id).await;
    assert_eq!(src["status"], "ready");
    assert_eq!(uuid_at(&c.admin_db(id).await, "/instance_id"), source_instance);
    let started = c.audit_actions("database.restore_started").await;
    assert_eq!(started.len(), 1);
    assert_eq!(started[0]["metadata"]["into"]["database_id"], fork_id.to_string());
    assert_eq!(c.audit_actions("database.restored").await.len(), 1);

    // The same environment name again is taken.
    restore(json!({ "target": { "backup": "base_A" }, "environment_name": name }))
        .await
        .assert(StatusCode::CONFLICT, "name_taken");
    c.drop_test_databases().await;
}

/// Backups on the server itself: a database's key id reaches its own backups only. One made from
/// another's backups reads those too, until it has one of its own; its node hears of that at once.
#[tokio::test]
async fn on_the_servers_own_storage_a_key_id_reaches_one_database() {
    let c = Cluster::start_with(|env| {
        let endpoint = env["BACKUP_S3_ENDPOINT"].clone();
        env.retain(|name, _| !name.starts_with("BACKUP_S3_"));
        env.insert("STORAGE_LOCAL_ENDPOINT".to_owned(), endpoint);
        env.insert("STORAGE_ROOT_SECRET".to_owned(), "5a".repeat(32));
        env.insert("OXARIUM_EDITION".to_owned(), "self_host".to_owned());
    })
    .await;
    let app = &c.app;
    let auth = &c.owner.auth;
    let (_, prod) = app.create_project(auth, c.owner.workspace_id, "shop").await;
    let id = uuid_at(&c.ready_db(auth, prod).await, "/id");
    let source = uuid_at(&c.admin_db(id).await, "/instance_id");
    let backup_of = |desired: &Value, instance: Uuid| {
        let all = postgres_instances(desired);
        let found = all.iter().find(|i| i["id"] == instance.to_string());
        found.unwrap_or_else(|| panic!("{instance} not in {desired}"))["spec"]["backup"].clone()
    };
    let root = app.state.config.databases.storage_root.as_ref().unwrap();
    let is_key = |storage: &Value, key_id: String| {
        assert_eq!(storage["access_key_id"], json!(key_id));
        assert_eq!(storage["secret_access_key"], json!(root.secret_for(&key_id)));
    };
    let base = |name: &str| json!([{ "name": name, "started_at": "2026-12-01T00:00:00Z", "finished_at": "2026-12-01T00:05:00Z", "size_bytes": 1000 }]);

    c.pg_block.lock().unwrap()["backups"] = base("base_A");
    let desired = c.converge(&c.db_node).await;
    let backup = backup_of(&desired, source);
    assert_eq!((&backup["retain_full"], &backup["storage"]["prefix"]), (&json!(4), &json!(format!("databases/{id}/"))));
    is_key(&backup["storage"], format!("db-{id}"));

    let made =
        app.post(&format!("/v1/databases/{id}/restore"), auth, json!({ "target": { "backup": "base_A" } })).await;
    made.assert(StatusCode::CREATED, "");
    let fork = uuid_at(&made.body, "/id");
    c.pass().await;
    let desired = c.db_node.desired(0, 0).await.body;
    let instance = postgres_instances(&desired).iter().map(|i| uuid_at(i, "/id")).find(|i| *i != source).unwrap();
    c.pg_block.lock().unwrap()["backups"] = json!([]);
    c.report_one(&c.db_node, instance, "running").await;
    c.pass().await;
    assert_eq!(c.get_db(fork).await["status"], "ready");
    let desired = c.db_node.desired(0, 0).await.body;
    is_key(&backup_of(&desired, instance)["storage"], format!("db-{fork}.from-{id}"));

    c.pg_block.lock().unwrap()["backups"] = base("base_B");
    c.report_one(&c.db_node, instance, "running").await;
    let next = c.db_node.desired(0, 0).await.body;
    assert!(next["generation"].as_i64() > desired["generation"].as_i64(), "its node hears of it");
    is_key(&backup_of(&next, instance)["storage"], format!("db-{fork}"));
    c.report_one(&c.db_node, instance, "running").await;
    assert_eq!(c.db_node.desired(0, 0).await.body["generation"], next["generation"], "once");
    c.drop_test_databases().await;
}

#[tokio::test]
async fn restore_is_make_before_break_and_volumes_are_collected() {
    let c = Cluster::start().await;
    let app = &c.app;
    let (_, prod) = app.create_project(&c.owner.auth, c.owner.workspace_id, "shop").await;
    let db = c.ready_db(&c.owner.auth, prod).await;
    let id = uuid_at(&db, "/id");
    let db_ref = db["ref"].as_str().unwrap().to_owned();
    let auth = &c.owner.auth;

    // The catalogue comes from the agent's report.
    c.pg_block.lock().unwrap()["backups"] = json!([
        { "name": "base_A", "started_at": "2026-12-01T00:00:00Z", "finished_at": "2026-12-01T00:05:00Z", "size_bytes": 1000 },
        { "name": "base_B", "started_at": "2026-12-02T00:00:00Z", "finished_at": "2026-12-02T00:04:00Z", "size_bytes": 2000 },
    ]);
    c.converge(&c.db_node).await;
    let backups = app.get(&format!("/v1/databases/{id}/backups"), auth).await;
    backups.assert(StatusCode::OK, "");
    assert_eq!(backups.body["mode"], "daily");
    assert_eq!(backups.body["data"].as_array().unwrap().len(), 2);
    assert_eq!(backups.body["earliest_restore_at"], "2026-12-01T00:00:00Z");
    assert_eq!(backups.body["latest_restore_at"], "2026-12-02T00:04:00Z");
    assert_eq!(c.get_db(id).await["backup"]["last_backup_at"], "2026-12-02T00:04:00Z");

    let restore_path = format!("/v1/databases/{id}/restore/in-place");
    let restore = |body: Value| app.post(&restore_path, auth, body);
    restore(json!({ "target": { "backup": "base_A" }, "confirm_name": "wrong" }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "confirmation_mismatch");
    restore(json!({ "target": { "backup": "base_Z" }, "confirm_name": db_ref }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "restore_target_out_of_range");
    // Daily databases restore to a backup, not a time.
    restore(json!({ "target": { "time": "2026-12-01T12:00:00Z" }, "confirm_name": db_ref }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "restore_target_out_of_range");
    restore(json!({ "target": { "time": "yesterday" }, "confirm_name": db_ref }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    // The server has got so small that nothing new finds room there. What had its place is restored there all the same.
    let smaller = "UPDATE nodes SET most_memory_bytes = memory_bytes, memory_bytes = 1048576 WHERE id = $1";
    sqlx::query(smaller).bind(c.db_node.node_id).execute(&app.owner_db).await.unwrap();
    let r = restore(json!({ "target": { "backup": "base_A" }, "confirm_name": db_ref })).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["status"], "restoring");
    restore(json!({ "target": { "backup": "base_B" }, "confirm_name": db_ref }))
        .await
        .assert(StatusCode::CONFLICT, "database_busy");
    app.post(&format!("/v1/admin/databases/{id}/move"), auth, json!({}))
        .await
        .assert(StatusCode::CONFLICT, "database_busy");

    // A new instance restores next to the serving one; routes stay on the old one.
    let old_instance = uuid_at(&c.admin_db(id).await, "/instance_id");
    c.pass().await;
    let desired = c.db_node.desired(0, 0).await.body;
    let pg = postgres_instances(&desired);
    assert_eq!(pg.len(), 2, "{desired}");
    let new = pg.iter().find(|i| i["id"] != old_instance.to_string()).unwrap().clone();
    let new_id = uuid_at(&new, "/id");
    assert_eq!(
        new["spec"]["init"],
        json!({ "mode": "restore", "from_prefix": format!("databases/{id}/"), "target": { "backup": "base_A" } })
    );
    assert_ne!(
        new["spec"]["volume"]["id"],
        pg.iter().find(|i| i["id"] == old_instance.to_string()).unwrap()["spec"]["volume"]["id"]
    );
    c.report_one(&c.db_node, new_id, "starting").await;
    c.pass().await;
    let snapshot = c.sync_routes().await;
    assert_eq!(route(&snapshot, &db_ref)["upstream"]["instance_id"], old_instance.to_string());
    assert_eq!(c.get_db(id).await["status"], "restoring");

    // Running: switch, then the old instance goes; its volume is kept 24 h.
    c.report_one(&c.db_node, new_id, "running").await;
    c.pass().await;
    let db_now = c.get_db(id).await;
    assert_eq!(db_now["status"], "ready", "{db_now}");
    let snapshot = c.sync_routes().await;
    assert_eq!(route(&snapshot, &db_ref)["upstream"]["instance_id"], new_id.to_string());
    let desired = c.db_node.desired(0, 0).await.body;
    assert_eq!(postgres_instances(&desired).len(), 1);
    assert!(c.audit_actions("database.restored").await.len() == 1);
    // Same ref, roles and passwords: the console still works.
    c.query(auth, id, json!({ "sql": "SELECT 1" })).await.assert(StatusCode::OK, "");

    // A failed restore keeps the serving instance and reports restore_failed.
    let r = restore(json!({ "target": { "backup": "base_B" }, "confirm_name": db_ref })).await;
    r.assert(StatusCode::OK, "");
    c.pass().await;
    let desired = c.db_node.desired(0, 0).await.body;
    let failing = postgres_instances(&desired).into_iter().find(|i| i["id"] != new_id.to_string()).unwrap();
    c.report_one(&c.db_node, uuid_at(&failing, "/id"), "failed").await;
    c.pass().await;
    let after = c.get_db(id).await;
    assert_eq!(after["status"], "failed");
    assert_eq!(after["status_message"], "restore_failed");
    assert_eq!(uuid_at(&c.admin_db(id).await, "/instance_id"), new_id);
    assert_eq!(postgres_instances(&c.db_node.desired(0, 0).await.body).len(), 1);

    // Released volumes: deleted with volume.delete after 24 h.
    let released: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM volumes WHERE status = 'released' AND delete_after > now() + interval '23 hours'",
    )
    .fetch_one(&app.owner_db)
    .await
    .unwrap();
    assert_eq!(released, 2);
    c.pass().await;
    assert!(
        c.db_node.desired(0, 0).await.body["operations"]
            .as_array()
            .unwrap()
            .iter()
            .all(|o| o["kind"] != "volume.delete")
    );
    sqlx::query("UPDATE volumes SET delete_after = now() - interval '1 minute' WHERE status = 'released'")
        .execute(&app.owner_db)
        .await
        .unwrap();
    c.pass().await;
    let desired = c.db_node.desired(0, 0).await.body;
    let deletes: Vec<Value> =
        desired["operations"].as_array().unwrap().iter().filter(|o| o["kind"] == "volume.delete").cloned().collect();
    assert_eq!(deletes.len(), 2, "{desired}");
    let results: Vec<Value> = deletes
        .iter()
        .enumerate()
        .map(|(i, o)| json!({ "id": o["id"], "state": if i == 0 { "succeeded" } else { "failed" }, "message": "busy" }))
        .collect();
    c.db_node.report(desired["generation"].as_i64().unwrap(), json!([]), Value::Array(results)).await.assert(200, "");
    c.pass().await;
    // Deleted → gone; failed → released again, retried an hour later.
    let states: Vec<(String, bool)> = sqlx::query_as(
        "SELECT status, delete_after > now() + interval '50 minutes' FROM volumes WHERE status <> 'attached'",
    )
    .fetch_all(&app.owner_db)
    .await
    .unwrap();
    assert_eq!(states, [("released".to_owned(), true)]);
    c.drop_test_databases().await;
}

// ====================================================================== move, drain, node down, tier

#[tokio::test]
async fn move_drain_node_down_force_and_tier_change() {
    let c = Cluster::start().await;
    let app = &c.app;
    let auth = &c.owner.auth;
    let ws = c.owner.workspace_id;
    let (p1, prod1) = app.create_project(auth, ws, "one").await;
    let staging1 = app.create_environment(auth, p1, "staging").await;
    let db1 = c.ready_db(auth, prod1).await;
    let db2 = c.ready_db(auth, staging1).await;
    let (id1, id2) = (uuid_at(&db1, "/id"), uuid_at(&db2, "/id"));
    let ref1 = db1["ref"].as_str().unwrap().to_owned();
    let node1 = c.db_node.node_id.unwrap();

    // Operator move to a named node: stop cleanly, restore latest there.
    let second = c.node("db-free", "db-2").await;
    let node2 = second.node_id.unwrap();
    app.post(&format!("/v1/admin/databases/{id1}/move"), auth, json!({ "node_id": node1 }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    let r = app.post(&format!("/v1/admin/databases/{id1}/move"), auth, json!({ "node_id": node2 })).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["status"], "moving");
    assert_eq!(c.get_db(id1).await["status"], "moving");
    let old = uuid_at(&c.admin_db(id1).await, "/instance_id");
    c.pass().await;
    let desired = c.db_node.desired(0, 0).await.body;
    let stopping = postgres_instances(&desired).into_iter().find(|i| i["id"] == old.to_string()).unwrap();
    assert_eq!(stopping["desired_state"], "stopped");
    assert!(postgres_instances(&second.desired(0, 0).await.body).is_empty(), "nothing placed before the stop");
    c.converge(&c.db_node).await; // reports stopped
    c.pass().await;
    let target = postgres_instances(&second.desired(0, 0).await.body);
    assert_eq!(target.len(), 1);
    assert_eq!(target[0]["spec"]["init"]["target"], "latest");
    c.converge(&second).await;
    c.pass().await;
    let moved = c.admin_db(id1).await;
    assert_eq!(moved["status"], "ready", "{moved}");
    assert_eq!(moved["node_id"], node2.to_string());
    assert!(postgres_instances(&c.db_node.desired(0, 0).await.body).iter().all(|i| i["spec"]["ref"] != ref1.as_str()));
    let snapshot = c.sync_routes().await;
    assert_eq!(route(&snapshot, &ref1)["upstream"]["node_id"], node2.to_string());

    // Drain node 2 → db1 back to node 1 (one at a time; only one there).
    // Draining node 1 later moves db2 → node 2.
    app.post_empty(&format!("/v1/admin/nodes/{node1}/drain"), auth).await.ok();
    c.pass().await; // a drain's move is planned work: scheduled first (#35)
    let planned = c.get_db(id2).await;
    assert_eq!(planned["status"], "ready", "{planned}");
    assert_eq!(planned["maintenance"]["kind"], "move");
    assert_eq!(planned["maintenance"]["reason"], "drain");
    c.maintenance_due(id2).await;
    c.pass().await; // starts the move and asks for a clean stop at once
    let draining = c.admin_db(id2).await;
    assert_eq!(draining["status"], "moving", "{draining}");
    c.converge(&c.db_node).await;
    c.pass().await;
    c.converge(&second).await;
    c.pass().await;
    let after = c.admin_db(id2).await;
    assert_eq!(after["status"], "ready", "{after}");
    assert_eq!(after["node_id"], node2.to_string());
    let moved = c.audit_actions("database.moved").await;
    assert!(moved.iter().any(|e| e["metadata"]["reason"] == "drain"));
    // Users never see servers: no node of the move in the workspace's audit.
    for e in moved.iter().chain(c.audit_actions("database.move_started").await.iter()) {
        let meta = &e["metadata"];
        assert!(meta.get("from").is_none() && meta.get("to").is_none() && meta.get("node_id").is_none(), "{e}");
    }
    let text = c.app.get(&format!("/v1/databases/{id2}/annotations"), &c.owner.auth).await.text;
    assert!(!text.contains(&node2.to_string()), "annotations name no node: {text}");

    // Node down: databases on it fail with node_down (not moved automatically).
    let r = sqlx::query("UPDATE nodes SET last_report_at = now() - interval '10 minutes' WHERE id = $1")
        .bind(node2)
        .execute(&app.db)
        .await
        .unwrap();
    assert_eq!(r.rows_affected(), 1);
    health::run_once(&app.state).await.unwrap();
    c.pass().await;
    for id in [id1, id2] {
        let db = c.get_db(id).await;
        assert_eq!(db["status"], "failed", "{db}");
        assert_eq!(db["status_message"], "node_down");
    }
    let snapshot = c.sync_routes().await;
    assert_eq!(route(&snapshot, &ref1)["status"], "failed");
    // A non-forced move needs the source.
    // Force move restores latest elsewhere (node 1 is draining → a new node).
    let third = c.node("db-free", "db-3").await;
    let r = app.post(&format!("/v1/admin/databases/{id1}/move"), auth, json!({ "force": true })).await;
    r.assert(StatusCode::OK, "");
    c.pass().await;
    let placed = postgres_instances(&third.desired(0, 0).await.body);
    assert_eq!(placed.len(), 1, "force move places at once");
    c.converge(&third).await;
    c.pass().await;
    let forced = c.admin_db(id1).await;
    assert_eq!(forced["status"], "ready", "{forced}");
    assert_eq!(forced["node_id"], third.node_id.unwrap().to_string());

    // Node 2 comes back: db2 recovers by itself.
    c.converge(&second).await;
    c.pass().await;
    assert_eq!(c.get_db(id2).await["status"], "ready");

    // Tier change → move to the db-paid pool, with paid settings.
    let paid = c.node("db-paid", "paid-1").await;
    let r = app.patch(&format!("/v1/admin/databases/{id2}"), auth, json!({ "tier": "paid" })).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["tier"], "paid");
    assert_eq!(r.body["status"], "moving");
    c.pass().await;
    c.converge(&second).await;
    c.pass().await;
    let target = postgres_instances(&paid.desired(0, 0).await.body);
    assert_eq!(target.len(), 1);
    assert_eq!(target[0]["spec"]["backup"]["mode"], "pitr");
    // Paid: about one backend per 32 MiB of the memory limit on top of 10, at most 60.
    let mib = target[0]["spec"]["resources"]["memory_bytes"].as_i64().unwrap().max(256 << 20) >> 20;
    assert_eq!(target[0]["spec"]["settings"]["max_connections"], (10 + mib / 32).min(60));
    assert_eq!(target[0]["spec"]["sleep_after_s"], Value::Null);
    c.converge(&paid).await;
    c.pass().await;
    let upgraded = c.admin_db(id2).await;
    assert_eq!(upgraded["status"], "ready");
    assert_eq!(upgraded["node_id"], paid.node_id.unwrap().to_string());
    assert_eq!(upgraded["backup"]["mode"], "pitr");
    c.drop_test_databases().await;
}

/// A tier change never stops a database that has nowhere to
/// go, and on a node that serves the new tier too (a one-node install's `system` node)
/// it is a resize in place, not a move.
#[tokio::test]
async fn tier_change_resizes_in_place_and_never_stops_a_database_with_nowhere_to_go() {
    let c = Cluster::start().await;
    let app = &c.app;
    let auth = &c.owner.auth;
    let (_, prod) = app.create_project(auth, c.owner.workspace_id, "one").await;
    let db = c.ready_db(auth, prod).await;
    let id = uuid_at(&db, "/id");
    let db_ref = db["ref"].as_str().unwrap().to_owned();
    let old = uuid_at(&c.admin_db(id).await, "/instance_id");

    // Only db-free nodes: free → paid has no target. Refused up front; nothing stops.
    let r = app.patch(&format!("/v1/admin/databases/{id}"), auth, json!({ "tier": "paid" })).await;
    r.assert(StatusCode::SERVICE_UNAVAILABLE, "capacity");
    assert!(r.body["detail"].as_str().unwrap().contains("db-paid"), "{}", r.text);
    c.pass().await;
    let kept = c.admin_db(id).await;
    assert_eq!((kept["status"].as_str(), kept["tier"].as_str()), (Some("ready"), Some("free")), "{kept}");
    let desired = postgres_instances(&c.db_node.desired(0, 0).await.body);
    assert!(desired.iter().all(|i| i["desired_state"] != "stopped"), "the source never stops: {desired:?}");
    // An operator's move with no other node: refused up front too.
    app.post(&format!("/v1/admin/databases/{id}/move"), auth, json!({}))
        .await
        .assert(StatusCode::SERVICE_UNAVAILABLE, "capacity");
    assert_eq!(c.admin_db(id).await["status"], "ready");

    // With a db-paid node it is a move. One that fails (here: times out after the
    // source stopped) puts the old sizing back with the old instance: the row says
    // what runs (not `paid` on a Free instance after such a timeout).
    let before = c.admin_db(id).await;
    let paid_node = c.node("db-paid", "paid-1").await;
    let r = app.patch(&format!("/v1/admin/databases/{id}"), auth, json!({ "tier": "paid" })).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["status"], "moving", "{}", r.text);
    c.pass().await;
    c.converge(&c.db_node).await; // the source stops
    sqlx::query("UPDATE databases SET op_started_at = now() - interval '31 minutes' WHERE id = $1")
        .bind(id)
        .execute(&app.db)
        .await
        .unwrap();
    c.pass().await;
    let back = c.admin_db(id).await;
    assert_eq!((back["status"].as_str(), back["tier"].as_str()), (Some("ready"), Some("free")), "{back}");
    assert_eq!(back["memory_bytes"], before["memory_bytes"]);
    assert_eq!(uuid_at(&back, "/instance_id"), old);
    c.converge(&c.db_node).await; // runs again
    c.pass().await;
    assert!(postgres_instances(&paid_node.desired(0, 0).await.body).is_empty(), "the target is gone");

    // A `system` node (it serves every pool); the database moves there.
    let system = c.node("system", "box-1").await;
    let box1 = system.node_id.unwrap();
    app.post(&format!("/v1/admin/databases/{id}/move"), auth, json!({ "node_id": box1 }))
        .await
        .assert(StatusCode::OK, "");
    c.pass().await;
    c.converge(&c.db_node).await;
    c.pass().await;
    c.converge(&system).await;
    c.pass().await;
    let on_box = c.admin_db(id).await;
    assert_eq!(
        (on_box["status"].as_str(), on_box["node_id"].as_str()),
        (Some("ready"), Some(box1.to_string().as_str()))
    );
    let instance = uuid_at(&on_box, "/instance_id");
    assert_ne!(instance, old);
    // The db-free node goes away: the box is the only node, as on a one-node install.
    app.post_empty(&format!("/v1/admin/nodes/{}/drain", c.db_node.node_id.unwrap()), auth).await.ok();

    // free → paid on the box: in place. Same instance, never stopped, paid spec.
    let r = app.patch(&format!("/v1/admin/databases/{id}"), auth, json!({ "tier": "paid" })).await;
    r.assert(StatusCode::OK, "");
    assert_eq!((r.body["tier"].as_str(), r.body["status"].as_str()), (Some("paid"), Some("ready")), "{}", r.text);
    c.pass().await;
    let paid = c.admin_db(id).await;
    assert_eq!(paid["status"], "ready", "{paid}");
    assert_eq!(uuid_at(&paid, "/instance_id"), instance, "no new instance: not a move");
    let spec = postgres_instances(&system.desired(0, 0).await.body);
    assert_eq!(spec.len(), 1, "{spec:?}");
    assert_ne!(spec[0]["desired_state"], "stopped");
    assert_eq!(spec[0]["spec"]["backup"]["mode"], "pitr");
    assert_eq!(spec[0]["spec"]["sleep_after_s"], Value::Null);
    assert_eq!(spec[0]["spec"]["resources"]["memory_bytes"], paid["memory_bytes"]);
    c.converge(&system).await;
    c.pass().await;
    assert_eq!(c.admin_db(id).await["status"], "ready");
    assert_eq!(route(&c.sync_routes().await, &db_ref)["pool"]["size"], 15, "the paid router pool");

    // paid → free: in place as well.
    let r = app.patch(&format!("/v1/admin/databases/{id}"), auth, json!({ "tier": "free" })).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["status"], "ready");
    c.pass().await;
    let free = c.admin_db(id).await;
    assert_eq!((free["tier"].as_str(), free["status"].as_str()), (Some("free"), Some("ready")));
    assert_eq!(uuid_at(&free, "/instance_id"), instance);
    assert_eq!(postgres_instances(&system.desired(0, 0).await.body)[0]["spec"]["backup"]["mode"], "daily");
    // Only the failed move above was a tier move: the in-place changes moved nothing.
    assert!(c.audit_actions("database.moved").await.iter().all(|e| e["metadata"]["reason"] != "tier"));
    let failed = c.audit_actions("database.move_failed").await;
    assert_eq!(failed.iter().filter(|e| e["metadata"]["reason"] == "tier").count(), 1, "{failed:?}");
    c.drop_test_databases().await;
}

// ====================================================================== delete

/// A one-server install has nobody else who watches the backup storage: a
/// database whose changes have not reached it for 15 minutes raises
/// `database_failed` there, whatever its tier (insights.md). One failed upload
/// does not, and a free database of a larger fleet does not either.
#[tokio::test]
async fn a_backup_storage_that_takes_nothing_alerts_on_a_one_server_install() {
    let c = Cluster::start().await;
    let auth = &c.owner.auth;
    let (_, prod) = c.app.create_project(auth, c.owner.workspace_id, "shop").await;
    let db = c.ready_db(auth, prod).await;
    let (id, db_ref) = (uuid_at(&db, "/id"), db["ref"].as_str().unwrap().to_owned());
    let archived = |minutes: i64, failing: bool| {
        let at = (time::OffsetDateTime::now_utc() - time::Duration::minutes(minutes)).replace_nanosecond(0).unwrap();
        let mut block = c.pg_block.lock().unwrap();
        block["last_archived_wal_at"] = json!(at.format(&time::format_description::well_known::Rfc3339).unwrap());
        block["archive_failing"] = json!(failing);
    };
    let firing = || async {
        c.converge(&c.db_node).await;
        oxarium_backend::alerts::pass(&c.app.state).await.unwrap();
        let sql = "SELECT summary FROM alerts WHERE rule = 'database_failed' AND status = 'firing' AND target_id = $1";
        sqlx::query_scalar::<_, String>(sql).bind(id.to_string()).fetch_all(&c.app.db).await.unwrap()
    };

    archived(20, true);
    assert!(firing().await.is_empty(), "a free database on a node of a fleet");
    sqlx::query("UPDATE nodes SET pool = 'system' WHERE id = $1")
        .bind(c.db_node.node_id.unwrap())
        .execute(&c.app.owner_db)
        .await
        .unwrap();
    archived(5, true);
    assert!(firing().await.is_empty(), "one failed upload");
    archived(20, false);
    assert!(firing().await.is_empty(), "nothing to archive");
    archived(20, true);
    assert_eq!(firing().await, [format!("Database {db_ref} cannot write its changes to the backup storage")]);
    archived(0, false);
    assert!(firing().await.is_empty(), "resolved with the next upload");

    // The server's own storage has no room for the next base backup: said at once, with the last good one.
    let base = json!({ "name": "base_A", "started_at": "2026-12-24T03:05:00Z", "finished_at": "2026-12-24T03:10:42Z", "size_bytes": 1000 });
    c.pg_block.lock().unwrap()["backup_no_room"] = json!(true);
    let no_room = format!("The server's disk has no room for a backup of database {db_ref}; ");
    assert_eq!(firing().await, [format!("{no_room}it has none yet")]);
    assert_eq!(c.get_db(id).await["backup"]["healthy"], false);
    archived(0, false);
    c.pg_block.lock().unwrap()["backup_no_room"] = json!(false);
    assert!(firing().await.is_empty(), "resolved with the next backup");
    c.pg_block.lock().unwrap()["backup_no_room"] = json!(true);
    c.pg_block.lock().unwrap()["backups"] = json!([base]);
    assert_eq!(firing().await, [format!("{no_room}the last good one is from 2026-12-24 03:10 UTC")]);
    c.drop_test_databases().await;
}

/// A database that sleeps with nothing new in it leaves its nights out, and its agent says up to
/// when the last backup holds everything. Woken after days, it has missed none (insights.md).
#[tokio::test]
async fn a_database_that_slept_for_days_has_missed_no_backup() {
    let c = Cluster::start().await;
    let (_, prod) = c.app.create_project(&c.owner.auth, c.owner.workspace_id, "quiet").await;
    let db = c.ready_db(&c.owner.auth, prod).await;
    let id = uuid_at(&db, "/id");
    let instance: Uuid = sqlx::query_scalar(
        "UPDATE databases SET created_at = now() - interval '9 days' WHERE id = $1 RETURNING instance_id",
    )
    .bind(id)
    .fetch_one(&c.app.owner_db)
    .await
    .unwrap();
    let at = |hours: i64| {
        let at = time::OffsetDateTime::now_utc() - time::Duration::hours(hours);
        at.format(&time::format_description::well_known::Rfc3339).unwrap()
    };
    // The last backup and the agent's word, both so many hours ago.
    let reports = |backup: Option<i64>, unchanged: Option<i64>| {
        let backup = backup
            .map(at)
            .map(|at| json!({ "name": "base_A", "started_at": at, "finished_at": at, "size_bytes": 1000 }));
        let mut block = json!({ "size_bytes": 8_000_000, "connections": 1, "backups": Vec::from_iter(backup) });
        if let Some(hours) = unchanged {
            block["backup_unchanged_at"] = json!(at(hours));
        }
        *c.pg_block.lock().unwrap() = block;
    };
    let awake = async || {
        c.converge(&c.db_node).await;
        database_alerts(&c.app.state).await
    };
    let missed = [format!("Database {} has no backup newer than 26 hours", db["ref"].as_str().unwrap())];

    reports(Some(120), Some(20));
    c.report_one(&c.db_node, instance, "sleeping").await;
    assert!(database_alerts(&c.app.state).await.is_empty(), "asleep");
    assert!(awake().await.is_empty(), "woken: the backup of five days ago held everything until last night");
    assert_eq!(c.get_db(id).await["backup"]["healthy"], true);
    reports(Some(120), None);
    assert_eq!(awake().await, missed, "an agent that does not say so");
    assert_eq!(c.get_db(id).await["backup"]["healthy"], false);
    reports(Some(120), Some(27));
    assert_eq!(awake().await, missed, "awake since, and the next night brought none");
    reports(Some(1), Some(27));
    assert!(awake().await.is_empty(), "a backup after it");
    reports(None, Some(20));
    assert_eq!(awake().await, missed, "of a backup that is no longer there it says nothing");
    assert_eq!(c.get_db(id).await["backup"]["healthy"], false);
    c.drop_test_databases().await;
}

/// The kernel's OOM killer hit Postgres (PlanetScale notes, action 31): the
/// agent reports its cgroup's `oom_kill` count; a rise is an audit event
/// with what ran then (ids and durations, never query text).
#[tokio::test]
async fn postgres_oom_kills_become_events() {
    let c = Cluster::start().await;
    let auth = &c.owner.auth;
    let (project_id, prod) = c.app.create_project(auth, c.owner.workspace_id, "shop").await;
    let db = c.ready_db(auth, prod).await;
    // An agent that reports no counter, or zero, raises nothing.
    c.pg_block.lock().unwrap()["oom_kills"] = json!(0);
    c.converge(&c.db_node).await;
    assert!(c.audit_actions("database.oom_killed").await.is_empty());

    {
        let mut block = c.pg_block.lock().unwrap();
        block["oom_kills"] = json!(2);
        block["last_oom"] = json!({
            "at": "2026-12-13T05:00:00Z",
            "activity": [{ "queryid": -4_611_686_018_427_387_904_i64, "duration_ms": 61_000, "usename": "app" },
                         { "queryid": null, "duration_ms": 12, "usename": "migration", "query": "never stored" }]
        });
    }
    c.converge(&c.db_node).await;
    let events = c.audit_actions("database.oom_killed").await;
    assert_eq!(events.len(), 1, "{events:?}");
    let event = &events[0];
    assert_eq!(event["actor"]["type"], "system", "{event}");
    assert_eq!(event["resource"]["id"], db["id"]);
    assert_eq!(event["project_id"], project_id.to_string());
    let meta = &event["metadata"];
    assert!(meta.get("node_id").is_none(), "no node in the workspace's audit: {meta}");
    assert_eq!((meta["kills"].as_i64(), meta["total"].as_i64()), (Some(2), Some(2)), "{meta}");
    assert_eq!(meta["at"], "2026-12-13T05:00:00Z");
    assert_eq!(
        meta["activity"],
        json!([{ "queryid": -4_611_686_018_427_387_904_i64, "duration_ms": 61_000, "usename": "app" },
               { "queryid": null, "duration_ms": 12, "usename": "migration" }])
    );
    assert!(!event.to_string().contains("never stored"));

    // The same count again is no event; one more kill is one more event.
    c.converge(&c.db_node).await;
    assert_eq!(c.audit_actions("database.oom_killed").await.len(), 1);
    c.pg_block.lock().unwrap()["oom_kills"] = json!(3);
    c.converge(&c.db_node).await;
    let events = c.audit_actions("database.oom_killed").await;
    assert_eq!(events.len(), 2);
    assert!(events.iter().any(|e| e["metadata"]["kills"] == 1 && e["metadata"]["total"] == 3), "{events:?}");

    // More activity than the control plane takes is refused.
    let entry = json!({ "queryid": 1, "duration_ms": 1, "usename": "app" });
    c.pg_block.lock().unwrap()["last_oom"]["activity"] = json!(vec![entry; 11]);
    let desired = c.db_node.desired(0, 0).await.body;
    let mut reports = Vec::new();
    for inst in desired["instances"].as_array().unwrap() {
        reports.push(c.instance_report(inst, None).await);
    }
    c.db_node
        .report(desired["generation"].as_i64().unwrap(), Value::Array(reports), json!([]))
        .await
        .assert(422, "validation_failed");
}

/// Deleting old backups failed (YouTube P0 #33): the agent reports it, the
/// database's backup info shows it, and two failures in a row are one
/// audit event per run of failures.
#[tokio::test]
async fn backup_retention_failures_are_reported_and_audited() {
    let c = Cluster::start().await;
    let auth = &c.owner.auth;
    let (_, prod) = c.app.create_project(auth, c.owner.workspace_id, "shop").await;
    let db = c.ready_db(auth, prod).await;
    let path = format!("/v1/databases/{}", db["id"].as_str().unwrap());
    let backup = |r: &Value| r["backup"].clone();
    let set = |failures: i64, error: Option<&str>| {
        let mut block = c.pg_block.lock().unwrap();
        block["retention_failures"] = json!(failures);
        block["retention_failed_at"] = if failures > 0 { json!("2026-12-13T05:00:00Z") } else { Value::Null };
        block["retention_error"] = json!(error);
    };

    // An older agent reports nothing: no failure, nothing counted yet.
    c.converge(&c.db_node).await;
    let b = backup(&c.app.get(&path, auth).await.body);
    assert_eq!(
        (&b["retention_failed_at"], &b["retention_error"], &b["storage_bytes"]),
        (&Value::Null, &Value::Null, &Value::Null),
        "{b}"
    );

    // One failure is shown but not yet alarming.
    set(1, Some("delete: AccessDenied"));
    c.converge(&c.db_node).await;
    let b = backup(&c.app.get(&path, auth).await.body);
    assert_eq!(b["retention_failed_at"], "2026-12-13T05:00:00Z", "{b}");
    assert_eq!(b["retention_error"], "delete: AccessDenied");
    assert!(c.audit_actions("database.backup_retention_failing").await.is_empty());

    // The second in a row: unhealthy and one event; a third adds none.
    set(2, Some("delete: AccessDenied"));
    c.converge(&c.db_node).await;
    assert_eq!(backup(&c.app.get(&path, auth).await.body)["healthy"], false);
    set(3, Some("delete: AccessDenied"));
    c.converge(&c.db_node).await;
    let events = c.audit_actions("database.backup_retention_failing").await;
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["metadata"]["failures"], 2);
    assert_eq!(events[0]["metadata"]["error"], "delete: AccessDenied");

    // A success clears it; the next run of failures is a new event.
    set(0, None);
    c.converge(&c.db_node).await;
    let b = backup(&c.app.get(&path, auth).await.body);
    assert_eq!((&b["retention_failed_at"], &b["retention_error"]), (&Value::Null, &Value::Null), "{b}");
    set(2, Some("timeout"));
    c.converge(&c.db_node).await;
    assert_eq!(c.audit_actions("database.backup_retention_failing").await.len(), 2);

    // An error longer than 200 characters is refused.
    c.pg_block.lock().unwrap()["retention_error"] = json!("x".repeat(201));
    let desired = c.db_node.desired(0, 0).await.body;
    let mut reports = Vec::new();
    for inst in desired["instances"].as_array().unwrap() {
        reports.push(c.instance_report(inst, None).await);
    }
    c.db_node
        .report(desired["generation"].as_i64().unwrap(), Value::Array(reports), json!([]))
        .await
        .assert(422, "validation_failed");
}

/// A crash loop (YouTube P0 #39): the agent reports it; the database shows
/// `failed` / `crash_loop` with the agent's next start, one audit event per
/// loop (with the activity before an OOM kill), and it is not moved.
#[tokio::test]
async fn crash_loops_show_and_are_audited_once() {
    let c = Cluster::start().await;
    let auth = &c.owner.auth;
    let (_, prod) = c.app.create_project(auth, c.owner.workspace_id, "shop").await;
    let db = c.ready_db(auth, prod).await;
    let id = uuid_at(&db, "/id");
    let instance = uuid_at(&c.admin_db(id).await, "/instance_id");
    let exits = json!([
        { "at": "2026-12-13T05:00:00Z", "reason": "oom_killed" },
        { "at": "2026-12-13T05:01:00Z", "reason": "signal" },
        { "at": "2026-12-13T05:02:00Z", "reason": "signal" },
        { "at": "2026-12-13T05:03:00Z", "reason": "error" },
    ]);
    {
        let mut block = c.pg_block.lock().unwrap();
        block["crash_loop"] = json!(true);
        block["recent_exits"] = exits.clone();
        block["restart_at"] = json!("2026-12-13T05:03:08Z");
        block["oom_kills"] = json!(1);
        block["last_oom"] = json!({ "at": "2026-12-13T05:00:00Z",
            "activity": [{ "queryid": 42, "duration_ms": 9000, "usename": "app" }] });
    }
    c.converge(&c.db_node).await;
    let shown = c.get_db(id).await;
    assert_eq!((&shown["status"], &shown["status_message"]), (&json!("failed"), &json!("crash_loop")), "{shown}");
    assert_eq!(shown["restart_at"], "2026-12-13T05:03:08Z");
    let events = c.audit_actions("database.crash_loop").await;
    assert_eq!(events.len(), 1, "{events:?}");
    let meta = &events[0]["metadata"];
    assert_eq!(meta["exits"], exits);
    assert_eq!(meta["activity"], json!([{ "queryid": 42, "duration_ms": 9000, "usename": "app" }]));
    assert_eq!(meta["instance_id"], instance.to_string());

    // Still looping: no second event, and nothing moves it.
    c.pg_block.lock().unwrap()["restart_at"] = json!("2026-12-13T05:03:24Z");
    c.converge(&c.db_node).await;
    c.pass().await;
    assert_eq!(c.audit_actions("database.crash_loop").await.len(), 1);
    assert_eq!(uuid_at(&c.admin_db(id).await, "/instance_id"), instance);

    // Calm again: ready, no restart time.
    {
        let mut block = c.pg_block.lock().unwrap();
        block["crash_loop"] = json!(false);
        block["restart_at"] = Value::Null;
    }
    c.converge(&c.db_node).await;
    let shown = c.get_db(id).await;
    assert_eq!(
        (&shown["status"], &shown["status_message"], &shown["restart_at"]),
        (&json!("ready"), &Value::Null, &Value::Null),
        "{shown}"
    );

    // Unknown exit reasons are refused.
    c.pg_block.lock().unwrap()["recent_exits"] = json!([{ "at": "2026-12-13T05:00:00Z", "reason": "boom" }]);
    let desired = c.db_node.desired(0, 0).await.body;
    let mut reports = Vec::new();
    for inst in desired["instances"].as_array().unwrap() {
        reports.push(c.instance_report(inst, None).await);
    }
    c.db_node
        .report(desired["generation"].as_i64().unwrap(), Value::Array(reports), json!([]))
        .await
        .assert(422, "validation_failed");
}

/// A self-hosted server's databases (database.md "Self-hosted servers", *Connections and
/// settings*): an agent from 0.4.0 on gets the server's settings, and the route's pool grows only
/// once the running Postgres has the connections for it; an older agent keeps the tier's.
#[tokio::test]
async fn self_hosted_databases_get_more_connections_once_postgres_runs_with_them() {
    let c = Cluster::start_with(|env| {
        env.insert("OXARIUM_EDITION".to_owned(), "self_host".to_owned());
    })
    .await;
    assert!(!c.app.state.config.cloud());
    let auth = &c.owner.auth;
    let (_, prod) = c.app.create_project(auth, c.owner.workspace_id, "shop").await;
    let db = c.ready_db(auth, prod).await;
    let db_ref = db["ref"].as_str().unwrap().to_owned();
    let postgres = |desired: &Value| -> Value {
        desired["instances"].as_array().unwrap().iter().find(|i| i["kind"] == "postgres").unwrap().clone()
    };
    let pool = |snapshot: &Value| {
        let r = route(snapshot, &db_ref);
        (r["pool"]["size"].as_i64(), r["pool"]["platform"].as_i64())
    };
    // Reports what the node was asked to run, as an agent of `version`.
    let has = std::sync::Mutex::new(Value::Null);
    let report_as = |version: &'static str| {
        let (c, has) = (&c, &has);
        async move {
            let desired = c.db_node.desired(0, 0).await.body;
            let mut reports = Vec::new();
            for inst in desired["instances"].as_array().unwrap() {
                reports.push(c.instance_report(inst, None).await);
            }
            let mut body =
                SimAgent::report_body(desired["generation"].as_i64().unwrap(), Value::Array(reports), json!([]));
            body["agent_version"] = json!(version);
            body["capacity"] = has.lock().unwrap().clone();
            c.db_node.call("POST", "/agent/v1/report", Some(&body)).await.assert(200, "");
        }
    };

    // An agent below 0.4.0: the tier's settings, the tier's pool.
    c.pg_block.lock().unwrap()["max_connections"] = json!(17);
    report_as("0.3.0-sim").await;
    let spec = postgres(&c.db_node.desired(0, 0).await.body)["spec"].clone();
    assert_eq!(spec["settings"]["max_connections"], 17, "{spec}");
    assert!(spec["resources"].get("memory_max_bytes").is_none(), "{spec}");
    assert_eq!(pool(&c.sync_routes().await), (Some(5), Some(4)));

    // 0.4.0: the server's settings are sent (107: room for the Data API), but the running Postgres still has 17.
    report_as("0.4.0").await;
    let spec = postgres(&c.db_node.desired(0, 0).await.body)["spec"].clone();
    let settings = &spec["settings"];
    assert_eq!(
        (&settings["max_connections"], &settings["work_mem"], &settings["max_wal_size"]),
        (&json!(107), &json!("4MB"), &json!("1GB")),
        "{spec}"
    );
    assert_eq!(settings["autovacuum_max_workers"], 3);
    assert!(settings.get("autovacuum_naptime").is_none() && settings.get("effective_cache_size").is_none());
    assert_eq!(spec["resources"]["cpu_max_millis"], 0, "the restart that brings them");
    assert_eq!(pool(&c.sync_routes().await), (Some(5), Some(4)), "not restarted yet");

    // Restarted with them: 10 and 5 for each of the node's 4 CPUs, the platform 6.
    c.pg_block.lock().unwrap()["max_connections"] = json!(75);
    report_as("0.4.0").await;
    assert_eq!(pool(&c.sync_routes().await), (Some(30), Some(6)));

    // Started again with 8 CPUs and 16 GiB, the server has more for the same database: a larger pool, and half of the
    // memory as the limit of its container. It is neither moved nor given another size.
    let database = postgres(&c.db_node.desired(0, 0).await.body);
    assert_eq!(database["spec"]["resources"]["memory_max_bytes"], 4_i64 << 30, "{database}");
    *has.lock().unwrap() = json!({ "cpu_millis": 8000, "memory_bytes": 16_i64 << 30, "disk_bytes": 100_i64 << 30 });
    report_as("0.4.0").await;
    assert_eq!(pool(&c.sync_routes().await), (Some(50), Some(6)));
    let mut expected = database.clone();
    expected["spec"]["resources"]["memory_max_bytes"] = json!(8_i64 << 30);
    assert_eq!(postgres(&c.db_node.desired(0, 0).await.body), expected);
}

/// 75 % of the disk quota (YouTube P0 #45): `disk_high` while ready, one
/// audit event per crossing.
#[tokio::test]
async fn disk_warning_at_three_quarters_of_the_quota() {
    let c = Cluster::start().await;
    let auth = &c.owner.auth;
    let (_, prod) = c.app.create_project(auth, c.owner.workspace_id, "shop").await;
    let db = c.ready_db(auth, prod).await;
    let id = uuid_at(&db, "/id");
    let set = |on: bool| c.pg_block.lock().unwrap()["disk_high"] = json!(on);
    set(true);
    c.converge(&c.db_node).await;
    let shown = c.get_db(id).await;
    assert_eq!((&shown["status"], &shown["status_message"]), (&json!("ready"), &json!("disk_high")), "{shown}");
    c.converge(&c.db_node).await;
    assert_eq!(c.audit_actions("database.disk_high").await.len(), 1, "once per crossing");
    // Over quota says more.
    c.pg_block.lock().unwrap()["over_quota"] = json!(true);
    c.converge(&c.db_node).await;
    assert_eq!(c.get_db(id).await["status_message"], "over_quota");
    c.pg_block.lock().unwrap()["over_quota"] = json!(false);
    set(false);
    c.converge(&c.db_node).await;
    assert_eq!(c.get_db(id).await["status_message"], Value::Null);
    set(true);
    c.converge(&c.db_node).await;
    assert_eq!(c.audit_actions("database.disk_high").await.len(), 2);
}

#[tokio::test]
async fn delete_releases_the_volume_and_prunes_backups_after_retention() {
    let c = Cluster::start().await;
    let app = &c.app;
    let auth = &c.owner.auth;
    let (project_id, prod) = app.create_project(auth, c.owner.workspace_id, "shop").await;
    let db = c.ready_db(auth, prod).await;
    let id = uuid_at(&db, "/id");
    let db_ref = db["ref"].as_str().unwrap().to_owned();
    c.s3.put(&format!("databases/{id}/basebackups_005/base_A/part_001.tar.br"));
    c.s3.put(&format!("databases/{id}/wal_005/000000010000000000000001.br"));
    c.s3.put("databases/someone-else/keep.br");

    // Live databases block deleting their owner.
    app.delete_json(&format!("/v1/projects/{project_id}"), auth, json!({ "confirm_name": "shop" }))
        .await
        .assert(StatusCode::CONFLICT, "");

    app.delete_json(&format!("/v1/databases/{id}"), auth, json!({ "confirm_name": db_ref }))
        .await
        .assert(StatusCode::NO_CONTENT, "");
    app.get(&format!("/v1/databases/{id}"), auth).await.assert(StatusCode::NOT_FOUND, "");
    app.get(&format!("/v1/environments/{prod}/database"), auth).await.assert(StatusCode::NOT_FOUND, "");
    let vars = app.get(&format!("/v1/environments/{prod}/variables"), auth).await;
    assert!(vars.body["data"].as_array().unwrap().iter().all(|v| v["managed"] != true), "{}", vars.text);
    assert!(postgres_instances(&c.db_node.desired(0, 0).await.body).is_empty());
    let snapshot = c.sync_routes().await;
    assert!(route(&snapshot, &db_ref).is_null());
    // A new database may be created in the environment right away.
    let again = c.create_db(auth, prod).await;
    assert_ne!(again["ref"], db_ref.as_str());

    // Backups are kept for the retention period, then pruned with the rows.
    oxarium_backend::db::maintenance(&app.state).await;
    assert_eq!(c.s3.keys().len(), 3);
    sqlx::query("UPDATE databases SET purge_after = now() - interval '1 minute' WHERE id = $1")
        .bind(id)
        .execute(&app.owner_db)
        .await
        .unwrap();
    oxarium_backend::db::maintenance(&app.state).await;
    assert_eq!(c.s3.keys(), ["databases/someone-else/keep.br"]);
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM databases WHERE id = $1")
        .bind(id)
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(left, 0);
    let purged = c.admin_audit("database.purged").await;
    assert_eq!(purged[0]["metadata"]["objects_deleted"], 2, "{:?}", purged[0]);
    assert!(c.s3.requests.lock().unwrap().iter().any(|r| r.starts_with("POST")));
    c.drop_test_databases().await;
}

// ====================================================================== sessions and routes

#[tokio::test]
async fn temporary_logins_follow_routes_and_long_poll_wakes_fast() {
    let c = Cluster::start().await;
    let app = &c.app;
    let auth = &c.owner.auth;
    let (_, prod) = app.create_project(auth, c.owner.workspace_id, "shop").await;
    let db = c.ready_db(auth, prod).await;
    let id = uuid_at(&db, "/id");
    let db_ref = db["ref"].as_str().unwrap().to_owned();

    app.post(&format!("/v1/databases/{id}/sessions"), auth, json!({ "role": "readonly", "ttl_s": 59 }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    app.post(&format!("/v1/databases/{id}/sessions"), auth, json!({ "role": "owner" }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");

    // A long-poll at the current generation wakes when a login is created.
    let current = c.sim.routes(0, 0).await.body["generation"].as_i64().unwrap();
    let idle = c.sim.routes(current, 1).await;
    assert_eq!(idle.status, 204, "{}", idle.text);
    let ((polled, woke_at), (created, committed_at)) = tokio::join!(
        async {
            let r = c.sim.routes(current, 30).await;
            (r, Instant::now())
        },
        async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let r = app
                .post(&format!("/v1/databases/{id}/sessions"), auth, json!({ "role": "readonly", "ttl_s": 600 }))
                .await;
            (r, Instant::now())
        }
    );
    created.assert(StatusCode::CREATED, "");
    polled.assert(200, "");
    let latency = woke_at.saturating_duration_since(committed_at);
    assert!(latency < Duration::from_secs(1), "woke {latency:?} after the commit");
    assert!(polled.body["generation"].as_i64().unwrap() > current);
    let login = created.body["username"].as_str().unwrap().split('.').next().unwrap().to_owned();
    assert!(login.starts_with("s_") && login.len() == 10, "{login}");
    let logins = route(&polled.body, &db_ref)["logins"].clone();
    let entry = logins.as_array().unwrap().iter().find(|l| l["user"] == login.as_str()).unwrap().clone();
    assert_eq!(entry["role"], "readonly");
    assert_eq!(entry["mode"], "session");
    assert_eq!(entry["scram"]["iterations"], 4096);
    assert!(entry["expires_at"].is_string());
    let sessions = app.get(&format!("/v1/databases/{id}/sessions"), auth).await;
    assert_eq!(sessions.body["data"].as_array().unwrap().len(), 1);
    assert!(sessions.body["data"][0].get("password").is_none());

    // Revoke removes it from the routes.
    let session_id = uuid_at(&created.body, "/id");
    app.delete(&format!("/v1/databases/{id}/sessions/{session_id}"), auth).await.assert(StatusCode::NO_CONTENT, "");
    app.delete(&format!("/v1/databases/{id}/sessions/{session_id}"), auth).await.assert(StatusCode::NOT_FOUND, "");
    let snapshot = c.sync_routes().await;
    assert_eq!(temporary(&snapshot, &db_ref).len(), 0);

    // Expiry: the maintenance job drops it and bumps the generation.
    let created = app.post(&format!("/v1/databases/{id}/sessions"), auth, json!({ "role": "app", "ttl_s": 60 })).await;
    created.assert(StatusCode::CREATED, "");
    let before = c.sync_routes().await;
    let app_login = temporary(&before, &db_ref);
    assert_eq!(app_login.len(), 1);
    assert_eq!(app_login[0]["mode"], "session");
    assert_eq!(app_login[0]["role"], "app");
    sqlx::query("UPDATE database_sessions SET expires_at = now() - interval '1 second'")
        .execute(&app.owner_db)
        .await
        .unwrap();
    oxarium_backend::db::maintenance(&app.state).await;
    let after = c.sync_routes().await;
    assert!(after["generation"].as_i64().unwrap() > before["generation"].as_i64().unwrap());
    assert_eq!(temporary(&after, &db_ref).len(), 0);
    // The roles' own logins stay (app in transaction mode).
    let own = route(&after, &db_ref)["logins"].as_array().unwrap().clone();
    assert_eq!(own.iter().find(|l| l["user"] == "app").unwrap()["mode"], "transaction");
    assert!(app.get(&format!("/v1/databases/{id}/sessions"), auth).await.body["data"].as_array().unwrap().is_empty());

    // Rotation reaches the routes as a new ClientKey.
    let key_before = route(&after, &db_ref)["roles"]["migration"]["client_key"].clone();
    app.post(&format!("/v1/databases/{id}/credentials/rotate"), auth, json!({ "role": "migration" }))
        .await
        .assert(StatusCode::NO_CONTENT, "");
    let rotated = c.sync_routes().await;
    assert_ne!(route(&rotated, &db_ref)["roles"]["migration"]["client_key"], key_before);
    // The routes never carry passwords or verifiers' secrets beyond the keys.
    assert!(!rotated.to_string().contains("password"));
    c.drop_test_databases().await;
}

/// A role's own login in a routes snapshot.
fn own_login(snapshot: &Value, db_ref: &str, user: &str) -> Value {
    route(snapshot, db_ref)["logins"].as_array().unwrap().iter().find(|l| l["user"] == user).unwrap().clone()
}

/// database.md "A rotation does not interrupt the app": the old keys stay in the routes next to
/// the new ones (same salt), one rotation at a time, `immediately` ends both older ones, and
/// maintenance ends the old keys once nothing runs with them.
#[tokio::test]
async fn a_rotation_keeps_the_old_keys_until_nothing_runs_with_them() {
    let c = Cluster::start().await;
    let app = &c.app;
    let auth = &c.owner.auth;
    let (_, prod) = app.create_project(auth, c.owner.workspace_id, "shop").await;
    let db = c.ready_db(auth, prod).await;
    let id = uuid_at(&db, "/id");
    let db_ref = db["ref"].as_str().unwrap().to_owned();
    let rotate = format!("/v1/databases/{id}/credentials/rotate");
    let before = c.sync_routes().await;
    let old_role = route(&before, &db_ref)["roles"]["app"].clone();
    let old_login = own_login(&before, &db_ref, "app");
    assert!(old_role.get("previous").is_none() && old_login["scram"].get("previous").is_none());
    let view = app.get(&format!("/v1/databases/{id}"), auth).await;
    assert_eq!(view.body["connection"]["previous_until"], json!({}), "{}", view.text);

    app.post(&rotate, auth, json!({ "role": "app" })).await.assert(StatusCode::NO_CONTENT, "");
    let during = c.sync_routes().await;
    let role = route(&during, &db_ref)["roles"]["app"].clone();
    assert_ne!(role["client_key"], old_role["client_key"]);
    assert_eq!(role["previous"]["client_key"], old_role["client_key"]);
    assert_eq!(role["previous"]["server_key"], old_role["server_key"]);
    let login = own_login(&during, &db_ref, "app");
    // One SCRAM exchange checks both: the same salt and iterations.
    assert_eq!(login["scram"]["salt"], old_login["scram"]["salt"]);
    assert_eq!(login["scram"]["iterations"], old_login["scram"]["iterations"]);
    assert_ne!(login["scram"]["stored_key"], old_login["scram"]["stored_key"]);
    assert_eq!(login["scram"]["previous"]["stored_key"], old_login["scram"]["stored_key"]);
    assert_eq!(login["scram"]["previous"]["server_key"], old_login["scram"]["server_key"]);
    let until = login["scram"]["previous"]["until"].as_str().unwrap();
    let until = time::OffsetDateTime::parse(until, &time::format_description::well_known::Rfc3339).unwrap();
    let left = until - time::OffsetDateTime::now_utc();
    assert!(left > time::Duration::hours(23) && left <= time::Duration::hours(24), "{left}");
    let view = app.get(&format!("/v1/databases/{id}"), auth).await;
    let previous = view.body["connection"]["previous_until"].as_object().unwrap().clone();
    assert_eq!(previous.keys().collect::<Vec<_>>(), ["app"], "{}", view.text);
    // Postgres gets only the new verifier.
    let desired = c.db_node.desired(0, 0).await.body;
    let spec = postgres_instances(&desired)[0]["spec"].to_string();
    assert!(!spec.contains(old_login["scram"]["stored_key"].as_str().unwrap()), "{spec}");

    // One rotation of a login at a time; another login is not held up.
    app.post(&rotate, auth, json!({ "role": "app" })).await.assert(StatusCode::CONFLICT, "rotation_in_progress");
    app.post(&rotate, auth, json!({ "role": "migration" })).await.assert(StatusCode::NO_CONTENT, "");
    // With `immediately` it goes through and both older keys end.
    app.post(&rotate, auth, json!({ "role": "app", "immediately": true })).await.assert(StatusCode::NO_CONTENT, "");
    let leaked = c.sync_routes().await;
    let role = route(&leaked, &db_ref)["roles"]["app"].clone();
    assert!(role.get("previous").is_none(), "{role}");
    assert!(own_login(&leaked, &db_ref, "app")["scram"].get("previous").is_none());
    assert_ne!(role["client_key"], old_role["client_key"]);
    assert_ne!(role["client_key"], route(&during, &db_ref)["roles"]["app"]["client_key"]);
    assert!(route(&leaked, &db_ref)["roles"]["migration"]["previous"].is_object());
    let rotated = c.audit_actions("database.credentials_rotated").await;
    assert_eq!(rotated[0]["metadata"]["immediately"], true, "{:?}", rotated[0]);

    // Nothing runs with the old migration password here (no app instances): maintenance ends it.
    oxarium_backend::service::databases::end_previous_passwords(&app.state).await;
    let ended = c.sync_routes().await;
    assert!(ended["generation"].as_i64().unwrap() > leaked["generation"].as_i64().unwrap());
    assert!(route(&ended, &db_ref)["roles"]["migration"].get("previous").is_none());
    let view = app.get(&format!("/v1/databases/{id}"), auth).await;
    assert_eq!(view.body["connection"]["previous_until"], json!({}), "{}", view.text);
    let kept: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM database_credentials WHERE database_id = $1 AND previous_until IS NOT NULL",
    )
    .bind(id)
    .fetch_one(&app.owner_db)
    .await
    .unwrap();
    assert_eq!(kept, 0);
    c.drop_test_databases().await;
}

// ====================================================================== service certificates

#[tokio::test]
async fn service_certificate_signing_and_endpoint_rules() {
    let c = Cluster::start().await;
    let app = &c.app;
    let router_instance = c.sim.instance_id;
    let key = new_key();
    let body = json!({ "csr_pem": csr_pem(&key) });
    let path = format!("/agent/v1/instances/{router_instance}/certificate");

    // Another node may not get a certificate for this instance.
    c.db_node.call("POST", &path, Some(&body)).await.assert(403, "");
    // An unknown instance.
    c.edge
        .call("POST", &format!("/agent/v1/instances/{}/certificate", Uuid::now_v7()), Some(&body))
        .await
        .assert(403, "");
    // A workload without an identity.
    let r = app
        .post(
            "/v1/admin/workloads",
            &c.owner.auth,
            json!({ "name": "plain", "pool": "edge", "replicas": 1,
                    "spec": { "image": "registry.example/plain:1", "resources": { "cpu_millis": 10, "memory_bytes": 16 << 20 } } }),
        )
        .await;
    r.assert(StatusCode::CREATED, "");
    schedule(app).await;
    let desired = c.edge.desired(0, 0).await.body;
    let plain =
        desired["instances"].as_array().unwrap().iter().find(|i| i["spec"]["identity"].is_null()).unwrap().clone();
    c.edge
        .call("POST", &format!("/agent/v1/instances/{}/certificate", plain["id"].as_str().unwrap()), Some(&body))
        .await
        .assert(403, "");
    // No certificate at all.
    let mut anonymous = app.agent(&c.fleet);
    anonymous.drop_certificate();
    let r = anonymous.try_call("POST", &path, Some(&body)).await;
    assert!(r.is_err() || r.as_ref().unwrap().status == 401, "{r:?}");

    // Node certificates do not reach router endpoints.
    c.edge.call("GET", "/agent/v1/router/routes?since=0&wait=0", None).await.assert(403, "");
    c.edge
        .call("POST", "/agent/v1/router/report", Some(&json!({ "router_version": "x", "databases": [] })))
        .await
        .assert(403, "");
    // Router certificates do not reach node endpoints.
    c.sim.call("GET", "/agent/v1/desired?since=0&wait=0", None).await.assert(403, "");
    c.sim.call("POST", "/agent/v1/report", Some(&SimAgent::report_body(0, json!([]), json!([])))).await.assert(403, "");
    c.sim.call("POST", &path, Some(&body)).await.assert(403, "");
    // A service certificate of an identity other than db-router: none exist
    // in this cluster; once the router instance is gone, its certificate stops working.
    c.sim.routes(0, 0).await.assert(200, "");
    sqlx::query("DELETE FROM instances WHERE id = $1").bind(router_instance).execute(&app.owner_db).await.unwrap();
    c.sim.routes(0, 0).await.assert(403, "");
    // Malformed reports are rejected.
    let r = c.sim.call("POST", "/agent/v1/router/report", Some(&json!({ "databases": "x" }))).await;
    assert!(r.status == 403 || r.status == 422, "{}", r.text);
}

// ====================================================================== tunnel

/// A client that sends much at once, as psql does with a file, and takes the answers meanwhile.
#[tokio::test]
async fn a_tunnel_carries_both_ways_at_once() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    const PIECES: usize = 12;
    const PIECE: usize = 4 << 20;

    let c = Cluster::start().await;
    let (app, auth) = (&c.app, &c.owner.auth);
    let (_, prod) = app.create_project(auth, c.owner.workspace_id, "shop").await;
    let id = uuid_at(&c.ready_db(auth, prod).await, "/id");
    let (_, token) = app.create_token(auth, c.owner.workspace_id, &["databases:read"], None).await;
    let Auth::Bearer(bearer) = token else { unreachable!() };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(oxarium_backend::server::serve(listener, app.router.clone(), std::future::pending()));
    let mut request = format!("ws://{addr}/v1/databases/{id}/tunnel").into_client_request().unwrap();
    for (name, value) in
        [("authorization", format!("Bearer {bearer}")), ("sec-websocket-protocol", "oxarium-tunnel.v1".into())]
    {
        request.headers_mut().insert(name, value.parse().unwrap());
    }
    let (ws, _) = tokio_tungstenite::connect_async(request).await.unwrap();
    let (mut to, mut from) = ws.split();
    // The router of these tests answers every byte with the same, and reads on once that is taken.
    let asks = async {
        for n in 0..PIECES {
            to.send(Message::Binary(vec![n as u8; PIECE].into())).await.unwrap();
        }
    };
    let takes = async {
        let mut answers = Vec::with_capacity(PIECES * PIECE);
        while answers.len() < PIECES * PIECE {
            match from.next().await.unwrap().unwrap() {
                Message::Binary(piece) => answers.extend_from_slice(&piece),
                other => panic!("{other:?}"),
            }
        }
        answers
    };
    let both = async { tokio::join!(asks, takes) };
    let ((), answers) = tokio::time::timeout(Duration::from_secs(60), both).await.expect("one way waits for the other");
    assert_eq!(answers.len(), PIECES * PIECE);
    assert!(answers.is_sorted(), "in the order of the questions");
    c.drop_test_databases().await;
}

#[tokio::test]
async fn tunnel_relays_bytes_with_origin_and_limits() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    let c = Cluster::start().await;
    let app = &c.app;
    let auth = &c.owner.auth;
    let (_, prod) = app.create_project(auth, c.owner.workspace_id, "shop").await;
    let db = c.ready_db(auth, prod).await;
    let id = uuid_at(&db, "/id");
    let db_ref = db["ref"].as_str().unwrap().to_owned();
    let (_, token) = app.create_token(auth, c.owner.workspace_id, &["databases:read"], None).await;
    let Auth::Bearer(bearer) = token.clone() else { unreachable!() };
    let Auth::Cookie(cookie) = auth.clone() else { unreachable!() };

    // A real listener: WebSocket upgrades need a connection.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(oxarium_backend::server::serve(listener, app.router.clone(), std::future::pending()));
    let url = format!("ws://{addr}/v1/databases/{id}/tunnel");
    let request = |auth: Option<(&'static str, &str)>, protocol: Option<&str>| {
        let mut req = url.as_str().into_client_request().unwrap();
        if let Some((name, value)) = auth {
            req.headers_mut().insert(name, value.parse().unwrap());
        }
        if let Some(p) = protocol {
            req.headers_mut().insert("sec-websocket-protocol", p.parse().unwrap());
        }
        req
    };
    let bearer_header = format!("Bearer {bearer}");
    let status_of = |err: tokio_tungstenite::tungstenite::Error| match err {
        tokio_tungstenite::tungstenite::Error::Http(r) => r.status().as_u16(),
        other => panic!("{other:?}"),
    };

    // Happy path: bytes go to the router in relay mode and come back.
    let (mut ws, response) =
        tokio_tungstenite::connect_async(request(Some(("authorization", &bearer_header)), Some("oxarium-tunnel.v1")))
            .await
            .unwrap();
    assert_eq!(response.headers()["sec-websocket-protocol"], "oxarium-tunnel.v1");
    ws.send(Message::Binary(vec![1u8, 2, 3, 4].into())).await.unwrap();
    let echoed = tokio::time::timeout(Duration::from_secs(5), ws.next()).await.unwrap().unwrap().unwrap();
    assert_eq!(echoed.into_data().to_vec(), vec![1u8, 2, 3, 4]);
    let big = vec![7u8; 1 << 20];
    ws.send(Message::Binary(big.clone().into())).await.unwrap();
    let mut got = 0;
    while got < big.len() {
        let msg = tokio::time::timeout(Duration::from_secs(5), ws.next()).await.unwrap().unwrap().unwrap();
        got += msg.into_data().len();
    }
    assert_eq!(c.router.preambles().last().unwrap(), &json!({ "mode": "relay", "ref": db_ref }));
    // Text frames are refused with 1008.
    ws.send(Message::Text("hello".into())).await.unwrap();
    let mut close = None;
    while let Ok(Some(msg)) = tokio::time::timeout(Duration::from_secs(5), ws.next()).await {
        if let Ok(Message::Close(frame)) = msg {
            close = frame;
            break;
        }
    }
    assert_eq!(u16::from(close.expect("close frame").code), 1008);
    drop(ws);

    // Without the subprotocol.
    let err =
        tokio_tungstenite::connect_async(request(Some(("authorization", &bearer_header)), None)).await.unwrap_err();
    assert_eq!(status_of(err), 422);
    // Cookie sessions need an allowed Origin.
    let cookie_header = format!("sid={cookie}");
    let mut req = request(Some(("cookie", &cookie_header)), Some("oxarium-tunnel.v1"));
    req.headers_mut().insert("origin", "https://evil.example".parse().unwrap());
    assert_eq!(status_of(tokio_tungstenite::connect_async(req).await.unwrap_err()), 403);
    let mut req = request(Some(("cookie", &cookie_header)), Some("oxarium-tunnel.v1"));
    req.headers_mut().insert("origin", common::ORIGIN_OK.parse().unwrap());
    let (cookie_ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    drop(cookie_ws);
    // No credentials.
    assert_eq!(
        status_of(tokio_tungstenite::connect_async(request(None, Some("oxarium-tunnel.v1"))).await.unwrap_err()),
        401
    );

    // At most 4 at once per actor.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut open = Vec::new();
    for _ in 0..4 {
        let (ws, _) = tokio_tungstenite::connect_async(request(
            Some(("authorization", &bearer_header)),
            Some("oxarium-tunnel.v1"),
        ))
        .await
        .unwrap();
        open.push(ws);
    }
    let err =
        tokio_tungstenite::connect_async(request(Some(("authorization", &bearer_header)), Some("oxarium-tunnel.v1")))
            .await
            .unwrap_err();
    assert_eq!(status_of(err), 429);
    for mut ws in open.drain(..) {
        ws.close(None).await.ok();
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (ws, _) =
        tokio_tungstenite::connect_async(request(Some(("authorization", &bearer_header)), Some("oxarium-tunnel.v1")))
            .await
            .unwrap();
    drop(ws);

    // Audited on open and close, with byte counts.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let opened = c.audit_actions("database.tunnel_opened").await;
    assert!(opened.len() >= 6, "{}", opened.len());
    let closed = c.audit_actions("database.tunnel_closed").await;
    let first = closed.iter().find(|e| e["metadata"]["bytes_in"].as_u64().unwrap_or(0) > (1 << 20)).unwrap();
    assert_eq!(first["metadata"]["close_code"], 1008);
    assert!(first["metadata"]["bytes_out"].as_u64().unwrap() >= (1 << 20) + 4);
    c.drop_test_databases().await;
}

/// A client that asks and asks and reads nothing. Its tunnel goes on, and keeps no more of the answers than a little.
#[tokio::test]
async fn a_tunnel_keeps_few_answers_for_a_client_that_takes_none() {
    use futures_util::{SinkExt, StreamExt};
    use tokio::io::AsyncWriteExt;
    use tokio_tungstenite::MaybeTlsStream;
    use tokio_tungstenite::tungstenite::Message;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    if !memory::alone("a_tunnel_keeps_few_answers_for_a_client_that_takes_none") {
        return;
    }
    let c = Cluster::start().await;
    let (app, auth) = (&c.app, &c.owner.auth);
    let (_, prod) = app.create_project(auth, c.owner.workspace_id, "shop").await;
    let id = uuid_at(&c.ready_db(auth, prod).await, "/id");
    let (_, token) = app.create_token(auth, c.owner.workspace_id, &["databases:read"], None).await;
    let Auth::Bearer(bearer) = token else { unreachable!() };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(oxarium_backend::server::serve(listener, app.router.clone(), std::future::pending()));
    let mut request = format!("ws://{addr}/v1/databases/{id}/tunnel").into_client_request().unwrap();
    for (name, value) in [("authorization", format!("Bearer {bearer}")), ("sec-websocket-protocol", PROTOCOL.into())] {
        request.headers_mut().insert(name, value.parse().unwrap());
    }
    let (mut ws, _) = tokio_tungstenite::connect_async(request).await.unwrap();

    // Pings of the full size, 48 MiB of them, on the connection itself: this client looks at nothing meanwhile.
    let ping = [&[0x89, 0x80 | 125, 0, 0, 0, 0][..], &[b'x'; 125]].concat();
    let many = ping.repeat(8_000);
    let MaybeTlsStream::Plain(connection) = ws.get_mut() else { unreachable!() };
    let ((), more) = memory::most(async {
        for _ in 0..48 {
            connection.write_all(&many).await.unwrap();
        }
    })
    .await;
    println!("384,000 pings: the process took {more} KiB more");
    assert!(more < 8 << 10, "{more} KiB more");

    // It reads again, and gets what has waited for it.
    let mut waited = 0;
    while let Ok(answer) = tokio::time::timeout(Duration::from_millis(500), ws.next()).await {
        assert!(matches!(answer, Some(Ok(Message::Pong(content))) if content.len() == 125));
        waited += 1;
    }
    assert!((1..384_000).contains(&waited), "{waited}");

    // The tunnel still carries. One that only takes its time gets all of a long result, and its pings are answered in
    // between.
    let long: Vec<u8> = (0..1u32 << 20).map(|n| (n % 251) as u8).collect();
    ws.send(Message::Binary(long.clone().into())).await.unwrap();
    for _ in 0..100 {
        ws.send(Message::Ping(vec![b'y'; 125].into())).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (mut taken, mut answers) = (Vec::new(), 0);
    while taken.len() < long.len() || answers < 100 {
        match tokio::time::timeout(Duration::from_secs(20), ws.next()).await.unwrap().unwrap().unwrap() {
            Message::Pong(_) => answers += 1,
            Message::Binary(content) => taken.extend_from_slice(&content),
            other => panic!("{other:?}"),
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert!(taken == long);
    c.drop_test_databases().await;
}

// ====================================================================== platform migrations

fn files(list: &[(&str, &str)]) -> Value {
    json!({ "files": list.iter().map(|(name, sql)| json!({ "name": name, "sql": sql })).collect::<Vec<_>>() })
}

const TABLE_COUNT: &str =
    "SELECT count(*) FROM pg_tables WHERE schemaname = 'public' AND tablename IN ('items', 'notes', 'half')";

/// Migrations wait briefly for a lock and retry (YouTube P0 #29): a held
/// lock makes the apply give up with `migration_lock_timeout`; a lock
/// released between tries lets it through. A `no-transaction` file retries
/// only the statement that lost.
#[tokio::test]
async fn migrations_wait_briefly_for_locks_and_retry() {
    let c = Cluster::start_with(|env| {
        env.insert("DB_MIGRATION_LOCK_TIMEOUT_MS".into(), "100".into());
        env.insert("DB_MIGRATION_LOCK_RETRIES".into(), "2".into());
        env.insert("DB_MIGRATION_LOCK_BACKOFF_MS".into(), "50".into());
    })
    .await;
    let app = &c.app;
    let owner = &c.owner.auth;
    let (project, _) = app.create_project(owner, c.owner.workspace_id, "shop").await;
    let staging = app.create_environment(owner, project, "staging").await;
    let db = c.ready_db(owner, staging).await;
    let (id, db_ref) = (uuid_at(&db, "/id"), db["ref"].as_str().unwrap().to_owned());
    let path = format!("/v1/databases/{id}/migrations");
    c.platform_schema(&db_ref).await;
    let init = ("0001_init.sql", "CREATE TABLE items (id int PRIMARY KEY);");
    app.post(&path, owner, files(&[init])).await.assert(StatusCode::OK, "");

    let url = c.router.pg.url_for(&pg_database(&db_ref));
    let hold = || {
        let url = url.clone();
        async move {
            let mut conn = PgConnection::connect(&url).await.unwrap();
            sqlx::raw_sql("BEGIN; LOCK TABLE items IN ACCESS EXCLUSIVE MODE;").execute(&mut conn).await.unwrap();
            conn
        }
    };

    // Held throughout: three tries (1 + 2 retries), then a clear failure.
    let note = ("0002_note.sql", "SELECT 1;\nALTER TABLE items ADD COLUMN note text;");
    let held = hold().await;
    let r = app.post(&path, owner, files(&[init, note])).await;
    r.assert(StatusCode::CONFLICT, "migration_lock_timeout");
    let detail = r.body["detail"].as_str().unwrap();
    assert!(detail.starts_with("0002_note.sql:2:") && detail.contains("3 attempts"), "{detail}");
    let listed = app.get(&path, owner).await;
    assert_eq!(listed.body["data"].as_array().unwrap().len(), 1, "nothing recorded");

    // Released while the applier backs off: it gets through.
    let release = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(150)).await;
        held.close().await.ok();
    });
    let r = app.post(&path, owner, files(&[init, note])).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["applied"], json!(["0002_note.sql"]));
    release.await.unwrap();

    // No transaction: the statement before the lost one ran once and stays.
    let split = (
        "0003_split.sql",
        "-- oxarium: no-transaction\nCREATE TABLE notes (id int);\nALTER TABLE items ADD COLUMN extra text;",
    );
    let held = hold().await;
    let release = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(150)).await;
        held.close().await.ok();
    });
    let r = app.post(&path, owner, files(&[init, note, split])).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["applied"], json!(["0003_split.sql"]));
    release.await.unwrap();
    assert_eq!(c.scalar(&db_ref, TABLE_COUNT).await, 2);
    c.drop_test_databases().await;
}

/// `/v1/databases/{id}/migrations`: plan, apply in name order, one
/// transaction per file, changed files refused, approvals on production.
#[tokio::test]
async fn standalone_migrations_plan_apply_and_approvals() {
    let c = Cluster::start().await;
    let app = &c.app;
    let owner = &c.owner.auth;
    let ws = c.owner.workspace_id;
    let (project, prod) = app.create_project(owner, ws, "shop").await;
    let staging = app.create_environment(owner, project, "staging").await;
    let db = c.ready_db(owner, staging).await;
    let (id, db_ref) = (uuid_at(&db, "/id"), db["ref"].as_str().unwrap().to_owned());
    let path = format!("/v1/databases/{id}/migrations");
    let plan_path = format!("{path}/plan");

    // Before the system migrations ran there is no `_platform` schema.
    app.get(&path, owner).await.assert(StatusCode::CONFLICT, "database_not_ready");
    c.platform_schema(&db_ref).await;
    let listed = app.get(&path, owner).await;
    listed.assert(StatusCode::OK, "");
    assert_eq!(listed.body["data"], json!([]));

    let init =
        ("0001_init.sql", "CREATE TABLE items (id int PRIMARY KEY, name text);\nINSERT INTO items VALUES (1, 'a;b');");
    let drop = ("0002_cleanup.sql", "-- tidy up\nALTER TABLE items DROP COLUMN name;\nDELETE FROM items;");
    // Sent out of order: planned and applied in name order.
    let both = files(&[drop, init]);
    let plan = app.post(&plan_path, owner, both.clone()).await;
    plan.assert(StatusCode::OK, "");
    assert_eq!(plan.body["database_id"], id.to_string());
    assert_eq!(plan.body["applied_count"], 0);
    assert_eq!(plan.body["destructive"], true);
    let pending = plan.body["pending"].as_array().unwrap();
    assert_eq!(pending.len(), 2);
    assert_eq!(pending[0]["name"], "0001_init.sql");
    assert_eq!(pending[0]["destructive"], false);
    assert_eq!(pending[0]["transactional"], true);
    assert_eq!(pending[0]["sha256"].as_str().unwrap().len(), 64);
    assert_eq!(
        pending[1]["findings"],
        json!([
            { "line": 2, "kind": "drop", "statement": "ALTER TABLE items DROP COLUMN name" },
            { "line": 3, "kind": "delete_without_where", "statement": "DELETE FROM items" },
        ])
    );
    assert_eq!(c.scalar(&db_ref, TABLE_COUNT).await, 0, "a plan changes nothing");

    // Not production: a destructive file needs no approval.
    let applied = app.post(&path, owner, both.clone()).await;
    applied.assert(StatusCode::OK, "");
    assert_eq!(applied.body["applied"], json!(["0001_init.sql", "0002_cleanup.sql"]));
    assert_eq!(c.scalar(&db_ref, TABLE_COUNT).await, 1);
    assert_eq!(c.scalar(&db_ref, "SELECT count(*) FROM items").await, 0);
    let listed = app.get(&path, owner).await;
    let rows = listed.body["data"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "{}", listed.text);
    assert_eq!(rows[0]["name"], "0001_init.sql");
    assert_eq!(rows[0]["sha256"], pending[0]["sha256"]);
    assert_eq!(rows[0]["deployment_id"], Value::Null);
    assert!(rows[0]["applied_at"].is_string());

    // Applied files are skipped; a second apply does nothing.
    let again = app.post(&path, owner, both.clone()).await;
    again.assert(StatusCode::OK, "");
    assert_eq!(again.body["applied"], json!([]));
    let plan = app.post(&plan_path, owner, both).await;
    assert_eq!(plan.body["pending"], json!([]));
    assert_eq!(plan.body["applied_count"], 2);
    assert_eq!(plan.body["destructive"], false);

    // An applied file must be unchanged.
    let changed = files(&[("0001_init.sql", "CREATE TABLE items (id bigint);")]);
    app.post(&plan_path, owner, changed.clone()).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "migration_changed");
    app.post(&path, owner, changed).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "migration_changed");

    // A failing file rolls back as a whole, names file and line, and
    // leaves the files before it applied.
    let notes = ("0003_notes.sql", "CREATE TABLE notes (id int);");
    let bad = ("0004_half.sql", "CREATE TABLE half (id int);\n\nINSERT INTO half\n  VALUES ('not a number');");
    let failed = app.post(&path, owner, files(&[notes, bad])).await;
    failed.assert(StatusCode::UNPROCESSABLE_ENTITY, "query_failed");
    assert!(failed.body["detail"].as_str().unwrap().contains("0004_half.sql:4"), "{}", failed.text);
    assert!(failed.body["detail"].as_str().unwrap().contains("22P02"), "{}", failed.text);
    assert_eq!(c.scalar(&db_ref, TABLE_COUNT).await, 2, "notes stays, half was rolled back");
    let names: Vec<Value> =
        app.get(&path, owner).await.body["data"].as_array().unwrap().iter().map(|m| m["name"].clone()).collect();
    assert_eq!(names, ["0001_init.sql", "0002_cleanup.sql", "0003_notes.sql"]);

    // A file can opt out of the transaction (CREATE INDEX CONCURRENTLY
    // fails inside one).
    let concurrently = "CREATE INDEX CONCURRENTLY notes_id ON notes (id);";
    let inside = files(&[("0005_index.sql", concurrently)]);
    app.post(&path, owner, inside).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "query_failed");
    let outside = format!("-- oxarium: no-transaction\n{concurrently}");
    let plan = app.post(&plan_path, owner, files(&[("0005_index.sql", &outside)])).await;
    assert_eq!(plan.body["pending"][0]["transactional"], false);
    let done = app.post(&path, owner, files(&[("0005_index.sql", &outside)])).await;
    done.assert(StatusCode::OK, "");
    assert_eq!(c.scalar(&db_ref, "SELECT count(*) FROM pg_indexes WHERE indexname = 'notes_id'").await, 1);

    // Request limits.
    for body in [
        json!({}),
        files(&[("../evil.sql", "SELECT 1")]),
        files(&[("a.sql", "SELECT 1"), ("a.sql", "SELECT 2")]),
        files(&[("no-suffix", "SELECT 1")]),
    ] {
        app.post(&plan_path, owner, body.clone()).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
        app.post(&path, owner, body).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    }

    // Roles: viewers read the list; planning and applying need developer.
    let viewer = app.add_member(owner, ws, "viewer@example.com", "viewer").await;
    let developer = app.add_member(owner, ws, "dev@example.com", "developer").await;
    app.get(&path, &viewer.auth).await.assert(StatusCode::OK, "");
    let one = files(&[("0006_more.sql", "CREATE TABLE more (id int);")]);
    app.post(&plan_path, &viewer.auth, one.clone()).await.assert(StatusCode::FORBIDDEN, "forbidden");
    app.post(&path, &viewer.auth, one.clone()).await.assert(StatusCode::FORBIDDEN, "forbidden");
    app.post(&path, &developer.auth, one.clone()).await.assert(StatusCode::OK, "");
    let (_, read_token) = app.create_token(owner, ws, &["databases:read"], None).await;
    app.post(&plan_path, &read_token, one.clone()).await.assert(StatusCode::OK, "");
    app.post(&path, &read_token, one.clone()).await.assert(StatusCode::FORBIDDEN, "forbidden");
    let stranger = {
        let r = app.post("/v1/workspaces", owner, json!({ "name": "Elsewhere" })).await;
        r.assert(StatusCode::CREATED, "");
        app.add_member(owner, r.id_at("/id"), "stranger@example.com", "owner").await.auth
    };
    app.get(&path, &stranger).await.assert(StatusCode::NOT_FOUND, "not_found");
    app.post(&path, &stranger, one.clone()).await.assert(StatusCode::NOT_FOUND, "not_found");

    // Production: developers may not; a token is held; a destructive file
    // is held even for the owner; the approved retry applies it once.
    let prod_db = c.ready_db(owner, prod).await;
    let (prod_id, prod_ref) = (uuid_at(&prod_db, "/id"), prod_db["ref"].as_str().unwrap().to_owned());
    c.platform_schema(&prod_ref).await;
    let prod_path = format!("/v1/databases/{prod_id}/migrations");
    app.post(&prod_path, &developer.auth, one.clone()).await.assert(StatusCode::FORBIDDEN, "forbidden");
    app.post(&prod_path, owner, files(&[init])).await.assert(StatusCode::OK, "");
    let (_, token) = app.create_token(owner, ws, &["databases:read", "databases:write"], None).await;
    let retry = |auth: Auth, body: Value, approval: Uuid| {
        let mut req = common::build(http::Method::POST, &prod_path, &auth, Some(body));
        req.headers_mut().insert("x-approval-id", approval.to_string().parse().unwrap());
        app.send(req)
    };
    let held = app.post(&prod_path, &token, files(&[init, notes])).await;
    held.assert(StatusCode::ACCEPTED, "");
    assert_eq!(held.body["action"], "database.migration");
    assert!(held.body["resource"]["detail"].as_str().unwrap().contains("0003_notes.sql"), "{}", held.text);
    assert!(!held.text.contains("CREATE TABLE"), "the SQL is not part of the approval: {}", held.text);
    let approval = uuid_at(&held.body, "/id");
    retry(token.clone(), files(&[init, notes]), approval).await.assert(StatusCode::CONFLICT, "approval_invalid");
    app.post_empty(&format!("/v1/approvals/{approval}/approve"), owner).await.assert(StatusCode::OK, "");
    assert_eq!(c.scalar(&prod_ref, TABLE_COUNT).await, 1, "approving runs nothing");
    // Other files than the approved ones: refused.
    retry(token.clone(), files(&[init, notes, drop]), approval).await.assert(StatusCode::CONFLICT, "approval_invalid");
    let done = retry(token.clone(), files(&[init, notes]), approval).await;
    done.assert(StatusCode::OK, "");
    assert_eq!(done.body["applied"], json!(["0003_notes.sql"]));
    retry(token.clone(), files(&[init, notes]), approval).await.assert(StatusCode::CONFLICT, "approval_invalid");

    let held = app.post(&prod_path, owner, files(&[drop])).await;
    held.assert(StatusCode::ACCEPTED, "");
    assert!(held.body["resource"]["detail"].as_str().unwrap().contains("0002_cleanup.sql (destructive)"));
    let approval = uuid_at(&held.body, "/id");
    app.post_empty(&format!("/v1/approvals/{approval}/approve"), owner).await.assert(StatusCode::OK, "");
    let done = retry(owner.clone(), files(&[drop]), approval).await;
    done.assert(StatusCode::OK, "");
    assert_eq!(done.body["applied"], json!(["0002_cleanup.sql"]));

    let audited = c.audit_actions("database.migrations_applied").await;
    assert!(audited.iter().any(|e| e["metadata"]["applied"] == json!(["0002_cleanup.sql"])), "{audited:?}");
    assert!(audited.iter().any(|e| e["metadata"]["error"] == "0004_half.sql:4: SQLSTATE 22P02"), "{audited:?}");
    let text = serde_json::to_string(&audited).unwrap();
    assert!(!text.contains("not a number"), "statement text is not audited: {text}");
    c.drop_platform(&[&db_ref, &prod_ref]).await;
    c.drop_test_databases().await;
}

const APPS_DOMAIN: &str = "apps.example.test";

fn image(name: &str, n: u8) -> String {
    format!("registry.example/acme/{name}@sha256:{}", format!("{n:02x}").repeat(32))
}

/// A simulated compute node next to the database cluster.
struct Apps<'a> {
    c: &'a Cluster,
    node: SimAgent,
}

impl Apps<'_> {
    /// The node reports what it was asked to run. A release command (a
    /// one-off instance) ends with `exit`, or keeps running when `None`.
    async fn run(&self, exit: Option<i64>) -> Value {
        let desired = self.node.desired(0, 0).await.body;
        let reports: Vec<Value> = desired["instances"]
            .as_array()
            .unwrap()
            .iter()
            .map(|inst| {
                let mut report = json!({
                    "id": inst["id"], "generation": inst["generation"], "state": "running", "restarts": 0,
                    "healthy": true, "started_at": "2026-01-01T00:00:00Z", "address": "10.96.3.7",
                    "app": { "connections": 0 },
                });
                if inst["spec"]["restart"] == "never" {
                    report["healthy"] = Value::Null;
                    if let Some(code) = exit {
                        report["state"] = json!("stopped");
                        report["app"] = json!({ "exit_code": code, "last_exit": if code == 0 { Value::Null } else { json!("error") } });
                    }
                } else if inst["desired_state"] == "stopped" {
                    report["state"] = json!("stopped");
                }
                report
            })
            .collect();
        // This test reports faster than a node may on a quiet machine (20
        // reports, then two a second): wait as the agent would.
        let generation = desired["generation"].as_i64().unwrap();
        let mut answer = self.node.report(generation, Value::Array(reports.clone()), json!([])).await;
        for _ in 0..20 {
            if answer.status != 429 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
            answer = self.node.report(generation, Value::Array(reports.clone()), json!([])).await;
        }
        answer.assert(200, "");
        desired
    }

    fn one_offs(desired: &Value) -> Vec<Value> {
        desired["instances"].as_array().unwrap().iter().filter(|i| i["spec"]["restart"] == "never").cloned().collect()
    }

    async fn deployment(&self, id: Uuid) -> Value {
        let r = self.c.app.get(&format!("/v1/deployments/{id}"), &self.c.owner.auth).await;
        r.assert(StatusCode::OK, "");
        r.body
    }

    /// Controller passes (jobs run in the background) until `done` holds.
    async fn until(&self, id: Uuid, exit: Option<i64>, done: impl Fn(&Value) -> bool) -> Value {
        let started = Instant::now();
        loop {
            oxarium_backend::compute::controller::run_pass(&self.c.app.state).await.unwrap();
            let d = self.deployment(id).await;
            if done(&d) {
                return d;
            }
            if started.elapsed() >= Duration::from_secs(30) {
                let job: (Option<String>, Option<String>, Option<Value>, String) =
                    sqlx::query_as("SELECT job, job_state, job_error, status FROM deployments WHERE id = $1")
                        .bind(id)
                        .fetch_one(&self.c.app.db)
                        .await
                        .unwrap();
                panic!("deployment stuck: job {job:?} {d}");
            }
            self.run(exit).await;
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    }

    async fn finish(&self, id: Uuid, exit: Option<i64>) -> Value {
        self.until(id, exit, |d| {
            matches!(
                d["status"].as_str().unwrap(),
                "ready" | "failed" | "canceled" | "superseded" | "awaiting_approval"
            )
        })
        .await
    }

    async fn deploy(&self, auth: &Auth, env: Uuid, n: u8, config: &str, migrations: &[(&str, &str)]) -> Uuid {
        let source = json!({
            "type": "images", "images": { "web": image("web", n) }, "config": config,
            "migrations": files(migrations)["files"],
        });
        let r =
            self.c.app.post(&format!("/v1/environments/{env}/deployments"), auth, json!({ "source": source })).await;
        r.assert(StatusCode::CREATED, "");
        assert_eq!(r.body["migrations"], Value::Null, "not planned yet");
        uuid_at(&r.body, "/id")
    }

    async fn web_image(&self, env: Uuid) -> Value {
        let r = self.c.app.get(&format!("/v1/environments/{env}/services"), &self.c.owner.auth).await;
        r.assert(StatusCode::OK, "");
        r.body["data"][0]["image"].clone()
    }
}

/// Code with its own `migrations/*.sql`, whose first deployment makes its database as well: the files are planned once
/// there is something to compare them with, and have run before the release command and the new version.
#[tokio::test]
async fn migrations_run_on_the_database_that_came_with_them() {
    let c = Cluster::start_with(|env| {
        for (name, value) in [
            ("APPS_DOMAIN", APPS_DOMAIN),
            ("HTTP_ROUTER_IMAGE", "registry.example/oxarium-http-router:0.4.0"),
            ("REGISTRY_HOST", "registry.example.test"),
            ("BUILDER_IMAGE", "registry.example/oxarium-builder:1"),
            ("COMPUTE_DRAIN_S", "0"),
        ] {
            env.insert(name.to_owned(), value.to_owned());
        }
    })
    .await;
    let (app, owner) = (&c.app, &c.owner.auth);
    oxarium_backend::compute::startup(&app.state).await.unwrap();
    let apps = Apps { c: &c, node: c.node("compute", "compute-1").await };
    let builder = c.node("builder", "builder-1").await;
    let (_, prod) = app.create_project(owner, c.owner.workspace_id, "shop").await;

    // The code is there, and a server has built it.
    let source = json!({ "type": "upload", "sha256": "5e".repeat(32), "size_bytes": 3 });
    let r = app.post(&format!("/v1/environments/{prod}/deployments"), owner, json!({ "source": source })).await;
    r.assert(StatusCode::CREATED, "");
    let id = uuid_at(&r.body, "/id");
    c.s3.upload(r.body["upload"]["url"].as_str().unwrap(), vec![1, 2, 3]);
    app.post_empty(&format!("/v1/deployments/{id}/start"), owner).await.assert(StatusCode::OK, "");
    builds::run(&app.state).await;
    let desired = builder.desired(0, 0).await.body;
    let build = desired["instances"].as_array().unwrap().iter().find(|i| i["kind"] == "build").expect("a build");
    let items: &[u8] = b"DROP TABLE IF EXISTS items; CREATE TABLE items (id int);";
    let left = tar_zst(&[("migrations/0001_items.sql", items)]);
    c.s3.upload(build["spec"]["artifacts_url"].as_str().unwrap(), left);
    let web = json!({
        "name": "web", "state": "succeeded", "builder": "node", "runtime": "container", "start": "node server.js",
        "digest": format!("sha256:{}", "5e".repeat(32)), "image_bytes": 81_234_567, "duration_ms": 84_211,
        "needs": { "database": {}, "release": "node seed.js" },
    });
    let said = json!({
        "id": build["id"], "generation": build["generation"], "state": "stopped", "restarts": 0,
        "build": { "phase": "done", "failure": null, "services": [web] },
    });
    builder.report(desired["generation"].as_i64().unwrap(), json!([said]), json!([])).await.assert(200, "");
    builds::run(&app.state).await;

    // Its database is made, and until that is there nothing goes on.
    let d = apps.until(id, None, |d| d["needs"]["database"] == "made").await;
    assert_eq!((&d["migrations"]["database_id"], &d["migrations"]["pending"]), (&Value::Null, &json!([])), "{d}");
    let r = app.get(&format!("/v1/environments/{prod}/database"), owner).await;
    r.assert(StatusCode::OK, "");
    let (db_id, db_ref) = (uuid_at(&r.body, "/id"), r.body["ref"].as_str().unwrap().to_owned());
    c.pass().await;
    c.converge(&c.db_node).await;
    c.platform_schema(&db_ref).await;
    c.pass().await;
    assert_eq!(c.get_db(db_id).await["status"], "ready");
    c.sync_routes().await;

    let d = apps.until(id, None, |d| d["release_command"]["state"] == "running").await;
    assert_eq!(c.scalar(&db_ref, TABLE_COUNT).await, 1, "before the release command: {d}");
    assert_eq!(d["migrations"]["database_id"], db_id.to_string(), "{d}");
    let d = apps.finish(id, Some(0)).await;
    assert_eq!(d["status"], "ready", "{d}");
    let r = app.get(&format!("/v1/databases/{db_id}/migrations"), owner).await;
    let ran: Vec<_> = r.body["data"].as_array().unwrap().iter().map(|m| (&m["name"], &m["deployment_id"])).collect();
    assert_eq!(ran, [(&json!("0001_items.sql"), &json!(id))]);
    c.drop_platform(&[&db_ref]).await;
    c.drop_test_databases().await;
}

/// Migrations and the release command run as part of a release: planned
/// first, destructive ones held on production, applied before the switch;
/// whatever fails leaves the previous deployment serving.
#[tokio::test]
async fn deployments_plan_and_run_migrations_and_the_release_command() {
    let c = Cluster::start_with(|env| {
        env.insert("APPS_DOMAIN".to_owned(), APPS_DOMAIN.to_owned());
        env.insert("HTTP_ROUTER_IMAGE".to_owned(), "registry.example/oxarium-http-router:0.4.0".to_owned());
        env.insert("RELEASE_COMMAND_TIMEOUT_S".to_owned(), "4".to_owned());
        env.insert("COMPUTE_DRAIN_S".to_owned(), "0".to_owned());
    })
    .await;
    let app = &c.app;
    let owner = &c.owner.auth;
    let ws = c.owner.workspace_id;
    oxarium_backend::compute::startup(&app.state).await.unwrap();
    let apps = Apps { c: &c, node: c.node("compute", "compute-1").await };
    let (_, prod) = app.create_project(owner, ws, "shop").await;
    let db = c.ready_db(owner, prod).await;
    let (db_id, db_ref) = (uuid_at(&db, "/id"), db["ref"].as_str().unwrap().to_owned());
    c.platform_schema(&db_ref).await;

    const PLAIN: &str = "[services.web]\nkind = \"web\"\n\n[database]\nmigrations = \"db/migrations\"\n";
    const WITH_RELEASE: &str = "[services.web]\nkind = \"web\"\n\n[release]\ncommand = \"node migrate.js\"\n";
    let init = ("0001_init.sql", "CREATE TABLE items (id int PRIMARY KEY, name text);");
    let notes = ("0002_notes.sql", "CREATE TABLE notes (id int);");

    // 1. Planned, applied, then the release command, then the release.
    let d1 = apps.deploy(owner, prod, 1, WITH_RELEASE, &[init]).await;
    let running = apps.until(d1, None, |d| d["release_command"]["state"] == "running").await;
    assert_eq!(running["status"], "migrating");
    assert_eq!(running["migrations"]["database_id"], db_id.to_string());
    assert_eq!(running["migrations"]["destructive"], false);
    assert_eq!(running["migrations"]["pending"][0]["name"], "0001_init.sql");
    assert_eq!(
        running["release_command"],
        json!({ "command": "node migrate.js", "service_name": "web", "state": "running" })
    );
    assert_eq!(c.scalar(&db_ref, TABLE_COUNT).await, 1, "migrations run before the release command");
    let desired = apps.node.desired(0, 0).await.body;
    let one_offs = Apps::one_offs(&desired);
    assert_eq!(one_offs.len(), 1, "{desired}");
    let spec = &one_offs[0]["spec"];
    assert_eq!(spec["image"], image("web", 1));
    assert_eq!(spec["command"], json!(["/bin/sh", "-c", "node migrate.js"]));
    assert_eq!(spec["ports"], json!([]));
    assert_eq!(spec["health"], Value::Null);
    assert_eq!(spec["sleep_after_s"], Value::Null);
    assert!(spec["secret_env"]["DATABASE_MIGRATION_URL"].is_string(), "the environment's variables: {spec}");
    assert_eq!(desired["instances"].as_array().unwrap().len(), 1, "nothing of the release is placed yet");
    let d = apps.finish(d1, Some(0)).await;
    assert_eq!(d["status"], "ready", "{d}");
    assert_eq!(d["release_command"]["state"], "succeeded");
    assert_eq!(apps.web_image(prod).await, image("web", 1));
    assert!(Apps::one_offs(&apps.run(None).await).is_empty(), "the one-off instance is removed");
    let listed = app.get(&format!("/v1/databases/{db_id}/migrations"), owner).await;
    assert_eq!(listed.body["data"][0]["name"], "0001_init.sql");
    assert_eq!(listed.body["data"][0]["deployment_id"], d1.to_string());
    let audited = c.audit_actions("deployment.migrations_applied").await;
    assert_eq!(audited[0]["metadata"]["applied"], json!(["0001_init.sql"]));
    assert_eq!(audited[0]["actor"]["type"], "system");

    // 2. A destructive migration on production waits for an admin, also
    // when a human deploys; nothing runs before the approval.
    let drop = ("0003_drop.sql", "ALTER TABLE items DROP COLUMN name;");
    let d2 = apps.deploy(owner, prod, 2, PLAIN, &[init, notes, drop]).await;
    let held = apps.finish(d2, None).await;
    assert_eq!(held["status"], "awaiting_approval", "{held}");
    assert_eq!(held["migrations"]["applied_count"], 1);
    assert_eq!(held["migrations"]["destructive"], true);
    assert_eq!(held["migrations"]["pending"][1]["findings"][0]["kind"], "drop");
    // d1 serves: the drop runs only after the switch (#27).
    assert_eq!(held["migrations"]["after_switch"], json!(["0003_drop.sql"]));
    assert_eq!(held["migrations"]["after_switch_state"], Value::Null);
    assert_eq!(held["release_command"], Value::Null);
    let approval = app.get(&format!("/v1/approvals/{}", uuid_at(&held, "/approval_id")), owner).await;
    approval.assert(StatusCode::OK, "");
    let detail = approval.body["resource"]["detail"].as_str().unwrap();
    assert!(detail.contains("0002_notes.sql, 0003_drop.sql (destructive)"), "{detail}");
    assert_eq!(c.scalar(&db_ref, TABLE_COUNT).await, 1, "nothing ran");
    assert_eq!(apps.web_image(prod).await, image("web", 1));
    // An admin may approve their own.
    app.post_empty(&format!("/v1/approvals/{}/approve", uuid_at(&held, "/approval_id")), owner)
        .await
        .assert(StatusCode::OK, "");
    let d = apps.until(d2, None, |d| d["migrations"]["after_switch_state"] == "done").await;
    assert_eq!(d["status"], "ready", "{d}");
    assert_eq!(c.scalar(&db_ref, TABLE_COUNT).await, 2);
    assert_eq!(
        c.scalar(&db_ref, "SELECT count(*) FROM information_schema.columns WHERE table_name = 'items'").await,
        1
    );
    let audited = c.audit_actions("deployment.migrations_applied").await;
    let after: Vec<&Value> = audited.iter().filter(|e| e["metadata"]["after_switch"] == true).collect();
    assert_eq!(after.len(), 1, "{audited:?}");
    assert_eq!(after[0]["metadata"]["applied"], json!(["0003_drop.sql"]));

    // 3. A failing migration fails the deployment with file, line and
    // SQLSTATE; earlier files stay applied; the old version keeps serving.
    let more = ("0004_more.sql", "CREATE TABLE half (id int);");
    let bad = ("0005_bad.sql", "CREATE TABLE never (id int);\nSELECT * FROM missing_table;");
    let d3 = apps.deploy(owner, prod, 3, PLAIN, &[init, notes, drop, more, bad]).await;
    let d = apps.finish(d3, None).await;
    assert_eq!(d["status"], "failed", "{d}");
    assert_eq!(d["status_message"], "migration_failed");
    let detail = d["status_detail"].as_str().unwrap();
    assert!(detail.contains("0005_bad.sql:2") && detail.contains("42P01"), "{detail}");
    assert_eq!(c.scalar(&db_ref, TABLE_COUNT).await, 3, "0004 applied, 0005 rolled back");
    assert_eq!(c.scalar(&db_ref, "SELECT count(*) FROM pg_tables WHERE tablename = 'never'").await, 0);
    assert_eq!(apps.web_image(prod).await, image("web", 2));
    let desired = apps.run(None).await;
    assert!(desired["instances"].as_array().unwrap().iter().all(|i| i["spec"]["image"] == image("web", 2)));

    // 4. A changed file is refused at the plan.
    let changed = ("0001_init.sql", "CREATE TABLE items (id bigint);");
    let d4 = apps.deploy(owner, prod, 4, PLAIN, &[changed]).await;
    let d = apps.finish(d4, None).await;
    assert_eq!(
        (d["status"].as_str(), d["status_message"].as_str()),
        (Some("failed"), Some("migration_changed")),
        "{d}"
    );
    assert!(d["status_detail"].as_str().unwrap().contains("0001_init.sql"));

    // 5. A release command that fails, and one that never ends.
    let d5 = apps.deploy(owner, prod, 5, WITH_RELEASE, &[init, notes, drop, more]).await;
    let d = apps.finish(d5, Some(3)).await;
    assert_eq!(
        (d["status"].as_str(), d["status_message"].as_str()),
        (Some("failed"), Some("release_command_failed")),
        "{d}"
    );
    assert_eq!(d["status_detail"], "the release command exited with code 3");
    assert_eq!(d["release_command"]["state"], "failed");
    assert_eq!(d["migrations"]["pending"], json!([]));
    assert_eq!(apps.web_image(prod).await, image("web", 2));
    assert!(Apps::one_offs(&apps.run(None).await).is_empty());
    let d6 = apps.deploy(owner, prod, 6, WITH_RELEASE, &[]).await;
    apps.until(d6, None, |d| d["release_command"]["state"] == "running").await;
    tokio::time::sleep(Duration::from_millis(4200)).await;
    let d = apps.finish(d6, None).await;
    assert_eq!(d["status_message"], "release_command_failed", "{d}");
    assert!(d["status_detail"].as_str().unwrap().contains("did not finish within 4 s"), "{d}");
    assert_eq!(apps.web_image(prod).await, image("web", 2));

    // 6. A rollback runs no migration and no release command, and says
    // when the schema is newer than the code it brings back.
    let rolled = app.post(&format!("/v1/environments/{prod}/rollback"), owner, json!({ "deployment_id": d1 })).await;
    rolled.assert(StatusCode::CREATED, "");
    assert_eq!(rolled.body["schema_newer"], true);
    assert_eq!(rolled.body["release_command"], Value::Null);
    let d = apps.finish(uuid_at(&rolled.body, "/id"), None).await;
    assert_eq!(d["status"], "ready", "{d}");
    assert_eq!(d["migrations"]["pending"], json!([]));
    assert_eq!(apps.web_image(prod).await, image("web", 1));
    assert_eq!(c.scalar(&db_ref, TABLE_COUNT).await, 3, "a rollback never undoes a migration");

    // A token on production is held as before, now with the plan.
    let (_, token) = app.create_token(owner, ws, &["deployments:read", "deployments:write"], None).await;
    let extra = ("0006_extra.sql", "CREATE TABLE extra (id int);");
    let d7 = apps.deploy(&token, prod, 7, PLAIN, &[init, notes, drop, more, extra]).await;
    let held = apps.finish(d7, None).await;
    assert_eq!(held["status"], "awaiting_approval");
    let approval = app.get(&format!("/v1/approvals/{}", uuid_at(&held, "/approval_id")), owner).await;
    assert!(approval.body["resource"]["detail"].as_str().unwrap().contains("migrations: 0006_extra.sql"));
    app.post(&format!("/v1/approvals/{}/reject", uuid_at(&held, "/approval_id")), owner, json!({}))
        .await
        .assert(StatusCode::OK, "");
    let d = apps.finish(d7, None).await;
    assert_eq!(d["status_message"], "approval_rejected");
    assert_eq!(c.scalar(&db_ref, "SELECT count(*) FROM pg_tables WHERE tablename = 'extra'").await, 0);

    // A contract file that fails after the switch leaves the release
    // serving; the failure is recorded and audited (#27).
    let gone = ("0007_gone.sql", "ALTER TABLE missing_table DROP COLUMN x;");
    let d9 = apps.deploy(owner, prod, 9, PLAIN, &[init, notes, drop, more, gone]).await;
    let held = apps.finish(d9, None).await;
    assert_eq!(held["migrations"]["after_switch"], json!(["0007_gone.sql"]), "{held}");
    app.post_empty(&format!("/v1/approvals/{}/approve", uuid_at(&held, "/approval_id")), owner)
        .await
        .assert(StatusCode::OK, "");
    let d = apps.until(d9, None, |d| d["migrations"]["after_switch_state"] == "failed").await;
    assert_eq!(d["status"], "ready", "{d}");
    assert!(d["migrations"]["after_switch_error"].as_str().unwrap().contains("0007_gone.sql:1"), "{d}");
    assert_eq!(apps.web_image(prod).await, image("web", 9));
    let audited = c.audit_actions("deployment.migrations_applied").await;
    assert!(audited.iter().any(|e| e["metadata"]["after_switch"] == true && e["metadata"]["failed"] == true));

    // A release command must name a service the deployment releases.
    let source = json!({
        "type": "images", "images": { "web": image("web", 8) },
        "config": "[services.web]\nkind = \"web\"\n[services.api]\nkind = \"api\"\n[release]\ncommand = \"x\"\nservice = \"api\"\n",
    });
    let r = app.post(&format!("/v1/environments/{prod}/deployments"), owner, json!({ "source": source })).await;
    r.assert(StatusCode::CREATED, "");
    assert_eq!(r.body["status_message"], "config_invalid");
    assert!(r.body["status_detail"].as_str().unwrap().contains("release.service"));
    c.drop_platform(&[&db_ref]).await;
    c.drop_test_databases().await;
}

/// A deployment for a branch creates that branch's preview environment:
/// variables copied from the environment the project names, a database
/// when production has one (migrated and seeded once), removed with
/// everything it has when the branch goes or nothing happened for too long.
#[tokio::test]
async fn previews_per_branch_with_variables_database_and_removal() {
    let c = Cluster::start_with(|env| {
        env.insert("APPS_DOMAIN".to_owned(), APPS_DOMAIN.to_owned());
        env.insert("HTTP_ROUTER_IMAGE".to_owned(), "registry.example/oxarium-http-router:0.4.0".to_owned());
        env.insert("COMPUTE_DRAIN_S".to_owned(), "0".to_owned());
        env.insert("PREVIEW_LIMIT".to_owned(), "3".to_owned());
    })
    .await;
    let app = &c.app;
    let owner = &c.owner.auth;
    let ws = c.owner.workspace_id;
    oxarium_backend::compute::startup(&app.state).await.unwrap();
    let apps = Apps { c: &c, node: c.node("compute", "compute-1").await };
    let (project, prod) = app.create_project(owner, ws, "shop").await;
    let staging = app.create_environment(owner, project, "staging").await;
    let prod_db = c.ready_db(owner, prod).await;
    let prod_ref = prod_db["ref"].as_str().unwrap().to_owned();
    c.platform_schema(&prod_ref).await;
    app.put(&format!("/v1/environments/{staging}/variables/STRIPE_KEY"), owner, json!({ "value": "sk_test_123" }))
        .await
        .assert(StatusCode::OK, "");
    app.put(&format!("/v1/environments/{prod}/variables/STRIPE_KEY"), owner, json!({ "value": "sk_live_999" }))
        .await
        .assert(StatusCode::OK, "");
    app.patch(&format!("/v1/projects/{project}/deploy-settings"), owner, json!({ "preview_variables_from": staging }))
        .await
        .assert(StatusCode::OK, "");

    const CONFIG: &str = "[services.web]\nkind = \"web\"\n";
    let init = ("0001_init.sql", "CREATE TABLE items (id int PRIMARY KEY, name text);");
    let body = |branch: &str, n: u8| {
        json!({
            "source": {
                "type": "images", "images": { "web": image("web", n) }, "config": CONFIG,
                "migrations": files(&[init])["files"], "seed": "INSERT INTO items VALUES (1, 'seeded');",
            },
            "preview": { "branch": branch },
        })
    };
    let deployments = format!("/v1/environments/{prod}/deployments");
    // Only on the production environment, only for a branch name.
    app.post(&format!("/v1/environments/{staging}/deployments"), owner, body("feature/Login", 1))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    for bad in ["", "a b", "a..b", "-x"] {
        app.post(&deployments, owner, body(bad, 1)).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    }

    // A token that may deploy needs nothing else.
    let (_, token) = app.create_token(owner, ws, &["deployments:read", "deployments:write"], None).await;
    let created = app.post(&deployments, &token, body("feature/Login", 1)).await;
    created.assert(StatusCode::CREATED, "");
    let preview = uuid_at(&created.body, "/environment_id");
    assert_ne!(preview, prod);
    let d1 = uuid_at(&created.body, "/id");
    let envs = app.get(&format!("/v1/projects/{project}/environments"), owner).await;
    let env = envs.body["data"].as_array().unwrap().iter().find(|e| e["id"] == preview.to_string()).unwrap().clone();
    assert_eq!(env["name"], "feature-login");
    assert_eq!(env["kind"], "preview");
    assert_eq!(env["git_branch"], "feature/Login");
    assert_eq!(env["auto_created"], true);

    // Its database is created with it; the deployment waits for it.
    let db = app.get(&format!("/v1/environments/{preview}/database"), owner).await;
    db.assert(StatusCode::OK, "");
    assert_eq!(db.body["status"], "provisioning");
    assert_eq!(db.body["tier"], "free");
    let preview_ref = db.body["ref"].as_str().unwrap().to_owned();
    // The project summary names every environment's database, with why it waits.
    let summary = app.get(&format!("/v1/projects/{project}/summary"), owner).await;
    summary.assert(StatusCode::OK, "");
    let listed = summary.body["databases"].as_array().unwrap();
    assert_eq!(listed.len(), 2, "{}", summary.text);
    let of = |env: Uuid| listed.iter().find(|d| d["environment_id"] == env.to_string()).unwrap();
    assert_eq!(of(prod)["status"], "ready");
    assert_eq!(of(preview)["status"], "provisioning");
    assert!(of(preview).get("status_message").is_some() && of(prod)["status_message"].is_null(), "{}", summary.text);
    assert_eq!(summary.body["database"]["id"], of(prod)["id"], "the selected environment's database");
    assert_eq!(summary.body["database"]["environment_id"], prod.to_string());
    oxarium_backend::compute::controller::run_pass(&app.state).await.unwrap();
    assert_eq!(apps.deployment(d1).await["status"], "queued");
    c.pass().await;
    c.converge(&c.db_node).await;
    c.pass().await;
    c.sync_routes().await;
    c.platform_schema(&preview_ref).await;
    let d = apps.finish(d1, None).await;
    assert_eq!(d["status"], "ready", "{d}");
    assert_eq!(d["migrations"]["pending"][0]["name"], "0001_init.sql");
    assert_eq!(c.scalar(&preview_ref, "SELECT count(*) FROM items WHERE name = 'seeded'").await, 1);
    assert_eq!(c.scalar(&prod_ref, "SELECT count(*) FROM pg_tables WHERE tablename = 'items'").await, 0);
    // Variables of the named environment, never production's.
    let desired = apps.node.desired(0, 0).await.body;
    let spec = desired["instances"].as_array().unwrap().iter().find(|i| i["spec"]["image"] == image("web", 1)).unwrap();
    assert_eq!(spec["spec"]["secret_env"]["STRIPE_KEY"], "sk_test_123");
    assert!(spec["spec"]["secret_env"]["DATABASE_URL"].as_str().unwrap().contains(&preview_ref));
    assert_eq!(spec["spec"]["env"]["OXARIUM_ENVIRONMENT"], "feature-login");

    // The next deployment for the branch goes to the same environment; the
    // seed ran once.
    app.put(&format!("/v1/environments/{staging}/variables/STRIPE_KEY"), owner, json!({ "value": "changed-later" }))
        .await
        .assert(StatusCode::OK, "");
    let again = app.post(&deployments, owner, body("feature/Login", 2)).await;
    again.assert(StatusCode::CREATED, "");
    assert_eq!(uuid_at(&again.body, "/environment_id"), preview);
    let d = apps.finish(uuid_at(&again.body, "/id"), None).await;
    assert_eq!(d["status"], "ready", "{d}");
    assert_eq!(c.scalar(&preview_ref, "SELECT count(*) FROM items").await, 1);
    let desired = apps.node.desired(0, 0).await.body;
    let spec = desired["instances"].as_array().unwrap().iter().find(|i| i["spec"]["image"] == image("web", 2)).unwrap();
    assert_eq!(spec["spec"]["secret_env"]["STRIPE_KEY"], "sk_test_123", "copied once, at creation");

    // A branch whose slug is taken gets a hashed name; then the limit (3,
    // counting the hand-made `staging`).
    let third = app.post(&deployments, owner, body("staging", 3)).await;
    third.assert(StatusCode::CREATED, "");
    let third_env = uuid_at(&third.body, "/environment_id");
    assert_ne!(third_env, staging);
    let envs = app.get(&format!("/v1/projects/{project}/environments"), owner).await;
    let name = envs.body["data"].as_array().unwrap().iter().find(|e| e["id"] == third_env.to_string()).unwrap()["name"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(name.starts_with("staging-") && name.len() == 14, "{name}");
    app.post(&deployments, owner, body("one-more", 4)).await.assert(StatusCode::CONFLICT, "preview_limit");
    app.post(&format!("/v1/projects/{project}/environments"), owner, json!({ "name": "by-hand" }))
        .await
        .assert(StatusCode::CONFLICT, "preview_limit");
    // An existing preview still deploys at the limit.
    app.post(&deployments, owner, body("staging", 3)).await.assert(StatusCode::CREATED, "");

    // Deleting an auto-created preview takes its database along (no
    // confirmation); the hand-made one still refuses while it has one.
    let third_db = app.get(&format!("/v1/environments/{third_env}/database"), owner).await;
    third_db.assert(StatusCode::OK, "");
    app.delete(&format!("/v1/environments/{third_env}"), owner).await.assert(StatusCode::NO_CONTENT, "");
    app.get(&format!("/v1/environments/{third_env}/database"), owner).await.assert(StatusCode::NOT_FOUND, "not_found");
    assert!(c.audit_actions("database.deleted").await.iter().any(|e| e["resource"]["id"] == third_db.body["id"]));

    // The branch goes away (pull request closed, branch deleted).
    let fourth = app.post(&deployments, owner, body("pr/7", 5)).await;
    fourth.assert(StatusCode::CREATED, "");
    let system = oxarium_backend::service::AuditCtx::system();
    let gone = oxarium_backend::service::previews::remove_for_branch(&app.state, &system, project, "pr/7").await;
    assert!(gone.unwrap());
    assert!(
        !oxarium_backend::service::previews::remove_for_branch(&app.state, &system, project, "pr/7").await.unwrap()
    );
    app.get(&format!("/v1/deployments/{}", uuid_at(&fourth.body, "/id")), owner)
        .await
        .assert(StatusCode::NOT_FOUND, "not_found");

    // Idle: no deployment and no request for `preview_ttl_days` (7).
    assert_eq!(oxarium_backend::service::previews::expire(&app.state).await.unwrap(), 0);
    sqlx::query("UPDATE environments SET created_at = created_at - interval '8 days' WHERE project_id = $1")
        .bind(project)
        .execute(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(oxarium_backend::service::previews::expire(&app.state).await.unwrap(), 0, "it has recent deployments");
    sqlx::query("UPDATE deployments SET created_at = created_at - interval '8 days' WHERE environment_id = $1")
        .bind(preview)
        .execute(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(oxarium_backend::service::previews::expire(&app.state).await.unwrap(), 1);
    let envs = app.get(&format!("/v1/projects/{project}/environments"), owner).await;
    let names: Vec<&str> = envs.body["data"].as_array().unwrap().iter().map(|e| e["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["production", "staging"], "hand-made environments are never removed");
    let desired = apps.node.desired(0, 0).await.body;
    assert!(
        desired["instances"]
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i["desired_state"] == "stopped" || i["spec"]["env"]["OXARIUM_ENVIRONMENT"] != "feature-login"),
        "{desired}"
    );
    let removed = c.audit_actions("environment.deleted").await;
    assert!(removed.iter().any(|e| e["metadata"]["reason"] == "idle" && e["actor"]["type"] == "system"));
    assert!(removed.iter().any(|e| e["metadata"]["reason"] == "branch_gone"));
    c.drop_platform(&[&prod_ref, &preview_ref]).await;
    c.drop_test_databases().await;
}

// ====================================================================== system migrations

#[tokio::test]
async fn system_migrations_are_queued_in_order_and_their_sql_runs() {
    let c = Cluster::start().await;
    let app = &c.app;
    let auth = &c.owner.auth;
    let (_, prod) = app.create_project(auth, c.owner.workspace_id, "shop").await;
    let db = c.ready_db(auth, prod).await;
    let id = uuid_at(&db, "/id");
    let db_ref = db["ref"].as_str().unwrap().to_owned();
    c.pass().await;
    let desired = c.db_node.desired(0, 0).await.body;
    let ops: Vec<Value> = desired["operations"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|o| o["kind"] == "postgres.system_migration")
        .cloned()
        .collect();
    assert_eq!(ops.len(), 1, "{desired}");
    assert_eq!(ops[0]["params"]["name"], "0001_platform");
    // Not queued twice while pending.
    c.pass().await;
    assert_eq!(
        c.db_node.desired(0, 0).await.body["operations"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|o| o["kind"] == "postgres.system_migration")
            .count(),
        1
    );

    // The SQL runs as written (superuser, one transaction), with this
    // cluster's role names standing in for the per-database ones.
    let rename = |sql: &str| {
        sql.replace("oxarium_admin", &format!("oxr_{db_ref}_admin"))
            .replace("oxarium_system", &format!("oxr_{db_ref}_system"))
            .replace(" TO migration", &format!(" TO {}", pg_role(&db_ref, "migration")))
            .replace("AUTHORIZATION migration", &format!("AUTHORIZATION {}", pg_role(&db_ref, "migration")))
    };
    let mut admin = PgConnection::connect(&c.router.pg.url_for(&pg_database(&db_ref))).await.unwrap();
    for migration in oxarium_backend::db::migrations::MIGRATIONS.iter().filter(|m| !m.auth_only) {
        let sql = format!("BEGIN;\n{}\nCOMMIT;", rename(migration.sql));
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql.clone()))
            .execute(&mut admin)
            .await
            .unwrap_or_else(|e| panic!("{}: {e}", migration.name));
        // Idempotent.
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql)).execute(&mut admin).await.unwrap();
    }
    let owner: String =
        sqlx::query_scalar("SELECT nspowner::regrole::text FROM pg_namespace WHERE nspname = '_platform'")
            .fetch_one(&mut admin)
            .await
            .unwrap();
    assert_eq!(owner, format!("oxr_{db_ref}_admin"));
    admin.close().await.ok();
    // The migration role may record app migrations in _platform.migrations.
    let r = c
        .query(
            auth,
            id,
            json!({ "sql": "INSERT INTO _platform.migrations (name) VALUES ('app_0001')", "read_only": false }),
        )
        .await;
    r.assert(StatusCode::OK, "");
    // Locked schemas are flagged in the schema view.
    let schema = app.get(&format!("/v1/databases/{id}/schema"), auth).await;
    let platform =
        schema.body["schemas"].as_array().unwrap().iter().find(|s| s["name"] == "_platform").unwrap().clone();
    assert_eq!(platform["locked"], true);

    // Success is recorded; the next pass queues nothing more for a project DB.
    c.db_node
        .report(
            desired["generation"].as_i64().unwrap(),
            json!([]),
            json!([{ "id": ops[0]["id"], "state": "succeeded" }]),
        )
        .await
        .assert(200, "");
    c.pass().await;
    let applied: Vec<String> = sqlx::query_scalar("SELECT name FROM database_system_migrations WHERE database_id = $1")
        .bind(id)
        .fetch_all(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(applied, ["0001_platform"]);
    c.pass().await;
    let pending = c.db_node.desired(0, 0).await.body["operations"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|o| o["kind"] == "postgres.system_migration")
        .count();
    assert_eq!(pending, 0);
    for name in ["admin", "system"] {
        let mut conn = PgConnection::connect(&c.router.pg.admin_url).await.unwrap();
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP DATABASE IF EXISTS {} WITH (FORCE)", pg_database(&db_ref))))
            .execute(&mut conn)
            .await
            .ok();
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP ROLE IF EXISTS oxr_{db_ref}_{name}")))
            .execute(&mut conn)
            .await
            .ok();
    }
    c.drop_test_databases().await;
}

/// `SELECT count(*) FROM <table>` as `role`; `None` when refused.
/// The rows of `sql` as `role`, one JSON object per line, or the error.
async fn read_as(conn: &mut PgConnection, role: &str, sql: &str) -> Result<String, String> {
    let mut tx = conn.begin().await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("SET LOCAL ROLE {role}"))).execute(&mut *tx).await.unwrap();
    let rows: Result<Vec<String>, sqlx::Error> =
        sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT row_to_json(q)::text FROM ({sql}) q")))
            .fetch_all(&mut *tx)
            .await;
    tx.rollback().await.ok();
    rows.map(|r| r.join("\n")).map_err(|e| e.to_string())
}

async fn count_as(conn: &mut PgConnection, role: &str, table: &str) -> Option<i64> {
    let mut tx = conn.begin().await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("SET LOCAL ROLE {role}"))).execute(&mut *tx).await.unwrap();
    let n = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) FROM {table}"))).fetch_one(&mut *tx).await;
    tx.rollback().await.ok();
    n.ok()
}

/// Runs the pending `postgres.system_migration` of `node` as its agent would
/// (twice: every script must be idempotent), reports success and returns the
/// names in the order they were queued (one operation holds all pending
/// ones, database.md "System migrations").
async fn run_system_migrations(c: &Cluster, node: &SimAgent, db_ref: &str) -> Vec<String> {
    let rename = |sql: &str| {
        let mut sql = sql
            .replace("oxarium_admin", &format!("oxr_{db_ref}_admin"))
            .replace("oxarium_system", &format!("oxr_{db_ref}_system"))
            .replace(" TO migration", &format!(" TO {}", pg_role(db_ref, "migration")))
            .replace("AUTHORIZATION migration", &format!("AUTHORIZATION {}", pg_role(db_ref, "migration")));
        for role in ["platform", "readonly", "migration", "app", "auth_reader"] {
            sql = sql
                .replace(&format!("\"{role}\""), &format!("\"{}\"", pg_role(db_ref, role)))
                .replace(&format!("'{role}'"), &format!("'{}'", pg_role(db_ref, role)));
        }
        sql
    };
    let mut names = Vec::new();
    for _ in 0..10 {
        c.pass().await;
        let desired = node.desired(0, 0).await.body;
        let ops: Vec<Value> = desired["operations"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|o| o["kind"] == "postgres.system_migration")
            .cloned()
            .collect();
        let Some(op) = ops.first() else { return names };
        assert_eq!(ops.len(), 1, "one at a time: {desired}");
        let name = op["params"]["name"].as_str().unwrap().to_owned();
        let sql = rename(op["params"]["sql"].as_str().unwrap());
        assert!(!sql.contains("{{"), "{name}: placeholders are rendered");
        let batch: Vec<String> =
            sql.lines().filter_map(|l| l.strip_prefix("-- oxarium:system_migration ")).map(str::to_owned).collect();
        // (A restored database's with the instance behind it.)
        let last = batch.last().map(String::as_str);
        assert_eq!(last, name.split('.').next(), "the operation is named after the last: {batch:?}");
        let mut admin = PgConnection::connect(&c.router.pg.url_for(&pg_database(db_ref))).await.unwrap();
        // What the agent's bootstrap creates before any system migration.
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'oxr_{db_ref}_admin') THEN \
             CREATE ROLE oxr_{db_ref}_admin NOLOGIN; END IF; END $$; \
             CREATE SCHEMA IF NOT EXISTS _platform AUTHORIZATION oxr_{db_ref}_admin; \
             CREATE TABLE IF NOT EXISTS _platform.system_migrations (name text PRIMARY KEY, \
             applied_at timestamptz NOT NULL DEFAULT now())"
        )))
        .execute(&mut admin)
        .await
        .unwrap();
        // The agent runs nothing under a name the database has, and records the name after it ran.
        let there: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM _platform.system_migrations WHERE name = $1)")
                .bind(&name)
                .fetch_one(&mut admin)
                .await
                .unwrap();
        if !there {
            // Each script twice, right after itself (the agent never reruns an
            // earlier one after a later one applied).
            for part in common::stack::batch_parts(&sql) {
                for _ in 0..2 {
                    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("BEGIN;\n{part}\nCOMMIT;")))
                        .execute(&mut admin)
                        .await
                        .unwrap_or_else(|e| panic!("{name}: {e}"));
                }
            }
            sqlx::query("INSERT INTO _platform.system_migrations (name) VALUES ($1)")
                .bind(&name)
                .execute(&mut admin)
                .await
                .unwrap();
        }
        admin.close().await.ok();
        node.report(
            desired["generation"].as_i64().unwrap(),
            json!([]),
            json!([{ "id": op["id"], "state": "succeeded" }]),
        )
        .await
        .assert(200, "");
        names.extend(batch);
    }
    panic!("system migrations do not end: {names:?}");
}

/// How many system migrations are recorded here for a database.
async fn migrations_recorded(c: &Cluster, id: Uuid) -> usize {
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM database_system_migrations WHERE database_id = $1")
        .bind(id)
        .fetch_one(&c.app.db)
        .await
        .unwrap();
    usize::try_from(n).unwrap()
}

/// Its backups may end before the system migrations of the last minutes, which are recorded here
/// already; and one later in the list may be there while an earlier one is not (an update adds to
/// the middle). So after a restore each is looked up in the database itself.
#[tokio::test]
async fn a_restored_database_gets_the_system_migrations_its_backups_lack() {
    use oxarium_backend::enduser::schema::{ADMIN, WRITERS};
    let c = Cluster::start().await;
    let app = &c.app;
    let auth = &c.owner.auth;
    let ws = c.owner.workspace_id;
    let r = app.post_empty(&format!("/v1/workspaces/{ws}/database"), auth).await;
    r.assert(StatusCode::CREATED, "");
    let id = uuid_at(&r.body, "/id");
    let db_ref = r.body["ref"].as_str().unwrap().to_owned();
    c.pass().await;
    c.converge(&c.db_node).await;
    c.pass().await;
    sqlx::query("INSERT INTO workspace_auth (workspace_id, enabled) VALUES ($1, true)")
        .bind(ws)
        .execute(&app.owner_db)
        .await
        .unwrap();
    let mut conn = app.db.acquire().await.unwrap();
    oxarium_backend::service::databases::ensure_platform_credential(&mut conn, &app.state, id).await.unwrap();
    drop(conn);
    let all = run_system_migrations(&c, &c.db_node, &db_ref).await;
    assert!(all.iter().any(|n| n == ADMIN) && all.last().is_some_and(|n| n != WRITERS), "{all:?}");
    assert_eq!(migrations_recorded(&c, id).await, all.len());

    // A move stops it cleanly first: nothing is lost, nothing goes out again.
    let second = c.node("db-free", "db-2").await;
    let target = json!({ "node_id": second.node_id.unwrap() });
    app.post(&format!("/v1/admin/databases/{id}/move"), auth, target).await.assert(StatusCode::OK, "");
    c.pass().await;
    c.converge(&c.db_node).await;
    c.pass().await;
    c.converge(&second).await;
    c.pass().await;
    let moved = c.admin_db(id).await;
    assert_eq!((&moved["status"], &moved["node_id"]), (&json!("ready"), &json!(second.node_id)), "{moved}");
    assert_eq!(migrations_recorded(&c, id).await, all.len());

    // Its server is lost before the last update's migrations reached the backups.
    sqlx::query("UPDATE nodes SET last_report_at = now() - interval '10 minutes' WHERE id = $1")
        .bind(second.node_id)
        .execute(&app.db)
        .await
        .unwrap();
    health::run_once(&app.state).await.unwrap();
    c.pass().await;
    let path = format!("/v1/admin/nodes/{}/restore-elsewhere", second.node_id.unwrap());
    app.post(&path, auth, json!({})).await.assert(StatusCode::OK, "");
    c.pass().await;
    let mut admin = PgConnection::connect(&c.router.pg.url_for(&pg_database(&db_ref))).await.unwrap();
    sqlx::query("ALTER TABLE auth.consents DROP COLUMN made_by").execute(&mut admin).await.unwrap();
    sqlx::query("DELETE FROM _platform.system_migrations WHERE name = ANY($1)")
        .bind([ADMIN, WRITERS].map(str::to_owned))
        .execute(&mut admin)
        .await
        .unwrap();
    c.converge(&c.db_node).await;
    c.pass().await;
    let back = c.admin_db(id).await;
    assert_eq!((&back["status"], &back["node_id"]), (&json!("ready"), &json!(c.db_node.node_id)), "{back}");
    assert_eq!(migrations_recorded(&c, id).await, 0, "only the database knows");
    assert_eq!(run_system_migrations(&c, &c.db_node, &db_ref).await, all);
    let there: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM information_schema.columns \
          WHERE table_schema = 'auth' AND table_name = 'consents' AND column_name = 'made_by'",
    )
    .fetch_one(&mut admin)
    .await
    .unwrap();
    assert_eq!(there, 1, "what the backups lacked was applied");
    let names: Vec<String> = sqlx::query_scalar("SELECT name FROM _platform.system_migrations ORDER BY name")
        .fetch_all(&mut admin)
        .await
        .unwrap();
    assert!(all.iter().all(|n| names.contains(n)), "{names:?}");
    assert_eq!(migrations_recorded(&c, id).await, all.len(), "the operation's own name is none of them");
    assert_eq!(run_system_migrations(&c, &c.db_node, &db_ref).await, Vec::<String>::new(), "nothing more");

    // Back to an earlier moment, in place: the same.
    c.pg_block.lock().unwrap()["backups"] = json!([
        { "name": "base_A", "started_at": "2026-12-01T00:00:00Z", "finished_at": "2026-12-01T00:05:00Z", "size_bytes": 1000 },
    ]);
    c.converge(&c.db_node).await;
    let body = json!({ "target": { "backup": "base_A" }, "confirm_name": db_ref });
    app.post(&format!("/v1/databases/{id}/restore/in-place"), auth, body).await.assert(StatusCode::OK, "");
    c.pass().await;
    c.converge(&c.db_node).await;
    c.pass().await;
    assert_eq!(c.get_db(id).await["status"], "ready");
    assert_eq!(migrations_recorded(&c, id).await, 0);
    assert_eq!(run_system_migrations(&c, &c.db_node, &db_ref).await, all);
    assert_eq!(migrations_recorded(&c, id).await, all.len());
    admin.close().await.ok();
    c.drop_test_databases().await;
}

/// A new router fetches its routes before its first report, so without the roles an older one would
/// refuse. On a restored server the gate for these is open already (it is in the backup, the routers'
/// reports are not), and the databases may all be running by then: the report itself has to give it
/// the rest, or nobody signs in until something else changes the routes.
#[tokio::test]
async fn a_routers_first_report_gives_it_the_whole_routes() {
    let c = Cluster::start().await;
    let app = &c.app;
    let r = app.post_empty(&format!("/v1/workspaces/{}/database", c.owner.workspace_id), &c.owner.auth).await;
    r.assert(StatusCode::CREATED, "");
    let id = uuid_at(&r.body, "/id");
    let db_ref = r.body["ref"].as_str().unwrap().to_owned();
    c.pass().await;
    c.converge(&c.db_node).await;
    c.pass().await;
    let mut conn = app.db.acquire().await.unwrap();
    assert!(oxarium_backend::service::databases::ensure_platform_credential(&mut conn, &app.state, id).await.unwrap());
    drop(conn);
    c.pass().await;
    let report = json!({ "router_version": "0.5.0", "databases": [] });
    let has_role = |routes: &Value| route(routes, &db_ref)["roles"].get("platform").is_some();
    c.sim.call("POST", "/agent/v1/router/report", Some(&report)).await.assert(204, "");
    assert!(has_role(&c.sync_routes().await), "the gate is open");

    sqlx::query("DELETE FROM router_reports").execute(&app.owner_db).await.unwrap();
    let routes = c.sync_routes().await;
    assert!(route(&routes, &db_ref)["roles"].get("app").is_some() && !has_role(&routes), "no report yet: {routes}");
    let since = routes["generation"].as_i64().unwrap();
    c.sim.routes(since, 0).await.assert(204, "");
    c.sim.call("POST", "/agent/v1/router/report", Some(&report)).await.assert(204, "");
    let r = c.sim.routes(since, 0).await;
    r.assert(200, "");
    assert!(has_role(&r.body), "{}", r.body);

    // The next ones, with the same version, are no reason to fetch them again.
    let since = r.body["generation"].as_i64().unwrap();
    c.sim.call("POST", "/agent/v1/router/report", Some(&report)).await.assert(204, "");
    c.sim.routes(since, 0).await.assert(204, "");
    c.drop_test_databases().await;
}

#[tokio::test]
async fn auth_schemas_are_created_when_sign_in_is_enabled() {
    let c = Cluster::start().await;
    let app = &c.app;
    let ws = c.owner.workspace_id;
    let r = app.post_empty(&format!("/v1/workspaces/{ws}/database"), &c.owner.auth).await;
    r.assert(StatusCode::CREATED, "");
    let id = uuid_at(&r.body, "/id");
    let db_ref = r.body["ref"].as_str().unwrap().to_owned();
    c.pass().await;
    c.converge(&c.db_node).await;
    c.pass().await;
    assert_eq!(c.get_db(id).await["status"], "ready");

    // Without end-user sign-in only the iteration-3 schemas.
    assert_eq!(
        run_system_migrations(&c, &c.db_node, &db_ref).await,
        ["0001_platform", "0002_workspace_schemas", "0003_workspace_users_view_read"]
    );
    // The table viewer lists what it can read: `auth` with only its users
    // view, nothing of the other locked schemas; opening and querying the
    // view works, writing to `auth` stays refused.
    let auth = &c.owner.auth;
    c.sync_routes().await;
    let schema = app.get(&format!("/v1/databases/{id}/schema"), auth).await;
    schema.assert(StatusCode::OK, "");
    let schemas = schema.body["schemas"].as_array().unwrap();
    let listed = |name: &str| schemas.iter().find(|s| s["name"] == name);
    let auth_schema = listed("auth").expect("auth is listed");
    assert_eq!(auth_schema["locked"], true);
    let tables: Vec<&str> =
        auth_schema["tables"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(tables, ["users_view"]);
    for hidden in ["billing", "ledger", "auth_private"] {
        assert!(listed(hidden).is_none(), "{hidden} is not readable, so not listed");
    }
    let r =
        c.query(auth, id, json!({ "sql": "SELECT id, email FROM auth.users_view LIMIT 10", "read_only": true })).await;
    r.assert(StatusCode::OK, "");
    let r = c.query(auth, id, json!({ "sql": "CREATE TABLE auth.intruder (id int)", "read_only": false })).await;
    assert!(r.text.contains("42501"), "writing to auth stays denied: {}", r.text);

    // Sign-in turned on (what `PUT /v1/workspaces/{id}/auth` stores): the
    // `platform` credential and the auth migrations, in order.
    sqlx::query("INSERT INTO workspace_auth (workspace_id, enabled) VALUES ($1, true)")
        .bind(ws)
        .execute(&app.owner_db)
        .await
        .unwrap();
    let mut conn = app.db.acquire().await.unwrap();
    assert!(oxarium_backend::service::databases::ensure_platform_credential(&mut conn, &app.state, id).await.unwrap());
    assert!(!oxarium_backend::service::databases::ensure_platform_credential(&mut conn, &app.state, id).await.unwrap());
    drop(conn);
    // The spec's roles and the routers' logins never carry `platform`; the
    // routes snapshot has its upstream key (trusted mode on `control`).
    c.pass().await;
    let desired = c.db_node.desired(0, 0).await.body;
    assert!(!desired.to_string().contains("\"platform\""), "{desired}");
    let route_of = |routes: &Value| {
        routes["databases"].as_array().unwrap().iter().find(|d| d["ref"] == db_ref.as_str()).unwrap().clone()
    };
    // A router that has not reported, or reports a version older than the
    // one that understands the role, never gets `roles.platform`: it would
    // refuse the whole database entry (auth.md "Rollout without downtime").
    let route = route_of(&c.sync_routes().await);
    assert!(route["roles"].get("app").is_some(), "{route}");
    assert!(route["roles"].get("platform").is_none(), "no report yet: {route}");
    let report = |version: &str| json!({ "router_version": version, "databases": [] });
    c.sim.call("POST", "/agent/v1/router/report", Some(&report("0.3.0"))).await.assert(204, "");
    let routes = c.sync_routes().await;
    assert!(route_of(&routes)["roles"].get("platform").is_none(), "old router: {routes}");
    let old_generation = routes["generation"].as_i64().unwrap();
    // Every router (the only one) understands it: a new generation carries it.
    c.sim.call("POST", "/agent/v1/router/report", Some(&report("0.4.0"))).await.assert(204, "");
    let routes = c.sync_routes().await;
    assert!(routes["generation"].as_i64().unwrap() > old_generation, "the gate bumps the generation");
    let route = route_of(&routes);
    assert!(route["roles"].get("platform").is_some(), "{route}");
    assert!(!route["logins"].as_array().unwrap().iter().any(|l| l["user"] == "platform"), "{route}");
    // A rollback to an old router closes the gate again.
    c.sim.call("POST", "/agent/v1/router/report", Some(&report("0.3.9"))).await.assert(204, "");
    let routes = c.sync_routes().await;
    assert!(route_of(&routes)["roles"].get("platform").is_none(), "rolled back: {routes}");
    c.sim.call("POST", "/agent/v1/router/report", Some(&report("0.4.1"))).await.assert(204, "");
    assert!(route_of(&c.sync_routes().await)["roles"].get("platform").is_some());
    let listed = c.get_db(id).await;
    assert!(!listed.to_string().contains("platform"), "not a tenant role: {listed}");

    assert_eq!(
        run_system_migrations(&c, &c.db_node, &db_ref).await,
        [
            "auth_0001_platform_role",
            oxarium_backend::enduser::schema::SCHEMA,
            oxarium_backend::enduser::schema::SIGN_IN,
            oxarium_backend::enduser::schema::USERS,
            oxarium_backend::enduser::schema::ACCOUNTS,
            oxarium_backend::enduser::schema::ACCOUNT_EVENTS,
            oxarium_backend::enduser::schema::WITHDRAWN,
            oxarium_backend::enduser::schema::PREVIEW_METADATA,
            oxarium_backend::enduser::schema::ADMIN,
            oxarium_backend::enduser::schema::WRITERS,
            oxarium_backend::enduser::schema::FACTORS,
            oxarium_backend::enduser::schema::MOVED,
            oxarium_backend::enduser::schema::PASSKEYS,
            oxarium_backend::enduser::schema::NOT_ME,
            "billing_0001_ledger",
            oxarium_backend::billing::schema::LATEST,
            oxarium_backend::db::migrations::VIEWS_BARRIER,
            oxarium_backend::db::migrations::VIEWS_PROJECTS,
            oxarium_backend::db::migrations::VIEWS_PRODUCTION,
            oxarium_backend::db::migrations::PREVIEW_LEDGERS,
            oxarium_backend::enduser::schema::WITHDRAWN_VIEWS,
            oxarium_backend::db::migrations::ENDED_ACCOUNTS
        ]
    );
    assert_eq!(run_system_migrations(&c, &c.db_node, &db_ref).await, Vec::<String>::new(), "nothing more");

    // What each role may see.
    let mut admin = PgConnection::connect(&c.router.pg.url_for(&pg_database(&db_ref))).await.unwrap();
    let platform = pg_role(&db_ref, "platform");
    let readonly = pg_role(&db_ref, "readonly");
    let app_role = pg_role(&db_ref, "app");
    let (login, member): (bool, bool) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT rolcanlogin, pg_has_role('{platform}', 'oxr_{db_ref}_system', 'member') FROM pg_roles \
          WHERE rolname = '{platform}'"
    )))
    .fetch_one(&mut admin)
    .await
    .unwrap();
    assert!(login && member);
    // The slots of `reserved_connections` (Postgres 16+; migrations run as superuser here).
    let reserved: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT pg_has_role('{platform}', 'pg_use_reserved_connections', 'member')"
    )))
    .fetch_one(&mut admin)
    .await
    .unwrap();
    assert!(reserved, "platform may use the reserved connection slots");
    // Every view a tenant role may be granted is a security barrier.
    let open: Vec<String> = sqlx::query_scalar(
        "SELECT n.nspname || '.' || c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
          WHERE c.relkind = 'v' AND n.nspname IN ('auth', 'billing', 'ledger') \
            AND NOT coalesce(c.reloptions @> ARRAY['security_barrier=true'], false) ORDER BY 1",
    )
    .fetch_all(&mut admin)
    .await
    .unwrap();
    assert_eq!(open, Vec::<String>::new(), "views without security_barrier");
    let barriers: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
          WHERE c.relkind = 'v' AND n.nspname IN ('auth', 'billing', 'ledger')",
    )
    .fetch_one(&mut admin)
    .await
    .unwrap();
    assert!(barriers >= 8, "the views of auth, billing and ledger: {barriers}");
    let user_id = Uuid::now_v7();
    let as_role = |role: &str, sql: &str| format!("BEGIN; SET LOCAL ROLE {role}; {sql}; COMMIT;");
    // `platform` writes users and their secrets (row security lets it through).
    sqlx::raw_sql(sqlx::AssertSqlSafe(as_role(
        &platform,
        &format!(
            "INSERT INTO auth.users (id, email, email_verified) VALUES ('{user_id}', 'ana@example.com', true); \
             INSERT INTO auth_private.passwords (user_id, hash) VALUES ('{user_id}', '$argon2id$x')"
        ),
    )))
    .execute(&mut admin)
    .await
    .unwrap();
    for role in [&readonly, &app_role] {
        // Refused, or (the test kit makes `app` a member of pg_read_all_data,
        // production does not) no row through row security.
        for table in ["auth_private.passwords", "auth.users"] {
            let seen = count_as(&mut admin, role, table).await;
            assert!(!matches!(seen, Some(n) if n > 0), "{role} must not read {table}: {seen:?}");
        }
        assert_eq!(count_as(&mut admin, role, "auth.users_view").await, Some(1), "{role} reads the users view");
    }
    assert_eq!(count_as(&mut admin, &readonly, "auth_private.passwords").await, None, "no grant to readonly");
    assert_eq!(count_as(&mut admin, &platform, "auth_private.passwords").await, Some(1));

    // Accounts (auth_0005): a consent written the old way gets the user's
    // address; a holder without a person; one account per address and per
    // subject in a project.
    let (project, holder) = (Uuid::now_v7(), Uuid::now_v7());
    sqlx::raw_sql(sqlx::AssertSqlSafe(as_role(
        &platform,
        &format!(
            "INSERT INTO auth.consents (user_id, project_id) VALUES ('{user_id}', '{project}'); \
             INSERT INTO auth.users (id, email) VALUES ('{holder}', NULL); \
             INSERT INTO auth.consents (user_id, project_id, subject, email, is_anonymous) \
                  VALUES ('{holder}', '{project}', '{holder}', NULL, true); \
             INSERT INTO auth_private.project_passwords (project_id, user_id, hash) \
                  VALUES ('{project}', '{holder}', '$argon2id$y'); \
             INSERT INTO auth_private.challenges (id, kind, project_id, email, code_hash, expires_at) \
                  VALUES ('{holder}', 'signup', '{project}', 'ana@example.com', '\\x00', now() + interval '1 hour')"
        ),
    )))
    .execute(&mut admin)
    .await
    .unwrap();
    let (email, confirmed_by): (Option<String>, Option<String>) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT email, confirmed_by FROM auth.consents WHERE user_id = '{user_id}'"
    )))
    .fetch_one(&mut admin)
    .await
    .unwrap();
    assert_eq!((email.as_deref(), confirmed_by.as_deref()), (Some("ana@example.com"), Some("inside")));
    for twice in [
        format!(
            "INSERT INTO auth.users (id, email) VALUES ('{project}', NULL); \
             INSERT INTO auth.consents (user_id, project_id, email) \
                  VALUES ('{project}', '{project}', 'ana@example.com')"
        ),
        format!(
            "INSERT INTO auth.users (id, email) VALUES ('{project}', NULL); \
             INSERT INTO auth.consents (user_id, project_id, subject) VALUES ('{project}', '{project}', '{holder}')"
        ),
    ] {
        let refused = sqlx::raw_sql(sqlx::AssertSqlSafe(as_role(&platform, &twice))).execute(&mut admin).await;
        assert!(refused.is_err(), "unique in its project: {twice}");
        sqlx::raw_sql("ROLLBACK").execute(&mut admin).await.ok();
    }
    for table in ["auth_private.project_passwords", "auth_private.challenges"] {
        assert_eq!(count_as(&mut admin, &readonly, table).await, None, "no grant to readonly on {table}");
        assert_eq!(count_as(&mut admin, &platform, table).await, Some(1), "{table}");
    }
    assert_eq!(count_as(&mut admin, &readonly, "auth_private.account_events").await, None);
    assert_eq!(count_as(&mut admin, &platform, "auth_private.account_events").await, Some(0));

    // A project's login reads the accounts of its project only: project A
    // has ana and the holder; project B has bob, who is nowhere in A, and
    // wrote an entry for ana in a shared ledger.
    let (other, bob) = (Uuid::now_v7(), Uuid::now_v7());
    let (role_a, role_b) = (format!("project_a{db_ref}"), format!("project_b{db_ref}"));
    let reader = pg_role(&db_ref, "auth_reader");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE ROLE {role_a} NOLOGIN; CREATE ROLE {role_b} NOLOGIN; GRANT {reader} TO {role_a}, {role_b}"
    )))
    .execute(&mut admin)
    .await
    .unwrap();
    let attribute = Uuid::now_v7();
    sqlx::raw_sql(sqlx::AssertSqlSafe(as_role(
        &platform,
        &format!(
            "INSERT INTO auth.project_roles (role, project_id) \
                  VALUES ('{role_a}', '{project}'), ('{role_b}', '{other}'); \
             INSERT INTO auth.users (id, email, email_verified) VALUES ('{bob}', 'b-only@example.com', true); \
             INSERT INTO auth.consents (user_id, project_id) VALUES ('{bob}', '{other}'), ('{user_id}', '{other}'); \
             INSERT INTO auth.attributes (id, name, type, scope) VALUES ('{attribute}', 'level', 'json', 'workspace'); \
             INSERT INTO auth.user_attributes (user_id, attribute_id, value) \
                  VALUES ('{user_id}', '{attribute}', '1'), ('{bob}', '{attribute}', '\"secret-b-value\"'); \
             INSERT INTO ledger.definitions (name, scope) VALUES ('coins', 'workspace'); \
             INSERT INTO ledger.accounts (ledger, user_id, balance) \
                  VALUES ('coins', '{user_id}', 5), ('coins', '{bob}', 7); \
             INSERT INTO ledger.entries (id, ledger, user_id, direction, amount, balance_after, idempotency_key, \
                                         request_hash, reason, reference, project_id, actor) \
                  VALUES ('{}', 'coins', '{user_id}', 'credit', 5, 5, 'k1', '\\x00', 'b-reason', 'b-reference', \
                          '{other}', 'test'), \
                         ('{}', 'coins', '{bob}', 'credit', 7, 7, 'k2', '\\x00', 'b-reason', 'b-reference', \
                          '{other}', 'test')",
            Uuid::now_v7(),
            Uuid::now_v7()
        ),
    )))
    .execute(&mut admin)
    .await
    .unwrap();
    let (bob_text, other_text) = (bob.to_string(), other.to_string());
    let marks_of_b = ["b-only", "secret-b-value", "b-reason", "b-reference", &bob_text, &other_text];
    for view in [
        "auth.users_view",
        "auth.user_attributes_view",
        "auth.project_users_view",
        "ledger.balances_view",
        "ledger.entries_view",
    ] {
        let all = read_as(&mut admin, &role_a, &format!("SELECT * FROM {view}")).await.unwrap();
        assert!(!all.is_empty(), "{view}: project A reads its own");
        for b in &marks_of_b {
            assert!(!all.contains(b), "{view} shows project B's {b}: {all}");
        }
        // Casting every column in the reader's own condition: an error names
        // only a value of A.
        let columns = read_as(
            &mut admin,
            &platform,
            &format!(
                "SELECT attname::text AS name FROM pg_attribute WHERE attrelid = '{view}'::regclass AND attnum > 0"
            ),
        )
        .await
        .unwrap();
        for column in columns.lines() {
            let column: Value = serde_json::from_str(column).unwrap();
            let column = column["name"].as_str().unwrap();
            let answer =
                read_as(&mut admin, &role_a, &format!("SELECT 1 FROM {view} WHERE ({column})::text::int = 0")).await;
            let text = answer.unwrap_or_else(|e| e);
            for b in &marks_of_b {
                assert!(!text.contains(b), "{view}.{column} leaks project B's {b}: {text}");
            }
        }
    }
    let ana_in_b = read_as(&mut admin, &role_b, "SELECT reason, reference, project_id FROM ledger.entries_view").await;
    assert!(ana_in_b.unwrap().contains("b-reason"), "B reads its own entries in full");
    let masked = "SELECT reason, reference, payment_id, project_id FROM ledger.entries_view";
    assert_eq!(
        read_as(&mut admin, &role_a, masked).await.unwrap(),
        r#"{"reason":null,"reference":null,"payment_id":null,"project_id":null}"#,
        "another project's entry: amounts only"
    );
    let people = read_as(&mut admin, &readonly, "SELECT email FROM auth.users_view ORDER BY email").await.unwrap();
    assert_eq!(people, "{\"email\":\"ana@example.com\"}\n{\"email\":\"b-only@example.com\"}", "people, no holder");
    let unnamed = format!("project_c{db_ref}");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE ROLE {unnamed} NOLOGIN; GRANT {reader} TO {unnamed}")))
        .execute(&mut admin)
        .await
        .unwrap();
    let unnamed_reads = read_as(&mut admin, &unnamed, "SELECT * FROM auth.users_view").await.unwrap();
    assert_eq!(unnamed_reads, "", "a role no project names reads no account");
    // People are for the workspace's own logins by name: any other member
    // of the group reads nothing anywhere.
    let stranger = format!("preview_x{db_ref}");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE ROLE {stranger} NOLOGIN; GRANT {reader} TO {stranger}")))
        .execute(&mut admin)
        .await
        .unwrap();
    for view in [
        "auth.users_view",
        "auth.user_attributes_view",
        "auth.project_users_view",
        "ledger.balances_view",
        "ledger.entries_view",
        "billing.payments_view",
        "billing.subscriptions_view",
        "billing.entitlements_view",
    ] {
        let rows = read_as(&mut admin, &stranger, &format!("SELECT * FROM {view}")).await;
        assert_eq!(rows.as_deref(), Ok(""), "{view} as a role of neither kind");
    }
    // A preview login reads only the accounts that signed in on a preview.
    let preview = format!("{role_a}_preview");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE ROLE {preview} NOLOGIN; GRANT {reader} TO {preview}")))
        .execute(&mut admin)
        .await
        .unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(as_role(
        &platform,
        &format!("INSERT INTO auth.project_roles (role, project_id, preview) VALUES ('{preview}', '{project}', true)"),
    )))
    .execute(&mut admin)
    .await
    .unwrap();
    for view in ["auth.users_view", "auth.project_users_view", "ledger.balances_view", "ledger.entries_view"] {
        let rows = read_as(&mut admin, &preview, &format!("SELECT * FROM {view}")).await;
        assert_eq!(rows.as_deref(), Ok(""), "{view}: nobody signed in on a preview yet");
    }
    sqlx::raw_sql(sqlx::AssertSqlSafe(as_role(
        &platform,
        &format!("UPDATE auth.consents SET preview_seen_at = now() WHERE user_id = '{holder}'"),
    )))
    .execute(&mut admin)
    .await
    .unwrap();
    let seen = read_as(&mut admin, &preview, "SELECT id FROM auth.users_view").await.unwrap();
    assert_eq!(seen, format!("{{\"id\":\"{holder}\"}}"), "only the account seen on a preview");
    let full = read_as(&mut admin, &role_a, "SELECT count(*) AS n FROM auth.users_view").await.unwrap();
    assert_eq!(full, "{\"n\":2}", "production still reads every account of A");

    // Money of previews and production stays apart (billing.md: each login
    // reads its own kind of environment): ana paid, subscribed and was given
    // access in production, and paid with a test card at a preview, where a
    // guest without an account paid too.
    let (production, preview_env, product) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
    let [paid_live, paid_test, paid_guest, sub_live, sub_test, grant_live, grant_test] =
        std::array::from_fn::<Uuid, 7, _>(|_| Uuid::now_v7());
    let payment = |id: Uuid, environment: Uuid, user: &str, mode: &str| {
        format!(
            "INSERT INTO billing.payments (id, project_id, environment_id, reference, status, mode, amount, currency, \
                                           product_id, product_key, product_name, kind, price_version, user_id, \
                                           expires_at, paid_at) \
                  VALUES ('{id}', '{project}', '{environment}', 'ref-{id}', 'paid', '{mode}', 1000, 'IDR', \
                          '{product}', 'pro', 'Pro', 'one_time', 1, {user}, now() + interval '1 day', now())"
        )
    };
    let ana = format!("'{user_id}'");
    sqlx::raw_sql(sqlx::AssertSqlSafe(as_role(
        &platform,
        &[
            payment(paid_live, production, &ana, "live"),
            payment(paid_test, preview_env, &ana, "test"),
            payment(paid_guest, preview_env, "NULL", "test"),
            format!(
                "INSERT INTO billing.subscriptions (id, project_id, environment_id, user_id, product_id, interval, \
                                                    entitlement, current_period_end) \
                      VALUES ('{sub_live}', '{project}', '{production}', '{user_id}', '{product}', 'month', 'pro', \
                              now() + interval '30 days'), \
                             ('{sub_test}', '{project}', '{preview_env}', '{user_id}', '{product}', 'month', 'pro', \
                              now() + interval '30 days')"
            ),
            format!(
                "INSERT INTO billing.entitlements (id, project_id, environment_id, user_id, entitlement, source) \
                      VALUES ('{grant_live}', '{project}', '{production}', '{user_id}', 'pro', 'manual'), \
                             ('{grant_test}', '{project}', '{preview_env}', '{user_id}', 'beta', 'payment')"
            ),
        ]
        .join("; "),
    )))
    .execute(&mut admin)
    .await
    .unwrap();
    let money = [
        ("billing.payments_view", "SELECT id FROM billing.payments_view ORDER BY id"),
        ("billing.subscriptions_view", "SELECT id FROM billing.subscriptions_view ORDER BY id"),
        ("billing.entitlements_view", "SELECT entitlement AS id FROM billing.entitlements_view ORDER BY 1"),
    ];
    // Without the production environment named, neither login reads any.
    for role in [&role_a, &preview] {
        for (view, sql) in money {
            assert_eq!(read_as(&mut admin, role, sql).await.as_deref(), Ok(""), "{view} as {role}, column null");
        }
    }
    // The migration's own script fills the column (rendered for this
    // workspace) in the transaction that changes the views; run again, it
    // changes nothing else.
    let views = oxarium_backend::db::migrations::MIGRATIONS
        .iter()
        .find(|m| m.name == oxarium_backend::db::migrations::VIEWS_PRODUCTION)
        .unwrap();
    let rendered = oxarium_backend::db::migrations::render(views, None, Some(&[(project, production)])).unwrap();
    let rendered = rendered.replace("oxarium_system", &format!("oxr_{db_ref}_system"));
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("BEGIN;\n{rendered}\nCOMMIT;"))).execute(&mut admin).await.unwrap();
    let ids = |ids: &[Uuid]| {
        let mut ids: Vec<String> = ids.iter().map(|id| format!("{{\"id\":\"{id}\"}}")).collect();
        ids.sort();
        ids.join("\n")
    };
    let pro = "{\"id\":\"pro\"}";
    let beta = "{\"id\":\"beta\"}";
    for (role, expected) in [
        (&role_a, [ids(&[paid_live]), ids(&[sub_live]), pro.to_owned()]),
        (&preview, [ids(&[paid_test, paid_guest]), ids(&[sub_test]), beta.to_owned()]),
    ] {
        for ((view, sql), want) in money.iter().zip(expected) {
            assert_eq!(read_as(&mut admin, role, sql).await.unwrap(), want, "{view} as {role}");
        }
    }
    let filled: Vec<Option<Uuid>> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT production_environment_id FROM auth.project_roles WHERE project_id = '{project}' ORDER BY preview"
    )))
    .fetch_all(&mut admin)
    .await
    .unwrap();
    assert_eq!(filled, [Some(production), Some(production)], "both logins of the project");
    // An app asks for one user's grants on every request: with many other
    // users' grants, production's login still reads by the index.
    sqlx::raw_sql(sqlx::AssertSqlSafe(as_role(
        &platform,
        &format!(
            "INSERT INTO billing.entitlements (id, project_id, environment_id, user_id, entitlement, source) \
             SELECT gen_random_uuid(), '{project}', '{production}', gen_random_uuid(), 'pro', 'manual' \
               FROM generate_series(1, 20000)"
        ),
    )))
    .execute(&mut admin)
    .await
    .unwrap();
    sqlx::raw_sql("ANALYZE billing.entitlements; ANALYZE auth.consents; ANALYZE auth.project_roles")
        .execute(&mut admin)
        .await
        .unwrap();
    let mut tx = admin.begin().await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("SET LOCAL ROLE {role_a}"))).execute(&mut *tx).await.unwrap();
    let plan: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "EXPLAIN SELECT entitlement FROM billing.entitlements_view WHERE user_id = '{user_id}'"
    )))
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    tx.rollback().await.unwrap();
    let plan = plan.join("\n");
    assert!(plan.contains("entitlements_user_idx"), "by the index: {plan}");
    assert!(!plan.contains("Seq Scan on entitlements"), "not the whole table: {plan}");
    assert_eq!(
        read_as(
            &mut admin,
            &role_a,
            &format!("SELECT entitlement FROM billing.entitlements_view WHERE user_id = '{user_id}'")
        )
        .await
        .unwrap(),
        "{\"entitlement\":\"pro\"}",
        "still ana's own"
    );

    // Bans: a person's that ended a minute ago reads `active`, one without
    // an end stays `banned`, and a project's own shows in that project only.
    sqlx::raw_sql(sqlx::AssertSqlSafe(as_role(
        &platform,
        &format!(
            "UPDATE auth.users SET status = 'banned', banned_until = now() - interval '1 minute' \
              WHERE id = '{user_id}'; \
             UPDATE auth.users SET status = 'banned', banned_until = NULL WHERE id = '{bob}'; \
             UPDATE auth.consents SET banned_until = 'infinity' WHERE user_id = '{user_id}' AND project_id = '{other}'"
        ),
    )))
    .execute(&mut admin)
    .await
    .unwrap();
    let status = |id: Uuid| format!("SELECT status FROM auth.users_view WHERE id = '{id}'");
    let banned = "{\"status\":\"banned\"}";
    let active = "{\"status\":\"active\"}";
    assert_eq!(read_as(&mut admin, &role_a, &status(user_id)).await.unwrap(), active, "ended: active in A");
    let workspace_sees = read_as(&mut admin, &readonly, &status(user_id)).await.unwrap();
    assert_eq!(workspace_sees, active, "ended: active for the workspace");
    assert_eq!(read_as(&mut admin, &role_b, &status(user_id)).await.unwrap(), banned, "B's own ban");
    assert_eq!(read_as(&mut admin, &readonly, &status(bob)).await.unwrap(), banned, "no end: banned");
    assert_eq!(read_as(&mut admin, &role_b, &status(bob)).await.unwrap(), banned, "no end: banned in B");

    // Lookups by id and by address still use the account indexes.
    for (lookup, index) in [
        (format!("id = '{user_id}'"), "consents_project_subject_key"),
        ("email = 'ana@example.com'".to_owned(), "consents_project_email_key"),
    ] {
        let mut tx = admin.begin().await.unwrap();
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!("SET LOCAL ROLE {role_a}; SET LOCAL enable_seqscan = off")))
            .execute(&mut *tx)
            .await
            .unwrap();
        let plan: Vec<String> =
            sqlx::query_scalar(sqlx::AssertSqlSafe(format!("EXPLAIN SELECT * FROM auth.users_view WHERE {lookup}")))
                .fetch_all(&mut *tx)
                .await
                .unwrap();
        tx.rollback().await.ok();
        assert!(plan.join("\n").contains(index), "{lookup}: {plan:?}");
    }
    let roles = format!("{role_a}, {role_b}, {unnamed}, {stranger}, {preview}");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP OWNED BY {roles}; DROP ROLE {roles}")))
        .execute(&mut admin)
        .await
        .unwrap();
    let readonly_member: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT pg_has_role('{readonly}', 'pg_read_all_data', 'member')"
    )))
    .fetch_one(&mut admin)
    .await
    .unwrap();
    assert!(!readonly_member, "readonly no longer reads everything");
    // Row security is the second line: a role granted the table by mistake sees nothing.
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "GRANT USAGE ON SCHEMA auth_private TO {readonly}; GRANT SELECT ON auth_private.passwords TO {readonly}"
    )))
    .execute(&mut admin)
    .await
    .unwrap();
    assert_eq!(count_as(&mut admin, &readonly, "auth_private.passwords").await, Some(0));
    let columns: Vec<String> = sqlx::query_scalar(
        "SELECT column_name::text FROM information_schema.columns \
          WHERE table_schema = 'auth' AND table_name = 'users_view' ORDER BY ordinal_position",
    )
    .fetch_all(&mut admin)
    .await
    .unwrap();
    assert_eq!(
        columns,
        ["id", "email", "name", "created_at", "email_verified", "picture_url", "status", "last_seen_at"]
    );
    admin.close().await.ok();

    // The schema browser flags both schemas as platform-owned.
    let schema = app.get(&format!("/v1/databases/{id}/schema"), &c.owner.auth).await;
    for name in ["auth", "auth_private"] {
        let found = schema.body["schemas"].as_array().unwrap().iter().find(|s| s["name"] == name).cloned();
        if let Some(found) = found {
            assert_eq!(found["locked"], true, "{name}");
        }
    }
    let mut conn = PgConnection::connect(&c.router.pg.admin_url).await.unwrap();
    for name in ["admin", "system", "platform", "auth_reader"] {
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP DATABASE IF EXISTS {} WITH (FORCE)", pg_database(&db_ref))))
            .execute(&mut conn)
            .await
            .ok();
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP ROLE IF EXISTS oxr_{db_ref}_{name}")))
            .execute(&mut conn)
            .await
            .ok();
    }
    c.drop_test_databases().await;
}

/// A change of a database locks the database's row and then its node's; a report has its node's row
/// from the start. The report waits for no database, or the two would wait for each other and Postgres
/// would end one of them after a second: the change that a person asked for, or the report.
#[tokio::test]
async fn a_report_passes_over_a_database_that_is_being_changed() {
    let c = Cluster::start().await;
    let (_, prod) = c.app.create_project(&c.owner.auth, c.owner.workspace_id, "changing").await;
    let id = uuid_at(&c.ready_db(&c.owner.auth, prod).await, "/id");
    let last_client = || {
        sqlx::query_scalar::<_, bool>("SELECT last_client_at IS NOT NULL FROM databases WHERE id = $1")
            .bind(id)
            .fetch_one(&c.app.db)
    };
    sqlx::query("UPDATE databases SET last_client_at = NULL WHERE id = $1").bind(id).execute(&c.app.db).await.unwrap();

    let mut change = c.app.db.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM databases WHERE id = $1 FOR NO KEY UPDATE")
        .bind(id)
        .execute(&mut *change)
        .await
        .unwrap();
    // Reported with one connection open: answered while the change is under way, everything else in it kept.
    tokio::time::timeout(Duration::from_secs(10), c.converge(&c.db_node))
        .await
        .expect("the report waited for the change");
    assert!(!last_client().await.unwrap(), "the time waits for the next report");
    // The change goes on to the node's row, which the report has given back.
    sqlx::query("SELECT 1 FROM nodes ORDER BY id FOR NO KEY UPDATE").execute(&mut *change).await.unwrap();
    change.commit().await.unwrap();

    c.converge(&c.db_node).await;
    assert!(last_client().await.unwrap(), "the next report brings it");
    c.drop_test_databases().await;
}

/// YouTube #44: a free database nobody uses is warned, then archived (final
/// backup, clean stop, instance removed), and comes back on request.
#[tokio::test]
async fn unused_free_databases_are_warned_archived_and_unarchived() {
    use oxarium_backend::db::reap;
    use time::OffsetDateTime;
    use time::format_description::well_known::Rfc3339;
    let c = Cluster::start_with(|env| {
        env.insert("MAIL_SMTP_URL".into(), "smtp://mail.example.test:1025?tls=none".into());
        env.insert("MAIL_FROM".into(), "Oxarium <ops@example.test>".into());
        env.insert("MAIL_CAPTURE".into(), "on".into());
    })
    .await;
    let app = &c.app;
    let auth = &c.owner.auth;
    *c.pg_block.lock().unwrap() = json!({ "size_bytes": 8_000_000, "connections": 0 });
    let (_, prod) = app.create_project(auth, c.owner.workspace_id, "quiet").await;
    let db = c.ready_db(auth, prod).await;
    let id = uuid_at(&db, "/id");
    let db_ref = db["ref"].as_str().unwrap().to_owned();
    let set = |sql: &'static str| {
        let pool = app.db.clone();
        async move { sqlx::query(sql).bind(id).execute(&pool).await.unwrap() }
    };

    // New: nothing yet.
    reap::run(&app.state).await.unwrap();
    assert!(c.get_db(id).await["reap_at"].is_null());

    // 15 days without any client: a warning, by audit and email.
    set("UPDATE databases SET activity_since = now() - interval '15 days' WHERE id = $1").await;
    reap::run(&app.state).await.unwrap();
    let warned = c.get_db(id).await;
    let reap_at = OffsetDateTime::parse(warned["reap_at"].as_str().unwrap(), &Rfc3339).unwrap();
    let days = (reap_at - OffsetDateTime::now_utc()).whole_hours();
    assert!((7 * 24 - 1..=7 * 24).contains(&days), "{warned}");
    let events = c.audit_actions("database.reap_warning").await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["metadata"]["reason"], "never_used");
    let mail = app.state.mailer.captured();
    let mail = mail.iter().find(|m| m.subject.contains(&db_ref)).expect("an email to the owner");
    assert!(mail.text.contains("unarchive"), "{}", mail.text);
    reap::run(&app.state).await.unwrap();
    assert_eq!(c.audit_actions("database.reap_warning").await.len(), 1, "warned once");

    // A client connects: the warning goes, and the time is kept.
    *c.pg_block.lock().unwrap() = json!({ "size_bytes": 8_000_000, "connections": 1 });
    c.converge(&c.db_node).await;
    reap::run(&app.state).await.unwrap();
    let used = c.get_db(id).await;
    assert!(used["reap_at"].is_null(), "{used}");
    assert!(!used["last_active_at"].is_null());
    assert_eq!(c.audit_actions("database.reap_canceled").await.len(), 1);

    // Idle for 61 days: warned again; at reap_at it is archived.
    *c.pg_block.lock().unwrap() = json!({ "size_bytes": 8_000_000, "connections": 0 });
    set("UPDATE databases SET last_client_at = now() - interval '61 days' WHERE id = $1").await;
    reap::run(&app.state).await.unwrap();
    assert_eq!(c.audit_actions("database.reap_warning").await[0]["metadata"]["reason"], "idle");
    set("UPDATE databases SET reap_at = now() - interval '1 minute' WHERE id = $1").await;
    reap::run(&app.state).await.unwrap();
    let old = uuid_at(&c.admin_db(id).await, "/instance_id");
    // A final backup first, on the serving node.
    c.pass().await;
    let desired = c.db_node.desired(0, 0).await.body;
    let backup = desired["operations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["kind"] == "postgres.backup")
        .unwrap_or_else(|| panic!("no final backup: {desired}"))
        .clone();
    assert_eq!(backup["params"]["instance_id"], old.to_string());
    assert_eq!(c.get_db(id).await["status"], "ready", "clients still served while it backs up");
    c.db_node
        .report(
            desired["generation"].as_i64().unwrap(),
            json!([]),
            json!([{ "id": backup["id"], "state": "succeeded", "result": { "backup": "base_000000010000000000000009" } }]),
        )
        .await
        .assert(200, "");
    // Then a clean stop, then the instance goes.
    c.pass().await;
    let desired = c.db_node.desired(0, 0).await.body;
    let stopping = postgres_instances(&desired).into_iter().find(|i| i["id"] == old.to_string()).unwrap();
    assert_eq!(stopping["desired_state"], "stopped");
    c.converge(&c.db_node).await;
    c.pass().await;
    let archived = c.get_db(id).await;
    assert_eq!(archived["status"], "archived", "{archived}");
    assert!(!archived["archived_at"].is_null() && archived["reap_at"].is_null(), "{archived}");
    assert!(
        postgres_instances(&c.db_node.desired(0, 0).await.body).iter().all(|i| i["spec"]["ref"] != db_ref.as_str())
    );
    let snapshot = c.sync_routes().await;
    assert_eq!(route(&snapshot, &db_ref)["status"], "archived");
    assert!(route(&snapshot, &db_ref)["upstream"].is_null());
    assert_eq!(c.audit_actions("database.archived").await.len(), 1);
    // Nothing else runs on an archived database; it is not warned again.
    app.post_empty(&format!("/v1/databases/{id}/backups"), auth)
        .await
        .assert(StatusCode::CONFLICT, "database_not_ready");
    reap::run(&app.state).await.unwrap();
    assert_eq!(c.audit_actions("database.reap_warning").await.len(), 2);

    // Unarchive: the latest backup comes back on a node.
    let r = app.post_empty(&format!("/v1/databases/{id}/unarchive"), auth).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["status"], "restoring");
    app.post_empty(&format!("/v1/databases/{id}/unarchive"), auth).await.assert(StatusCode::CONFLICT, "database_busy");
    c.pass().await;
    let placed = postgres_instances(&c.db_node.desired(0, 0).await.body)
        .into_iter()
        .find(|i| i["spec"]["ref"] == db_ref.as_str())
        .expect("a restoring instance");
    assert_eq!(placed["spec"]["init"]["target"], "latest");
    c.converge(&c.db_node).await;
    c.pass().await;
    let back = c.get_db(id).await;
    assert_eq!(back["status"], "ready", "{back}");
    assert!(back["archived_at"].is_null());
    assert_eq!(c.audit_actions("database.unarchived").await.len(), 1);
    // The activity clock starts over: not warned at once.
    reap::run(&app.state).await.unwrap();
    assert!(c.get_db(id).await["reap_at"].is_null());
    c.drop_platform(&[db_ref.as_str()]).await;
    c.drop_test_databases().await;
}

/// YouTube #35: planned work waits for the database's window, with notice;
/// urgent work starts at once.
#[tokio::test]
async fn planned_maintenance_waits_for_the_window_with_notice() {
    use oxarium_backend::db::window;
    use time::OffsetDateTime;
    use time::format_description::well_known::Rfc3339;
    let c = Cluster::start().await;
    let app = &c.app;
    let auth = &c.owner.auth;
    let (_, prod) = app.create_project(auth, c.owner.workspace_id, "upkeep").await;
    let db = c.ready_db(auth, prod).await;
    let id = uuid_at(&db, "/id");
    let db_ref = db["ref"].as_str().unwrap().to_owned();
    assert!(db["maintenance_window"].is_null() && db["maintenance"].is_null(), "{db}");

    // The window: validated, then shown.
    for bad in [json!({ "hour": 3 }), json!({ "weekday": "monday", "hour": 3 }), json!({ "weekday": null, "hour": 24 })]
    {
        let r = app.patch(&format!("/v1/databases/{id}"), auth, json!({ "maintenance_window": bad })).await;
        r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    }
    let hour = (OffsetDateTime::now_utc().hour() + 3) % 24;
    let r = app
        .patch(&format!("/v1/databases/{id}"), auth, json!({ "maintenance_window": { "weekday": null, "hour": hour } }))
        .await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["maintenance_window"], json!({ "weekday": null, "hour": hour }));

    // An operator's restart waits for the window.
    let path = format!("/v1/admin/databases/{id}/maintenance");
    app.post(&path, auth, json!({ "kind": "reboot" }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    let r = app.post(&path, auth, json!({ "kind": "restart" })).await;
    r.assert(StatusCode::OK, "");
    let planned = &r.body["maintenance"];
    assert_eq!(planned["kind"], "restart");
    assert_eq!(planned["started"], false);
    let starts = OffsetDateTime::parse(planned["starts_at"].as_str().unwrap(), &Rfc3339).unwrap();
    assert_eq!((starts.hour(), starts.minute()), (hour, 0), "{planned}");
    app.post(&path, auth, json!({ "kind": "restart" })).await.assert(StatusCode::CONFLICT, "database_busy");
    window::run(&app.state).await.unwrap();
    assert!(c.audit_actions("database.maintenance_imminent").await.is_empty(), "no notice hours ahead");
    assert_eq!(c.get_db(id).await["maintenance"]["started"], false);

    // Due: the notice, then a clean stop and a start.
    c.maintenance_due(id).await;
    window::run(&app.state).await.unwrap();
    let imminent = c.audit_actions("database.maintenance_imminent").await;
    assert_eq!(imminent.len(), 1);
    assert_eq!(imminent[0]["metadata"]["kind"], "restart");
    let started = c.get_db(id).await;
    assert_eq!(started["maintenance"]["started"], true, "{started}");
    assert_eq!(started["status"], "ready");
    app.post_empty(&format!("/v1/databases/{id}/backups"), auth).await.assert(StatusCode::CONFLICT, "");
    c.pass().await;
    let inst = postgres_instances(&c.db_node.desired(0, 0).await.body)
        .into_iter()
        .find(|i| i["spec"]["ref"] == db_ref.as_str())
        .unwrap();
    assert_eq!(inst["desired_state"], "stopped");
    c.converge(&c.db_node).await;
    c.pass().await;
    let inst = postgres_instances(&c.db_node.desired(0, 0).await.body)
        .into_iter()
        .find(|i| i["spec"]["ref"] == db_ref.as_str())
        .unwrap();
    assert_eq!(inst["desired_state"], "running");
    c.converge(&c.db_node).await;
    c.pass().await;
    let after = c.get_db(id).await;
    assert!(after["maintenance"].is_null(), "{after}");
    let done = c.audit_actions("database.maintenance_done").await;
    assert_eq!(done.len(), 1);
    assert_eq!(done[0]["metadata"]["result"], "succeeded");

    // Without a window: the notice at once, the work 10 minutes later; an
    // operator may cancel it before.
    app.patch(&format!("/v1/databases/{id}"), auth, json!({ "maintenance_window": null }))
        .await
        .assert(StatusCode::OK, "");
    let r = app.post(&path, auth, json!({ "kind": "restart" })).await;
    r.assert(StatusCode::OK, "");
    let starts = OffsetDateTime::parse(r.body["maintenance"]["starts_at"].as_str().unwrap(), &Rfc3339).unwrap();
    let ahead = (starts - OffsetDateTime::now_utc()).whole_minutes();
    assert!((9..=10).contains(&ahead), "{ahead}");
    assert_eq!(c.audit_actions("database.maintenance_imminent").await.len(), 2);
    app.delete(&path, auth).await.assert(StatusCode::OK, "");
    app.delete(&path, auth).await.assert(StatusCode::CONFLICT, "database_busy");
    assert_eq!(c.audit_actions("database.maintenance_canceled").await.len(), 1);

    // Urgent: at once, with a reason; an image update recreates the container.
    sqlx::query("UPDATE databases SET image = 'registry.example/postgres:old' WHERE id = $1")
        .bind(id)
        .execute(&app.db)
        .await
        .unwrap();
    app.post(&path, auth, json!({ "kind": "image_update", "urgent": true }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    let r = app.post(&path, auth, json!({ "kind": "image_update", "urgent": true, "reason": "CVE fix" })).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["maintenance"]["started"], true, "{}", r.body);
    assert_eq!(c.audit_actions("database.maintenance_urgent").await[0]["metadata"]["reason"], "CVE fix");
    c.pass().await;
    let inst = postgres_instances(&c.db_node.desired(0, 0).await.body)
        .into_iter()
        .find(|i| i["spec"]["ref"] == db_ref.as_str())
        .unwrap();
    assert_eq!(inst["spec"]["image"], POSTGRES_IMAGE);
    c.converge(&c.db_node).await;
    c.pass().await;
    assert!(c.get_db(id).await["maintenance"].is_null());
    let done = c.audit_actions("database.maintenance_done").await;
    assert_eq!((done.len(), &done[0]["metadata"]["kind"]), (2, &json!("image_update")));
    app.post(&path, auth, json!({ "kind": "image_update" }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    c.drop_platform(&[db_ref.as_str()]).await;
    c.drop_test_databases().await;
}

/// A report with the node's disk `used` % full.
async fn report_disk(node: &SimAgent, used: i64) {
    let mut body = SimAgent::report_body(0, json!([]), json!([]));
    body["usage"]["disk_bytes_used"] = json!(used);
    body["usage"]["disk_bytes_available"] = json!(100 - used);
    node.call("POST", "/agent/v1/report", Some(&body)).await.assert(200, "");
}

/// Blog #10: no database placement on a node at 80 % disk; the node alert
/// at 85 % (until under 80 %); the pool asks for a node when all are full.
#[tokio::test]
async fn full_disks_refuse_databases_and_ask_for_a_node() {
    let c = Cluster::start().await;
    let app = &c.app;
    let auth = &c.owner.auth;
    let second = c.node("db-free", "db-2").await;
    let audits = |action: &'static str| {
        let pool = app.db.clone();
        async move {
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM audit_events WHERE action = $1")
                .bind(action)
                .fetch_one(&pool)
                .await
                .unwrap()
        }
    };
    let pool = || async {
        let overview = app.get("/v1/admin/overview", auth).await;
        overview.assert(StatusCode::OK, "");
        overview.body["pools"].as_array().unwrap().iter().find(|p| p["pool"] == "db-free").unwrap().clone()
    };

    // Node 1 at 90 %: alerted once, and new databases go to node 2.
    report_disk(&c.db_node, 90).await;
    report_disk(&c.db_node, 90).await;
    assert_eq!(audits("node.disk_high").await, 1);
    let node1 = c.db_node.node_id.unwrap();
    let node = app.get(&format!("/v1/admin/nodes/{node1}"), auth).await;
    assert_eq!(node.body["disk_high"], true, "{}", node.body);
    let free = pool().await;
    assert_eq!((free["disk_full_nodes"].as_i64(), free["add_node"].as_bool()), (Some(1), Some(false)), "{free}");
    let (_, prod) = app.create_project(auth, c.owner.workspace_id, "roomy").await;
    let created = c.create_db(auth, prod).await;
    c.pass().await;
    let on_second = postgres_instances(&second.desired(0, 0).await.body);
    assert_eq!(on_second.len(), 1, "placed on the node with room");
    assert!(postgres_instances(&c.db_node.desired(0, 0).await.body).is_empty());

    // Both full: the next one waits, and the pool asks for a node.
    report_disk(&second, 82).await;
    assert_eq!(audits("node.disk_high").await, 1, "82 % is not the alert");
    let free = pool().await;
    assert_eq!(free["add_node"], true, "{free}");
    assert_eq!(free["add_node_reason"], "disk");
    let (_, prod2) = app.create_project(auth, c.owner.workspace_id, "cramped").await;
    let waiting = c.create_db(auth, prod2).await;
    c.pass().await;
    let db = c.get_db(uuid_at(&waiting, "/id")).await;
    assert_eq!(db["status_message"], "unschedulable", "{db}");

    // Under 80 %: the alert clears and placement resumes.
    report_disk(&c.db_node, 79).await;
    assert_eq!(audits("node.disk_ok").await, 1);
    assert_eq!(pool().await["add_node"], false);
    c.pass().await;
    assert_eq!(postgres_instances(&c.db_node.desired(0, 0).await.body).len(), 1);
    let _ = created;
    c.drop_test_databases().await;
}

/// #37: traffic rules are validated (SQL deny entries become hashes) and
/// reach the routers; the routers' counters are kept.
#[tokio::test]
async fn traffic_rules_reach_the_routers() {
    let c = Cluster::start().await;
    let app = &c.app;
    let auth = &c.owner.auth;
    let (_, prod) = app.create_project(auth, c.owner.workspace_id, "busy").await;
    let db = c.ready_db(auth, prod).await;
    let id = uuid_at(&db, "/id");
    let db_ref = db["ref"].as_str().unwrap().to_owned();
    assert!(db["traffic"].is_null());
    assert!(route(&c.sync_routes().await, &db_ref).get("traffic").is_none(), "absent without rules");

    let bad = json!({ "traffic": { "classes": [{ "name": "x", "max_active": 1 }] } });
    app.patch(&format!("/v1/databases/{id}"), auth, bad)
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    let rules = json!({ "traffic": {
        "mode": "enforce",
        "classes": [{ "name": "reports", "application_name": "metabase", "max_active": 2 }],
        "default": { "max_active": 20 },
        "deny": [{ "sql": "SELECT 1" }],
    } });
    let r = app.patch(&format!("/v1/databases/{id}"), auth, rules).await;
    r.assert(StatusCode::OK, "");
    // The router's own test vector for "SELECT 1".
    assert_eq!(r.body["traffic"]["deny"], json!(["e004ebd5b5532a4b"]));
    let routed = route(&c.sync_routes().await, &db_ref).clone();
    assert_eq!(routed["traffic"]["mode"], "enforce");
    assert_eq!(routed["traffic"]["classes"][0]["max_active"], 2);
    assert_eq!(routed["traffic"]["deny"], json!(["e004ebd5b5532a4b"]));
    let audited = c.audit_actions("database.updated").await;
    assert!(audited.iter().any(|e| e["metadata"]["traffic"]["to"]["mode"] == "enforce"), "{audited:?}");

    // The routers' counters.
    let report = json!({ "router_version": "0.5.0", "databases": [{ "ref": db_ref, "clients": 1, "server_connections": 1,
        "waiting": 0, "errors": 0, "traffic": { "rejected": 3, "warned": 0, "denied": 1 } }] });
    c.sim.call("POST", "/agent/v1/router/report", Some(&report)).await.assert(204, "");
    let kept: Option<Value> = sqlx::query_scalar("SELECT traffic FROM database_router_stats WHERE database_id = $1")
        .bind(id)
        .fetch_one(&app.db)
        .await
        .unwrap();
    assert_eq!(kept, Some(json!({ "rejected": 3, "warned": 0, "denied": 1 })));

    // null removes them.
    app.patch(&format!("/v1/databases/{id}"), auth, json!({ "traffic": null })).await.assert(StatusCode::OK, "");
    assert!(route(&c.sync_routes().await, &db_ref).get("traffic").is_none());
    c.drop_test_databases().await;
}

/// #34: graph annotations from the audit log, wakes and backups.
#[tokio::test]
async fn annotations_mark_settings_wakes_and_backups() {
    let c = Cluster::start().await;
    let app = &c.app;
    let auth = &c.owner.auth;
    let (_, prod) = app.create_project(auth, c.owner.workspace_id, "marked").await;
    let db = c.ready_db(auth, prod).await;
    let id = uuid_at(&db, "/id");
    let path = format!("/v1/databases/{id}/annotations");
    app.get(&format!("{path}?range=2d"), auth).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");

    // A settings change, with old and new values.
    app.patch(&format!("/v1/databases/{id}"), auth, json!({ "statement_timeout_ms": 45_000 }))
        .await
        .assert(StatusCode::OK, "");
    // A wake: the agent reports the instance asleep, then running. Routers
    // see both at once (a new generation each): a `sleeping` route is woken
    // before the router tries its address.
    let inst = uuid_at(&c.admin_db(id).await, "/instance_id");
    let db_ref = db["ref"].as_str().unwrap().to_owned();
    let route_status = async |since: i64| {
        let r = c.sim.routes(0, 0).await;
        let generation = r.body["generation"].as_i64().unwrap();
        assert!(generation > since, "a new routes generation");
        (generation, route(&r.body, &db_ref)["status"].as_str().unwrap().to_owned())
    };
    let (g0, status) = route_status(0).await;
    assert_eq!(status, "ready");
    c.report_one(&c.db_node, inst, "sleeping").await;
    let (g1, status) = route_status(g0).await;
    assert_eq!(status, "sleeping");
    c.report_one(&c.db_node, inst, "running").await;
    assert_eq!(route_status(g1).await.1, "ready");
    // A finished backup.
    sqlx::query(
        "INSERT INTO database_backups (database_id, name, started_at, finished_at, size_bytes) \
         VALUES ($1, 'base_000000010000000000000003', now() - interval '2 minutes', now() - interval '1 minute', 4096)",
    )
    .bind(id)
    .execute(&app.db)
    .await
    .unwrap();

    let r = app.get(&format!("{path}?range=1h"), auth).await;
    r.assert(StatusCode::OK, "");
    let data = r.body["data"].as_array().unwrap().clone();
    let of = |kind: &str| data.iter().filter(|a| a["kind"] == kind).cloned().collect::<Vec<_>>();
    let settings = of("settings");
    assert_eq!(settings.len(), 1, "{data:?}");
    assert_eq!(settings[0]["detail"]["statement_timeout_ms"]["to"], 45_000);
    assert!(settings[0]["summary"].as_str().unwrap().contains("statement_timeout_ms"));
    assert_eq!(of("wake").len(), 1, "{data:?}");
    assert_eq!(of("backup")[0]["detail"]["size_bytes"], 4096);
    let times: Vec<&str> = data.iter().map(|a| a["at"].as_str().unwrap()).collect();
    let mut sorted = times.clone();
    sorted.sort_unstable();
    assert_eq!(times, sorted, "oldest first");
    c.drop_test_databases().await;
}

/// #43: after a node loss, the operator restores its databases elsewhere in
/// order, one restore at a time per target node.
#[tokio::test]
async fn a_lost_node_is_restored_elsewhere_one_at_a_time() {
    let c = Cluster::start().await;
    let app = &c.app;
    let auth = &c.owner.auth;
    let (_, prod1) = app.create_project(auth, c.owner.workspace_id, "lost-1").await;
    let (_, prod2) = app.create_project(auth, c.owner.workspace_id, "lost-2").await;
    let id1 = uuid_at(&c.ready_db(auth, prod1).await, "/id");
    let id2 = uuid_at(&c.ready_db(auth, prod2).await, "/id");
    // Made last, back first: every app's sign-ins wait for it.
    let r = app.post_empty(&format!("/v1/workspaces/{}/database", c.owner.workspace_id), auth).await;
    r.assert(StatusCode::CREATED, "");
    let shared = uuid_at(&r.body, "/id");
    c.pass().await;
    c.converge(&c.db_node).await;
    c.pass().await;
    assert_eq!(c.get_db(shared).await["status"], "ready");
    let lost = c.db_node.node_id.unwrap();
    let path = format!("/v1/admin/nodes/{lost}/restore-elsewhere");
    app.post(&path, auth, json!({})).await.assert(StatusCode::CONFLICT, "database_busy");

    sqlx::query("UPDATE nodes SET last_report_at = now() - interval '10 minutes' WHERE id = $1")
        .bind(lost)
        .execute(&app.db)
        .await
        .unwrap();
    health::run_once(&app.state).await.unwrap();
    c.pass().await;
    assert_eq!(c.get_db(id1).await["status_message"], "node_down");

    let spare = c.node("db-free", "db-spare").await;
    let r = app.post(&path, auth, json!({})).await;
    r.assert(StatusCode::OK, "");
    let order: Vec<Uuid> = r.body["data"].as_array().unwrap().iter().map(|d| uuid_at(d, "/database_id")).collect();
    assert_eq!(order, vec![shared, id1, id2], "within a tier the workspace database first, then the oldest");

    // One target node: one restore at a time, in that order.
    for (i, id) in order.iter().enumerate() {
        c.pass().await;
        assert_eq!(postgres_instances(&spare.desired(0, 0).await.body).len(), i + 1, "one restore per target node");
        assert_eq!(c.get_db(*id).await["status"], "moving");
        if let Some(next) = order.get(i + 1) {
            assert_eq!(c.get_db(*next).await["status"], "failed");
        }
        c.converge(&spare).await;
        c.pass().await;
        let back = c.admin_db(*id).await;
        assert_eq!(back["status"], "ready", "{back}");
        assert_eq!(back["node_id"], spare.node_id.unwrap().to_string());
    }
    assert!(c.audit_actions("database.moved").await.iter().any(|e| e["metadata"]["reason"] == "node_lost"));
    c.drop_test_databases().await;
}

/// Iteration 8: paid databases' latest backup is restored into a throwaway
/// copy on another node, checked by the agent, recorded, and removed.
#[tokio::test]
async fn paid_backups_are_verified_by_a_throwaway_restore() {
    let c = Cluster::start().await;
    let app = &c.app;
    let auth = &c.owner.auth;
    let (_, prod) = app.create_project(auth, c.owner.workspace_id, "verified").await;
    let db = c.ready_db(auth, prod).await;
    let id = uuid_at(&db, "/id");
    // Paid, on the paid pool.
    let paid = c.node("db-paid", "paid-1").await;
    app.patch(&format!("/v1/admin/databases/{id}"), auth, json!({ "tier": "paid" })).await.assert(StatusCode::OK, "");
    c.pass().await;
    c.converge(&c.db_node).await;
    c.pass().await;
    c.converge(&paid).await;
    c.pass().await;
    assert_eq!(c.admin_db(id).await["node_id"], paid.node_id.unwrap().to_string());
    let spare = c.node("db-paid", "paid-2").await;
    let copies = |desired: &Value| -> Vec<Value> {
        postgres_instances(desired).into_iter().filter(|i| i["spec"]["init"]["mode"] == "verify").collect()
    };

    // Not due without a backup a day old.
    c.pass().await;
    assert!(copies(&spare.desired(0, 0).await.body).is_empty());
    sqlx::query(
        "INSERT INTO database_backups (database_id, name, started_at, finished_at, size_bytes) \
         VALUES ($1, 'base_000000010000000000000002', now() - interval '2 days', now() - interval '2 days', 8192)",
    )
    .bind(id)
    .execute(&app.db)
    .await
    .unwrap();
    c.pass().await;
    let placed = copies(&spare.desired(0, 0).await.body);
    assert_eq!(placed.len(), 1, "a scheduled copy on the other paid node");
    let copy = &placed[0];
    assert_eq!(copy["spec"]["init"]["target"], "latest");
    assert_eq!(copy["spec"]["sleep_after_s"], Value::Null);
    assert_eq!(copy["spec"]["ingress_from"], json!([]));
    assert!(copies(&paid.desired(0, 0).await.body).is_empty());
    let backups = format!("/v1/databases/{id}/backups");
    assert_eq!(app.get(&backups, auth).await.body["verification"]["result"], "running");
    let verify = format!("/v1/admin/databases/{id}/verify");
    app.post(&verify, auth, json!({})).await.assert(StatusCode::CONFLICT, "database_busy");

    // The agent reports its checks: passed; the copy goes.
    let report_copy = |copy: Value, verification: Value| {
        let spare = &spare;
        let c = &c;
        async move {
            let mut report = c.instance_report(&copy, Some("running")).await;
            report["postgres"]["verification"] = verification;
            let generation = spare.desired(0, 0).await.body["generation"].as_i64().unwrap();
            spare.report(generation, json!([report]), json!([])).await.assert(200, "");
        }
    };
    let passed = json!({ "result": "passed", "at": "2026-12-13T10:00:00Z", "restore_ms": 1200, "check_ms": 30,
                         "size_bytes": 8_000_000, "tables": 3, "checksum_failures": 0,
                         "rows": [{ "table": "public.orders", "rows": 42 }], "error": null });
    report_copy(copy.clone(), passed).await;
    c.pass().await;
    assert!(copies(&spare.desired(0, 0).await.body).is_empty(), "the copy is removed");
    let v = app.get(&backups, auth).await.body["verification"].clone();
    assert_eq!(v["result"], "passed", "{v}");
    assert_eq!(v["rows"][0]["rows"], 42);
    assert_eq!(v["restore_ms"], 1200);
    assert!(v["finished_at"].is_string());
    assert_eq!(c.audit_actions("database.backup_verified").await.len(), 1);

    // An operator's verification that fails: audited (and a webhook event).
    let r = app.post(&verify, auth, json!({})).await;
    r.assert(StatusCode::ACCEPTED, "");
    assert_eq!(r.body["result"], "running");
    c.pass().await;
    let copy = copies(&spare.desired(0, 0).await.body).pop().expect("placed again");
    let failed = json!({ "result": "failed", "at": "2026-12-13T11:00:00Z", "restore_ms": 900, "check_ms": 5,
                         "size_bytes": null, "tables": null, "checksum_failures": 2, "rows": [],
                         "error": "2 data pages failed their checksum" });
    report_copy(copy, failed).await;
    c.pass().await;
    let v = app.get(&backups, auth).await.body["verification"].clone();
    assert_eq!((v["result"].as_str(), v["checksum_failures"].as_i64()), (Some("failed"), Some(2)), "{v}");
    let events = c.audit_actions("database.backup_verification_failed").await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["metadata"]["error"], "2 data pages failed their checksum");

    // An agent without verification refuses the spec: skipped, no failure event.
    app.post(&verify, auth, json!({})).await.assert(StatusCode::ACCEPTED, "");
    c.pass().await;
    let copy = copies(&spare.desired(0, 0).await.body).pop().expect("placed again");
    let mut report = c.instance_report(&copy, Some("failed")).await;
    report["message"] = json!("invalid spec: init.mode must be new or restore");
    let generation = spare.desired(0, 0).await.body["generation"].as_i64().unwrap();
    spare.report(generation, json!([report]), json!([])).await.assert(200, "");
    c.pass().await;
    assert_eq!(app.get(&backups, auth).await.body["verification"]["result"], "skipped");
    assert_eq!(c.audit_actions("database.backup_verification_failed").await.len(), 1);
    assert!(copies(&spare.desired(0, 0).await.body).is_empty());
    c.drop_test_databases().await;
}

/// A self-hosted server (database.md "Self-hosted servers"): every database
/// restores to a time within 7 days, the free tier included; a database made
/// before the window existed gets it at startup.
#[tokio::test]
async fn self_hosted_databases_restore_to_a_time_within_7_days() {
    let c = Cluster::start_with(|env| {
        env.insert("OXARIUM_EDITION".to_owned(), "self_host".to_owned());
    })
    .await;
    let app = &c.app;
    let auth = &c.owner.auth;
    assert!(!app.state.config.cloud());
    let (_, prod) = app.create_project(auth, c.owner.workspace_id, "own").await;
    let db = c.ready_db(auth, prod).await;
    let id = uuid_at(&db, "/id");
    let db_ref = db["ref"].as_str().unwrap().to_owned();
    assert_eq!(
        (&db["tier"], &db["backup"]["mode"], &db["backup"]["pitr_days"], &db["backup"]["download_days"]),
        (&json!("free"), &json!("daily"), &json!(7), &json!(7)),
        "{db}"
    );

    let now = time::OffsetDateTime::now_utc().replace_nanosecond(0).unwrap();
    let at = |ago: time::Duration| (now - ago).format(&time::format_description::well_known::Rfc3339).unwrap();
    {
        let mut block = c.pg_block.lock().unwrap();
        block["backups"] = json!([
            { "name": "base_A", "started_at": at(time::Duration::days(2)), "finished_at": at(time::Duration::days(2)), "size_bytes": 1000 }
        ]);
        block["last_archived_wal_at"] = json!(at(time::Duration::hours(1)));
    }
    c.converge(&c.db_node).await;
    c.pass().await;
    let backups = app.get(&format!("/v1/databases/{id}/backups"), auth).await;
    // Free with a window: the window ends at the last archived WAL, not the backup.
    assert_eq!(backups.body["latest_restore_at"], json!(at(time::Duration::hours(1))), "{}", backups.body);

    let restore_path = format!("/v1/databases/{id}/restore/in-place");
    let restore =
        |time: String| app.post(&restore_path, auth, json!({ "target": { "time": time }, "confirm_name": db_ref }));
    // Before the oldest backup, and after the last archived WAL: out of the window.
    restore(at(time::Duration::days(3))).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "restore_target_out_of_range");
    restore(at(time::Duration::minutes(10)))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "restore_target_out_of_range");
    // Between them: a free database restores to that time.
    restore(at(time::Duration::days(1))).await.assert(StatusCode::OK, "");

    // An upgrade: a database without the window gets it at startup, once.
    sqlx::query("UPDATE databases SET pitr_days = NULL, download_days = NULL WHERE id = $1")
        .bind(id)
        .execute(&app.db)
        .await
        .unwrap();
    assert_eq!(c.get_db(id).await["backup"]["pitr_days"], Value::Null);
    assert_eq!(controller::apply_self_host_windows(&app.state).await.unwrap(), 1);
    assert_eq!(controller::apply_self_host_windows(&app.state).await.unwrap(), 0);
    let d = c.get_db(id).await;
    assert_eq!((&d["backup"]["pitr_days"], &d["backup"]["download_days"]), (&json!(7), &json!(7)), "{d}");
    c.drop_test_databases().await;
}

/// Iteration 9: the WAL tail time ends the PITR window, and a target after the
/// newest stored commit replays to that commit (database.md "WAL tail time").
#[tokio::test]
async fn the_wal_tail_ends_the_pitr_window_and_late_targets_use_the_last_commit() {
    let c = Cluster::start().await;
    let app = &c.app;
    let auth = &c.owner.auth;
    let (_, prod) = app.create_project(auth, c.owner.workspace_id, "tail").await;
    let db = c.ready_db(auth, prod).await;
    let id = uuid_at(&db, "/id");
    let db_ref = db["ref"].as_str().unwrap().to_owned();
    let paid = c.node("db-paid", "paid-1").await;
    app.patch(&format!("/v1/admin/databases/{id}"), auth, json!({ "tier": "paid" })).await.assert(StatusCode::OK, "");
    c.pass().await;
    c.converge(&c.db_node).await;
    c.pass().await;
    c.converge(&paid).await;
    c.pass().await;
    {
        let mut block = c.pg_block.lock().unwrap();
        block["backups"] = json!([
            { "name": "base_A", "started_at": "2026-12-01T00:00:00Z", "finished_at": "2026-12-01T00:05:00Z", "size_bytes": 1000 }
        ]);
        block["last_archived_wal_at"] = json!("2026-12-01T10:00:00Z");
        block["wal_tail_commit_at"] = json!("2026-12-01T10:00:30.123456Z");
        block["wal_tail_commit_xid"] = json!("760");
        block["wal_tail_at"] = json!("2026-12-01T10:00:57Z");
    }
    c.converge(&paid).await;
    let backups = app.get(&format!("/v1/databases/{id}/backups"), auth).await;
    assert_eq!(backups.body["latest_restore_at"], "2026-12-01T10:00:57Z", "{}", backups.body);

    let restore_path = format!("/v1/databases/{id}/restore/in-place");
    let restore =
        |time: &str| app.post(&restore_path, auth, json!({ "target": { "time": time }, "confirm_name": db_ref }));
    restore("2026-12-01T10:00:58Z").await.assert(StatusCode::UNPROCESSABLE_ENTITY, "restore_target_out_of_range");

    // After the newest stored commit: the agent replays to that commit.
    let serving = uuid_at(&c.admin_db(id).await, "/instance_id").to_string();
    let r = restore("2026-12-01T10:00:45Z").await;
    r.assert(StatusCode::OK, "");
    c.pass().await;
    let init = |desired: &Value| -> Value {
        postgres_instances(desired)
            .into_iter()
            .find(|i| i["id"] != serving.as_str())
            .map(|i| i["spec"]["init"]["target"].clone())
            .unwrap_or(Value::Null)
    };
    // Stopped right after that commit by its xid (a time target equal to the
    // last commit is never reached: PITR drill 2, P2b); the time chooses the
    // base backup.
    assert_eq!(init(&paid.desired(0, 0).await.body), json!({ "time": "2026-12-01T10:00:30.123456Z", "xid": "760" }));
    let started = c.audit_actions("database.restore_started").await;
    assert!(started[0]["metadata"].get("effective_xid").is_none(), "the xid is for the agent only");
    assert_eq!(started[0]["metadata"]["target"], json!({ "time": "2026-12-01T10:00:45Z" }));
    assert_eq!(started[0]["metadata"]["effective_time"], "2026-12-01T10:00:30.123456Z");

    // Before it: the target as given (a later commit exists to stop at). A
    // restore into a new database records nothing extra either.
    let desired = paid.desired(0, 0).await.body;
    let new_id =
        postgres_instances(&desired).into_iter().find(|i| i["id"] != serving.as_str()).map(|i| uuid_at(&i, "/id"));
    c.report_one(&paid, new_id.unwrap(), "running").await;
    c.pass().await;
    assert_eq!(c.get_db(id).await["status"], "ready");
    let fork = app
        .post(&format!("/v1/databases/{id}/restore"), auth, json!({ "target": { "time": "2026-12-01T10:00:10Z" } }))
        .await;
    fork.assert(StatusCode::CREATED, "");
    assert_eq!(fork.body["restored_from"]["target"], json!({ "time": "2026-12-01T10:00:10Z" }));
    assert!(fork.body["restored_from"].get("effective_time").is_none(), "{}", fork.body);
    let late = app
        .post(&format!("/v1/databases/{id}/restore"), auth, json!({ "target": { "time": "2026-12-01T10:00:50Z" } }))
        .await;
    late.assert(StatusCode::CREATED, "");
    assert_eq!(late.body["restored_from"]["effective_time"], "2026-12-01T10:00:30.123456Z");
    c.drop_test_databases().await;
}

/// OB-01: the agent's and the router's numbers become per-minute series,
/// served with states and annotations; hours roll up from the minutes.
#[tokio::test]
async fn database_metrics_from_agent_and_router_reports() {
    let c = Cluster::start().await;
    let app = &c.app;
    let auth = &c.owner.auth;
    let (_, prod) = app.create_project(auth, c.owner.workspace_id, "graphs").await;
    let db = c.ready_db(auth, prod).await;
    let id = uuid_at(&db, "/id");
    let db_ref = db["ref"].as_str().unwrap().to_owned();
    let path = format!("/v1/databases/{id}/metrics");
    app.get(&format!("{path}?range=2h"), auth).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");

    // Two agent samples in this minute: CPU is their mean, memory the max.
    let inst = uuid_at(&c.admin_db(id).await, "/instance_id");
    let left = 60 - u64::from(time::OffsetDateTime::now_utc().second());
    if left < 10 {
        // They would fall into two minutes.
        tokio::time::sleep(Duration::from_secs(left)).await;
    }
    for (cpu, memory) in [(100, 50_000_000), (300, 70_000_000)] {
        *c.pg_block.lock().unwrap() = json!({ "size_bytes": 9_000_000, "connections": 2, "cpu_millis": cpu,
                                              "memory_bytes": memory, "backups": [] });
        c.report_one(&c.db_node, inst, "running").await;
    }
    // Two router reports: transactions and wakes add up.
    for count in [40, 2] {
        let report = json!({
            "router_version": "0.5.0",
            "databases": [{ "ref": db_ref, "clients": 1, "server_connections": 1, "waiting": 0, "errors": 0,
                            "wakes": { "count": 1, "p50_ms": 300, "p95_ms": 400 + count, "max_ms": 500 },
                            "transactions": { "count": count, "p50_ms": 1, "p99_ms": 2, "p999_ms": 3, "max_ms": 4 },
                            "bytes_to_client": 10 }],
        });
        c.sim.call("POST", "/agent/v1/router/report", Some(&report)).await.assert(204, "");
    }

    let r = app.get(&format!("{path}?range=1h"), auth).await;
    r.assert(StatusCode::OK, "");
    let m = &r.body;
    assert_eq!(m["step_s"], 60);
    assert_eq!(m["at"].as_array().unwrap().len(), 60);
    let last = |k: &str| m[k].as_array().unwrap().last().cloned().unwrap();
    assert_eq!(last("cpu_millis"), 200, "{m}");
    assert_eq!(last("memory_bytes"), 70_000_000);
    assert_eq!(last("connections"), 2);
    assert_eq!(last("size_bytes"), 9_000_000);
    assert_eq!(last("transactions"), 42);
    assert_eq!(last("wakes"), 2);
    assert_eq!(last("wake_p95_ms"), 440);
    assert_eq!(m["cpu_millis"][0], Value::Null, "nothing reported an hour ago");
    assert_eq!(m["limits"]["quota_bytes"], db["quota_bytes"], "the ceilings the graphs draw: {m}");
    assert!(m["limits"]["cpu_millis"].as_i64().unwrap() > 0 && m["limits"]["memory_bytes"].as_i64().unwrap() > 0);
    assert!(m["states"].is_array() && m["annotations"].is_array());

    // A sleep and a wake: state spans.
    c.report_one(&c.db_node, inst, "sleeping").await;
    c.report_one(&c.db_node, inst, "running").await;
    let states = app.get(&format!("{path}?range=1h"), auth).await.body["states"].clone();
    let names: Vec<&str> = states.as_array().unwrap().iter().map(|s| s["state"].as_str().unwrap()).collect();
    assert_eq!(names[names.len() - 2..], ["asleep", "running"], "{states}");
    assert_eq!(states.as_array().unwrap().last().unwrap()["to"], Value::Null);

    // Hours: an old minute rolled up; 30d reads it, and this hour's minutes.
    sqlx::query(
        "INSERT INTO database_metrics (database_id, step_s, bucket, cpu_sum, cpu_n, transactions) \
         VALUES ($1, 60, date_trunc('hour', now()) - interval '2 hours' + interval '5 minutes', 50, 1, 7)",
    )
    .bind(id)
    .execute(&app.db)
    .await
    .unwrap();
    let mut conn = app.db.acquire().await.unwrap();
    oxarium_backend::repo::databases::roll_up_metrics(&mut conn).await.unwrap();
    drop(conn);
    let m = app.get(&format!("{path}?range=30d"), auth).await.body;
    assert_eq!(m["step_s"], 3600);
    let n = m["at"].as_array().unwrap().len();
    assert_eq!(n, 720);
    assert_eq!(m["transactions"][n - 3], 7, "the rolled-up hour");
    assert_eq!(m["transactions"][n - 1], 42, "this hour, from the minutes");
    let m = app.get(&format!("{path}?range=24h"), auth).await.body;
    assert_eq!(m["at"].as_array().unwrap().len(), 144);
    c.drop_test_databases().await;
}

/// Iteration 8 (RTO): database nodes are told to hold the Postgres image
/// before a restore needs it; the list is re-sent only when it changes.
#[tokio::test]
async fn database_nodes_prefetch_the_postgres_image() {
    let c = Cluster::start().await;
    let desired = c.db_node.desired(0, 0).await;
    desired.assert(200, "");
    assert_eq!(desired.body["prefetch"], json!([{ "image": POSTGRES_IMAGE, "kind": "postgres" }]), "{}", desired.body);
    // The edge node gets none (the field is left out).
    let edge = c.edge.desired(0, 0).await.body;
    assert!(edge.get("prefetch").is_none(), "{edge}");

    // First refresh records the digests (and re-sends); the next is a no-op.
    let generation = c.db_node.desired(0, 0).await.body["generation"].as_i64().unwrap();
    assert!(oxarium_backend::fleet::prefetch::refresh(&c.app.state).await.unwrap() >= 1);
    assert_eq!(oxarium_backend::fleet::prefetch::refresh(&c.app.state).await.unwrap(), 0);
    let after = c.db_node.desired(0, 0).await.body["generation"].as_i64().unwrap();
    assert!(after > generation, "the node was told to fetch its desired state again");
    c.drop_test_databases().await;
}

#[tokio::test]
async fn restore_elsewhere_says_when_backup_storage_is_not_configured() {
    let c = Cluster::start_with(|env| env.retain(|k, _| !k.starts_with("BACKUP_S3_"))).await;
    let (app, auth) = (&c.app, &c.owner.auth);
    let lost = c.db_node.node_id.unwrap();
    sqlx::query("UPDATE nodes SET last_report_at = now() - interval '10 minutes' WHERE id = $1")
        .bind(lost)
        .execute(&app.db)
        .await
        .unwrap();
    health::run_once(&app.state).await.unwrap();
    let r = app.post(&format!("/v1/admin/nodes/{lost}/restore-elsewhere"), auth, json!({})).await;
    r.assert(StatusCode::CONFLICT, "database_not_ready");
    assert!(r.text.contains("Backup storage is not configured"), "{}", r.text);
}

/// The firing `database_failed` alerts, after a pass of `state`.
async fn database_alerts(state: &AppState) -> Vec<String> {
    oxarium_backend::alerts::pass(state).await.unwrap();
    sqlx::query_scalar("SELECT summary FROM alerts WHERE rule = 'database_failed' AND status = 'firing'")
        .fetch_all(&state.db)
        .await
        .unwrap()
}

/// A server that was set up without a bucket (database.md "Backup storage"): its databases run,
/// say that they have no backups, refuse what would need one, and alert nobody about it.
#[tokio::test]
async fn without_a_bucket_databases_run_and_have_no_backups() {
    let c = Cluster::start_with(|env| env.retain(|k, _| !k.starts_with("BACKUP_S3_"))).await;
    let (app, auth) = (&c.app, &c.owner.auth);
    let meta = app.get("/v1/meta", &Auth::None).await.body;
    assert!(meta["features"].as_array().unwrap().contains(&json!("databases")), "{meta}");

    let (_, prod) = app.create_project(auth, c.owner.workspace_id, "bare").await;
    let id = uuid_at(&c.ready_db(auth, prod).await, "/id");
    assert_eq!(c.spec_backup(id).await, Value::Null);
    // What Postgres says of an archive command that keeps nothing is no restore point.
    sqlx::query("UPDATE databases SET pitr_days = 7").execute(&app.owner_db).await.unwrap();
    c.pg_block.lock().unwrap()["last_archived_wal_at"] = json!("2026-12-24T10:00:00Z");
    c.converge(&c.db_node).await;
    let db = c.get_db(id).await;
    let backup = &db["backup"];
    assert_eq!((&backup["mode"], &backup["healthy"]), (&json!("off"), &json!(false)), "{backup}");
    assert_eq!((&backup["earliest_restore_at"], &backup["latest_restore_at"]), (&Value::Null, &Value::Null));
    let path = format!("/v1/databases/{id}");
    let list = app.get(&format!("{path}/backups"), auth).await;
    list.assert(StatusCode::OK, "");
    assert_eq!((&list.body["mode"], &list.body["latest_restore_at"]), (&json!("off"), &Value::Null), "{}", list.text);

    let refused = |r: Resp| r.assert(StatusCode::NOT_IMPLEMENTED, "not_supported");
    refused(app.post_empty(&format!("{path}/backups"), auth).await);
    refused(app.post_empty(&format!("{path}/archive"), auth).await);
    refused(app.post(&format!("{path}/restore"), auth, json!({ "target": { "backup": "base_A" } })).await);
    let confirmed = json!({ "confirm_name": db["ref"], "target": { "backup": "base_A" } });
    refused(app.post(&format!("{path}/restore/in-place"), auth, confirmed).await);

    // An agent asks where to put the output of an app: nowhere, so it keeps none for later.
    let at = |ago: i64| {
        let at = time::OffsetDateTime::now_utc() - time::Duration::seconds(ago);
        at.format(&time::format_description::well_known::Rfc3339).unwrap()
    };
    let chunk = json!({ "instance_id": Uuid::now_v7(), "first_ts": at(5), "last_ts": at(4), "lines": 1, "bytes": 10 });
    c.db_node.call("POST", "/agent/v1/logs/chunks", Some(&chunk)).await.assert(501, "not_supported");

    sqlx::query("UPDATE databases SET created_at = now() - interval '2 days'").execute(&app.owner_db).await.unwrap();
    assert!(database_alerts(&app.state).await.is_empty(), "no backup is missed where none is made");

    // Deleted: its row goes, but one with backups in a bucket that is gone waits until they can too.
    let left = || async {
        oxarium_backend::db::maintenance(&app.state).await;
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM databases WHERE id = $1")
            .bind(id)
            .fetch_one(&app.owner_db)
            .await
            .unwrap()
    };
    let delete = json!({ "confirm_name": db["ref"] });
    app.delete_json(&path, auth, delete).await.assert(StatusCode::NO_CONTENT, "");
    sqlx::query("UPDATE databases SET purge_after = now() - interval '1 minute'").execute(&app.owner_db).await.unwrap();
    sqlx::query(
        "INSERT INTO database_backups (database_id, name, started_at, finished_at, size_bytes) \
         VALUES ($1, 'base_A', now(), now(), 1)",
    )
    .bind(id)
    .execute(&app.owner_db)
    .await
    .unwrap();
    assert_eq!(left().await, 1, "with a backup");
    sqlx::query("DELETE FROM database_backups").execute(&app.owner_db).await.unwrap();
    assert_eq!(left().await, 0, "without one");
    c.drop_test_databases().await;
}

/// The bucket that comes later (`oxa settings storage`, then a restart) is used by the databases
/// that exist, and so is the one after that.
#[tokio::test]
async fn databases_follow_the_bucket_that_comes_later() {
    use oxarium_backend::db::storage::follow;
    let c = Cluster::start_with(|env| env.retain(|k, _| !k.starts_with("BACKUP_S3_"))).await;
    let app = &c.app;
    let (_, prod) = app.create_project(&c.owner.auth, c.owner.workspace_id, "later").await;
    let id = uuid_at(&c.ready_db(&c.owner.auth, prod).await, "/id");
    // The control plane as it starts again with this bucket, or without one.
    let started = |bucket: Option<&'static str>| async move {
        let mut config = app.state.config.clone();
        config.databases.backup = bucket.map(|bucket| BackupStorage {
            endpoint: "https://s3.example.com".to_owned(),
            region: "auto".to_owned(),
            bucket: bucket.to_owned(),
            access_key_id: "test-access-key".to_owned(),
            secret_access_key: "test-secret-key-0123456789".to_owned(),
            force_path_style: true,
            prefix: "here/".to_owned(),
        });
        let passwords = PasswordService::with_params(4, 64, 1, 1).await.unwrap();
        AppState::new(config, app.db.clone(), passwords).await.unwrap()
    };
    let generation = || async {
        sqlx::query_scalar::<_, i64>("SELECT max(generation) FROM instances WHERE database_id = $1")
            .bind(id)
            .fetch_one(&app.db)
            .await
            .unwrap()
    };

    let bare = generation().await;
    follow(&started(None).await).await;
    assert_eq!(generation().await, bare, "nothing to follow yet");
    let first = started(Some("first")).await;
    follow(&first).await;
    let expected = json!({
        "endpoint": "https://s3.example.com", "region": "auto", "bucket": "first",
        "prefix": format!("here/databases/{id}/"), "access_key_id": "test-access-key", "force_path_style": true,
    });
    let spec = c.spec_backup(id).await;
    assert_eq!((&spec["mode"], &spec["storage"]), (&json!("daily"), &expected), "{spec}");
    let told = generation().await;
    assert!(told > bare, "its agent is told");
    follow(&started(Some("first")).await).await;
    assert_eq!(generation().await, told, "a restart changes nothing");

    // Its first backup there has 26 hours, however old the database is.
    sqlx::query("UPDATE databases SET created_at = now() - interval '9 days'").execute(&app.owner_db).await.unwrap();
    assert!(database_alerts(&first).await.is_empty());
    sqlx::query("UPDATE databases SET backup_since = now() - interval '27 hours'")
        .execute(&app.owner_db)
        .await
        .unwrap();
    // A server that was off makes it first. After that it is missing, also when the console starts again.
    let after_a_start = async || {
        oxarium_backend::alerts::look(&first, false).await.unwrap();
        let sql = "SELECT count(*) FROM alerts WHERE rule = 'database_failed' AND status = 'firing'";
        sqlx::query_scalar::<_, i64>(sql).fetch_one(&app.db).await.unwrap()
    };
    assert_eq!(after_a_start().await, 0);
    assert!(database_alerts(&first).await[0].ends_with("has no backup newer than 26 hours"));
    assert_eq!(after_a_start().await, 1);
    sqlx::query("UPDATE databases SET backup_since = now()").execute(&app.owner_db).await.unwrap();
    assert_eq!(after_a_start().await, 0, "it is there");

    follow(&started(Some("second")).await).await;
    assert_eq!(c.spec_backup(id).await["storage"]["bucket"], "second");
    // Taken away: what cannot be archived must not stay on the disk.
    follow(&started(None).await).await;
    assert_eq!(c.spec_backup(id).await, Value::Null);
    c.drop_test_databases().await;
}

/// After a bucket took over from the storage on the server, everything there goes at once: seven
/// days after the last database's first backup in the bucket, and nothing younger than that.
#[tokio::test]
async fn what_a_bucket_replaced_on_the_server_goes_a_week_later() {
    use oxarium_backend::db::storage::{clear_left_at, get};
    // The objects of the fake storage are from this day, and here every clock is a parameter.
    let day = |n: i64| time::macros::datetime!(2026-01-01 0:00 UTC) + time::Duration::days(n);
    let second = time::Duration::seconds(1);
    let here = FakeS3::start().await;
    let c = Cluster::start_with(|env| {
        env.insert("STORAGE_LOCAL_ENDPOINT".to_owned(), here.endpoint.clone());
        env.insert("STORAGE_ROOT_SECRET".to_owned(), "5a".repeat(32));
        env.insert("OXARIUM_EDITION".to_owned(), "self_host".to_owned());
    })
    .await;
    let (app, auth) = (&c.app, &c.owner.auth);
    let mut databases = Vec::new();
    for name in ["first", "last"] {
        let (_, prod) = app.create_project(auth, c.owner.workspace_id, name).await;
        databases.push(uuid_at(&c.ready_db(auth, prod).await, "/id"));
    }
    let (first, last, purged, unknown) = (databases[0], databases[1], Uuid::now_v7(), Uuid::now_v7());
    for held in [first, last, purged, unknown] {
        backed_up(&here, held);
    }
    backed_up(&c.s3, first);
    let (log, proof) = (format!("logs/{first}/_/{unknown}.ndjson.zst"), format!("billing/{first}/proofs/{last}/1.png"));
    for key in [log.as_str(), &proof, "dumps/1.dump", "exports/1/workspace.json", "platform/20260101T000000Z.oxp"] {
        here.put(key);
        here.bodies.lock().unwrap().insert(key.to_owned(), key.as_bytes().to_vec());
    }
    sqlx::query(
        "INSERT INTO audit_events (actor_type, actor_name, action, resource_type, resource_id) \
         VALUES ('system', 'system', 'database.purged', 'database', $1)",
    )
    .bind(purged.to_string())
    .execute(&app.owner_db)
    .await
    .unwrap();
    // They moved on day 1; since then the bucket has these, each done on its day.
    sqlx::query("UPDATE databases SET backup_since = $1").bind(day(1)).execute(&app.owner_db).await.unwrap();
    let backups = async |rows: &[(Uuid, &str, i64)]| {
        sqlx::query("DELETE FROM database_backups").execute(&app.owner_db).await.unwrap();
        for (id, name, on) in rows {
            sqlx::query("INSERT INTO database_backups VALUES ($1, $2, $3, $3, 1)")
                .bind(id)
                .bind(name)
                .bind(day(*on))
                .execute(&app.owner_db)
                .await
                .unwrap();
        }
    };
    let look = async |at: time::OffsetDateTime| {
        clear_left_at(&app.state, at).await.unwrap();
        here.keys()
    };
    let bucket = oxarium_backend::compute::logs::storage(&app.state).unwrap();
    let read = async |key: &str| get(&app.state, &bucket, key).await.unwrap();

    // A purged database's do not wait, and what is still to be read stays readable.
    let all = here.keys();
    let kept: Vec<String> = all.into_iter().filter(|k| !k.contains(&purged.to_string())).collect();
    backups(&[(first, "base_A", 0), (last, "base_A", 0)]).await;
    assert_eq!(look(day(100)).await, kept, "none in the bucket yet: these are from before");
    assert_eq!(read(&log).await.as_deref(), Some(log.as_bytes()));
    // A proof of payment is kept as long as its payment: the bucket has it now.
    assert_eq!(c.s3.bodies.lock().unwrap().get(&proof).map(Vec::as_slice), Some(proof.as_bytes()));
    let in_the_bucket = c.s3.keys();

    backups(&[(first, "base_B", 2)]).await;
    assert_eq!(look(day(100)).await, kept, "one of them has none in the bucket yet");
    backups(&[(first, "base_B", 2), (last, "base_000000010000000000000002", 3)]).await;
    assert_eq!(look(day(100)).await, kept, "its first one is here: its agent has not moved");
    backups(&[(first, "base_B", 2), (last, "base_B", 3), (last, "base_C", 9)]).await;
    assert_eq!(look(day(10) - second).await, kept, "the last one's first is not seven days old");
    let left = look(day(10)).await;
    assert_eq!(left.len(), 2, "{left:?}");
    assert!(left.iter().all(|k| k.contains(&unknown.to_string())), "a database nobody knows is left alone: {left:?}");
    assert_eq!(read(&log).await, None);
    assert_eq!(read(&proof).await.as_deref(), Some(proof.as_bytes()));

    // Without a database: as long as the link to an export opens.
    here.put("exports/2/workspace.json");
    assert_eq!(look(day(7) - second).await.len(), 3, "not seven days old");
    assert_eq!(look(day(7)).await, left);
    assert_eq!(c.s3.keys(), in_the_bucket, "nothing in the bucket is touched");
    c.drop_test_databases().await;
}

/// A database that was archived before a bucket took over from the storage on the server comes back
/// from there, and goes to the bucket once it runs.
#[tokio::test]
async fn a_database_archived_before_the_bucket_came_is_woken_from_the_server() {
    use oxarium_backend::db::storage::follow;
    let here = FakeS3::start().await;
    let c = Cluster::start_with(|env| {
        env.insert("STORAGE_LOCAL_ENDPOINT".to_owned(), here.endpoint.clone());
        env.insert("STORAGE_ROOT_SECRET".to_owned(), "5a".repeat(32));
        env.insert("OXARIUM_EDITION".to_owned(), "self_host".to_owned());
    })
    .await;
    let (app, auth) = (&c.app, &c.owner.auth);
    let (_, prod) = app.create_project(auth, c.owner.workspace_id, "quiet").await;
    let id = uuid_at(&c.ready_db(auth, prod).await, "/id");
    app.post_empty(&format!("/v1/databases/{id}/archive"), auth).await.assert(StatusCode::OK, "");
    c.pass().await;
    let desired = c.db_node.desired(0, 0).await.body;
    let last = desired["operations"].as_array().unwrap().iter().find(|o| o["kind"] == "postgres.backup").unwrap();
    let done =
        json!([{ "id": last["id"], "state": "succeeded", "result": { "backup": "base_000000010000000000000002" } }]);
    c.db_node.report(desired["generation"].as_i64().unwrap(), json!([]), done).await.assert(200, "");
    c.pass().await;
    c.converge(&c.db_node).await;
    c.pass().await;
    assert_eq!(c.get_db(id).await["status"], "archived");
    backed_up(&here, id);
    sqlx::query("INSERT INTO database_backups VALUES ($1, 'base_000000010000000000000002', now(), now(), 1)")
        .bind(id)
        .execute(&app.owner_db)
        .await
        .unwrap();

    app.post_empty(&format!("/v1/databases/{id}/unarchive"), auth).await.assert(StatusCode::OK, "");
    c.pass().await;
    // Its node reads there with this database's own key, and nothing moves it before it is back.
    let told = async || {
        let woken = postgres_instances(&c.db_node.desired(0, 0).await.body);
        woken.into_iter().find(|i| i["spec"]["database_id"] == id.to_string()).unwrap()["spec"].clone()
    };
    let spec = told().await;
    let root = app.state.config.server_storage().unwrap().1.unwrap();
    assert_eq!(spec["init"]["from_prefix"], format!("databases/{id}/"));
    let from = &spec["backup"]["storage"];
    assert_eq!((&from["endpoint"], &from["access_key_id"]), (&json!(here.endpoint), &json!(format!("db-{id}"))));
    assert_eq!(from["secret_access_key"], json!(root.secret_for(&format!("db-{id}"))));
    follow(&app.state).await;
    assert_eq!(told().await, spec, "it is still being restored");

    c.converge(&c.db_node).await;
    c.pass().await;
    assert_eq!(c.get_db(id).await["status"], "ready");
    follow(&app.state).await;
    let to = &told().await["backup"]["storage"];
    assert_eq!((&to["endpoint"], &to["access_key_id"]), (&json!(c.s3.endpoint), &json!("test-access-key")));
    c.drop_test_databases().await;
}

/// Backup downloads (database.md "Retention by plan"): a throwaway restore of
/// the backup dumps it to a presigned URL; the link is handed out only from
/// the download itself, admin+ only, one at a time and three a day. The storage
/// here is no address for people (plain HTTP): the console passes the file on.
#[tokio::test]
async fn backup_downloads_are_dumps_of_a_throwaway_restore() {
    let c = Cluster::start().await;
    let app = &c.app;
    let auth = &c.owner.auth;
    let (_, prod) = app.create_project(auth, c.owner.workspace_id, "dumped").await;
    let db = c.ready_db(auth, prod).await;
    let id = uuid_at(&db, "/id");
    let spare = c.node("db-free", "db-2").await;
    let name = "base_000000010000000000000002";
    sqlx::query(
        "INSERT INTO database_backups (database_id, name, started_at, finished_at, size_bytes) \
         VALUES ($1, $2, now() - interval '2 days', now() - interval '2 days', 8192)",
    )
    .bind(id)
    .bind(name)
    .execute(&app.db)
    .await
    .unwrap();
    let copies = |desired: &Value| -> Vec<Value> {
        postgres_instances(desired).into_iter().filter(|i| i["spec"]["init"]["mode"] == "dump").collect()
    };

    // Unknown backup; a viewer may not.
    let path = |b: &str| format!("/v1/databases/{id}/backups/{b}/download");
    app.post(&path("base_000000010000000000000009"), auth, json!({}))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "restore_target_out_of_range");
    let viewer = app.add_member(auth, c.owner.workspace_id, "viewer@example.com", "viewer").await;
    let refused = app.post(&path(name), &viewer.auth, json!({})).await;
    assert!(matches!(refused.status, StatusCode::FORBIDDEN | StatusCode::NOT_FOUND), "{}", refused.text);

    let r = app.post(&path(name), auth, json!({})).await;
    r.assert(StatusCode::ACCEPTED, "");
    assert_eq!(
        (&r.body["status"], &r.body["backup"], &r.body["url"]),
        (&json!("preparing"), &json!(name), &Value::Null)
    );
    let download = uuid_at(&r.body, "/id");
    app.post(&path(name), auth, json!({})).await.assert(StatusCode::CONFLICT, "database_busy");
    assert_eq!(c.audit_actions("database.backup_download_requested").await.len(), 1);

    // Placed on the other node, a throwaway copy with the upload URL.
    c.pass().await;
    let placed = copies(&spare.desired(0, 0).await.body);
    assert_eq!(placed.len(), 1, "on the spare node");
    let init = &placed[0]["spec"]["init"];
    assert_eq!(init["target"], json!({ "backup": name }));
    assert!(init["dump"]["upload_url"].as_str().unwrap().contains(&format!("dumps/{id}/{download}.dump")));
    assert_eq!(placed[0]["spec"]["sleep_after_s"], Value::Null);
    // Users never see the URL the node uploads to, nor a link before it is ready.
    let one = format!("/v1/databases/{id}/downloads/{download}");
    assert_eq!(app.get(&one, auth).await.body["url"], Value::Null);

    // The agent reports the dump: ready, with a link from GET of the download only.
    let mut report = c.instance_report(&placed[0], Some("running")).await;
    report["postgres"]["dump"] = json!({ "result": "passed", "at": "2026-12-15T03:00:00Z", "restore_ms": 900,
                                          "dump_ms": 40, "size_bytes": 7_340_032, "error": null });
    let generation = spare.desired(0, 0).await.body["generation"].as_i64().unwrap();
    spare.report(generation, json!([report]), json!([])).await.assert(200, "");
    c.pass().await;
    assert!(copies(&spare.desired(0, 0).await.body).is_empty(), "the copy is removed");
    let ready = app.get(&one, auth).await;
    ready.assert(StatusCode::OK, "");
    assert_eq!(
        (&ready.body["status"], &ready.body["size_bytes"]),
        (&json!("ready"), &json!(7_340_032)),
        "{}",
        ready.text
    );
    c.s3.put(&format!("dumps/{id}/{download}.dump"));
    c.s3.bodies.lock().unwrap().insert(format!("dumps/{id}/{download}.dump"), b"PGDMP".to_vec());
    let file = app.open_link(ready.body["url"].as_str().unwrap()).await;
    assert_eq!((file.status, file.text.as_str()), (StatusCode::OK, "PGDMP"));
    let saved_as = format!("attachment; filename=\"{}.dump\"", db["ref"].as_str().unwrap());
    assert_eq!(file.headers["content-disposition"], saved_as.as_str());
    assert!(ready.body["expires_at"].is_string() && ready.body["url_expires_at"].is_string());
    let list = app.get(&format!("/v1/databases/{id}/downloads"), auth).await;
    assert_eq!(list.body["data"][0]["id"], download.to_string());
    assert_eq!(list.body["data"][0]["url"], Value::Null, "the list hands out no links");

    // A copy that cannot restore: failed, without the agent's words.
    app.post(&path(name), auth, json!({})).await.assert(StatusCode::ACCEPTED, "");
    c.pass().await;
    let copy = copies(&spare.desired(0, 0).await.body).pop().expect("placed");
    let mut report = c.instance_report(&copy, Some("failed")).await;
    report["message"] = json!("restore failed: /var/lib/oxarium/volumes/x on node db-2");
    let generation = spare.desired(0, 0).await.body["generation"].as_i64().unwrap();
    spare.report(generation, json!([report]), json!([])).await.assert(200, "");
    c.pass().await;
    let failed = &app.get(&format!("/v1/databases/{id}/downloads"), auth).await.body["data"][0];
    assert_eq!((&failed["status"], &failed["error"]), (&json!("failed"), &json!("the backup could not be restored")));

    // Three a day.
    app.post(&path(name), auth, json!({})).await.assert(StatusCode::ACCEPTED, "");
    sqlx::query("UPDATE backup_downloads SET status = 'failed' WHERE status = 'preparing'")
        .execute(&app.db)
        .await
        .unwrap();
    app.post(&path(name), auth, json!({})).await.assert(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    c.drop_test_databases().await;
}

/// A certificate issuer that never finishes (custom domains are on).
struct PendingIssuer;

impl oxarium_backend::compute::domains::Issuer for PendingIssuer {
    fn issue<'a>(
        &'a self,
        _: &'a oxarium_backend::state::AppState,
        _: &'a str,
    ) -> oxarium_backend::compute::domains::BoxFut<'a, oxarium_backend::compute::domains::Issued> {
        Box::pin(async { oxarium_backend::compute::domains::Issued::Pending(Vec::new()) })
    }

    fn revoke<'a>(
        &'a self,
        _: &'a oxarium_backend::state::AppState,
        _: &'a str,
    ) -> oxarium_backend::compute::domains::BoxFut<'a, ()> {
        Box::pin(async {})
    }
}

/// Plan limits (prd.md "Cloud plans", database.md and compute.md "Plan
/// limits"): one workspace walks free → pro → free and every row of the PRD
/// table follows its plan; a downgrade deletes nothing and blocks growth, in
/// the caller's language.
#[tokio::test]
async fn plan_limits_follow_the_workspace_plan() {
    let c = Cluster::start_with(|env| {
        env.insert("PLATFORM_BILLING".to_owned(), "on".to_owned());
        env.insert("APPS_DOMAIN".to_owned(), "apps.example.test".to_owned());
        env.insert("HTTP_ROUTER_IMAGE".to_owned(), "registry.example/oxarium-http-router:0.1.0".to_owned());
    })
    .await;
    let app = &c.app;
    // Custom domains need an issuer; none is asked for here.
    app.state.compute.domains.set_issuer(std::sync::Arc::new(PendingIssuer));
    let auth = &c.owner.auth;
    let ws = c.owner.workspace_id;
    let (project, prod) = app.create_project(auth, ws, "planned").await;
    let paid = c.node("db-paid", "paid-1").await;
    const GIB: i64 = 1 << 30;
    let limits = |lang: &'static str| async move {
        let mut req = common::build(http::Method::GET, &format!("/v1/workspaces/{ws}/limits"), auth, None);
        req.headers_mut().insert(http::header::ACCEPT_LANGUAGE, lang.parse().unwrap());
        let r = app.send(req).await;
        r.assert(StatusCode::OK, "");
        r.body
    };
    let post_in = |lang: &'static str, path: String, body: Value| async move {
        let mut req = common::build(http::Method::POST, &path, auth, Some(body));
        req.headers_mut().insert(http::header::ACCEPT_LANGUAGE, lang.parse().unwrap());
        app.send(req).await
    };
    let set_plan = |plan: &'static str| async move {
        app.post(&format!("/v1/admin/workspaces/{ws}/plan"), auth, json!({ "plan": plan }))
            .await
            .assert(StatusCode::OK, "");
        // Platform billing's hook applied the plan: applying again changes nothing.
        let again = oxarium_backend::platform::limits::apply_plan_limits(&app.state, ws).await.unwrap();
        assert_eq!((again.databases, again.services, again.databases_deferred), (0, 0, 0), "{plan}");
    };
    let services = |env: Uuid| async move {
        let r = app.get(&format!("/v1/environments/{env}/services"), auth).await;
        r.assert(StatusCode::OK, "");
        r.body["data"][0].clone()
    };

    // ---- Free: what a new workspace gets.
    let l = limits("en").await;
    assert_eq!(l["plan"], "free");
    assert_eq!(
        l["limits"],
        json!({ "size": "nano", "size_selectable": false, "replicas_max": 1, "concurrent_requests_per_service": 200,
                "service_sleep_after_s": 1800, "database_sleep_after_s": 3600, "database_disk_bytes": GIB,
                "database_pool": 5, "pitr_days": 1, "backup_download_days": 7,
                "custom_domains_per_environment": 0, "previews_per_project": 2, "projects_per_workspace": 2,
                "free_workspaces_per_account": 2, "idle_pause_days": 7,
                "active_free_projects_per_account": 2 })
    );
    let db = c.ready_db(auth, prod).await;
    let id = uuid_at(&db, "/id");
    // Plans set the size: the self-host sizing fields are refused.
    for (body, field) in [(json!({ "memory_bytes": 512 << 20 }), "memory_bytes"), (json!({ "tier": "paid" }), "tier")] {
        let r = app.patch(&format!("/v1/databases/{id}"), auth, body).await;
        r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
        assert_eq!(
            (r.body["errors"][0]["field"].as_str(), r.body["errors"][0]["code"].as_str()),
            (Some(field), Some("follows_plan"))
        );
    }
    let d = c.admin_db(id).await;
    assert_eq!(
        (&d["tier"], &d["size"], &d["memory_bytes"], &d["quota_bytes"], &d["sleep_after_s"]),
        (&json!("free"), &json!("nano"), &json!(512 << 20), &json!(GIB), &json!(3600)),
        "{d}"
    );
    assert_eq!((&d["backup"]["pitr_days"], &d["backup"]["download_days"]), (&json!(1), &json!(7)));
    let source = json!({ "type": "images", "config": "[services.web]\nkind = \"web\"\n",
                         "images": { "web": format!("registry.example/acme/web@sha256:{}", "ab".repeat(32)) } });
    app.post(&format!("/v1/environments/{prod}/deployments"), auth, json!({ "source": source }))
        .await
        .assert(StatusCode::CREATED, "");
    let web = services(prod).await;
    assert_eq!(
        (&web["tier"], &web["size"], &web["replicas"], &web["sleep_after_s"]),
        (&json!("free"), &json!("nano"), &json!(1), &json!(1800)),
        "{web}"
    );
    let service_path = format!("/v1/environments/{prod}/services/{}", web["service_id"].as_str().unwrap());
    let domain = |host: &str| json!({ "hostname": host, "service_id": web["service_id"] });
    let domains = format!("/v1/environments/{prod}/domains");
    let r = post_in("en", domains.clone(), domain("shop.example.com")).await;
    r.assert(StatusCode::FORBIDDEN, "plan_limit");
    assert!(r.body["detail"].as_str().unwrap().starts_with("Custom domains need the Pro plan"), "{}", r.text);
    let r = post_in("id-ID,id;q=0.9", domains.clone(), domain("shop.example.com")).await;
    assert!(r.body["detail"].as_str().unwrap().starts_with("Domain kustom memerlukan paket Pro"), "{}", r.text);
    let r = app.patch(&service_path, auth, json!({ "size": "micro" })).await;
    r.assert(StatusCode::FORBIDDEN, "plan_required");
    let previews = format!("/v1/projects/{project}/environments");
    for name in ["pr-1", "pr-2"] {
        app.post(&previews, auth, json!({ "name": name })).await.assert(StatusCode::CREATED, "");
    }
    let r = post_in("id", previews.clone(), json!({ "name": "pr-3" })).await;
    r.assert(StatusCode::CONFLICT, "preview_limit");
    assert!(r.body["detail"].as_str().unwrap().contains("2 preview environment per project"), "{}", r.text);
    // Operators change the plan, not the tier.
    let r = app.patch(&format!("/v1/admin/databases/{id}"), auth, json!({ "tier": "paid" })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    assert_eq!(r.body["errors"][0]["code"], "follows_plan");

    // ---- Pro: widened at once; the database moves to the paid pool, awake.
    set_plan("pro").await;
    let d = c.admin_db(id).await;
    assert_eq!(
        (&d["tier"], &d["status"], &d["size"], &d["memory_bytes"], &d["quota_bytes"], &d["sleep_after_s"]),
        (&json!("paid"), &json!("moving"), &json!("nano"), &json!(512 << 20), &json!(10 * GIB), &Value::Null),
        "sizes stay until the owner picks one: {d}"
    );
    c.pass().await;
    c.converge(&c.db_node).await;
    c.pass().await;
    c.converge(&paid).await;
    c.pass().await;
    let d = c.admin_db(id).await;
    assert_eq!((&d["status"], &d["node_id"]), (&json!("ready"), &json!(paid.node_id.unwrap().to_string())), "{d}");
    assert_eq!(
        (&d["backup"]["mode"], &d["backup"]["pitr_days"], &d["backup"]["download_days"]),
        (&json!("pitr"), &json!(7), &json!(14))
    );
    let spec = &postgres_instances(&paid.desired(0, 0).await.body)[0]["spec"];
    assert_eq!((&spec["sleep_after_s"], &spec["volume"]["write_limit_bytes"]), (&Value::Null, &Value::Null));
    let web = services(prod).await;
    assert_eq!(
        (&web["tier"], &web["size"], &web["sleep_after_s"], &web["resources"]["cpu_millis"]),
        (&json!("paid"), &json!("nano"), &Value::Null, &json!(500)),
        "{web}"
    );
    let r = app.patch(&service_path, auth, json!({ "size": "micro" })).await;
    r.assert(StatusCode::OK, "");
    assert_eq!((&r.body["size"], &r.body["resources"]["cpu_millis"]), (&json!("micro"), &json!(1000)));
    let l = limits("en").await;
    assert_eq!(
        (
            &l["plan"],
            &l["limits"]["concurrent_requests_per_service"],
            &l["limits"]["database_pool"],
            &l["limits"]["database_disk_bytes"]
        ),
        (&json!("pro"), &Value::Null, &json!(15), &json!(10 * GIB))
    );
    assert_eq!(
        (
            &l["limits"]["replicas_max"],
            &l["limits"]["custom_domains_per_environment"],
            &l["limits"]["previews_per_project"]
        ),
        (&json!(10), &json!(20), &json!(10))
    );
    app.post(&domains, auth, domain("shop.example.com")).await.assert(StatusCode::CREATED, "");
    app.post(&previews, auth, json!({ "name": "pr-3" })).await.assert(StatusCode::CREATED, "");
    app.patch(&service_path, auth, json!({ "replicas": 3 })).await.assert(StatusCode::OK, "");
    assert!(limits("en").await["over_limit"].as_array().unwrap().is_empty());

    // ---- Free again: narrowed, nothing deleted, growth blocked.
    set_plan("free").await;
    c.pass().await;
    c.converge(&paid).await;
    c.pass().await;
    c.converge(&c.db_node).await;
    c.pass().await;
    let d = c.admin_db(id).await;
    assert_eq!(
        (&d["tier"], &d["status"], &d["size"], &d["quota_bytes"], &d["sleep_after_s"]),
        (&json!("free"), &json!("ready"), &json!("nano"), &json!(10 * GIB), &json!(3600)),
        "the volume keeps its size: {d}"
    );
    let spec = &postgres_instances(&c.db_node.desired(0, 0).await.body)[0]["spec"];
    assert_eq!(spec["volume"]["write_limit_bytes"], GIB, "read-only above the plan's disk: {spec}");
    assert_eq!(spec["backup"]["mode"], "daily");
    let web = services(prod).await;
    assert_eq!(
        (&web["tier"], &web["size"], &web["size_pending"], &web["replicas"], &web["sleep_after_s"]),
        (&json!("free"), &json!("nano"), &Value::Null, &json!(1), &json!(1800)),
        "{web}"
    );
    let l = limits("id").await;
    let over: Vec<(&str, Option<i64>)> =
        l["over_limit"].as_array().unwrap().iter().map(|o| (o["kind"].as_str().unwrap(), o["used"].as_i64())).collect();
    assert_eq!(over, [("custom_domains", Some(1)), ("previews", Some(3)), ("database_disk", None)], "{l}");
    assert!(l["over_limit"][2]["message"].as_str().unwrap().contains("Tidak ada data yang dihapus"), "{l}");
    let listed = app.get(&domains, auth).await;
    assert!(
        listed.body["data"].as_array().unwrap().iter().any(|d| d["hostname"] == "shop.example.com"),
        "the domain stays: {}",
        listed.text
    );
    let r = post_in("en", domains.clone(), domain("www.example.com")).await;
    r.assert(StatusCode::FORBIDDEN, "plan_limit");
    let r = post_in("en", previews.clone(), json!({ "name": "pr-4" })).await;
    r.assert(StatusCode::CONFLICT, "preview_limit");
    assert!(r.body["detail"].as_str().unwrap().contains("allows 2 preview environments"), "{}", r.text);
    let events = c.audit_actions("workspace.plan_limits_applied").await;
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["metadata"]["over_limit"].as_array().map(Vec::len), Some(3), "{}", events[0]);
    // Applying again changes nothing.
    let again = oxarium_backend::platform::limits::apply_plan_limits(&app.state, ws).await.unwrap();
    assert_eq!((again.databases, again.services, again.databases_deferred), (0, 0, 0));
    c.drop_test_databases().await;
}

/// Sends `body` to `path` (POST) asking for `lang` (Accept-Language).
async fn post_lang(app: &TestApp, auth: &Auth, lang: &str, path: &str, body: Value) -> Resp {
    let mut req = common::build(http::Method::POST, path, auth, Some(body));
    req.headers_mut().insert(http::header::ACCEPT_LANGUAGE, lang.parse().unwrap());
    app.send(req).await
}

/// Free-tier safety (prd.md "Cloud plans"): an account owns at most 2 Free workspaces
/// (`FREE_WORKSPACES_PER_ACCOUNT`), counting a scheduled downgrade; Pro ones don't count.
#[tokio::test]
async fn an_account_owns_at_most_two_free_workspaces() {
    let c = Cluster::start_with(|env| {
        env.insert("PLATFORM_BILLING".to_owned(), "on".to_owned());
    })
    .await;
    let (app, auth) = (&c.app, &c.owner.auth);
    // The first workspace is Free; one more may be made.
    let r = app.post("/v1/workspaces", auth, json!({ "name": "Second", "plan": "free" })).await;
    r.assert(StatusCode::CREATED, "");
    let second = uuid_at(&r.body, "/id");
    let r = post_lang(app, auth, "en", "/v1/workspaces", json!({ "name": "Third", "plan": "free" })).await;
    r.assert(StatusCode::FORBIDDEN, "plan_limit");
    assert_eq!(r.body["errors"][0], json!({ "field": "plan", "code": "plan_limit" }));
    assert!(r.body["detail"].as_str().unwrap().contains("already owns 2 Free workspaces"), "{}", r.text);
    let r = post_lang(app, auth, "id", "/v1/workspaces", json!({ "name": "Third", "plan": "free" })).await;
    assert!(r.body["detail"].as_str().unwrap().contains("sudah memiliki 2 workspace Free"), "{}", r.text);

    // A Pro workspace frees a place; going back to Free needs one again.
    app.post(&format!("/v1/admin/workspaces/{second}/plan"), auth, json!({ "plan": "pro" }))
        .await
        .assert(StatusCode::OK, "");
    let r = app.post("/v1/workspaces", auth, json!({ "name": "Third", "plan": "free" })).await;
    r.assert(StatusCode::CREATED, "");
    let r = app.post(&format!("/v1/workspaces/{second}/plan"), auth, json!({ "plan": "free" })).await;
    r.assert(StatusCode::FORBIDDEN, "plan_limit");
    let limits = app.get(&format!("/v1/workspaces/{second}/limits"), auth).await;
    assert_eq!(limits.body["limits"]["free_workspaces_per_account"], 2, "{}", limits.text);
}

/// Free-tier safety: a Free workspace holds at most 2 projects (`PLAN_PROJECTS`); Pro has no
/// limit; after a downgrade the extra project stays and is listed over the limit.
#[tokio::test]
async fn a_free_workspace_holds_at_most_two_projects() {
    let c = Cluster::start_with(|env| {
        env.insert("PLATFORM_BILLING".to_owned(), "on".to_owned());
    })
    .await;
    let (app, auth) = (&c.app, &c.owner.auth);
    let ws = c.owner.workspace_id;
    app.create_project(auth, ws, "One").await;
    app.create_project(auth, ws, "Two").await;
    let r = post_lang(app, auth, "id", &format!("/v1/workspaces/{ws}/projects"), json!({ "name": "Three" })).await;
    r.assert(StatusCode::FORBIDDEN, "plan_limit");
    assert_eq!(r.body["errors"][0], json!({ "field": "name", "code": "plan_limit" }));
    assert!(r.body["detail"].as_str().unwrap().contains("paling banyak berisi 2 project"), "{}", r.text);
    let limits = app.get(&format!("/v1/workspaces/{ws}/limits"), auth).await;
    assert_eq!(limits.body["limits"]["projects_per_workspace"], 2);

    app.post(&format!("/v1/admin/workspaces/{ws}/plan"), auth, json!({ "plan": "pro" }))
        .await
        .assert(StatusCode::OK, "");
    app.create_project(auth, ws, "Three").await;
    let limits = app.get(&format!("/v1/workspaces/{ws}/limits"), auth).await;
    assert_eq!(limits.body["limits"]["projects_per_workspace"], Value::Null, "Pro has no limit");

    app.post(&format!("/v1/admin/workspaces/{ws}/plan"), auth, json!({ "plan": "free" }))
        .await
        .assert(StatusCode::OK, "");
    let limits = app.get(&format!("/v1/workspaces/{ws}/limits"), auth).await;
    assert_eq!(limits.body["over_limit"][0]["kind"], "projects", "{}", limits.text);
    assert_eq!(limits.body["over_limit"][0]["used"], 3);
    let listed = app.get(&format!("/v1/workspaces/{ws}/projects"), auth).await;
    assert_eq!(listed.body["data"].as_array().unwrap().len(), 3, "nothing is deleted");
    app.post(&format!("/v1/workspaces/{ws}/projects"), auth, json!({ "name": "Four" }))
        .await
        .assert(StatusCode::FORBIDDEN, "plan_limit");
}

/// Free-tier safety: while the Free pools have less free capacity than
/// `FREE_CAPACITY_MIN_PERCENT`, a new Free database answers 503 capacity (en/id); a Pro
/// one is never refused for it. Free databases pause (archive) after 7 idle days with a
/// notice a day before; Pro ones never.
#[tokio::test]
async fn free_capacity_guard_and_idle_databases() {
    let c = Cluster::start_with(|env| {
        env.insert("PLATFORM_BILLING".to_owned(), "on".to_owned());
        env.insert("FREE_CAPACITY_MIN_PERCENT".to_owned(), "90".to_owned());
    })
    .await;
    let (app, auth) = (&c.app, &c.owner.auth);
    let ws = c.owner.workspace_id;
    let (_, first) = app.create_project(auth, ws, "First").await;
    let (_, second) = app.create_project(auth, ws, "Second").await;
    // An empty pool has room: the first Free database is placed and takes its share.
    let db = c.ready_db(auth, first).await;
    let id = uuid_at(&db, "/id");
    let r = post_lang(app, auth, "en", &format!("/v1/environments/{second}/database"), json!({})).await;
    r.assert(StatusCode::SERVICE_UNAVAILABLE, "capacity");
    assert!(r.body["detail"].as_str().unwrap().contains("free tier is at capacity"), "{}", r.text);
    let r = post_lang(app, auth, "id", &format!("/v1/environments/{second}/database"), json!({})).await;
    assert!(r.body["detail"].as_str().unwrap().contains("Kapasitas paket Free sedang penuh"), "{}", r.text);

    // Pro is never refused for Free's sake.
    let r = app.post("/v1/workspaces", auth, json!({ "name": "Paid", "plan": "free" })).await;
    let paid_ws = uuid_at(&r.body, "/id");
    app.post(&format!("/v1/admin/workspaces/{paid_ws}/plan"), auth, json!({ "plan": "pro" }))
        .await
        .assert(StatusCode::OK, "");
    let (_, paid_env) = app.create_project(auth, paid_ws, "Shop").await;
    let paid_db = c.create_db(auth, paid_env).await;
    assert_eq!(paid_db["tier"], "paid");

    // Idle databases: six days without a client brings the notice, the pause a day later.
    let since = |id: Uuid, days: &'static str| async move {
        sqlx::query("UPDATE databases SET activity_since = now() - $2::interval, last_client_at = NULL WHERE id = $1")
            .bind(id)
            .bind(days)
            .execute(&app.owner_db)
            .await
            .unwrap();
    };
    since(id, "5 days").await;
    since(uuid_at(&paid_db, "/id"), "30 days").await;
    oxarium_backend::db::reap::run(&app.state).await.unwrap();
    assert_eq!(c.admin_db(id).await["reap_at"], Value::Null, "not yet");
    since(id, "6 days 1 hour").await;
    oxarium_backend::db::reap::run(&app.state).await.unwrap();
    let d = c.admin_db(id).await;
    let reap_at =
        time::OffsetDateTime::parse(d["reap_at"].as_str().unwrap(), &time::format_description::well_known::Rfc3339)
            .unwrap();
    let left = reap_at - time::OffsetDateTime::now_utc();
    assert!(left > time::Duration::hours(23) && left <= time::Duration::days(1), "{d}");
    assert_eq!(c.admin_db(uuid_at(&paid_db, "/id")).await["reap_at"], Value::Null, "Pro never pauses");
    c.drop_test_databases().await;
}

/// Free-tier safety (owner decision 2026-12-15): an account runs at most 2 Free projects at
/// once across its workspaces (`FREE_ACTIVE_PROJECTS_PER_ACCOUNT`); starting a third answers
/// 409 free_active_limit naming the running ones (en/id); pausing one frees a slot; Pro
/// projects don't count.
#[tokio::test]
async fn an_account_runs_at_most_two_free_projects() {
    let c = Cluster::start_with(|env| {
        env.insert("PLATFORM_BILLING".to_owned(), "on".to_owned());
    })
    .await;
    let (app, auth) = (&c.app, &c.owner.auth);
    let ws = c.owner.workspace_id;
    let (_, alpha) = app.create_project(auth, ws, "Alpha").await;
    let (_, beta) = app.create_project(auth, ws, "Beta").await;
    let alpha_db = uuid_at(&c.ready_db(auth, alpha).await, "/id");
    c.ready_db(auth, beta).await;

    // A third, in another Free workspace of the same account.
    let r = app.post("/v1/workspaces", auth, json!({ "name": "Side", "plan": "free" })).await;
    r.assert(StatusCode::CREATED, "");
    let side = uuid_at(&r.body, "/id");
    let (_, gamma) = app.create_project(auth, side, "Gamma").await;
    let path = format!("/v1/environments/{gamma}/database");
    let r = post_lang(app, auth, "en", &path, json!({})).await;
    r.assert(StatusCode::CONFLICT, "free_active_limit");
    let detail = r.body["detail"].as_str().unwrap();
    assert!(
        detail.contains("already runs 2 Free projects") && detail.contains("Alpha") && detail.contains("Beta"),
        "{detail}"
    );
    let r = post_lang(app, auth, "id", &path, json!({})).await;
    assert!(r.body["detail"].as_str().unwrap().contains("sudah menjalankan 2 project Free"), "{}", r.text);
    let limits = app.get(&format!("/v1/workspaces/{side}/limits"), auth).await;
    assert_eq!(limits.body["limits"]["active_free_projects_per_account"], 2, "{}", limits.text);

    // Pausing (archiving) Alpha's database frees its slot.
    let r = app.post_empty(&format!("/v1/databases/{alpha_db}/archive"), auth).await;
    r.assert(StatusCode::OK, "");
    c.create_db(auth, gamma).await;

    // A Pro workspace's projects don't count.
    app.post(&format!("/v1/admin/workspaces/{side}/plan"), auth, json!({ "plan": "pro" }))
        .await
        .assert(StatusCode::OK, "");
    let (_, delta) = app.create_project(auth, side, "Delta").await;
    c.create_db(auth, delta).await;
    c.drop_test_databases().await;
}

/// Migration 0094: Free databases still at the old default (600 s) move to the new one; a value
/// an operator chose stays.
#[tokio::test]
async fn old_free_sleep_default_moves_to_the_new_one() {
    let c = Cluster::start().await;
    let (app, auth) = (&c.app, &c.owner.auth);
    let (_, shop) = app.create_project(auth, c.owner.workspace_id, "shop").await;
    let (_, blog) = app.create_project(auth, c.owner.workspace_id, "blog").await;
    let chosen = uuid_at(&c.create_db(auth, shop).await, "/id");
    let defaulted = uuid_at(&c.create_db(auth, blog).await, "/id");
    assert_eq!(c.admin_db(defaulted).await["sleep_after_s"], 3600, "the new default");
    // An operator sets 600 on one (from 900); the other is at 600 because that was the default.
    for s in [900, 600] {
        let r = app.patch(&format!("/v1/admin/databases/{chosen}"), auth, json!({ "sleep_after_s": s })).await;
        r.assert(StatusCode::OK, "");
    }
    sqlx::query("UPDATE databases SET sleep_after_s = 600 WHERE id = $1")
        .bind(defaulted)
        .execute(&app.owner_db)
        .await
        .unwrap();

    sqlx::raw_sql(include_str!("../migrations/0094_free_sleep_defaults.sql")).execute(&app.owner_db).await.unwrap();
    assert_eq!(c.admin_db(chosen).await["sleep_after_s"], 600, "chosen by an operator");
    assert_eq!(c.admin_db(defaulted).await["sleep_after_s"], 3600, "was the default");
}

// ====================================================================== connection card (owner, 2026-12-20)

#[tokio::test]
async fn connection_rows_name_projects_and_passwords_are_revealed_one_at_a_time() {
    let c = Cluster::start().await;
    let app = &c.app;
    let auth = &c.owner.auth;
    let ws = c.owner.workspace_id;
    let (shop, shop_prod) = app.create_project(auth, ws, "Shop").await;
    let (blog, _) = app.create_project(auth, ws, "Blog").await;
    let admin = app.add_member(auth, ws, "admin@example.com", "admin").await;
    let dev = app.add_member(auth, ws, "dev@example.com", "developer").await;
    let (_, token) = app.create_token(auth, ws, &["databases:read", "databases:write"], None).await;

    // The Workspace DB names each user's project; nothing carries a password.
    let r = app.post_empty(&format!("/v1/workspaces/{ws}/database"), auth).await;
    r.assert(StatusCode::CREATED, "");
    let wsdb = uuid_at(&r.body, "/id");
    let projects = r.body["connection"]["user_projects"].as_object().unwrap().clone();
    let users = r.body["connection"]["users"].as_object().unwrap();
    assert_eq!(projects.keys().collect::<Vec<_>>(), users.keys().collect::<Vec<_>>(), "{}", r.text);
    let shop_role = projects.iter().find(|(_, p)| p["project_id"] == shop.to_string()).unwrap().0.clone();
    assert_eq!(projects[&shop_role]["project_name"], "Shop");
    assert!(projects.values().any(|p| p["project_id"] == blog.to_string() && p["project_name"] == "Blog"));
    let got = app.get(&format!("/v1/workspaces/{ws}/database"), auth).await;
    assert_eq!(got.body["connection"]["user_projects"], json!(projects));
    let project_db = c.ready_db(auth, shop_prod).await;
    let pdb = uuid_at(&project_db, "/id");
    assert_eq!(project_db["connection"]["user_projects"], json!({}));
    for text in [&r.text, &got.text, &app.get(&format!("/v1/databases/{pdb}"), auth).await.text] {
        assert!(!text.contains("postgres://") && !text.contains("password"), "{text}");
    }

    // Reveal: one user, its password and URL as the managed variable has them, never cached.
    let reveal = format!("/v1/databases/{wsdb}/connection/reveal");
    let r = app.post(&reveal, auth, json!({ "project_id": shop })).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.headers.get(http::header::CACHE_CONTROL).unwrap(), "no-store");
    assert_eq!(r.body["role"], shop_role.as_str());
    assert_eq!(r.body["user"], format!("{shop_role}.{}", got.body["ref"].as_str().unwrap()));
    assert_eq!(r.body["project_id"], shop.to_string());
    assert_eq!(r.body["url"], variable_value(app, shop_prod, "WORKSPACE_DATABASE_URL").await);
    let password = r.body["password"].as_str().unwrap().to_owned();
    assert_eq!(password.len(), 43);
    let by_role = app.post(&reveal, &admin.auth, json!({ "role": shop_role })).await;
    by_role.assert(StatusCode::OK, "");
    assert_eq!(by_role.body["password"], password.as_str());
    let app_url = app.post(&format!("/v1/databases/{pdb}/connection/reveal"), auth, json!({ "role": "app" })).await;
    app_url.assert(StatusCode::OK, "");
    assert_eq!(app_url.body["url"], variable_value(app, shop_prod, "DATABASE_URL").await);
    assert_eq!(app_url.body["project_id"], Value::Null);

    // Admin+ people only: developers and tokens get 403, and no approval.
    app.post(&reveal, &dev.auth, json!({ "project_id": shop })).await.assert(StatusCode::FORBIDDEN, "");
    app.post(&reveal, &token, json!({ "project_id": shop })).await.assert(StatusCode::FORBIDDEN, "");
    app.post(&format!("/v1/databases/{pdb}/connection/reveal"), &token, json!({ "role": "app" }))
        .await
        .assert(StatusCode::FORBIDDEN, "");
    let pending: i64 = sqlx::query_scalar("SELECT count(*) FROM approvals").fetch_one(&app.owner_db).await.unwrap();
    assert_eq!(pending, 0);
    // Exactly one known user.
    for body in [
        json!({}),
        json!({ "role": shop_role, "project_id": shop }),
        json!({ "role": "app" }),
        json!({ "role": "platform" }),
        json!({ "project_id": Uuid::now_v7() }),
    ] {
        app.post(&reveal, auth, body).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    }
    app.post(&format!("/v1/databases/{pdb}/connection/reveal"), auth, json!({ "project_id": shop }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");

    // Audited with the role and project, never the secret.
    let events = c.audit_actions("database.credentials_revealed").await;
    assert_eq!(events.len(), 3, "{events:?}");
    let shop_event = events.iter().find(|e| e["metadata"]["project_id"] == shop.to_string()).unwrap();
    assert_eq!(shop_event["metadata"]["role"], shop_role.as_str());
    let all = serde_json::to_string(&events).unwrap();
    assert!(!all.contains(&password) && !all.contains("postgres://"), "{all}");

    // Rate-limited per account: 10 at once (the admin used one), then 429 with Retry-After.
    for _ in 0..9 {
        app.post(&reveal, &admin.auth, json!({ "project_id": shop })).await.assert(StatusCode::OK, "");
    }
    let r = app.post(&reveal, &admin.auth, json!({ "project_id": shop })).await;
    r.assert(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    assert!(r.headers.get(http::header::RETRY_AFTER).is_some());
    app.post(&reveal, auth, json!({ "project_id": shop })).await.assert(StatusCode::OK, "");
    c.drop_test_databases().await;
}

#[tokio::test]
async fn self_hosted_operators_size_a_database_from_its_settings() {
    let c = Cluster::start_with(|env| {
        env.insert("OXARIUM_EDITION".to_owned(), "self_host".to_owned());
    })
    .await;
    assert!(!c.app.state.config.cloud());
    let app = &c.app;
    let auth = &c.owner.auth;
    let ws = c.owner.workspace_id;
    let (_, prod) = app.create_project(auth, ws, "Shop").await;
    let admin = app.add_member(auth, ws, "admin@example.com", "admin").await;
    let (_, token) = app.create_token(auth, ws, &["databases:read", "databases:write"], None).await;
    let other = c.ready_db(auth, c.app.create_project(auth, ws, "Blog").await.1).await;
    let db = c.ready_db(auth, prod).await;
    let id = uuid_at(&db, "/id");
    let path = format!("/v1/databases/{id}");
    let old = uuid_at(&c.admin_db(id).await, "/instance_id");
    const MIB: i64 = 1 << 20;

    // Operators only (the owner set the server up); a workspace admin or a token cannot.
    app.patch(&path, &admin.auth, json!({ "memory_bytes": 512 * MIB })).await.assert(StatusCode::FORBIDDEN, "");
    app.patch(&path, &token, json!({ "memory_bytes": 512 * MIB })).await.assert(StatusCode::FORBIDDEN, "");
    for body in [json!({ "memory_bytes": 64 * MIB }), json!({ "memory_bytes": 64_i64 << 30 }), json!({ "tier": "pro" })]
    {
        app.patch(&path, auth, body).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    }
    // More than the server has room for: 422, nothing changes.
    // (8 GiB node, db-free overcommits memory 4x, `other` holds its share.)
    let r = app.patch(&path, auth, json!({ "memory_bytes": 32_i64 << 30 })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    assert_eq!(r.body["errors"][0]["field"], "memory_bytes", "{}", r.text);
    assert_eq!(r.body["errors"][0]["code"], "does_not_fit", "{}", r.text);
    assert!(r.body["detail"].as_str().unwrap().contains("32768 MiB"), "{}", r.text);
    // The number for a console's own sentence: the largest size that fits now, in whole MiB,
    // never below the present 256 MiB.
    let e = &r.body["errors"][0];
    assert_eq!(e["resource"], "memory", "{}", r.text);
    let limit = e["limit"].as_i64().unwrap_or(-1);
    assert!((256 * MIB..32 << 30).contains(&limit) && limit % MIB == 0, "{}", r.text);
    assert_eq!(c.admin_db(id).await["memory_bytes"], 256 * MIB);

    // It fits: in place, same instance, the new limit in its spec.
    let r = app.patch(&path, auth, json!({ "memory_bytes": 512 * MIB })).await;
    r.assert(StatusCode::OK, "");
    let after = c.admin_db(id).await;
    assert_eq!((after["memory_bytes"].as_i64(), after["status"].as_str()), (Some(512 * MIB), Some("ready")));
    assert_eq!(uuid_at(&after, "/instance_id"), old);
    c.pass().await;
    let desired = postgres_instances(&c.db_node.desired(0, 0).await.body);
    let spec = desired.iter().find(|i| i["id"] == old.to_string()).unwrap();
    assert_eq!(spec["spec"]["resources"]["memory_bytes"], 512 * MIB, "{spec}");
    // A tier no server here serves (this node is db-free only; a one-server
    // install's `system` node serves every pool): refused on `tier`.
    let r = app.patch(&path, auth, json!({ "tier": "paid", "memory_bytes": 1024 * MIB })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    assert_eq!(r.body["errors"][0]["field"], "tier", "{}", r.text);
    assert_eq!(c.admin_db(id).await["tier"], "free");
    let events = c.audit_actions("database.updated").await;
    let sized: Vec<&Value> = events.iter().filter(|e| e["metadata"]["memory_bytes"].is_object()).collect();
    assert_eq!(sized.len(), 1, "{events:?}");
    assert!(sized.iter().any(|e| e["metadata"]["memory_bytes"] == json!({ "from": 256 * MIB, "to": 512 * MIB })));
    let _ = other;
    c.drop_test_databases().await;
}

/// The postgres spec of the project database `db_ref` as the node is sent it.
async fn project_spec(c: &Cluster, db_ref: &str) -> Value {
    let desired = c.db_node.desired(0, 0).await.body;
    postgres_instances(&desired)
        .into_iter()
        .find(|i| i["spec"]["ref"] == db_ref)
        .map(|i| i["spec"].clone())
        .unwrap_or_else(|| panic!("{db_ref} not in {desired}"))
}

fn spec_role<'a>(spec: &'a Value, name: &str) -> &'a Value {
    spec["roles"].as_array().unwrap().iter().find(|r| r["name"] == name).unwrap_or_else(|| panic!("{name}: {spec}"))
}

/// The Data API's service goes only to an agent that knows `egress_to` (0.5.0). With an older one
/// the switch is kept, the console says what to do, and the service starts with a newer agent.
#[tokio::test]
async fn the_data_service_waits_for_an_agent_that_knows_it() {
    let c = Cluster::start_with(|env| {
        for (k, v) in [
            ("OXARIUM_EDITION", "self_host"),
            ("APPS_DOMAIN", "apps.example.test"),
            ("DATA_IMAGE", "registry.example/oxa-data:0.1.0"),
            ("DATA_ADDR", "10.90.0.1:8444"),
        ] {
            env.insert(k.to_owned(), v.to_owned());
        }
    })
    .await;
    let app = &c.app;
    let auth = &c.owner.auth;
    let (project, prod) = app.create_project(auth, c.owner.workspace_id, "shop").await;
    c.ready_db(auth, prod).await;
    // The simulated agents report their own version with every report: set after each.
    let version = |node: &SimAgent, version: &'static str| {
        let id = node.node_id.unwrap();
        async move {
            sqlx::query("UPDATE nodes SET agent_version = $2 WHERE id = $1")
                .bind(id)
                .bind(version)
                .execute(&app.owner_db)
                .await
                .unwrap();
        }
    };
    version(&c.edge, "0.4.0").await;
    version(&c.db_node, "0.4.0").await;

    let path = format!("/v1/projects/{project}/data-api");
    let r = app.patch(&path, auth, json!({ "enabled": true, "server_bypasses_rls": true })).await;
    r.assert(StatusCode::OK, "");
    c.pg_block.lock().unwrap()["data_api"] = json!({ "state": "on", "error": null });
    c.converge(&c.db_node).await;
    version(&c.db_node, "0.4.0").await;
    schedule(app).await;
    let state = || async {
        let r = app.get(&path, auth).await;
        assert_eq!(r.body["enabled"], true, "{}", r.text);
        let env = r.body["environments"].as_array().unwrap().iter().find(|e| e["kind"] == "production").cloned();
        env.map(|e| (e["state"].clone(), e["state_reason"].clone())).unwrap()
    };
    let workload = || async {
        sqlx::query_as::<_, (Option<String>, Vec<Uuid>)>(
            "SELECT w.unschedulable_reason, array(SELECT i.node_id FROM instances i WHERE i.workload_id = w.id) \
               FROM system_workloads w WHERE w.name = 'data'",
        )
        .fetch_one(&app.owner_db)
        .await
        .unwrap()
    };
    assert_eq!(workload().await, (Some("agent_too_old".to_owned()), Vec::new()));
    let (now, reason) = state().await;
    assert_eq!(now, "preparing", "the database is ready, its address is not");
    assert!(reason.as_str().unwrap().contains("sudo sh install.sh upgrade"), "{reason}");

    // A node with a newer agent beside the older one: there, and only there.
    let newer = c.node("edge", "edge-2").await;
    version(&newer, "0.5.0").await;
    schedule(app).await;
    let (reason, nodes) = workload().await;
    assert_eq!(reason, None);
    assert!(!nodes.is_empty() && nodes.iter().all(|n| Some(*n) == newer.node_id), "{nodes:?}");
    assert_eq!(state().await, (json!("on"), Value::Null));
    let data = |desired: &Value| -> Vec<Value> {
        let all = desired["instances"].as_array().unwrap();
        all.iter().filter(|i| i["spec"]["identity"] == "data").map(|i| i["spec"].clone()).collect()
    };
    assert!(data(&c.edge.desired(0, 0).await.body).is_empty());
    let sent = data(&newer.desired(0, 0).await.body);
    assert!(sent[0]["egress_to"].as_array().unwrap().contains(&json!({ "address": "10.90.0.1", "port": 8444 })));

    // Its agent goes back to one that refuses the field: the instance leaves, the sentence is back.
    version(&newer, "0.4.0").await;
    schedule(app).await;
    assert_eq!(workload().await, (Some("agent_too_old".to_owned()), Vec::new()));
    assert_eq!(state().await.0, "preparing");
    // The older one's update is enough too.
    version(&c.edge, "0.5.0").await;
    schedule(app).await;
    assert_eq!(workload().await.1.first().copied(), c.edge.node_id);
    assert_eq!(state().await.0, "on");
    c.drop_test_databases().await;
}

/// `on` is said once something answers at the address: a running instance of the Data API's service
/// has the database. Not while the instance starts, nor before it took a snapshot that holds the
/// database.
#[tokio::test]
async fn the_data_api_is_on_once_its_service_has_the_database() {
    let c = Cluster::start_with(|env| {
        for (k, v) in [
            ("OXARIUM_EDITION", "self_host"),
            ("APPS_DOMAIN", "apps.example.test"),
            ("DATA_IMAGE", "registry.example/oxa-data:0.1.0"),
            ("DATA_ADDR", "10.90.0.1:8444"),
        ] {
            env.insert(k.to_owned(), v.to_owned());
        }
    })
    .await;
    let app = &c.app;
    let auth = &c.owner.auth;
    let workspace = c.owner.workspace_id;
    let (project, prod) = app.create_project(auth, workspace, "shop").await;
    let db = c.ready_db(auth, prod).await;
    let path = &format!("/v1/projects/{project}/data-api");
    let sign_in = |on: bool| async move {
        sqlx::query(
            "INSERT INTO workspace_auth (workspace_id, enabled) VALUES ($1, $2) \
             ON CONFLICT (workspace_id) DO UPDATE SET enabled = EXCLUDED.enabled",
        )
        .bind(workspace)
        .bind(on)
        .execute(&app.owner_db)
        .await
        .unwrap();
    };
    // The simulated agents report an older version with every report.
    let agents_know_it = || async {
        sqlx::query("UPDATE nodes SET agent_version = '0.5.0'").execute(&app.owner_db).await.unwrap();
    };
    let switch = |on: bool| async move {
        agents_know_it().await;
        let r = app.patch(path, auth, json!({ "enabled": on, "server_bypasses_rls": true })).await;
        r.assert(StatusCode::OK, "");
    };
    let production = || async {
        let r = app.get(path, auth).await;
        r.body["environments"].as_array().unwrap().iter().find(|e| e["kind"] == "production").cloned().unwrap()
    };

    sign_in(true).await;
    switch(true).await;
    c.pg_block.lock().unwrap()["data_api"] = json!({ "state": "on", "error": null });
    c.converge(&c.db_node).await;
    agents_know_it().await;
    schedule(app).await;
    let instance: Uuid = sqlx::query_scalar(
        "SELECT i.id FROM instances i JOIN system_workloads w ON w.id = i.workload_id WHERE w.name = 'data' ORDER BY i.id",
    )
    .fetch_one(&app.owner_db)
    .await
    .unwrap();
    // What the process does: it asks after the snapshot it has, puts a newer one to use, asks after that.
    let asks = |since: i64| async move {
        let answer = oxarium_backend::service::data_snapshot::follow(&app.state, instance, since, Duration::ZERO, None);
        answer.await.unwrap().map(|body| serde_json::from_slice::<Value>(&body).unwrap())
    };
    let follows = |mut since: i64| async move {
        while let Some(newer) = asks(since).await {
            since = newer["generation"].as_i64().unwrap();
        }
        since
    };

    let env = production().await;
    assert_eq!(env["state"], "preparing", "the instance is placed: {env}");
    assert!(env["state_reason"].as_str().unwrap().contains("does not serve it yet"), "{env}");
    let first = asks(0).await.expect("a snapshot");
    assert_eq!(first["databases"][0]["ref"], db["ref"], "{first}");
    assert_eq!(production().await["state"], "preparing", "it has asked for the first one, and does not run");
    c.converge(&c.edge).await;
    assert_eq!(production().await["state"], "preparing", "it runs, and has not said that it has one");
    let has = follows(first["generation"].as_i64().unwrap()).await;
    let env = production().await;
    assert_eq!((&env["state"], &env["state_reason"]), (&json!("on"), &Value::Null), "{env}");
    // It asks after the same one about once a minute: that leaves the row as it is, without a lock.
    let row = || async {
        let row = sqlx::query_scalar::<_, String>("SELECT concat(xmin, ' ', xmax) FROM data_api_holders");
        row.fetch_one(&app.owner_db).await.unwrap()
    };
    let before = row().await;
    assert_eq!(follows(has).await, has);
    assert_eq!(row().await, before);

    // Something else changes: the instance is a snapshot behind and serves this database all the same.
    let (other, _) = app.create_project(auth, workspace, "other").await;
    sqlx::query("UPDATE projects SET suspended_at = now() WHERE id = $1")
        .bind(other)
        .execute(&app.owner_db)
        .await
        .unwrap();
    let newest: i64 =
        sqlx::query_scalar("SELECT data_generation FROM fleet_state").fetch_one(&app.owner_db).await.unwrap();
    assert!(newest > has, "{newest} after {has}");
    assert_eq!(production().await["state"], "on");

    // Off and on again: what the instance has is from while it was off.
    switch(false).await;
    assert_eq!(production().await["state"], "off");
    let has = follows(has).await;
    switch(true).await;
    assert_eq!(production().await["state"], "preparing");
    follows(has).await;
    assert_eq!(production().await["state"], "on");

    // The process starts anew: it has nothing until it asks after its first snapshot.
    let first = asks(0).await.expect("a snapshot");
    assert_eq!(production().await["state"], "preparing");
    follows(first["generation"].as_i64().unwrap()).await;
    assert_eq!(production().await["state"], "on");
    c.report_one(&c.edge, instance, "starting").await;
    assert_eq!(production().await["state"], "preparing", "it does not run");
    c.report_one(&c.edge, instance, "running").await;
    assert_eq!(production().await["state"], "on");

    // Sign-in is off: there is no address, so nothing waits for one.
    sign_in(false).await;
    let env = production().await;
    assert_eq!((&env["state"], &env["url"]), (&json!("on"), &Value::Null), "{env}");
    c.drop_test_databases().await;
}

/// What the Data API's service counts (insights.md "The Data API, as built"): every report adds to its minute,
/// the minutes add up to hours, and the console reads both.
#[tokio::test]
async fn the_data_apis_numbers_add_up() {
    let c = Cluster::start().await;
    let app = &c.app;
    let auth = &c.owner.auth;
    let (project, prod) = app.create_project(auth, c.owner.workspace_id, "shop").await;
    let db = c.ready_db(auth, prod).await;
    let db_ref = db["ref"].as_str().unwrap();
    let path = format!("/v1/projects/{project}/data-api/metrics");
    let counted = |db: &str, requests: u64, errors_4xx: u64, errors_5xx: u64, latency: &[u64]| {
        json!({ "ref": db, "requests": requests, "status_2xx": requests - errors_4xx - errors_5xx,
                "status_4xx": errors_4xx, "status_5xx": errors_5xx, "latency": latency, "queued": 0, "shed": 0,
                "connections": 1 })
    };
    let report = async |databases: Value| {
        let report = serde_json::from_value(json!({ "version": "0.1.0", "databases": databases })).unwrap();
        oxarium_backend::service::data_report::record(&app.state, report).await.unwrap();
    };
    let read = async |query: String| {
        let r = app.get(&format!("{path}?{query}"), auth).await;
        r.assert(StatusCode::OK, "");
        r.body
    };
    let sum = |m: &Value, k: &str| m[k].as_array().unwrap().iter().filter_map(Value::as_i64).sum::<i64>();
    let sums = |m: &Value| ["requests", "errors_4xx", "errors_5xx"].map(|k| sum(m, k));

    // Two instances: 94 quick answers and 6 that took up to a second. A database that nobody knows and a second
    // entry of the same one are passed over.
    let twice = counted(db_ref, 7, 0, 0, &[7]);
    let unknown = counted("aaaaaaaaaaaaaa", 5, 0, 0, &[5]);
    report(json!([counted(db_ref, 94, 2, 0, &[90, 4]), unknown, twice])).await;
    let mut slow = [0; 18];
    slow[17] = 6;
    report(json!([counted(db_ref, 6, 0, 3, &slow)])).await;
    let m = read(format!("environment_id={prod}&range=1h")).await;
    assert_eq!((&m["environment_id"], &m["range"], &m["step_s"]), (&json!(prod), &json!("1h"), &json!(60)));
    assert_eq!(m["at"].as_array().unwrap().len(), 60);
    assert_eq!(sums(&m), [100, 2, 3], "{m}");
    assert_eq!((&m["requests"][0], &m["latency_p95_ms"][0]), (&Value::Null, &Value::Null), "nothing came then");
    let totals = |requests: i64| json!({ "requests": requests, "errors_4xx": 2, "errors_5xx": 3, "latency_p50_ms": 1, "latency_p95_ms": 1000 });
    assert_eq!(m["totals"], totals(100), "counted from all answers");

    // Two hours later they are hours too, and a week shows those with the minutes of now.
    let roll_up = async || {
        let mut conn = app.db.acquire().await.unwrap();
        oxarium_backend::repo::data_api_metrics::roll_up(&mut conn).await.unwrap();
    };
    let rows = async |step_s: i32| -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM data_api_metrics WHERE step_s = $1")
            .bind(step_s)
            .fetch_one(&app.db)
            .await
            .unwrap()
    };
    let shift = async |by: &str| {
        let sql = format!("UPDATE data_api_metrics SET bucket = bucket - CASE step_s WHEN 60 THEN {by} END");
        sqlx::query(sqlx::AssertSqlSafe(sql)).execute(&app.db).await.unwrap();
    };
    shift("interval '2 hours'").await;
    roll_up().await;
    roll_up().await;
    assert!(rows(3600).await > 0);
    report(json!([counted(db_ref, 1, 0, 0, &[1])])).await;
    for (range, step, points) in [("24h", 600, 144), ("7d", 3600, 168), ("30d", 3600, 720)] {
        let m = read(format!("environment_id={prod}&range={range}")).await;
        assert_eq!((&m["step_s"], m["at"].as_array().unwrap().len()), (&json!(step), points), "{range}");
        assert_eq!((sums(&m), &m["totals"]), ([101, 2, 3], &totals(101)), "{range}: {m}");
    }

    // Minutes are kept a day, hours 30 days.
    shift("interval '1 day' ELSE interval '30 days'").await;
    roll_up().await;
    assert_eq!((rows(60).await, rows(3600).await), (0, 0));

    // Who reads them, and of which environment. One without a database has no numbers.
    let (_, token) = app.create_token(auth, c.owner.workspace_id, &["metrics:read"], None).await;
    let (_, other) = app.create_token(auth, c.owner.workspace_id, &["databases:read"], None).await;
    let of_prod = format!("{path}?environment_id={prod}");
    app.get(&of_prod, &token).await.assert(StatusCode::OK, "");
    app.get(&of_prod, &other).await.assert(StatusCode::FORBIDDEN, "");
    let preview = app.create_environment(auth, project, "pr-1").await;
    let m = read(format!("environment_id={preview}")).await;
    let nothing =
        json!({ "requests": 0, "errors_4xx": 0, "errors_5xx": 0, "latency_p50_ms": null, "latency_p95_ms": null });
    assert_eq!((&m["range"], &m["totals"]), (&json!("24h"), &nothing), "{m}");
    let (_, foreign) = app.create_project(auth, c.owner.workspace_id, "blog").await;
    app.get(&format!("{path}?environment_id={foreign}"), auth).await.assert(StatusCode::NOT_FOUND, "not_found");
    for bad in [path.clone(), format!("{path}?environment_id=x"), format!("{of_prod}&range=2h")] {
        app.get(&bad, auth).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    }
    c.drop_test_databases().await;
}

/// The roles of the Data API, as the agent makes them, in the test server that every test shares.
const DATA_API_ROLES: &str = "DO $$ DECLARE r text; BEGIN \
     FOREACH r IN ARRAY ARRAY['anon', 'authenticated', 'service_role'] LOOP \
       BEGIN EXECUTE format('CREATE ROLE %I NOLOGIN', r); \
       EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END; \
     END LOOP; END $$;";

/// While the API is off, its list says what switching on opens, also where the API was on before:
/// a table with row level security that nobody granted opens with the defaults.
#[tokio::test]
async fn the_data_apis_list_says_what_switching_on_opens() {
    let c = Cluster::start().await;
    let app = &c.app;
    let auth = &c.owner.auth;
    let (project, prod) = app.create_project(auth, c.owner.workspace_id, "shop").await;
    let db = c.ready_db(auth, prod).await;
    let db_ref = db["ref"].as_str().unwrap().to_owned();
    let mut admin = PgConnection::connect(&c.router.pg.url_for(&pg_database(&db_ref))).await.unwrap();
    // It was on before: the roles are there, and `service_role` has its grant on what it saw then.
    let sql = format!(
        "{DATA_API_ROLES} \
         CREATE TABLE made_since (id int); \
         CREATE TABLE granted_since (id int); GRANT SELECT ON granted_since TO anon; \
         CREATE TABLE by_column (id int, secret text); GRANT SELECT (id) ON by_column TO anon; \
         CREATE TABLE narrowed (id int); GRANT SELECT, INSERT, UPDATE, DELETE ON narrowed TO service_role; \
         GRANT SELECT ON narrowed TO authenticated; \
         CREATE TABLE no_rls (id int); GRANT SELECT ON no_rls TO service_role; \
         ALTER TABLE made_since ENABLE ROW LEVEL SECURITY; ALTER TABLE granted_since ENABLE ROW LEVEL SECURITY; \
         ALTER TABLE by_column ENABLE ROW LEVEL SECURITY; ALTER TABLE narrowed ENABLE ROW LEVEL SECURITY; \
         CREATE POLICY everyone ON granted_since FOR SELECT USING (true); \
         CREATE VIEW invoker_view WITH (security_invoker = on) AS SELECT 1 AS one;"
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql)).execute(&mut admin).await.unwrap();
    admin.close().await.ok();

    let r = app.get(&format!("/v1/projects/{project}/data-api/objects?environment_id={prod}"), auth).await;
    r.assert(StatusCode::OK, "");
    let listed = |name: &str| {
        let rows = r.body["data"].as_array().unwrap();
        let o = rows.iter().find(|o| o["name"] == name).unwrap_or_else(|| panic!("{name}: {}", r.text));
        json!([o["state"], o["reason"], o["anon"], o["authenticated"]])
    };
    let all = json!(["delete", "insert", "select", "update"]);
    assert_eq!(listed("made_since"), json!(["no_policy", null, all, all]));
    assert_eq!(listed("granted_since"), json!(["open", null, all, all]), "the defaults come beside its own grant");
    assert_eq!(listed("invoker_view"), json!(["open", null, all, all]));
    // What the project said by column stands, and what it left of a table that was open.
    assert_eq!(listed("by_column"), json!(["no_policy", null, ["select"], []]));
    assert_eq!(listed("narrowed"), json!(["no_policy", null, [], ["select"]]));
    assert_eq!(listed("no_rls"), json!(["closed", "rls_off", [], []]));
    app.get(&format!("/v1/projects/{project}/data-api/objects?environment_id={prod}&schemas=public,pg_catalog"), auth)
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    c.drop_test_databases().await;
}

/// The login of a project's app has the rights of the owner, with the first agent that knows how, until the project says
/// that row level security binds its server: it does not bind an owner (database.md "The app's own login").
#[tokio::test]
async fn the_apps_login_has_the_rights_of_the_owner() {
    let c = Cluster::start().await;
    let (app, auth) = (&c.app, &c.owner.auth);
    let (project, prod) = app.create_project(auth, c.owner.workspace_id, "shop").await;
    let db = c.ready_db(auth, prod).await;
    let db_ref = db["ref"].as_str().unwrap();
    let login = async |name: &str| {
        let spec = project_spec(&c, db_ref).await;
        let role = spec_role(&spec, name);
        (role["as_owner"] == true, role["bypass_rls"] == true)
    };
    let agent = async |version: &str| {
        let sql = "UPDATE nodes SET agent_version = $1";
        sqlx::query(sql).bind(version).execute(&app.owner_db).await.unwrap();
        controller::respec_learned(&app.state).await;
    };
    // An older one would refuse the whole spec.
    agent("0.7.2").await;
    assert_eq!((login("app").await, login("readonly").await), ((false, false), (false, true)));
    agent("0.8.0").await;
    assert_eq!((login("app").await, login("readonly").await), ((true, false), (false, true)));
    assert_eq!(login("migration").await, (false, false));

    let path = format!("/v1/projects/{project}/data-api");
    for (says, its) in [(false, (false, false)), (true, (true, true))] {
        app.patch(&path, auth, json!({ "server_bypasses_rls": says })).await.assert(StatusCode::OK, "");
        assert_eq!(login("app").await, its, "{says}");
    }
    c.drop_test_databases().await;
}

#[tokio::test]
async fn the_data_api_switch_reaches_the_spec() {
    let c = Cluster::start_with(|env| {
        env.insert("APPS_DOMAIN".to_owned(), "apps.example.test".to_owned());
    })
    .await;
    let app = &c.app;
    let auth = &c.owner.auth;
    let (project, prod) = app.create_project(auth, c.owner.workspace_id, "shop").await;
    let db = c.ready_db(auth, prod).await;
    let id = uuid_at(&db, "/id");
    let db_ref = db["ref"].as_str().unwrap().to_owned();
    let path = format!("/v1/projects/{project}/data-api");
    let logins = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM database_credentials WHERE database_id = $1 AND role IN ('authenticator', 'oxa_service')",
        )
        .bind(id)
        .fetch_one(&app.owner_db)
        .await
        .unwrap()
    };

    let r = app.get(&path, auth).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["enabled"], false);
    assert_eq!(r.body["schemas"], json!(["public"]));
    assert_eq!(r.body["server_bypasses_rls"], Value::Null);
    assert_eq!(r.body["max_rows"], 1000);
    let limits = |v: &Value| ["anon_timeout_ms", "user_timeout_ms", "server_timeout_ms"].map(|f| v[f].as_i64());
    assert_eq!(limits(&r.body), [Some(3000), Some(8000), Some(8000)]);
    let prod_env = r.body["environments"].as_array().unwrap().iter().find(|e| e["kind"] == "production").cloned();
    assert_eq!(prod_env.unwrap()["state"], "off", "{}", r.text);

    // An agent that does not know the Data API: nothing changes.
    app.patch(&path, auth, json!({ "enabled": true, "server_bypasses_rls": false }))
        .await
        .assert(StatusCode::CONFLICT, "data_api_not_ready");
    assert!(spec_role(&project_spec(&c, &db_ref).await, "readonly").get("bypass_rls").is_none());
    sqlx::query("UPDATE nodes SET agent_version = '0.4.0'").execute(&app.owner_db).await.unwrap();

    // Bad settings.
    for (body, field) in [
        (json!({}), "enabled"),
        (json!({ "schemas": ["public", "public"] }), "schemas[1]"),
        (json!({ "schemas": ["pg_catalog"] }), "schemas[0]"),
        (json!({ "schemas": ["auth"] }), "schemas[0]"),
        (json!({ "max_rows": 10001 }), "max_rows"),
        (json!({ "anon_timeout_ms": 60_001 }), "anon_timeout_ms"),
        (json!({ "user_timeout_ms": 0 }), "user_timeout_ms"),
    ] {
        let r = app.patch(&path, auth, body.clone()).await;
        r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
        assert_eq!(r.body["errors"][0]["field"], field, "{body}: {}", r.text);
    }

    // Production has a table with RLS: the switch asks about the app's server.
    for sql in ["CREATE TABLE notes (id int)", "ALTER TABLE notes ENABLE ROW LEVEL SECURITY"] {
        c.query(auth, id, json!({ "sql": sql, "read_only": false })).await.assert(StatusCode::OK, "");
    }
    // What switching on would open: a table with RLS (no policy yet), a table without, a view.
    c.query(auth, id, json!({ "sql": "CREATE TABLE open_items (id int)", "read_only": false }))
        .await
        .assert(StatusCode::OK, "");
    c.query(auth, id, json!({ "sql": "CREATE VIEW item_view AS SELECT 1 AS one", "read_only": false }))
        .await
        .assert(StatusCode::OK, "");
    let objects = format!("{path}/objects?environment_id={prod}");
    let r = app.get(&objects, auth).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["rls_tables"], 1, "{}", r.text);
    // The schema `realtime` is the platform's and locked, unless the project has made it.
    let mut admin = PgConnection::connect(&c.router.pg.url_for(&pg_database(&db_ref))).await.unwrap();
    let messages = "CREATE SCHEMA realtime; GRANT USAGE ON SCHEMA realtime TO PUBLIC; \
                    CREATE TABLE realtime.messages (topic text); GRANT SELECT ON realtime.messages TO PUBLIC; \
                    ALTER TABLE realtime.messages ENABLE ROW LEVEL SECURITY";
    sqlx::raw_sql(messages).execute(&mut admin).await.unwrap();
    for (locked, rls_tables) in [(true, 1), (false, 2)] {
        let r = app.get(&objects, auth).await;
        assert_eq!(r.body["rls_tables"], rls_tables, "{}", r.text);
        let schema = app.get(&format!("/v1/databases/{id}/schema"), auth).await;
        let schemas = schema.body["schemas"].as_array().unwrap();
        assert_eq!(schemas.iter().find(|s| s["name"] == "realtime").unwrap()["locked"], locked);
        let theirs = format!("ALTER SCHEMA realtime OWNER TO {}", pg_role(&db_ref, "migration"));
        sqlx::raw_sql(sqlx::AssertSqlSafe(theirs)).execute(&mut admin).await.unwrap();
    }
    sqlx::raw_sql("DROP SCHEMA realtime CASCADE").execute(&mut admin).await.unwrap();
    admin.close().await.ok();
    assert_eq!(r.body["truncated"], false);
    let object = |name: &str| {
        r.body["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["name"] == name)
            .cloned()
            .unwrap_or_else(|| panic!("{name}: {}", r.text))
    };
    assert_eq!((object("notes")["state"].clone(), object("notes")["rls"].clone()), (json!("no_policy"), json!(true)));
    assert_eq!(
        (object("open_items")["state"].clone(), object("open_items")["reason"].clone()),
        (json!("closed"), json!("rls_off"))
    );
    assert_eq!(object("open_items")["anon"], json!([]));
    assert_eq!(object("item_view")["reason"], "not_security_invoker");
    assert!(object("notes").get("_partition").is_none(), "the advisor's fields stay inside");
    let advice = app.get(&format!("{path}/advice?environment_id={prod}"), auth).await;
    advice.assert(StatusCode::OK, "");
    let found: Vec<(String, String)> = advice.body["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| (a["rule"].as_str().unwrap().to_owned(), a["object"].as_str().unwrap().to_owned()))
        .collect();
    for want in [("table_without_rls", "open_items"), ("view_skips_rls", "item_view")] {
        assert!(found.contains(&(want.0.to_owned(), want.1.to_owned())), "{want:?}: {}", advice.text);
    }
    app.get(&format!("{path}/objects"), auth).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    app.get(&format!("{path}/objects?environment_id={}", Uuid::now_v7()), auth).await.assert(StatusCode::NOT_FOUND, "");

    let r = app.patch(&path, auth, json!({ "enabled": true })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    assert_eq!(r.body["errors"][0], json!({ "field": "server_bypasses_rls", "code": "required" }), "{}", r.text);
    assert_eq!(logins().await, 0);

    // A router that holds the newest routes is told of the switch (its long-poll answers), not only
    // one that asks for all of them.
    let seen = c.sync_routes().await["generation"].as_i64().unwrap();
    c.sim.routes(seen, 0).await.assert(204, "");
    let r = app
        .patch(&path, auth, json!({ "enabled": true, "server_bypasses_rls": false, "schemas": ["public", "api"] }))
        .await;
    r.assert(StatusCode::OK, "");
    c.sim.routes(seen, 0).await.assert(200, "");
    assert_eq!(r.body["enabled"], true);
    assert_eq!(r.body["enabled_by"]["type"], "account");
    assert_eq!(r.body["server_bypasses_rls"], false);
    let prod_env = r.body["environments"].as_array().unwrap().iter().find(|e| e["kind"] == "production").cloned();
    assert_eq!(prod_env.unwrap()["state"], "preparing", "{}", r.text);
    assert_eq!(logins().await, 2);
    let spec = project_spec(&c, &db_ref).await;
    assert_eq!(spec["data_api"]["schemas"], json!(["public", "api"]), "{spec}");
    assert_eq!(spec["data_api"]["auto_rls"], true);
    for key in ["authenticator_verifier", "service_verifier"] {
        assert!(spec["data_api"][key].as_str().unwrap().starts_with("SCRAM-SHA-256$"), "{spec}");
    }
    assert_ne!(spec["data_api"]["authenticator_verifier"], spec["data_api"]["service_verifier"]);
    for name in ["authenticator", "oxa_service"] {
        assert!(spec["roles"].as_array().unwrap().iter().all(|r| r["name"] != name), "{spec}");
    }
    assert_eq!(spec_role(&spec, "readonly")["bypass_rls"], true, "the console reads every row");
    assert!(spec_role(&spec, "app").get("bypass_rls").is_none());
    let first = spec["data_api"]["authenticator_verifier"].clone();
    // The two roles reach the routers only once every router has the `data` listener (an older
    // one refuses the whole entry when it meets an unknown role), and never as a login.
    let routes = c.sync_routes().await;
    let text = route(&routes, &db_ref).to_string();
    assert!(!text.contains("authenticator") && !text.contains("oxa_service"), "{text}");
    let report = |version: &str| json!({ "router_version": version, "databases": [] });
    c.sim.call("POST", "/agent/v1/router/report", Some(&report("0.4.0"))).await.assert(204, "");
    let text = route(&c.sync_routes().await, &db_ref).to_string();
    assert!(!text.contains("authenticator") && !text.contains("oxa_service"), "no data listener yet: {text}");
    c.sim.call("POST", "/agent/v1/router/report", Some(&report("0.5.0"))).await.assert(204, "");
    let routes = c.sync_routes().await;
    let data_route = route(&routes, &db_ref);
    for name in ["authenticator", "oxa_service"] {
        let key = &data_route["roles"][name];
        assert!(key["client_key"].is_string() && key["server_key"].is_string(), "{data_route}");
        assert!(!data_route["logins"].as_array().unwrap().iter().any(|l| l["user"] == name), "{data_route}");
    }
    assert!(data_route["pool"]["data"].as_u64().is_some_and(|n| (4..=32).contains(&n)), "{data_route}");
    c.sim.call("POST", "/agent/v1/router/report", Some(&report("0.4.0"))).await.assert(204, "");
    let routes = c.sync_routes().await;
    let rolled_back = route(&routes, &db_ref);
    assert!(rolled_back["roles"].get("authenticator").is_none(), "rolled back: {rolled_back}");
    assert!(rolled_back["pool"].get("data").is_none(), "{rolled_back}");

    // While the API serves here, what the roles hold decides: a grant made by hand (no event
    // trigger in this database) on a table without RLS is open, and a view whose
    // security_invoker is spelled `t` is no "not_security_invoker".
    let mut admin = PgConnection::connect(&c.router.pg.url_for(&pg_database(&db_ref))).await.unwrap();
    let sql = format!(
        "{DATA_API_ROLES} GRANT SELECT ON open_items TO anon; \
         CREATE VIEW short_invoker WITH (security_invoker = t) AS SELECT 1 AS one; \
         CREATE SCHEMA later; CREATE TABLE later.items (id int); ALTER TABLE later.items ENABLE ROW LEVEL SECURITY;"
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql)).execute(&mut admin).await.unwrap();
    admin.close().await.ok();
    c.pg_block.lock().unwrap()["data_api"] = json!({ "state": "on", "error": null });
    c.converge(&c.db_node).await;
    sqlx::query("UPDATE nodes SET agent_version = '0.4.0'").execute(&app.owner_db).await.unwrap();
    let r = app.get(&path, auth).await;
    let prod_env = r.body["environments"].as_array().unwrap().iter().find(|e| e["kind"] == "production").cloned();
    assert_eq!(prod_env.unwrap()["state"], "on", "{}", r.text);

    // What oxa-data serves: nothing while the project's host is not served (sign-in off).
    let snapshot = || async {
        let body = oxarium_backend::service::data_snapshot::long_poll(&app.state, 0, std::time::Duration::ZERO, None)
            .await
            .unwrap()
            .expect("a snapshot");
        serde_json::from_slice::<Value>(&body).unwrap()
    };
    assert_eq!(snapshot().await["databases"], json!([]));
    sqlx::query(
        "INSERT INTO workspace_auth (workspace_id, enabled) VALUES ($1, true) \
         ON CONFLICT (workspace_id) DO UPDATE SET enabled = true",
    )
    .bind(c.owner.workspace_id)
    .execute(&app.owner_db)
    .await
    .unwrap();
    // A secret key as the console makes one: only its hash is kept.
    let secret = "oxs_test-secret-key-of-production";
    let sha256: String = sqlx::query_scalar(
        "INSERT INTO auth_secret_keys (id, workspace_id, project_id, environment_id, key_hash) \
         VALUES ($1, $2, $3, $4, sha256(convert_to($5, 'UTF8'))) RETURNING encode(key_hash, 'hex')",
    )
    .bind(Uuid::now_v7())
    .bind(c.owner.workspace_id)
    .bind(project)
    .bind(prod)
    .bind(secret)
    .fetch_one(&app.owner_db)
    .await
    .unwrap();
    let project_ref: String = sqlx::query_scalar("SELECT ref FROM projects WHERE id = $1")
        .bind(project)
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    let served = snapshot().await;
    let entry = &served["databases"][0];
    assert_eq!(served["databases"].as_array().unwrap().len(), 1, "{served}");
    assert_eq!(entry["ref"], db_ref.as_str());
    assert_eq!(entry["host"], format!("{project_ref}.apps.example.test"));
    assert_eq!(entry["path"], "");
    assert!(
        entry["issuer"].as_str().unwrap().ends_with(&format!("{project_ref}.apps.example.test/auth/v1")),
        "{entry}"
    );
    assert_eq!(entry["publishable_key"], project_ref.as_str());
    assert_eq!(entry["secret_keys"], json!([{ "sha256": sha256, "expires_at": null }]));
    assert!(!served.to_string().contains(secret), "no secret in the snapshot");
    assert!(entry["jwks"][0]["kid"].is_string() && entry["jwks"][0].get("d").is_none(), "{entry}");
    assert_eq!(entry["settings"]["schemas"], json!(["public", "api"]));
    assert!(entry["memory_bytes"].as_i64().unwrap() > 0);
    // The project's time limits: a change is a new snapshot, and no recent sign-in or agent is asked for it.
    let r = app.patch(&path, auth, json!({ "anon_timeout_ms": 1000, "server_timeout_ms": 60_000 })).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(limits(&r.body), [Some(1000), Some(8000), Some(60_000)]);
    let changed = snapshot().await;
    assert!(changed["generation"].as_i64() > served["generation"].as_i64(), "{changed}");
    assert_eq!(
        changed["databases"][0]["settings"]["timeouts_ms"],
        json!({ "anon": 1000, "authenticated": 8000, "service_role": 60_000 })
    );
    // Realtime is off until somebody switches it on, and the service is told.
    assert_eq!((&r.body["realtime"], &changed["databases"][0]["settings"]["realtime"]), (&json!(false), &json!(false)));
    let r = app.patch(&path, auth, json!({ "realtime": true })).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["realtime"], true);
    let live = snapshot().await;
    assert!(live["generation"].as_i64() > changed["generation"].as_i64(), "{live}");
    assert_eq!(live["databases"][0]["settings"]["realtime"], true);
    // An agent that does not know the field would refuse the whole spec. It is told once it is one that does.
    assert!(project_spec(&c, &db_ref).await["data_api"].get("realtime").is_none());
    sqlx::query("UPDATE nodes SET agent_version = '0.11.0'").execute(&app.owner_db).await.unwrap();
    controller::respec_learned(&app.state).await;
    assert_eq!(project_spec(&c, &db_ref).await["data_api"]["realtime"], true);
    for (on, told) in [(false, None), (true, Some(&json!(true)))] {
        app.patch(&path, auth, json!({ "realtime": on })).await.assert(StatusCode::OK, "");
        assert_eq!(project_spec(&c, &db_ref).await["data_api"].get("realtime"), told);
    }
    // Its public channels are the service's matter: the agent is not told.
    assert_eq!(r.body["realtime_private_only"], false);
    let spec = project_spec(&c, &db_ref).await;
    for on in [true, false] {
        let before = snapshot().await["generation"].as_i64();
        let r = app.patch(&path, auth, json!({ "realtime_private_only": on })).await;
        r.assert(StatusCode::OK, "");
        assert_eq!(r.body["realtime_private_only"], on);
        let after = snapshot().await;
        assert!(after["generation"].as_i64() > before, "{after}");
        assert_eq!(after["databases"][0]["settings"]["realtime_private_only"], on);
    }
    assert_eq!(project_spec(&c, &db_ref).await, spec);

    // A key that came from a browser: a made-up hash and another database's ref tell nobody; this
    // project's key tells its admins once.
    let told = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM audit_events WHERE action = 'data_api.key_in_browser'")
            .fetch_one(&app.owner_db)
            .await
            .unwrap()
    };
    let report = |db: &str, sha: &str| {
        serde_json::from_value::<oxarium_backend::service::data_report::DataReport>(json!({
            "version": "0.1.0",
            "databases": [{ "ref": db, "requests": 3, "status_2xx": 2, "status_4xx": 1, "status_5xx": 0,
                            "latency_p50_ms": 1.5, "latency_p95_ms": 4.0, "queued": 0, "shed": 0, "connections": 1 }],
            "exposed_keys": [{ "ref": db, "sha256": sha, "at": "2026-12-24T10:00:00Z" }],
        }))
        .unwrap()
    };
    for (db, sha) in [(db_ref.as_str(), "ab".repeat(32)), ("aaaaaaaaaaaaaa", sha256.clone())] {
        oxarium_backend::service::data_report::record(&app.state, report(db, &sha)).await.unwrap();
    }
    assert_eq!(told().await, 0, "nobody raises the alarm without the key");
    for _ in 0..2 {
        oxarium_backend::service::data_report::record(&app.state, report(&db_ref, &sha256)).await.unwrap();
    }
    assert_eq!(told().await, 1, "once a day");

    // A database oxa-data cannot serve as it is set up: the environment says so while reports name it.
    let unset = |code: &str| {
        serde_json::from_value::<oxarium_backend::service::data_report::DataReport>(json!({
            "version": "0.1.0",
            "databases": [{ "ref": db_ref, "requests": 0, "status_2xx": 0, "status_4xx": 0, "status_5xx": 0,
                            "latency_p50_ms": 0.0, "latency_p95_ms": 0.0, "queued": 0, "shed": 0, "connections": 0,
                            "error": code }],
        }))
        .unwrap()
    };
    let prod_state = || async {
        let r = app.get(&path, auth).await;
        let env = r.body["environments"].as_array().unwrap().iter().find(|e| e["kind"] == "production").cloned();
        env.map(|e| (e["state"].clone(), e["state_reason"].clone())).unwrap()
    };
    oxarium_backend::service::data_report::record(&app.state, unset("a_code_from_later")).await.unwrap();
    assert_eq!(prod_state().await.0, "on", "an unknown code is ignored");
    oxarium_backend::service::data_report::record(&app.state, unset("embed_function_denied")).await.unwrap();
    let (state, reason) = prod_state().await;
    assert_eq!(state, "failed");
    assert!(reason.as_str().unwrap().contains("can no longer run"), "{reason}");
    oxarium_backend::service::data_report::record(&app.state, unset("schema_too_large")).await.unwrap();
    let (state, reason) = prod_state().await;
    assert_eq!(state, "failed");
    assert!(reason.as_str().unwrap().contains("Expose fewer schemas"), "{reason}");
    sqlx::query("UPDATE data_api_errors SET seen_at = now() - interval '61 seconds'")
        .execute(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(prod_state().await.0, "on", "no report for 60 s: served again");

    let listed = app.get(&objects, auth).await;
    listed.assert(StatusCode::OK, "");
    let object = |name: &str| {
        listed.body["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["name"] == name)
            .cloned()
            .unwrap_or_else(|| panic!("{name}: {}", listed.text))
    };
    // A grant by hand that got past the event triggers: open, with the reason that should close it.
    assert_eq!(object("open_items")["state"], "open", "{}", listed.text);
    assert_eq!(object("open_items")["reason"], "rls_off");
    assert_eq!(object("open_items")["anon"], json!(["select"]));
    assert_ne!(object("short_invoker")["reason"], "not_security_invoker", "{}", listed.text);
    // What exposing one more schema would open, beside what the API serves now.
    assert!(!listed.text.contains("later"), "{}", listed.text);
    let asked = app.get(&format!("{objects}&schemas=public,later"), auth).await;
    asked.assert(StatusCode::OK, "");
    let state = |name: &str| {
        let rows = asked.body["data"].as_array().unwrap();
        let o = rows.iter().find(|o| o["name"] == name).unwrap_or_else(|| panic!("{name}: {}", asked.text));
        (o["schema"].clone(), o["state"].clone(), o["anon"].clone())
    };
    assert_eq!(state("open_items"), (json!("public"), json!("open"), json!(["select"])));
    let all = json!(["delete", "insert", "select", "update"]);
    assert_eq!(state("items"), (json!("later"), json!("no_policy"), all));
    let advice = app.get(&format!("{path}/advice?environment_id={prod}"), auth).await;
    advice.assert(StatusCode::OK, "");
    let error = advice.body["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["object"] == "open_items" && a["rule"] == "open_against_rules")
        .cloned()
        .unwrap_or_else(|| panic!("open_against_rules: {}", advice.text));
    assert_eq!(error["level"], "error");
    assert_eq!(error["fix"], r#"ALTER TABLE "public"."open_items" ENABLE ROW LEVEL SECURITY;"#);
    assert_eq!(advice.body["data"][0]["level"], "error", "errors first: {}", advice.text);

    // The app's server bypassing RLS.
    app.patch(&path, auth, json!({ "server_bypasses_rls": true })).await.assert(StatusCode::OK, "");
    let spec = project_spec(&c, &db_ref).await;
    assert_eq!(spec_role(&spec, "app")["bypass_rls"], true);
    assert_eq!(spec["data_api"]["authenticator_verifier"], first, "a change of settings keeps the login");

    // Off: the logins go, from the routers too; the setting of the app's server stays.
    let seen = c.sync_routes().await["generation"].as_i64().unwrap();
    app.patch(&path, auth, json!({ "enabled": false })).await.assert(StatusCode::OK, "");
    c.sim.routes(seen, 0).await.assert(200, "");
    assert_eq!(logins().await, 0);
    let spec = project_spec(&c, &db_ref).await;
    assert!(spec.get("data_api").is_none(), "{spec}");
    assert_eq!(spec_role(&spec, "app")["bypass_rls"], true);
    let r = app.get(&path, auth).await;
    assert_eq!(r.body["server_bypasses_rls"], true);
    assert_eq!(r.body["enabled_by"], Value::Null);

    // On again: a new password for authenticator.
    app.patch(&path, auth, json!({ "enabled": true })).await.assert(StatusCode::OK, "");
    let spec = project_spec(&c, &db_ref).await;
    assert_ne!(spec["data_api"]["authenticator_verifier"], first);

    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM audit_events WHERE action LIKE 'data_api.%' AND action <> 'data_api.key_in_browser' \
           AND project_id = $1 ORDER BY id",
    )
    .bind(project)
    .fetch_all(&app.owner_db)
    .await
    .unwrap();
    let updated = "data_api.updated";
    let changes = [updated; 7];
    assert_eq!(actions, [&["data_api.enabled"][..], &changes, &["data_api.disabled", "data_api.enabled"]].concat());
    c.drop_test_databases().await;
}

/// An API token asks for a change of the Data API, and an admin decides (docs/data-api.md section 3).
#[tokio::test]
async fn a_tokens_change_of_the_data_api_waits_for_an_admin() {
    let c = Cluster::start_with(|env| {
        env.insert("APPS_DOMAIN".to_owned(), "apps.example.test".to_owned());
    })
    .await;
    let app = &c.app;
    let auth = &c.owner.auth;
    let ws = c.owner.workspace_id;
    let (project, prod) = app.create_project(auth, ws, "shop").await;
    let db = c.ready_db(auth, prod).await;
    let id = uuid_at(&db, "/id");
    let db_ref = db["ref"].as_str().unwrap().to_owned();
    sqlx::query("UPDATE nodes SET agent_version = '0.4.0'").execute(&app.owner_db).await.unwrap();
    for sql in
        ["CREATE TABLE notes (id int)", "ALTER TABLE notes ENABLE ROW LEVEL SECURITY", "CREATE TABLE plain (id int)"]
    {
        c.query(auth, id, json!({ "sql": sql, "read_only": false })).await.assert(StatusCode::OK, "");
    }
    let path = format!("/v1/projects/{project}/data-api");
    let admin = app.add_member(auth, ws, "admin@example.com", "admin").await;
    let dev = app.add_member(auth, ws, "dev@example.com", "developer").await;
    let (_, token) = app.create_token(auth, ws, &["databases:write"], None).await;
    let (_, reader) = app.create_token(auth, ws, &["databases:read"], None).await;
    let decide = |approval: Uuid, what: &str| format!("/v1/approvals/{approval}/{what}");

    // What is wrong with a request the agent reads itself, and nothing is decided for it.
    app.patch(&path, &reader, json!({ "enabled": true })).await.assert(StatusCode::FORBIDDEN, "forbidden");
    let r = app.patch(&path, &token, json!({ "enabled": true })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    assert_eq!(r.body["errors"][0], json!({ "field": "server_bypasses_rls", "code": "required" }), "{}", r.text);
    app.patch(&path, &token, json!({ "enabled": false })).await.assert(StatusCode::OK, "");

    let asked = app.patch(&path, &token, json!({ "enabled": true, "server_bypasses_rls": false })).await;
    asked.assert(StatusCode::ACCEPTED, "");
    assert_eq!((&asked.body["action"], &asked.body["status"]), (&json!("data_api.update"), &json!("pending")));
    assert_eq!(
        asked.body["resource"]["detail"],
        "switch the Data API on; in production 0 tables open, 1 without a policy, 1 stay closed; \
         the app's server obeys RLS; schemas public"
    );
    assert_eq!(
        asked.body["resource"]["data_api"],
        json!({ "enabled": true, "schemas": ["public"], "auto_rls": true, "server_bypasses_rls": false,
                "max_rows": 1000, "anon_exact_count": true, "anon_timeout_ms": 3000, "user_timeout_ms": 8000,
                "server_timeout_ms": 8000, "realtime": false, "realtime_private_only": false })
    );
    assert_eq!(app.get(&path, auth).await.body["enabled"], false);
    assert!(project_spec(&c, &db_ref).await.get("data_api").is_none());

    // Somebody who may switch it on decides, with a recent sign-in.
    let first = asked.id_at("/id");
    app.post_empty(&decide(first, "approve"), &dev.auth).await.assert(StatusCode::FORBIDDEN, "forbidden");
    app.post_empty(&decide(first, "approve"), &token).await.assert(StatusCode::FORBIDDEN, "forbidden");
    for (minutes, status, code) in [(11, StatusCode::FORBIDDEN, "recent_sign_in_required"), (0, StatusCode::OK, "")] {
        sqlx::query("UPDATE sessions SET confirmed_at = now() - make_interval(mins => $2) WHERE account_id = $1")
            .bind(admin.account_id)
            .bind(minutes)
            .execute(&app.owner_db)
            .await
            .unwrap();
        app.state.sessions.remove_where(|_| true);
        app.post_empty(&decide(first, "approve"), &admin.auth).await.assert(status, code);
    }
    let r = app.get(&path, auth).await;
    assert_eq!((&r.body["enabled"], &r.body["server_bypasses_rls"]), (&json!(true), &json!(false)), "{}", r.text);
    assert_eq!(r.body["enabled_by"]["type"], "token", "{}", r.text);
    assert_eq!(project_spec(&c, &db_ref).await["data_api"]["schemas"], json!(["public"]));

    // It is for the setting that it was asked for: after another change it applies to nothing.
    let asked = app.patch(&path, &token, json!({ "max_rows": 50, "schemas": ["public", "api"] })).await;
    asked.assert(StatusCode::ACCEPTED, "");
    assert_eq!(
        asked.body["resource"]["detail"],
        "change the Data API; in production 0 tables open, 0 without a policy, 0 stay closed; 50 rows an answer; \
         schemas public, api"
    );
    app.patch(&path, auth, json!({ "anon_timeout_ms": 1000 })).await.assert(StatusCode::OK, "");
    let late = asked.id_at("/id");
    app.post_empty(&decide(late, "approve"), &admin.auth).await.assert(StatusCode::CONFLICT, "data_api_changed");
    let r = app.get(&format!("/v1/approvals/{late}"), auth).await;
    assert_eq!((&r.body["status"], &r.body["resource"]["data_api"]["max_rows"]), (&json!("pending"), &json!(50)));
    app.post(&decide(late, "reject"), &admin.auth, json!({})).await.assert(StatusCode::OK, "");
    let r = app.get(&path, auth).await;
    assert_eq!((&r.body["max_rows"], &r.body["schemas"]), (&json!(1000), &json!(["public"])), "{}", r.text);

    // Switching off waits too: it stops an app.
    let asked = app.patch(&path, &token, json!({ "enabled": false })).await;
    asked.assert(StatusCode::ACCEPTED, "");
    assert_eq!(asked.body["resource"]["detail"], "switch the Data API off");
    assert_eq!(app.get(&path, auth).await.body["enabled"], true);
    app.post_empty(&decide(asked.id_at("/id"), "approve"), &admin.auth).await.assert(StatusCode::OK, "");
    assert_eq!(app.get(&path, auth).await.body["enabled"], false);
    assert!(project_spec(&c, &db_ref).await.get("data_api").is_none());

    let events: Vec<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT action, actor_type, metadata -> 'requested_by' ->> 'type' FROM audit_events \
          WHERE action LIKE 'data_api.%' AND project_id = $1 ORDER BY id",
    )
    .bind(project)
    .fetch_all(&app.owner_db)
    .await
    .unwrap();
    let of =
        |action: &str, asked_by: Option<&str>| (action.to_owned(), "account".to_owned(), asked_by.map(str::to_owned));
    let agent = Some("token");
    assert_eq!(events, [of("data_api.enabled", agent), of("data_api.updated", None), of("data_api.disabled", agent)]);
    c.drop_test_databases().await;
}

// ----------------------------------------------------- a server brought back from its backup

/// What `recover` finds in the bucket for a database: one whole base backup (WAL-G writes the
/// sentinel last).
fn backed_up(s3: &FakeS3, id: Uuid) {
    s3.put(&format!("databases/{id}/basebackups_005/base_000000010000000000000002/tar_partitions/part_1.tar.br"));
    s3.put(&format!("databases/{id}/basebackups_005/base_000000010000000000000002_backup_stop_sentinel.json"));
}

async fn row_of(app: &TestApp, id: Uuid) -> (String, Option<String>, Option<String>, Option<Uuid>) {
    sqlx::query_as("SELECT status, status_message, op, target_instance_id FROM databases WHERE id = $1")
        .bind(id)
        .fetch_one(&app.db)
        .await
        .unwrap()
}

/// self-host.md "Getting a server back", step 3: operations under way at backup time end and
/// their databases are queued like the others; a database without a backup in the bucket says
/// so and does not hold up the queue; all the others come back on the new node.
#[tokio::test]
async fn recover_ends_operations_queues_their_databases_and_passes_over_one_without_a_backup() {
    let c = Cluster::start().await;
    let app = &c.app;
    let auth = &c.owner.auth;
    let mut ids = Vec::new();
    for name in ["none", "resize", "move", "restore"] {
        let (_, prod) = app.create_project(auth, c.owner.workspace_id, &format!("rec-{name}")).await;
        ids.push(uuid_at(&c.ready_db(auth, prod).await, "/id"));
    }
    let [none, resize, moving, restoring] = <[Uuid; 4]>::try_from(ids).unwrap();
    for id in [resize, moving, restoring] {
        backed_up(&c.s3, id);
    }
    // The oldest has nothing in the bucket: created a minute before the backup.

    // A resize to another tier (a move that has not stopped its source yet).
    sqlx::query(
        "UPDATE databases SET status = 'moving', op = 'move', op_started_at = now(), \
         op_params = '{\"reason\": \"tier\", \"node_id\": null, \"force\": false, \"phase\": \"stopping\"}' WHERE id = $1",
    )
    .bind(resize)
    .execute(&app.db)
    .await
    .unwrap();
    // A move with its target instance on another node.
    let _second = c.node("db-free", "db-2").await;
    app.post(&format!("/v1/admin/databases/{moving}/move"), auth, json!({})).await.assert(StatusCode::OK, "");
    // A restore in place with its new instance next to the serving one.
    c.pg_block.lock().unwrap()["backups"] = json!([
        { "name": "base_A", "started_at": "2026-12-01T00:00:00Z", "finished_at": "2026-12-01T00:05:00Z", "size_bytes": 1000 }
    ]);
    c.converge(&c.db_node).await;
    let db_ref = c.get_db(restoring).await["ref"].as_str().unwrap().to_owned();
    app.post(
        &format!("/v1/databases/{restoring}/restore/in-place"),
        auth,
        json!({ "target": { "backup": "base_A" }, "confirm_name": db_ref }),
    )
    .await
    .assert(StatusCode::OK, "");
    // One pass: the restore's new instance is placed, the move's source is asked to stop. Only
    // that source reports (stopped): a report of the new instances would finish their operations.
    c.pass().await;
    let source = uuid_at(&c.admin_db(moving).await, "/instance_id");
    c.report_one(&c.db_node, source, "stopped").await;
    c.pass().await;
    assert!(row_of(app, moving).await.3.is_some(), "the move has its target: {:?}", row_of(app, moving).await);
    assert!(row_of(app, restoring).await.3.is_some(), "the restore has its new instance");

    // The backup was taken here; the server is gone.
    let backup_time =
        time::OffsetDateTime::parse("2026-12-24T06:00:00Z", &time::format_description::well_known::Rfc3339).unwrap();
    let done = oxarium_backend::platform_backup::recover::recover(&app.state.config, &app.db, backup_time, None)
        .await
        .unwrap();
    let mut ended = done.ended.clone();
    ended.sort();
    let mut expected: Vec<String> = Vec::new();
    for id in [resize, moving, restoring] {
        expected.push(
            sqlx::query_scalar("SELECT ref FROM databases WHERE id = $1").bind(id).fetch_one(&app.db).await.unwrap(),
        );
    }
    let queued = expected.clone();
    expected.sort();
    assert_eq!(ended, expected, "{done:?}");
    assert_eq!(done.databases, queued, "queued in the restore order: {done:?}");
    assert_eq!(done.no_backup.len(), 1, "{done:?}");
    let (status, message, op, target) = row_of(app, none).await;
    assert_eq!((status.as_str(), message.as_deref(), op, target), ("failed", Some("no_backup"), None, None));
    let detail: Value = sqlx::query_scalar(
        "SELECT metadata FROM audit_events WHERE action = 'database.failed' AND resource_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(none.to_string())
    .fetch_one(&app.db)
    .await
    .unwrap();
    assert!(detail["detail"].as_str().unwrap().contains("never backed up"), "{detail}");
    for id in [resize, moving, restoring] {
        let (status, message, op, target) = row_of(app, id).await;
        assert!(op.is_none() && target.is_none(), "{id}: {status} {message:?} {op:?}");
    }
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM audit_events WHERE action = 'database.operation_ended'")
            .fetch_one(&app.db)
            .await
            .unwrap(),
        3
    );

    // Nobody is signed in on the new server; the admin signs in again and a node joins.
    let login = app.login(common::OWNER_EMAIL, common::PASSWORD).await;
    assert_eq!(login.status, StatusCode::OK, "{}", login.text);
    let auth = Auth::Cookie(login.session_cookie().unwrap());
    let fresh = app.ready_node(&c.fleet, &auth, "db-free", "db-new").await;
    for round in 0..60 {
        c.pass().await;
        c.converge(&fresh).await;
        let mut all_ready = true;
        for id in [resize, moving, restoring] {
            all_ready &= row_of(app, id).await.0 == "ready";
        }
        if all_ready {
            break;
        }
        // The agents' report limit: 20 at once, then two a second; a real agent waits too.
        if round >= 15 {
            tokio::time::sleep(Duration::from_millis(550)).await;
        }
    }
    for id in [resize, moving, restoring] {
        let (status, message, op, _) = row_of(app, id).await;
        assert_eq!((status.as_str(), message, op), ("ready", None, None), "{id}");
        let node: Uuid = sqlx::query_scalar(
            "SELECT i.node_id FROM databases d JOIN instances i ON i.id = d.instance_id WHERE d.id = $1",
        )
        .bind(id)
        .fetch_one(&app.db)
        .await
        .unwrap();
        assert_eq!(Some(node), fresh.node_id, "{id} is on the new node");
    }
    assert_eq!(row_of(app, none).await.1.as_deref(), Some("no_backup"), "still says why");
    c.drop_test_databases().await;
}

/// Two restores of one backup (self-host.md "Two servers that both think they are the one"):
/// the second takes an epoch above the bucket's; at the next timer run exactly one goes on, and
/// the other one's databases archive nothing.
#[tokio::test]
async fn two_restores_of_one_backup_leave_one_server_that_backs_up() {
    use oxarium_backend::platform_backup::run::{self, Options, Outcome, Trigger};
    use oxarium_backend::platform_backup::{RecoveryKey, recover};
    let pg_dump = std::env::var_os("PG_DUMP")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| "/usr/lib/postgresql/18/bin/pg_dump".into());
    if !pg_dump.exists() {
        assert!(std::env::var_os("PG_DUMP").is_none(), "PG_DUMP is set but missing");
        return;
    }
    let c = Cluster::start().await;
    let (_, prod) = c.app.create_project(&c.owner.auth, c.owner.workspace_id, "twice").await;
    let id = uuid_at(&c.ready_db(&c.owner.auth, prod).await, "/id");
    assert!(c.spec_backup(id).await.is_object(), "archiving before");
    // The second server: the same backup in another control-plane database, the same bucket.
    let endpoint = c.s3.endpoint.clone();
    let other = TestApp::spawn_with(|env| {
        for (k, v) in [
            ("BACKUP_S3_ENDPOINT", endpoint),
            ("BACKUP_S3_BUCKET", BUCKET.to_owned()),
            ("BACKUP_S3_ACCESS_KEY_ID", "test-access-key".to_owned()),
            ("BACKUP_S3_SECRET_ACCESS_KEY", "test-secret-key-0123456789".to_owned()),
        ] {
            env.insert(k.to_owned(), v);
        }
    })
    .await;
    let (installation, start): (Uuid, i64) =
        sqlx::query_as("SELECT id, epoch FROM platform_installation").fetch_one(&c.app.db).await.unwrap();
    sqlx::query("UPDATE platform_installation SET id = $1, epoch = $2")
        .bind(installation)
        .bind(start)
        .execute(&other.owner_db)
        .await
        .unwrap();

    let at =
        time::OffsetDateTime::parse("2026-12-24T06:00:00Z", &time::format_description::well_known::Rfc3339).unwrap();
    let first = recover::recover(&c.app.state.config, &c.app.db, at, None).await.unwrap();
    let second = recover::recover(&other.state.config, &other.db, at, None).await.unwrap();
    assert_eq!((first.epoch, second.epoch), (start + 1, start + 2), "above the bucket's epoch");
    let record: run::Owner = serde_json::from_slice(&c.s3.bodies.lock().unwrap()[run::OWNER]).unwrap();
    let restore_id: Option<Uuid> =
        sqlx::query_scalar("SELECT restore_id FROM platform_installation").fetch_one(&other.db).await.unwrap();
    assert_eq!((record.epoch, record.restore_id), (start + 2, restore_id));

    let dir = std::env::temp_dir().join(format!("oxarium-twice-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("backend.env"), "DATABASE_URL=postgres://example\n").unwrap();
    let key = RecoveryKey::generate().unwrap();
    let options = || Options {
        trigger: Trigger::Timer,
        key: key.clone(),
        backend_env: dir.join("backend.env"),
        work_dir: dir.clone(),
        pg_dump: pg_dump.clone(),
        release: "0.1.0-test".to_owned(),
        drop_older: false,
        disk_reserve: Some(0),
        turn_within: run::TURN_WITHIN,
    };
    let stopped = run::run(&c.app.state.config, &c.app.db, &options()).await.unwrap_err();
    assert!(stopped.contains("recovered on another server"), "{stopped}");
    let went_on = run::run(&other.state.config, &other.db, &options()).await.unwrap();
    assert!(matches!(went_on, Outcome::Written { .. }), "{went_on:?}");
    let superseded = |db: oxarium_backend::pool::Db| async move {
        sqlx::query_scalar::<_, bool>("SELECT superseded_at IS NOT NULL FROM platform_installation")
            .fetch_one(&db)
            .await
            .unwrap()
    };
    assert!(superseded(c.app.db.clone()).await);
    assert!(!superseded(other.db.clone()).await);
    oxarium_backend::db::storage::follow(&c.app.state).await;
    assert_eq!(c.spec_backup(id).await, Value::Null, "the superseded server's databases archive nothing");
    std::fs::remove_dir_all(&dir).unwrap();
    c.drop_test_databases().await;
}
