//! A whole instance for the billing and ledger tests: the app with databases,
//! compute and end-user sign-in configured, a db node and an edge node
//! (simulated agents), the fake DB router and S3, and one workspace whose
//! Workspace DB exists in the test Postgres with every system migration
//! applied (as the node agent would), so the control plane reaches it as
//! `platform` through the router's `control` listener, like production.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;

use http::StatusCode;
use oxarium_backend::db::controller;
use oxarium_backend::fleet::scheduler;
use serde_json::{Value, json};
use sqlx::{Connection, PgConnection};
use uuid::Uuid;

use super::agent::{Conn, SimAgent, connector, csr_pem, new_key};
use super::router::{FakeRouter, pg_database, pg_role};
use super::s3::{BUCKET, FakeS3};
use super::{Fleet, TestApp, User};

pub const AUTH_DOMAIN: &str = "auth.example.test";
pub const SLUG: &str = "kopi";
/// The workspace host of the stack's workspace.
pub const HOST: &str = "kopi.auth.example.test";
pub const APPS_DOMAIN: &str = "apps.example.test";

/// The API host of the project whose publishable key (ref) is `key`.
pub fn api_host(key: &str) -> String {
    format!("{key}.{APPS_DOMAIN}")
}

pub struct Stack {
    pub app: TestApp,
    pub fleet: Fleet,
    pub owner: User,
    pub router: FakeRouter,
    pub s3: FakeS3,
    pub edge: SimAgent,
    pub db_node: SimAgent,
    router_addr: std::net::SocketAddr,
    router_connector: tokio_rustls::TlsConnector,
    /// The Workspace DB.
    pub db_id: Uuid,
    pub db_ref: String,
}

pub async fn schedule(app: &TestApp) {
    for _ in 0..200 {
        if !scheduler::run_pass(&app.state, true).await.unwrap().skipped {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("scheduler lock never free");
}

impl Stack {
    /// Balances on (`LEDGER=on`).
    pub async fn start() -> Self {
        Self::start_with(|_| {}).await
    }

    pub async fn start_with(customize: impl FnOnce(&mut HashMap<String, String>)) -> Self {
        let router = FakeRouter::bind().await;
        let s3 = FakeS3::start().await;
        let (port, endpoint) = (router.port, s3.endpoint.clone());
        let app = TestApp::spawn_with(|env| {
            for (k, v) in [
                ("POSTGRES_IMAGE", "registry.example/oxarium-postgres:18.1-1".to_owned()),
                ("ROUTER_IMAGE", "registry.example/oxarium-router:0.3.0".to_owned()),
                ("ROUTER_CONTROL_PORT", port.to_string()),
                ("BACKUP_S3_ENDPOINT", endpoint),
                ("BACKUP_S3_BUCKET", BUCKET.to_owned()),
                ("BACKUP_S3_ACCESS_KEY_ID", "test-access-key".to_owned()),
                ("BACKUP_S3_SECRET_ACCESS_KEY", "test-secret-key-0123456789".to_owned()),
                ("APPS_DOMAIN", APPS_DOMAIN.to_owned()),
                ("HTTP_ROUTER_IMAGE", "registry.example/http-router:1".to_owned()),
                ("AUTH_DOMAIN", AUTH_DOMAIN.to_owned()),
                ("MAIL_SMTP_URL", "smtp://mail.example.test:1025?tls=none".to_owned()),
                ("MAIL_FROM", "Oxarium <login@example.test>".to_owned()),
                ("LEDGER", "on".to_owned()),
                ("DB_MAX_CONNECTIONS", "10".to_owned()),
            ] {
                env.insert(k.to_owned(), v);
            }
            customize(env);
        })
        .await;
        let owner = app.setup_owner().await;
        let fleet = app.start_fleet().await;
        oxarium_backend::db::ensure_router_workload(&app.state).await.unwrap();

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
        let instance_id = routers[0]["id"].as_str().unwrap().to_owned();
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
        router.start(&cert, &key, &fleet.ca);
        let router_connector = connector(&fleet.ca, Some((&cert, &key)));

        let mut stack = Self {
            router_addr: fleet.addr,
            app,
            fleet,
            owner,
            router,
            s3,
            edge,
            db_node,
            router_connector,
            db_id: Uuid::nil(),
            db_ref: String::new(),
        };
        stack.pass().await;
        stack.enable_sign_in().await;
        stack
    }

    pub async fn pass(&self) {
        controller::run_pass(&self.app.state).await.unwrap();
    }

    /// Turns end-user sign-in on (which creates the Workspace DB), lets the
    /// node "run" the database, applies every system migration and hands
    /// the routes to the fake router.
    async fn enable_sign_in(&mut self) {
        let ws = self.owner.workspace_id;
        let r = self
            .app
            .put(&format!("/v1/workspaces/{ws}/auth"), &self.owner.auth, json!({ "enabled": true, "slug": SLUG }))
            .await;
        r.assert(StatusCode::OK, "");
        let db = self.app.get(&format!("/v1/workspaces/{ws}/database"), &self.owner.auth).await;
        db.assert(StatusCode::OK, "");
        self.db_id = db.id_at("/id");
        self.db_ref = db.body["ref"].as_str().unwrap().to_owned();
        self.pass().await;
        let desired = self.db_node.desired(0, 0).await.body;
        let mut reports = Vec::new();
        for inst in desired["instances"].as_array().unwrap() {
            if inst["kind"] == "postgres" {
                self.router.provision(&inst["spec"]).await;
            }
            let mut report = json!({
                "id": inst["id"], "generation": inst["generation"], "state": "running", "restarts": 0,
                "healthy": true, "started_at": "2026-01-01T00:00:00Z", "address": "127.0.0.1",
            });
            if inst["kind"] == "postgres" {
                report["postgres"] = json!({ "size_bytes": 8_000_000, "connections": 1 });
            }
            reports.push(report);
        }
        self.db_node
            .report(desired["generation"].as_i64().unwrap(), Value::Array(reports), json!([]))
            .await
            .assert(200, "");
        self.pass().await;
        let names = self.run_system_migrations().await;
        let last = oxarium_backend::db::migrations::MIGRATIONS.last().map(|m| m.name);
        assert_eq!(names.last().map(String::as_str), last, "{names:?}");
        self.sync_routes().await;
    }

    /// What the node agent does through `postgres.system_migration`, with
    /// this cluster's per-database role names (see `tests/databases.rs`).
    pub async fn run_system_migrations(&self) -> Vec<String> {
        let db_ref = self.db_ref.as_str();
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
        for _ in 0..20 {
            self.pass().await;
            let desired = self.db_node.desired(0, 0).await.body;
            let ops: Vec<Value> = desired["operations"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|o| o["kind"] == "postgres.system_migration")
                .cloned()
                .collect();
            let Some(op) = ops.first() else { return names };
            let name = op["params"]["name"].as_str().unwrap().to_owned();
            let sql = rename(op["params"]["sql"].as_str().unwrap());
            let mut admin = PgConnection::connect(&self.router.pg.url_for(&pg_database(db_ref))).await.unwrap();
            // What the agent's bootstrap creates before any system migration
            // (a batch records its earlier names there, database.md).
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
            // The agent runs nothing under a name the database has, and
            // records the name after it ran.
            let there: bool =
                sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM _platform.system_migrations WHERE name = $1)")
                    .bind(&name)
                    .fetch_one(&mut admin)
                    .await
                    .unwrap();
            if !there {
                // Twice: every script of the batch must be able to run again
                // (each right after itself: the agent never runs an earlier one
                // after a later one applied).
                for part in batch_parts(&sql) {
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
            self.db_node
                .report(
                    desired["generation"].as_i64().unwrap(),
                    json!([]),
                    json!([{ "id": op["id"], "state": "succeeded" }]),
                )
                .await
                .assert(200, "");
            names.push(name);
        }
        panic!("system migrations do not end: {names:?}");
    }

    /// A backup of the Workspace DB as it is now, for [`Self::restore_in_place`]: a copy.
    pub async fn backup(&self) -> String {
        let database = pg_database(&self.db_ref);
        let backup = format!("{database}_backup");
        // Postgres copies no database that is in use (it waits up to 5 s for the last session), and a
        // pool may connect again at once: nobody does until the copy is there.
        self.on_server(format!("ALTER DATABASE {database} ALLOW_CONNECTIONS false")).await;
        self.router.end_sessions();
        self.on_server(format!("CREATE DATABASE {backup} TEMPLATE {database}")).await;
        self.on_server(format!("ALTER DATABASE {database} ALLOW_CONNECTIONS true")).await;
        backup
    }

    async fn on_server(&self, sql: String) {
        let mut admin = PgConnection::connect(&self.router.pg.admin_url).await.unwrap();
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql)).execute(&mut admin).await.unwrap();
        admin.close().await.ok();
    }

    /// Restores the Workspace DB in place to `backup`, through the API and the controller. `older`
    /// is SQL that takes from the backup what a later release brought.
    pub async fn restore_in_place(&self, backup: &str, older: &str) {
        self.report_with_a_backup().await;
        let body = json!({ "target": { "backup": "base_A" }, "confirm_name": self.db_ref });
        let path = format!("/v1/databases/{}/restore/in-place", self.db_id);
        self.app.post(&path, &self.owner.auth, body).await.assert(StatusCode::OK, "");
        self.pass().await;
        // What the agent does: the old server stops, the new one has what the backup had.
        self.router.end_sessions();
        let database = pg_database(&self.db_ref);
        self.on_server(format!("DROP DATABASE {database} WITH (FORCE)")).await;
        self.on_server(format!("ALTER DATABASE {backup} RENAME TO {database}")).await;
        if !older.is_empty() {
            let mut admin = self.admin().await;
            sqlx::raw_sql(sqlx::AssertSqlSafe(older.to_owned())).execute(&mut admin).await.unwrap();
            admin.close().await.ok();
        }
        // It runs: the switch.
        self.report_with_a_backup().await;
        self.sync_routes().await;
        let db = self.app.get(&format!("/v1/databases/{}", self.db_id), &self.owner.auth).await;
        assert_eq!(db.body["status"], "ready", "{}", db.text);
    }

    /// The node runs what it was asked to and has one backup of it; then a controller pass.
    async fn report_with_a_backup(&self) {
        let desired = self.db_node.desired(0, 0).await.body;
        let backup = json!({ "name": "base_A", "started_at": "2026-12-01T00:00:00Z",
                             "finished_at": "2026-12-01T00:05:00Z", "size_bytes": 1000 });
        let report = |inst: &Value| {
            let state = if inst["desired_state"] == "stopped" { "stopped" } else { "running" };
            json!({
                "id": inst["id"], "generation": inst["generation"], "state": state, "restarts": 0,
                "healthy": state == "running", "started_at": "2026-01-01T00:00:00Z", "address": "127.0.0.1",
                "postgres": { "size_bytes": 8_000_000, "connections": 1, "backups": [backup] },
            })
        };
        let reports: Vec<Value> = desired["instances"].as_array().unwrap().iter().map(report).collect();
        self.db_node
            .report(desired["generation"].as_i64().unwrap(), Value::Array(reports), json!([]))
            .await
            .assert(200, "");
        self.pass().await;
    }

    /// Fetches the routes snapshot as the router would and gives it to the
    /// fake router (the `platform` key is in it).
    pub async fn sync_routes(&self) -> Value {
        let mut conn = Conn::open(self.router_addr, &self.router_connector).await.unwrap();
        // A router that understands `roles.platform` (the snapshot carries
        // the key only once every DB router reported such a version).
        let report = serde_json::json!({ "router_version": "0.4.0", "databases": [] });
        conn.send("POST", "/agent/v1/router/report", Some(&report)).await.unwrap().assert(204, "");
        let r = conn.send("GET", "/agent/v1/router/routes?since=0&wait=0", None).await.unwrap();
        r.assert(200, "");
        self.router.set_routes(r.body.clone());
        r.body
    }

    /// A superuser connection to the Workspace DB (assertions and fixtures).
    pub async fn admin(&self) -> PgConnection {
        PgConnection::connect(&self.router.pg.url_for(&pg_database(&self.db_ref))).await.unwrap()
    }

    /// A user of the workspace, as the auth runtime would have created it.
    pub async fn user(&self, email: &str) -> Uuid {
        let id = Uuid::now_v7();
        let mut admin = self.admin().await;
        sqlx::query("INSERT INTO auth.users (id, email, email_verified, name) VALUES ($1, $2, true, $3)")
            .bind(id)
            .bind(email)
            .bind(email.split('@').next().unwrap())
            .execute(&mut admin)
            .await
            .unwrap();
        admin.close().await.ok();
        id
    }

    /// Many users in one statement (load tests).
    pub async fn users(&self, count: usize) -> Vec<Uuid> {
        let ids: Vec<Uuid> = (0..count).map(|_| Uuid::now_v7()).collect();
        let emails: Vec<String> = ids.iter().map(|id| format!("u{}@example.com", id.simple())).collect();
        let mut admin = self.admin().await;
        sqlx::query(
            "INSERT INTO auth.users (id, email, email_verified) SELECT id, email, true FROM unnest($1::uuid[], $2::text[]) AS t(id, email)",
        )
        .bind(&ids)
        .bind(&emails)
        .execute(&mut admin)
        .await
        .unwrap();
        admin.close().await.ok();
        ids
    }

    /// Accounts of `project` for these people (`auth.consents`): what a
    /// project's server API and webhooks name; nobody else is theirs.
    pub async fn join(&self, project: Uuid, people: &[Uuid]) {
        let mut admin = self.admin().await;
        sqlx::query("INSERT INTO auth.consents (user_id, project_id) SELECT unnest($1::uuid[]), $2")
            .bind(people)
            .bind(project)
            .execute(&mut admin)
            .await
            .unwrap();
        admin.close().await.ok();
    }

    /// The API host of `project`.
    pub async fn api_host_of(&self, project: Uuid) -> String {
        let key: String = sqlx::query_scalar("SELECT ref FROM projects WHERE id = $1")
            .bind(project)
            .fetch_one(&self.app.owner_db)
            .await
            .unwrap();
        api_host(&key)
    }

    /// A person with an account in `project` (its id there is theirs).
    pub async fn account(&self, project: Uuid, email: &str) -> Uuid {
        let id = self.user(email).await;
        self.join(project, &[id]).await;
        id
    }

    /// Subscribes an endpoint of `environment` to every event, so that
    /// billing's events stay visible in the webhook queue.
    pub async fn hook(&self, environment: Uuid, url: &str) {
        let body = json!({ "url": url, "events": ["*"] });
        let r = self.app.post(&format!("/v1/environments/{environment}/webhooks"), &self.owner.auth, body).await;
        r.assert(StatusCode::CREATED, "");
    }

    /// How many events whose type is `LIKE pattern` reached the webhook
    /// queue, once the workspace's billing outbox is empty.
    pub async fn events(&self, pattern: &str) -> i64 {
        for _ in 0..100 {
            oxarium_backend::billing::jobs::relay_outbox(&self.app.state, self.owner.workspace_id).await.unwrap();
            if self.scalar("SELECT count(*) FROM billing.outbox").await == 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        sqlx::query_scalar("SELECT count(*) FROM webhook_events WHERE type LIKE $1")
            .bind(pattern)
            .fetch_one(&self.app.db)
            .await
            .unwrap()
    }

    /// The project gets a web service `pages` in each of its environments, with `domains`: the kind of the environment,
    /// the hostname, its status, and where one leads that only redirects.
    pub async fn on_the_web(&self, project: Uuid, domains: &[(&str, &str, &str, Option<&str>)]) {
        let (db, service) = (&self.app.owner_db, Uuid::now_v7());
        let add = "INSERT INTO services (id, project_id, workspace_id, name, kind) VALUES ($1, $2, $3, 'pages', 'web')";
        let add = sqlx::query(add).bind(service).bind(project).bind(self.owner.workspace_id);
        add.execute(db).await.unwrap();
        let run = "INSERT INTO service_runtimes (id, service_id, environment_id, project_id, cpu_millis, memory_bytes, \
                                                 public) \
                   SELECT gen_random_uuid(), $1, id, project_id, 250, 268435456, true FROM environments \
                    WHERE project_id = $2";
        sqlx::query(run).bind(service).bind(project).execute(db).await.unwrap();
        for (kind, hostname, status, target) in domains {
            let name = "INSERT INTO domains (id, workspace_id, project_id, environment_id, service_id, hostname, \
                                             status, redirect_to, verification_token) \
                        SELECT gen_random_uuid(), workspace_id, project_id, id, $1, $4, $5, $6, 'x' \
                          FROM environments WHERE project_id = $2 AND kind = $3";
            let name = sqlx::query(name).bind(service).bind(project).bind(kind).bind(hostname).bind(status);
            assert_eq!(name.bind(target).execute(db).await.unwrap().rows_affected(), 1, "{hostname}");
        }
        self.app.state.enduser.forget_workspace(self.owner.workspace_id);
    }

    /// One value from the Workspace DB, as superuser.
    pub async fn scalar(&self, sql: &str) -> i64 {
        let mut admin = self.admin().await;
        let value: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_owned())).fetch_one(&mut admin).await.unwrap();
        admin.close().await.ok();
        value
    }

    /// One text value from the Workspace DB, as superuser. The query is taken by value, so a
    /// closure can return this future.
    pub async fn text(&self, sql: String) -> String {
        let mut admin = self.admin().await;
        let value: String = sqlx::query_scalar(sqlx::AssertSqlSafe(sql)).fetch_one(&mut admin).await.unwrap();
        admin.close().await.ok();
        value
    }

    /// The tables of the Workspace DB and of the control database whose rows hold one of `needles` as text.
    pub async fn tables_holding(&self, needles: &[&str]) -> Vec<String> {
        let needles: Vec<String> = needles.iter().map(|needle| format!("%{needle}%")).collect();
        let mut found = Vec::new();
        let mut admin = self.admin().await;
        let mut owner = self.app.owner_db.acquire().await.unwrap();
        for (db, conn) in [("workspace", &mut admin), ("control", &mut *owner)] {
            let tables: Vec<(String, String)> = sqlx::query_as(
                "SELECT table_schema, table_name FROM information_schema.tables \
                  WHERE table_type = 'BASE TABLE' AND table_schema NOT IN ('pg_catalog', 'information_schema')",
            )
            .fetch_all(&mut *conn)
            .await
            .unwrap();
            for (schema, table) in tables {
                let sql = format!("SELECT count(*) FROM \"{schema}\".\"{table}\" x WHERE x::text LIKE ANY ($1)");
                let n: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
                    .bind(&needles)
                    .fetch_one(&mut *conn)
                    .await
                    .unwrap_or_else(|e| panic!("{db} {schema}.{table}: {e}"));
                if n > 0 {
                    found.push(format!("{db} {schema}.{table}"));
                }
            }
        }
        found
    }

    /// Holds the rows of all users, as whoever signs in with a password or writes one does, until `call` waits for
    /// them. Then it commits `meanwhile`, and `call` goes on.
    pub async fn meanwhile<T>(&self, meanwhile: &str, call: impl Future<Output = T>) -> T {
        let waiting = "SELECT count(*) FROM pg_stat_activity \
                        WHERE datname = current_database() AND wait_event_type = 'Lock'";
        let mut admin = self.admin().await;
        sqlx::raw_sql("BEGIN; SELECT 1 FROM auth.users FOR NO KEY UPDATE").execute(&mut admin).await.unwrap();
        let write = async {
            let mut looks = 0;
            while self.scalar(waiting).await == 0 {
                assert!(looks < 1000, "nobody waits for a user: {meanwhile}");
                looks += 1;
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            let sql = format!("{meanwhile}; COMMIT");
            sqlx::raw_sql(sqlx::AssertSqlSafe(sql)).execute(&mut admin).await.unwrap();
        };
        let (answer, ()) = tokio::join!(call, write);
        admin.close().await.ok();
        answer
    }

    /// Drops the Workspace DB and its roles in the shared test Postgres. Before that, whatever the
    /// test did: `consents.factors`, which the user object shows, says what the table says.
    pub async fn teardown(&self) {
        if let Ok(mut admin) = PgConnection::connect(&self.router.pg.url_for(&pg_database(&self.db_ref))).await {
            let apart: Vec<String> = sqlx::query_scalar(
                "SELECT format('%s in %s: %s', c.user_id, c.project_id, c.factors) FROM auth.consents c \
                  WHERE coalesce((SELECT jsonb_agg(jsonb_build_array(x.f ->> 'id', x.f ->> 'status', \
                                                                     x.f ->> 'friendly_name') ORDER BY x.n) \
                                    FROM jsonb_array_elements(c.factors) WITH ORDINALITY AS x (f, n)), '[]') \
                        <> coalesce((SELECT jsonb_agg(jsonb_build_array(f.id, \
                                                        CASE WHEN f.verified_at IS NULL THEN 'unverified' \
                                                             ELSE 'verified' END, nullif(f.name, '')) \
                                                      ORDER BY f.created_at, f.id) \
                                       FROM auth_private.factors f \
                                      WHERE f.user_id = c.user_id AND f.project_id = c.project_id \
                                        AND f.kind <> 'passkey'), '[]')",
            )
            .fetch_all(&mut admin)
            .await
            .unwrap();
            assert!(apart.is_empty(), "accounts that show other factors than they have: {apart:?}");
            admin.close().await.ok();
        }
        let mut conn = PgConnection::connect(&self.router.pg.admin_url).await.unwrap();
        let drop = format!("DROP DATABASE IF EXISTS {} WITH (FORCE)", pg_database(&self.db_ref));
        sqlx::raw_sql(sqlx::AssertSqlSafe(drop)).execute(&mut conn).await.ok();
        let roles: Vec<String> = sqlx::query_scalar("SELECT rolname::text FROM pg_roles WHERE rolname LIKE $1")
            .bind(format!("oxr\\_{}\\_%", self.db_ref))
            .fetch_all(&mut conn)
            .await
            .unwrap_or_default();
        for role in roles {
            sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP ROLE IF EXISTS \"{role}\""))).execute(&mut conn).await.ok();
        }
        conn.close().await.ok();
    }
}

/// The scripts of a `postgres.system_migration` batch, in order: each starts
/// at its `-- oxarium:system_migration <name>` line (database.md).
pub fn batch_parts(sql: &str) -> Vec<String> {
    let mut parts: Vec<String> = Vec::new();
    for line in sql.lines() {
        if line.starts_with("-- oxarium:system_migration ") || parts.is_empty() {
            parts.push(String::new());
        }
        if let Some(part) = parts.last_mut() {
            part.push_str(line);
            part.push('\n');
        }
    }
    parts
}
