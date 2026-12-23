//! The Biome import (`contract/migration.md` "MG-01: Biome"): a Biome-shaped
//! source database in the test Postgres (`tests/fixtures/biome.sql`), one
//! Aplikasi imported into a project: counted into a preview with its
//! history tables, held for approval, then cut over: users (one linked by
//! email), Google identities, attributes, consents, the project's sign-in
//! settings, the balance ledger (equal to Biome's to the rupiah),
//! entitlements from running plans and the history in production. A
//! second cutover of the same data writes nothing twice.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::HashSet;
use std::sync::Mutex;

use common::router::pg_database;
use common::stack::Stack;
use http::StatusCode;
use serde_json::{Value, json};
use sqlx::{Connection, PgConnection};
use uuid::Uuid;

const SOURCE_PASSWORD: &str = "biome-SOURCE-secret-77";
const ANA: &str = "0a000000-0000-4000-8000-00000000000a";
const BUDI: &str = "0a000000-0000-4000-8000-00000000000b";
const DEWI: &str = "0a000000-0000-4000-8000-00000000000d";

fn pg_host_port() -> String {
    common::router::PgTarget::from_env().addr
}

struct Source {
    name: String,
    url: String,
}

async fn seed() -> Source {
    let pg = common::router::PgTarget::from_env();
    let name = format!("oxbiome_{}", &Uuid::now_v7().simple().to_string()[20..]);
    let mut admin = PgConnection::connect(&pg.admin_url).await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SET password_encryption = 'scram-sha-256'; CREATE ROLE {name} LOGIN PASSWORD '{SOURCE_PASSWORD}'"
    )))
    .execute(&mut admin)
    .await
    .unwrap();
    // Not in the same (implicit) transaction.
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name} OWNER {name}")))
        .execute(&mut admin)
        .await
        .unwrap();
    admin.close().await.ok();
    let mut db = PgConnection::connect(&pg.url_for(&name)).await.unwrap();
    let fixture = include_str!("fixtures/biome.sql");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "{fixture}\nGRANT USAGE ON SCHEMA account, platform TO {name};\n\
         GRANT SELECT ON ALL TABLES IN SCHEMA account, platform TO {name};"
    )))
    .execute(&mut db)
    .await
    .unwrap();
    db.close().await.ok();
    let url = format!("postgresql://{name}:{SOURCE_PASSWORD}@{}/{name}?sslmode=disable", pg_host_port());
    Source { name, url }
}

async fn drop_source(source: &Source) {
    let pg = common::router::PgTarget::from_env();
    let mut admin = PgConnection::connect(&pg.admin_url).await.unwrap();
    for sql in [
        format!("DROP DATABASE IF EXISTS {} WITH (FORCE)", source.name),
        format!("DROP ROLE IF EXISTS {}", source.name),
    ] {
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql)).execute(&mut admin).await.ok();
    }
    admin.close().await.ok();
}

struct World {
    stack: Stack,
    project: Uuid,
    prod: Uuid,
    provisioned: Mutex<HashSet<String>>,
}

impl World {
    async fn start() -> Self {
        let stack = Stack::start_with(|env| {
            env.insert("OUTBOUND_ALLOW_HOSTS".to_owned(), pg_host_port());
        })
        .await;
        let ws = stack.owner.workspace_id;
        let (project, prod) = stack.app.create_project(&stack.owner.auth, ws, "ReIntrview").await;
        let provisioned = Mutex::new(HashSet::from([stack.db_ref.clone()]));
        Self { stack, project, prod, provisioned }
    }

    /// The node "runs" every database it was given, then the router learns
    /// the routes.
    async fn converge(&self) {
        self.stack.pass().await;
        let desired = self.stack.db_node.desired(0, 0).await.body;
        let mut reports = Vec::new();
        for inst in desired["instances"].as_array().unwrap() {
            let mut report = json!({
                "id": inst["id"], "generation": inst["generation"], "state": "running", "restarts": 0,
                "healthy": true, "started_at": "2026-01-01T00:00:00Z", "address": "127.0.0.1",
            });
            if inst["kind"] == "postgres" {
                let db_ref = inst["spec"]["ref"].as_str().unwrap().to_owned();
                if self.provisioned.lock().unwrap().insert(db_ref.clone()) {
                    self.stack.router.provision(&inst["spec"]).await;
                }
                report["postgres"] = json!({ "size_bytes": 8_000_000, "connections": 1 });
            }
            reports.push(report);
        }
        self.stack
            .db_node
            .report(desired["generation"].as_i64().unwrap(), Value::Array(reports), json!([]))
            .await
            .assert(200, "");
        self.stack.pass().await;
        self.stack.sync_routes().await;
    }

    async fn db_ref_of(&self, environment: Uuid) -> Option<String> {
        sqlx::query_scalar("SELECT ref FROM databases WHERE environment_id = $1 AND status <> 'deleting'")
            .bind(environment)
            .fetch_optional(&self.stack.app.db)
            .await
            .unwrap()
    }

    async fn rows(&self, db_ref: &str, sql: &str) -> i64 {
        let mut db = PgConnection::connect(&self.stack.router.pg.url_for(&pg_database(db_ref))).await.unwrap();
        let n: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_owned())).fetch_one(&mut db).await.unwrap();
        db.close().await.ok();
        n
    }

    async fn import(&self, id: Uuid) -> Value {
        let r = self.stack.app.get(&format!("/v1/imports/{id}"), &self.stack.owner.auth).await;
        r.assert(StatusCode::OK, "");
        r.body
    }

    /// Runs pending jobs while the node runs the databases they create.
    async fn run(&self, env: Uuid) -> usize {
        let state = self.stack.app.state.clone();
        let job = tokio::spawn(async move { oxarium_backend::imports::run_pending(&state).await });
        for _ in 0..200 {
            if self.db_ref_of(env).await.is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        self.converge().await;
        job.await.unwrap()
    }

    async fn ws(&self, sql: &str) -> i64 {
        self.stack.scalar(sql).await
    }

    async fn cleanup(&self) {
        let provisioned = self.provisioned.lock().unwrap().clone();
        for db_ref in provisioned {
            if db_ref != self.stack.db_ref {
                self.stack.router.drop_database(&db_ref).await;
            }
        }
        self.stack.teardown().await;
    }
}

fn check<'a>(report: &'a Value, name: &str) -> &'a Value {
    report["verification"]["checks"].as_array().unwrap().iter().find(|c| c["name"] == name).unwrap()
}

#[tokio::test]
async fn a_biome_app_is_imported_into_a_preview_then_cut_over() {
    let source = seed().await;
    let w = World::start().await;
    let (app, owner) = (&w.stack.app, &w.stack.owner.auth);
    let imports = format!("/v1/projects/{}/imports", w.project);

    // ---- validation
    for (body, field) in [
        (json!({ "biome": { "database_url": source.url, "app": "rint" } }), "biome.app"),
        (json!({ "biome": { "database_url": source.url } }), "biome.app"),
        (json!({ "biome": { "database_url": source.url, "app": "RINT", "ledger": "Saldo!" } }), "biome.ledger"),
        (
            json!({ "biome": { "database_url": source.url, "app": "RINT" }, "supabase": { "database_url": source.url } }),
            "biome",
        ),
    ] {
        let r = app.post(&imports, owner, body).await;
        r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
        assert!(r.text.contains(field), "{field}: {}", r.text);
        assert!(!r.text.contains(SOURCE_PASSWORD));
    }

    // A workspace user who signed up before the move, with Dewi's email.
    let dewi_here = w.stack.user("dewi@example.test").await;

    // ---- import into a preview
    let r = app.post(&imports, owner, json!({ "biome": { "database_url": source.url, "app": "RINT" } })).await;
    r.assert(StatusCode::CREATED, "");
    assert!(!r.text.contains(SOURCE_PASSWORD));
    let id = r.id_at("/id");
    assert_eq!(r.body["sources"], json!(["biome"]));
    let preview: Uuid = r.body["preview_environment_id"].as_str().unwrap().parse().unwrap();
    assert!(w.run(preview).await >= 1);
    let imp = w.import(id).await;
    assert_eq!(imp["state"], "ready", "{imp}");
    let b = &imp["report"]["biome"];
    assert_eq!(b["app"]["name"], "ReIntrview");
    assert_eq!(b["app"]["plan_group"], "learn");
    assert_eq!(b["app"]["redirect_uris"].as_array().unwrap().len(), 2);
    assert_eq!(b["users"]["total"], 5);
    assert_eq!(b["users"]["importable"], 4);
    assert_eq!(b["users"]["skipped"]["deleted"], 1);
    assert_eq!(b["consents"], 2, "Citra is deleted, Budi's consent is Kaya's");
    assert_eq!(b["wallet"]["accounts"], 3);
    assert_eq!(b["wallet"]["total"], 135_000 - 2_500 + 50_000);
    assert_eq!(b["wallet"]["negative"], 1);
    assert_eq!(b["wallet"]["left_out_total"], 10_000);
    assert_eq!(b["wallet"]["grants"], 1);
    assert_eq!(b["plans"], 2);
    assert_eq!(b["payments"], 2);
    assert_eq!(b["plan_grants"], 1);
    assert_eq!(b["history_written"], true);
    let not: Vec<&str> = b["not_carried"].as_array().unwrap().iter().map(|n| n["item"].as_str().unwrap()).collect();
    for item in ["gateway_clients.callback_url", "gateway_clients.manual_transfers", "account.wallet_grants"] {
        assert!(not.contains(&item), "{item} in {not:?}");
    }
    let balances = check(&imp["report"], "balances");
    assert_eq!(balances["status"], "warning", "the deleted account's Rp10.000 stays behind: {balances}");
    assert_eq!(check(&imp["report"], "users")["status"], "warning", "one deleted account");
    assert_eq!(imp["report"]["verification"]["passed"], true);

    // The preview has the history; nothing reached the Workspace DB.
    let preview_db = w.db_ref_of(preview).await.unwrap();
    assert_eq!(w.rows(&preview_db, "SELECT count(*) FROM biome.payments").await, 2);
    assert_eq!(w.rows(&preview_db, "SELECT count(*) FROM biome.plan_grants").await, 1);
    assert_eq!(w.rows(&preview_db, "SELECT count(*) FROM biome.user_map").await, 4);
    assert_eq!(
        w.rows(
            &preview_db,
            &format!("SELECT count(*) FROM biome.user_map WHERE biome_id = '{DEWI}' AND user_id = '{dewi_here}'")
        )
        .await,
        1,
        "Dewi's existing account is already known in the preview"
    );
    assert_eq!(w.ws("SELECT count(*) FROM auth.users").await, 1);

    // ---- cutover after approval
    let held = app.post_empty(&format!("/v1/imports/{id}/cutover"), owner).await;
    held.assert(StatusCode::ACCEPTED, "");
    assert!(held.text.contains("import 4 Biome accounts, 3 balances (Rp182500)"), "{}", held.text);
    let approval = held.id_at("/id");
    app.post_empty(&format!("/v1/approvals/{approval}/approve"), owner).await.assert(StatusCode::OK, "");
    w.run(w.prod).await;
    let imp = w.import(id).await;
    assert_eq!(imp["state"], "completed", "{imp}");
    let cut = &imp["report"]["cutover"];
    assert_eq!(cut["biome_users"]["inserted"], 3, "{cut}");
    assert_eq!(cut["biome_users"]["linked"], 1);
    assert_eq!(cut["biome_users"]["skipped"], 1);
    assert_eq!(cut["ledger"]["accounts"], 3);
    assert_eq!(cut["ledger"]["entries"], 6);
    assert_eq!(cut["ledger"]["total"], 182_500);
    assert_eq!(cut["entitlements"]["written"], 2);

    // Users, ids kept, Budi banned, Dewi linked to the account she had.
    assert_eq!(w.ws("SELECT count(*) FROM auth.users").await, 4);
    assert_eq!(
        w.ws(&format!("SELECT count(*) FROM auth.users WHERE id = '{ANA}' AND email = 'ana@gmail.com'")).await,
        1
    );
    assert_eq!(w.ws(&format!("SELECT count(*) FROM auth.users WHERE id = '{BUDI}' AND status = 'banned'")).await, 1);
    // Google is proof only for its own domains: Ana's (gmail.com) link comes; Dewi's, unverified at Biome, does
    // not, and she proves her address with a code.
    assert_eq!(w.ws("SELECT count(*) FROM auth.identities WHERE provider = 'google'").await, 1);
    assert_eq!(w.ws("SELECT count(*) FROM auth.identities WHERE subject = 'google-ana'").await, 1);
    assert_eq!(cut["biome_users"]["unconfirmed"], 1, "{cut}");
    assert_eq!(
        w.ws("SELECT count(*) FROM auth.user_attributes v JOIN auth.attributes a ON a.id = v.attribute_id \
              WHERE a.scope = 'workspace' AND a.name IN ('username', 'locale', 'phone')")
            .await,
        5,
        "ana: username, locale, phone; budi: locale; dewi: username"
    );
    assert_eq!(w.ws(&format!("SELECT count(*) FROM auth.consents WHERE project_id = '{}'", w.project)).await, 2);

    // Balances equal Biome's, ordered history with running balances.
    assert_eq!(
        w.ws(&format!("SELECT balance FROM ledger.accounts WHERE ledger = 'saldo' AND user_id = '{ANA}'")).await,
        135_000
    );
    assert_eq!(
        w.ws(&format!("SELECT balance FROM ledger.accounts WHERE ledger = 'saldo' AND user_id = '{BUDI}'")).await,
        -2_500
    );
    assert_eq!(
        w.ws(&format!("SELECT balance FROM ledger.accounts WHERE ledger = 'saldo' AND user_id = '{dewi_here}'")).await,
        50_000
    );
    assert_eq!(
        w.ws(&format!("SELECT balance_after FROM ledger.entries WHERE user_id = '{ANA}' ORDER BY id DESC LIMIT 1"))
            .await,
        135_000,
        "ids follow Biome's time order"
    );
    let ledger = app.get(&format!("/v1/workspaces/{}/ledgers", w.stack.owner.workspace_id), owner).await;
    ledger.assert(StatusCode::OK, "");
    assert!(ledger.text.contains("\"saldo\""), "{}", ledger.text);

    // Entitlements of the running plan; the ended one is not carried.
    assert_eq!(
        w.ws(&format!(
            "SELECT count(*) FROM billing.entitlements WHERE project_id = '{}' AND environment_id = '{}' \
              AND entitlement IN ('plan_learn_1', 'plan_learn_2') AND user_id = '{ANA}' AND expires_at > now()",
            w.project, w.prod
        ))
        .await,
        2
    );

    // Sign-in settings: name, logo and URIs added.
    let auth = app.get(&format!("/v1/projects/{}/auth", w.project), owner).await;
    assert!(auth.text.contains("https://reintrview.example/auth/biome"), "{}", auth.text);
    assert!(auth.text.contains("https://reintrview.example/logo.png"), "{}", auth.text);

    // History in production, mapped to workspace users.
    let prod_db = w.db_ref_of(w.prod).await.unwrap();
    assert_eq!(w.rows(&prod_db, "SELECT count(*) FROM biome.payments").await, 2);
    assert_eq!(
        w.rows(&prod_db, &format!("SELECT count(*) FROM biome.payments WHERE user_id = '{dewi_here}'")).await,
        1
    );

    // ---- the same Aplikasi again: nothing is written twice
    let r = app.post(&imports, owner, json!({ "biome": { "database_url": source.url, "app": "RINT" } })).await;
    r.assert(StatusCode::CREATED, "");
    let again = r.id_at("/id");
    let preview2: Uuid = r.body["preview_environment_id"].as_str().unwrap().parse().unwrap();
    w.run(preview2).await;
    assert_eq!(w.import(again).await["state"], "ready");
    let held = app.post_empty(&format!("/v1/imports/{again}/cutover"), owner).await;
    let approval = held.id_at("/id");
    app.post_empty(&format!("/v1/approvals/{approval}/approve"), owner).await.assert(StatusCode::OK, "");
    w.run(w.prod).await;
    let imp = w.import(again).await;
    assert_eq!(imp["state"], "completed", "{imp}");
    assert_eq!(imp["report"]["cutover"]["biome_users"]["inserted"], 0);
    assert_eq!(imp["report"]["cutover"]["ledger"]["entries"], 0);
    assert_eq!(w.ws("SELECT count(*) FROM ledger.entries").await, 6);
    assert_eq!(w.ws(&format!("SELECT balance FROM ledger.accounts WHERE user_id = '{ANA}'")).await, 135_000);

    // No secret anywhere it could leak.
    let audit: Vec<String> =
        sqlx::query_scalar("SELECT metadata::text FROM audit_events").fetch_all(&app.db).await.unwrap();
    assert!(audit.iter().all(|m| !m.contains(SOURCE_PASSWORD)));

    w.cleanup().await;
    drop_source(&source).await;
}
