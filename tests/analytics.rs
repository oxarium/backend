//! Web analytics (insights.md "Web analytics"): settings and permissions,
//! counting (visitors, visits, page views, the breakdowns), the caps, the
//! HTTP router report with back-pressure, the routes snapshot's part,
//! retention and erasing.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::time::Duration;

use common::http_router::HttpRouterSim;
use common::{Auth, TestApp, User};
use http::StatusCode;
use oxarium_backend::analytics::event::WireEvent;
use oxarium_backend::analytics::{self, Caps, Chunk, count};
use oxarium_backend::fleet::scheduler;
use serde_json::{Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

const ROUTER_IMAGE: &str = "registry.example/oxarium-http-router:0.4.0";

async fn spawn() -> (TestApp, User) {
    spawn_in(false).await
}

/// [`spawn`], in the cloud edition when `cloud`.
async fn spawn_in(cloud: bool) -> (TestApp, User) {
    let app = TestApp::spawn_with(|env| {
        env.insert("APPS_DOMAIN".to_owned(), "apps.example.test".to_owned());
        env.insert("HTTP_ROUTER_IMAGE".to_owned(), ROUTER_IMAGE.to_owned());
        if cloud {
            common::cloud(env);
        }
    })
    .await;
    let owner = app.setup_owner().await;
    (app, owner)
}

async fn enable(app: &TestApp, auth: &Auth, project: Uuid) {
    let r = app.patch(&format!("/v1/projects/{project}/analytics/settings"), auth, json!({ "enabled": true })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
}

fn visitor(n: u64) -> String {
    format!("{n:016x}")
}

fn rfc3339(at: OffsetDateTime) -> String {
    at.format(&time::format_description::well_known::Rfc3339).unwrap()
}

/// A chunk of `events` (wire JSON) for an environment whose project has
/// analytics on.
async fn chunk(app: &TestApp, environment: Uuid, events: &[Value]) -> Chunk {
    let target = analytics::target_of_environment(&app.state, environment).await.unwrap().expect("analytics is on");
    let mut chunk = Chunk::with_capacity(events.len());
    let index = chunk.add_target(target);
    let now = OffsetDateTime::now_utc();
    for event in events {
        let text = event.to_string();
        let wire: WireEvent<'_> = serde_json::from_str(&text).unwrap();
        assert!(chunk.push(index, &wire, now), "{event}");
    }
    chunk
}

/// Counts events right away (what the writer does with a batch).
async fn count_now(app: &TestApp, environment: Uuid, events: &[Value]) {
    let chunk = chunk(app, environment, events).await;
    count::apply(&app.db, &app.state.analytics.caps, &[chunk]).await.unwrap();
    // The first batch marks the project as receiving.
    app.state.analytics.forget_project(project_of(app, environment).await);
}

/// The same with other caps than the defaults.
async fn count_with(app: &TestApp, caps: &Caps, environment: Uuid, events: &[Value]) {
    let chunk = chunk(app, environment, events).await;
    let applied = count::apply(&app.db, caps, &[chunk]).await.unwrap();
    app.state.analytics.forget_answers(&applied.projects);
}

async fn project_of(app: &TestApp, environment: Uuid) -> Uuid {
    sqlx::query_scalar("SELECT project_id FROM environments WHERE id = $1")
        .bind(environment)
        .fetch_one(&app.owner_db)
        .await
        .unwrap()
}

async fn numbers(app: &TestApp, auth: &Auth, project: Uuid, query: &str) -> Value {
    let r = app.get(&format!("/v1/projects/{project}/analytics{query}"), auth).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    r.body
}

fn row<'a>(list: &'a Value, key: &str) -> &'a Value {
    list.as_array().unwrap().iter().find(|r| r["key"] == key).unwrap_or_else(|| panic!("no {key} in {list}"))
}

#[tokio::test]
async fn settings_and_permissions() {
    let (app, owner) = spawn().await;
    let ws = owner.workspace_id;
    let (project, _) = app.create_project(&owner.auth, ws, "Shop").await;
    let viewer = app.add_member(&owner.auth, ws, "viewer@example.com", "viewer").await;
    let developer = app.add_member(&owner.auth, ws, "dev@example.com", "developer").await;
    let settings = format!("/v1/projects/{project}/analytics/settings");

    // Off by default, with the defaults of the contract.
    let r = app.get(&settings, &viewer.auth).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(
        r.body,
        json!({ "project_id": project, "enabled": false, "time_zone": "Asia/Jakarta", "excluded_paths": [],
                "script_tag": "<script defer src=\"/_oxarium/a.js\"></script>" })
    );
    let meta = app.get("/v1/meta", &Auth::None).await;
    assert!(meta.body["features"].as_array().unwrap().contains(&json!("analytics")), "{}", meta.text);

    // Settings: developer+.
    app.patch(&settings, &viewer.auth, json!({ "enabled": true })).await.assert(StatusCode::FORBIDDEN, "forbidden");
    let r = app
        .patch(
            &settings,
            &developer.auth,
            json!({ "enabled": true, "time_zone": "Europe/Berlin", "excluded_paths": ["/admin/*", "/health", "/health"] }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["enabled"], true);
    assert_eq!(r.body["time_zone"], "Europe/Berlin");
    assert_eq!(r.body["excluded_paths"], json!(["/admin/*", "/health"]));
    // A partial change keeps the rest.
    let r = app.patch(&settings, &developer.auth, json!({ "enabled": false })).await;
    assert_eq!(r.body["time_zone"], "Europe/Berlin", "{}", r.text);
    assert_eq!(r.body["enabled"], false);

    // Validation.
    for (body, field) in [
        (json!({ "time_zone": "Mars/Olympus" }), "time_zone"),
        (json!({ "excluded_paths": ["admin"] }), "excluded_paths[0]"),
        (json!({ "excluded_paths": ["/ok", "/a*b"] }), "excluded_paths[1]"),
        (json!({ "excluded_paths": vec!["/x"; 21] }), "excluded_paths"),
    ] {
        let r = app.patch(&settings, &developer.auth, body).await;
        r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
        assert_eq!(r.body["errors"][0]["field"], field, "{}", r.text);
    }

    // Tokens: `metrics:read` reads, `projects:write` changes settings,
    // nothing erases.
    let (_, reader) = app.create_token(&owner.auth, ws, &["metrics:read"], None).await;
    let (_, writer) = app.create_token(&owner.auth, ws, &["projects:read", "projects:write"], None).await;
    let analytics = format!("/v1/projects/{project}/analytics");
    assert_eq!(app.get(&analytics, &reader).await.status, StatusCode::OK);
    app.get(&analytics, &writer).await.assert(StatusCode::FORBIDDEN, "forbidden");
    app.patch(&settings, &reader, json!({ "enabled": true })).await.assert(StatusCode::FORBIDDEN, "forbidden");
    assert_eq!(app.patch(&settings, &writer, json!({ "enabled": true })).await.status, StatusCode::OK);
    let confirm = json!({ "confirm_name": "Shop" });
    app.delete_json(&analytics, &writer, confirm.clone()).await.assert(StatusCode::FORBIDDEN, "forbidden");
    app.delete_json(&analytics, &developer.auth, confirm.clone()).await.assert(StatusCode::FORBIDDEN, "forbidden");
    app.delete_json(&analytics, &owner.auth, json!({ "confirm_name": "shop" }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "confirmation_mismatch");
    assert_eq!(app.delete_json(&analytics, &owner.auth, confirm).await.status, StatusCode::NO_CONTENT);

    // The changes are audited.
    let actions: Vec<String> =
        sqlx::query_scalar("SELECT action FROM audit_events WHERE action LIKE 'analytics.%' ORDER BY id")
            .fetch_all(&app.owner_db)
            .await
            .unwrap();
    assert_eq!(actions.iter().filter(|a| *a == "analytics.settings_updated").count(), 3, "{actions:?}");
    assert_eq!(actions.last().map(String::as_str), Some("analytics.erased"));

    // Unknown ranges and environments of other projects.
    app.get(&format!("{analytics}?range=1y"), &owner.auth)
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    let (_, other_env) = app.create_project(&owner.auth, ws, "Other").await;
    app.get(&format!("{analytics}?environment_id={other_env}"), &owner.auth)
        .await
        .assert(StatusCode::NOT_FOUND, "not_found");
}

/// Without compute there is no HTTP router to collect anything.
#[tokio::test]
async fn not_supported_without_compute() {
    let app = TestApp::spawn().await;
    let owner = app.setup_owner().await;
    let (project, _) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
    let meta = app.get("/v1/meta", &Auth::None).await;
    assert!(!meta.body["features"].as_array().unwrap().contains(&json!("analytics")), "{}", meta.text);
    app.get(&format!("/v1/projects/{project}/analytics"), &owner.auth)
        .await
        .assert(StatusCode::NOT_IMPLEMENTED, "not_supported");
}

#[tokio::test]
async fn counts_visitors_visits_and_breakdowns() {
    let (app, owner) = spawn().await;
    let (project, prod) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
    let staging = app.create_environment(&owner.auth, project, "staging").await;
    enable(&app, &owner.auth, project).await;

    let empty = numbers(&app, &owner.auth, project, "").await;
    assert_eq!(empty["receiving"], false);
    assert_eq!(empty["enabled"], true);
    assert_eq!(empty["range"], "7d");
    assert_eq!(empty["environment_id"], prod.to_string());
    assert_eq!(empty["series"].as_array().unwrap().len(), 7);
    assert_eq!(empty["totals"]["visitors"], 0);
    assert_eq!(empty["pages"], json!([]));

    let (a, b, c) = (visitor(1), visitor(2), visitor(3));
    let now = OffsetDateTime::now_utc();
    // A arrives from Google on a campaign, reads two pages; B reads one.
    count_now(
        &app,
        prod,
        &[
            json!({ "path": "/pricing", "referrer": "google", "utm_source": "newsletter", "utm_campaign": "launch",
                    "visitor": a, "at": rfc3339(now - Duration::from_secs(2)) }),
            json!({ "path": "/", "visitor": a, "at": rfc3339(now - Duration::from_secs(1)) }),
            json!({ "path": "/", "visitor": b }),
            json!({ "name": "signup", "visitor": a }),
            json!({ "name": "signup", "visitor": b }),
        ],
    )
    .await;
    // A again within the visit (another referrer does not start one), and a
    // third visitor on staging.
    count_now(
        &app,
        prod,
        &[json!({ "path": "/", "referrer": "bing", "visitor": a }), json!({ "name": "signup", "visitor": a })],
    )
    .await;
    count_now(&app, staging, &[json!({ "path": "/", "visitor": c })]).await;

    for range in ["24h", "7d", "30d", "90d"] {
        let n = numbers(&app, &owner.auth, project, &format!("?range={range}")).await;
        assert_eq!(n["receiving"], true, "{range}");
        assert_eq!(n["estimated"], false);
        assert_eq!(n["totals"]["visitors"], 2, "{range}: {n}");
        assert_eq!(n["totals"]["pageviews"], 4, "{range}: {n}");
        assert_eq!(n["totals"]["visits"], 2, "{range}: {n}");
        assert_eq!(n["previous"]["pageviews"], 0);
        // The numbers of auth and billing have no source here yet.
        assert_eq!(n["totals"]["new_users"], Value::Null);
        assert_eq!(n["totals"]["revenue"], Value::Null);
        assert_eq!(n["currency"], Value::Null);
        let series = n["series"].as_array().unwrap();
        assert_eq!(
            series.len(),
            match range {
                "24h" => 24,
                "7d" => 7,
                "30d" => 30,
                _ => 90,
            }
        );
        let last = series.last().unwrap();
        assert_eq!((last["visitors"].as_i64(), last["pageviews"].as_i64()), (Some(2), Some(4)), "{range}: {n}");
        assert_eq!(series.iter().map(|p| p["pageviews"].as_i64().unwrap()).sum::<i64>(), 4);

        let pages = &n["pages"];
        assert_eq!(pages[0], json!({ "key": "/", "visitors": 2, "pageviews": 3 }), "{range}: {n}");
        assert_eq!(pages[1], json!({ "key": "/pricing", "visitors": 1, "pageviews": 1 }));
        assert_eq!(n["referrers"], json!([{ "key": "google", "visitors": 1, "pageviews": 1 }]), "{range}");
        assert_eq!(n["campaigns"], json!([{ "key": "launch", "visitors": 1, "pageviews": 1 }]), "{range}");
        assert_eq!(n["events"], json!([{ "key": "signup", "visitors": 2, "pageviews": 3 }]), "{range}");
    }
    let n = numbers(&app, &owner.auth, project, &format!("?environment_id={staging}")).await;
    assert_eq!(n["totals"]["visitors"], 1, "{n}");
    assert_eq!(n["totals"]["pageviews"], 1);

    // A visit ends after 30 minutes of silence.
    sqlx::query("UPDATE analytics_seen SET last_at = now() - interval '31 minutes' WHERE environment_id = $1")
        .bind(prod)
        .execute(&app.owner_db)
        .await
        .unwrap();
    count_now(&app, prod, &[json!({ "path": "/pricing", "referrer": "bing", "visitor": a })]).await;
    let n = numbers(&app, &owner.auth, project, "").await;
    assert_eq!(n["totals"]["visits"], 3, "{n}");
    assert_eq!(n["totals"]["visitors"], 2, "the same visitor of the day");
    assert_eq!(row(&n["referrers"], "bing"), &json!({ "key": "bing", "visitors": 1, "pageviews": 1 }));
    assert_eq!(row(&n["pages"], "/pricing")["visitors"], 1, "{n}");

    // Events without a visitor (and weighted ones) count as page views only.
    count_now(&app, prod, &[json!({ "path": "/", "weight": 10 })]).await;
    let n = numbers(&app, &owner.auth, project, "").await;
    assert_eq!(n["totals"]["pageviews"], 15, "{n}");
    assert_eq!(n["totals"]["visitors"], 2);
    assert_eq!(n["estimated"], true, "a sampled report makes the day an estimate");

    // Excluded paths are not counted; the change reaches the ingest path.
    let settings = format!("/v1/projects/{project}/analytics/settings");
    app.patch(&settings, &owner.auth, json!({ "excluded_paths": ["/internal/*"] })).await.ok();
    let target = analytics::target_of_environment(&app.state, prod).await.unwrap().unwrap();
    assert!(target.excludes("/internal/jobs") && !target.excludes("/internals"));
    // Turned off: nothing is taken any more.
    app.patch(&settings, &owner.auth, json!({ "enabled": false })).await.ok();
    assert!(analytics::target_of_environment(&app.state, prod).await.unwrap().is_none());

    // Erasing removes the counts and keeps the settings.
    let r = app
        .delete_json(&format!("/v1/projects/{project}/analytics"), &owner.auth, json!({ "confirm_name": "Shop" }))
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text);
    let n = numbers(&app, &owner.auth, project, "").await;
    assert_eq!(n["totals"]["pageviews"], 0, "{n}");
    assert_eq!(n["receiving"], false);
    assert_eq!(n["pages"], json!([]));
    let left: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM analytics_seen) + (SELECT count(*) FROM analytics_hourly) + \
                (SELECT count(*) FROM analytics_event_names)",
    )
    .fetch_one(&app.owner_db)
    .await
    .unwrap();
    assert_eq!(left, 0);
    let kept = app.get(&settings, &owner.auth).await;
    assert_eq!(kept.body["excluded_paths"], json!(["/internal/*"]));
}

#[tokio::test]
async fn caps_keep_every_table_bounded() {
    let (app, owner) = spawn().await;
    let (project, prod) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
    enable(&app, &owner.auth, project).await;
    let caps = Caps { keys_per_dimension: 3, event_names: 2, seen_exact: 40, seen_max: 500 };

    // Keys over the cap of a dimension count as `(other)`, in one batch
    // and across batches.
    let first: Vec<Value> = (0..5).map(|i| json!({ "path": format!("/p{i}"), "visitor": visitor(100 + i) })).collect();
    count_with(&app, &caps, prod, &first).await;
    let second = [json!({ "path": "/p9", "visitor": visitor(100) }), json!({ "path": "/p0", "visitor": visitor(200) })];
    count_with(&app, &caps, prod, &second).await;
    let n = numbers(&app, &owner.auth, project, "").await;
    let pages = n["pages"].as_array().unwrap();
    assert_eq!(pages.len(), 4, "three keys and (other): {n}");
    assert_eq!(row(&n["pages"], "(other)"), &json!({ "key": "(other)", "visitors": 3, "pageviews": 3 }));
    assert_eq!(row(&n["pages"], "/p0")["pageviews"], 2);
    assert_eq!(n["totals"]["pageviews"], 7);

    // Event names over the project's cap are dropped and counted as dropped.
    let events: Vec<Value> = ["a", "b", "c", "a"].iter().map(|name| json!({ "name": name })).collect();
    count_with(&app, &caps, prod, &events).await;
    count_with(&app, &caps, prod, &[json!({ "name": "d" }), json!({ "name": "b" })]).await;
    let n = numbers(&app, &owner.auth, project, "").await;
    assert_eq!(
        n["events"],
        json!([{ "key": "a", "visitors": 0, "pageviews": 2 }, { "key": "b", "visitors": 0, "pageviews": 2 }])
    );
    let dropped: i64 =
        sqlx::query_scalar("SELECT sum(dropped)::bigint FROM analytics_days").fetch_one(&app.owner_db).await.unwrap();
    assert_eq!(dropped, 2);

    // Past the exact cap one visitor in 16 is tracked and counts 16 times;
    // at the maximum nothing new is tracked. Page views stay exact.
    let crowd: Vec<Value> = (1000..1040).map(|i| json!({ "path": "/p0", "visitor": visitor(i) })).collect();
    count_with(&app, &caps, prod, &crowd).await;
    let rows: i32 = sqlx::query_scalar("SELECT seen_rows FROM analytics_days").fetch_one(&app.owner_db).await.unwrap();
    assert!(rows >= caps.seen_exact, "{rows}");
    let before = numbers(&app, &owner.auth, project, "").await;
    assert_eq!(before["estimated"], false);
    let sampled: Vec<Value> = (2000..2064).map(|i| json!({ "path": "/p0", "visitor": visitor(i) })).collect();
    count_with(&app, &caps, prod, &sampled).await;
    let after = numbers(&app, &owner.auth, project, "").await;
    assert_eq!(after["estimated"], true);
    // 2000..2064 holds four multiples of 16.
    assert_eq!(after["totals"]["visitors"].as_i64().unwrap() - before["totals"]["visitors"].as_i64().unwrap(), 64);
    assert_eq!(after["totals"]["pageviews"].as_i64().unwrap() - before["totals"]["pageviews"].as_i64().unwrap(), 64);
    let seen: i64 = sqlx::query_scalar("SELECT count(*) FROM analytics_seen").fetch_one(&app.owner_db).await.unwrap();
    let rows: i32 = sqlx::query_scalar("SELECT seen_rows FROM analytics_days").fetch_one(&app.owner_db).await.unwrap();
    assert_eq!(i64::from(rows), seen, "the day row counts what the table holds");

    sqlx::query("UPDATE analytics_days SET seen_rows = $1").bind(caps.seen_max).execute(&app.owner_db).await.unwrap();
    let closed: Vec<Value> = (3000..3032).map(|i| json!({ "path": "/p0", "visitor": visitor(i) })).collect();
    count_with(&app, &caps, prod, &closed).await;
    let last = numbers(&app, &owner.auth, project, "").await;
    assert_eq!(last["totals"]["visitors"], after["totals"]["visitors"]);
    assert_eq!(last["totals"]["pageviews"].as_i64().unwrap() - after["totals"]["pageviews"].as_i64().unwrap(), 32);
    let still: i64 = sqlx::query_scalar("SELECT count(*) FROM analytics_seen").fetch_one(&app.owner_db).await.unwrap();
    assert_eq!(still, seen, "a closed day stores nothing more");
}

#[tokio::test]
async fn retention_deletes_what_is_old() {
    let (app, owner) = spawn().await;
    let (project, prod) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
    enable(&app, &owner.auth, project).await;
    count_now(&app, prod, &[json!({ "path": "/", "visitor": visitor(1) })]).await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "INSERT INTO analytics_hourly (environment_id, hour, dimension, key, pageviews) \
           VALUES ('{prod}', now() - interval '49 hours', 0, '', 5), ('{prod}', now() - interval '47 hours', 0, '', 7); \
         INSERT INTO analytics_daily (environment_id, day, dimension, key, pageviews) \
           VALUES ('{prod}', current_date - 401, 0, '', 5), ('{prod}', current_date - 399, 0, '', 7); \
         INSERT INTO analytics_days (environment_id, day) VALUES ('{prod}', current_date - 401); \
         INSERT INTO analytics_seen (environment_id, day, hash) \
           VALUES ('{prod}', current_date - 3, 1), ('{prod}', current_date - 1, 2);"
    )))
    .execute(&app.owner_db)
    .await
    .unwrap();
    let removed = oxarium_backend::repo::analytics::purge(&app.db, 48, 400).await.unwrap();
    assert_eq!(removed, 4);
    let n = numbers(&app, &owner.auth, project, "?range=24h").await;
    assert_eq!(n["previous"]["pageviews"], 7, "{n}");
    assert_eq!(n["totals"]["pageviews"], 1);
    // An answer is reused until the project counts again (or 15 seconds).
    sqlx::query("UPDATE analytics_hourly SET pageviews = pageviews + 100 WHERE environment_id = $1")
        .bind(prod)
        .execute(&app.owner_db)
        .await
        .unwrap();
    let cached = numbers(&app, &owner.auth, project, "?range=24h").await;
    assert_eq!(cached["totals"]["pageviews"], 1, "served from the cache");
    count_now(&app, prod, &[json!({ "path": "/", "visitor": visitor(1) })]).await;
    let fresh = numbers(&app, &owner.auth, project, "?range=24h").await;
    assert_eq!(fresh["totals"]["pageviews"], 102, "{fresh}");
    // The maintenance pass runs it (first pass, then every tenth).
    analytics::maintenance(&app.state).await;
}

/// A fleet with an edge node whose HTTP router talks to the control plane.
async fn router_of(app: &TestApp, owner: &User) -> HttpRouterSim {
    let fleet = app.start_fleet().await;
    oxarium_backend::compute::startup(&app.state).await.unwrap();
    let edge = app.ready_node(&fleet, &owner.auth, "edge", "edge-1").await;
    for _ in 0..100 {
        if !scheduler::run_pass(&app.state, true).await.unwrap().skipped {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let desired = edge.desired(0, 0).await.body;
    let router = desired["instances"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["spec"]["identity"] == "http-router")
        .unwrap_or_else(|| panic!("no router in {desired}"))
        .clone();
    edge.report_running(&desired).await.assert(200, "");
    HttpRouterSim::start(&edge, router["id"].as_str().unwrap().parse().unwrap()).await
}

/// A web service with a runtime in `environment`; returns the runtime's id
/// (the service's id in the routes snapshot and in router reports).
async fn web_runtime(app: &TestApp, workspace: Uuid, project: Uuid, environment: Uuid) -> Uuid {
    let (service, runtime) = (Uuid::now_v7(), Uuid::now_v7());
    sqlx::query("INSERT INTO services (id, project_id, workspace_id, name, kind) VALUES ($1, $2, $3, 'web', 'web')")
        .bind(service)
        .bind(project)
        .bind(workspace)
        .execute(&app.owner_db)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO service_runtimes (id, service_id, environment_id, project_id, cpu_millis, memory_bytes, public) \
         VALUES ($1, $2, $3, $4, 250, 268435456, true)",
    )
    .bind(runtime)
    .bind(service)
    .bind(environment)
    .bind(project)
    .execute(&app.owner_db)
    .await
    .unwrap();
    runtime
}

#[tokio::test]
async fn router_report_snapshot_and_back_pressure() {
    let (app, owner) = spawn().await;
    let ws = owner.workspace_id;
    let (shop, shop_env) = app.create_project(&owner.auth, ws, "Shop").await;
    let (blog, blog_env) = app.create_project(&owner.auth, ws, "Blog").await;
    let shop_web = web_runtime(&app, ws, shop, shop_env).await;
    let blog_web = web_runtime(&app, ws, blog, blog_env).await;
    let router = router_of(&app, &owner).await;

    // The snapshot: the day's salt, and which services collect.
    let before = router.snapshot().await;
    let salt = before.0["analytics"]["salt"].as_str().expect("a salt").to_owned();
    assert_eq!(data_encoding::BASE64.decode(salt.as_bytes()).unwrap().len(), 32);
    assert_eq!(before.0["analytics"]["day"].as_str().map(str::len), Some(10), "{}", before.0["analytics"]);
    let service = |routes: &Value, id: Uuid| -> Value {
        routes["services"].as_array().unwrap().iter().find(|s| s["id"] == id.to_string()).cloned().unwrap()
    };
    assert!(service(&before.0, shop_web).get("analytics").is_none(), "{:?}", before.0);
    enable(&app, &owner.auth, shop).await;
    let after = router.snapshot().await;
    assert!(after.generation() > before.generation(), "turning analytics on reaches the routers");
    assert_eq!(service(&after.0, shop_web)["analytics"], json!({ "project_id": shop }));
    assert!(service(&after.0, blog_web).get("analytics").is_none());
    assert_eq!(after.0["analytics"]["salt"], salt, "one salt per day");

    // Excluded paths reach the routers too, so they drop those page views
    // before batching; the snapshot changes when only they change.
    let r = app
        .patch(
            &format!("/v1/projects/{shop}/analytics/settings"),
            &owner.auth,
            json!({ "excluded_paths": ["/admin*", "/health"] }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let excluded = router.snapshot().await;
    assert!(excluded.generation() > after.generation(), "a change of excluded paths reaches the routers");
    assert_eq!(
        service(&excluded.0, shop_web)["analytics"],
        json!({ "project_id": shop, "excluded_paths": ["/admin*", "/health"] })
    );

    let report = |n: u64| {
        json!([
            { "id": shop_web, "requests": 3, "status_2xx": 3, "latency_p50_ms": 4, "latency_p95_ms": 30,
              "latency_p999_ms": 180 + n, "latency_max_ms": 420 + n, "bytes_to_client": 5000,
              "analytics": [
                { "path": "/", "referrer": "google", "visitor": visitor(n) },
                { "path": "/caf\u{e9} \"quoted\"", "visitor": visitor(n) },
                { "name": "signup", "visitor": visitor(n) },
                { "path": "no-slash", "visitor": visitor(n) }
              ] },
            { "id": blog_web, "requests": 1, "status_2xx": 1,
              "analytics": [{ "path": "/", "visitor": visitor(n) }] }
        ])
    };
    let requests = || async {
        sqlx::query_scalar::<_, i64>("SELECT COALESCE(sum(requests), 0)::bigint FROM http_service_stats")
            .fetch_one(&app.owner_db)
            .await
            .unwrap()
    };

    // A full queue refuses the whole report: nothing of it is recorded and
    // the router is told when to come back.
    let filler: Vec<Value> = vec![json!({ "path": "/" }); 1000];
    for _ in 0..analytics::QUEUE_EVENTS / 1000 {
        app.state.analytics.push(chunk(&app, shop_env, &filler).await);
    }
    let refused = router.report(report(1)).await;
    assert_eq!((refused.status, refused.code()), (503, "overloaded"), "{}", refused.text);
    assert!(refused.retry_after.is_some_and(|s| (1..=10).contains(&s)), "{:?}", refused.retry_after);
    assert_eq!(requests().await, 0, "the counters of a refused report are not recorded");
    // A report without events is not held back by analytics.
    router.report(json!([{ "id": blog_web, "requests": 1, "status_2xx": 1 }])).await.assert(204, "");
    assert_eq!(requests().await, 1);

    // The writer drains the queue; the same report is then taken.
    let worker = analytics::spawn_worker(&app.state);
    app.state.analytics.flushed().await;
    router.report(report(1)).await.assert(204, "");
    router.report(report(2)).await.assert(204, "");
    app.state.analytics.flushed().await;
    assert_eq!(requests().await, 9);
    // The tail of the latency and the bytes sent to clients (PlanetScale
    // notes, action 42): the last report's percentiles, the sum of bytes.
    let tail: (Option<i32>, Option<i32>, i64) = sqlx::query_as(
        "SELECT latency_p999_ms, latency_max_ms, bytes_to_client FROM http_service_stats WHERE runtime_id = $1",
    )
    .bind(shop_web)
    .fetch_one(&app.owner_db)
    .await
    .unwrap();
    assert_eq!(tail, (Some(182), Some(422), 10_000));
    // A router that does not send them yet leaves them unset.
    let old: (Option<i32>, i64) =
        sqlx::query_as("SELECT latency_max_ms, bytes_to_client FROM http_service_stats WHERE runtime_id = $1")
            .bind(blog_web)
            .fetch_one(&app.owner_db)
            .await
            .unwrap();
    assert_eq!(old, (None, 0));

    let n = numbers(&app, &owner.auth, shop, "").await;
    assert_eq!(n["receiving"], true);
    assert_eq!(n["totals"]["pageviews"].as_i64().unwrap(), i64::try_from(analytics::QUEUE_EVENTS).unwrap() + 4);
    assert_eq!(n["totals"]["visitors"], 2, "{n}");
    assert_eq!(row(&n["pages"], "/caf\u{e9} \"quoted\"")["visitors"], 2);
    assert_eq!(n["referrers"], json!([{ "key": "google", "visitors": 2, "pageviews": 2 }]));
    assert_eq!(n["events"], json!([{ "key": "signup", "visitors": 2, "pageviews": 2 }]));
    // The project that has analytics off counted nothing.
    let n = numbers(&app, &owner.auth, blog, "").await;
    assert_eq!((n["enabled"].as_bool(), n["totals"]["pageviews"].as_i64()), (Some(false), Some(0)), "{n}");

    // More events for one service than a report may carry.
    let many = vec![json!({ "path": "/" }); 2001];
    router.report(json!([{ "id": shop_web, "analytics": many }])).await.assert(422, "validation_failed");

    // Shutdown counts what is still queued.
    app.state.analytics.push(chunk(&app, shop_env, &[json!({ "path": "/bye" })]).await);
    analytics::shutdown(&app.state, worker).await;
    let n = numbers(&app, &owner.auth, shop, "").await;
    assert_eq!(row(&n["pages"], "/bye")["pageviews"], 1);
    let stats = &app.state.analytics.stats;
    assert_eq!(stats.refused.load(std::sync::atomic::Ordering::Relaxed), 1);
    assert_eq!(stats.lost.load(std::sync::atomic::Ordering::Relaxed), 0);
}

/// `POST /v1/events` on the sign-in host: a secret key, a custom event. No rate on a self-hosted server.
#[tokio::test]
async fn server_side_events() {
    server_side_events_in(false).await;
}

/// The same in the cloud: 1 000 at once, then 100 a second per key.
#[tokio::test]
async fn server_side_events_in_the_cloud() {
    server_side_events_in(true).await;
}

async fn server_side_events_in(cloud: bool) {
    let (app, owner) = spawn_in(cloud).await;
    let ws = owner.workspace_id;
    let (project, prod) = app.create_project(&owner.auth, ws, "Shop").await;
    let (quiet, quiet_env) = app.create_project(&owner.auth, ws, "Quiet").await;
    enable(&app, &owner.auth, project).await;
    // Secret keys of the environments, as enabling sign-in issues them.
    let key_of = |project: Uuid, environment: Uuid| {
        let db = app.owner_db.clone();
        async move {
            let key = oxarium_backend::crypto::new_secret_key().unwrap();
            sqlx::query(
                "INSERT INTO auth_secret_keys (id, workspace_id, project_id, environment_id, key_hash) \
                 VALUES (uuidv7(), $1, $2, $3, $4)",
            )
            .bind(ws)
            .bind(project)
            .bind(environment)
            .bind(&oxarium_backend::crypto::sha256(key.as_bytes())[..])
            .execute(&db)
            .await
            .unwrap();
            key
        }
    };
    let key = key_of(project, prod).await;
    let quiet_key = key_of(quiet, quiet_env).await;
    // The answer's status: `None` is `202`.
    let track = |workspace: Uuid, key: Option<&str>, body: Value| {
        let (state, key) = (app.state.clone(), key.map(str::to_owned));
        async move {
            analytics::track::track(&state, workspace, key.as_deref(), body.to_string().as_bytes())
                .await
                .err()
                .map(|e| e.status().as_u16())
        }
    };

    let event = json!({ "name": "purchase" });
    assert_eq!(track(ws, None, event.clone()).await, Some(401));
    let unknown = oxarium_backend::crypto::new_secret_key().unwrap();
    assert_eq!(track(ws, Some(&unknown), event.clone()).await, Some(401));
    assert_eq!(track(ws, Some("oxt_not-a-secret-key"), event.clone()).await, Some(401));
    // Another workspace's host does not take this key.
    assert_eq!(track(Uuid::now_v7(), Some(&key), event.clone()).await, Some(401));
    assert_eq!(track(ws, Some(&key), json!({ "name": "Purchase" })).await, Some(422));
    assert_eq!(track(ws, Some(&key), json!({ "name": "pageview" })).await, Some(422));
    assert_eq!(track(ws, Some(&key), json!({ "name": "purchase", "user_id": "u".repeat(256) })).await, Some(422));
    assert_eq!(app.state.analytics.queued(), 0);

    for user in ["u1", "u1", "u2"] {
        assert_eq!(track(ws, Some(&key), json!({ "name": "purchase", "user_id": user })).await, None);
    }
    assert_eq!(track(ws, Some(&key), event.clone()).await, None);
    // A project with analytics off: accepted, nothing queued.
    assert_eq!(track(ws, Some(&quiet_key), event.clone()).await, None);
    assert_eq!(app.state.analytics.queued(), 4);

    let worker = analytics::spawn_worker(&app.state);
    app.state.analytics.flushed().await;
    let n = numbers(&app, &owner.auth, project, "").await;
    assert_eq!(n["events"], json!([{ "key": "purchase", "visitors": 2, "pageviews": 4 }]), "{n}");
    assert_eq!(n["totals"]["visitors"], 0, "server-side events are not page visitors");
    assert_eq!(n["receiving"], true);
    analytics::shutdown(&app.state, worker).await;

    // The rate per key (insights.md "API"): in the cloud 1 000 at once, then 100 a second; a
    // self-hosted server has none (self-host.md "No plans, no plan limits"). The quiet project
    // counts nothing, so its key can be spent here without filling the queue.
    let mut accepted = 1; // its one event above
    if cloud {
        // The budget refills with 100 a second while the loop runs: bounded by the time that passed.
        let started = std::time::Instant::now();
        let refused = loop {
            match track(ws, Some(&quiet_key), event.clone()).await {
                None => accepted += 1,
                other => break other,
            }
            let refilled = (started.elapsed().as_millis() as u64).div_ceil(10);
            assert!(accepted <= 1_001 + refilled, "no limit after {accepted} events");
        };
        assert_eq!(refused, Some(429), "past the burst: rate_limited");
        assert!(accepted >= 1_000, "the burst of 1 000 is allowed, refused after {accepted}");
    } else {
        for _ in 0..1_200 {
            assert_eq!(track(ws, Some(&quiet_key), event.clone()).await, None, "no rate, after {accepted}");
            accepted += 1;
        }
    }
    // Another environment's key has its own budget; an unknown key is still 401 and costs nothing.
    assert_eq!(track(ws, Some(&key), event.clone()).await, None);
    assert_eq!(track(ws, Some(&unknown), event.clone()).await, Some(401));

    // The route exists on the sign-in host only (unknown hosts: 404).
    use tower::ServiceExt;
    let request = http::Request::builder()
        .method("POST")
        .uri("/v1/events")
        .header("host", "nobody.auth.example.test")
        .header("content-type", "application/json")
        .body(axum::body::Body::from(event.to_string()))
        .unwrap();
    let answer = oxarium_backend::enduser::runtime::router(app.state.clone()).oneshot(request).await.unwrap();
    assert_eq!(answer.status(), StatusCode::NOT_FOUND);
}

/// A measurement, not a test:
/// `cargo test --test analytics measure -- --ignored --nocapture`.
/// Ingest: 100 000 events of 20 000 visitors over 500 paths (more than the
/// cap), packed from report bodies and counted in batches of 5 000.
/// Queries: every range against an environment whose rollups are full
/// (300 keys in each listed dimension, 90 days and 48 hours).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "measurement; run by hand"]
async fn measure_ingest_and_queries() {
    use std::time::Instant;
    let (app, owner) = spawn().await;
    let (project, prod) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
    enable(&app, &owner.auth, project).await;
    let target = analytics::target_of_environment(&app.state, prod).await.unwrap().unwrap();

    // ---- ingest
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move |n: u64| {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (seed >> 33) % n
    };
    let bodies: Vec<String> = (0..20)
        .map(|_| {
            let events: Vec<Value> = (0..5000)
                .map(|_| {
                    let v = visitor(next(20_000));
                    match next(10) {
                        0 => json!({ "name": format!("event_{}", next(20)), "visitor": v }),
                        1 => json!({ "path": format!("/p/{}", next(500)), "visitor": v,
                                     "referrer": format!("ref{}.example", next(40)),
                                     "utm_source": "newsletter", "utm_campaign": format!("c{}", next(10)) }),
                        _ => json!({ "path": format!("/p/{}", next(500)), "visitor": v }),
                    }
                })
                .collect();
            Value::Array(events).to_string()
        })
        .collect();
    let bytes: usize = bodies.iter().map(String::len).sum();
    let now = OffsetDateTime::now_utc();
    let started = Instant::now();
    let chunks: Vec<Chunk> = bodies
        .iter()
        .map(|body| {
            let events: Vec<WireEvent<'_>> = serde_json::from_str(body).unwrap();
            let mut chunk = Chunk::with_capacity(events.len());
            let index = chunk.add_target(target.clone());
            for event in &events {
                chunk.push(index, event, now);
            }
            chunk
        })
        .collect();
    let packed = started.elapsed();
    let events: usize = chunks.iter().map(Chunk::len).sum();
    let mut batches = Vec::new();
    let started = Instant::now();
    for chunk in &chunks {
        let one = Instant::now();
        count::apply(&app.db, &app.state.analytics.caps, std::slice::from_ref(chunk)).await.unwrap();
        batches.push(one.elapsed());
    }
    let counted = started.elapsed();
    batches.sort();
    let rows: (i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM analytics_seen), (SELECT count(*) FROM analytics_daily), \
                (SELECT count(*) FROM analytics_hourly)",
    )
    .fetch_one(&app.owner_db)
    .await
    .unwrap();
    println!(
        "ingest: {events} events ({} KiB of JSON); parse+pack {:.0} ms ({:.0} events/s); count {:.1} s \
         ({:.0} events/s); batch of 5 000: median {:.0} ms, max {:.0} ms; rows: seen {}, daily {}, hourly {}",
        bytes / 1024,
        packed.as_secs_f64() * 1e3,
        events as f64 / packed.as_secs_f64(),
        counted.as_secs_f64(),
        events as f64 / counted.as_secs_f64(),
        batches[batches.len() / 2].as_secs_f64() * 1e3,
        batches[batches.len() - 1].as_secs_f64() * 1e3,
        rows.0,
        rows.1,
        rows.2,
    );

    // ---- queries on full rollups
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "INSERT INTO analytics_daily (environment_id, day, dimension, key, pageviews, visits, visitors) \
           SELECT '{prod}', current_date - d, dim, 'key-' || k, 50 + (k * 7 + d) % 400, 20 + k % 30, 10 + (k * 3 + d) % 90 \
           FROM generate_series(1, 180) d, unnest(ARRAY[1, 2, 4, 5]) dim, generate_series(1, 300) k; \
         INSERT INTO analytics_daily (environment_id, day, dimension, key, pageviews, visits, visitors) \
           SELECT '{prod}', current_date - d, 0, '', 90000, 20000, 15000 FROM generate_series(1, 180) d; \
         INSERT INTO analytics_hourly (environment_id, hour, dimension, key, pageviews, visits, visitors) \
           SELECT '{prod}', date_trunc('hour', now()) - make_interval(hours => h), dim, 'key-' || k, 40, 9, 7 \
           FROM generate_series(1, 47) h, unnest(ARRAY[1, 2, 4, 5]) dim, generate_series(1, 300) k; \
         ANALYZE analytics_daily; ANALYZE analytics_hourly;"
    )))
    .execute(&app.owner_db)
    .await
    .unwrap();
    let rows: (i64, i64) =
        sqlx::query_as("SELECT (SELECT count(*) FROM analytics_daily), (SELECT count(*) FROM analytics_hourly)")
            .fetch_one(&app.owner_db)
            .await
            .unwrap();
    println!("queries: daily rows {}, hourly rows {}", rows.0, rows.1);
    let percentile = |sorted: &[Duration], p: f64| sorted[((sorted.len() as f64 * p) as usize).min(sorted.len() - 1)];
    for range in ["24h", "7d", "30d", "90d"] {
        let path = format!("/v1/projects/{project}/analytics?range={range}");
        let mut times = Vec::new();
        for _ in 0..200 {
            // Every request computes its answer (nothing from the cache).
            app.state.analytics.forget_answers(&[project]);
            let one = Instant::now();
            let r = app.get(&path, &owner.auth).await;
            times.push(one.elapsed());
            assert_eq!(r.status, StatusCode::OK);
        }
        times.sort();
        println!(
            "GET analytics {range}: 200 sequential, not cached: p50 {:.1} ms, p99 {:.1} ms, max {:.1} ms",
            percentile(&times, 0.50).as_secs_f64() * 1e3,
            percentile(&times, 0.99).as_secs_f64() * 1e3,
            times[times.len() - 1].as_secs_f64() * 1e3,
        );
    }
    // Eight clients at once on the widest range, as a dashboard asks: the
    // answer is computed once and reused.
    app.state.analytics.forget_answers(&[project]);
    let path = format!("/v1/projects/{project}/analytics?range=90d");
    let started = Instant::now();
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let (app, auth, path) = (app.clone(), owner.auth.clone(), path.clone());
        tasks.push(tokio::spawn(async move {
            let mut times = Vec::new();
            for _ in 0..50 {
                let one = Instant::now();
                assert_eq!(app.get(&path, &auth).await.status, StatusCode::OK);
                times.push(one.elapsed());
            }
            times
        }));
    }
    let mut times = Vec::new();
    for task in tasks {
        times.extend(task.await.unwrap());
    }
    times.sort();
    println!(
        "GET analytics 90d: 8 clients x 50: {:.0} requests/s, p50 {:.1} ms, p99 {:.1} ms",
        400.0 / started.elapsed().as_secs_f64(),
        percentile(&times, 0.50).as_secs_f64() * 1e3,
        percentile(&times, 0.99).as_secs_f64() * 1e3,
    );
}
