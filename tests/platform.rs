//! Platform billing (contract platform-billing.md): plans, the hourly usage sample, the usage
//! API, monthly invoices.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{Auth, TestApp};
use http::StatusCode;
use oxarium_backend::platform::{BillingMonth, meter, service};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

const GIB: i64 = 1 << 30;

async fn on() -> TestApp {
    TestApp::spawn_with(|env| {
        env.insert("PLATFORM_BILLING".into(), "on".into());
    })
    .await
}

fn features(meta: &Value) -> Vec<String> {
    meta["features"].as_array().unwrap().iter().map(|f| f.as_str().unwrap().to_owned()).collect()
}

#[tokio::test]
async fn off_by_default_shows_usage_without_prices() {
    // Cloud mode with billing off (a self-hosted install has no plan routes: cloud_mode.rs).
    let app = TestApp::spawn_cloud().await;
    let owner = app.setup_owner().await;
    let ws = owner.workspace_id;
    assert!(!features(&app.get("/v1/meta", &Auth::None).await.body).contains(&"platform_billing".to_owned()));

    let plan = app.get(&format!("/v1/workspaces/{ws}/plan"), &owner.auth).await;
    assert_eq!(plan.status, StatusCode::OK, "{}", plan.text);
    assert_eq!((plan.body["enabled"].clone(), plan.body["plan"]["plan"].clone()), (json!(false), json!("self_host")));
    assert_eq!(plan.body["limits"]["database"]["backup"], "pitr", "self_host allows the paid tier");
    assert_eq!(plan.body["choices"], json!([]));

    let change = app.post(&format!("/v1/workspaces/{ws}/plan"), &owner.auth, json!({ "plan": "pro" })).await;
    assert_eq!((change.status, change.code()), (StatusCode::NOT_IMPLEMENTED, "not_supported"), "{}", change.text);

    let usage = app.get(&format!("/v1/workspaces/{ws}/usage"), &owner.auth).await;
    assert_eq!(usage.status, StatusCode::OK, "{}", usage.text);
    assert_eq!(usage.body["estimate"], true);
    assert_eq!(usage.body["total_idr"], 0);
    assert_eq!(usage.body["lines"], json!([]));
    assert_eq!(usage.body["meters"].as_array().unwrap().len(), 8);
}

#[tokio::test]
async fn plans_change_up_at_once_and_down_next_month() {
    let app = on().await;
    let owner = app.setup_owner().await;
    let ws = owner.workspace_id;
    assert!(features(&app.get("/v1/meta", &Auth::None).await.body).contains(&"platform_billing".to_owned()));
    let dev = app.add_member(&owner.auth, ws, "dev@example.com", "developer").await;
    let path = format!("/v1/workspaces/{ws}/plan");

    let free = app.get(&path, &dev.auth).await;
    assert_eq!(free.status, StatusCode::OK, "{}", free.text);
    assert_eq!(free.body["plan"]["plan"], "free");
    assert_eq!(free.body["limits"]["database"]["backup"], "daily", "free: the free tier's limits");
    assert_eq!(free.body["limits"]["compute"]["max_concurrent_requests"], 200);
    assert_eq!(free.body["pending"], Value::Null);
    let choices: Vec<&str> =
        free.body["choices"].as_array().unwrap().iter().map(|p| p["plan"].as_str().unwrap()).collect();
    assert_eq!(choices, ["free", "pro"], "with their prices; enterprise is not self-serve, team is hidden");

    // Only the owner changes the plan; enterprise and unknown plans are refused.
    assert_eq!(app.post(&path, &dev.auth, json!({ "plan": "pro" })).await.status, StatusCode::FORBIDDEN);
    for bad in [json!({ "plan": "enterprise" }), json!({ "plan": "gold" }), json!({ "plan": "pro", "x": 1 })] {
        assert_eq!(app.post(&path, &owner.auth, bad.clone()).await.status, StatusCode::UNPROCESSABLE_ENTITY, "{bad}");
    }
    // Invoices are for admins and owners.
    let invoices = format!("/v1/workspaces/{ws}/invoices");
    assert_eq!(app.get(&invoices, &dev.auth).await.status, StatusCode::FORBIDDEN);
    assert_eq!(app.get(&invoices, &owner.auth).await.body["data"], json!([]));

    // An upgrade is paid first; without a platform billing project it cannot be bought.
    app.post(&path, &owner.auth, json!({ "plan": "pro" })).await.assert(StatusCode::CONFLICT, "billing_not_ready");
    // An operator sets it (no paid period: a downgrade waits for next month).
    let pro = app.post(&format!("/v1/admin/workspaces/{ws}/plan"), &owner.auth, json!({ "plan": "pro" })).await;
    assert_eq!(pro.status, StatusCode::OK, "{}", pro.text);
    assert_eq!(pro.body["plan"]["plan"], "pro");
    assert_eq!(pro.body["plan"]["price_idr"], 60_000, "the per-workspace placeholder");
    assert_eq!(pro.body["limits"]["database"]["backup"], "pitr");

    let down = app.post(&path, &owner.auth, json!({ "plan": "free" })).await;
    assert_eq!(down.body["plan"]["plan"], "pro", "a downgrade waits for next month: {}", down.text);
    assert_eq!(down.body["pending"]["plan"], "free");
    let next = BillingMonth::containing(OffsetDateTime::now_utc()).next().starts_at();
    let at = OffsetDateTime::parse(
        down.body["pending"]["at"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    assert_eq!(at, next, "midnight WIB of the next month's first day");

    let kept = app.post(&path, &owner.auth, json!({ "plan": "pro" })).await;
    assert_eq!((kept.body["plan"]["plan"].clone(), kept.body["pending"].clone()), (json!("pro"), Value::Null));

    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM audit_events WHERE workspace_id = $1 AND action LIKE 'workspace.plan%' ORDER BY occurred_at",
    )
    .bind(ws)
    .fetch_all(&app.owner_db)
    .await
    .unwrap();
    assert_eq!(
        actions,
        ["workspace.plan_changed", "workspace.plan_change_scheduled", "workspace.plan_change_scheduled"]
    );

    // Operators set enterprise; the owner cannot leave it on their own.
    let ent = app.post(&format!("/v1/admin/workspaces/{ws}/plan"), &owner.auth, json!({ "plan": "enterprise" })).await;
    assert_eq!(ent.body["plan"]["plan"], "enterprise", "{}", ent.text);
    assert_eq!(app.post(&path, &owner.auth, json!({ "plan": "pro" })).await.status, StatusCode::FORBIDDEN);
}

/// A web service with a runtime in the project's first environment and its HTTP counters.
async fn web_with_counter(app: &TestApp, workspace: Uuid, project: Uuid, environment: Uuid, bytes: i64) -> Uuid {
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
    set_counter(app, runtime, bytes).await;
    runtime
}

async fn set_counter(app: &TestApp, runtime: Uuid, bytes: i64) {
    sqlx::query(
        "INSERT INTO http_service_stats (runtime_id, bytes_to_client) VALUES ($1, $2) \
         ON CONFLICT (runtime_id) DO UPDATE SET bytes_to_client = excluded.bytes_to_client",
    )
    .bind(runtime)
    .bind(bytes)
    .execute(&app.owner_db)
    .await
    .unwrap();
}

#[tokio::test]
async fn hourly_sample_usage_and_the_monthly_invoice() {
    let app = on().await;
    let owner = app.setup_owner().await;
    let ws = owner.workspace_id;
    let (shop, shop_env) = app.create_project(&owner.auth, ws, "Shop").await;
    let runtime = web_with_counter(&app, ws, shop, shop_env, 5 * GIB).await;

    let month = BillingMonth::containing(OffsetDateTime::now_utc());
    let t0 = month.starts_at() + Duration::hours(1);
    // The first sample only sets the cursor and the counters' starting values.
    assert_eq!(meter::sample(&app.db, t0).await.unwrap(), Some(0.0));
    assert_eq!(meter::sample(&app.db, t0 + Duration::minutes(30)).await.unwrap(), None, "not due yet");
    set_counter(&app, runtime, 7 * GIB).await;
    assert_eq!(meter::sample(&app.db, t0 + Duration::hours(1)).await.unwrap(), Some(1.0));
    // A restarted router: the counter went down and counts its new value. A long gap counts
    // at most two hours.
    set_counter(&app, runtime, GIB).await;
    assert_eq!(meter::sample(&app.db, t0 + Duration::hours(6)).await.unwrap(), Some(meter::MAX_HOURS));

    let usage = app.get(&format!("/v1/workspaces/{ws}/usage?month={month}"), &owner.auth).await;
    assert_eq!(usage.status, StatusCode::OK, "{}", usage.text);
    let meter_of =
        |name: &str| usage.body["meters"].as_array().unwrap().iter().find(|m| m["meter"] == name).unwrap().clone();
    assert_eq!(meter_of("egress")["quantity"], 3.0, "{}", usage.text);
    assert_eq!(meter_of("egress")["unit"], "gib");
    let projects = meter_of("projects")["quantity"].as_f64().unwrap();
    assert!(projects > 0.0, "every project counts project-days: {}", usage.text);
    let shop_row = usage.body["projects"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["project_id"] == shop.to_string())
        .unwrap()
        .clone();
    assert_eq!(shop_row["name"], "Shop");
    assert_eq!(shop_row["quantities"]["egress"], 3.0);
    assert_eq!(usage.body["total_idr"], 0, "free plan: nothing charged");
    for bad in ["2026-13", "next", "2999-01"] {
        let r = app.get(&format!("/v1/workspaces/{ws}/usage?month={bad}"), &owner.auth).await;
        assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{bad}");
    }

    // Operators price egress on the free plan (an operator's choice, to test the arithmetic).
    let put = app
        .put(
            "/v1/admin/plans/free",
            &owner.auth,
            json!({ "price_idr": 0, "price_per": "workspace", "included": { "egress": 1 },
                    "unit_prices": { "egress": 1000 }, "fee_rate": 0 }),
        )
        .await;
    assert_eq!(put.status, StatusCode::OK, "{}", put.text);
    let bad = app
        .put(
            "/v1/admin/plans/free",
            &owner.auth,
            json!({ "price_idr": 0, "price_per": "workspace", "included": {}, "unit_prices": { "gold": 1 }, "fee_rate": 0 }),
        )
        .await;
    assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", bad.text);
    let priced = app.get(&format!("/v1/workspaces/{ws}/usage?month={month}"), &owner.auth).await;
    assert_eq!(priced.body["total_idr"], 2000, "2 GiB above the included 1 × Rp1000: {}", priced.text);

    // The month's invoice is made in the next month, once. The first run after turning
    // platform billing on only remembers the month.
    let after = month.next().starts_at() + Duration::minutes(1);
    assert_eq!(service::invoice_due(&app.state, after).await.unwrap(), 0, "first run: nothing billed for before");
    sqlx::query("UPDATE platform_meter_state SET invoiced_month = $1")
        .bind(month.previous().to_string())
        .execute(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(service::invoice_due(&app.state, after).await.unwrap(), 1);
    assert_eq!(service::invoice_due(&app.state, after).await.unwrap(), 0, "once per month");

    let list = app.get(&format!("/v1/workspaces/{ws}/invoices"), &owner.auth).await;
    let invoice = list.body["data"][0].clone();
    assert_eq!(invoice["number"], format!("OXA-{month}-000001"), "{}", list.text);
    assert_eq!((invoice["status"].clone(), invoice["total_idr"].clone()), (json!("open"), json!(2000)));
    assert_eq!(invoice["lines"][0]["kind"], "usage");
    assert_eq!(invoice["lines"][0]["meter"], "egress");
    let id = invoice["id"].as_str().unwrap();

    let viewer = app.add_member(&owner.auth, ws, "viewer@example.com", "viewer").await;
    assert_eq!(app.get(&format!("/v1/platform-invoices/{id}"), &viewer.auth).await.status, StatusCode::NOT_FOUND);
    assert_eq!(app.get(&format!("/v1/platform-invoices/{id}"), &owner.auth).await.status, StatusCode::OK);

    let void_path = format!("/v1/admin/platform-invoices/{id}/void");
    assert_eq!(app.post(&void_path, &owner.auth, json!({})).await.status, StatusCode::UNPROCESSABLE_ENTITY);
    let voided = app.post(&void_path, &owner.auth, json!({ "reason": "test" })).await;
    assert_eq!(voided.body["status"], "void", "{}", voided.text);
    assert_eq!(app.post(&void_path, &owner.auth, json!({ "reason": "again" })).await.status, StatusCode::CONFLICT);
}
