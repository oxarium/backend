//! Pool autoscaler (iteration 8, fleet-protocol.md "Pool autoscaler") with
//! the fake provider driver: up to `min`, up on a held `add_node` signal,
//! one request at a time, back-off after a driver failure, idle machines it
//! created released (drained, destroyed, removed), never hand-joined ones.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::agent::SimAgent;
use common::{TestApp, User};
use http::StatusCode;
use oxarium_backend::fleet::autoscale::{self, fake_calls};
use serde_json::{Value, json};
use uuid::Uuid;

async fn pass(app: &TestApp) {
    autoscale::run_pass(&app.state).await.unwrap();
}

async fn requests(app: &TestApp, pool: &str) -> Vec<(Uuid, String, Option<String>)> {
    sqlx::query_as("SELECT id, status, provider_id FROM provider_nodes WHERE pool = $1 ORDER BY id")
        .bind(pool)
        .fetch_all(&app.db)
        .await
        .unwrap()
}

async fn audit(app: &TestApp, owner: &User, action: &str) -> Vec<Value> {
    let r = app.get(&format!("/v1/admin/audit?action={action}&limit=100"), &owner.auth).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    r.body["data"].as_array().unwrap().iter().filter(|e| e["action"] == action).cloned().collect()
}

/// The token in the join command the fake driver received for `provider_id`.
fn token_of(provider_id: &str) -> String {
    let call = fake_calls().into_iter().find(|c| c.op == "create" && c.provider_id == provider_id).unwrap();
    let mut words = call.join_command.split_whitespace();
    words.find(|w| *w == "--token").unwrap();
    words.next().unwrap().to_owned()
}

/// A full disk on every node of the pool: the `add_node` signal.
async fn report_disk(node: &SimAgent, used_gib: i64) {
    let mut body = SimAgent::report_body(0, json!([]), json!([]));
    body["usage"]["disk_bytes_used"] = json!(used_gib << 30);
    body["usage"]["disk_bytes_available"] = json!((100 - used_gib) << 30);
    node.call("POST", "/agent/v1/report", Some(&body)).await.assert(200, "");
}

async fn age(app: &TestApp, sql: &str) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_owned())).execute(&app.db).await.unwrap();
}

#[tokio::test]
async fn the_autoscaler_requests_and_releases_compute_nodes_through_its_driver() {
    let app = TestApp::spawn_with(|env| {
        common::cloud(env);
        env.insert("AUTOSCALE_DRIVER".into(), "fake".into());
        env.insert("AUTOSCALE_COMPUTE".into(), "min=1,max=2,size=cx22".into());
        env.insert("AUTOSCALE_DB_PAID".into(), "min=0,max=0".into());
    })
    .await;
    let owner = app.setup_owner().await;
    let fleet = app.start_fleet().await;

    // Below min: one request, and no second while it is open.
    pass(&app).await;
    pass(&app).await;
    let reqs = requests(&app, "compute").await;
    assert_eq!(reqs.len(), 1, "{reqs:?}");
    let (first, status, pid) = reqs[0].clone();
    assert_eq!(status, "requested");
    let pid = pid.expect("the driver's id is stored");
    let requested = audit(&app, &owner, "node.requested").await;
    assert_eq!(requested[0]["metadata"]["reason"], "min");
    assert_eq!(requested[0]["metadata"]["driver"], "fake");
    assert!(!requested[0].to_string().contains("oxj_"), "the token is never audited");

    // The machine boots and joins with the token it was given.
    let mut auto1 = app.agent(&fleet);
    auto1.join(&token_of(&pid), "auto-1").await.assert(201, "");
    auto1.report(0, json!([]), json!([])).await.assert(200, "");
    pass(&app).await;
    assert_eq!(requests(&app, "compute").await[0].1, "joined");
    let auto1_id = auto1.node_id.unwrap();

    // A node joined by hand; then both disks fill: add_node, held 5 minutes.
    let hand = app.ready_node(&fleet, &owner.auth, "compute", "hand-1").await;
    report_disk(&auto1, 90).await;
    report_disk(&hand, 90).await;
    pass(&app).await;
    assert_eq!(requests(&app, "compute").await.len(), 1, "the signal must hold first");
    age(&app, "UPDATE autoscale_pools SET add_node_since = now() - interval '6 minutes'").await;
    pass(&app).await;
    // At max (2 nodes) nothing is requested.
    assert_eq!(requests(&app, "compute").await.len(), 1, "max is 2 and two nodes are there");

    // The hand-joined node is removed: room for one more.
    app.post(&format!("/v1/admin/nodes/{}/drain", hand.node_id.unwrap()), &owner.auth, json!({})).await;
    let r = app
        .call(
            http::Method::DELETE,
            &format!("/v1/admin/nodes/{}", hand.node_id.unwrap()),
            &owner.auth,
            Some(json!({ "confirm_name": "hand-1" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text);
    pass(&app).await;
    let reqs = requests(&app, "compute").await;
    assert_eq!(reqs.len(), 2, "{reqs:?}");
    let requested = audit(&app, &owner, "node.requested").await;
    assert!(
        requested.iter().any(|e| e["metadata"]["reason"] == "add_node" && e["metadata"]["add_node_reason"] == "disk")
    );

    // It never joins: expired after 20 minutes, destroyed, then a back-off.
    age(
        &app,
        &format!("UPDATE provider_nodes SET created_at = now() - interval '21 minutes' WHERE id = '{}'", reqs[1].0),
    )
    .await;
    pass(&app).await;
    let reqs = requests(&app, "compute").await;
    assert_eq!(reqs[1].1, "expired");
    let gone = reqs[1].2.clone().unwrap();
    assert!(fake_calls().iter().any(|c| c.op == "destroy" && c.provider_id == gone));
    assert_eq!(audit(&app, &owner, "node.request_failed").await[0]["metadata"]["reason"], "expired");
    assert_eq!(reqs.len(), 2, "no new request during the back-off");

    // The disk frees up; auto-1 is idle 30 minutes but it is the only node (min 1): kept.
    report_disk(&auto1, 10).await;
    age(&app, "UPDATE provider_nodes SET idle_since = now() - interval '31 minutes' WHERE status = 'joined'").await;
    pass(&app).await;
    assert_eq!(requests(&app, "compute").await[0].1, "joined");

    // A second idle machine above min: released (drained, destroyed, removed).
    age(&app, "UPDATE provider_nodes SET updated_at = now() - interval '11 minutes' WHERE status = 'expired'").await;
    report_disk(&auto1, 90).await;
    pass(&app).await;
    age(&app, "UPDATE autoscale_pools SET add_node_since = now() - interval '6 minutes'").await;
    pass(&app).await;
    let reqs = requests(&app, "compute").await;
    assert_eq!(reqs.len(), 3, "a new request after the back-off: {reqs:?}");
    let mut auto2 = app.agent(&fleet);
    auto2.join(&token_of(reqs[2].2.as_deref().unwrap()), "auto-2").await.assert(201, "");
    auto2.report(0, json!([]), json!([])).await.assert(200, "");
    report_disk(&auto1, 10).await;
    pass(&app).await;
    age(&app, "UPDATE provider_nodes SET idle_since = now() - interval '31 minutes' WHERE status = 'joined'").await;
    pass(&app).await;
    let status: Vec<String> = requests(&app, "compute").await.into_iter().map(|r| r.1).collect();
    assert_eq!(status[1], "expired");
    assert_eq!(status.iter().filter(|s| *s == "released").count(), 1, "{status:?}");
    assert_eq!(status.iter().filter(|s| *s == "joined").count(), 1, "{status:?}");
    let released = audit(&app, &owner, "node.released").await;
    assert_eq!(released.len(), 1);
    let released_node: Uuid = released[0]["resource"]["id"].as_str().unwrap().parse().unwrap();
    assert!([auto1_id, auto2.node_id.unwrap()].contains(&released_node));
    let r = app.get(&format!("/v1/admin/nodes/{released_node}"), &owner.auth).await;
    assert_eq!(r.body["status"], "removed", "{}", r.text);
    let pid_released: String = sqlx::query_scalar("SELECT provider_id FROM provider_nodes WHERE status = 'released'")
        .fetch_one(&app.db)
        .await
        .unwrap();
    assert!(fake_calls().iter().any(|c| c.op == "destroy" && c.provider_id == pid_released));
    let drained = audit(&app, &owner, "node.draining").await;
    assert!(drained.iter().any(|e| e["metadata"]["reason"] == "autoscaler_idle"));
    assert_eq!(requests(&app, "compute").await[0].0, first);
}

#[tokio::test]
async fn a_driver_failure_is_audited_and_its_token_revoked() {
    let app = TestApp::spawn_with(|env| {
        common::cloud(env);
        env.insert("AUTOSCALE_DRIVER".into(), "fake".into());
        env.insert("AUTOSCALE_BUILDER".into(), "min=1,max=1,size=fail,spot".into());
    })
    .await;
    let owner = app.setup_owner().await;
    pass(&app).await;
    let reqs = requests(&app, "builder").await;
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].1, "failed");
    let failed = audit(&app, &owner, "node.request_failed").await;
    assert_eq!(failed[0]["metadata"]["reason"], "driver");
    assert!(failed[0]["metadata"]["error"].as_str().unwrap().contains("not offered"));
    let open: i64 = sqlx::query_scalar("SELECT count(*) FROM join_tokens WHERE revoked_at IS NULL AND used_at IS NULL")
        .fetch_one(&app.db)
        .await
        .unwrap();
    assert_eq!(open, 0, "the token of a failed request is revoked");
    pass(&app).await;
    assert_eq!(requests(&app, "builder").await.len(), 1, "back-off after a failure");
}

#[tokio::test]
async fn without_a_driver_nothing_is_requested() {
    let app = TestApp::spawn_with(|env| {
        common::cloud(env);
        env.insert("AUTOSCALE_COMPUTE".into(), "min=2,max=3,size=cx22".into());
    })
    .await;
    pass(&app).await;
    assert!(requests(&app, "compute").await.is_empty());
}
