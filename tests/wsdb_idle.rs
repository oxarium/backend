//! Idle Workspace DB connections (wsdb.rs "Bounded connections"): the maintenance pass closes
//! them after a while, and a DB router that is replaced costs no request.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::atomic::Ordering;
use std::time::Duration;

use common::stack::{Stack, schedule};
use http::StatusCode;
use oxarium_backend::repo::fleet::ROUTERS_CHANNEL;
use oxarium_backend::wsdb::REPLACED_FOR;
use serde_json::json;
use sqlx::postgres::PgListener;
use tokio::time::{Instant, sleep, timeout};
use uuid::Uuid;

/// How much of this thread's stack was used so far, at most, and its size, in KiB.
fn stack_used() -> (usize, usize) {
    let here = 0u8;
    let here = std::ptr::from_ref(&here).addr();
    let maps = std::fs::read_to_string("/proc/self/smaps").unwrap();
    let mut size = 0;
    for line in maps.lines() {
        let range = line.split_once(' ').and_then(|(range, _)| range.split_once('-'));
        let range = range.map(|(from, to)| (usize::from_str_radix(from, 16), usize::from_str_radix(to, 16)));
        if let Some((Ok(from), Ok(to))) = range {
            size = if (from..to).contains(&here) { (to - from) / 1024 } else { 0 };
        } else if let (1.., Some(used)) = (size, line.strip_prefix("Rss:")) {
            return (used.trim().trim_end_matches(" kB").parse().unwrap(), size);
        }
    }
    (0, 0)
}

#[tokio::test]
async fn maintenance_closes_idle_workspace_db_connections() {
    let stack = Stack::start().await;
    let (app, owner) = (&stack.app, &stack.owner);
    let ws = owner.workspace_id;
    // Sign-in on: the Workspace DB holds the sign-in schema.
    let body = json!({ "enabled": true, "slug": "idle", "methods": { "email_code": true } });
    app.put(&format!("/v1/workspaces/{ws}/auth"), &owner.auth, body).await.assert(StatusCode::OK, "");
    // Listing the workspace's users reads the Workspace DB through the pool.
    app.get(&format!("/v1/workspaces/{ws}/users"), &owner.auth).await.assert(StatusCode::OK, "");
    assert!(app.state.wsdb.idle_connections() >= 1, "the connection went back to the pool");

    let before = stack_used();
    let pass = oxarium_backend::jobs::run_once(&app.state);
    let size = std::mem::size_of_val(&pass);
    pass.await;
    // Past the harness, which keeps what `eprintln!` says of a test that passes.
    let line = format!(
        "MEASURED stack: {before:?} KiB used and there before a pass, {:?} after it; its future: {size} bytes\n",
        stack_used()
    );
    std::io::Write::write_all(&mut std::io::stderr(), line.as_bytes()).unwrap();
    assert!(app.state.wsdb.idle_connections() >= 1, "a connection idle for less than IDLE_FOR stays");

    tokio::time::sleep(oxarium_backend::wsdb::IDLE_FOR + Duration::from_secs(1)).await;
    oxarium_backend::jobs::run_once(&app.state).await;
    assert_eq!(app.state.wsdb.idle_connections(), 0, "idle past IDLE_FOR: closed");
    stack.teardown().await;
}

#[tokio::test]
async fn a_connection_that_ended_while_idle_fails_no_request() {
    let stack = Stack::start().await;
    let (app, owner) = (&stack.app, &stack.owner);
    let users = format!("/v1/workspaces/{}/users", owner.workspace_id);
    app.get(&users, &owner.auth).await.assert(StatusCode::OK, "");
    assert!(app.state.wsdb.idle_connections() >= 1, "the connection went back to the pool");

    // What a router does that is replaced.
    stack.router.end_sessions();
    tokio::time::sleep(Duration::from_millis(200)).await;
    app.get(&users, &owner.auth).await.assert(StatusCode::OK, "");
    stack.teardown().await;
}

const ROUTERS: &str = "SELECT i.id FROM instances i JOIN system_workloads w ON w.id = i.workload_id \
                       WHERE w.spec->>'identity' = 'db-router'";

/// A replaced router ends its sessions within seconds, whatever they do: its connections serve no
/// new request, although they still answer.
#[tokio::test]
async fn a_connection_through_a_replaced_router_is_used_no_more() {
    let stack = Stack::start().await;
    let (app, owner) = (&stack.app, &stack.owner);
    let users = format!("/v1/workspaces/{}/users", owner.workspace_id);
    let list = async || {
        app.get(&users, &owner.auth).await.assert(StatusCode::OK, "");
        stack.router.connections.load(Ordering::SeqCst)
    };
    let old: Uuid = sqlx::query_scalar(ROUTERS).fetch_one(&app.db).await.unwrap();
    let new = Uuid::now_v7();
    let rename = |from: Uuid, to: Uuid| {
        sqlx::query("UPDATE instances SET id = $2 WHERE id = $1").bind(from).bind(to).execute(&app.db)
    };
    let ended = || sleep(REPLACED_FOR + Duration::from_millis(100));
    let opened = list().await;
    app.state.wsdb.follow_routers(&app.state).await;
    ended().await;
    assert_eq!(list().await, opened, "its router is there: the connection serves on");

    rename(old, new).await.unwrap();
    app.state.wsdb.follow_routers(&app.state).await;
    // The one router of this test goes on as the new one.
    rename(new, old).await.unwrap();
    ended().await;
    assert!(list().await > opened, "a new connection, with the old one still open");
    stack.teardown().await;
}

/// An upgrade gives a router a new generation of the same instance. The one before serves until the
/// new one runs, and ends its sessions within seconds after that: neither costs a request.
#[tokio::test]
async fn a_router_upgraded_in_place_costs_no_request() {
    let stack = Stack::start().await;
    let (app, owner) = (&stack.app, &stack.owner);
    let users = format!("/v1/workspaces/{}/users", owner.workspace_id);
    let list = async || {
        app.get(&users, &owner.auth).await.assert(StatusCode::OK, "");
        stack.router.connections.load(Ordering::SeqCst)
    };
    let mut told = PgListener::connect_with(&app.owner_db).await.unwrap();
    told.listen(ROUTERS_CHANNEL).await.unwrap();
    // What the node's agent says of the router at the generation it is asked for.
    let report = async |state: &str| {
        let desired = stack.edge.desired(0, 0).await.body;
        let instances = desired["instances"].as_array().unwrap();
        let router = instances.iter().find(|i| i["spec"]["identity"] == "db-router").unwrap();
        let seen = json!([{ "id": router["id"], "generation": router["generation"], "state": state, "restarts": 0 }]);
        stack.edge.report(desired["generation"].as_i64().unwrap(), seen, json!([])).await.assert(200, "");
        router["generation"].as_i64().unwrap()
    };
    let opened = list().await;

    let upgrade = "UPDATE system_workloads SET generation = generation + 1 WHERE spec->>'identity' = 'db-router'";
    sqlx::query(upgrade).execute(&app.owner_db).await.unwrap();
    schedule(app).await;
    assert_eq!(report("pulling").await, 2);
    assert!(timeout(Duration::from_millis(300), told.recv()).await.is_err(), "no new router runs yet");
    app.state.wsdb.follow_routers(&app.state).await;
    sleep(REPLACED_FOR + Duration::from_millis(100)).await;
    assert_eq!(list().await, opened, "the old one serves on");
    stack.router.end_sessions();
    sleep(Duration::from_millis(200)).await;
    let opened = list().await;

    // The router of this test goes on as both. Its open connections are the old one's.
    assert_eq!(report("running").await, 2);
    timeout(Duration::from_secs(5), told.recv()).await.expect("every replica is told").unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let fresh = loop {
        let now = list().await;
        if now > opened {
            break now;
        }
        assert!(Instant::now() < deadline, "requests still go through the old router");
        sleep(Duration::from_millis(50)).await;
    };
    sleep(REPLACED_FOR + Duration::from_millis(100)).await;
    assert_eq!(list().await, fresh, "through the new one, and there it stays");
    stack.teardown().await;
}

/// Both listen on the port while one is replaced, and the old one is forgotten a moment before it stops.
#[tokio::test]
async fn a_router_that_was_just_replaced_may_answer_first() {
    let stack = Stack::start().await;
    let (app, owner) = (&stack.app, &stack.owner);
    let users = format!("/v1/workspaces/{}/users", owner.workspace_id);
    let old: Uuid = sqlx::query_scalar(ROUTERS).fetch_one(&app.db).await.unwrap();
    let rename = |from: Uuid, to: Uuid| {
        sqlx::query("UPDATE instances SET id = $2 WHERE id = $1").bind(from).bind(to).execute(&app.db)
    };
    let new = Uuid::now_v7();
    rename(old, new).await.unwrap();
    stack.router.end_sessions();
    tokio::time::sleep(Duration::from_millis(200)).await;

    let before = stack.router.connections.load(Ordering::SeqCst);
    let (answer, renamed) = tokio::join!(app.get(&users, &owner.auth), async {
        tokio::time::sleep(Duration::from_millis(120)).await;
        rename(new, old).await
    });
    renamed.unwrap();
    answer.assert(StatusCode::OK, "");
    let tries = stack.router.connections.load(Ordering::SeqCst) - before;
    assert!(tries > 1, "a router that is not placed there is refused, {tries} tries");
    stack.teardown().await;
}
