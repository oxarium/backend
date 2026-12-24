//! Idle Workspace DB connections (wsdb.rs "Bounded connections"): the maintenance pass closes
//! them after a while, and a DB router that is replaced costs no request.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::atomic::Ordering;
use std::time::Duration;

use common::stack::Stack;
use http::StatusCode;
use serde_json::json;
use uuid::Uuid;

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

    oxarium_backend::jobs::run_once(&app.state).await;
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
    let ended = || tokio::time::sleep(oxarium_backend::wsdb::REPLACED_FOR + Duration::from_millis(100));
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
