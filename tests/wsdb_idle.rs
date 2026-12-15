//! Workspace DB connections are closed once idle (wsdb.rs "Bounded connections"): the
//! maintenance pass prunes them. Before order 23, `WsDb::prune` had no caller, so up to
//! `WORKSPACE_DB_MAX_CONNECTIONS` idle connections stayed open for good.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::stack::Stack;
use http::StatusCode;
use serde_json::json;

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

    tokio::time::sleep(oxarium_backend::wsdb::IDLE_FOR + std::time::Duration::from_secs(1)).await;
    oxarium_backend::jobs::run_once(&app.state).await;
    assert_eq!(app.state.wsdb.idle_connections(), 0, "idle past IDLE_FOR: closed");
    stack.teardown().await;
}
