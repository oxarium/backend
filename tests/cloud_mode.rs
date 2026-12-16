//! Cloud mode (`OXARIUM_EDITION=cloud`, off by default): the hosted cloud's routes (plans and
//! billing of workspaces, the admin console, shard administration, multi-server management)
//! answer 404 on a self-hosted install and exist in cloud mode. The instance routes a
//! one-server owner needs stay in both.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{Auth, TestApp, User};
use http::StatusCode;
use oxarium_backend::config::Config;
use serde_json::json;
use uuid::Uuid;

/// `(method, path)` of one route of each cloud group, for a workspace and a node.
fn cloud_routes(ws: Uuid, node: Uuid) -> Vec<(&'static str, String)> {
    vec![
        ("GET", "/v1/plans".to_owned()),
        ("GET", format!("/v1/workspaces/{ws}/plan")),
        ("GET", format!("/v1/workspaces/{ws}/limits")),
        ("GET", format!("/v1/workspaces/{ws}/usage")),
        ("GET", format!("/v1/workspaces/{ws}/invoices")),
        ("GET", format!("/v1/workspaces/{ws}/invoice-details")),
        ("POST", format!("/v1/workspaces/{ws}/credit/checkout")),
        ("GET", "/v1/admin/accounts".to_owned()),
        ("GET", "/v1/admin/projects".to_owned()),
        ("GET", "/v1/admin/workspaces".to_owned()),
        ("GET", "/v1/admin/compute".to_owned()),
        ("GET", "/v1/admin/platform-payments".to_owned()),
        ("GET", "/v1/admin/plans".to_owned()),
        ("POST", format!("/v1/admin/workspaces/{ws}/restore")),
        ("GET", "/v1/admin/analytics/shards".to_owned()),
        ("GET", "/v1/admin/join-tokens".to_owned()),
        ("POST", "/v1/admin/join-tokens".to_owned()),
        ("POST", format!("/v1/admin/nodes/{node}/cordon")),
        ("POST", format!("/v1/admin/nodes/{node}/drain")),
        ("POST", format!("/v1/admin/nodes/{node}/restore-elsewhere")),
        ("DELETE", format!("/v1/admin/nodes/{node}")),
        ("POST", format!("/v1/admin/databases/{}/move", Uuid::now_v7())),
    ]
}

async fn call(app: &TestApp, owner: &User, method: &str, path: &str) -> common::Resp {
    match method {
        "GET" => app.get(path, &owner.auth).await,
        "POST" => app.post(path, &owner.auth, json!({})).await,
        "DELETE" => app.delete(path, &owner.auth).await,
        other => panic!("method {other}"),
    }
}

fn features(meta: &serde_json::Value) -> Vec<String> {
    meta["features"].as_array().unwrap().iter().map(|f| f.as_str().unwrap().to_owned()).collect()
}

#[tokio::test]
async fn a_self_hosted_install_has_no_cloud_routes() {
    let app = TestApp::spawn().await;
    // The first account is the instance's operator: 404 is not a missing permission.
    let owner = app.setup_owner().await;
    let meta = app.get("/v1/meta", &Auth::None).await;
    assert_eq!(meta.body["edition"], "self_host", "{}", meta.text);
    assert!(!features(&meta.body).contains(&"platform_billing".to_owned()));

    let fleet = app.start_fleet().await;
    let node = app.ready_node(&fleet, &owner.auth, "edge", "edge-1").await;
    let node_id = node.node_id.unwrap();
    for (method, path) in cloud_routes(owner.workspace_id, node_id) {
        let r = call(&app, &owner, method, &path).await;
        assert_eq!((r.status, r.code()), (StatusCode::NOT_FOUND, "not_found"), "{method} {path}: {}", r.text);
    }

    // What a one-server owner needs stays: the server and its work, operators, the audit log,
    // incidents on the status page, the GitHub App.
    for path in [
        "/v1/admin/overview".to_owned(),
        "/v1/admin/nodes".to_owned(),
        format!("/v1/admin/nodes/{node_id}"),
        "/v1/admin/workloads".to_owned(),
        "/v1/admin/operators".to_owned(),
        "/v1/admin/audit".to_owned(),
        "/v1/admin/databases".to_owned(),
        format!("/v1/workspaces/{}/summary", owner.workspace_id),
    ] {
        let r = app.get(&path, &owner.auth).await;
        assert_eq!(r.status, StatusCode::OK, "{path}: {}", r.text);
    }
}

#[tokio::test]
async fn cloud_mode_has_the_cloud_routes() {
    let app = TestApp::spawn_cloud().await;
    let owner = app.setup_owner().await;
    let meta = app.get("/v1/meta", &Auth::None).await;
    assert_eq!(meta.body["edition"], "cloud", "{}", meta.text);

    let fleet = app.start_fleet().await;
    let node = app.ready_node(&fleet, &owner.auth, "edge", "edge-1").await;
    for (method, path) in cloud_routes(owner.workspace_id, node.node_id.unwrap()) {
        let r = call(&app, &owner, method, &path).await;
        // Served: whatever the answer (a 422 for an empty body, a 404 for a database that is
        // not there), it comes from the handler, not from a missing route.
        assert!(
            !(r.status == StatusCode::NOT_FOUND && r.code() == "not_found" && !path.contains("/databases/")),
            "{method} {path}: {}",
            r.text
        );
        assert_ne!(r.status, StatusCode::METHOD_NOT_ALLOWED, "{method} {path}");
    }
}

#[test]
fn platform_billing_needs_cloud_mode() {
    let mut env = common::base_env("postgres://oxarium@localhost:5432/oxarium");
    env.insert("PLATFORM_BILLING".to_owned(), "on".to_owned());
    let Err(err) = Config::from_lookup(|k| env.get(k).cloned()) else { panic!("PLATFORM_BILLING=on was accepted") };
    assert!(err.0.iter().any(|e| e.contains("OXARIUM_EDITION=cloud")), "{err}");

    env.insert("OXARIUM_EDITION".to_owned(), "cloud".to_owned());
    let config = Config::from_lookup(|k| env.get(k).cloned());
    assert!(config.as_ref().is_ok_and(|c| c.cloud() && c.platform.enabled), "{:?}", config.err().map(|e| e.0));
}
