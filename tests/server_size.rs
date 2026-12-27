//! A server of somebody's own that is started again with less memory, or more (contract fleet-protocol.md "What a server
//! has"): what runs on it goes on, its next versions too, and whatever is new finds the server as it is now.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;
use std::time::Duration;

use common::agent::SimAgent;
use common::server::Server;
use http::StatusCode;
use serde_json::{Map, Value, json};
use uuid::Uuid;

const MIB: i64 = 1 << 20;

const FILE: &str = "
[services.web]
kind = \"web\"

[services.api]
kind = \"api\"
";

/// What runs once before a version of the services begins, beside the version that serves.
const COMMAND: &str = "
[release]
command = \"migrate\"
service = \"web\"
";

/// An app whose container has a disk. Before it another one runs once, in each version anew.
const NOTES: &str = "
services:
  notes:
    image: REGISTRY/acme/notes:1
    ports: ['8080:3000']
    volumes: [files:/files]
    depends_on:
      tables: { condition: service_completed_successfully }
  tables:
    image: REGISTRY/acme/notes:1
    command: [migrate]
    mem_limit: 64m
volumes:
  files:
";

/// The image of a service in one of its versions.
fn image(service: &str, version: u8) -> String {
    format!("registry.example/acme/{service}@sha256:{}", format!("{version:02x}").repeat(32))
}

/// Somebody deploys these services in this version.
async fn deploys(server: &Server, environment: Uuid, services: &[&str], version: u8, file: &str) -> Uuid {
    let images: Map<String, Value> =
        services.iter().map(|service| ((*service).to_owned(), json!(image(service, version)))).collect();
    let body = json!({ "source": { "type": "images", "images": images, "config": file } });
    let r = server.app.post(&format!("/v1/environments/{environment}/deployments"), &server.owner.auth, body).await;
    r.assert(StatusCode::CREATED, "");
    r.id_at("/id")
}

/// Goes on until it has come to its end, and nothing is there any more of what served before.
async fn ends(server: &Server, id: Uuid) -> Value {
    let d = server.finish(id).await;
    server.rest().await;
    d
}

/// How the services of a deployment were brought up.
fn strategies(deployment: &Value) -> Vec<&str> {
    deployment["builds"].as_array().unwrap().iter().map(|b| b["strategy"].as_str().unwrap()).collect()
}

/// The containers of the services and apps on the server, each with its image.
async fn containers(server: &Server) -> BTreeMap<String, String> {
    let r = server.node.desired(0, 0).await;
    r.assert(200, "");
    let of_somebody = |i: &&Value| i["spec"]["service"].is_object();
    let all = r.body["instances"].as_array().unwrap().iter().filter(of_somebody);
    let text = |value: &Value| value.as_str().unwrap().to_owned();
    all.map(|i| (text(&i["id"]), text(&i["spec"]["image"]))).collect()
}

fn images(containers: &BTreeMap<String, String>) -> Vec<&str> {
    let mut images: Vec<&str> = containers.values().map(String::as_str).collect();
    images.sort_unstable();
    images
}

/// The server is started again, and its agent says what it has found.
async fn starts_again(server: &Server, cpu_millis: i64, memory_mib: i64) {
    let mut said = SimAgent::report_body(0, json!([]), json!([]));
    said["agent_version"] = json!(server.node.version);
    said["capacity"] =
        json!({ "cpu_millis": cpu_millis, "memory_bytes": memory_mib * MIB, "disk_bytes": 100_i64 << 30 });
    loop {
        let r = server.node.call("POST", "/agent/v1/report", Some(&said)).await;
        if r.status != 429 {
            return r.assert(200, "");
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

#[tokio::test]
async fn what_runs_on_a_server_goes_on_when_it_has_got_smaller() {
    let server = Server::start().await;
    let (app, owner) = (&server.app, &server.owner);
    let (_, shop) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
    let d = ends(&server, deploys(&server, shop, &["web", "api"], 1, FILE).await).await;
    assert_eq!((&d["status"], strategies(&d)), (&json!("ready"), vec!["rolling"; 2]), "{d}");
    let web = server.services(shop).await.into_iter().find(|service| service["service_name"] == "web").unwrap();
    let (path, cpu) = (
        format!("/v1/environments/{shop}/services/{}", web["service_id"].as_str().unwrap()),
        &web["resources"]["cpu_millis"],
    );
    let resize = async |memory_mib: i64| {
        let body = json!({ "resources": { "cpu_millis": cpu, "memory_bytes": memory_mib * MIB } });
        app.patch(&path, &owner.auth, body).await
    };
    resize(1024).await.assert(StatusCode::OK, "");
    let install = |name: &str| json!({ "compose": server.file(NOTES), "name": name });
    let (_, notes, id) = server.install(install("Notes")).await;
    assert_eq!(ends(&server, id).await["status"], "ready");
    let before = containers(&server).await;
    assert_eq!(before.len(), 3, "{before:?}");

    // It had 8 GiB. Of 512 MiB it keeps a half for itself, and what runs there counts more than the other one. One
    // container alone may have more than the whole server.
    starts_again(&server, 1000, 512).await;
    let node = format!("/v1/admin/nodes/{}", server.node.node_id.unwrap());
    let node = app.get(&node, &owner.auth).await.body;
    assert_eq!(node["capacity"]["memory_bytes"], 512 * MIB, "{node}");
    assert!(node["allocated"]["memory_bytes"].as_i64().unwrap() > 256 * MIB, "{node}");
    server.rest().await;
    assert_eq!(containers(&server).await, before, "nothing stops, and nothing begins again");

    // The next versions take the places of these, after what runs once before them.
    let file = format!("{COMMAND}{FILE}");
    let d = ends(&server, deploys(&server, shop, &["web", "api"], 2, &file).await).await;
    assert_eq!((&d["status"], strategies(&d)), (&json!("ready"), vec!["recreate"; 2]), "{d}");
    assert_eq!(d["release_command"]["state"], "succeeded", "{d}");
    let of_notes = before.values().find(|image| image.contains("notes")).unwrap();
    let second = [&**of_notes, &image("api", 2), &image("web", 2)].map(ToOwned::to_owned);
    assert_eq!(images(&containers(&server).await), second);
    assert_eq!(ends(&server, server.restart(notes, json!({})).await).await["status"], "ready");

    // One that does not come up: the version before has its places again.
    let fault = json!({ "state": "failed", "healthy": false, "message": "failed to pull image: manifest unknown" });
    server.goes.lock().unwrap().insert("web", fault);
    let d = server.finish(deploys(&server, shop, &["web", "api"], 3, FILE).await).await;
    assert_eq!((&d["status"], &d["status_message"]), (&json!("failed"), &json!("image_pull_failed")), "{d}");
    server.goes.lock().unwrap().clear();
    server.rest().await;
    let now = containers(&server).await;
    assert_eq!(images(&now), second);
    let status: Vec<Value> = server.services(shop).await.iter().map(|service| service["status"].clone()).collect();
    assert_eq!(status, ["running", "running"]);

    // What is new, or wants more than it has, finds the server as it is now.
    let (_, other) = app.create_project(&owner.auth, owner.workspace_id, "Other").await;
    let one = "[services.web]\nkind = \"web\"\n";
    let d = server.finish(deploys(&server, other, &["web"], 1, one).await).await;
    assert_eq!((&d["status"], &d["status_message"]), (&json!("failed"), &json!("insufficient_capacity")), "{d}");
    let r = app.post(&format!("/v1/workspaces/{}/apps", owner.workspace_id), &owner.auth, install("Second")).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "compose_not_supported");
    let r = resize(2048).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    assert_eq!(r.body["errors"][0]["code"], "does_not_fit", "{}", r.text);
    assert_eq!(containers(&server).await, now);
    // Less is always possible, so there is a way to make room.
    resize(512).await.assert(StatusCode::OK, "");
    server.rest().await;
    assert_eq!(images(&containers(&server).await), second);

    // Started once more, with more than it ever had: all of it is there for whatever comes.
    starts_again(&server, 8000, 16 << 10).await;
    let d = ends(&server, deploys(&server, other, &["web"], 1, one).await).await;
    assert_eq!((&d["status"], strategies(&d)), (&json!("ready"), vec!["rolling"]), "{d}");
    resize(8192).await.assert(StatusCode::OK, "");
}
