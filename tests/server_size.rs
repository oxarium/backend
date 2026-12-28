//! A server of somebody's own that is started again with less memory, or more (contract fleet-protocol.md "What a server
//! has"): what runs on it goes on, its next versions too, and whatever is new finds the server as it is now.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;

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

const ONE: &str = "[services.web]\nkind = \"web\"\n";

/// What runs once before a version of the services begins, beside the version that serves.
const COMMAND: &str = "
[release]
command = \"migrate\"
service = \"api\"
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

/// The server is started again, or only its agent, which says from now on what it has found, and what all containers may
/// hold together there.
async fn starts_again(server: &Server, cpu_millis: i64, memory_mib: i64, together_mib: Option<i64>) {
    let mut has = json!({ "cpu_millis": cpu_millis, "memory_bytes": memory_mib * MIB, "disk_bytes": 100_i64 << 30 });
    if let Some(mib) = together_mib {
        has["workload_memory_bytes"] = json!(mib * MIB);
    }
    *server.node.has.lock().unwrap() = has;
    server.run().await;
}

/// The most memory that the app beside the project may take there, in MiB, and the generation of the server's orders.
async fn notes_may_take(server: &Server) -> (i64, i64) {
    let r = server.node.desired(0, 0).await;
    let of_notes = |i: &&Value| i["spec"]["image"].as_str().is_some_and(|image| image.contains("notes"));
    let notes = r.body["instances"].as_array().unwrap().iter().find(of_notes).unwrap();
    let most = notes["spec"]["resources"]["memory_max_bytes"].as_i64().unwrap();
    (most / MIB, r.body["generation"].as_i64().unwrap())
}

/// The server as the console sees it.
async fn seen(server: &Server) -> Value {
    server.app.get(&format!("/v1/admin/nodes/{}", server.node.node_id.unwrap()), &server.owner.auth).await.body
}

/// `web` and `api` of a project and the app beside them have their next versions, their restarts and their way back, on a
/// server that has no room for anything else. Answers with what runs then.
async fn goes_on(server: &Server, shop: Uuid, notes: Uuid) -> BTreeMap<String, String> {
    let before = containers(server).await;
    // The next versions take the places of these, after what runs once before them.
    let file = format!("{COMMAND}{FILE}");
    let d = ends(server, deploys(server, shop, &["web", "api"], 2, &file).await).await;
    assert_eq!((&d["status"], strategies(&d)), (&json!("ready"), vec!["recreate"; 2]), "{d}");
    assert_eq!(d["release_command"]["state"], "succeeded", "{d}");
    let of_notes = before.values().find(|image| image.contains("notes")).unwrap();
    let second = [&**of_notes, &image("api", 2), &image("web", 2)].map(ToOwned::to_owned);
    assert_eq!(images(&containers(server).await), second);
    assert_eq!(ends(server, server.restart(notes, json!({})).await).await["status"], "ready");

    // One that does not come up: the version before has its places again.
    let fault = json!({ "state": "failed", "healthy": false, "message": "failed to pull image: manifest unknown" });
    server.goes.lock().unwrap().insert("web", fault);
    let d = server.finish(deploys(server, shop, &["web", "api"], 3, FILE).await).await;
    assert_eq!((&d["status"], &d["status_message"]), (&json!("failed"), &json!("image_pull_failed")), "{d}");
    server.goes.lock().unwrap().clear();
    server.rest().await;
    let now = containers(server).await;
    assert_eq!(images(&now), second);
    let status: Vec<Value> = server.services(shop).await.iter().map(|service| service["status"].clone()).collect();
    assert_eq!(status, ["running", "running"]);
    now
}

/// A service of a project of its own finds no room, and neither does a second app. Answers with that project.
async fn takes_nothing_new(server: &Server) -> Uuid {
    let (app, owner) = (&server.app, &server.owner);
    let (_, other) = app.create_project(&owner.auth, owner.workspace_id, "Other").await;
    let d = server.finish(deploys(server, other, &["web"], 1, ONE).await).await;
    assert_eq!((&d["status"], &d["status_message"]), (&json!("failed"), &json!("insufficient_capacity")), "{d}");
    let second = json!({ "compose": server.file(NOTES), "name": "Second" });
    let r = app.post(&format!("/v1/workspaces/{}/apps", owner.workspace_id), &owner.auth, second).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "compose_not_supported");
    other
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
    let (_, notes, id) = server.install(json!({ "compose": server.file(NOTES), "name": "Notes" })).await;
    assert_eq!(ends(&server, id).await["status"], "ready");
    let before = containers(&server).await;
    assert_eq!(before.len(), 3, "{before:?}");

    // It had 8 GiB. Of 512 MiB it keeps a half for itself, and what runs there counts more than the other one. One
    // container alone may have more than the whole server.
    starts_again(&server, 1000, 512, None).await;
    let node = seen(&server).await;
    assert_eq!(node["capacity"]["memory_bytes"], 512 * MIB, "{node}");
    assert!(node["allocated"]["memory_bytes"].as_i64().unwrap() > 256 * MIB, "{node}");
    server.rest().await;
    assert_eq!(containers(&server).await, before, "nothing stops, and nothing begins again");
    let now = goes_on(&server, shop, notes).await;

    // What is new, or wants more than it has, finds the server as it is now.
    let other = takes_nothing_new(&server).await;
    let r = resize(2048).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    assert_eq!(r.body["errors"][0]["code"], "does_not_fit", "{}", r.text);
    assert_eq!(containers(&server).await, now);
    // Less is always possible, so there is a way to make room.
    resize(512).await.assert(StatusCode::OK, "");
    server.rest().await;
    assert_eq!(images(&containers(&server).await), images(&now));

    // Started once more, with more than it ever had: all of it is there for whatever comes.
    starts_again(&server, 8000, 16 << 10, None).await;
    let d = ends(&server, deploys(&server, other, &["web"], 1, ONE).await).await;
    assert_eq!((&d["status"], strategies(&d)), (&json!("ready"), vec!["rolling"]), "{d}");
    resize(8192).await.assert(StatusCode::OK, "");
}

/// A newer agent keeps more of a small server for the server itself: it holds all containers together to less than older
/// ones left them. What has filled the server by then goes on.
#[tokio::test]
async fn what_fills_a_server_goes_on_when_its_agent_keeps_more_of_it() {
    let server = Server::start().await;
    let (app, owner) = (&server.app, &server.owner);
    // One with 1 GB, whose agent says nothing of it: 712 MiB are there for containers.
    let small =
        "UPDATE nodes SET cpu_millis = 1000, memory_bytes = $1, most_cpu_millis = NULL, most_memory_bytes = NULL";
    sqlx::query(small).bind(968 * MIB).execute(&app.owner_db).await.unwrap();
    let (_, shop) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
    let d = ends(&server, deploys(&server, shop, &["web", "api"], 1, FILE).await).await;
    assert_eq!(d["status"], "ready", "{d}");
    let services = server.services(shop).await;
    let gets = async |name: &str, memory_mib: i64| {
        let service = services.iter().find(|service| service["service_name"] == name).unwrap();
        let path = format!("/v1/environments/{shop}/services/{}", service["service_id"].as_str().unwrap());
        let resources = json!({ "cpu_millis": service["resources"]["cpu_millis"], "memory_bytes": memory_mib * MIB });
        app.patch(&path, &owner.auth, json!({ "sleep_after_s": null, "resources": resources })).await
    };
    // None of them sleeps, so each counts a half: 352 MiB, 112, and 128 for the app.
    gets("web", 704).await.assert(StatusCode::OK, "");
    gets("api", 224).await.assert(StatusCode::OK, "");
    // Until those of the size before are gone: they count as well.
    server.rest().await;
    let (_, notes, id) = server.install(json!({ "compose": server.file(NOTES), "name": "Notes" })).await;
    let d = ends(&server, id).await;
    assert_eq!(d["status"], "ready", "{d}");
    let before = containers(&server).await;
    assert_eq!(before.len(), 3, "{before:?}");

    // Its file has no limit, so it may take what is there.
    let (most, orders) = notes_may_take(&server).await;
    assert_eq!(most, 712);

    starts_again(&server, 1000, 968, Some(588)).await;
    server.rest().await;
    let node = seen(&server).await;
    assert_eq!(node["allocated"]["memory_bytes"], 592 * MIB, "{node}");
    assert_eq!(containers(&server).await, before, "nothing stops, and nothing begins again");
    let (most, orders_now) = notes_may_take(&server).await;
    assert_eq!(most, 588);
    assert!(orders_now > orders, "the agent hears of it");
    let now = goes_on(&server, shop, notes).await;

    // It has more than a new one could have there. More than that nobody gets, and less makes room.
    let other = takes_nothing_new(&server).await;
    let r = gets("web", 712).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    let error = &r.body["errors"][0];
    assert_eq!((&error["code"], &error["limit"]), (&json!("does_not_fit"), &json!(704 * MIB)), "{}", r.text);
    assert_eq!(containers(&server).await, now);
    gets("web", 128).await.assert(StatusCode::OK, "");
    server.rest().await;
    // It counts 64 MiB now, beside 112 and 128. A new one counts 256, of 588 in all.
    let node = seen(&server).await;
    assert_eq!(node["allocated"]["memory_bytes"], 304 * MIB, "{node}");
    let d = ends(&server, deploys(&server, other, &["web"], 1, ONE).await).await;
    assert_eq!(d["status"], "ready", "{d}");
}
