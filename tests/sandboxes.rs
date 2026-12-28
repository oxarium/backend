//! Sandboxes (contract sandboxes.md): who may make one and do something with it, what its server gets of it, what
//! fits on a server, and how each of them ends. The server is played: a test says what its agent says.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

#[path = "common/commands.rs"]
mod commands;
#[path = "common/sandboxes.rs"]
mod sandboxes;

use std::time::Duration;

use commands::{logs, stands_in};
use common::agent::SimAgent;
use common::server::{Server, digest, image, registry};
use common::web::{Answer, FakeWeb};
use common::{Auth, Resp};
use http::StatusCode;
use oxarium_backend::compute;
use oxarium_backend::config::Config;
use oxarium_backend::password::PasswordService;
use oxarium_backend::service::instance_settings;
use oxarium_backend::state::AppState;
use sandboxes::{SECRET, Site};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

const GIB: i64 = 1 << 30;
const CONTAINERS: &str = "SELECT count(*) FROM instances WHERE kind = 'sandbox'";
const RESTING: &str = "SELECT count(*) FROM sandbox_rests WHERE until > now()";
const SEALED: &str = "SELECT count(*) FROM sandboxes WHERE secret_sealed IS NOT NULL";

fn at(time: &Value) -> OffsetDateTime {
    OffsetDateTime::parse(time.as_str().unwrap_or_else(|| panic!("{time}")), &Rfc3339).unwrap()
}

/// How long a sandbox has, from when it began to run, in seconds.
fn lifetime(sandbox: &Value) -> i64 {
    (at(&sandbox["ends_at"]) - at(&sandbox["started_at"])).whole_seconds()
}

/// The first field that is wrong, and what is wrong with it.
#[track_caller]
fn wrong(r: &Resp) -> (String, String) {
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    let error = &r.body["errors"][0];
    (error["field"].as_str().unwrap().to_owned(), error["code"].as_str().unwrap().to_owned())
}

/// In how many seconds to try again.
fn again_in(r: &Resp) -> u64 {
    r.headers.get("retry-after").unwrap_or_else(|| panic!("{}", r.text)).to_str().unwrap().parse().unwrap()
}

// ------------------------------------------------------------------ one from its beginning to its end

#[tokio::test]
async fn one_is_made_runs_and_is_gone() {
    let logs = logs();
    let s = Site::start().await;
    let owner = &s.server.owner.auth;
    let body = json!({
        "memory_mb": 256, "cpus": 0.5, "disk_mb": 512, "timeout_s": 600, "folder": "/srv/app/",
        "env": { "API_KEY": SECRET, "MODE": "test" }, "internet": false, "labels": { "user": "42", "of": "chat:7" },
    });
    let server = async {
        let given = s.given().await;
        // The agent's fields, and nothing that is not in the contract.
        let mut spec = given["spec"].clone();
        assert_eq!(
            (&spec["network"]["closed"], &spec["env"]),
            (&json!(["192.0.2.10/32"]), &json!({ "__VITE_ADDITIONAL_SERVER_ALLOWED_HOSTS": ".apps.example.test" }),)
        );
        assert_eq!(spec["network"]["ingress_from"].as_array().unwrap().len(), 1, "{spec}");
        spec["network"]["ingress_from"] = json!([]);
        let pinned = format!("{}/acme/python@{}", s.server.registry.host, digest(&image("acme/python").0));
        assert_eq!(
            spec,
            json!({
                "image": pinned, "image_max_bytes": 2 * GIB, "folder": "/srv/app",
                "env": { "__VITE_ADDITIONAL_SERVER_ALLOWED_HOSTS": ".apps.example.test" },
                "secret_env": { "API_KEY": SECRET, "MODE": "test" },
                "resources": { "cpu_millis": 500, "memory_bytes": GIB / 4, "disk_bytes": GIB / 2, "pids": 512 },
                "weights": { "cpu": 10, "io": 10 }, "lifetime_s": 600,
                "network": {
                    "internet": false, "closed": ["192.0.2.10/32"], "ingress_from": [],
                    "connections": 512, "connections_per_s": 100,
                },
            })
        );
        assert_eq!((&given["workload_id"], &given["desired_state"]), (&Value::Null, &json!("running")));
        assert_eq!(s.count(SEALED).await, 1);

        // As long as it does not run its server gets what is secret each time, and afterwards nobody has it.
        s.says(&[Site::word(&given["id"], "pulling", &json!({}))]).await;
        assert_eq!(s.has(&given["id"]).await.unwrap()["spec"]["secret_env"]["API_KEY"], SECRET);
        s.runs(&given["id"]).await;
        assert!(s.has(&given["id"]).await.unwrap()["spec"]["secret_env"].is_null());
        assert_eq!(s.count(SEALED).await, 0);
        given
    };
    let (made, given) = tokio::join!(s.create(owner, s.staging, body), server);
    made.assert(StatusCode::CREATED, "");
    let told = &made.body;
    assert_eq!((&told["id"], &told["state"], &told["end"]), (&given["id"], &json!("running"), &Value::Null));
    assert_eq!((&told["environment_id"], &told["image"]), (&json!(s.staging), &json!(s.image())));
    assert_eq!(told["image_digest"], digest(&image("acme/python").0));
    assert_eq!((&told["memory_mb"], &told["cpus"], &told["disk_mb"]), (&json!(256), &json!(0.5), &json!(512)));
    assert_eq!((&told["folder"], &told["internet"]), (&json!("/srv/app"), &json!(false)));
    assert_eq!(told["labels"], json!({ "user": "42", "of": "chat:7" }));
    let maker = json!({ "type": "account", "id": s.server.owner.account_id, "name": told["created_by"]["name"] });
    assert_eq!(told["created_by"], maker);
    assert_eq!((lifetime(told), &told["ended_at"]), (600, &Value::Null));
    assert_eq!(s.one(owner, &told["id"]).await.body, *told);

    // Somebody ends it: over for everybody at once, and its place is taken until its server says that it is gone.
    s.end(owner, &told["id"]).await.assert(StatusCode::NO_CONTENT, "");
    let after = s.one(owner, &told["id"]).await.body;
    assert_eq!((&after["state"], &after["end"], &after["detail"]), (&json!("ended"), &json!("ended"), &Value::Null));
    assert!(at(&after["ended_at"]) <= at(&after["ends_at"]), "{after}");
    assert_eq!(s.has(&told["id"]).await.unwrap()["desired_state"], "stopped");
    s.says(&[Site::word(&told["id"], "stopping", &json!({ "end": "ended" }))]).await;
    assert_eq!((s.count(CONTAINERS).await, s.count(RESTING).await), (1, 0));
    s.is_gone(&told["id"], "ended").await;
    assert_eq!((s.count(CONTAINERS).await, s.count(RESTING).await), (0, 1));
    assert!(s.has(&told["id"]).await.is_none());
    s.end(owner, &told["id"]).await.assert(StatusCode::NO_CONTENT, "");
    assert_eq!(s.one(owner, &told["id"]).await.body, after);

    // The audit log has both ends of it, each once, and none of its variables or labels.
    let (made, ended) = (s.audited("sandbox.created").await, s.audited("sandbox.ended").await);
    assert_eq!((made.len(), ended.len()), (1, 1));
    let said = &made[0]["metadata"];
    assert_eq!((&said["image"], &said["image_digest"]), (&told["image"], &told["image_digest"]));
    assert_eq!((&said["memory_mb"], &said["cpus"], &said["disk_mb"]), (&json!(256), &json!(0.5), &json!(512)));
    assert_eq!((&said["timeout_s"], &said["internet"]), (&json!(600), &json!(false)));
    assert_eq!((&said["env"], &said["labels"]), (&Value::Null, &Value::Null));
    let said = &ended[0]["metadata"];
    assert_eq!((&said["end"], &said["created_by"]), (&json!("ended"), &told["created_by"]));
    assert!(said["duration_s"].is_u64(), "{said}");
    for entry in [&made[0], &ended[0]] {
        assert_eq!(entry["actor"]["id"], json!(s.server.owner.account_id), "{entry}");
        assert_eq!(entry["resource"], json!({ "type": "sandbox", "id": told["id"], "name": told["image"] }));
        assert_eq!(entry["metadata"]["environment_name"], "staging", "{entry}");
    }
    assert!(s.audited("sandbox.entered").await.is_empty());

    // What was secret stands nowhere.
    let found = stands_in(&s.server.app, SECRET).await;
    assert!(found.is_empty(), "{found:?}");
    let logged = logs.text();
    assert!(logged.len() > 10_000 && !logged.contains(SECRET));
}

#[tokio::test]
async fn what_a_server_says_of_one_is_how_it_ends() {
    let s = Site::start().await;
    let owner = &s.server.owner.auth;
    let word = |id: &Value, state: &str, message: Option<&str>, block: Value| {
        let mut said = Site::word(id, state, &block);
        said["message"] = json!(message);
        said
    };
    for end in ["time_over", "out_of_memory", "too_many_processes", "server_restarted"] {
        let id = s.running(owner, s.staging, json!({ "memory_mb": 128 })).await["id"].clone();
        s.says(&[word(&id, "stopping", None, json!({ "end": end }))]).await;
        assert_eq!(s.ended_as(&id).await, end);
        // What it says next does not change that, and nothing begins again.
        s.says(&[word(&id, "running", None, json!({}))]).await;
        s.says(&[word(&id, "stopped", Some("start_cut_off"), json!({ "end": "failed" }))]).await;
        let after = s.one(owner, &id).await.body;
        assert_eq!((&after["end"], &after["detail"], &after["state"]), (&json!(end), &Value::Null, &json!("ended")));
        assert!(s.has(&id).await.is_none());
    }
    for (state, message, detail) in [
        ("failed", Some("image_too_large"), "Its image has more than 2 GB."),
        ("stopped", Some("start_cut_off"), "The server agent was restarted while the sandbox started. Nothing has run"),
        ("failed", None, "It broke down, and its server has not said why."),
        ("failed", Some("no such file"), "Its server says: no such file"),
    ] {
        let id = s.made(owner, s.staging, json!({ "memory_mb": 128 })).await["id"].clone();
        s.says(&[word(&id, state, message, json!({ "end": "failed" }))]).await;
        let after = s.one(owner, &id).await.body;
        assert_eq!((&after["end"], &after["state"]), (&json!("failed"), &json!("ended")), "{after}");
        assert!(after["detail"].as_str().unwrap().starts_with(detail), "{after}");
    }
    // What it says of one that is not its own, or that never was, is nothing.
    let id = s.running(owner, s.staging, json!({})).await["id"].clone();
    s.says(&[word(&json!(Uuid::now_v7()), "stopped", None, json!({ "end": "ended" }))]).await;
    assert_eq!(s.ended_as(&id).await, "not");
}

#[tokio::test]
async fn a_sandbox_has_so_much_time_and_no_more() {
    let s = Site::start().await;
    let (app, owner) = (&s.server.app, &s.server.owner.auth);
    let one = s.running(owner, s.staging, json!({ "timeout_s": 60 })).await;
    let id = &one["id"];
    assert_eq!(lifetime(&one), 60);

    // More time counts from now, and its server hears of it without another container.
    s.later(30).await;
    let more = s.extend(owner, id, 60).await;
    more.assert(StatusCode::OK, "");
    assert!((90..95).contains(&lifetime(&more.body)), "{}", more.text);
    let there = s.has(id).await.unwrap();
    assert_eq!((&there["generation"], &there["spec"]["lifetime_s"]), (&json!(2), &json!(lifetime(&more.body))));
    // It takes no time away, and there is a day at most.
    assert_eq!(s.extend(owner, id, 60).await.body["state"], "running");
    let day = s.extend(owner, id, 86_400).await;
    assert_eq!(lifetime(&day.body), 86_400, "{}", day.text);
    let again = s.extend(owner, id, 60).await;
    assert_eq!(again.body["ends_at"], day.body["ends_at"]);
    let there = s.has(id).await.unwrap();
    assert_eq!(there["spec"]["lifetime_s"], 86_400);
    s.extend(owner, id, 86_400).await.assert(StatusCode::OK, "");
    assert_eq!(s.has(id).await.unwrap()["generation"], there["generation"], "nothing has changed");
    for (seconds, code) in [(json!(59), "out_of_range"), (json!(86_401), "out_of_range"), (Value::Null, "required")] {
        let path = format!("/v1/sandboxes/{}/extend", id.as_str().unwrap());
        let r = app.post(&path, owner, json!({ "timeout_s": seconds })).await;
        assert_eq!(wrong(&r), ("timeout_s".to_owned(), code.to_owned()));
    }

    // Its server ends it when its time is over. When that says nothing the console does, a minute later.
    let short = s.running(owner, s.staging, json!({ "timeout_s": 60 })).await;
    s.later(100).await;
    assert_eq!(s.ended_as(&short["id"]).await, "not");
    s.later(21).await;
    let after = s.one(owner, &short["id"]).await.body;
    assert_eq!((&after["end"], &after["ended_at"]), (&json!("time_over"), &after["ends_at"]));
    s.extend(owner, &short["id"], 60).await.assert(StatusCode::CONFLICT, "sandbox_ended");
    assert_eq!(s.has(&short["id"]).await.unwrap()["desired_state"], "stopped");

    // One that never runs is not waited for longer than ten minutes.
    let never = s.made(owner, s.staging, json!({})).await;
    let early = s.extend(owner, &never["id"], 60).await;
    early.assert(StatusCode::CONFLICT, "sandbox_starting");
    assert_eq!(again_in(&early), 2);
    s.later(590).await;
    assert_eq!(s.ended_as(&never["id"]).await, "not");
    s.later(11).await;
    compute::maintenance(&app.state).await;
    let after = s.one(owner, &never["id"]).await.body;
    assert_eq!((&after["end"], &after["started_at"]), (&json!("failed"), &Value::Null));
    assert_eq!(after["detail"], "It did not begin to run within ten minutes.");
}

#[tokio::test]
async fn whoever_waits_hears_of_it_at_once() {
    let s = Site::start().await;
    let owner = &s.server.owner.auth;
    // Nobody waits longer than they said, and until then it is starting.
    let begun = std::time::Instant::now();
    let one = s.create(owner, s.staging, json!({ "wait_s": 1 })).await;
    one.assert(StatusCode::CREATED, "");
    assert_eq!(one.body["state"], "starting", "{}", one.text);
    assert!(begun.elapsed() >= Duration::from_secs(1) && begun.elapsed() < Duration::from_secs(8));
    // One that fails is told as it is, and not as an error.
    let server = async {
        let id = loop {
            let new = s.listed().await.into_iter().find(|i| i["id"] != one.body["id"]);
            if let Some(new) = new {
                break new["id"].clone();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        let mut said = Site::word(&id, "failed", &json!({ "end": "failed" }));
        said["message"] = json!("disk_full");
        s.says(&[said]).await;
    };
    let begun = std::time::Instant::now();
    let (failed, ()) = tokio::join!(s.create(owner, s.staging, json!({})), server);
    failed.assert(StatusCode::CREATED, "");
    assert_eq!((&failed.body["state"], &failed.body["end"]), (&json!("ended"), &json!("failed")));
    assert_eq!(failed.body["detail"], "The server's disk was full.");
    assert!(begun.elapsed() < Duration::from_secs(10), "{:?}", begun.elapsed());
}

// ------------------------------------------------------------------ who

#[tokio::test]
async fn who_may_do_what() {
    let s = Site::start().await;
    let (app, owner, ws) = (&s.server.app, &s.server.owner.auth, s.server.owner.workspace_id);
    let mut people = Vec::new();
    for (name, role) in [("admin", "admin"), ("one", "developer"), ("other", "developer"), ("viewer", "viewer")] {
        people.push(app.add_member(owner, ws, &format!("{name}@example.com"), role).await.auth);
    }
    let [admin, one, other, viewer] = people.try_into().unwrap_or_else(|_| panic!("four"));
    let none = json!(Uuid::now_v7());
    let small = json!({ "memory_mb": 128 });

    // Away from production those who may deploy may go into each other's.
    let staging = s.running(&one, s.staging, small.clone()).await;
    s.create(&viewer, s.staging, small.clone()).await.assert(StatusCode::FORBIDDEN, "forbidden");
    assert_eq!(s.one(&viewer, &staging["id"]).await.body, staging);
    assert_eq!(s.list(&viewer, s.staging, "").await.0, [staging["id"].clone()]);
    s.extend(&viewer, &staging["id"], 3600).await.assert(StatusCode::FORBIDDEN, "forbidden");
    s.end(&viewer, &staging["id"]).await.assert(StatusCode::FORBIDDEN, "forbidden");
    s.extend(&other, &staging["id"], 3600).await.assert(StatusCode::OK, "");
    s.extend(&other, &staging["id"], 3601).await.assert(StatusCode::OK, "");
    s.extend(&one, &staging["id"], 3602).await.assert(StatusCode::OK, "");
    s.end(&other, &staging["id"]).await.assert(StatusCode::NO_CONTENT, "");
    let entered = s.audited("sandbox.entered").await;
    assert_eq!(entered.len(), 1, "once for each who has not made it");
    assert_eq!(
        (&entered[0]["actor"]["name"], &entered[0]["resource"]["id"]),
        (&json!("developer user"), &staging["id"])
    );
    assert_eq!(entered[0]["metadata"]["created_by"], staging["created_by"]);

    // On production everybody has their own, and an admin all.
    let mine = s.running(&one, s.prod, small.clone()).await;
    s.one(&other, &mine["id"]).await.assert(StatusCode::OK, "");
    s.extend(&other, &mine["id"], 3600).await.assert(StatusCode::FORBIDDEN, "forbidden");
    s.end(&other, &mine["id"]).await.assert(StatusCode::FORBIDDEN, "forbidden");
    s.extend(&one, &mine["id"], 3600).await.assert(StatusCode::OK, "");
    s.extend(&admin, &mine["id"], 3601).await.assert(StatusCode::OK, "");

    // A token has those that it has made, and hears of no other.
    let run = ["sandboxes:run"];
    let (_, agent) = app.create_token(owner, ws, &run, Some(s.project)).await;
    let (_, second) = app.create_token(owner, ws, &run, None).await;
    let (elsewhere, _) = app.create_project(owner, ws, "Blog").await;
    let (_, foreign) = app.create_token(owner, ws, &run, Some(elsewhere)).await;
    let (_, reads) = app.create_token(owner, ws, &["projects:read", "services:exec"], None).await;
    let of_token = s.running(&agent, s.prod, small.clone()).await;
    assert_eq!(of_token["created_by"], json!({ "type": "token", "id": of_token["created_by"]["id"], "name": "ci" }));
    s.extend(&agent, &of_token["id"], 3600).await.assert(StatusCode::OK, "");
    assert_eq!(s.list(&agent, s.prod, "").await.0, [of_token["id"].clone()]);
    assert_eq!(s.list(&second, s.prod, "").await.0, Vec::<Value>::new());
    assert_eq!(s.list(owner, s.prod, "").await.0, [of_token["id"].clone(), mine["id"].clone()]);
    s.create(&foreign, s.prod, small.clone()).await.assert(StatusCode::NOT_FOUND, "not_found");
    s.create(&reads, s.prod, small.clone()).await.assert(StatusCode::FORBIDDEN, "forbidden");

    // Whoever may not see one hears the same as of one that never was.
    let stranger = stranger(&s).await;
    for (who, id, status) in [
        (&agent, &mine["id"], StatusCode::NOT_FOUND),
        (&second, &of_token["id"], StatusCode::NOT_FOUND),
        (&foreign, &of_token["id"], StatusCode::NOT_FOUND),
        (&stranger, &mine["id"], StatusCode::NOT_FOUND),
        (&reads, &mine["id"], StatusCode::FORBIDDEN),
        (&Auth::None, &mine["id"], StatusCode::UNAUTHORIZED),
    ] {
        let words = |r: &Resp| [r.body["code"].clone(), r.body["title"].clone(), r.body["detail"].clone()];
        for (there, not_there) in [
            (s.one(who, id).await, s.one(who, &none).await),
            (s.extend(who, id, 600).await, s.extend(who, &none, 600).await),
            (s.end(who, id).await, s.end(who, &none).await),
        ] {
            assert_eq!((there.status, not_there.status), (status, status), "{}", there.text);
            assert_eq!(words(&there), words(&not_there));
        }
    }
    s.create(&stranger, s.prod, small.clone()).await.assert(StatusCode::NOT_FOUND, "not_found");
    assert_eq!((s.ended_as(&mine["id"]).await, s.ended_as(&of_token["id"]).await), ("not".into(), "not".into()));
}

/// Somebody with an account here who is at home in another workspace.
async fn stranger(s: &Site) -> Auth {
    let (app, owner) = (&s.server.app, &s.server.owner.auth);
    let r = app.post("/v1/workspaces", owner, json!({ "name": "Elsewhere" })).await;
    r.assert(StatusCode::CREATED, "");
    app.add_member(owner, r.id_at("/id"), "stranger@example.com", "admin").await.auth
}

#[tokio::test]
async fn an_image_of_the_project_is_its_code() {
    let web = FakeWeb::start().await;
    web.on(|seen| match seen.header("authorization") {
        Some(token) if token.starts_with("Bearer ") => registry(seen),
        _ => Answer::empty(401),
    });
    let internal = web.url("");
    let s = Site::with(&[("REGISTRY_HOST", "registry.example.test"), ("REGISTRY_INTERNAL_URL", &internal)]).await;
    let (app, owner, ws) = (&s.server.app, &s.server.owner.auth, s.server.owner.workspace_id);
    let project = app.get(&format!("/v1/projects/{}", s.project), owner).await;
    let of = |repository: &str| {
        let repository = repository.replace("REF", project.body["ref"].as_str().unwrap());
        json!({ "image": format!("registry.example.test/{repository}"), "memory_mb": 128 })
    };
    let (_, only) = app.create_token(owner, ws, &["sandboxes:run"], None).await;
    let (_, both) = app.create_token(owner, ws, &["sandboxes:run", "deployments:write"], None).await;

    let made = s.made(&both, s.staging, of("REF/web:abc")).await;
    let given = s.has(&made["id"]).await.unwrap();
    // By its digest alone, as every one.
    let pinned = made["image"].as_str().unwrap().replace(":abc", "@");
    assert_eq!(given["spec"]["image"], format!("{pinned}{}", made["image_digest"].as_str().unwrap()));
    assert_eq!(given["spec"]["image_pull"]["registry"], "registry.example.test");
    assert!(given["spec"]["image_pull"]["token"].is_string(), "{given}");
    // Not for longer than the server needs it.
    s.runs(&made["id"]).await;
    assert!(s.has(&made["id"]).await.unwrap()["spec"]["image_pull"].is_null());
    s.made(owner, s.staging, of("REF/web:abc")).await;

    let asked = web.requests().len();
    s.create(&only, s.staging, of("REF/web:abc")).await.assert(StatusCode::FORBIDDEN, "forbidden");
    // Another project's, or one of nobody: the registry is not even asked.
    for repository in ["abcdefghijkl/web:abc", "web:abc", "REFx/web:abc"] {
        let r = s.create(&both, s.staging, of(repository)).await;
        assert_eq!(wrong(&r), ("image".to_owned(), "not_found".to_owned()), "{repository}");
    }
    assert_eq!(web.requests().len(), asked);
    // A public one gets no token of ours.
    let public = s.made(&only, s.staging, json!({ "memory_mb": 128 })).await;
    assert!(s.has(&public["id"]).await.unwrap()["spec"]["image_pull"].is_null());
    assert!(s.server.registry.requests().iter().all(|r| r.header("authorization").is_none()));
}

#[tokio::test]
async fn a_project_switches_them_off_and_all_of_them_end() {
    let s = Site::start().await;
    let (app, owner, ws) = (&s.server.app, &s.server.owner.auth, s.server.owner.workspace_id);
    let dev = app.add_member(owner, ws, "dev@example.com", "developer").await.auth;
    let (_, token) = app.create_token(owner, ws, &["projects:write", "sandboxes:run"], None).await;
    let settings = app.get(&format!("/v1/projects/{}/deploy-settings", s.project), &dev).await;
    assert_eq!(settings.body["sandboxes"], "people", "{}", settings.text);
    s.sets(&dev, "off").await.assert(StatusCode::FORBIDDEN, "forbidden");
    s.sets(&token, "off").await.assert(StatusCode::FORBIDDEN, "forbidden");
    let r = s.sets(owner, "everybody").await;
    assert_eq!(wrong(&r), ("sandboxes".to_owned(), "invalid_value".to_owned()));

    let small = json!({ "memory_mb": 128 });
    let waits = s.made(&dev, s.staging, small.clone()).await["id"].clone();
    let runs = s.running(&token, s.prod, small.clone()).await["id"].clone();
    let of_app = s.running(&dev, s.prod, small.clone()).await["id"].clone();
    sqlx::query("UPDATE sandboxes SET created_by_type = 'app', created_by_id = NULL WHERE id = $1::uuid")
        .bind(of_app.as_str().unwrap())
        .execute(&app.owner_db)
        .await
        .unwrap();
    let (_, their_prod) = app.create_project(owner, ws, "Blog").await;
    let theirs = s.running(owner, their_prod, small.clone()).await["id"].clone();

    // The project's own code may no longer: only its sandboxes end.
    s.sets(owner, "people_and_app").await.assert(StatusCode::OK, "");
    s.sets(owner, "people_and_app").await.assert(StatusCode::OK, "");
    assert_eq!(s.ended_as(&of_app).await, "not");
    s.sets(owner, "people").await.assert(StatusCode::OK, "");
    assert_eq!((s.ended_as(&of_app).await, s.ended_as(&runs).await), ("switched_off".into(), "not".into()));
    assert!(s.audited("sandbox.ended").await.is_empty(), "those of an app are too many for the audit log");

    // Nobody may.
    s.sets(owner, "off").await.assert(StatusCode::OK, "");
    for id in [&waits, &runs] {
        assert_eq!(s.ended_as(id).await, "switched_off");
        assert_eq!(s.has(id).await.unwrap()["desired_state"], "stopped");
    }
    assert_eq!(s.ended_as(&theirs).await, "not", "another project's go on");
    assert_eq!(s.count(SEALED).await, 0);
    assert_eq!(s.audited("sandbox.ended").await.len(), 2);
    for who in [owner, &token] {
        let r = s.create(who, s.staging, small.clone()).await;
        r.assert(StatusCode::FORBIDDEN, "forbidden");
        assert!(r.body["detail"].as_str().unwrap().contains("switched off"), "{}", r.text);
    }
    // What was there can still be read.
    assert_eq!(s.list(owner, s.prod, "").await.0.len(), 2);

    // Switched on again there are new ones, and none of the old comes back.
    s.sets(owner, "people").await.assert(StatusCode::OK, "");
    s.runs(&runs).await;
    assert_eq!(s.ended_as(&runs).await, "switched_off");
    s.made(owner, s.staging, small).await;
    let audited = app.get(&format!("/v1/workspaces/{ws}/audit?action=deploy_settings&limit=100"), owner).await;
    assert_eq!(audited.body["data"].as_array().unwrap().len(), 4, "only real changes: {}", audited.text);
}

// ------------------------------------------------------------------ what one may be

#[tokio::test]
async fn only_what_is_right_is_taken() {
    let s = Site::start().await;
    s.server.registry.on(|seen| {
        let path = seen.path.as_str();
        if path.starts_with("/v2/acme/none/") {
            return Answer::empty(404);
        }
        if path.starts_with("/v2/acme/busy/") {
            return Answer::empty(429);
        }
        if path.starts_with("/v2/acme/huge/manifests/") {
            let (_, config) = image("acme/huge");
            let about = json!({ "digest": digest(&config), "size": 100 });
            let layers = json!([{ "digest": digest("a layer"), "size": 2 * GIB }]);
            let manifest = json!({ "schemaVersion": 2, "config": about, "layers": layers }).to_string();
            let headers = vec![("docker-content-digest", digest(&manifest))];
            return Answer { status: 200, headers, body: manifest.into_bytes() };
        }
        registry(seen)
    });
    let owner = &s.server.owner.auth;
    let host = &s.server.registry.host;
    // 1,984 MB are a quarter of what containers have there.
    for (body, field, code) in [
        (json!({ "memory_mb": 127 }), "memory_mb", "out_of_range"),
        (json!({ "memory_mb": 8193 }), "memory_mb", "out_of_range"),
        (json!({ "memory_mb": 1985 }), "memory_mb", "does_not_fit"),
        (json!({ "cpus": 4.1 }), "cpus", "out_of_range"),
        (json!({ "disk_mb": 10_241 }), "disk_mb", "out_of_range"),
        (json!({ "timeout_s": 86_401 }), "timeout_s", "out_of_range"),
        (json!({ "wait_s": 26 }), "wait_s", "out_of_range"),
        (json!({ "folder": "work" }), "folder", "invalid_format"),
        (json!({ "folder": "/work/../etc" }), "folder", "invalid_format"),
        (json!({ "env": { SECRET: "x" } }), "env", "invalid_format"),
        (json!({ "env": { "A": SECRET.repeat(1500) } }), "env", "too_long"),
        (json!({ "env": { "A": format!("{SECRET}\0") } }), "env.A", "invalid_value"),
        (json!({ "labels": { "User": SECRET } }), "labels", "invalid_format"),
        (json!({ "labels": { "user": SECRET.repeat(10) } }), "labels.user", "invalid_value"),
        (json!({ "image": "not an image" }), "image", "invalid_format"),
        (json!({ "image": "a".repeat(513) }), "image", "too_long"),
        (json!({ "image": format!("{host}/acme/none:1") }), "image", "not_found"),
        (json!({ "image": format!("{host}/acme/huge:1") }), "image", "too_large"),
    ] {
        let r = s.create(owner, s.staging, body.clone()).await;
        assert_eq!(wrong(&r), (field.to_owned(), code.to_owned()), "{body}");
        assert!(!r.text.contains(SECRET), "{}", r.text);
        if code == "does_not_fit" {
            assert_eq!(r.body["errors"][0]["limit"], 1984, "{}", r.text);
        }
    }
    // Nobody has said which image this server's sandboxes have by themselves.
    let path = format!("/v1/environments/{}/sandboxes", s.staging);
    let r = s.server.app.post(&path, owner, json!({})).await;
    assert_eq!(wrong(&r), ("image".to_owned(), "required".to_owned()));
    assert_eq!(s.count("SELECT count(*) FROM sandboxes").await, 0);

    // What there is without a word about it.
    let made = s.made(owner, s.staging, json!({})).await;
    assert_eq!((&made["memory_mb"], &made["cpus"], &made["disk_mb"]), (&json!(512), &json!(1), &json!(1024)));
    assert_eq!((&made["folder"], &made["internet"], &made["labels"]), (&json!("/work"), &json!(true), &json!({})));

    let busy = s.create(owner, s.staging, json!({ "image": format!("{host}/acme/busy:1") })).await;
    busy.assert(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    assert_eq!(again_in(&busy), 60);
}

#[tokio::test]
async fn one_without_a_name_has_the_image_of_the_server() {
    // No registry has this name: the release says which image it is, and nobody else is asked.
    let named = format!("registry.invalid/oxarium/sandbox@{}", digest(&image("oxarium/sandbox").0));
    let s = Site::with(&[("SANDBOX_IMAGE", &named), ("APPS_CATALOG_URL", "off")]).await;
    let (app, owner) = (&s.server.app, &s.server.owner.auth);
    let r = app.post(&format!("/v1/environments/{}/sandboxes", s.staging), owner, json!({ "wait_s": 0 })).await;
    r.assert(StatusCode::CREATED, "");
    assert_eq!(r.body["image"], named, "{}", r.text);
    assert_eq!(s.has(&r.body["id"]).await.unwrap()["spec"]["image"], named);

    // A server keeps the image of one that has run for as long as that one is remembered, also when no app is there.
    let kept = async || -> Vec<Value> {
        compute::maintenance(&app.state).await;
        let desired = s.server.node.desired(0, 0).await.body;
        let prunes = desired["operations"].as_array().unwrap().iter().filter(|o| o["kind"] == "image.prune");
        prunes.map(|o| o["params"]["keep"].clone()).collect()
    };
    s.runs(&r.body["id"]).await;
    s.end(owner, &r.body["id"]).await.assert(StatusCode::NO_CONTENT, "");
    s.is_gone(&r.body["id"], "ended").await;
    let keep = kept().await;
    assert_eq!(keep.len(), 1, "{keep:?}");
    assert!(keep[0].as_array().unwrap().contains(&r.body["image_digest"]), "{keep:?}");
}

#[tokio::test]
async fn a_list_shows_the_newest_first_and_what_is_asked_for() {
    let s = Site::start().await;
    let owner = &s.server.owner.auth;
    let mut ids = Vec::new();
    for (user, of) in [("1", "chat"), ("2", "chat"), ("1", "job")] {
        let body = json!({ "memory_mb": 128, "labels": { "user": user, "of": of } });
        ids.push(s.made(owner, s.staging, body).await["id"].clone());
    }
    let ids: Vec<&Value> = ids.iter().collect();
    s.runs(ids[1]).await;
    let of = async |query: &str| s.list(owner, s.staging, query).await.0;
    assert_eq!(of("").await.iter().collect::<Vec<_>>(), [ids[2], ids[1], ids[0]]);
    assert_eq!(of("?label=user:1").await.iter().collect::<Vec<_>>(), [ids[2], ids[0]]);
    assert_eq!(of("?label=user:1&label=of:chat").await.iter().collect::<Vec<_>>(), [ids[0]]);
    assert_eq!(of("?label=user:3").await.len(), 0);
    assert_eq!(of("?label=user:1&label=user:2").await.len(), 0);
    assert_eq!(of("?state=running").await.iter().collect::<Vec<_>>(), [ids[1]]);
    assert_eq!(of("?state=ended").await.len(), 0);
    let (first, page) = s.list(owner, s.staging, "?limit=2").await;
    assert_eq!(first.iter().collect::<Vec<_>>(), [ids[2], ids[1]]);
    let (rest, page) = s.list(owner, s.staging, &format!("?cursor={}", page["next_cursor"].as_str().unwrap())).await;
    assert_eq!((rest.iter().collect::<Vec<_>>(), &page["next_cursor"]), (vec![ids[0]], &Value::Null));
    assert_eq!(s.list(owner, s.prod, "").await.0.len(), 0);

    // What has ended can be read for a week.
    s.end(owner, ids[0]).await.assert(StatusCode::NO_CONTENT, "");
    s.is_gone(ids[0], "ended").await;
    s.later(7 * 86_400 - 60).await;
    compute::maintenance(&s.server.app.state).await;
    assert_eq!(s.ended_as(ids[0]).await, "ended");
    s.later(120).await;
    compute::maintenance(&s.server.app.state).await;
    s.one(owner, ids[0]).await.assert(StatusCode::NOT_FOUND, "not_found");
}

// ------------------------------------------------------------------ what fits on a server

/// What the server says of itself, and of these sandboxes.
async fn with_usage(s: &Site, usage: Value, sandboxes: &[Value]) {
    let node = &s.server.node;
    let desired = node.desired(0, 0).await;
    let generation = desired.body["generation"].as_i64().unwrap();
    let mut body = SimAgent::report_body(generation, json!(sandboxes), json!([]));
    body["agent_version"] = json!(node.version);
    usage.as_object().unwrap().iter().for_each(|(key, value)| body["usage"][key] = value.clone());
    for _ in 0..40 {
        let r = node.call("POST", "/agent/v1/report", Some(&body)).await;
        if r.status != 429 {
            return r.assert(200, "");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the reports stay refused");
}

#[tokio::test]
async fn a_place_is_taken_until_the_server_has_it_back() {
    let s = Site::start().await;
    let (app, owner) = (&s.server.app, &s.server.owner.auth);
    let of = |memory_mb: i64| json!({ "memory_mb": memory_mb, "wait_s": 0, "timeout_s": 60 });
    // 1,984 MB for all of them.
    let first = s.running(owner, s.staging, of(992)).await["id"].clone();
    let second = s.running(owner, s.prod, of(512)).await["id"].clone();
    let last = s.running(owner, s.prod, of(480)).await["id"].clone();
    let full = async |memory_mb: i64| {
        let r = s.create(owner, s.staging, of(memory_mb)).await;
        r.assert(StatusCode::CONFLICT, "no_room");
        assert!(r.body["detail"].as_str().unwrap().contains("memory that all of them may have"), "{}", r.text);
        again_in(&r)
    };
    // Something is free when the time of the first of them is over.
    let seconds = full(128).await;
    assert!((40..=60).contains(&seconds), "{seconds}");

    // It is over for everybody, but its server has not said that it is gone: a process may wait for a disk.
    s.end(owner, &second).await.assert(StatusCode::NO_CONTENT, "");
    assert_eq!(full(128).await, 1);
    let runs = |id: &Value| Site::word(id, "running", &json!({}));
    for _ in 0..2 {
        s.later(300).await;
        let leaves = Site::word(&second, "stopping", &json!({ "end": "ended" }));
        s.says(&[leaves, runs(&first), runs(&last)]).await;
        compute::maintenance(&app.state).await;
        full(128).await;
    }
    s.is_gone(&second, "ended").await;
    assert_eq!(s.count(CONTAINERS).await, 2);

    // The time of the others was over long ago, and still they run by their server's word: they have ended for
    // everybody, and have their places until it says that it has them no more, or that it has read that they are to go
    // and speaks of them no longer.
    assert_eq!((s.ended_as(&first).await, s.ended_as(&last).await), ("time_over".into(), "time_over".into()));
    full(513).await;
    s.says(&[]).await;
    s.later(61).await;
    s.says(&[]).await;
    compute::maintenance(&app.state).await;
    assert_eq!(s.count(CONTAINERS).await, 0, "it does not have them");
    s.made(owner, s.staging, of(1984)).await;
}

#[tokio::test]
async fn a_deleted_environment_leaves_none_running() {
    let s = Site::start().await;
    let (app, owner) = (&s.server.app, &s.server.owner.auth);
    let body = json!({ "memory_mb": 1984, "env": { "KEY": SECRET } });
    let id = s.running(owner, s.staging, body.clone()).await["id"].clone();
    app.delete(&format!("/v1/environments/{}", s.staging), owner).await.assert(StatusCode::NO_CONTENT, "");
    s.one(owner, &id).await.assert(StatusCode::NOT_FOUND, "not_found");
    assert_eq!(s.has(&id).await.unwrap()["desired_state"], "stopped");
    // Its place is not free before it is gone.
    let mut at_once = body.clone();
    at_once["wait_s"] = json!(0);
    s.create(owner, s.prod, at_once).await.assert(StatusCode::CONFLICT, "no_room");
    s.is_gone(&id, "ended").await;
    let next = s.running(owner, s.prod, body).await["id"].clone();
    app.delete_json(&format!("/v1/projects/{}", s.project), owner, json!({ "confirm_name": "Shop" })).await.ok();
    assert_eq!(s.has(&next).await.unwrap()["desired_state"], "stopped");
    s.is_gone(&next, "ended").await;
    assert_eq!((s.count(CONTAINERS).await, s.count("SELECT count(*) FROM sandboxes").await), (0, 0));
}

/// One after the other, as an agent on a small server makes them: nobody has to come again.
#[tokio::test]
async fn whoever_asks_waits_for_the_place_of_one_that_has_just_ended() {
    let s = Site::start().await;
    let owner = &s.server.owner.auth;
    let of = |memory_mb: i64| json!({ "memory_mb": memory_mb });
    let ended = s.running(owner, s.staging, of(1984)).await["id"].clone();
    s.end(owner, &ended).await.assert(StatusCode::NO_CONTENT, "");
    // Its server takes its time to say that it is gone. Of the two that wait each has half of the place.
    let gone = async {
        tokio::time::sleep(Duration::from_millis(1500)).await;
        s.is_gone(&ended, "ended").await;
    };
    let begun = std::time::Instant::now();
    let half = || s.create(owner, s.staging, json!({ "memory_mb": 992, "wait_s": 3 }));
    let (first, second, ()) = tokio::join!(half(), half(), gone);
    first.assert(StatusCode::CREATED, "");
    second.assert(StatusCode::CREATED, "");
    assert!(begun.elapsed() < Duration::from_secs(6), "{:?}", begun.elapsed());

    // It is not waited for without end, and not at all where nothing has ended.
    s.runs(&first.body["id"]).await;
    s.runs(&second.body["id"]).await;
    let refused = async |least: u64, most: u64| {
        let begun = std::time::Instant::now();
        let r = s.create(owner, s.staging, of(992)).await;
        r.assert(StatusCode::CONFLICT, "no_room");
        let took = begun.elapsed();
        assert!((least..most).contains(&took.as_secs()), "{took:?}");
        again_in(&r)
    };
    assert!(refused(0, 2).await > 1);
    s.end(owner, &first.body["id"]).await.assert(StatusCode::NO_CONTENT, "");
    assert_eq!(refused(4, 8).await, 1);
}

#[tokio::test]
async fn many_at_once_find_one_place() {
    let s = Site::start().await;
    let owner = &s.server.owner.auth;
    let one = || s.create(owner, s.staging, json!({ "memory_mb": 1984, "wait_s": 0 }));
    // Its image is known before.
    let first = one().await;
    first.assert(StatusCode::CREATED, "");
    s.runs(&first.body["id"]).await;
    s.is_gone(&first.body["id"], "ended").await;
    let begun = std::time::Instant::now();
    let answers = futures_util::future::join_all((0..50).map(|_| one())).await;
    let took = begun.elapsed();
    let made = answers.iter().filter(|r| r.status == StatusCode::CREATED).count();
    assert_eq!((made, s.count(CONTAINERS).await), (1, 1));
    for r in answers.iter().filter(|r| r.status != StatusCode::CREATED) {
        assert!(matches!(r.code(), "no_room" | "rate_limited"), "{}", r.text);
        assert!(again_in(r) >= 1);
    }
    assert!(took < Duration::from_secs(20), "{took:?}");
}

#[tokio::test]
async fn neither_the_disk_nor_the_memory_nor_the_addresses_of_apps_are_taken() {
    let s = Site::start().await;
    let owner = &s.server.owner.auth;
    let of = |disk_mb: i64| json!({ "memory_mb": 128, "disk_mb": disk_mb, "wait_s": 0 });
    let full = async |body: Value, word: &str| {
        let r = s.create(owner, s.staging, body).await;
        r.assert(StatusCode::CONFLICT, "no_room");
        assert!(r.body["detail"].as_str().unwrap().contains(word), "{}", r.text);
    };
    // 100 GB, of which 80 may be used and 72 are.
    let disk = |used: i64| json!({ "disk_bytes_used": used * GIB, "disk_bytes_available": (100 - used) * GIB });
    with_usage(&s, disk(72), &[]).await;
    let first = s.made(owner, s.staging, of(5120)).await["id"].clone();
    full(of(3073), "disk").await;
    // Three of its five are written: they are in what the server says, and no longer in what may still come.
    let wrote = Site::word(&first, "running", &json!({ "disk_bytes": 3 * GIB }));
    with_usage(&s, disk(75), std::slice::from_ref(&wrote)).await;
    full(of(3073), "disk").await;
    let second = s.made(owner, s.staging, of(3072)).await["id"].clone();
    s.is_gone(&first, "ended").await;
    s.is_gone(&second, "ended").await;

    // Its memory: 600 MB are free by its last word, and one that it did not know of then has 512 of them.
    let memory = |mb: i64| json!({ "memory_bytes_available": mb << 20 });
    with_usage(&s, memory(600), &[]).await;
    let first = s.made(owner, s.staging, json!({ "memory_mb": 512 })).await["id"].clone();
    full(of(256), "memory free").await;
    with_usage(&s, memory(600), &[Site::word(&first, "running", &json!({}))]).await;
    let second = s.made(owner, s.staging, of(256)).await["id"].clone();
    s.is_gone(&second, "ended").await;
    s.is_gone(&first, "ended").await;

    // Its addresses: those that rest count, and they do for a minute.
    s.later(61).await;
    compute::maintenance(&s.server.app.state).await;
    assert_eq!(s.count("SELECT count(*) FROM sandbox_rests").await, 0);
    sqlx::query(
        "INSERT INTO sandbox_rests (id, node_id, until) \
         SELECT gen_random_uuid(), n.id, now() + interval '60 seconds' FROM nodes n, generate_series(1, 127)",
    )
    .execute(&s.server.app.owner_db)
    .await
    .unwrap();
    s.made(owner, s.staging, of(256)).await;
    full(of(256), "address").await;
    s.later(61).await;
    s.made(owner, s.staging, of(256)).await;
}

/// An agent takes a desired state of 8 MiB at most, and what waits to run brings its variables along.
#[tokio::test]
async fn what_waits_for_a_server_is_bounded() {
    let s = Site::start().await;
    let owner = &s.server.owner.auth;
    // Each character becomes six on its way there.
    let body = || json!({ "memory_mb": 128, "wait_s": 0, "env": { "LONG": "\u{1}".repeat(32 << 10) } });
    let mut made = Vec::new();
    let full = loop {
        let r = s.create(owner, s.staging, body()).await;
        if r.status != StatusCode::CREATED {
            break r;
        }
        made.push(r.body["id"].clone());
        assert!(made.len() < 15, "nothing holds them up");
    };
    full.assert(StatusCode::CONFLICT, "no_room");
    assert!(full.body["detail"].as_str().unwrap().starts_with("Too much waits"), "{}", full.text);
    assert_eq!((made.len(), again_in(&full)), (11, 5));
    assert!(s.server.node.desired(0, 0).await.text.len() < 3 << 20);
    // They run, and what was secret of them waits no longer.
    let run: Vec<Value> = made.iter().map(|id| Site::word(id, "running", &json!({}))).collect();
    s.says(&run).await;
    s.create(owner, s.staging, body()).await.assert(StatusCode::CREATED, "");
}

#[tokio::test]
async fn nobody_makes_them_faster_than_a_server_can_bear() {
    let s = Site::start().await;
    let owner = &s.server.owner.auth;
    // New images: twenty, and then one every three minutes.
    let of = |n: usize| json!({ "image": format!("{}/acme/n{n}:1", s.server.registry.host), "memory_mb": 128 });
    for n in 0..20 {
        let id = s.made(owner, s.staging, of(n)).await["id"].clone();
        s.is_gone(&id, "ended").await;
    }
    let r = s.create(owner, s.staging, of(20)).await;
    r.assert(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    assert!(again_in(&r) > 100, "{}", r.text);
    // One that the server has does not count.
    let id = s.made(owner, s.staging, of(3)).await["id"].clone();

    // Any at all: sixty at once, then one a second.
    let mut refused = None;
    for n in 0..60 {
        let r = s.create(owner, s.staging, json!({ "memory_mb": 1984, "wait_s": 0 })).await;
        if r.status == StatusCode::TOO_MANY_REQUESTS {
            refused = Some(n);
            break;
        }
        r.assert(StatusCode::CONFLICT, "no_room");
    }
    assert!(refused.is_some_and(|n| n >= 38), "{refused:?}");
    // What is there goes on, and another project has its own.
    s.runs(&id).await;
    s.extend(owner, &id, 3600).await.assert(StatusCode::OK, "");
    let ws = s.server.owner.workspace_id;
    let (_, elsewhere) = s.server.app.create_project(owner, ws, "Blog").await;
    s.made(owner, elsewhere, of(3)).await;
}

// ------------------------------------------------------------------ the server

#[tokio::test]
async fn a_server_that_has_none_says_why() {
    let meta = async |server: &Server| {
        // What it has said is remembered for some seconds.
        server.app.state.fleet.offers.remove(&());
        let r = server.app.get("/v1/meta", &Auth::None).await;
        r.assert(StatusCode::OK, "");
        let has = r.body["features"].as_array().unwrap().contains(&json!("sandboxes"));
        assert_eq!(has, r.body["cannot_sandbox"].is_null(), "{}", r.text);
        r.body["cannot_sandbox"].clone()
    };
    let mut s = Site::start().await;
    let owner = s.server.owner.auth.clone();
    assert_eq!(meta(&s.server).await, Value::Null);
    let id = s.running(&owner, s.staging, json!({})).await["id"].clone();

    // An agent that knows none, as after a step back to an older one: it gets none to see.
    s.server.node.version = "0.8.0-sim".to_owned();
    s.says(&[]).await;
    assert_eq!(meta(&s.server).await, "agent_too_old");
    assert!(s.listed().await.is_empty());
    let r = s.create(&owner, s.staging, json!({})).await;
    r.assert(StatusCode::NOT_IMPLEMENTED, "not_supported");
    assert!(r.body["detail"].as_str().unwrap().contains("too old"), "{}", r.text);
    s.one(&owner, &id).await.assert(StatusCode::OK, "");

    // A kernel that counts no connections.
    let mut body = SimAgent::report_body(0, json!([]), json!([]));
    body["agent_version"] = json!("0.10.0-sim");
    body["cannot_sandbox"] = json!("no_connection_limit");
    s.server.node.call("POST", "/agent/v1/report", Some(&body)).await.assert(200, "");
    assert_eq!(meta(&s.server).await, "no_connection_limit");
    s.create(&owner, s.staging, json!({})).await.assert(StatusCode::NOT_IMPLEMENTED, "not_supported");
    s.server.node.version = "0.10.0-sim".to_owned();
    s.says(&[]).await;
    assert_eq!(meta(&s.server).await, Value::Null);

    for (var, value, why) in [("SANDBOXES_MEMORY_MB", "0", "switched_off"), ("COMPUTE_SANDBOX", "runc", "no_sandbox")] {
        let s = Site::with(&[(var, value)]).await;
        assert_eq!(meta(&s.server).await, why);
        s.create(&s.server.owner.auth, s.staging, json!({})).await.assert(StatusCode::NOT_IMPLEMENTED, "not_supported");
        let desired = s.server.node.desired(0, 0).await;
        assert!(desired.body["sandboxes"].is_null(), "{}", desired.text);
    }
}

/// The console starts anew, as it does by itself after a change of its settings, and its server comes back to it.
/// Answers with what the server is told.
async fn starts_anew(s: &mut Site) -> Value {
    let app = &mut s.server.app;
    let env = app.state.config.settings_env.clone();
    let mut config = Config::from_lookup(|name| env.get(name).cloned()).unwrap();
    config.settings_env = env;
    let config = instance_settings::apply(config, &app.db).await;
    let passwords = PasswordService::with_params(4, 64, 1, 1).await.unwrap();
    app.state = AppState::new(config, app.db.clone(), passwords).await.unwrap();
    app.router = oxarium_backend::http::router(app.state.clone());
    compute::startup(&app.state).await.unwrap();
    s.server.node.addr = app.start_fleet().await.addr;
    s.server.node.desired(0, 0).await.body
}

#[tokio::test]
async fn the_operator_says_what_all_of_them_may_have() {
    const SETTING: &str = "/v1/instance/settings/sandboxes";
    let mut s = Site::start().await;
    let owner = s.server.owner.auth.clone();
    let id = s.running(&owner, s.staging, json!({})).await["id"].clone();
    let before = s.server.node.desired(0, 0).await.body;

    // Hardly more than what the one there has: that goes on, and the next one has to wait for its end.
    s.server.app.put(SETTING, &owner, json!({ "memory_mb": 600 })).await.assert(StatusCode::OK, "");
    let now = starts_anew(&mut s).await;
    assert_eq!(now["sandboxes"], json!({ "memory_bytes": 600_i64 << 20 }), "{now}");
    assert!(now["generation"].as_i64() > before["generation"].as_i64(), "or its server would not ask");
    compute::maintenance(&s.server.app.state).await;
    assert_eq!(s.ended_as(&id).await, "not");
    s.create(&owner, s.staging, json!({ "memory_mb": 128 })).await.assert(StatusCode::CONFLICT, "no_room");
    let r = s.create(&owner, s.staging, json!({ "memory_mb": 601 })).await;
    assert_eq!(wrong(&r), ("memory_mb".to_owned(), "does_not_fit".to_owned()));

    // None at all: that ends as well.
    s.server.app.put(SETTING, &owner, json!({ "memory_mb": 0 })).await.assert(StatusCode::OK, "");
    assert_eq!(starts_anew(&mut s).await["sandboxes"], Value::Null);
    compute::maintenance(&s.server.app.state).await;
    assert_eq!(s.ended_as(&id).await, "switched_off");
    assert_eq!(s.has(&id).await.unwrap()["desired_state"], "stopped");
    let r = s.create(&owner, s.staging, json!({})).await;
    r.assert(StatusCode::NOT_IMPLEMENTED, "not_supported");
    assert!(r.body["detail"].as_str().unwrap().contains("switched off on this server"), "{}", r.text);

    // Taken back, all is as it was.
    s.server.app.delete(SETTING, &owner).await.assert(StatusCode::NO_CONTENT, "");
    assert_eq!(starts_anew(&mut s).await["sandboxes"], before["sandboxes"]);
    s.made(&owner, s.staging, json!({})).await;
}

#[tokio::test]
async fn the_server_is_told_what_all_of_them_may_have_and_whom_they_reach() {
    let s = Site::start().await;
    let (app, owner) = (&s.server.app, &s.server.owner.auth);
    let desired = s.server.node.desired(0, 0).await;
    assert_eq!(desired.body["sandboxes"], json!({ "memory_bytes": 1984_i64 << 20 }), "{}", desired.text);
    let id = s.running(owner, s.staging, json!({})).await["id"].clone();
    let routes = s.server.router.snapshot().await.0.to_string();
    assert!(!routes.contains(id.as_str().unwrap()), "no address leads to one");

    // The server has another address now: nobody reaches the platform by it from inside.
    sqlx::query("UPDATE nodes SET advertise_address = '198.51.100.7'").execute(&app.owner_db).await.unwrap();
    compute::maintenance(&app.state).await;
    let after = s.has(&id).await.unwrap();
    assert_eq!(after["spec"]["network"]["closed"], json!(["198.51.100.7/32"]), "{after}");
    assert_eq!((&after["generation"], &after["spec"]["lifetime_s"]), (&json!(2), &json!(900)));
    assert_eq!(s.ended_as(&id).await, "not");
    compute::maintenance(&app.state).await;
    assert_eq!(s.has(&id).await.unwrap()["generation"], 2, "once");
}
