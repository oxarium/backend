//! Apps from docker-compose files (apps.md) on a server of somebody's own, which the test plays: its agent, its HTTP
//! router, and the registry that the images come from. An install goes the whole way here, from the text of a file to
//! an address that leads to a container.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::http_router::Routes;
use common::s3::{BUCKET, FakeS3};
use common::server::{Containers, DATABASES, Server, digest, disks_of, image, storage};
use common::web::Answer;
use common::{Auth, Resp};
use http::StatusCode;
use oxarium_backend::apps::backups;
use oxarium_backend::compute::spec::DB_HOST;
use oxarium_backend::crypto::Aad;
use oxarium_backend::service::enduser_auth::correct_issuers;
use oxarium_backend::{alerts, platform_backup, repo};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

/// A web page with a database of its own, which is set up before the page starts. `REGISTRY` is the test's.
const NOTES: &str = "
services:
  web:
    image: REGISTRY/acme/web:1
    ports: ['8080:3000']
    environment:
      DATABASE_URL: postgres://notes:${DB_PASSWORD}@db:5432/notes
      PUBLIC_URL: ${PUBLIC_URL:-http://localhost}
    volumes: [files:/files]
    depends_on:
      db: { condition: service_healthy }
      setup: { condition: service_completed_successfully }
  setup:
    image: REGISTRY/acme/web:1
    command: [migrate]
    environment:
      DATABASE_URL: postgres://notes:${DB_PASSWORD}@db:5432/notes
    depends_on:
      db: { condition: service_healthy }
  db:
    image: REGISTRY/acme/database:17
    environment:
      POSTGRES_USER: notes
      POSTGRES_PASSWORD: ${DB_PASSWORD}
    volumes: [data:/var/lib/data]
    healthcheck: { test: [CMD-SHELL, pg_isready], interval: 5s, timeout: 5s, retries: 10 }
volumes:
  data:
  files:
";

/// The password that a container's address of a database has.
fn password_in(spec: &Value) -> String {
    let url = spec["secret_env"]["DATABASE_URL"].as_str().unwrap();
    let rest = url.strip_prefix("postgres://notes:").unwrap_or_else(|| panic!("{url}"));
    rest.split_once('@').unwrap().0.to_owned()
}

/// The disks of a project's app, by their names: the services that use each, and whether any does.
fn disks_seen(seen: &Value) -> Vec<(&str, Value, bool)> {
    let volumes = seen["volumes"].as_array().unwrap().iter();
    volumes.map(|v| (v["name"].as_str().unwrap(), v["service_names"].clone(), v["in_use"] == true)).collect()
}

/// Whether a text has 16 equal letters in a row, as what stands in a plan for a password that is not made yet.
fn has_a_stand_in(text: &str) -> bool {
    text.as_bytes().windows(16).any(|letters| letters.iter().all(|letter| *letter == letters[0]))
}

#[tokio::test]
async fn a_pasted_file_becomes_a_running_app() {
    let server = Server::start().await;
    let (app, owner) = (&server.app, &server.owner);
    let file = server.file(NOTES);

    // What it would make is said before anything is made.
    let path = format!("/v1/workspaces/{}/apps/check", owner.workspace_id);
    let check = app.post(&path, &owner.auth, json!({ "compose": file })).await;
    check.assert(StatusCode::OK, "");
    assert_eq!(check.body["errors"], json!([]), "{}", check.text);
    assert_eq!(check.body["web"], json!([{ "service": "web", "port": 3000 }]), "{}", check.text);
    let volumes: Vec<&str> =
        check.body["volumes"].as_array().unwrap().iter().map(|v| v["name"].as_str().unwrap()).collect();
    assert_eq!(volumes, ["files", "data"], "{}", check.text);

    let (_, environment, deployment) = server.install(json!({ "compose": file, "name": "Notes" })).await;
    // The database first, then the job that sets it up, then the page. Its image comes meanwhile.
    let page = format!("{}/acme/web:1@{}", server.registry.host, digest(&image("acme/web").0));
    for expected in [vec!["db"], vec!["db", "setup"], vec!["db", "setup", "web"]] {
        server.settle().await;
        let ahead = server.node.desired(0, 0).await.body["prefetch"].clone();
        let all_started = expected.contains(&"web");
        let awaited = json!([{ "image": page, "kind": "app", "awaited": true }]);
        assert_eq!(ahead, if all_started { Value::Null } else { awaited });
        let asked = server.run().await;
        assert_eq!(asked.names(), expected, "{}", server.deployment(deployment).await);
    }
    let d = server.finish(deployment).await;
    assert_eq!(d["status"], "ready", "{d}");

    // The job has done its work and is gone.
    server.run().await;
    server.settle().await;
    server.run().await;
    server.settle().await;
    let asked = server.asked().await;
    assert_eq!(asked.names(), ["db", "web"]);
    let (web, db) = (asked.spec("web"), asked.spec("db"));
    let password = password_in(web);
    assert!(password.len() >= 20 && !has_a_stand_in(&password), "a password that somebody could guess");
    assert_eq!(db["secret_env"], json!({ "POSTGRES_USER": "notes", "POSTGRES_PASSWORD": password }));
    // It has the environment of its file and nothing of ours, and finds the others by their names.
    assert_eq!(db["env"], json!({}));
    assert_eq!(db["stack"], json!({ "id": environment, "names": ["db"] }));
    assert_eq!(db["health"]["command"], json!(["/bin/sh", "-c", "pg_isready"]));
    assert_eq!(db["health"]["failure_threshold"], 10);
    assert_eq!(db["volumes"][0]["path"], "/var/lib/data");
    assert_eq!(web["volumes"][0]["path"], "/files");
    assert_ne!(web["volumes"][0]["id"], db["volumes"][0]["id"]);

    // The address leads to the page.
    let services = server.services(environment).await;
    let named = |name: &str| services.iter().find(|s| s["service_name"] == name).unwrap_or_else(|| panic!("{name}"));
    assert_eq!((&named("web")["status"], &named("setup")["status"]), (&json!("running"), &json!("stopped")));
    assert_eq!((&named("web")["kind"], &named("db")["kind"]), (&json!("web"), &json!("worker")));
    assert_eq!(named("db")["max_replicas"], 1);
    let url = url::Url::parse(named("web")["url"].as_str().unwrap()).unwrap();
    let routes = server.router.snapshot().await;
    let service = routes.service_for(url.host_str().unwrap()).unwrap_or_else(|| panic!("{url}: {routes:?}"));
    assert_eq!(Routes::upstreams(service).len(), 1, "{service}");
    assert_eq!(
        service["limits"]["max_body_bytes"],
        json!(10_u64 << 30),
        "people put films and archives into their apps"
    );

    // The same file again is another app with passwords of its own.
    let (_, _, deployment) = server.install(json!({ "compose": file, "name": "Notes too" })).await;
    let d = server.finish(deployment).await;
    assert_eq!(d["status"], "ready", "{d}");
    let asked = server.run().await;
    let passwords: Vec<String> =
        asked.0.iter().filter(|(name, _)| name == "web").map(|(_, i)| password_in(&i["spec"])).collect();
    assert_eq!(passwords.len(), 2);
    assert_ne!(passwords[0], passwords[1]);
    for (name, instance) in &asked.0 {
        let environment = instance["spec"]["secret_env"].as_object().unwrap();
        assert!(environment.values().all(|value| !has_a_stand_in(value.as_str().unwrap())), "{name}");
    }
}

#[tokio::test]
async fn a_project_shows_its_app() {
    let server = Server::start().await;
    let (app, owner) = (&server.app, &server.owner);
    let settings = json!({
        "name": "My notes",
        "web": [{ "service": "web", "port": 3000, "path": "/start" }],
        "login": { "user": "admin", "password": "${DB_PASSWORD}", "note": "Change it" },
    });
    let file = server.file(NOTES);
    let (project, environment, deployment) =
        server.install(json!({ "compose": file, "settings": settings, "name": "Notes" })).await;

    // While it is on its way: how to sign in, and no address yet.
    let seen = server.seen_by(&owner.auth, project).await;
    assert_eq!((&seen["name"], &seen["slug"], &seen["revision"]), (&json!("My notes"), &Value::Null, &Value::Null));
    assert_eq!((&seen["web"][0]["service_name"], &seen["web"][0]["url"]), (&json!("web"), &Value::Null), "{seen}");
    assert_eq!((&seen["login"]["user"], &seen["login"]["note"]), (&json!("admin"), &json!("Change it")));
    server.finish(deployment).await;
    let asked = server.rest().await;

    // Afterwards it has the address with the path that opens it, and its disks.
    let seen = server.seen_by(&owner.auth, project).await;
    let services = server.services(environment).await;
    let web = services.iter().find(|s| s["service_name"] == "web").unwrap();
    assert_eq!(seen["web"][0]["url"], format!("{}/start", web["url"].as_str().unwrap()), "{seen}");
    assert_eq!(seen["web"][0]["service_id"], web["service_id"]);
    assert_eq!(disks_seen(&seen), [("data", json!(["db"]), true), ("files", json!(["web"]), true)]);
    assert_eq!(seen["login"]["password"], password_in(asked.spec("web")));
    assert_eq!(seen["variables"], json!([{ "name": "PUBLIC_URL", "default": "http://localhost" }]));
    assert_eq!((&seen["update"], &seen["databases"], &seen["translations"]), (&Value::Null, &json!([]), &json!({})));

    // Its file can be read by whoever may change it, and by nobody's token.
    let source = format!("/v1/projects/{project}/app/source");
    let r = app.get(&source, &owner.auth).await;
    r.assert(StatusCode::OK, "");
    assert_eq!((&r.body["compose"], &r.body["settings"]), (&json!(file), &settings));
    let viewer = app.add_member(&owner.auth, owner.workspace_id, "viewer@example.com", "viewer").await;
    let (_, token) =
        app.create_token(&owner.auth, owner.workspace_id, &["projects:read", "deployments:write"], None).await;
    for other in [&viewer.auth, &token] {
        app.get(&source, other).await.assert(StatusCode::FORBIDDEN, "forbidden");
        // They see what it is and where, without a password: a default of somebody's own file can be one.
        let seen = server.seen_by(other, project).await;
        assert_eq!((&seen["web"][0]["service_name"], &seen["login"]), (&json!("web"), &Value::Null));
        assert_eq!(seen["variables"], json!([{ "name": "PUBLIC_URL", "default": null }]));
    }

    // Every list of projects says which one is an app.
    let (other, _) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
    let r = app.get(&format!("/v1/workspaces/{}/projects", owner.workspace_id), &owner.auth).await;
    let named = |name: &str| r.body["data"].as_array().unwrap().iter().find(|p| p["name"] == name).unwrap();
    assert_eq!(named("Notes")["app"], json!({ "slug": null, "name": "My notes", "logo_url": null }), "{}", r.text);
    assert_eq!(named("Shop").get("app"), Some(&Value::Null));
    app.get(&format!("/v1/projects/{other}/app"), &owner.auth).await.assert(StatusCode::NOT_FOUND, "not_found");

    // What its services are and have stands in the file.
    let id = web["service_id"].as_str().unwrap();
    let (runtime, definition) = (format!("/v1/environments/{environment}/services/{id}"), format!("/v1/services/{id}"));
    let refused = [
        (&runtime, json!({ "replicas": 2 }), "replicas", "out_of_range"),
        (&runtime, json!({ "resources": { "memory_bytes": 1 << 30 } }), "resources", "not_supported"),
        (&definition, json!({ "config": { "port": 80 } }), "config.port", "set_by_file"),
    ];
    for (path, change, field, code) in refused {
        let r = app.patch(path, &owner.auth, change).await;
        r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
        assert_eq!((&r.body["errors"][0]["field"], &r.body["errors"][0]["code"]), (&json!(field), &json!(code)));
    }
}

/// `NOTES` with another version of the page, which keeps its files elsewhere and has nothing to set up.
fn second_version() -> String {
    let (before, setup) = NOTES.split_once("  setup:\n    image").unwrap();
    let (_, database) = setup.split_once("  db:\n    image").unwrap();
    format!("{before}  db:\n    image{database}")
        .replace("      setup: { condition: service_completed_successfully }\n", "")
        .replace("acme/web:1", "acme/web:2")
        .replace("files:", "uploads:")
}

#[tokio::test]
async fn an_update_keeps_the_data() {
    let server = Server::start().await;
    let (app, owner) = (&server.app, &server.owner);
    let (project, environment, deployment) =
        server.install(json!({ "compose": server.file(NOTES), "name": "Notes" })).await;
    server.finish(deployment).await;
    let before = server.rest().await;
    assert_eq!(server.services(environment).await.len(), 3);

    let update = server.update(project, json!({ "compose": server.file(&second_version()) })).await;
    for _ in 0..8 {
        server.settle().await;
        // Two containers never have the same disk, or one would write into what the other one has open.
        let asked = server.run().await;
        let mut disks: Vec<&str> = asked.0.iter().flat_map(|(_, i)| disks_of(&i["spec"])).map(|(id, _)| id).collect();
        let all = disks.len();
        disks.sort_unstable();
        disks.dedup();
        assert_eq!(disks.len(), all, "{:?}", asked.names());
    }
    let d = server.finish(update).await;
    assert_eq!(d["status"], "ready", "{d}");
    let after = server.rest().await;
    assert_eq!(after.names(), ["db", "web"]);
    assert!(after.spec("web")["image"].as_str().unwrap().contains("/acme/web:2@sha256:"), "{}", after.spec("web"));

    // The same database with the same password, and an empty disk beside the one of before.
    assert_eq!(password_in(after.spec("web")), password_in(before.spec("web")));
    assert_eq!(disks_of(after.spec("db")), disks_of(before.spec("db")));
    let (old, new) = (disks_of(before.spec("web"))[0], disks_of(after.spec("web"))[0]);
    assert!(old.0 != new.0 && old.1 == new.1, "{old:?} {new:?}");
    // The job is no service of the app any more.
    let services = server.services(environment).await;
    let mut names: Vec<&str> = services.iter().map(|s| s["service_name"].as_str().unwrap()).collect();
    names.sort_unstable();
    assert_eq!(names, ["db", "web"]);

    // A disk that nothing uses stays until a person deletes it.
    let seen = server.seen_by(&owner.auth, project).await;
    let expected = [("data", json!(["db"]), true), ("files", json!([]), false), ("uploads", json!(["web"]), true)];
    assert_eq!(disks_seen(&seen), expected);
    let disk = |n: usize| format!("/v1/projects/{project}/app/volumes/{}", seen["volumes"][n]["id"].as_str().unwrap());
    let named = |name: &str| json!({ "confirm_name": name });
    let developer = app.add_member(&owner.auth, owner.workspace_id, "dev@example.com", "developer").await;
    app.delete_json(&disk(1), &developer.auth, named("files")).await.assert(StatusCode::FORBIDDEN, "forbidden");
    let r = app.delete_json(&disk(1), &owner.auth, named("file")).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "confirmation_mismatch");
    app.delete_json(&disk(0), &owner.auth, named("data")).await.assert(StatusCode::CONFLICT, "volume_in_use");
    app.delete_json(&disk(1), &owner.auth, named("files")).await.assert(StatusCode::NO_CONTENT, "");
    app.delete_json(&disk(1), &owner.auth, named("files")).await.assert(StatusCode::NOT_FOUND, "not_found");
    let seen = server.seen_by(&owner.auth, project).await;
    assert_eq!(disks_seen(&seen), [("data", json!(["db"]), true), ("uploads", json!(["web"]), true)]);
    let audit = app.get(&format!("/v1/workspaces/{}/audit", owner.workspace_id), &owner.auth).await;
    assert!(audit.text.contains("app.volume_deleted"), "{}", audit.text);
}

#[tokio::test]
async fn a_version_that_does_not_start_leaves_the_one_before() {
    let server = Server::start().await;
    let (project, environment, deployment) =
        server.install(json!({ "compose": server.file(NOTES), "name": "Notes" })).await;
    server.finish(deployment).await;
    let before = server.rest().await;

    let fails = json!({ "state": "failed", "healthy": null, "message": "exit 1: no such table" });
    server.goes.lock().unwrap().insert("web", fails);
    let update = server.update(project, json!({ "compose": server.file(&second_version()) })).await;
    let d = server.finish(update).await;
    assert_eq!((&d["status"], &d["status_message"]), (&json!("failed"), &json!("unhealthy")), "{d}");
    assert_eq!(d["status_detail"], "service `web`: exit 1: no such table");

    // The images of before are back, with the same disks and the same password.
    server.goes.lock().unwrap().clear();
    let after = server.rest().await;
    assert_eq!(after.names(), ["db", "web"]);
    for name in ["db", "web"] {
        let (old, new) = (before.spec(name), after.spec(name));
        assert_eq!(
            (&old["image"], &old["secret_env"], disks_of(old)),
            (&new["image"], &new["secret_env"], disks_of(new))
        );
    }
    let services = server.services(environment).await;
    assert!(services.iter().all(|s| matches!(s["status"].as_str().unwrap(), "running" | "stopped")), "{services:?}");

    // The next try begins with the file of the last one.
    let again = server.update(project, json!({})).await;
    let d = server.finish(again).await;
    assert_eq!(d["status"], "ready", "{d}");
    let after = server.rest().await;
    assert!(after.spec("web")["image"].as_str().unwrap().contains("/acme/web:2@sha256:"), "{}", after.spec("web"));
}

/// Many apps end and are started again until their database answers.
#[tokio::test]
async fn an_app_that_crashes_at_its_start_is_given_time() {
    let server = Server::start().await;
    let why = "exited with code 1 (5 failures in 10 minutes)";
    let crashes = json!({ "state": "failed", "healthy": null, "message": format!("crash_loop: {why}") });
    let crashing = async |deployment: Uuid| {
        for _ in 0..12 {
            server.settle().await;
            server.run().await;
            server.settle().await;
            // The server has nothing new to say from now on: the console has to look again by itself.
            let looks_after: Option<f64> = sqlx::query_scalar(
                "SELECT extract(epoch FROM a.due_at - s.phase_since)::float8 \
                 FROM deployment_services s JOIN instances i USING (deployment_id, service_id) \
                 JOIN compute_attention a ON a.environment_id = i.environment_id \
                 WHERE s.deployment_id = $1 AND s.phase = 'starting' AND i.state = 'failed'",
            )
            .bind(deployment)
            .fetch_optional(&server.app.owner_db)
            .await
            .unwrap();
            if let Some(seconds) = looks_after {
                let d = server.deployment(deployment).await;
                assert_eq!(d["status"], "releasing", "{d}");
                return assert!((239.0..241.0).contains(&seconds), "{seconds}");
            }
        }
        panic!("it never started: {}", server.deployment(deployment).await);
    };
    server.goes.lock().unwrap().insert("web", crashes.clone());
    let (project, _, install) = server.install(json!({ "compose": server.file(NOTES), "name": "Notes" })).await;
    crashing(install).await;
    server.goes.lock().unwrap().clear();
    let d = server.finish(install).await;
    assert_eq!(d["status"], "ready", "{d}");
    let before = server.rest().await;

    // Whatever has not come up after four minutes does not, and the one before is back.
    server.goes.lock().unwrap().insert("web", crashes);
    let update = server.update(project, json!({ "compose": server.file(&second_version()) })).await;
    crashing(update).await;
    for later in [
        "UPDATE deployment_services SET phase_since = phase_since - interval '241 seconds' WHERE phase = 'starting'",
        "UPDATE compute_attention SET due_at = now()",
    ] {
        sqlx::query(later).execute(&server.app.owner_db).await.unwrap();
    }
    server.settle().await;
    let d = server.deployment(update).await;
    assert_eq!((&d["status"], &d["status_message"]), (&json!("failed"), &json!("unhealthy")), "{d}");
    assert_eq!(d["status_detail"], format!("service `web`: {why}"));
    server.goes.lock().unwrap().clear();
    assert_eq!(server.rest().await.spec("web")["image"], before.spec("web")["image"]);
}

/// A page whose tables are made first, and beside it something that fills them, which nobody waits for.
const SEEDED: &str = "
services:
  web:
    image: REGISTRY/acme/web:1
    ports: ['8080:3000']
    depends_on: { tables: { condition: service_completed_successfully } }
  tables: { image: REGISTRY/acme/web:1, command: [migrate], restart: on-failure }
  seeds: { image: REGISTRY/acme/web:1, command: [seed] }
";

/// Docker starts neither of the two again after a good end, and the first has more than one try.
#[tokio::test]
async fn what_has_done_its_work_is_not_started_again() {
    let server = Server::start().await;
    let why = "exited with code 1 (5 failures in 10 minutes)";
    let message = format!("crash_loop: {why}; restarting in 60s");
    let fails = json!({ "state": "failed", "healthy": null, "message": message });
    let ends = json!({ "state": "stopped", "healthy": null, "app": { "exit_code": 0 } });
    let says = |name, how: &Value| server.goes.lock().unwrap().insert(name, how.clone());
    let failing = async || {
        for _ in 0..12 {
            server.settle().await;
            server.run().await;
            let failed = "SELECT EXISTS (SELECT 1 FROM instances WHERE state = 'failed')";
            if sqlx::query_scalar(failed).fetch_one(&server.app.owner_db).await.unwrap() {
                return;
            }
        }
        panic!("the job is never started");
    };
    let later = async |seconds: f64| {
        let ago = "UPDATE deployment_services SET phase_since = phase_since - make_interval(secs => $1)";
        sqlx::query(ago).bind(seconds).execute(&server.app.owner_db).await.unwrap();
        let due = "UPDATE compute_attention SET due_at = now()";
        sqlx::query(due).execute(&server.app.owner_db).await.unwrap();
        server.settle().await;
    };
    let seen = async |environment: Uuid, name: &str| {
        let services = server.services(environment).await;
        let s = services.into_iter().find(|s| s["service_name"] == name).unwrap();
        (s["status"].clone(), s["status_message"].clone(), s["ended"] == true, s["instances"].as_array().unwrap().len())
    };

    // Its database may take longer than anything that serves is given.
    says("tables", &fails);
    let file = json!({ "compose": server.file(SEEDED), "name": "Seeded" });
    let (project, environment, install) = server.install(file.clone()).await;
    failing().await;
    later(300.0).await;
    assert_eq!(server.deployment(install).await["status"], "releasing");
    says("tables", &ends);
    let d = server.finish(install).await;
    assert_eq!(d["status"], "ready", "{d}");
    let asked = server.rest().await;
    assert_eq!(asked.names(), ["seeds", "web"]);
    let how = |name: &str| asked.spec(name)["restart"].clone();
    assert_eq!((how("seeds"), how("web")), (json!("on_failure"), json!("always")));
    assert_eq!(seen(environment, "seeds").await, (json!("running"), Value::Null, false, 1));
    assert_eq!(seen(environment, "tables").await, (json!("stopped"), Value::Null, true, 0));

    // Nobody waits for the other. When it has ended, its container goes, and nobody is told of a fault.
    says("seeds", &ends);
    assert_eq!(server.rest().await.names(), ["web"]);
    let ended = (json!("stopped"), Value::Null, true, 0);
    assert_eq!(seen(environment, "seeds").await, ended);
    let services = server.services(environment).await;
    let id = &services.iter().find(|s| s["service_name"] == "seeds").unwrap()["service_id"];
    let path = format!("/v1/environments/{environment}/services/{}/commands", id.as_str().unwrap());
    let r = server.app.post(&path, &server.owner.auth, json!({ "command": ["ls"] })).await;
    r.assert(StatusCode::CONFLICT, "service_not_running");
    assert!(r.text.contains("has done its work"), "{}", r.text);

    // It works again when the app is started again. An end with another code is none.
    let again = "exited with code 2; restarting in 4s";
    says("seeds", &json!({ "state": "starting", "healthy": null, "message": again }));
    let restart = server.restart(environment, json!({})).await;
    for _ in 0..8 {
        server.settle().await;
        server.run().await;
    }
    assert_eq!(server.deployment(restart).await["status"], "releasing");
    says("seeds", &json!({ "restarts": 1 }));
    assert_eq!(server.finish(restart).await["status"], "ready");
    assert_eq!(server.rest().await.names(), ["seeds", "web"]);
    says("seeds", &ends);
    assert_eq!(server.rest().await.names(), ["web"]);
    assert_eq!(seen(environment, "seeds").await, ended);

    // What others wait for has as long as a release command.
    says("tables", &fails);
    let update = server.update(project, json!({ "compose": file["compose"] })).await;
    failing().await;
    let time = server.app.state.config.compute.release_command_timeout;
    later(time.as_secs_f64()).await;
    assert_eq!(server.deployment(update).await["status"], "releasing");
    later(121.0).await;
    let d = server.deployment(update).await;
    assert_eq!((&d["status"], &d["status_message"]), (&json!("failed"), &json!("unhealthy")), "{d}");
    let late = format!("service `tables` did not come to its end within {} s: {why}", time.as_secs());
    assert_eq!(d["status_detail"], late);
    assert_eq!(server.rest().await.names(), ["web"]);
    assert_eq!(seen(environment, "seeds").await, ended);
}

/// What the documents of an app have people run by hand in its service `web`.
const BY_HAND: &str = "bin/migrate up";

/// A file with that in its settings.
fn by_hand(file: &str) -> Value {
    json!({ "compose": file, "settings": { "release": { "web": BY_HAND } } })
}

/// The same for a project that is new.
fn new_by_hand(file: &str) -> Value {
    let mut wanted = by_hand(file);
    wanted["name"] = json!("Notes");
    wanted
}

/// The console and the server go on until a deployment has ended: how it is then, and what the server was asked to run
/// each time.
async fn on_its_way(server: &Server, deployment: Uuid) -> (Value, Vec<Containers>) {
    let mut all = Vec::new();
    for _ in 0..16 {
        server.settle().await;
        let d = server.deployment(deployment).await;
        if matches!(d["status"].as_str().unwrap(), "ready" | "failed") {
            return (d, all);
        }
        all.push(server.run().await);
    }
    panic!("deployment {deployment} never finished: {}", server.deployment(deployment).await);
}

/// What runs with which version, each time that it is something else: `web:1`.
fn in_turn(all: &[Containers]) -> Vec<Vec<String>> {
    let version = |i: &Value| {
        let (image, _) = i["spec"]["image"].as_str().unwrap().split_once('@').unwrap();
        image.rsplit_once(':').unwrap().1.to_owned()
    };
    let names = |one: &Containers| {
        let runs = one.0.iter().filter(|(_, i)| i["desired_state"] != "stopped");
        runs.map(|(name, i)| format!("{name}:{}", version(i))).collect::<Vec<_>>()
    };
    let mut turns: Vec<_> = all.iter().map(names).collect();
    turns.dedup();
    turns
}

/// Whether this runs in a turn.
fn is_in(turn: &[String], name: &str) -> bool {
    turn.iter().any(|one| one == name)
}

#[tokio::test]
async fn what_people_do_by_hand_runs_before_a_service_starts() {
    let server = Server::start().await;
    let (app, owner) = (&server.app, &server.owner);
    let next = server.file(&second_version());
    let file = next.replace("acme/web:2", "acme/web:1");

    // Whoever installs it sees it before anything is made.
    let path = format!("/v1/workspaces/{}/apps/check", owner.workspace_id);
    let r = app.post(&path, &owner.auth, by_hand(&file)).await;
    assert_eq!(r.body["release"], json!([{ "service": "web", "command": BY_HAND }]), "{}", r.text);
    assert_eq!(r.body["errors"], json!([]), "{}", r.text);

    let (project, environment, deployment) = server.install(new_by_hand(&file)).await;
    let (d, all) = on_its_way(&server, deployment).await;
    assert_eq!(d["status"], "ready", "{d}");
    assert_eq!(in_turn(&all), [vec!["db:17"], vec!["db:17", "web-release:1"], vec!["db:17", "web:1"]]);
    // It has what its service has, but it runs once, and nobody asks it for a page.
    let one = all.iter().find(|one| one.names().contains(&"web-release")).unwrap().spec("web-release");
    let web = all.last().unwrap().spec("web");
    assert_eq!((&one["command"], &one["restart"]), (&json!(["bin/migrate", "up"]), &json!("never")), "{one}");
    assert_eq!((&one["image"], &one["secret_env"], disks_of(one)), (&web["image"], &web["secret_env"], disks_of(web)));
    assert_eq!((&one["health"], &one["port"]), (&Value::Null, &Value::Null), "{one}");
    let before = server.rest().await;
    assert_eq!(before.names(), ["db", "web"]);
    let has_ended = async || {
        let services = server.services(environment).await;
        let job = services.iter().find(|s| s["service_name"] == "web-release").unwrap();
        assert_eq!((&job["status"], &job["ended"]), (&json!("stopped"), &json!(true)), "{job}");
    };
    has_ended().await;

    // It fails. The version before has gone on all the time.
    server.goes.lock().unwrap().insert("web-release", json!({ "app": { "exit_code": 3 } }));
    let (d, all) = on_its_way(&server, server.update(project, by_hand(&next)).await).await;
    assert_eq!((&d["status"], &d["status_message"]), (&json!("failed"), &json!("release_command_failed")), "{d}");
    assert_eq!(d["status_detail"], "service `web`: the release command ended with code 3");
    let turns = in_turn(&all);
    assert!(turns.iter().all(|turn| is_in(turn, "web:1") && !is_in(turn, "web:2")), "{turns:?}");
    assert!(is_in(turns.last().unwrap(), "web-release:2"), "{turns:?}");
    server.goes.lock().unwrap().clear();
    let after = server.rest().await;
    assert_eq!((after.names(), &after.spec("web")["image"]), (vec!["db", "web"], &before.spec("web")["image"]));

    // It goes well, and only then does the new version start.
    let (d, all) = on_its_way(&server, server.update(project, by_hand(&next)).await).await;
    assert_eq!(d["status"], "ready", "{d}");
    let turns = in_turn(&all);
    let job = turns.iter().position(|turn| is_in(turn, "web-release:2")).unwrap();
    assert!(turns[..=job].iter().all(|turn| is_in(turn, "web:1") && !is_in(turn, "web:2")), "{turns:?}");
    assert!(turns[job + 1..].iter().any(|turn| is_in(turn, "web:2")), "{turns:?}");
    server.rest().await;

    // A version that has been there already has nothing to do before it starts, and neither has a restart.
    for goes_back in [true, false] {
        let deployment = if goes_back {
            let r = app.post_empty(&format!("/v1/environments/{environment}/rollback"), &owner.auth).await;
            r.assert(StatusCode::CREATED, "");
            r.id_at("/id")
        } else {
            server.restart(environment, json!({})).await
        };
        let (d, all) = on_its_way(&server, deployment).await;
        assert_eq!(d["status"], "ready", "{d}");
        let turns = in_turn(&all);
        assert!(!turns.iter().flatten().any(|one| one.starts_with("web-release")), "{turns:?}");
        assert!(is_in(turns.last().unwrap(), "web:1"), "{turns:?}");
        has_ended().await;
        server.rest().await;
    }
}

/// Nobody can say when a store without a check is there: it is tried again, but not for ever.
#[tokio::test]
async fn what_people_do_by_hand_may_come_too_early() {
    let server = Server::start().await;
    let file = server.file(
        "
services:
  web: { image: 'REGISTRY/acme/web:1', ports: ['8080:3000'], depends_on: [store] }
  store: { image: 'REGISTRY/acme/store:8', volumes: ['data:/data'] }
volumes: { data: }
",
    );
    let why = "exited with code 3 (5 failures in 10 minutes)";
    let crashes = json!({ "state": "failed", "healthy": null, "message": format!("crash_loop: {why}") });
    let says = |how: Value| server.goes.lock().unwrap().insert("web-release", how);
    says(crashes);
    let (project, _, deployment) = server.install(new_by_hand(&file)).await;
    for _ in 0..8 {
        server.settle().await;
        server.run().await;
    }
    server.settle().await;
    assert_eq!(server.deployment(deployment).await["status"], "releasing");
    let asked = server.asked().await;
    assert_eq!(
        (asked.names(), &asked.spec("web-release")["restart"]),
        (vec!["store", "web-release"], &json!("on_failure"))
    );
    for later in [
        "UPDATE deployment_services SET phase_since = phase_since - interval '241 seconds' WHERE phase = 'starting'",
        "UPDATE compute_attention SET due_at = now()",
    ] {
        sqlx::query(later).execute(&server.app.owner_db).await.unwrap();
    }
    server.settle().await;
    let d = server.deployment(deployment).await;
    assert_eq!((&d["status"], &d["status_message"]), (&json!("failed"), &json!("release_command_failed")), "{d}");
    assert_eq!(d["status_detail"], format!("service `web`: the release command {why}"));

    says(json!({ "state": "stopped", "healthy": null, "app": { "exit_code": 0 } }));
    let (d, _) = on_its_way(&server, server.update(project, by_hand(&file)).await).await;
    assert_eq!(d["status"], "ready", "{d}");
    assert_eq!(server.rest().await.names(), ["store", "web"]);
}

/// Its tables are in a file, and both versions would write to that.
#[tokio::test]
async fn what_people_do_by_hand_waits_until_nobody_else_writes_to_its_tables() {
    let server = Server::start().await;
    let file = server.file(
        "
services:
  web: { image: 'REGISTRY/acme/web:1', ports: ['8080:3000'], volumes: ['data:/data'] }
  mail: { image: 'REGISTRY/acme/mail:1' }
volumes: { data: }
",
    );
    let (project, _, deployment) = server.install(new_by_hand(&file)).await;
    let (d, all) = on_its_way(&server, deployment).await;
    assert_eq!(d["status"], "ready", "{d}");
    assert_eq!(in_turn(&all), [["mail:1", "web-release:1"], ["mail:1", "web:1"]]);
    let before = server.rest().await;

    for code in [3, 0] {
        server.goes.lock().unwrap().insert("web-release", json!({ "app": { "exit_code": code } }));
        let update = by_hand(&file.replace("acme/web:1", "acme/web:2"));
        let (d, all) = on_its_way(&server, server.update(project, update).await).await;
        assert_eq!(d["status"], if code == 0 { "ready" } else { "failed" }, "{d}");
        // Not even while the one before is on its way to its end.
        let has = |one: &Containers, name: &str| one.names().contains(&name);
        assert!(all.iter().any(|one| has(one, "web-release")), "{:?}", in_turn(&all));
        assert!(!all.iter().any(|one| has(one, "web-release") && has(one, "web")), "{:?}", in_turn(&all));
        let after = server.rest().await;
        assert_eq!(after.names(), ["mail", "web"]);
        assert_eq!(disks_of(after.spec("web")), disks_of(before.spec("web")));
        let version = if code == 0 { "/acme/web:2@" } else { "/acme/web:1@" };
        assert!(after.spec("web")["image"].as_str().unwrap().contains(version), "{}", after.spec("web"));
    }
}

/// On a server that has no room for one more of this size.
#[tokio::test]
async fn what_people_do_by_hand_has_the_place_of_its_service() {
    let server = Server::start().await;
    let file = server.file(
        "
services:
  web: { image: 'REGISTRY/acme/web:1', ports: ['8080:3000'], mem_reservation: 6g }
  search: { image: 'REGISTRY/acme/search:1', mem_reservation: 6g }
",
    );
    let (project, _, deployment) = server.install(new_by_hand(&file)).await;
    let (d, all) = on_its_way(&server, deployment).await;
    assert_eq!(d["status"], "ready", "{d}");
    assert_eq!(in_turn(&all), [["search:1", "web-release:1"], ["search:1", "web:1"]]);
    server.rest().await;

    for code in [3, 0] {
        server.goes.lock().unwrap().insert("web-release", json!({ "app": { "exit_code": code } }));
        let update = by_hand(&file.replace("acme/web:1", "acme/web:2"));
        let (d, all) = on_its_way(&server, server.update(project, update).await).await;
        assert_eq!(d["status"], if code == 0 { "ready" } else { "failed" }, "{d}");
        let turns = in_turn(&all);
        assert!(turns.iter().any(|turn| is_in(turn, "web-release:2")), "{turns:?}");
        assert!(turns.iter().all(|turn| turn.len() <= 2), "{turns:?}");
        let after = server.rest().await;
        assert_eq!(after.names(), ["search", "web"]);
        let version = if code == 0 { "/acme/web:2@" } else { "/acme/web:1@" };
        assert!(after.spec("web")["image"].as_str().unwrap().contains(version), "{}", after.spec("web"));
    }
}

#[tokio::test]
async fn an_update_waits_for_its_images() {
    let server = Server::start().await;
    let (project, environment, deployment) =
        server.install(json!({ "compose": server.file(NOTES), "name": "Notes" })).await;
    server.finish(deployment).await;
    let ids = |asked: &Containers| asked.0.iter().map(|(_, i)| i["id"].to_string()).collect::<Vec<_>>();
    let before = ids(&server.rest().await);
    let services = server.services(environment).await;
    let page = services.iter().find(|s| s["service_name"] == "web").unwrap()["url"].as_str().unwrap();
    let page = url::Url::parse(page).unwrap();
    let leads_to = async || {
        let routes = server.router.snapshot().await;
        format!("{:?}", Routes::upstreams(routes.service_for(page.host_str().unwrap()).unwrap()))
    };
    let served = leads_to().await;
    let says = |said: Value| drop(server.images.lock().unwrap().insert("acme/web:2", said));

    // While the new page is on its way, and while the registry has not answered twice, nothing changes.
    says(Value::Null);
    let update = server.update(project, json!({ "compose": server.file(&second_version()) })).await;
    for said in [Value::Null, json!({ "state": "failed", "tries": 2, "message": "no answer" })] {
        says(said);
        for _ in 0..3 {
            server.settle().await;
            assert_eq!(ids(&server.run().await), before);
        }
        assert_eq!(server.deployment(update).await["status"], "releasing");
    }
    let ahead = server.node.desired(0, 0).await.body["prefetch"].clone();
    let ahead: Vec<_> = ahead.as_array().unwrap().iter().map(|p| (&p["image"], &p["awaited"])).collect();
    assert_eq!(ahead.len(), 2, "{ahead:?}");
    assert!(ahead[0].0.as_str().unwrap().contains("/acme/web:2@"), "what is not there yet comes first: {ahead:?}");
    assert!(ahead.iter().all(|(_, awaited)| **awaited == true), "{ahead:?}");

    // It cannot be fetched. The page has been there all the time, and nothing is left of the try.
    says(json!({ "state": "failed", "tries": 3, "message": "pull access denied for acme/web" }));
    let d = server.finish(update).await;
    assert_eq!((&d["status"], &d["status_message"]), (&json!("failed"), &json!("image_pull_failed")), "{d}");
    assert_eq!(d["status_detail"], "service `web`: pull access denied for acme/web");
    assert_eq!(ids(&server.rest().await), before);
    assert_eq!(leads_to().await, served);
    assert_eq!(server.node.desired(0, 0).await.body["prefetch"], Value::Null);

    // Nor does it when the server says nothing of the image for an hour.
    says(Value::Null);
    let update = server.update(project, json!({})).await;
    server.settle().await;
    server.run().await;
    for later in [
        "UPDATE awaited_images SET asked_at = asked_at - interval '1 hour'",
        "UPDATE compute_attention SET due_at = now()",
    ] {
        sqlx::query(later).execute(&server.app.owner_db).await.unwrap();
    }
    let d = server.finish(update).await;
    assert_eq!((&d["status"], &d["status_message"]), (&json!("failed"), &json!("image_pull_failed")), "{d}");
    assert_eq!(d["status_detail"], "service `web`: its server did not get the image within an hour");
    assert_eq!(ids(&server.rest().await), before);

    server.images.lock().unwrap().clear();
    let update = server.update(project, json!({})).await;
    let d = server.finish(update).await;
    assert_eq!(d["status"], "ready", "{d}");
    let after = server.rest().await;
    assert!(after.spec("web")["image"].as_str().unwrap().contains("/acme/web:2@sha256:"), "{}", after.spec("web"));
    // The same again needs no image that is not in use: it does not ask.
    says(Value::Null);
    let restart = server.restart(environment, json!({})).await;
    let d = server.finish(restart).await;
    assert_eq!(d["status"], "ready", "{d}");
}

/// Until its first container starts it can be taken back, and then nothing is left of it.
#[tokio::test]
async fn an_update_can_be_canceled_while_it_waits() {
    let server = Server::start().await;
    let (app, owner) = (&server.app, &server.owner.auth);
    let cancel = async |id: Uuid| app.post_empty(&format!("/v1/deployments/{id}/cancel"), owner).await;
    let (project, environment, first) = server.install(json!({ "compose": server.file(NOTES), "name": "Notes" })).await;
    // The first installation of an app waits for no image.
    server.settle().await;
    let d = server.deployment(first).await;
    assert_eq!((&d["status"], &d["awaited_images"]), (&json!("releasing"), &Value::Null), "{d}");
    cancel(first).await.assert(StatusCode::CONFLICT, "deployment_in_progress");
    server.finish(first).await;
    let sets = async |value: &str| {
        let aad = Aad::Variable { environment_id: environment, key: "OXARIUM_PASSWORD" };
        let sealed = app.state.keyring.seal(value.as_bytes(), aad).unwrap();
        repo::variables::upsert_managed(&app.owner_db, environment, "OXARIUM_PASSWORD", &sealed).await.unwrap();
    };
    sets("the first").await;
    let restart = server.restart(environment, json!({})).await;
    assert_eq!(server.finish(restart).await["status"], "ready");
    let ids = |asked: &Containers| asked.0.iter().map(|(_, i)| i["id"].to_string()).collect::<Vec<_>>();
    let before = ids(&server.rest().await);

    // The new page never comes, and nothing has happened to the old one.
    server.images.lock().unwrap().insert("acme/web:2", Value::Null);
    let second = json!({ "compose": server.file(&second_version()) });
    let update = server.update(project, second.clone()).await;
    server.settle().await;
    assert_eq!(ids(&server.run().await), before);
    server.settle().await;
    let waits = json!({ "held": 1, "needed": 2 });
    assert_eq!(server.deployment(update).await["awaited_images"], waits);
    let listed = app.get(&format!("/v1/environments/{environment}/deployments"), owner).await;
    let listed: Vec<_> =
        listed.body["data"].as_array().unwrap().iter().map(|d| (&d["status"], &d["awaited_images"])).collect();
    let ready = (&json!("ready"), &Value::Null);
    assert_eq!(listed, [(&json!("releasing"), &waits), ready, ready]);
    let r = cancel(update).await;
    r.assert(StatusCode::OK, "");
    assert_eq!((&r.body["status"], &r.body["awaited_images"]), (&json!("canceled"), &Value::Null), "{}", r.text);
    assert_eq!(server.node.desired(0, 0).await.body["prefetch"], Value::Null);
    assert_eq!(ids(&server.rest().await), before);
    cancel(update).await.assert(StatusCode::CONFLICT, "conflict");

    // What serves starts again when its password was changed while the next one waited.
    let update = server.update(project, second.clone()).await;
    server.settle().await;
    assert_eq!(server.deployment(update).await["awaited_images"], waits, "it begins anew");
    sets("the second").await;
    cancel(update).await.assert(StatusCode::OK, "");
    let latest = app.get(&format!("/v1/environments/{environment}/deployments?limit=1"), owner).await;
    assert_eq!(latest.body["data"][0]["source"]["kind"], "restart", "{}", latest.text);
    assert_eq!(latest.body["data"][0]["created_by"]["type"], "system");
    assert_eq!(server.finish(latest.id_at("/data/0/id")).await["status"], "ready");

    // The page has come and the first container starts: from then on nobody takes it back.
    let update = server.update(project, second).await;
    server.settle().await;
    server.images.lock().unwrap().clear();
    server.run().await;
    server.settle().await;
    let d = server.deployment(update).await;
    assert_eq!((&d["status"], &d["awaited_images"]), (&json!("releasing"), &Value::Null), "{d}");
    cancel(update).await.assert(StatusCode::CONFLICT, "deployment_in_progress");
    let d = server.finish(update).await;
    assert_eq!(d["status"], "ready", "{d}");
}

#[tokio::test]
async fn a_registry_that_takes_no_more_costs_nobody_their_turns() {
    let server = Server::start().await;
    let one = |n: usize| format!("  s{n}:\n    image: REGISTRY/acme/s{n}:1\n    mem_limit: 32m\n");
    let file = server.file(&format!("services:\n{}", (1..=30).map(one).collect::<String>()));
    server.registry.on(|_| Answer::empty(429));
    // A person may have 90 looked up at once.
    let path = format!("/v1/workspaces/{}/apps/check", server.owner.workspace_id);
    for _ in 0..4 {
        let r = server.app.post(&path, &server.owner.auth, json!({ "compose": file })).await;
        r.assert(StatusCode::OK, "");
        let said = r.body["errors"].as_array().unwrap();
        let too_many = |e: &&Value| e["message"].as_str().unwrap().contains("takes no more requests");
        assert_eq!(said.iter().filter(too_many).count(), 30, "{}", r.text);
    }
}

#[tokio::test]
async fn an_update_of_many_images_gets_them_all() {
    let server = Server::start().await;
    let file = |version: usize| {
        let one = |n: usize| format!("  s{n}:\n    image: REGISTRY/acme/s{n}:{version}\n    mem_limit: 32m\n");
        server.file(&format!("services:\n{}", (1..=15).map(one).collect::<String>()))
    };
    let (project, _, deployment) = server.install(json!({ "compose": file(1), "name": "Many" })).await;
    let d = server.finish(deployment).await;
    assert_eq!(d["status"], "ready", "{d}");
    server.rest().await;
    // More than one list has place for.
    let update = server.update(project, json!({ "compose": file(2) })).await;
    server.settle().await;
    let ahead = server.node.desired(0, 0).await.body["prefetch"].clone();
    assert_eq!(ahead.as_array().map(Vec::len), Some(12), "{ahead}");
    let d = server.finish(update).await;
    assert_eq!(d["status"], "ready", "{d}");
    let after = server.rest().await;
    assert_eq!(after.0.len(), 15);
    assert!(after.0.iter().all(|(_, i)| i["spec"]["image"].as_str().unwrap().contains(":2@")), "{:?}", after.names());
}

/// The app of the first file, as the catalogue has it.
fn notes(server: &Server, revision: &str, file: &str) -> Value {
    let settings = json!({
        "name": "Notes", "description": "Notes for everybody", "category": "documents", "tags": ["notes"],
        "website": "https://notes.example.com", "source": "https://github.com/example/notes", "memory": 200,
        "web": [{ "service": "web", "port": 3000, "path": "/start" }],
        "values": {
            "DB_PASSWORD": { "generate": "password" },
            "PUBLIC_URL": { "value": "${url}" },
            "ADMIN_EMAIL": { "ask": "Your email address", "type": "email" },
        },
        "translations": { "id": { "ask": { "ADMIN_EMAIL": "Alamat email Anda" } } },
    });
    server.entry("notes", revision, file, settings)
}

#[tokio::test]
async fn an_app_of_the_catalogue_follows_it() {
    let server = Server::start().await;
    let (app, owner) = (&server.app, &server.owner);
    let asks = |file: String| file.replace("      PUBLIC_URL:", "      ADMIN: ${ADMIN_EMAIL}\n      PUBLIC_URL:");
    server.offers(&[notes(&server, "000000000001", &asks(server.file(NOTES)))]).await;

    // What it asks has to be answered. Its password is made, and its address is its own.
    let path = format!("/v1/workspaces/{}/apps", owner.workspace_id);
    let r = app.post(&path, &owner.auth, json!({ "slug": "notes", "name": "Ours" })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    assert_eq!(r.body["errors"], json!([{ "field": "values.ADMIN_EMAIL", "code": "required" }]));
    let answers = json!({ "ADMIN_EMAIL": "me@example.com" });
    let r = app.post(&path, &owner.auth, json!({ "slug": "notes", "name": "Ours", "values": answers })).await;
    r.assert(StatusCode::CREATED, "");
    let (project, deployment) = (r.id_at("/project/id"), r.id_at("/deployment_id"));
    let shown = &r.body["project"]["app"];
    assert_eq!((&shown["slug"], &shown["name"]), (&json!("notes"), &json!("Notes")));
    assert!(shown["logo_url"].as_str().unwrap().starts_with("/v1/apps/notes/logo?v="), "{shown}");
    let d = server.finish(deployment).await;
    assert_eq!(d["status"], "ready", "{d}");
    let before = server.rest().await;
    let seen = server.seen_by(&owner.auth, project).await;
    let own = &before.spec("web")["secret_env"];
    assert_eq!(seen["web"][0]["url"], format!("{}/start", own["PUBLIC_URL"].as_str().unwrap()), "{seen}");
    assert_eq!(own["ADMIN"], "me@example.com");
    assert_eq!((&seen["slug"], &seen["revision"]), (&json!("notes"), &json!("000000000001")));
    assert_eq!((&seen["update"], &seen["variables"]), (&Value::Null, &json!([])));
    assert_eq!(seen["translations"]["id"]["ask"]["ADMIN_EMAIL"], "Alamat email Anda");

    // It is updated from the catalogue and from nowhere else.
    server.offers(&[notes(&server, "000000000002", &asks(server.file(&second_version())))]).await;
    let seen = server.seen_by(&owner.auth, project).await;
    assert_eq!(seen["update"], json!({ "revision": "000000000002", "updated_at": "2026-12-20T08:00:00Z" }));
    let update = format!("/v1/projects/{project}/app/update");
    let r = app.post(&update, &owner.auth, json!({ "compose": server.file(NOTES) })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    assert_eq!(r.body["errors"], json!([{ "field": "compose", "code": "not_allowed" }]));
    let environment = d["environment_id"].as_str().unwrap();
    let file = json!({ "source": { "type": "compose", "compose": server.file(NOTES) } });
    let r = app.post(&format!("/v1/environments/{environment}/deployments"), &owner.auth, file).await;
    r.assert(StatusCode::CONFLICT, "conflict");

    // What was answered once is not asked again, and nobody is told of a revision that is on its way.
    let deployment = server.update(project, json!({})).await;
    let seen = server.seen_by(&owner.auth, project).await;
    assert_eq!((&seen["revision"], &seen["update"]), (&json!("000000000001"), &Value::Null));
    let d = server.finish(deployment).await;
    assert_eq!(d["status"], "ready", "{d}");
    let after = server.rest().await;
    let seen = server.seen_by(&owner.auth, project).await;
    assert_eq!((&seen["revision"], &seen["update"]), (&json!("000000000002"), &Value::Null));
    let web = after.spec("web");
    assert_eq!(web["image"], format!("{}/acme/web:2@{}", server.registry.host, digest(&image("acme/web").0)));
    assert_eq!(web["secret_env"], before.spec("web")["secret_env"], "the same values");
}

#[tokio::test]
async fn what_a_token_installs_waits_for_a_person() {
    let server = Server::start().await;
    let (app, owner) = (&server.app, &server.owner);
    let scopes = ["projects:read", "projects:write", "deployments:read", "deployments:write", "variables:write"];
    let (_, token) = app.create_token(&owner.auth, owner.workspace_id, &scopes, None).await;
    let path = format!("/v1/workspaces/{}/apps", owner.workspace_id);
    let values = json!({ "DB_PASSWORD": "chosen-by-the-token" });
    let r = app.post(&path, &token, json!({ "compose": server.file(NOTES), "name": "Notes", "values": values })).await;
    r.assert(StatusCode::CREATED, "");
    let (project, deployment) = (r.id_at("/project/id"), r.id_at("/deployment_id"));
    let d = server.finish(deployment).await;
    assert_eq!(d["status"], "awaiting_approval", "{d}");
    let environment = d["environment_id"].as_str().unwrap();
    let names = async || {
        let r = app.get(&format!("/v1/environments/{environment}/variables"), &owner.auth).await;
        r.body["data"].as_array().unwrap().iter().map(|v| v["key"].as_str().unwrap().to_owned()).collect::<Vec<_>>()
    };
    assert!(names().await.is_empty() && server.asked().await.names().is_empty(), "nothing is made before");

    let approve = format!("/v1/approvals/{}/approve", d["approval_id"].as_str().unwrap());
    app.post_empty(&approve, &owner.auth).await.assert(StatusCode::OK, "");
    let d = server.finish(deployment).await;
    assert_eq!(d["status"], "ready", "{d}");
    assert_eq!(names().await, ["DB_PASSWORD"]);
    assert_eq!(password_in(server.rest().await.spec("web")), "chosen-by-the-token");

    // From now on it is a variable of production, which a token neither changes on this way nor reads.
    let update = format!("/v1/projects/{project}/app/update");
    let r = app.post(&update, &token, json!({ "values": values })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    assert_eq!(r.body["errors"], json!([{ "field": "values.DB_PASSWORD", "code": "not_allowed" }]));
    let peeks = server.file(NOTES).replace("acme/web:1", "acme/web:${DB_PASSWORD}");
    let check = json!({ "compose": peeks, "project_id": project });
    let r = app.post(&format!("{path}/check"), &token, check.clone()).await;
    r.assert(StatusCode::OK, "");
    let error = &r.body["errors"][0];
    assert_eq!((&error["code"], &error["key"]), (&json!("not_allowed"), &json!("values.DB_PASSWORD")), "{}", r.text);
    assert!(!r.text.contains("chosen-by-the-token"), "{}", r.text);
    let r = app.post(&update, &token, json!({ "compose": peeks })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "compose_not_supported");
    assert!(!r.text.contains("chosen-by-the-token"), "{}", r.text);
    // A person can: they could read it in the container as well.
    let r = app.post(&format!("{path}/check"), &owner.auth, check).await;
    r.assert(StatusCode::OK, "");
    assert_eq!((&r.body["errors"], &r.body["questions"]), (&json!([]), &json!([])), "{}", r.text);
}

#[tokio::test]
async fn a_file_is_deployed_into_a_project() {
    let server = Server::start().await;
    let (app, owner) = (&server.app, &server.owner);
    let (project, environment) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
    let staging = app.create_environment(&owner.auth, project, "staging").await;
    let deployments = |environment: Uuid| format!("/v1/environments/{environment}/deployments");
    let source =
        json!({ "type": "compose", "compose": server.file(NOTES), "values": { "PUBLIC_URL": "https://a.test" } });
    let r = app.post(&deployments(staging), &owner.auth, json!({ "source": source })).await;
    r.assert(StatusCode::CREATED, "");
    let first = r.id_at("/id");
    assert_eq!(r.body["source"]["type"], "compose", "{}", r.text);
    assert_eq!(server.finish(first).await["status"], "ready");
    let tried = server.rest().await;
    let seen = server.seen_by(&owner.auth, project).await;
    assert_eq!((&seen["name"], &seen["slug"], &seen["volumes"]), (&json!("Shop"), &Value::Null, &json!([])));

    // Its services stand in the file, and nowhere else.
    let image = format!("{}@{}", server.file("REGISTRY/acme/web"), digest("another one"));
    let source = json!({ "type": "images", "images": { "web": image } });
    let r = app.post(&deployments(staging), &owner.auth, json!({ "source": source })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    assert_eq!(r.body["errors"], json!([{ "field": "source.images.web", "code": "not_allowed" }]));

    // What went well there goes to production, which has disks and passwords of its own.
    let promote = format!("/v1/deployments/{first}/promote");
    let r = app.post(&promote, &owner.auth, json!({ "environment_id": environment })).await;
    r.assert(StatusCode::CREATED, "");
    let d = server.finish(r.id_at("/id")).await;
    assert_eq!(d["status"], "ready", "{d}");
    let all = server.rest().await;
    assert_eq!(all.names(), ["db", "db", "web", "web"]);
    let of = |name: &str| -> Vec<&Value> { all.0.iter().filter(|(n, _)| n == name).map(|(_, i)| &i["spec"]).collect() };
    let (webs, dbs) = (of("web"), of("db"));
    assert_ne!(password_in(webs[0]), password_in(webs[1]));
    assert_eq!(webs[0]["image"], webs[1]["image"]);
    assert!(disks_of(dbs[0]) != disks_of(dbs[1]) && dbs.iter().any(|db| disks_of(db) == disks_of(tried.spec("db"))));
    assert_ne!(webs[0]["stack"]["id"], webs[1]["stack"]["id"], "they do not know each other");
    let urls: Vec<&Value> = webs.iter().map(|web| &web["secret_env"]["PUBLIC_URL"]).collect();
    assert!(urls.contains(&&json!("https://a.test")) && urls.contains(&&json!("http://localhost")), "{urls:?}");
}

#[tokio::test]
async fn a_restart_takes_the_variables_of_now() {
    let server = Server::start().await;
    let owner = &server.owner;
    let file = server.file(NOTES).replace("${PUBLIC_URL:-http://localhost}", "${WELCOME:?what it says first}");
    let values = json!({ "WELCOME": "Hello" });
    let (project, environment, deployment) =
        server.install(json!({ "compose": file, "name": "Notes", "values": values })).await;
    assert_eq!(server.finish(deployment).await["status"], "ready");
    let before = server.rest().await;
    let stale = async || {
        let services = server.services(environment).await;
        services.iter().find(|s| s["service_name"] == "web").unwrap()["config_stale"] == true
    };
    assert!(!stale().await);

    server.sets(environment, "WELCOME", Some("Good evening")).await;
    assert!(stale().await, "the page says that it waits for a restart");
    let d = server.finish(server.restart(environment, json!({})).await).await;
    assert_eq!(d["status"], "ready", "{d}");
    let after = server.rest().await;
    assert_eq!(after.names(), ["db", "web"]);
    let (old, new) = (before.spec("web"), after.spec("web"));
    assert_eq!(new["secret_env"]["PUBLIC_URL"], "Good evening");
    assert_eq!((&new["image"], disks_of(new), password_in(new)), (&old["image"], disks_of(old), password_in(old)));
    assert!(!stale().await);

    // One service alone, and the others are left as they are.
    let ids = |all: &Containers| all.0.iter().map(|(_, i)| i["id"].clone()).collect::<Vec<_>>();
    let web = server.services(environment).await.into_iter().find(|s| s["service_name"] == "web").unwrap();
    let only = json!({ "service_ids": [web["service_id"]] });
    let d = server.finish(server.restart(environment, only).await).await;
    assert_eq!(d["status"], "ready", "{d}");
    let again = server.rest().await;
    let (had, has) = (ids(&after), ids(&again));
    assert!(had[0] == has[0] && had[1] != has[1], "{had:?} {has:?}");

    // Without what the file needs nothing is touched, and everybody hears why.
    server.sets(environment, "WELCOME", None).await;
    let seen = server.seen_by(&owner.auth, project).await;
    let note = &seen["notes"][0];
    assert_eq!((&note["code"], &note["key"]), (&json!("needs_answer"), &json!("values.WELCOME")), "{seen}");
    let d = server.finish(server.restart(environment, json!({})).await).await;
    assert_eq!((&d["status"], &d["status_message"]), (&json!("failed"), &json!("config_invalid")), "{d}");
    assert!(d["status_detail"].as_str().unwrap().contains("WELCOME"), "{d}");
    assert_eq!(ids(&server.rest().await), has);
    let update = format!("/v1/projects/{project}/app/update");
    let r = server.app.post(&update, &owner.auth, json!({})).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    assert_eq!(r.body["errors"], json!([{ "field": "values.WELCOME", "code": "required" }]));
}

/// The start corrects `OXARIUM_AUTH_ISSUER` of the environments from before 0.2.0. An app is behind by that only when
/// its file names the variable: nobody restarts the others for nothing. A service beside the file is told all of them.
#[tokio::test]
async fn an_app_is_behind_by_the_new_issuer_when_it_names_it() {
    const KEY: &str = "OXARIUM_AUTH_ISSUER";
    let server = Server::start().await;
    let app = &server.app;
    let stale = async |environment: Uuid, service: &str| {
        let services = server.services(environment).await;
        services.iter().find(|s| s["service_name"] == service).unwrap()["config_stale"] == true
    };
    let installed = async |name: &str, file: String| {
        let (project, environment, deployment) = server.install(json!({ "compose": file, "name": name })).await;
        assert_eq!(server.finish(deployment).await["status"], "ready");
        let aad = Aad::Variable { environment_id: environment, key: KEY };
        let sealed = app.state.keyring.seal(b"https://kopi.auth.example.test", aad).unwrap();
        repo::variables::upsert_managed(&app.owner_db, environment, KEY, &sealed).await.unwrap();
        assert_eq!(server.finish(server.restart(environment, json!({})).await).await["status"], "ready");
        assert!(!stale(environment, "web").await, "{name}");
        (project, environment)
    };
    let (_, notes) = installed("Notes", server.file(NOTES)).await;
    let file = server.file(NOTES).replace("${PUBLIC_URL:-http://localhost}", "${OXARIUM_AUTH_ISSUER:-none}");
    let (_, reader) = installed("Reader", file).await;
    let (project, mixed) = installed("Mixed", server.file(NOTES)).await;
    let jobs = json!({ "name": "jobs", "kind": "worker" });
    app.post(&format!("/v1/projects/{project}/services"), &server.owner.auth, jobs).await.ok();
    let image = format!("{}@{}", server.file("REGISTRY/acme/jobs"), digest("jobs"));
    let source = json!({ "type": "images", "images": { "jobs": image } });
    let path = format!("/v1/environments/{mixed}/deployments");
    let r = app.post(&path, &server.owner.auth, json!({ "source": source })).await;
    r.assert(StatusCode::CREATED, "");
    assert_eq!(server.finish(r.id_at("/id")).await["status"], "ready");
    assert_eq!(server.finish(server.restart(mixed, json!({})).await).await["status"], "ready");
    assert!(!stale(mixed, "jobs").await);

    assert_eq!(correct_issuers(&app.state).await.unwrap(), 3);
    assert!(!stale(notes, "web").await, "it is not told of it");
    assert!(stale(reader, "web").await);
    assert!(stale(mixed, "jobs").await);
    let told = async || -> Vec<String> {
        let all = server.rest().await.0;
        all.iter().filter_map(|(_, i)| Some(i["spec"]["secret_env"]["PUBLIC_URL"].as_str()?.to_owned())).collect()
    };
    let is_new = |address: &String| address.ends_with(".apps.example.test/auth/v1");
    assert!(!told().await.iter().any(is_new), "it goes on as it was");
    assert_eq!(server.finish(server.restart(reader, json!({})).await).await["status"], "ready");
    let now = told().await;
    assert!(now.iter().any(is_new), "{now:?}");
    assert!(!stale(reader, "web").await);
}

/// Whether what runs in an environment is behind its variables.
async fn is_behind(server: &Server, environment: Uuid) -> bool {
    let services = server.services(environment).await;
    let runs = services.iter().find(|s| ["web", "jobs"].iter().any(|name| s["service_name"] == *name));
    runs.unwrap()["config_stale"] == true
}

/// Three projects that run: an app whose file names none of the platform's variables, one whose file names `key`, and
/// one of somebody's own.
async fn three_that_run(server: &Server, key: &str) -> [Uuid; 3] {
    let (app, owner) = (&server.app, &server.owner);
    let installed = async |name: &str, file: String| {
        let (_, environment, deployment) = server.install(json!({ "compose": file, "name": name })).await;
        assert_eq!(server.finish(deployment).await["status"], "ready", "{name}");
        environment
    };
    let notes = installed("Notes", server.file(NOTES)).await;
    let names_it = format!("${{{key}:-none}}");
    let reader = installed("Reader", server.file(NOTES).replace("${PUBLIC_URL:-http://localhost}", &names_it)).await;
    let (project, shop) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
    let jobs = json!({ "name": "jobs", "kind": "worker" });
    app.post(&format!("/v1/projects/{project}/services"), &owner.auth, jobs).await.ok();
    let image = format!("{}@{}", server.file("REGISTRY/acme/jobs"), digest("jobs"));
    let source = json!({ "type": "images", "images": { "jobs": image } });
    let r = app.post(&format!("/v1/environments/{shop}/deployments"), &owner.auth, json!({ "source": source })).await;
    r.assert(StatusCode::CREATED, "");
    assert_eq!(server.finish(r.id_at("/id")).await["status"], "ready");
    for environment in [notes, reader, shop] {
        assert!(!is_behind(server, environment).await);
    }
    [notes, reader, shop]
}

/// A workspace that turns sign-in on gives every environment its variables, and the address of the database that it
/// makes. A project's own code may wait for them and is behind until it starts again, an app only when its file names
/// one of them.
#[tokio::test]
async fn an_app_is_behind_by_the_sign_in_when_it_reads_of_it() {
    let sign_in = [
        ("AUTH_DOMAIN", "auth.example.test"),
        ("MAIL_SMTP_URL", "smtp://mail.example.test:1025?tls=none"),
        ("MAIL_FROM", "Oxarium <login@example.test>"),
    ];
    let server = Server::with(&[&DATABASES[..], &sign_in[..]].concat()).await;
    let (app, owner) = (&server.app, &server.owner);
    let [notes, reader, shop] = three_that_run(&server, "OXARIUM_API_URL").await;

    let path = format!("/v1/workspaces/{}/auth", owner.workspace_id);
    // Whoever saves the settings again changes nothing here.
    for _ in 0..2 {
        app.put(&path, &owner.auth, json!({ "enabled": true, "slug": "kopi" })).await.assert(StatusCode::OK, "");
        assert!(!is_behind(&server, notes).await, "it is told none of them");
        assert!(is_behind(&server, reader).await);
        assert!(is_behind(&server, shop).await);
    }
    for environment in [notes, reader, shop] {
        let r = app.get(&format!("/v1/environments/{environment}/variables"), &owner.auth).await;
        let all: Vec<&str> = r.body["data"].as_array().unwrap().iter().filter_map(|v| v["key"].as_str()).collect();
        assert_eq!(all.iter().filter(|key| key.starts_with("OXARIUM_")).count(), 6, "{all:?}");
        assert!(all.contains(&"WORKSPACE_DATABASE_URL"), "{all:?}");
    }
    // The next change of a variable counts as ever.
    server.sets(notes, "PUBLIC_URL", Some("https://notes.example.test")).await;
    assert!(is_behind(&server, notes).await);
}

/// The same when somebody creates the workspace's database.
#[tokio::test]
async fn an_app_is_behind_by_the_workspaces_database_when_it_reads_of_it() {
    let server = Server::with_databases().await;
    let [notes, reader, shop] = three_that_run(&server, "WORKSPACE_DATABASE_URL").await;
    let path = format!("/v1/workspaces/{}/database", server.owner.workspace_id);
    server.app.post_empty(&path, &server.owner.auth).await.assert(StatusCode::CREATED, "");
    assert!(!is_behind(&server, notes).await, "it is not told of it");
    assert!(is_behind(&server, reader).await);
    assert!(is_behind(&server, shop).await);
}

#[tokio::test]
async fn what_was_before_comes_back() {
    let server = Server::start().await;
    let (app, owner) = (&server.app, &server.owner);
    let (project, environment, deployment) =
        server.install(json!({ "compose": server.file(NOTES), "name": "Notes" })).await;
    assert_eq!(server.finish(deployment).await["status"], "ready");
    let before = server.rest().await;
    let same = |other: &Containers| {
        assert_eq!(other.names(), ["db", "web"]);
        for name in ["db", "web"] {
            let (old, new) = (before.spec(name), other.spec(name));
            let of = |spec: &Value| (spec["image"].clone(), spec["secret_env"].clone(), disks_of(spec).len());
            assert_eq!((of(old), disks_of(old)), (of(new), disks_of(new)), "{name}");
        }
    };

    // A version whose job fails gets no further.
    let broken = server.file(NOTES).replace("acme/web:1", "acme/web:3");
    server.goes.lock().unwrap().insert("setup", json!({ "app": { "exit_code": 3 } }));
    let d = server.finish(server.update(project, json!({ "compose": broken })).await).await;
    assert_eq!((&d["status"], &d["status_message"]), (&json!("failed"), &json!("unhealthy")), "{d}");
    assert_eq!(d["status_detail"], "service `setup`: it ended with code 3");
    server.goes.lock().unwrap().clear();
    same(&server.rest().await);

    // Another one goes well, and the one before it can still be had back: its file, its job and its disks.
    let d = server.finish(server.update(project, json!({ "compose": server.file(&second_version()) })).await).await;
    assert_eq!(d["status"], "ready", "{d}");
    let r = app.post_empty(&format!("/v1/environments/{environment}/rollback"), &owner.auth).await;
    r.assert(StatusCode::CREATED, "");
    let d = server.finish(r.id_at("/id")).await;
    assert_eq!(d["status"], "ready", "{d}");
    same(&server.rest().await);
}

/// People paste passwords into a compose file.
#[tokio::test]
async fn a_file_goes_when_nothing_is_made_from_it_any_more() {
    let server = Server::with(&[("IMAGE_RETENTION", "1")]).await;
    let (app, owner) = (&server.app, &server.owner);
    let files = async || -> Vec<Uuid> {
        sqlx::query_scalar("SELECT id FROM app_sources ORDER BY id").fetch_all(&app.owner_db).await.unwrap()
    };
    let a_day_later = async || {
        let older = "UPDATE app_sources SET created_at = created_at - interval '25 hours'";
        sqlx::query(older).execute(&app.owner_db).await.unwrap();
        oxarium_backend::compute::retention::run(&app.state).await.unwrap();
    };
    let (project, environment, deployment) =
        server.install(json!({ "compose": server.file(NOTES), "name": "Notes" })).await;
    assert_eq!(server.finish(deployment).await["status"], "ready");

    // One serves, and the next change begins with the other, although it has failed.
    let fails = json!({ "state": "failed", "healthy": null, "message": "exit 1" });
    server.goes.lock().unwrap().insert("web", fails);
    let update = server.update(project, json!({ "compose": server.file(&second_version()) })).await;
    assert_eq!(server.finish(update).await["status"], "failed");
    server.goes.lock().unwrap().clear();
    server.rest().await;
    a_day_later().await;
    let both = files().await;
    assert_eq!(both.len(), 2);

    // That one goes well now. Of as many versions as this console keeps the first is none any more.
    assert_eq!(server.finish(server.update(project, json!({})).await).await["status"], "ready");
    server.rest().await;
    oxarium_backend::compute::retention::run(&app.state).await.unwrap();
    let last = files().await.pop().unwrap();
    assert!(!both.contains(&last), "this change has a file of its own");
    a_day_later().await;
    assert_eq!(files().await, [last]);
    let r = app.post_empty(&format!("/v1/environments/{environment}/rollback"), &owner.auth).await;
    r.assert(StatusCode::CONFLICT, "no_rollback_target");

    // Whatever comes next has what it needs, and the versions of before are still listed.
    assert_eq!(server.finish(server.restart(environment, json!({})).await).await["status"], "ready");
    server.rest().await;
    a_day_later().await;
    assert_eq!(files().await, [last]);
    assert_eq!(server.finish(server.update(project, json!({})).await).await["status"], "ready");
    let after = server.rest().await;
    assert!(after.spec("web")["image"].as_str().unwrap().contains("/acme/web:2@sha256:"), "{}", after.spec("web"));
    let all = app.get(&format!("/v1/environments/{environment}/deployments"), &owner.auth).await;
    all.assert(StatusCode::OK, "");
    assert_eq!(all.body["data"].as_array().unwrap().len(), 5, "{}", all.text);
    assert_eq!(server.deployment(deployment).await["status"], "ready");
}

#[tokio::test]
async fn a_server_that_is_too_old_is_said_before() {
    let mut server = Server::start().await;
    server.node.version = "0.5.9-sim".to_owned();
    server.run().await;
    let (app, owner) = (&server.app, &server.owner);
    let path = format!("/v1/workspaces/{}/apps", owner.workspace_id);
    let file = server.file(NOTES);
    let install = json!({ "compose": file, "name": "Notes" });
    for (path, body) in [(format!("{path}/check"), json!({ "compose": file })), (path, install)] {
        app.post(&path, &owner.auth, body).await.assert(StatusCode::CONFLICT, "compute_not_ready");
    }
    let projects = app.get(&format!("/v1/workspaces/{}/projects", owner.workspace_id), &owner.auth).await;
    assert_eq!(projects.body["data"], json!([]), "nothing is made");
}

/// The status messages of an environment's services, by their names.
async fn messages(server: &Server, environment: Uuid) -> Vec<(String, Value)> {
    let services = server.services(environment).await.into_iter();
    let mut all: Vec<_> =
        services.map(|s| (s["service_name"].as_str().unwrap().to_owned(), s["status_message"].clone())).collect();
    all.sort_by(|a, b| a.0.cmp(&b.0));
    all
}

#[tokio::test]
async fn an_app_without_its_disks_waits_for_somebody() {
    let mut server = Server::start().await;
    let (project, environment, deployment) =
        server.install(json!({ "compose": server.file(NOTES), "name": "Notes" })).await;
    assert_eq!(server.finish(deployment).await["status"], "ready");
    let before = server.rest().await;

    // Its disks were on the server that is gone. By itself it would be a new app that belongs to whoever comes first.
    let done = server.restored(server.app.state.config.clone()).await;
    assert_eq!((done.nodes.len(), done.disk_lost), (1, 1), "{done:?}");
    assert!(server.rest().await.names().is_empty());
    assert_eq!(messages(&server, environment).await, lost(true));

    // Nor does it because of a restart or an update that means something else.
    let restart = format!("/v1/environments/{environment}/restart");
    for path in [&restart, &format!("/v1/projects/{project}/app/update")] {
        let r = server.app.post(path, &server.owner.auth, json!({})).await;
        r.assert(StatusCode::CONFLICT, "disks_lost");
    }

    // Somebody says that it begins anew, with the passwords that it had.
    let d = server.finish(server.update(project, json!({ "empty_disks": true })).await).await;
    assert_eq!(d["status"], "ready", "{d}");
    let after = server.rest().await;
    assert_eq!(after.names(), ["db", "web"]);
    assert_eq!(password_in(after.spec("web")), password_in(before.spec("web")));
    assert_eq!(messages(&server, environment).await, lost(false));
}

/// One without a domain has other names on another machine, and the apps know them from their variables.
#[tokio::test]
async fn an_app_on_another_server_has_its_address() {
    let console = [("PUBLIC_DASHBOARD_URL", "https://203.0.113.5"), ("CONSOLE_UPSTREAMS", "10.90.0.1:8080")];
    let mut server = Server::with(&[console[0], console[1], ("APPS_DOMAIN", "apps.203-0-113-5.nip.io")]).await;
    let page = "
services:
  web: { image: REGISTRY/acme/web:1, ports: ['80:3000'], environment: { PUBLIC_URL: '${PUBLIC_URL}' } }
";
    let (_, _, deployment) = server.install(json!({ "compose": server.file(page), "name": "Page" })).await;
    assert_eq!(server.finish(deployment).await["status"], "ready");
    let known = |all: &Containers| {
        assert_eq!(all.names(), ["web"]);
        all.spec("web")["secret_env"]["PUBLIC_URL"].as_str().unwrap().to_owned()
    };
    let was = known(&server.rest().await);
    assert!(was.ends_with(".apps.203-0-113-5.nip.io"), "{was}");

    let mut config = server.app.state.config.clone();
    config.public_dashboard_url = "https://203.0.113.9".to_owned();
    config.compute.apps_domain = Some("apps.203-0-113-9.nip.io".to_owned());
    // Nothing of it was on the disks of the lost server: nobody has to say anything.
    assert_eq!(server.restored(config).await.disk_lost, 0);
    assert_eq!(known(&server.rest().await), was.replace("203-0-113-5", "203-0-113-9"));
}

/// `NOTES` with a plain Postgres, as Oxarium has one for the apps.
fn on_postgres() -> String {
    let (before, database) = NOTES.split_once("REGISTRY/acme/database:17").unwrap();
    format!("{before}postgres:18.7-alpine{}", database.replace("/var/lib/data", "/var/lib/postgresql"))
}

#[tokio::test]
async fn two_apps_have_one_postgres() {
    let server = Server::with_databases().await;
    let (app, owner) = (&server.app, &server.owner);
    let file = server.file(&on_postgres());
    let path = format!("/v1/workspaces/{}/apps", owner.workspace_id);
    let check = app.post(&format!("{path}/check"), &owner.auth, json!({ "compose": file })).await;
    check.assert(StatusCode::OK, "");
    let shared = |bytes: Option<i64>| {
        let mut db = json!({ "service": "db", "type": "postgres", "shared": true, "reason": null });
        db["bytes_used"] = json!(bytes);
        json!([db])
    };
    assert_eq!((&check.body["databases"], &check.body["errors"]), (&shared(None), &json!([])), "{}", check.text);

    let (one, _, deployment) = server.install(json!({ "compose": file, "name": "One" })).await;
    let d = server.finish(deployment).await;
    assert_eq!(d["status"], "ready", "{d}");
    let (_, _, deployment) = server.install(json!({ "compose": file, "name": "Two" })).await;
    let d = server.finish(deployment).await;
    assert_eq!(d["status"], "ready", "{d}");

    // Neither has a container for it: the name in their files leads to the router of the one that they share.
    let asked = server.rest().await;
    assert_eq!(asked.names(), ["web", "web"]);
    for (_, web) in &asked.0 {
        let hosts = &web["spec"]["hosts"];
        assert!(hosts["db"].is_string() && hosts["db"] == hosts[DB_HOST], "{hosts}");
        assert_eq!(disks_of(&web["spec"]).len(), 1);
    }
    let seen = server.seen_by(&owner.auth, one).await;
    let disks = vec![("files", json!(["web"]), true)];
    assert_eq!((&seen["databases"], disks_seen(&seen)), (&shared(Some(8_000_000)), disks));
    let in_it = async || {
        let r = app.get(&format!("{path}/database"), &owner.auth).await;
        r.assert(StatusCode::OK, "");
        let apps = r.body["apps"].as_array().unwrap().iter();
        apps.map(|a| (a["project_name"].clone(), a["service"].clone())).collect::<Vec<_>>()
    };
    let of = |name: &str| (json!(name), json!("db"));
    assert_eq!(in_it().await, [of("One"), of("Two")]);

    // A version without a database: nobody gets into the one that it had, once the containers before it are gone.
    let (before, _) = file.split_once("    depends_on:").unwrap();
    let update = server.update(one, json!({ "compose": format!("{before}volumes:\n  files:\n") })).await;
    let d = server.finish(update).await;
    assert_eq!(d["status"], "ready", "{d}");
    server.rest().await;
    assert_eq!(in_it().await, [of("Two")]);
}

#[tokio::test]
async fn a_disk_without_room_for_a_database_is_said_before_the_install() {
    let server = Server::with_databases().await;
    let (app, owner) = (&server.app, &server.owner);
    let used = async |thousandths: i64| {
        let said = "UPDATE nodes SET usage = usage || jsonb_build_object('disk_bytes_used', $1, \
                                                                         'disk_bytes_available', 1000 - $1)";
        sqlx::query(said).bind(thousandths).execute(&app.owner_db).await.unwrap();
    };
    let path = format!("/v1/workspaces/{}/apps", owner.workspace_id);
    let file = server.file(&on_postgres());
    let errors = async |request: Value| {
        let r = app.post(&format!("{path}/check"), &owner.auth, request).await;
        r.assert(StatusCode::OK, "");
        r.body["errors"].clone()
    };

    // In percent as `df` says it.
    used(912).await;
    let why = "The server's disk is 92 % full. From 80 % on it takes no new database: free some space, then try again.";
    let mut found = json!([{ "code": "disk_full", "message": why }]);
    for of in ["service", "key", "line", "column"] {
        found[0][of] = Value::Null;
    }
    assert_eq!(errors(json!({ "compose": file })).await, found);
    let r = app.post(&path, &owner.auth, json!({ "compose": file, "name": "One" })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "compose_not_supported");
    assert_eq!((&r.body["detail"], &r.body["findings"]), (&json!(why), &found), "{}", r.text);
    let projects: i64 = sqlx::query_scalar("SELECT count(*) FROM projects").fetch_one(&app.owner_db).await.unwrap();
    assert_eq!(projects, 0, "nothing is made for it");
    // The disks of an app have no such limit: this one brings its database along.
    assert_eq!(errors(json!({ "compose": server.file(NOTES) })).await, json!([]));

    // The first one finds room, and after it a Postgres is there for the others.
    used(799).await;
    let (_, _, deployment) = server.install(json!({ "compose": file, "name": "One" })).await;
    let d = server.finish(deployment).await;
    assert_eq!(d["status"], "ready", "{d}");
    used(950).await;
    assert_eq!(errors(json!({ "compose": file })).await, json!([]));
}

#[tokio::test]
async fn the_first_database_is_counted_before_the_install() {
    let server = Server::with_databases().await;
    let (app, owner) = (&server.app, &server.owner);
    // One that brings its own database runs there already.
    let (_, _, deployment) = server.install(json!({ "compose": server.file(NOTES), "name": "Other" })).await;
    let d = server.finish(deployment).await;
    assert_eq!(d["status"], "ready", "{d}");
    server.rest().await;

    let path = format!("/v1/workspaces/{}/apps", owner.workspace_id);
    let file = server.file(&on_postgres());
    let check = async |request: Value| {
        let r = app.post(&format!("{path}/check"), &owner.auth, request).await;
        r.assert(StatusCode::OK, "");
        r.body
    };
    // The server becomes so small that so many MiB are left.
    let leave = async |mib: i64| {
        let left = check(json!({ "compose": file })).await["memory_free_mb"].as_i64().unwrap();
        let smaller = "UPDATE nodes SET memory_bytes = memory_bytes - $1 * 1048576";
        sqlx::query(smaller).bind(left - mib).execute(&app.owner_db).await.unwrap();
    };
    let said = |body: &Value, list: &str| -> Vec<String> {
        let all = body[list].as_array().unwrap().iter().filter(|of| of["code"] == "too_much_memory");
        all.map(|of| of["message"].as_str().unwrap().to_owned()).collect()
    };

    // On a server with nothing left it says what they count: the app, and a Postgres of 256 MiB that may sleep.
    leave(0).await;
    let why = said(&check(json!({ "compose": file })).await, "errors").remove(0);
    let both: i64 = why.split_once("they count ").unwrap().1.split_once(' ').unwrap().0.parse().unwrap();
    let error = |left: i64| {
        format!(
            "The server has no room for this app and the Postgres for its database: they count {both} MiB there, and \
             {left} MiB are left"
        )
    };
    assert_eq!(why, error(0));
    leave(both - 1).await;
    assert_eq!(said(&check(json!({ "compose": file })).await, "errors"), [error(both - 1)]);
    let r = app.post(&path, &owner.auth, json!({ "compose": file, "name": "One" })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "compose_not_supported");

    // With room for both it is installed. What it says of itself is compared with what is left beside the Postgres.
    leave(both).await;
    let alone = both - 64;
    let about = |mib: i64| json!({ "compose": file, "settings": { "name": "Notes", "memory": mib } });
    assert_eq!(said(&check(about(alone)).await, "notes"), Vec::<String>::new());
    let body = check(about(alone + 1)).await;
    assert_eq!(said(&body, "errors"), Vec::<String>::new());
    let note = format!(
        "The app and the Postgres for its database take about {} MiB, and the server has {both} MiB left: it may \
         become slow",
        both + 1
    );
    assert_eq!(said(&body, "notes"), [note]);
    let (_, _, deployment) = server.install(json!({ "compose": file, "name": "One" })).await;
    let d = server.finish(deployment).await;
    assert_eq!(d["status"], "ready", "{d}");
    server.rest().await;

    // The next one has its database in the Postgres that is there.
    leave(alone).await;
    assert_eq!(said(&check(json!({ "compose": file })).await, "errors"), Vec::<String>::new());
    leave(alone - 1).await;
    let error =
        format!("The server has no room for this app: it counts {alone} MiB there, and {} MiB are left", alone - 1);
    assert_eq!(said(&check(json!({ "compose": file })).await, "errors"), [error]);
}

// ------------------------------------------------------------------ what comes back from a backup

/// A server that backs its apps up into a bucket, with one on it.
struct BackedUp {
    server: Server,
    _bucket: FakeS3,
    project: Uuid,
}

/// The images and the disks of an app's containers.
fn made_of(containers: &Containers) -> Vec<String> {
    let of = |(name, i): &(String, Value)| format!("{name}: {} {:?}", i["spec"]["image"], disks_of(&i["spec"]));
    containers.0.iter().map(of).collect()
}

/// The disks that a server is to fill, or to delete.
fn disks_in(orders: &[Value]) -> Vec<String> {
    let filled = orders.iter().flat_map(|order| order["params"]["disks"].as_array().into_iter().flatten());
    let of = filled.chain(orders.iter().map(|order| &order["params"])).filter_map(|of| of["volume_id"].as_str());
    let mut all: Vec<String> = of.map(ToOwned::to_owned).collect();
    all.sort_unstable();
    all
}

impl BackedUp {
    async fn start() -> Self {
        Self::of(NOTES, &[]).await
    }

    /// `file` on a server with `more`.
    async fn of(file: &str, more: &[(&str, &str)]) -> Self {
        let bucket = FakeS3::start().await;
        let mut server = Server::with(&[&storage(&bucket)[..], more].concat()).await;
        server.node.version = "0.7.0-sim".to_owned();
        let (project, _, deployment) = server.install(json!({ "compose": server.file(file), "name": "Notes" })).await;
        assert_eq!(server.finish(deployment).await["status"], "ready");
        server.rest().await;
        Self { server, _bucket: bucket, project }
    }

    fn path(&self, what: &str) -> String {
        format!("/v1/projects/{}/app/{what}", self.project)
    }

    async fn page(&self) -> Value {
        let r = self.server.app.get(&self.path("backups"), &self.server.owner.auth).await;
        r.assert(StatusCode::OK, "");
        r.body
    }

    /// What the server is to do now of this kind.
    async fn orders(&self, kind: &str) -> Vec<Value> {
        self.server.orders(kind).await
    }

    async fn order(&self, kind: &str) -> Value {
        self.server.order(kind).await
    }

    /// The server says what came of an order.
    async fn says(&self, order: &Value, said: Value) {
        self.server.says(order, said).await;
    }

    /// The server has filled the disks and the databases of a restore.
    async fn fills(&self, order: &Value) {
        self.server.fills(order).await;
    }

    /// A backup of the app as it is now, whose disks take so much on a server. Answers with its id.
    async fn back_up(&self, disk_bytes: i64) -> String {
        let r = self.server.app.post_empty(&self.path("backups"), &self.server.owner.auth).await;
        r.assert(StatusCode::CREATED, "");
        let order = self.order("disks.backup").await;
        self.saves(&order, disk_bytes).await;
        order["params"]["backup_id"].as_str().unwrap().to_owned()
    }

    /// The server has made the backup that it was told to make.
    async fn saves(&self, order: &Value, disk_bytes: i64) {
        self.server.saves(order, disk_bytes).await;
    }

    async fn asks(&self, auth: &Auth, body: Value) -> Resp {
        self.server.app.post(&self.path("restore"), auth, body).await
    }

    /// Asks for what is in a backup. Answers with the deployment that waits for it.
    async fn restore(&self, backup: &str) -> Uuid {
        let r = self.asks(&self.server.owner.auth, json!({ "backup_id": backup })).await;
        r.assert(StatusCode::CREATED, "");
        r.id_at("/deployment_id")
    }

    /// What a person has to say yes to when a token asks for it.
    async fn words(&self, what: &str, body: Value) -> String {
        let (app, owner) = (&self.server.app, &self.server.owner);
        let scopes = ["projects:read", "deployments:write"];
        let (_, token) = app.create_token(&owner.auth, owner.workspace_id, &scopes, None).await;
        let r = app.post(&self.path(what), &token, body).await;
        r.assert(StatusCode::ACCEPTED, "");
        r.body["resource"]["detail"].as_str().unwrap().to_owned()
    }

    /// The app's databases in the shared Postgres, the oldest first: the name of each, whether the app gets in, and
    /// in how many hours it is dropped.
    async fn databases(&self) -> Vec<(String, bool, Option<i64>)> {
        let all = "SELECT name, locked_at IS NULL, ceil(extract(epoch FROM delete_after - now()) / 3600)::bigint \
                   FROM app_databases WHERE project_id = $1 AND deleted_at IS NULL ORDER BY id";
        sqlx::query_as(all).bind(self.project).fetch_all(&self.server.app.owner_db).await.unwrap()
    }

    /// The database that the app gets into.
    async fn database(&self) -> String {
        let mut open = self.databases().await.into_iter().filter(|(_, open, _)| *open);
        open.next().expect("a database").0
    }

    /// The databases that the shared Postgres is told to drop. It does.
    async fn drops(&self) -> Vec<String> {
        self.server.settle().await;
        let mut dropped = Vec::new();
        for order in self.orders("postgres.app_database.delete").await {
            dropped.push(order["params"]["name"].as_str().unwrap().to_owned());
            self.says(&order, json!({ "state": "succeeded" })).await;
        }
        self.server.settle().await;
        dropped
    }
}

/// The database that an order is about.
fn database_in(order: &Value) -> String {
    let databases = order["params"]["databases"].as_array().unwrap();
    assert_eq!((databases.len(), &databases[0]["name"]), (1, &json!("db")), "{order}");
    databases[0]["database"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn disks_come_back_from_a_backup() {
    let notes = BackedUp::start().await;
    let (server, owner) = (&notes.server, &notes.server.owner);
    let backup = notes.back_up(50_000_000).await;
    let update = server
        .update(notes.project, json!({ "compose": server.file(&second_version()), "without_backup": true }))
        .await;
    assert_eq!(server.finish(update).await["status"], "ready");
    let before = server.rest().await;

    // The version of then waits for them, and the app goes on meanwhile.
    let r = notes.asks(&owner.auth, json!({ "backup_id": backup })).await;
    r.assert(StatusCode::CREATED, "");
    assert_eq!((&r.body["kept_disks"], &r.body["empty_disks"]), (&json!([]), &json!([])));
    assert_eq!(r.body["kept_databases"], json!([]), "its database is on its own disk");
    let deployment = r.id_at("/deployment_id");
    let order = notes.order("disks.restore").await;
    assert_eq!((&order["params"]["backup_id"], &order["params"]["newest"]), (&json!(backup), &Value::Null));
    assert!(order["params"]["encryption_key"].is_string() && order["params"]["storage"]["bucket"] == BUCKET);
    let names: Vec<&Value> = order["params"]["disks"].as_array().unwrap().iter().map(|disk| &disk["name"]).collect();
    assert_eq!(names, ["data", "files"]);
    for _ in 0..3 {
        server.settle().await;
        assert_eq!(made_of(&server.run().await), made_of(&before));
    }
    assert_eq!(server.deployment(deployment).await["status"], "planned");
    let seen = notes.page().await["restore"].clone();
    assert_eq!((&seen["state"], &seen["undo"], &seen["backup_id"]), (&json!("running"), &json!(false), &json!(backup)));
    assert_eq!((&seen["disks"], &seen["deployment_id"]), (&json!(["data", "files"]), &json!(deployment)));
    let r = notes.asks(&owner.auth, json!({ "backup_id": backup })).await;
    r.assert(StatusCode::CONFLICT, "deployment_in_progress");
    // A backup that somebody asks for now is one of what comes back.
    let r = server.app.post_empty(&notes.path("backups"), &owner.auth).await;
    r.assert(StatusCode::CREATED, "");

    notes.fills(&order).await;
    assert!(notes.orders("disks.backup").await.is_empty());
    let d = server.finish(deployment).await;
    assert_eq!(d["status"], "ready", "{d}");
    let after = server.rest().await;
    assert!(after.spec("web")["image"].as_str().unwrap().contains("/acme/web:1@"), "{}", after.spec("web"));
    let mut runs_with: Vec<String> =
        ["db", "web"].iter().flat_map(|name| disks_of(after.spec(name))).map(|(id, _)| id.to_owned()).collect();
    runs_with.sort_unstable();
    let new = disks_in(std::slice::from_ref(&order));
    assert_eq!(runs_with, new);
    let page = notes.page().await;
    assert_eq!((&page["restore"]["state"], &page["restore"]["problem"]), (&json!("done"), &Value::Null));
    let until = OffsetDateTime::parse(page["undo_until"].as_str().unwrap(), &Rfc3339).unwrap();
    let left = until - OffsetDateTime::now_utc();
    assert!(left > time::Duration::hours(23) && left <= time::Duration::hours(24), "{left}");
    backups::tick(&server.app.state).await;
    let next = notes.order("disks.backup").await;
    let of = &next["params"];
    assert_eq!((&of["based_on"], &of["deployment_id"]), (&json!(backup), &json!(deployment)));
    let saved = disks_in(std::slice::from_ref(&next));
    assert!(new.iter().all(|id| saved.contains(id)), "{next}");
    notes.says(&next, json!({ "state": "failed", "message": "store: the bucket does not answer" })).await;

    // Within a day everything can be as it was before, without anything from the bucket.
    let r = server.app.delete(&notes.path("restore"), &owner.auth).await;
    r.assert(StatusCode::CREATED, "");
    assert!(notes.orders("disks.restore").await.is_empty());
    let d = server.finish(r.id_at("/deployment_id")).await;
    assert_eq!(d["status"], "ready", "{d}");
    assert_eq!(made_of(&server.rest().await), made_of(&before));
    let page = notes.page().await;
    assert_eq!((&page["restore"]["state"], &page["restore"]["undo"]), (&json!("done"), &json!(true)));
    assert_eq!((&page["restore"]["backup_id"], &page["undo_until"]), (&Value::Null, &Value::Null));
    let r = server.app.delete(&notes.path("restore"), &owner.auth).await;
    r.assert(StatusCode::CONFLICT, "no_rollback_target");

    // Those that came back are deleted when their day is over, and no other.
    let later = "UPDATE service_volumes SET delete_after = now() WHERE deleted_at IS NOT NULL";
    assert!(notes.orders("volume.delete").await.is_empty());
    sqlx::query(later).execute(&server.app.owner_db).await.unwrap();
    server.settle().await;
    assert_eq!(disks_in(&notes.orders("volume.delete").await), new);
}

#[tokio::test]
async fn a_restore_that_goes_wrong_changes_nothing() {
    let notes = BackedUp::start().await;
    let (server, owner) = (&notes.server, &notes.server.owner);
    let backup = notes.back_up(50_000_000).await;
    let before = made_of(&server.asked().await);
    let problem = async || {
        let restore = notes.page().await["restore"].clone();
        assert_eq!(restore["state"], "failed", "{restore}");
        format!("{}: {}", restore["problem"].as_str().unwrap(), restore["problem_detail"].as_str().unwrap())
    };
    let failed = async |deployment: Uuid, message: &str, error: &str| {
        let d = server.finish(deployment).await;
        assert_eq!((&d["status"], &d["status_message"]), (&json!("failed"), &json!(message)), "{d}");
        assert_eq!(made_of(&server.rest().await), before);
        backups::tick(&server.app.state).await;
        assert_eq!(problem().await, error);
        assert_eq!(notes.page().await["undo_until"], Value::Null);
        d["status_detail"].as_str().unwrap_or_default().to_owned()
    };

    // The server cannot fill them. What it has of them goes.
    let deployment = notes.restore(&backup).await;
    let order = notes.order("disks.restore").await;
    let why = "no_room: the disks of this backup need 100 MB, and the server has 3 MB for them";
    notes.says(&order, json!({ "state": "failed", "message": why })).await;
    assert_eq!(failed(deployment, "restore_failed", why).await, why);
    let mut gone = disks_in(&[order]);
    assert_eq!(disks_in(&notes.orders("volume.delete").await), gone);

    // Somebody cancels it while the server is at it.
    let deployment = notes.restore(&backup).await;
    let order = notes.order("disks.restore").await;
    let cancel = format!("/v1/deployments/{deployment}/cancel");
    server.app.post_empty(&cancel, &owner.auth).await.assert(StatusCode::OK, "");
    assert_eq!(notes.page().await["restore"]["state"], "failed");
    notes.fills(&order).await;
    assert_eq!(made_of(&server.rest().await), before);
    assert_eq!(problem().await, "canceled: somebody canceled its deployment");
    gone.extend(disks_in(&[order]));

    // The app does not start with them.
    let deployment = notes.restore(&backup).await;
    let order = notes.order("disks.restore").await;
    notes.fills(&order).await;
    server.goes.lock().unwrap().insert("setup", json!({ "app": { "exit_code": 3 } }));
    failed(deployment, "unhealthy", "not_started: the app did not start with what came back").await;
    server.goes.lock().unwrap().clear();
    gone.extend(disks_in(&[order]));

    // The server is at something else for a day.
    let r = server.app.post_empty(&notes.path("backups"), &owner.auth).await;
    r.assert(StatusCode::CREATED, "");
    let deployment = notes.restore(&backup).await;
    assert!(notes.orders("disks.restore").await.is_empty());
    assert_eq!(notes.page().await["restore"]["state"], "waiting");
    let later = "UPDATE app_restores SET created_at = created_at - interval '25 hours'";
    sqlx::query(later).execute(&server.app.owner_db).await.unwrap();
    backups::tick(&server.app.state).await;
    let why = "server_away: the server has not come to it within a day";
    assert_eq!(failed(deployment, "restore_failed", why).await, why);

    let failed = "SELECT split_part(metadata->>'error', ':', 1) FROM audit_events \
                  WHERE action = 'app.restore_failed' ORDER BY id";
    let failed: Vec<String> = sqlx::query_scalar(failed).fetch_all(&server.app.owner_db).await.unwrap();
    assert_eq!(failed, ["no_room", "not_started", "server_away"], "what a person ends has not failed");
    server.settle().await;
    let deleted = disks_in(&notes.orders("volume.delete").await);
    assert_eq!(deleted.len(), 8);
    assert!(gone.iter().all(|id| deleted.contains(id)), "{gone:?} {deleted:?}");
}

#[tokio::test]
async fn a_database_comes_back_with_the_disks() {
    let notes = BackedUp::of(&on_postgres(), &DATABASES).await;
    let (server, owner) = (&notes.server, &notes.server.owner);
    let page = notes.page().await;
    assert_eq!(page["databases"], json!([{ "service": "db", "backed_up": true, "reason": null }]));
    let old = notes.database().await;
    let before = server.asked().await;

    server.app.post_empty(&notes.path("backups"), &owner.auth).await.assert(StatusCode::CREATED, "");
    let order = notes.order("disks.backup").await;
    assert_eq!((database_in(&order), disks_in(std::slice::from_ref(&order)).len()), (old.clone(), 1));
    let postgres = order["params"]["databases"][0]["instance_id"].clone();
    notes.saves(&order, 50_000_000).await;
    let backup = notes.page().await["data"][0].clone();
    assert_eq!(backup["databases"], json!([{ "service": "db", "bytes": 1500, "disk_bytes": 8_000_000 }]));
    assert_eq!(backup["disks"].as_array().unwrap().len(), 1, "{backup}");
    let ask = json!({ "backup_id": backup["id"] });
    let words = "Bring the disks and database of Notes back from its backup of 2026-12-26T02:14:00Z, with the version \
                 that ran then";
    assert_eq!(notes.words("restore", ask.clone()).await, words);

    // Its Postgres has a new one, and the app goes on with its own as long as that one is filled.
    let r = notes.asks(&owner.auth, ask).await;
    r.assert(StatusCode::CREATED, "");
    assert_eq!((&r.body["kept_databases"], &r.body["kept_disks"]), (&json!([]), &json!([])));
    let deployment = r.id_at("/deployment_id");
    let order = notes.order("disks.restore").await;
    let new = database_in(&order);
    assert!(new != old && order["params"]["databases"][0]["instance_id"] == postgres, "{order}");
    let has = async || {
        server.settle().await;
        let desired = server.node.desired(0, 0).await.body;
        let of = desired["instances"].as_array().unwrap().iter().find(|i| i["id"] == postgres).unwrap().clone();
        let apps = of["spec"]["apps"].as_array().unwrap().iter();
        let mut apps: Vec<_> =
            apps.map(|app| (app["name"].as_str().unwrap().to_owned(), app["locked"] == true)).collect();
        apps.sort_by_key(|(name, _)| *name == new);
        apps
    };
    assert_eq!(has().await, [(old.clone(), false), (new.clone(), false)]);
    server.run().await;
    assert_eq!(notes.databases().await, [(old.clone(), true, None), (new.clone(), false, Some(14 * 24))]);
    assert_eq!(server.deployment(deployment).await["status"], "planned");

    // Then the containers from before end, and only then the app gets it.
    notes.fills(&order).await;
    let was: Vec<Value> = before.0.iter().map(|(_, i)| i["id"].clone()).collect();
    let mut ended = false;
    for _ in 0..12 {
        server.settle().await;
        if server.deployment(deployment).await["status"] == "ready" {
            break;
        }
        let asked = server.run().await;
        let from_before: Vec<&Value> = asked.0.iter().map(|(_, i)| i).filter(|i| was.contains(&i["id"])).collect();
        ended |= from_before.iter().any(|i| i["desired_state"] == "stopped");
        let is_changed = notes.database().await == new;
        assert!(from_before.is_empty() || (!is_changed && from_before.len() == asked.0.len()), "{asked:?}");
        assert!(is_changed || from_before.len() == asked.0.len(), "one starts with the old one: {asked:?}");
    }
    let d = server.deployment(deployment).await;
    assert!(ended && d["status"] == "ready", "{d}");
    let after = server.rest().await;
    assert_eq!(disks_in(std::slice::from_ref(&order)), [disks_of(after.spec("web"))[0].0]);
    assert_eq!(notes.databases().await, [(old.clone(), false, Some(24)), (new.clone(), true, None)]);
    assert_eq!(has().await, [(old.clone(), true), (new.clone(), false)]);
    let logins = "SELECT app_user || '@' || app_database FROM app_databases WHERE locked_at IS NULL";
    let logins: Vec<String> = sqlx::query_scalar(logins).fetch_all(&server.app.owner_db).await.unwrap();
    assert_eq!(logins, ["notes@notes"], "the app says what it has always said");
    let page = notes.page().await;
    let back = &page["restore"];
    assert_eq!((&back["state"], &back["disks"]), (&json!("done"), &json!(["files"])));
    assert_eq!((&back["databases"], page["undo_until"].is_string()), (&json!(["db"]), true));

    // The next backup is of what the app has now.
    server.app.post_empty(&notes.path("backups"), &owner.auth).await.assert(StatusCode::CREATED, "");
    let next = notes.order("disks.backup").await;
    assert_eq!(database_in(&next), new);
    notes.says(&next, json!({ "state": "failed", "message": "database: it does not answer" })).await;

    // Within a day everything can be as it was before.
    let r = server.app.delete(&notes.path("restore"), &owner.auth).await;
    r.assert(StatusCode::CREATED, "");
    assert_eq!(r.body["kept_databases"], json!([]));
    assert!(notes.orders("disks.restore").await.is_empty());
    let d = server.finish(r.id_at("/deployment_id")).await;
    assert_eq!(d["status"], "ready", "{d}");
    assert_eq!(made_of(&server.rest().await), made_of(&before));
    assert_eq!(notes.databases().await, [(old.clone(), true, None), (new.clone(), false, Some(24))]);
    assert!(notes.drops().await.is_empty());
    let later = "UPDATE app_databases SET delete_after = now() WHERE delete_after IS NOT NULL";
    sqlx::query(later).execute(&server.app.owner_db).await.unwrap();
    assert_eq!(notes.drops().await, [new]);
    assert_eq!(notes.databases().await, [(old, true, None)]);
}

#[tokio::test]
async fn an_app_has_its_own_database_again_when_a_restore_ends() {
    let notes = BackedUp::of(&on_postgres(), &DATABASES).await;
    let (server, owner) = (&notes.server, &notes.server.owner);
    let backup = notes.back_up(50_000_000).await;
    let before = made_of(&server.asked().await);
    let old = notes.database().await;
    let is_as_before = async |new: String, error: &str| {
        assert_eq!(made_of(&server.rest().await), before, "{error}");
        backups::tick(&server.app.state).await;
        let restore = notes.page().await["restore"].clone();
        assert_eq!((&restore["state"], &restore["databases"]), (&json!("failed"), &json!(["db"])));
        let why = format!("{}: {}", restore["problem"].as_str().unwrap(), restore["problem_detail"].as_str().unwrap());
        assert_eq!(why, error);
        assert_eq!(notes.databases().await, [(old.clone(), true, None), (new.clone(), false, Some(0))], "{error}");
        assert_eq!(notes.drops().await, [new], "{error}");
        assert_eq!(notes.page().await["undo_until"], Value::Null);
    };

    // Its Postgres does not take what is in the backup.
    let deployment = notes.restore(&backup).await;
    let order = notes.order("disks.restore").await;
    let why = "database: the database db: Postgres did not take it";
    notes.says(&order, json!({ "state": "failed", "message": why })).await;
    let d = server.finish(deployment).await;
    assert_eq!((&d["status"], &d["status_message"]), (&json!("failed"), &json!("restore_failed")), "{d}");
    is_as_before(database_in(&order), why).await;

    // An agent that says nothing of it has not filled it, and the app does not begin with an empty one.
    let deployment = notes.restore(&backup).await;
    let order = notes.order("disks.restore").await;
    let result = json!({ "backup_id": backup, "disks": ["files"], "databases": [], "files": 6, "bytes": 3000 });
    notes.says(&order, json!({ "state": "succeeded", "result": result })).await;
    assert_eq!(server.finish(deployment).await["status_message"], "restore_failed");
    is_as_before(database_in(&order), "no_backup: the backup does not have the database of `db`").await;

    // The app does not start with it.
    let deployment = notes.restore(&backup).await;
    let order = notes.order("disks.restore").await;
    notes.fills(&order).await;
    server.goes.lock().unwrap().insert("setup", json!({ "app": { "exit_code": 3 } }));
    let d = server.finish(deployment).await;
    assert_eq!((&d["status"], &d["status_message"]), (&json!("failed"), &json!("unhealthy")), "{d}");
    server.goes.lock().unwrap().clear();
    is_as_before(database_in(&order), "not_started: the app did not start with what came back").await;

    // Somebody cancels it while its containers from before end, and after the app has got the other database.
    for is_changed in [false, true] {
        let deployment = notes.restore(&backup).await;
        let order = notes.order("disks.restore").await;
        notes.fills(&order).await;
        let new = database_in(&order);
        let mut there = false;
        for _ in 0..8 {
            server.settle().await;
            let ends = server.asked().await.0.iter().any(|(_, i)| i["desired_state"] == "stopped");
            there = if is_changed { notes.database().await == new } else { ends };
            if there {
                break;
            }
            server.run().await;
        }
        assert!(there, "{is_changed}: {}", server.deployment(deployment).await);
        let cancel = format!("/v1/deployments/{deployment}/cancel");
        server.app.post_empty(&cancel, &owner.auth).await.assert(StatusCode::OK, "");
        assert_eq!(notes.database().await, old);
        is_as_before(new, "canceled: somebody canceled its deployment").await;
    }
}

#[tokio::test]
async fn a_database_comes_back_that_the_app_had_no_more() {
    let notes = BackedUp::of(&on_postgres(), &DATABASES).await;
    let (server, owner) = (&notes.server, &notes.server.owner);
    let old = notes.database().await;
    let file = server.file(&on_postgres());
    let (without, _) = file.split_once("    depends_on:").unwrap();
    let update = server.update(notes.project, json!({ "compose": format!("{without}volumes:\n  files:\n") })).await;
    server.settle().await;
    server.run().await;
    // An update begins with a backup of everything that the app has until then.
    let order = notes.order("disks.backup").await;
    assert_eq!((&order["params"]["why"], database_in(&order)), (&json!("update"), old.clone()));
    let backup = order["params"]["backup_id"].as_str().unwrap().to_owned();
    notes.saves(&order, 50_000_000).await;
    assert_eq!(server.finish(update).await["status"], "ready");
    server.rest().await;
    assert_eq!(notes.databases().await, [(old.clone(), false, None)]);
    let ask = json!({ "backup_id": backup, "version": "now" });
    let words = notes.words("restore", ask).await;
    assert!(words.starts_with("Bring the disks of Notes back ") && words.ends_with("that runs now"), "{words}");

    let deployment = notes.restore(&backup).await;
    let order = notes.order("disks.restore").await;
    notes.fills(&order).await;
    let d = server.finish(deployment).await;
    assert_eq!(d["status"], "ready", "{d}");
    server.rest().await;
    let new = database_in(&order);
    assert_eq!(notes.databases().await, [(old.clone(), false, None), (new.clone(), true, None)]);

    // Taken back, the app has none again.
    let r = server.app.delete(&notes.path("restore"), &owner.auth).await;
    r.assert(StatusCode::CREATED, "");
    let d = server.finish(r.id_at("/deployment_id")).await;
    assert_eq!(d["status"], "ready", "{d}");
    server.rest().await;
    assert_eq!(notes.databases().await, [(old, false, None), (new, false, Some(24))]);
}

#[tokio::test]
async fn an_app_without_disks_has_its_database_backed_up() {
    let file = on_postgres().replace("    volumes: [files:/files]\n", "").replace("  files:\n", "");
    let notes = BackedUp::of(&file, &DATABASES).await;
    let server = &notes.server;
    let page = notes.page().await;
    assert_eq!((&page["disks"], &page["reason"]), (&json!([]), &Value::Null));
    assert!(page["next_at"].is_string() && page["databases"][0]["backed_up"] == true, "{page}");
    assert_eq!(notes.words("backups", Value::Null).await, "Back up the database of Notes");

    // Nobody is told of a missing backup before there was time for one.
    let state = &server.app.state;
    let late = async || {
        alerts::pass(state).await.unwrap();
        let newest =
            "SELECT status || ': ' || summary FROM alerts WHERE rule = 'app_backup_late' ORDER BY id DESC LIMIT 1";
        sqlx::query_scalar::<_, String>(newest).fetch_optional(&server.app.owner_db).await.unwrap()
    };
    platform_backup::console::sweep(state).await;
    let long_ago = "UPDATE platform_installation SET bucket_since = now() - interval '5 days'";
    sqlx::query(long_ago).execute(&server.app.owner_db).await.unwrap();
    assert_eq!(late().await, None);
    backups::tick(state).await;
    assert!(notes.orders("disks.backup").await.is_empty(), "it is there since a minute");
    let older = "UPDATE app_databases SET backed_up_since = now() - interval '3 days'";
    sqlx::query(older).execute(&server.app.owner_db).await.unwrap();
    assert_eq!(late().await.unwrap(), "firing: Notes has had no good backup for two days. It has none yet.");

    // Its night, by the server with the Postgres of the apps.
    backups::tick(state).await;
    let order = notes.order("disks.backup").await;
    let old = notes.database().await;
    assert_eq!((&order["params"]["why"], &order["params"]["disks"]), (&json!("night"), &json!([])));
    assert_eq!(database_in(&order), old);
    notes.saves(&order, 0).await;
    assert!(late().await.unwrap().starts_with("resolved: "));

    let ask = json!({ "backup_id": order["params"]["backup_id"] });
    let words = notes.words("restore", ask).await;
    assert!(words.starts_with("Bring the database of Notes back from its backup of "), "{words}");
    let deployment = notes.restore(order["params"]["backup_id"].as_str().unwrap()).await;
    let order = notes.order("disks.restore").await;
    assert_eq!(order["params"]["disks"], json!([]));
    notes.fills(&order).await;
    let d = server.finish(deployment).await;
    assert_eq!(d["status"], "ready", "{d}");
    server.rest().await;
    assert_eq!(notes.databases().await, [(old, false, Some(24)), (database_in(&order), true, None)]);
}

#[tokio::test]
async fn a_restore_says_that_the_database_stays() {
    let notes = BackedUp::of(&on_postgres(), &DATABASES).await;
    let (server, owner) = (&notes.server, &notes.server.owner);
    let backup = notes.back_up(50_000_000).await;
    // As one that was made when it was on another server than the disks.
    sqlx::query("UPDATE app_backups SET databases = '[]'").execute(&server.app.owner_db).await.unwrap();
    let page = notes.page().await;
    assert_eq!((&page["data"][0]["databases"], &page["restore"]), (&json!([]), &Value::Null));
    let database = notes.database().await;

    // Whoever has to say yes reads it before.
    let ask = json!({ "backup_id": backup });
    let words = notes.words("restore", ask.clone()).await;
    assert!(words.ends_with("with the version that ran then. Its database stays as it is now"), "{words}");

    let r = notes.asks(&owner.auth, ask).await;
    r.assert(StatusCode::CREATED, "");
    assert_eq!((&r.body["kept_databases"], &r.body["kept_disks"]), (&json!(["db"]), &json!([])));
    let deployment = r.id_at("/deployment_id");
    notes.fills(&notes.order("disks.restore").await).await;
    assert_eq!(server.finish(deployment).await["status"], "ready");
    server.rest().await;
    let back = notes.page().await["restore"].clone();
    assert_eq!((&back["disks"], &back["databases"]), (&json!(["files"]), &json!([])));
    assert_eq!(notes.databases().await, [(database, true, None)]);
    let r = server.app.delete(&notes.path("restore"), &owner.auth).await;
    r.assert(StatusCode::CREATED, "");
    assert_eq!(r.body["kept_databases"], json!(["db"]));
}

#[tokio::test]
async fn what_a_restore_would_do_is_said_before() {
    let notes = BackedUp::start().await;
    let (server, owner) = (&notes.server, &notes.server.owner);
    let errors = async |body: Value| {
        let r = notes.asks(&owner.auth, body).await;
        r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
        r.body["errors"].clone()
    };
    let error = |field: &str, code: &str| json!([{ "field": field, "code": code }]);
    assert_eq!(errors(json!({})).await, error("backup_id", "required"));
    assert_eq!(errors(json!({ "backup_id": "yesterday" })).await, error("backup_id", "invalid_format"));
    assert_eq!(errors(json!({ "backup_id": Uuid::now_v7() })).await, error("backup_id", "not_found"));
    let r = server.app.delete(&notes.path("restore"), &owner.auth).await;
    r.assert(StatusCode::CONFLICT, "no_rollback_target");

    // The disks of now stay beside them for a day, and a twentieth of the server's disk stays free.
    let large = notes.back_up(60 << 30).await;
    let does_not_fit =
        json!([{ "field": "backup_id", "code": "does_not_fit", "resource": "disk", "limit": 90_i64 << 30 }]);
    assert_eq!(errors(json!({ "backup_id": large })).await, does_not_fit);
    let backup = notes.back_up(40 << 30).await;
    assert_eq!(errors(json!({ "backup_id": backup, "version": "newest" })).await, error("version", "invalid_value"));

    let update = server
        .update(notes.project, json!({ "compose": server.file(&second_version()), "without_backup": true }))
        .await;
    assert_eq!(server.finish(update).await["status"], "ready");
    server.rest().await;
    let scopes = ["projects:read", "deployments:write"];
    let (_, token) = server.app.create_token(&owner.auth, owner.workspace_id, &scopes, None).await;
    let (_, reads) = server.app.create_token(&owner.auth, owner.workspace_id, &["projects:read"], None).await;
    let ask = json!({ "backup_id": backup, "version": "now" });
    notes.asks(&reads, ask.clone()).await.assert(StatusCode::FORBIDDEN, "forbidden");
    let r = notes.asks(&token, json!({ "backup_id": large })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    let r = notes.asks(&token, ask).await;
    r.assert(StatusCode::ACCEPTED, "");
    assert_eq!((&r.body["action"], &r.body["status"]), (&json!("app.restore"), &json!("pending")));
    let words = "Bring the disks of Notes back from its backup of 2026-12-26T02:14:00Z, with the version that runs now";
    assert_eq!(r.body["resource"]["detail"], words);
    assert!(notes.orders("disks.restore").await.is_empty());

    let approve = format!("/v1/approvals/{}/approve", r.body["id"].as_str().unwrap());
    server.app.post_empty(&approve, &owner.auth).await.assert(StatusCode::OK, "");
    let order = notes.order("disks.restore").await;
    let kept = "SELECT metadata->'kept_disks' FROM audit_events WHERE action = 'app.restore_started'";
    let kept: Value = sqlx::query_scalar(kept).fetch_one(&server.app.owner_db).await.unwrap();
    assert_eq!(kept, json!(["uploads"]), "it is not in that backup");
    notes.fills(&order).await;
    let deployment = notes.page().await["restore"]["deployment_id"].as_str().unwrap().parse().unwrap();
    assert_eq!(server.finish(deployment).await["status"], "ready");
    let after = server.rest().await;
    assert!(after.spec("web")["image"].as_str().unwrap().contains("/acme/web:2@"), "{}", after.spec("web"));
    let (data, _) = disks_of(after.spec("db"))[0];
    assert!(disks_in(&[order]).contains(&data.to_owned()));
}

// ------------------------------------------------------------------ a backup before every update

#[tokio::test]
async fn an_update_begins_when_its_disks_are_backed_up() {
    let notes = BackedUp::start().await;
    let (server, owner) = (&notes.server, &notes.server.owner);
    let before = server.asked().await;
    let second = json!({ "compose": server.file(&second_version()) });
    let stands = async |update: Uuid| {
        for _ in 0..3 {
            server.settle().await;
            assert_eq!(made_of(&server.run().await), made_of(&before));
        }
        assert_eq!(server.deployment(update).await["status"], "planned");
    };

    // Its images come first: what the app writes until they are there is in the backup.
    server.images.lock().unwrap().insert("acme/web:2", Value::Null);
    let waits = json!({ "held": 1, "needed": 2 });
    let nobody_wants_it = server.update(notes.project, second.clone()).await;
    stands(nobody_wants_it).await;
    assert_eq!(server.deployment(nobody_wants_it).await["awaited_images"], waits);
    let r = server.app.post_empty(&format!("/v1/deployments/{nobody_wants_it}/cancel"), &owner.auth).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(server.node.desired(0, 0).await.body["prefetch"], Value::Null);
    let update = server.update(notes.project, second.clone()).await;
    stands(update).await;
    assert_eq!(server.deployment(update).await["awaited_images"], waits);
    assert!(notes.orders("disks.backup").await.is_empty());
    server.images.lock().unwrap().clear();
    stands(update).await;
    assert_eq!(server.deployment(update).await["awaited_images"], Value::Null, "it waits for something else now");
    let order = notes.order("disks.backup").await;
    assert_eq!(order["params"]["why"], "update");
    let page = notes.page().await;
    let backup = &page["data"][0];
    assert_eq!((&backup["why"], &backup["state"]), (&json!("update"), &json!("running")));
    assert_eq!(backup["id"], order["params"]["backup_id"]);
    let version = backup["deployment_id"].clone();
    assert!(version.is_string() && version != json!(update), "it is of the version that still runs: {backup}");
    notes.saves(&order, 50_000_000).await;
    let d = server.finish(update).await;
    assert_eq!(d["status"], "ready", "{d}");
    let after = server.rest().await;
    assert!(after.spec("web")["image"].as_str().unwrap().contains("/acme/web:2@"), "{}", after.spec("web"));

    // That is the way back to what was there before the update.
    let deployment = notes.restore(order["params"]["backup_id"].as_str().unwrap()).await;
    notes.fills(&notes.order("disks.restore").await).await;
    assert!(notes.orders("disks.backup").await.is_empty(), "no update: nothing is backed up first");
    assert_eq!(server.finish(deployment).await["status"], "ready");
    let back = server.rest().await;
    assert_eq!(back.spec("web")["image"], before.spec("web")["image"]);

    // A backup that somebody asked for just before has another moment. One that waits is as good.
    let update = server.update(notes.project, second).await;
    let r = server.app.post_empty(&notes.path("backups"), &owner.auth).await;
    r.assert(StatusCode::CREATED, "");
    let asked = notes.order("disks.backup").await;
    assert_eq!(asked["params"]["why"], "asked");
    server.settle().await;
    server.run().await;
    server.settle().await;
    assert_eq!(notes.page().await["data"][0]["state"], "waiting");
    notes.saves(&asked, 50_000_000).await;
    let order = notes.order("disks.backup").await;
    assert_eq!(order["params"]["why"], "update");
    assert_eq!(server.deployment(update).await["status"], "planned");
    notes.saves(&order, 50_000_000).await;
    assert_eq!(server.finish(update).await["status"], "ready");
}

#[tokio::test]
async fn an_update_without_its_backup_does_not_begin() {
    let notes = BackedUp::start().await;
    let (server, owner) = (&notes.server, &notes.server.owner);
    let before = made_of(&server.asked().await);
    let second = json!({ "compose": server.file(&second_version()) });
    let begins = async || {
        let update = server.update(notes.project, second.clone()).await;
        server.settle().await;
        server.run().await;
        server.settle().await;
        (update, notes.order("disks.backup").await)
    };

    let (update, order) = begins().await;
    let why = "storage_unreachable: the backup storage does not answer";
    notes.says(&order, json!({ "state": "failed", "message": why })).await;
    let d = server.finish(update).await;
    assert_eq!((&d["status"], &d["status_message"]), (&json!("failed"), &json!("backup_failed")), "{d}");
    assert_eq!(d["status_detail"], why);
    assert_eq!(made_of(&server.rest().await), before);

    // Somebody has enough of it while the server is at it. Nothing waits for what comes of it.
    let (update, order) = begins().await;
    let r = server.app.post_empty(&format!("/v1/deployments/{update}/cancel"), &owner.auth).await;
    r.assert(StatusCode::OK, "");
    notes.saves(&order, 50_000_000).await;
    assert_eq!(made_of(&server.rest().await), before);
    assert_eq!(notes.page().await["data"][0]["state"], "done");

    // Without one it begins at once.
    let mut body = second.clone();
    body["without_backup"] = json!(true);
    let update = server.update(notes.project, body).await;
    let d = server.finish(update).await;
    assert_eq!(d["status"], "ready", "{d}");
    assert!(notes.orders("disks.backup").await.is_empty());
}

#[tokio::test]
async fn an_update_is_backed_up_when_a_person_has_said_yes() {
    let notes = BackedUp::start().await;
    let (server, owner) = (&notes.server, &notes.server.owner);
    let scopes = ["projects:read", "deployments:write"];
    let (_, token) = server.app.create_token(&owner.auth, owner.workspace_id, &scopes, None).await;
    let asks = async |without_backup: bool| {
        let body = json!({ "compose": server.file(&second_version()), "without_backup": without_backup });
        let r = server.app.post(&notes.path("update"), &token, body).await;
        r.assert(StatusCode::CREATED, "");
        let update = r.id_at("/deployment_id");
        let d = server.finish(update).await;
        assert_eq!(d["status"], "awaiting_approval", "{d}");
        assert!(notes.orders("disks.backup").await.is_empty(), "it would be old by then");
        let approval = format!("/v1/approvals/{}", d["approval_id"].as_str().unwrap());
        let seen = server.app.get(&approval, &owner.auth).await;
        seen.assert(StatusCode::OK, "");
        (update, approval, seen.body["resource"]["detail"].as_str().unwrap().to_owned())
    };

    let (_, approval, words) = asks(true).await;
    let said = ": without a backup of its disks first: there is no way back to what is in them now; ";
    assert!(words.contains(said), "{words}");
    server.app.post_empty(&format!("{approval}/reject"), &owner.auth).await.assert(StatusCode::OK, "");

    let (update, approval, words) = asks(false).await;
    assert!(!words.contains("backup"), "{words}");
    server.app.post_empty(&format!("{approval}/approve"), &owner.auth).await.assert(StatusCode::OK, "");
    server.settle().await;
    server.run().await;
    server.settle().await;
    assert_eq!(server.deployment(update).await["status"], "planned");
    notes.saves(&notes.order("disks.backup").await, 50_000_000).await;
    let d = server.finish(update).await;
    assert_eq!(d["status"], "ready", "{d}");
}

// ------------------------------------------------------------------ after a lost server

impl BackedUp {
    /// The server is gone with the disks of the app, and another one has the backup of the platform.
    async fn loses_its_server(&mut self) {
        let config = self.server.app.state.config.clone();
        let done = self.server.restored(config).await;
        assert_eq!((done.nodes.len(), done.disk_lost), (1, 1), "{done:?}");
        self.server.node.version = "0.7.0-sim".to_owned();
        assert!(self.server.rest().await.names().is_empty());
        assert_eq!(messages(&self.server, self.environment().await).await, lost(true));
    }

    async fn environment(&self) -> Uuid {
        let production = "SELECT id FROM environments WHERE project_id = $1 AND kind = 'production'";
        sqlx::query_scalar(production).bind(self.project).fetch_one(&self.server.app.owner_db).await.unwrap()
    }

    /// The minute is over.
    async fn tick(&self) {
        backups::tick(&self.server.app.state).await;
    }

    /// The restore that the page of the app shows, and the deployment that waits for it.
    async fn comes_back(&self, state: &str) -> (Value, Uuid) {
        let restore = self.page().await["restore"].clone();
        assert_eq!((&restore["state"], &restore["undo"]), (&json!(state), &json!(false)), "{restore}");
        let deployment = restore["deployment_id"].as_str().unwrap().parse().unwrap();
        (restore, deployment)
    }

    /// Nothing starts the app with empty disks by accident.
    async fn is_refused(&self, body: Value) {
        let r = self.server.app.post(&self.path("update"), &self.server.owner.auth, body).await;
        r.assert(StatusCode::CONFLICT, "disks_lost");
    }
}

/// What the services of `NOTES` say while its disks are lost, and when it runs again.
fn lost(lost: bool) -> Vec<(String, Value)> {
    let message = if lost { json!("disk_lost") } else { Value::Null };
    [("db", message.clone()), ("setup", Value::Null), ("web", message)].map(|(name, m)| (name.to_owned(), m)).into()
}

#[tokio::test]
async fn an_app_comes_back_after_a_lost_server() {
    let mut notes = BackedUp::start().await;
    let backup = notes.back_up(50_000_000).await;
    let before = notes.server.rest().await;
    notes.loses_its_server().await;
    let (server, owner) = (&notes.server, &notes.server.owner);
    let page = notes.page().await;
    assert_eq!((&page["reason"], &page["restore"]), (&json!("disks_lost"), &Value::Null), "{page}");
    assert_eq!((&page["data"][0]["id"], &page["data"][0]["state"]), (&json!(backup), &json!("done")));
    let r = server.app.post_empty(&notes.path("backups"), &owner.auth).await;
    r.assert(StatusCode::CONFLICT, "conflict");

    // No server has the room on its disk.
    let free = async |bytes: i64| {
        let says = "UPDATE nodes SET usage = usage || jsonb_build_object('disk_bytes_available', $1::bigint) \
                    WHERE status <> 'removed'";
        sqlx::query(says).bind(bytes).execute(&server.app.owner_db).await.unwrap();
    };
    free(1 << 30).await;
    notes.tick().await;
    assert_eq!(notes.page().await["restore"], Value::Null);
    let r = notes.asks(&owner.auth, json!({ "backup_id": backup })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    assert_eq!(r.body["errors"][0]["code"], "does_not_fit");

    // Then one has it, and the newest backup comes back by itself. Its agent keeps more of it for the server than that of
    // the lost one did: a new app like this one finds no room there, but this one had its place.
    let (mib, disk) = (1_i64 << 20, 100_i64 << 30);
    *server.node.has.lock().unwrap() = json!({
        "cpu_millis": 4000, "memory_bytes": 8192 * mib, "disk_bytes": disk, "workload_memory_bytes": 200 * mib
    });
    server.run().await;
    let check = format!("/v1/workspaces/{}/apps/check", owner.workspace_id);
    let r = server.app.post(&check, &owner.auth, json!({ "compose": server.file(NOTES) })).await;
    let errors = r.body["errors"].as_array().unwrap();
    assert!(errors.iter().any(|error| error["code"] == "too_much_memory"), "{}", r.text);
    free(95 << 30).await;
    notes.tick().await;
    let order = notes.order("disks.restore").await;
    let of = &order["params"];
    assert_eq!((&of["newest"], &of["backup_id"]), (&json!(true), &Value::Null), "a newer one than this console knows");
    let names: Vec<&Value> = of["disks"].as_array().unwrap().iter().map(|disk| &disk["name"]).collect();
    assert_eq!(names, ["data", "files"]);
    let (restore, deployment) = notes.comes_back("running").await;
    assert_eq!(restore["backup_id"], Value::Null);
    let begun =
        "SELECT actor_type || ' ' || (metadata->>'cause') FROM audit_events WHERE action = 'app.restore_started'";
    let begun: String = sqlx::query_scalar(begun).fetch_one(&server.app.owner_db).await.unwrap();
    assert_eq!(begun, "system server_lost");

    // Until they are there nothing begins, also not anew.
    for _ in 0..2 {
        notes.tick().await;
        assert!(server.rest().await.names().is_empty());
    }
    assert_eq!(messages(server, notes.environment().await).await, lost(true));
    assert_eq!(server.deployment(deployment).await["status"], "planned");
    let second = server.file(&second_version());
    for body in [json!({}), json!({ "compose": second }), json!({ "empty_disks": true })] {
        notes.is_refused(body).await;
    }

    let result = json!({ "backup_id": backup, "disks": ["data", "files"], "files": 6, "bytes": 3000, "left_out": 0 });
    notes.says(&order, json!({ "state": "succeeded", "result": result })).await;
    let d = server.finish(deployment).await;
    assert_eq!(d["status"], "ready", "{d}");
    let after = server.rest().await;
    assert_eq!(after.names(), ["db", "web"]);
    assert_eq!(password_in(after.spec("web")), password_in(before.spec("web")));
    let mut runs_with: Vec<String> =
        ["db", "web"].iter().flat_map(|name| disks_of(after.spec(name))).map(|(id, _)| id.to_owned()).collect();
    runs_with.sort_unstable();
    assert_eq!(runs_with, disks_in(std::slice::from_ref(&order)));
    assert_eq!(messages(server, notes.environment().await).await, lost(false));

    // There is nothing to go back to, and the next backup is one of this server.
    let (restore, _) = notes.comes_back("done").await;
    assert_eq!(restore["backup_id"], json!(backup));
    let page = notes.page().await;
    assert_eq!((&page["reason"], &page["undo_until"]), (&Value::Null, &Value::Null), "{page}");
    let r = server.app.delete(&notes.path("restore"), &owner.auth).await;
    r.assert(StatusCode::CONFLICT, "no_rollback_target");
    let update = server.update(notes.project, json!({ "compose": second })).await;
    server.settle().await;
    server.run().await;
    server.settle().await;
    let next = notes.order("disks.backup").await;
    assert_ne!(next["params"]["set_id"], of["set_id"]);
    notes.saves(&next, 50_000_000).await;
    assert_eq!(server.finish(update).await["status"], "ready");
}

#[tokio::test]
async fn a_storage_that_does_not_answer_is_asked_again() {
    let mut notes = BackedUp::start().await;
    notes.back_up(50_000_000).await;
    notes.loses_its_server().await;
    let server = &notes.server;
    let fails = async |why: &str| {
        notes.tick().await;
        let order = notes.order("disks.restore").await;
        notes.says(&order, json!({ "state": "failed", "message": why })).await;
        let (_, deployment) = notes.comes_back("failed").await;
        let d = server.finish(deployment).await;
        assert_eq!((&d["status"], &d["status_message"]), (&json!("failed"), &json!("restore_failed")), "{d}");
        assert_eq!(d["status_detail"], why);
        notes.tick().await;
        assert!(notes.orders("disks.restore").await.is_empty());
    };
    let an_hour_later = async || {
        let later = "UPDATE app_restores SET finished_at = finished_at - interval '1 hour'";
        sqlx::query(later).execute(&server.app.owner_db).await.unwrap();
    };

    fails("storage_unreachable: the backup storage does not answer").await;
    an_hour_later().await;
    // Nobody can read them any more: that does not get better by itself.
    fails("damaged: a block of this backup is not as it was written").await;
    an_hour_later().await;
    notes.tick().await;
    assert!(notes.orders("disks.restore").await.is_empty());

    // A person says that it begins anew.
    notes.is_refused(json!({})).await;
    let (environment, auth) = (notes.environment().await, &server.owner.auth);
    let r = server.app.post(&format!("/v1/environments/{environment}/restart"), auth, json!({})).await;
    r.assert(StatusCode::CONFLICT, "disks_lost");
    let d = server.finish(server.update(notes.project, json!({ "empty_disks": true })).await).await;
    assert_eq!(d["status"], "ready", "{d}");
    assert_eq!(server.rest().await.names(), ["db", "web"]);
    assert_eq!(messages(server, environment).await, lost(false));
    notes.tick().await;
    assert!(notes.orders("disks.restore").await.is_empty());
    assert_eq!(notes.page().await["reason"], Value::Null);
}

#[tokio::test]
async fn a_person_chooses_another_backup_after_a_lost_server() {
    let mut notes = BackedUp::start().await;
    let backup = notes.back_up(50_000_000).await;
    let update = json!({ "compose": notes.server.file(&second_version()), "without_backup": true });
    let update = notes.server.update(notes.project, update).await;
    assert_eq!(notes.server.finish(update).await["status"], "ready");
    notes.server.rest().await;
    notes.back_up(50_000_000).await;
    let config = notes.server.app.state.config.clone();
    assert_eq!(notes.server.restored(config).await.disk_lost, 1);
    notes.server.node.version = "0.7.0-sim".to_owned();
    notes.server.run().await;
    let (server, owner) = (&notes.server, &notes.server.owner);
    let deployments = format!("/v1/environments/{}/deployments", notes.environment().await);
    let versions = async || server.app.get(&deployments, &owner.auth).await.body["data"].as_array().unwrap().len();

    // It is on its way, and somebody wants another one.
    notes.tick().await;
    let order = notes.order("disks.restore").await;
    let (_, deployment) = notes.comes_back("running").await;
    let r = notes.asks(&owner.auth, json!({ "backup_id": backup })).await;
    r.assert(StatusCode::CONFLICT, "deployment_in_progress");
    let r = server.app.post_empty(&format!("/v1/deployments/{deployment}/cancel"), &owner.auth).await;
    r.assert(StatusCode::OK, "");
    notes.fills(&order).await;
    let made = versions().await;
    for _ in 0..2 {
        server.settle().await;
        notes.tick().await;
    }
    assert_eq!(versions().await, made, "nobody helps by itself any more");
    assert!(server.rest().await.names().is_empty());

    // The version of then comes with it. It had no `uploads`.
    let r = notes.asks(&owner.auth, json!({ "backup_id": backup })).await;
    r.assert(StatusCode::CREATED, "");
    assert_eq!((&r.body["kept_disks"], &r.body["empty_disks"]), (&json!([]), &json!([])));
    let order = notes.order("disks.restore").await;
    assert_eq!(order["params"]["backup_id"], json!(backup));
    notes.fills(&order).await;
    let d = server.finish(r.id_at("/deployment_id")).await;
    assert_eq!(d["status"], "ready", "{d}");
    let after = server.rest().await;
    assert!(after.spec("web")["image"].as_str().unwrap().contains("/acme/web:1@"), "{}", after.spec("web"));
    let (data, _) = disks_of(after.spec("db"))[0];
    assert!(disks_in(&[order]).contains(&data.to_owned()));
    assert_eq!(notes.page().await["undo_until"], Value::Null);
}

#[tokio::test]
async fn beginning_anew_needs_a_yes_in_production() {
    let mut notes = BackedUp::start().await;
    notes.loses_its_server().await;
    let (server, owner) = (&notes.server, &notes.server.owner);
    let scopes = ["projects:read", "deployments:write"];
    let (_, token) = server.app.create_token(&owner.auth, owner.workspace_id, &scopes, None).await;
    let r = server.app.post(&notes.path("update"), &token, json!({ "empty_disks": true })).await;
    r.assert(StatusCode::CREATED, "");
    let update = r.id_at("/deployment_id");
    let d = server.finish(update).await;
    assert_eq!(d["status"], "awaiting_approval", "{d}");
    let approval = format!("/v1/approvals/{}", d["approval_id"].as_str().unwrap());
    let seen = server.app.get(&approval, &owner.auth).await;
    let words = seen.body["resource"]["detail"].as_str().unwrap();
    let said = ": with empty disks, because its own went with a lost server: whoever opens it first owns it; ";
    assert!(words.contains(said), "{words}");
    server.app.post_empty(&format!("{approval}/approve"), &owner.auth).await.assert(StatusCode::OK, "");
    assert_eq!(server.finish(update).await["status"], "ready");
    assert_eq!(server.rest().await.names(), ["db", "web"]);
}
