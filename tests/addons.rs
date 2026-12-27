//! Add-ons (contract addons.md): what the catalogue has for a project beside its own services. The test plays the
//! server and the catalogue as in `apps.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;

use common::server::{Server, digest, disks_of, image};
use common::{Auth, Resp};
use http::StatusCode;
use serde_json::{Value, json};
use uuid::Uuid;

/// One service with a password that is made for it, a question, and a disk.
const CACHE: &str = "
services:
  store:
    image: REGISTRY/acme/cache:8
    environment:
      PASSWORD: ${CACHE_PASSWORD}
      MEMORY: ${MEMORY:-64}
    volumes: [data:/data]
    healthcheck: { test: [CMD, cache-cli, ping], interval: 5s, timeout: 5s, retries: 10 }
volumes:
  data:
";

/// Two services, of which the first finds the second by its name in the file.
const QUEUE: &str = "
services:
  broker:
    image: REGISTRY/acme/queue:3
    environment: { SECRET: '${QUEUE_SECRET}', DISK: 'disk:7000' }
    depends_on: [disk]
  disk:
    image: REGISTRY/acme/disk:2
    volumes: [data:/data]
volumes:
  data:
";

/// An app of its own, which has nothing for a project.
const PAGE: &str = "
services:
  web:
    image: REGISTRY/acme/page:1
    ports: ['8080:3000']
";

fn entry(server: &Server, slug: &str, name: &str, file: &str, more: Value) -> Value {
    let mut settings = json!({
        "name": name, "description": "Something for a project", "category": "development", "tags": ["test"],
        "website": "https://apps.example.com", "source": "https://github.com/example/apps", "memory": 80,
    });
    settings.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
    server.entry(slug, "000000000001", &server.file(file), settings)
}

fn cache(server: &Server) -> Value {
    let more = json!({
        "values": {
            "CACHE_PASSWORD": { "generate": "password" },
            "MEMORY": { "ask": "How much it may keep, in MB", "type": "number" },
        },
        "gives": { "CACHE_LIMIT": "${MEMORY}", "CACHE_URL": "cache://:${CACHE_PASSWORD}@${name}:6379" },
    });
    entry(server, "cache", "Cache", CACHE, more)
}

fn queue(server: &Server) -> Value {
    let more = json!({
        "values": { "QUEUE_SECRET": { "generate": "hex" } },
        "gives": { "QUEUE_DISK": "${name.disk}:7000", "QUEUE_URL": "queue://${QUEUE_SECRET}@${name}:4222" },
    });
    entry(server, "queue", "Queue", QUEUE, more)
}

fn page(server: &Server) -> Value {
    entry(server, "page", "Page", PAGE, json!({ "web": [{ "service": "web", "port": 3000 }] }))
}

/// A project of somebody's own code, and a catalogue with something to add to it.
struct Shop {
    server: Server,
    project: Uuid,
    production: Uuid,
}

impl Shop {
    async fn start() -> Self {
        let server = Server::start().await;
        server.offers(&[cache(&server), queue(&server), page(&server)]).await;
        let owner = &server.owner;
        let (project, production) = server.app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
        Self { server, project, production }
    }

    /// The add-ons of its production environment.
    fn path(&self) -> String {
        format!("/v1/environments/{}/addons", self.production)
    }

    async fn wants(&self, auth: &Auth, body: Value) -> Resp {
        self.server.app.post(&self.path(), auth, body).await
    }

    /// What somebody is told who only asks.
    async fn check(&self, body: Value) -> Resp {
        self.server.app.post(&format!("{}/check", self.path()), &self.server.owner.auth, body).await
    }

    /// The owner adds something, and it runs.
    async fn adds(&self, body: Value) -> Uuid {
        let r = self.wants(&self.server.owner.auth, body).await;
        r.assert(StatusCode::CREATED, "");
        self.ready(r.id_at("/latest_deployment/id")).await;
        r.id_at("/id")
    }

    async fn ready(&self, deployment: Uuid) -> Value {
        let d = self.server.finish(deployment).await;
        assert_eq!(d["status"], "ready", "{d}");
        d
    }

    async fn seen(&self, id: Uuid) -> Value {
        let r = self.server.app.get(&format!("/v1/addons/{id}"), &self.server.owner.auth).await;
        r.assert(StatusCode::OK, "");
        r.body
    }

    async fn changes(&self, id: Uuid, body: Value) -> Resp {
        self.server.app.patch(&format!("/v1/addons/{id}"), &self.server.owner.auth, body).await
    }

    /// What it gives with the passwords, by the names in the project. One account can ask ten times in a row.
    async fn gives(&self, id: Uuid) -> BTreeMap<String, String> {
        let path = format!("/v1/addons/{id}/variables/reveal");
        let r = self.server.app.post_empty(&path, &self.server.owner.auth).await;
        r.assert(StatusCode::OK, "");
        let of = |v: &Value| (v["key"].as_str().unwrap().to_owned(), v["value"].as_str().unwrap().to_owned());
        r.body["data"].as_array().unwrap().iter().map(of).collect()
    }

    /// The project's own code: one service.
    fn code(&self, service: &str) -> Value {
        let image = format!("{}/acme/site@{}", self.server.registry.host, digest(&image("acme/site").0));
        let config = format!("[services.{service}]\nkind = \"web\"\n");
        json!({ "source": { "type": "images", "images": { service: image }, "config": config } })
    }

    /// Deploys it as `web`, and answers with the deployment once it serves.
    async fn deploys(&self, environment: Uuid) -> Uuid {
        let path = format!("/v1/environments/{environment}/deployments");
        let r = self.server.app.post(&path, &self.server.owner.auth, self.code("web")).await;
        r.assert(StatusCode::CREATED, "");
        self.ready(r.id_at("/id")).await;
        r.id_at("/id")
    }

    /// The variables in the container of such a deployment.
    async fn has(&self, deployment: Uuid) -> Value {
        let r = self.server.node.desired(0, 0).await;
        r.assert(200, "");
        let instances = r.body["instances"].as_array().unwrap().iter();
        let of: Vec<_> = instances.filter(|i| i["spec"]["service"]["deployment_id"] == json!(deployment)).collect();
        assert_eq!(of.len(), 1, "{}", r.body);
        of[0]["spec"]["secret_env"].clone()
    }
}

/// What a list has under one name, in its order.
fn each<'a>(list: &'a Value, name: &str) -> Vec<&'a str> {
    list.as_array().unwrap().iter().map(|of| of[name].as_str().unwrap()).collect()
}

/// The fields of a request that are wrong, and why.
#[track_caller]
fn wrong(r: &Resp) -> Vec<(&str, &str)> {
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    each(&r.body["errors"], "field").into_iter().zip(each(&r.body["errors"], "code")).collect()
}

#[tokio::test]
async fn what_is_added_runs_beside_the_projects_own_code() {
    let shop = Shop::start().await;
    let (server, project, production) = (&shop.server, shop.project, shop.production);
    let (app, owner) = (&server.app, &server.owner.auth);

    // What it would make is said before anything is made.
    let r = shop.check(json!({ "slug": "cache" })).await;
    r.assert(StatusCode::OK, "");
    let gives = json!([
        { "name": "CACHE_LIMIT", "key": "CACHE_LIMIT", "text": "64" },
        { "name": "CACHE_URL", "key": "CACHE_URL", "text": "cache://:••••••••@cache:6379" },
    ]);
    assert_eq!((&r.body["name"], &r.body["errors"], &r.body["gives"]), (&json!("cache"), &json!([]), &gives));
    assert_eq!((&r.body["memory_mb"], &r.body["web"]), (&json!(80), &json!([])), "{}", r.text);
    assert_eq!(app.get(&shop.path(), owner).await.body, json!({ "data": [] }));

    // It is there at once, and runs a moment later.
    let r = shop.wants(owner, json!({ "slug": "cache" })).await;
    r.assert(StatusCode::CREATED, "");
    let (id, deployment) = (r.id_at("/id"), r.id_at("/latest_deployment/id"));
    assert_eq!((&r.body["deployment_id"], &r.body["variables"]), (&Value::Null, &gives), "{}", r.text);
    let d = shop.ready(deployment).await;
    let addon = json!({ "id": id, "name": "cache" });
    assert_eq!((&d["project_id"], &d["environment_id"]), (&json!(project), &json!(production)), "{d}");
    assert_eq!(d["addon"], addon);

    let seen = shop.seen(id).await;
    for (key, expected) in [
        ("project_id", json!(project)),
        ("environment_id", json!(production)),
        ("slug", json!("cache")),
        ("name", json!("cache")),
        ("title", json!("Cache")),
        ("revision", json!("000000000001")),
        ("update", Value::Null),
        ("variables", gives),
        ("previews", json!("own")),
        ("memory_mb", json!(80)),
        ("deployment_id", json!(deployment)),
        ("latest_deployment", Value::Null),
        ("removed_at", Value::Null),
    ] {
        assert_eq!(seen[key], expected, "{key}: {seen}");
    }
    assert_eq!(app.get(&shop.path(), owner).await.body, json!({ "data": [seen] }));
    assert_eq!(
        (each(&seen["services"], "service_name"), each(&seen["services"], "compose_name")),
        (vec!["cache"], vec!["store"])
    );
    assert_eq!(
        (&seen["volumes"][0]["name"], &seen["volumes"][0]["service_names"]),
        (&json!("data"), &json!(["cache"]))
    );
    let question = &seen["questions"][0];
    assert_eq!((&question["name"], &question["default"]), (&json!("MEMORY"), &json!("64")), "{seen}");

    // Its container stands in the project's own network, under the add-on's name alone.
    let asked = server.asked().await;
    assert_eq!(asked.names(), ["cache"]);
    let spec = asked.spec("cache");
    assert_eq!(spec["stack"], json!({ "id": production, "names": ["cache"] }));
    assert_eq!(spec["isolation"]["group"], json!(production));
    assert_eq!(disks_of(spec), [(seen["volumes"][0]["id"].as_str().unwrap(), "/data")]);

    // The project's own services have what it gives from their next start on, and nobody writes over it.
    let password = spec["secret_env"]["PASSWORD"].as_str().unwrap();
    let url = format!("cache://:{password}@cache:6379");
    let given = BTreeMap::from([("CACHE_LIMIT".to_owned(), "64".to_owned()), ("CACHE_URL".to_owned(), url.clone())]);
    assert_eq!(shop.gives(id).await, given);
    let own = shop.deploys(production).await;
    let has = shop.has(own).await;
    assert_eq!((&has["CACHE_URL"], &has["CACHE_LIMIT"]), (&json!(url), &json!("64")));
    let variables = app.get(&format!("/v1/environments/{production}/variables"), owner).await;
    let of_it: Vec<_> = variables.body["data"].as_array().unwrap().iter().filter(|v| v["addon"] == addon).collect();
    assert_eq!(
        of_it.iter().map(|v| (&v["key"], &v["managed"])).collect::<Vec<_>>(),
        [(&json!("CACHE_LIMIT"), &json!(true)), (&json!("CACHE_URL"), &json!(true)),]
    );
    let r =
        app.put(&format!("/v1/environments/{production}/variables/CACHE_URL"), owner, json!({ "value": "x" })).await;
    r.assert(StatusCode::CONFLICT, "variable_managed");

    // Its services run in the environment that it was added to. The project's own list and its deployments have none
    // of them.
    let services = server.services(production).await;
    let mut all: Vec<_> = services.iter().map(|s| (s["service_name"].as_str().unwrap(), &s["addon"])).collect();
    all.sort_by_key(|(name, _)| *name);
    assert_eq!(all, [("cache", &addon), ("web", &Value::Null)]);
    assert!(services.iter().all(|s| s["environment_id"] == json!(production)), "{services:?}");
    let services = app.get(&format!("/v1/projects/{project}/services"), owner).await;
    assert_eq!(each(&services.body["data"], "name"), ["web"]);
    let deployments = format!("/v1/environments/{production}/deployments");
    let (theirs, its) = (json!([own]), json!([deployment]));
    for (path, expected) in [(deployments.clone(), theirs), (format!("{deployments}?addon_id={id}"), its)] {
        let r = app.get(&path, owner).await;
        r.assert(StatusCode::OK, "");
        assert_eq!(json!(each(&r.body["data"], "id")), expected, "{path}");
    }
    app.get(&format!("{deployments}?addon_id={}", Uuid::now_v7()), owner)
        .await
        .assert(StatusCode::NOT_FOUND, "not_found");
}

// ------------------------------------------------------------------ names

#[tokio::test]
async fn no_two_things_of_a_project_have_one_name() {
    let shop = Shop::start().await;
    let (app, owner) = (&shop.server.app, &shop.server.owner.auth);
    shop.adds(json!({ "slug": "cache" })).await;

    // The next one is called something else, and so are its variables.
    let second = shop.adds(json!({ "slug": "cache" })).await;
    let seen = shop.seen(second).await;
    assert_eq!(seen["name"], "cache-2");
    assert_eq!(each(&seen["variables"], "key"), ["CACHE_2_CACHE_LIMIT", "CACHE_2_CACHE_URL"]);
    assert_eq!(shop.server.asked().await.names(), ["cache", "cache-2"]);
    let given = shop.gives(second).await;
    assert!(given["CACHE_2_CACHE_URL"].ends_with("@cache-2:6379"), "it leads to the second one");

    // A name that somebody wants: whoever asks is told at its field that it is taken.
    let taken = json!({ "slug": "cache", "name": "cache" });
    assert_eq!(wrong(&shop.check(taken.clone()).await), [("name", "taken")]);
    shop.wants(owner, taken).await.assert(StatusCode::CONFLICT, "name_taken");
    let wished = json!({ "slug": "cache", "name": "sessions", "variables": { "CACHE_URL": "SESSIONS" } });
    let r = shop.check(wished).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(each(&r.body["gives"], "key"), ["SESSIONS_CACHE_LIMIT", "SESSIONS"]);
    assert_eq!(r.body["gives"][1]["text"], "cache://:••••••••@sessions:6379");

    // The project's own services keep away from the names of both, and an add-on from theirs.
    let services = format!("/v1/projects/{}/services", shop.project);
    let deployments = format!("/v1/environments/{}/deployments", shop.production);
    for name in ["cache", "cache-2"] {
        let r = app.post(&services, owner, json!({ "name": name, "kind": "worker" })).await;
        r.assert(StatusCode::CONFLICT, "name_taken");
        app.post(&deployments, owner, shop.code(name)).await.assert(StatusCode::CONFLICT, "name_taken");
    }
    shop.deploys(shop.production).await;
    shop.wants(owner, json!({ "slug": "cache", "name": "web" })).await.assert(StatusCode::CONFLICT, "name_taken");
}

#[tokio::test]
async fn one_of_several_services_brings_the_names_of_its_file() {
    let shop = Shop::start().await;
    let (app, owner) = (&shop.server.app, &shop.server.owner.auth);
    let id = shop.adds(json!({ "slug": "queue", "name": "jobs" })).await;
    let seen = shop.seen(id).await;
    let mut names = each(&seen["services"], "service_name");
    names.sort_unstable();
    assert_eq!(names, ["jobs", "jobs-disk"]);

    // Each finds the other as the file says, and the project finds both under the add-on's name.
    let asked = shop.server.asked().await;
    assert_eq!(asked.names(), ["jobs", "jobs-disk"]);
    let stack = |name: &str| asked.spec(name)["stack"].clone();
    assert_eq!(stack("jobs"), json!({ "id": shop.production, "names": ["jobs", "broker"] }));
    assert_eq!(stack("jobs-disk"), json!({ "id": shop.production, "names": ["jobs-disk", "disk"] }));
    let given = shop.gives(id).await;
    let secret = asked.spec("jobs")["secret_env"]["SECRET"].as_str().unwrap();
    assert_eq!(given["QUEUE_URL"], format!("queue://{secret}@jobs:4222"));
    assert_eq!(given["QUEUE_DISK"], "jobs-disk:7000");

    // The names of its file are the same whatever it is called, so no second one has room beside it.
    let r = shop.check(json!({ "slug": "queue" })).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(
        (&r.body["name"], each(&r.body["errors"], "code")),
        (&json!("queue"), vec!["not_allowed"]),
        "{}",
        r.text
    );
    shop.wants(owner, json!({ "slug": "queue" })).await.assert(StatusCode::CONFLICT, "name_taken");
    let r = app.post(
        &format!("/v1/projects/{}/services", shop.project),
        owner,
        json!({ "name": "disk", "kind": "worker" }),
    );
    r.await.assert(StatusCode::CONFLICT, "name_taken");
}

#[tokio::test]
async fn where_nothing_can_be_added() {
    let shop = Shop::start().await;
    let (server, app, owner) = (&shop.server, &shop.server.app, &shop.server.owner.auth);
    for (body, expected) in [
        (json!({}), vec![("slug", "required")]),
        (json!({ "slug": "gone" }), vec![("slug", "not_found")]),
        (json!({ "slug": "page" }), vec![("slug", "not_allowed")]),
        (
            json!({ "slug": "cache", "name": "Cache", "previews": "some" }),
            vec![("previews", "invalid_value"), ("name", "invalid_format")],
        ),
        (json!({ "slug": "cache", "values": { "MEMORY": "much" } }), vec![("values.MEMORY", "invalid_format")]),
        (json!({ "slug": "cache", "values": { "OTHER": "1" } }), vec![("values.OTHER", "unknown")]),
        (json!({ "slug": "cache", "variables": { "OTHER": "A" } }), vec![("variables.OTHER", "unknown")]),
        (json!({ "slug": "cache", "variables": { "CACHE_URL": "PORT" } }), vec![("variables.CACHE_URL", "taken")]),
    ] {
        assert_eq!(wrong(&shop.wants(owner, body.clone()).await), expected, "{body}");
    }
    assert_eq!(app.get(&shop.path(), owner).await.body, json!({ "data": [] }), "nothing was made for any of them");

    // An app is a project of its own, and its file says what belongs to it.
    let cache = || json!({ "slug": "cache" });
    let file = server.file(PAGE);
    let (_, of_an_app, _) = server.install(json!({ "compose": file, "name": "Page" })).await;
    let preview = app.create_environment(owner, shop.project, "try").await;
    for (environment, code) in [(of_an_app, "conflict"), (preview, "not_in_preview")] {
        for path in ["addons", "addons/check"] {
            let r = app.post(&format!("/v1/environments/{environment}/{path}"), owner, cache()).await;
            r.assert(StatusCode::CONFLICT, code);
        }
    }

    // Ten are the most. A project that has one does not become an app any more.
    for n in 1..=10 {
        let r = shop.wants(owner, cache()).await;
        r.assert(StatusCode::CREATED, "");
        assert_eq!(r.body["name"], if n == 1 { "cache".to_owned() } else { format!("cache-{n}") });
    }
    shop.wants(owner, cache()).await.assert(StatusCode::CONFLICT, "addon_limit_reached");
    shop.check(cache()).await.assert(StatusCode::CONFLICT, "addon_limit_reached");
    let source = json!({ "source": { "type": "compose", "compose": file } });
    let r = app.post(&format!("/v1/environments/{}/deployments", shop.production), owner, source).await;
    r.assert(StatusCode::CONFLICT, "conflict");
}

// ------------------------------------------------------------------ changes

#[tokio::test]
async fn a_new_answer_starts_it_anew_and_a_new_name_does_not() {
    let shop = Shop::start().await;
    let (server, production) = (&shop.server, shop.production);
    let id = shop.adds(json!({ "slug": "cache" })).await;
    let before = shop.gives(id).await;
    let password = server.asked().await.spec("cache")["secret_env"]["PASSWORD"].clone();
    let limit = |addon: &Value| addon["variables"][0]["text"].clone();

    // A variable has another name, and nothing starts for it.
    let r = shop.changes(id, json!({ "variables": { "CACHE_URL": "STORE" } })).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["latest_deployment"], Value::Null, "{}", r.text);
    assert_eq!(each(&r.body["variables"], "key"), ["CACHE_LIMIT", "STORE"]);
    let given = shop.gives(id).await;
    assert_eq!(given.keys().collect::<Vec<_>>(), ["CACHE_LIMIT", "STORE"]);
    assert_eq!(given["STORE"], before["CACHE_URL"]);

    // Another answer: its containers are made anew, with the password of before. What it gives is what the ones that
    // serve have, until the others do.
    let r = shop.changes(id, json!({ "values": { "MEMORY": "128" } })).await;
    r.assert(StatusCode::OK, "");
    let second = r.id_at("/latest_deployment/id");
    assert_eq!((&r.body["questions"][0]["default"], limit(&r.body)), (&json!("128"), json!("64")), "{}", r.text);
    assert_eq!(shop.gives(id).await["CACHE_LIMIT"], "64");
    shop.ready(second).await;
    let seen = shop.seen(id).await;
    assert_eq!((&seen["deployment_id"], limit(&seen)), (&json!(second), json!("128")));
    assert_eq!(shop.gives(id).await["CACHE_LIMIT"], "128");
    let asked = server.rest().await;
    assert_eq!(asked.spec("cache")["secret_env"], json!({ "PASSWORD": password, "MEMORY": "128" }));

    // The same once more changes nothing, and neither does nothing.
    for same in [json!({ "values": { "MEMORY": "128" }, "variables": { "CACHE_URL": "STORE" } }), json!({})] {
        let r = shop.changes(id, same).await;
        r.assert(StatusCode::OK, "");
        assert_eq!(r.body, seen);
    }

    // One that does not start leaves the project what it has.
    let fails = json!({ "state": "failed", "healthy": null, "message": "exit 1: out of memory" });
    server.goes.lock().unwrap().insert("cache", fails);
    let r = shop.changes(id, json!({ "values": { "MEMORY": "1" } })).await;
    let third = r.id_at("/latest_deployment/id");
    assert_eq!(server.finish(third).await["status"], "failed");
    server.goes.lock().unwrap().clear();
    let seen = shop.seen(id).await;
    assert_eq!((&seen["deployment_id"], &seen["latest_deployment"]["id"]), (&json!(second), &json!(third)));
    assert_eq!((&seen["latest_deployment"]["status"], limit(&seen)), (&json!("failed"), json!("128")));
    assert_eq!(shop.gives(id).await["CACHE_LIMIT"], "128");

    // What is written about it names what has changed, and never a value.
    let path = format!("/v1/workspaces/{}/audit", server.owner.workspace_id);
    let audit = server.app.get(&path, &server.owner.auth).await;
    let events = audit.body["data"].as_array().unwrap().iter();
    let about: Vec<_> = events.filter(|event| event["resource"]["type"] == "addon").collect();
    let changed: Vec<_> = about.iter().filter(|event| event["action"] == "addon.changed").collect();
    assert_eq!(changed.len(), 3, "{about:?}");
    let resource = json!({ "type": "addon", "id": id, "name": "cache" });
    assert!(about.iter().all(|event| event["resource"] == resource), "{about:?}");
    assert!(about.iter().all(|event| event["metadata"]["environment_id"] == json!(production)), "{about:?}");
    assert!(!audit.text.contains(password.as_str().unwrap()));
}

#[tokio::test]
async fn what_nobody_can_change() {
    let shop = Shop::start().await;
    let id = shop.adds(json!({ "slug": "cache" })).await;
    shop.server.sets(shop.production, "OWN", Some("of the project")).await;
    let seen = shop.seen(id).await;
    for (body, field, code) in [
        // The disk was made with this password.
        (json!({ "values": { "CACHE_PASSWORD": "my-own-password" } }), "values.CACHE_PASSWORD", "not_allowed"),
        (json!({ "values": { "MEMORY": "much" } }), "values.MEMORY", "invalid_format"),
        (json!({ "values": { "OTHER": "1" } }), "values.OTHER", "unknown"),
        (json!({ "variables": { "OTHER": "A" } }), "variables.OTHER", "unknown"),
        (json!({ "variables": { "CACHE_URL": "OWN" } }), "variables.CACHE_URL", "taken"),
        (json!({ "variables": { "CACHE_URL": "CACHE_LIMIT" } }), "variables.CACHE_URL", "taken"),
        (json!({ "variables": { "CACHE_URL": "1A" } }), "variables.CACHE_URL", "invalid_format"),
        (json!({ "previews": "some" }), "previews", "invalid_value"),
    ] {
        assert_eq!(wrong(&shop.changes(id, body.clone()).await), [(field, code)], "{body}");
    }
    assert_eq!(shop.seen(id).await, seen);
    let r = shop.changes(id, json!({ "previews": "none" })).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["previews"], "none");
    shop.server
        .app
        .patch(&format!("/v1/addons/{}", Uuid::now_v7()), &shop.server.owner.auth, json!({}))
        .await
        .assert(StatusCode::NOT_FOUND, "not_found");
}

/// Each release takes the variables as they are when it begins, whatever version of the code it brings.
#[tokio::test]
async fn a_version_of_before_has_the_variables_of_now() {
    let shop = Shop::start().await;
    let (app, owner) = (&shop.server.app, &shop.server.owner.auth);
    let first = shop.deploys(shop.production).await;
    assert_eq!(shop.has(first).await["CACHE_URL"], Value::Null);
    let id = shop.adds(json!({ "slug": "cache" })).await;
    let url = json!(shop.gives(id).await["CACHE_URL"]);
    let second = shop.deploys(shop.production).await;
    assert_eq!(shop.has(second).await["CACHE_URL"], url);

    // Back to the code that knows nothing of it.
    let r = app.post_empty(&format!("/v1/environments/{}/rollback", shop.production), owner).await;
    r.assert(StatusCode::CREATED, "");
    assert_eq!(r.body["source"]["deployment_id"], json!(first));
    shop.ready(r.id_at("/id")).await;
    assert_eq!(shop.has(r.id_at("/id")).await["CACHE_URL"], url);

    // Code that comes from a preview, once the variable has another name.
    shop.changes(id, json!({ "variables": { "CACHE_URL": "STORE" } })).await.assert(StatusCode::OK, "");
    let preview = app.create_environment(owner, shop.project, "try").await;
    let tried = shop.deploys(preview).await;
    let r = app.post_empty(&format!("/v1/deployments/{tried}/promote"), owner).await;
    r.assert(StatusCode::CREATED, "");
    shop.ready(r.id_at("/id")).await;
    let has = shop.has(r.id_at("/id")).await;
    assert_eq!((&has["STORE"], &has["CACHE_URL"]), (&url, &Value::Null));
}
