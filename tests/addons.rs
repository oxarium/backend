//! Add-ons (contract addons.md): what the catalogue has for a project beside its own services. The test plays the
//! server and the catalogue as in `apps.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::s3::FakeS3;
use common::server::{DATABASES, Server, digest, disks_of, image, storage};
use common::{Auth, Resp, routes};
use data_encoding::BASE64;
use http::{Method, StatusCode};
use oxarium_backend::apps::backups;
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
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

/// One with a database that the server has for it.
const TRACKER: &str = "
services:
  tracker:
    image: REGISTRY/acme/tracker:1
    environment: { DATABASE_URL: 'postgres://tracker:${DB_PASSWORD}@db:5432/tracker' }
    depends_on: [db]
  db:
    image: postgres:18.7-alpine
    environment: { POSTGRES_USER: tracker, POSTGRES_PASSWORD: '${DB_PASSWORD}', POSTGRES_DB: tracker }
    volumes: [db:/var/lib/postgresql]
volumes:
  db:
";

/// One that asks for a secret, and for an address that may have a password in it.
const RELAY: &str = "
services:
  relay:
    image: REGISTRY/acme/relay:4
    environment:
      LICENSE: ${LICENSE}
      UPSTREAM: ${UPSTREAM:-https://relay.example.com}
      REGION: ${REGION:-eu}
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

/// A newer version of it: another image, one variable more, and what `more` has after its service.
fn newer_cache(server: &Server, more: &str) -> Value {
    let mut settings = cache(server)["settings"].clone();
    settings["gives"]["CACHE_HOST"] = json!("${name}");
    let file = CACHE.replace("cache:8", "cache:9").replace("\nvolumes:\n", &format!("\n{more}volumes:\n"));
    server.entry("cache", "000000000002", &server.file(&file), settings)
}

/// One that is spoken to as Redis: code that knows it wants the parts of its address.
fn redis(server: &Server) -> Value {
    let more = json!({
        "values": {
            "CACHE_PASSWORD": { "generate": "password" },
            "MEMORY": { "ask": "How much it may keep, in MB", "type": "number" },
        },
        "gives": { "REDIS_URL": "redis://default:${CACHE_PASSWORD}@${name}:6379" },
    });
    entry(server, "redis", "Redis", CACHE, more)
}

/// One whose address names a database.
fn mysql(server: &Server) -> Value {
    let more = json!({
        "values": {
            "CACHE_PASSWORD": { "generate": "password" },
            "MEMORY": { "ask": "How much it may keep, in MB", "type": "number" },
        },
        "gives": { "MYSQL_HOST": "${name}", "MYSQL_URL": "mysql://app:${CACHE_PASSWORD}@${name}:3306/app?ssl=no" },
    });
    entry(server, "mysql", "MySQL", CACHE, more)
}

fn queue(server: &Server) -> Value {
    let more = json!({
        "values": { "QUEUE_SECRET": { "generate": "hex" } },
        "gives": { "QUEUE_DISK": "${name.disk}:7000", "QUEUE_URL": "queue://${QUEUE_SECRET}@${name}:4222" },
    });
    entry(server, "queue", "Queue", QUEUE, more)
}

fn tracker(server: &Server) -> Value {
    let more = json!({
        "managed": { "db": "postgres" },
        "values": { "DB_PASSWORD": { "generate": "password" } },
        "gives": { "TRACKER_URL": "http://${name}:9000" },
    });
    entry(server, "tracker", "Tracker", TRACKER, more)
}

/// `needs`: it does not run without the secret.
fn relay(server: &Server, slug: &str, needs: bool) -> Value {
    let more = json!({
        "values": {
            "LICENSE": { "ask": "The key of your license", "type": "secret", "optional": !needs },
            "UPSTREAM": { "ask": "Where it sends everything", "type": "url" },
            "REGION": { "ask": "Where it is", "type": "text" },
        },
        "gives": { "RELAY_URL": "http://${name}:8000" },
    });
    entry(server, slug, "Relay", RELAY, more)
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
        Self::on(Server::start().await).await
    }

    async fn on(mut server: Server) -> Self {
        // The first agent that lets the project's own services into the network of what is added.
        server.node.version = "0.8.0-sim".to_owned();
        server.run().await;
        server.offers(&[cache(&server), queue(&server), tracker(&server), page(&server)]).await;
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

    /// Somebody removes it who knows what it is called.
    async fn removes(&self, auth: &Auth, id: Uuid) -> Resp {
        let name = self.seen(id).await["name"].clone();
        self.server.app.delete_json(&format!("/v1/addons/{id}"), auth, json!({ "confirm_name": name })).await
    }

    async fn recovers(&self, auth: &Auth, id: Uuid) -> Resp {
        self.server.app.post_empty(&format!("/v1/addons/{id}/recover"), auth).await
    }

    /// Somebody says yes to what waits for it. That is possible once.
    async fn approves(&self, approval: &Value) {
        let path = format!("/v1/approvals/{}/approve", approval.as_str().unwrap());
        let owner = &self.server.owner.auth;
        self.server.app.post_empty(&path, owner).await.assert(StatusCode::OK, "");
        self.server.app.post_empty(&path, owner).await.assert(StatusCode::CONFLICT, "approval_not_pending");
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

    /// Deploys it for a branch, which has a preview from then on: (that one, the deployment).
    async fn branch(&self, name: &str) -> (Uuid, Uuid) {
        let mut code = self.code("web");
        code["preview"] = json!({ "branch": name });
        let path = format!("/v1/environments/{}/deployments", self.production);
        let r = self.server.app.post(&path, &self.server.owner.auth, code).await;
        r.assert(StatusCode::CREATED, "");
        (r.id_at("/environment_id"), r.id_at("/id"))
    }

    /// What was added to an environment, by its names there.
    async fn all(&self, environment: Uuid) -> BTreeMap<String, Uuid> {
        let r = self.server.app.get(&format!("/v1/environments/{environment}/addons"), &self.server.owner.auth).await;
        r.assert(StatusCode::OK, "");
        let named = |addon: &Value| {
            (addon["name"].as_str().unwrap().to_owned(), addon["id"].as_str().unwrap().parse().unwrap())
        };
        r.body["data"].as_array().unwrap().iter().map(named).collect()
    }

    /// The containers of the project's own code, by the names of their services.
    async fn own(&self) -> BTreeMap<String, Value> {
        let r = self.server.node.desired(0, 0).await;
        r.assert(200, "");
        let named = |i: &Value| Some((i["spec"]["env"]["OXARIUM_SERVICE"].as_str()?.to_owned(), i["spec"].clone()));
        r.body["instances"].as_array().unwrap().iter().filter_map(named).collect()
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
async fn a_projects_guide_for_agents_names_them() {
    let shop = Shop::start().await;
    let guide = async |environment: Uuid| {
        let path = format!("/v1/projects/{}/agents.md?environment_id={environment}", shop.project);
        let r = shop.server.app.get(&path, &shop.server.owner.auth).await;
        r.assert(StatusCode::OK, "");
        r.text
    };
    let none = guide(shop.production).await;
    assert!(none.contains("## Add-ons\n\nNone yet. `oxa addons add redis` adds"), "{none}");

    let cache = shop.adds(json!({ "slug": "cache", "variables": { "CACHE_URL": "SESSIONS" } })).await;
    let some = guide(shop.production).await;
    assert!(some.contains("- `cache` (Cache): gives `CACHE_LIMIT`, `SESSIONS`\n\n`oxa addons add redis`"), "{some}");
    assert!(some.contains("- `SESSIONS` (from the add-on `cache`)\n"), "{some}");
    for password in shop.gives(cache).await.into_values().filter(|value| value.contains("://")) {
        assert!(!some.contains(&password), "{some}");
    }
    // A preview has its own, and gets no others.
    let (preview, _) = shop.branch("new-shop").await;
    let own = guide(preview).await;
    assert!(own.contains("- `cache` (Cache): gives") && !own.contains("oxa addons add"), "{own}");

    shop.removes(&shop.server.owner.auth, cache).await.assert(StatusCode::NO_CONTENT, "");
    let gone = guide(shop.production).await;
    assert!(gone.contains("None yet.") && !gone.contains("SESSIONS"), "{gone}");
}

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

/// Code that wants the parts of the address, each under a name of its own.
#[tokio::test]
async fn a_project_has_its_own_names_for_it() {
    let shop = Shop::start().await;
    let (server, app, owner) = (&shop.server, &shop.server.app, &shop.server.owner);
    server.offers(&[redis(server), mysql(server), cache(server)]).await;
    server.sets(shop.production, "TAKEN", Some("mine")).await;
    let laravel = json!({
        "DB_CONNECTION": "type:mysql", "DB_HOST": "host", "DB_PORT": "port", "DB_DATABASE": "name",
        "DB_USERNAME": "user", "DB_PASSWORD": "password", "DATABASE_URL": "url",
    });

    // Whoever asks reads them before anything is made, and hears which cannot be had.
    let r = shop.check(json!({ "slug": "mysql", "names": laravel })).await;
    r.assert(StatusCode::OK, "");
    let texts = |list: &Value| -> BTreeMap<String, String> {
        let text = |of: &Value, name: &str| of[name].as_str().unwrap().to_owned();
        list.as_array().unwrap().iter().map(|of| (text(of, "key"), text(of, "text"))).collect()
    };
    let shown = [
        ("DATABASE_URL", "mysql://app:••••••••@mysql:3306/app?ssl=no"),
        ("DB_CONNECTION", "mysql"),
        ("DB_DATABASE", "app"),
        ("DB_HOST", "mysql"),
        ("DB_PASSWORD", "••••••••"),
        ("DB_PORT", "3306"),
        ("DB_USERNAME", "app"),
    ];
    let shown = shown.map(|(key, text)| (key.to_owned(), text.to_owned()));
    assert_eq!(texts(&r.body["names"]), BTreeMap::from(shown.clone()));
    assert_eq!(r.body["names"][3], json!({ "key": "DB_HOST", "part": "host", "text": "mysql" }));
    assert_eq!(each(&r.body["gives"], "key"), ["MYSQL_HOST", "MYSQL_URL"]);
    let refused = json!({
        "slug": "redis",
        "names": {
            "1ST": "host", "DB": "name", "HOST": "where", "OK": "host", "PORT": "port", "REDIS_URL": "host",
            "TAKEN": "host",
        },
    });
    let expected = [
        ("names.1ST", "invalid_format"),
        ("names.DB", "unknown"),
        ("names.HOST", "invalid_value"),
        ("names.PORT", "taken"),
        ("names.REDIS_URL", "taken"),
        ("names.TAKEN", "taken"),
    ];
    assert_eq!(wrong(&shop.check(refused.clone()).await), expected);
    assert_eq!(wrong(&shop.wants(&owner.auth, refused).await), expected);
    let many: BTreeMap<String, &str> = (0..31).map(|n| (format!("HOST_{n}"), "host")).collect();
    let r = shop.wants(&owner.auth, json!({ "slug": "redis", "names": many })).await;
    assert_eq!(wrong(&r), [("names", "too_many")]);

    // The project's own services have them as the others, and whoever reads the passwords reads these too.
    let id = shop.adds(json!({ "slug": "mysql", "names": laravel })).await;
    assert_eq!(texts(&shop.seen(id).await["names"]), BTreeMap::from(shown));
    let given = shop.gives(id).await;
    let password = server.asked().await.spec("mysql")["secret_env"]["PASSWORD"].as_str().unwrap().to_owned();
    let url = format!("mysql://app:{password}@mysql:3306/app?ssl=no");
    let expected = [
        ("DATABASE_URL", url.as_str()),
        ("DB_CONNECTION", "mysql"),
        ("DB_DATABASE", "app"),
        ("DB_HOST", "mysql"),
        ("DB_PASSWORD", password.as_str()),
        ("DB_PORT", "3306"),
        ("DB_USERNAME", "app"),
        ("MYSQL_HOST", "mysql"),
        ("MYSQL_URL", url.as_str()),
    ];
    assert_eq!(given, BTreeMap::from(expected.map(|(key, value)| (key.to_owned(), value.to_owned()))));
    let has = shop.has(shop.deploys(shop.production).await).await;
    assert!(expected.iter().all(|(key, value)| has[key] == **value), "{has}");
    let variables = app.get(&format!("/v1/environments/{}/variables", shop.production), &owner.auth).await.body;
    let of_it = variables["data"].as_array().unwrap().iter().filter(|v| v["addon"]["id"] == json!(id));
    assert_eq!(of_it.filter(|v| v["managed"] == true).count(), expected.len(), "{variables}");

    // Others say which there are from then on, and nothing starts anew for it. What is said once stays said.
    let version = async || -> i64 {
        let version = "SELECT variables FROM environment_versions WHERE environment_id = $1";
        sqlx::query_scalar(version).bind(shop.production).fetch_one(&app.owner_db).await.unwrap()
    };
    let r = shop.changes(id, json!({ "names": { "DB_HOST": "host", "SHOP_DB": "name", "MYSQL_HOST": "host" } })).await;
    r.assert(StatusCode::OK, "");
    let (names, own) = (each(&r.body["names"], "key"), each(&r.body["variables"], "key"));
    assert_eq!((names, own), (vec!["DB_HOST", "SHOP_DB"], vec!["MYSQL_HOST", "MYSQL_URL"]));
    assert_eq!(r.body["latest_deployment"], Value::Null);
    let keys: Vec<String> = shop.gives(id).await.into_keys().collect();
    assert_eq!(keys, ["DB_HOST", "MYSQL_HOST", "MYSQL_URL", "SHOP_DB"]);
    let before = version().await;
    shop.changes(id, json!({ "names": { "DB_HOST": "host", "SHOP_DB": "name" } })).await.assert(StatusCode::OK, "");
    assert_eq!(version().await, before, "nothing is written that is there");
    let taken = shop.changes(id, json!({ "variables": { "MYSQL_URL": "SHOP_DB" } })).await;
    assert_eq!(wrong(&taken), [("variables.MYSQL_URL", "taken")], "one of its own is called so");
    let swapped = json!({ "variables": { "MYSQL_URL": "SHOP_DB" }, "names": { "MYSQL_URL": "url" } });
    shop.changes(id, swapped).await.assert(StatusCode::OK, "");
    let gives = shop.gives(id).await;
    assert_eq!((&gives["SHOP_DB"], &gives["MYSQL_URL"], gives.len()), (&url, &url, 3));
    shop.changes(id, json!({ "names": {} })).await.assert(StatusCode::OK, "");
    assert_eq!(shop.gives(id).await.into_keys().collect::<Vec<_>>(), ["MYSQL_HOST", "SHOP_DB"]);
    let audit = app.get(&format!("/v1/workspaces/{}/audit?limit=100", owner.workspace_id), &owner.auth).await;
    assert!(!audit.text.contains(&password), "{}", audit.text);
    let changed = audit.body["data"].as_array().unwrap().iter().filter(|event| event["action"] == "addon.changed");
    let named: Vec<&Value> = changed.map(|event| &event["metadata"]["names"]).collect();
    let now = [json!({}), json!({ "MYSQL_URL": "url" }), json!({ "DB_HOST": "host", "SHOP_DB": "name" })];
    assert_eq!(named, now.iter().collect::<Vec<_>>(), "{}", audit.text);
}

/// They go where it goes: into a preview, away for a day and back, and through a yes.
#[tokio::test]
async fn its_names_go_with_it() {
    let shop = Shop::start().await;
    let (server, app, owner) = (&shop.server, &shop.server.app, &shop.server.owner);
    server.offers(&[redis(server)]).await;
    let names = json!({ "CACHE_HOST": "host", "CACHE_PASSWORD": "password" });
    let (_, token) = app.create_token(&owner.auth, owner.workspace_id, &["deployments:write"], None).await;
    let detail = |r: &Resp| {
        r.assert(StatusCode::ACCEPTED, "");
        r.body["resource"]["detail"].as_str().unwrap().to_owned()
    };
    let r = shop.wants(&token, json!({ "slug": "redis", "names": names })).await;
    assert_eq!(detail(&r), "Add Redis as redis. It gives REDIS_URL, CACHE_HOST, CACHE_PASSWORD");
    shop.approves(&r.body["id"]).await;
    let id = shop.all(shop.production).await["redis"];
    let deployment = shop.seen(id).await["latest_deployment"]["id"].as_str().unwrap().parse().unwrap();
    shop.ready(deployment).await;
    assert_eq!(each(&shop.seen(id).await["names"], "key"), ["CACHE_HOST", "CACHE_PASSWORD"]);
    let path = format!("/v1/addons/{id}");
    let body = json!({ "names": { "CACHE_HOST": "host", "CACHE_PASSWORD": "password", "CACHE_PORT": "port" } });
    let r = app.patch(&path, &token, body).await;
    let own = "CACHE_HOST (host), CACHE_PASSWORD (password), CACHE_PORT (port)";
    assert_eq!(detail(&r), format!("Change redis: the project's own names for it: {own}"));
    assert_eq!(each(&shop.seen(id).await["names"], "key").len(), 2, "it goes on until somebody has said yes");
    shop.approves(&r.body["id"]).await;
    assert_eq!(each(&shop.seen(id).await["names"], "key"), ["CACHE_HOST", "CACHE_PASSWORD", "CACHE_PORT"]);
    let r = app.patch(&path, &token, json!({ "names": {} })).await;
    assert_eq!(detail(&r), "Change redis: the project's own names for it: none");

    // A preview's own has them with a password of its own.
    let (preview, _) = shop.branch("try").await;
    let its = shop.all(preview).await["redis"];
    let (given, own) = (shop.gives(id).await, shop.gives(its).await);
    assert_eq!(given.keys().collect::<Vec<_>>(), own.keys().collect::<Vec<_>>());
    assert_eq!((&own["CACHE_HOST"], &own["CACHE_PORT"]), (&"redis".to_owned(), &"6379".to_owned()));
    assert!(own["CACHE_PASSWORD"] != given["CACHE_PASSWORD"], "one for both");
    assert_eq!(own["REDIS_URL"], format!("redis://default:{}@redis:6379", own["CACHE_PASSWORD"]));

    // Away for a day, and somebody takes one of the names meanwhile. It comes back with the rest.
    let r = shop.removes(&token, id).await;
    let gone = "Remove redis. What it gives goes at once (REDIS_URL, CACHE_HOST, CACHE_PASSWORD, CACHE_PORT), and its \
                disks a day later";
    assert_eq!(detail(&r), gone);
    shop.approves(&r.body["id"]).await;
    let seen = shop.seen(id).await;
    assert_eq!((&seen["names"], &seen["variables"]), (&json!([]), &json!([])));
    server.sets(shop.production, "CACHE_PORT", Some("7000")).await;
    shop.recovers(&owner.auth, id).await.assert(StatusCode::CREATED, "");
    let back = shop.gives(id).await;
    assert_eq!(back.keys().collect::<Vec<_>>(), ["CACHE_HOST", "CACHE_PASSWORD", "REDIS_URL"]);
    assert_eq!(back["CACHE_PASSWORD"], given["CACHE_PASSWORD"]);

    // One of them says where the server is: whoever has set it works with another one, and gets none of the rest.
    shop.removes(&owner.auth, id).await.assert(StatusCode::NO_CONTENT, "");
    server.sets(shop.production, "CACHE_HOST", Some("redis.example.com")).await;
    shop.recovers(&owner.auth, id).await.assert(StatusCode::CREATED, "");
    assert_eq!(shop.gives(id).await.into_keys().collect::<Vec<_>>(), ["REDIS_URL"]);
    assert_eq!(shop.seen(id).await["names"], json!([]));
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
    let services = format!("/v1/projects/{}/services", shop.project);
    let r = app.post(&services, owner, json!({ "name": "disk", "kind": "worker" })).await;
    r.assert(StatusCode::CONFLICT, "name_taken");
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

// ------------------------------------------------------------------ who may do what

#[tokio::test]
async fn who_may_do_what_with_an_add_on() {
    let shop = Shop::start().await;
    let (app, owner, ws) = (&shop.server.app, &shop.server.owner.auth, shop.server.owner.workspace_id);
    let id = shop.adds(json!({ "slug": "cache" })).await;
    let (one, list) = (format!("/v1/addons/{id}"), shop.path());
    let (other, _) = app.create_project(owner, ws, "Other").await;
    let elsewhere = app.post("/v1/workspaces", owner, json!({ "name": "Elsewhere" })).await.id_at("/id");
    let person =
        async |ws: Uuid, role: &str| app.add_member(owner, ws, &format!("{role}@example.com"), role).await.auth;
    let token = async |scope: &str, project: Option<Uuid>| app.create_token(owner, ws, &[scope], project).await.1;
    let (reads, writes) = ("deployments:read", "deployments:write");

    let (ok, no, gone, nobody) = ((200, ""), (403, "forbidden"), (404, "not_found"), (401, "unauthenticated"));
    // What a token wants in production waits for a person.
    let waits = (202, "");
    // These get as far as to hear that its name is another, that it was not removed, and that there is no storage.
    let (mismatch, there, nowhere) = ((422, "confirmation_mismatch"), (409, "conflict"), (501, "not_supported"));
    let further = |writing: (u16, &'static str)| {
        if writing == waits { [(201, ""), mismatch, there, nowhere] } else { [writing; 4] }
    };
    for (who, auth, reading, asking, writing, passwords) in [
        ("a viewer", person(ws, "viewer").await, ok, no, no, no),
        ("a developer", person(ws, "developer").await, ok, no, no, no),
        ("a token that reads", token(reads, None).await, ok, no, no, no),
        ("a token that writes", token(writes, None).await, no, ok, waits, no),
        ("one of the project that reads", token(reads, Some(shop.project)).await, ok, no, no, no),
        ("one of the project that writes", token(writes, Some(shop.project)).await, no, ok, waits, no),
        ("one of another project that reads", token(reads, Some(other)).await, gone, gone, gone, no),
        ("one of another project that writes", token(writes, Some(other)).await, gone, gone, gone, no),
        ("somebody of another workspace", person(elsewhere, "admin").await, gone, gone, gone, gone),
        ("nobody", Auth::None, nobody, nobody, nobody, nobody),
    ] {
        let cache = || json!({ "slug": "cache" });
        let [updating, removing, recovering, saving] = further(writing);
        for (what, r, expected) in [
            ("one", app.get(&one, &auth).await, reading),
            ("all", app.get(&list, &auth).await, reading),
            ("backups", app.get(&format!("{one}/backups"), &auth).await, reading),
            ("update", app.post_empty(&format!("{one}/update"), &auth).await, updating),
            ("remove", app.delete_json(&one, &auth, json!({ "confirm_name": "it" })).await, removing),
            ("recover", app.post_empty(&format!("{one}/recover"), &auth).await, recovering),
            ("back up", app.post_empty(&format!("{one}/backups"), &auth).await, saving),
            (
                "restore",
                app.delete(&format!("{one}/restore"), &auth).await,
                // Its update waits for a yes.
                if writing == waits { (409, "deployment_in_progress") } else { writing },
            ),
            ("check", app.post(&format!("{list}/check"), &auth, cache()).await, asking),
            ("add", app.post(&list, &auth, cache()).await, writing),
            ("change", app.patch(&one, &auth, json!({ "variables": { "CACHE_LIMIT": "LIMIT" } })).await, writing),
            ("reveal", app.post_empty(&format!("{one}/variables/reveal"), &auth).await, passwords),
        ] {
            assert_eq!((r.status.as_u16(), r.code()), expected, "{who}, {what}: {}", r.text);
        }
    }
    assert_eq!(each(&shop.seen(id).await["variables"], "key"), ["CACHE_LIMIT", "CACHE_URL"], "nothing was changed");
}

#[tokio::test]
async fn whoever_reads_the_passwords_is_written_down() {
    let shop = Shop::start().await;
    let (app, owner) = (&shop.server.app, &shop.server.owner);
    let id = shop.adds(json!({ "slug": "cache" })).await;
    let r = app.post_empty(&format!("/v1/addons/{id}/variables/reveal"), &owner.auth).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.headers["cache-control"], "no-store");
    let password = shop.server.asked().await.spec("cache")["secret_env"]["PASSWORD"].as_str().unwrap().to_owned();
    let url = format!("cache://:{password}@cache:6379");
    let expected = json!([
        { "name": "CACHE_LIMIT", "key": "CACHE_LIMIT", "value": "64" },
        { "name": "CACHE_URL", "key": "CACHE_URL", "value": url },
    ]);
    assert_eq!(r.body, json!({ "data": expected }));

    let audit = app.get(&format!("/v1/workspaces/{}/audit", owner.workspace_id), &owner.auth).await;
    let newest = &audit.body["data"][0];
    assert_eq!(
        (&newest["action"], &newest["actor"]["id"]),
        (&json!("addon.credentials_revealed"), &json!(owner.account_id))
    );
    assert_eq!(newest["project_id"], json!(shop.project));
    assert_eq!(newest["metadata"]["variables"], json!(["CACHE_LIMIT", "CACHE_URL"]));
    // Nobody else is shown one: not in the add-on, the project's variables or the audit log.
    for path in [format!("/v1/addons/{id}"), shop.path(), format!("/v1/environments/{}/variables", shop.production)] {
        let r = app.get(&path, &owner.auth).await;
        r.assert(StatusCode::OK, "");
        assert!(!r.text.contains(&password), "{path}");
    }
    assert!(!audit.text.contains(&password));
}

/// Somebody says yes once: to what a token wants, or to each deployment when the project is set so.
/// Such as a look into the cache: it is a service of the project to whoever runs one.
#[tokio::test]
async fn a_command_runs_in_its_container() {
    let shop = Shop::start().await;
    let (app, server, owner) = (&shop.server.app, &shop.server, &shop.server.owner);
    let addon = shop.adds(json!({ "slug": "cache" })).await;
    let service = shop.seen(addon).await["services"][0]["service_id"].clone();
    let at = format!("/v1/environments/{}/services/{}/commands", shop.production, service.as_str().unwrap());
    let body = json!({ "command": ["cache-cli", "ping"], "wait_s": 0 });

    let (_, token) = app.create_token(&owner.auth, owner.workspace_id, &["services:exec"], None).await;
    let held = app.post(&at, &token, body.clone()).await;
    held.assert(StatusCode::ACCEPTED, "");
    let of = &held.body["resource"];
    assert_eq!((&of["project_id"], &of["environment_id"]), (&json!(shop.project), &json!(shop.production)), "{of}");
    assert_eq!((&of["addon_id"], &of["service_id"]), (&json!(addon), &service), "{of}");
    assert_eq!(of["detail"], "cache: cache-cli ping");

    let command = app.post(&at, &owner.auth, body).await;
    command.assert(StatusCode::CREATED, "");
    let order = server.order("instance.exec").await;
    assert_eq!((&order["id"], &order["params"]["command"]), (&command.body["id"], &json!(["cache-cli", "ping"])));
    let printed = json!({ "exit_code": 0, "stdout": BASE64.encode(b"PONG\n"), "stderr": "", "truncated": false });
    server.says(&order, json!({ "state": "succeeded", "result": printed })).await;
    let ended = app.get(&format!("{at}/{}", command.id_at("/id")), &owner.auth).await;
    ended.assert(StatusCode::OK, "");
    assert_eq!((&ended.body["state"], &ended.body["stdout"]), (&json!("ended"), &json!("PONG\n")), "{}", ended.text);

    let audit = app.get(&format!("/v1/workspaces/{}/audit?limit=100", owner.workspace_id), &owner.auth).await;
    for action in ["service.exec", "service.exec_ended"] {
        let events = audit.body["data"].as_array().unwrap().iter();
        let about: Vec<_> = events.filter(|event| event["action"] == action).collect();
        let [one] = about[..] else { panic!("{action}: {about:?}") };
        let (project, metadata) = (&one["project_id"], &one["metadata"]);
        let ids = (&metadata["environment_id"], &metadata["addon_id"]);
        assert_eq!((project, ids), (&json!(shop.project), (&json!(shop.production), &json!(addon))), "{one}");
    }
}

#[tokio::test]
async fn one_yes_is_enough() {
    let shop = Shop::start().await;
    let (server, app, owner) = (&shop.server, &shop.server.app, &shop.server.owner);
    let scopes = ["deployments:read", "deployments:write"];
    let (_, token) = app.create_token(&owner.auth, owner.workspace_id, &scopes, None).await;
    let settings = format!("/v1/projects/{}/deploy-settings", shop.project);
    let r = app.patch(&settings, &owner.auth, json!({ "production_deploys": "approval" })).await;
    r.assert(StatusCode::OK, "");
    let about = |approval: &Value| {
        let of = &approval["resource"];
        assert_eq!((&of["project_id"], &of["project_name"]), (&json!(shop.project), &json!("Shop")), "{approval}");
        assert_eq!((&of["environment_id"], &of["environment_kind"]), (&json!(shop.production), &json!("production")));
        (approval["action"].as_str().unwrap().to_owned(), of["addon_id"].clone(), of["detail"].clone())
    };

    // A token adds one.
    let r = shop.wants(&token, json!({ "slug": "cache", "values": { "MEMORY": "256" } })).await;
    r.assert(StatusCode::ACCEPTED, "");
    let detail = "Add Cache as cache. It gives CACHE_LIMIT, CACHE_URL. Answered: MEMORY";
    assert_eq!(about(&r.body), ("addon.add".to_owned(), Value::Null, json!(detail)));
    assert_eq!(app.get(&shop.path(), &token).await.body, json!({ "data": [] }), "nothing is made before");
    shop.approves(&r.body["id"]).await;
    let list = app.get(&shop.path(), &token).await;
    let addon = &list.body["data"][0];
    let id: Uuid = addon["id"].as_str().unwrap().parse().unwrap();
    shop.ready(addon["latest_deployment"]["id"].as_str().unwrap().parse().unwrap()).await;
    assert_eq!(shop.gives(id).await["CACHE_LIMIT"], "256");

    // It changes one.
    let body = json!({ "values": { "MEMORY": "512" }, "variables": { "CACHE_URL": "STORE" } });
    let r = app.patch(&format!("/v1/addons/{id}"), &token, body).await;
    r.assert(StatusCode::ACCEPTED, "");
    let detail = "Change cache: new answers for MEMORY; CACHE_URL is called STORE";
    assert_eq!(about(&r.body), ("addon.change".to_owned(), json!(id), json!(detail)));
    let pending = format!("/v1/workspaces/{}/approvals?status=pending", owner.workspace_id);
    assert_eq!(app.get(&pending, &owner.auth).await.body["data"], json!([r.body]));
    let seen = shop.seen(id).await;
    assert_eq!(
        (each(&seen["variables"], "key"), &seen["latest_deployment"]),
        (vec!["CACHE_LIMIT", "CACHE_URL"], &Value::Null)
    );
    shop.approves(&r.body["id"]).await;
    let seen = shop.seen(id).await;
    assert_eq!(each(&seen["variables"], "key"), ["CACHE_LIMIT", "STORE"]);
    shop.ready(seen["latest_deployment"]["id"].as_str().unwrap().parse().unwrap()).await;
    assert_eq!(shop.gives(id).await["CACHE_LIMIT"], "512");

    // A person does it by themselves, and its deployment waits as every other one of the project.
    let r = shop.changes(id, json!({ "values": { "MEMORY": "128" } })).await;
    r.assert(StatusCode::OK, "");
    let deployment = r.id_at("/latest_deployment/id");
    let d = server.finish(deployment).await;
    assert_eq!(d["status"], "awaiting_approval", "{d}");
    let approval = app.get(&format!("/v1/approvals/{}", d["approval_id"].as_str().unwrap()), &owner.auth).await;
    let (action, addon, _) = about(&approval.body);
    assert_eq!((action.as_str(), addon), ("deployment.release", json!(id)));
    assert_eq!(shop.gives(id).await["CACHE_LIMIT"], "512");
    shop.approves(&d["approval_id"]).await;
    shop.ready(deployment).await;
    assert_eq!(shop.gives(id).await["CACHE_LIMIT"], "128");
}

/// So it is with a token that wants one to go, or to come back.
#[tokio::test]
async fn a_token_removes_one_when_somebody_says_yes() {
    let shop = Shop::start().await;
    let (app, owner) = (&shop.server.app, &shop.server.owner);
    let id = shop.adds(json!({ "slug": "cache" })).await;
    let (_, token) = app.create_token(&owner.auth, owner.workspace_id, &["deployments:write"], None).await;
    let of = |r: &Resp| {
        r.assert(StatusCode::ACCEPTED, "");
        let of = &r.body["resource"];
        assert_eq!((&of["project_id"], &of["environment_id"]), (&json!(shop.project), &json!(shop.production)));
        assert_eq!(of["addon_id"], json!(id));
        (r.body["action"].clone(), of["detail"].clone())
    };

    let r = shop.removes(&token, id).await;
    let detail = "Remove cache. What it gives goes at once (CACHE_LIMIT, CACHE_URL), and its disks a day later";
    assert_eq!(of(&r), (json!("addon.remove"), json!(detail)));
    let changes = app.patch(&format!("/v1/addons/{id}"), &token, json!({ "previews": "none" })).await;
    changes.assert(StatusCode::ACCEPTED, "");
    assert_eq!(shop.seen(id).await["removed_at"], Value::Null, "it goes on until somebody has said yes");
    shop.approves(&r.body["id"]).await;
    assert!(shop.seen(id).await["removed_at"].is_string());
    assert!(shop.server.asked().await.names().is_empty());
    // What else waited is about something that is not there now.
    let path = format!("/v1/approvals/{}/approve", changes.id_at("/id"));
    app.post_empty(&path, &owner.auth).await.assert(StatusCode::CONFLICT, "conflict");

    let r = shop.recovers(&token, id).await;
    assert_eq!(of(&r), (json!("addon.change"), json!("Bring cache back, which was removed")));
    assert!(shop.seen(id).await["removed_at"].is_string());
    shop.approves(&r.body["id"]).await;
    let seen = shop.seen(id).await;
    shop.ready(seen["latest_deployment"]["id"].as_str().unwrap().parse().unwrap()).await;
    assert_eq!(shop.server.asked().await.names(), ["cache"]);
}

// ------------------------------------------------------------------ newer versions, and backups

/// The project's own services go on meanwhile, and take a new variable at their next start.
#[tokio::test]
async fn it_is_updated_as_an_app_is() {
    let shop = Shop::start().await;
    let (server, app, owner) = (&shop.server, &shop.server.app, &shop.server.owner);
    let id = shop.adds(json!({ "slug": "cache" })).await;
    shop.deploys(shop.production).await;
    let before = server.rest().await;
    let (own, given) = (shop.own().await, shop.gives(id).await);
    let update = format!("/v1/addons/{id}/update");
    let updates = async |auth: &Auth| {
        let r = app.post_empty(&update, auth).await;
        r.assert(StatusCode::CREATED, "");
        r.id_at("/deployment_id")
    };
    assert_eq!(shop.seen(id).await["update"], Value::Null);

    server.offers(&[newer_cache(server, ""), queue(server)]).await;
    let newer = json!({ "revision": "000000000002", "updated_at": "2026-12-20T08:00:00Z" });
    assert_eq!(shop.seen(id).await["update"], newer);
    let second = updates(&owner.auth).await;
    shop.ready(second).await;
    let seen = shop.seen(id).await;
    assert_eq!((&seen["revision"], &seen["update"]), (&json!("000000000002"), &Value::Null), "{seen}");
    assert_eq!((&seen["deployment_id"], &seen["latest_deployment"]), (&json!(second), &Value::Null));
    assert_eq!(each(&seen["variables"], "key"), ["CACHE_HOST", "CACHE_LIMIT", "CACHE_URL"]);
    let after = server.rest().await;
    let image = after.spec("cache")["image"].as_str().unwrap();
    assert!(image.contains("/acme/cache:9@"), "{image}");
    assert_eq!(disks_of(after.spec("cache")), disks_of(before.spec("cache")));
    let mut now = shop.gives(id).await;
    assert_eq!(now.remove("CACHE_HOST").as_deref(), Some("cache"));
    assert_eq!(now, given, "its password is the one of before");
    assert_eq!(shop.own().await, own);

    // With nothing newer it is the same again: so somebody tries a start once more that has failed.
    let fails = json!({ "state": "failed", "healthy": null, "message": "exit 1" });
    server.goes.lock().unwrap().insert("cache", fails);
    let third = updates(&owner.auth).await;
    assert_eq!(server.finish(third).await["status"], "failed");
    server.goes.lock().unwrap().clear();
    shop.ready(updates(&owner.auth).await).await;

    // What a token wants waits as every deployment of one does.
    let (_, token) = app.create_token(&owner.auth, owner.workspace_id, &["deployments:write"], None).await;
    let waits = updates(&token).await;
    let d = server.finish(waits).await;
    assert_eq!((&d["status"], &d["addon"]["id"]), (&json!("awaiting_approval"), &json!(id)), "{d}");
    shop.approves(&d["approval_id"]).await;
    shop.ready(waits).await;

    // A version with a service more: the project has one of its name, and nothing is made.
    let services = format!("/v1/projects/{}/services", shop.project);
    app.post(&services, &owner.auth, json!({ "name": "cache-warmer", "kind": "worker" }))
        .await
        .assert(StatusCode::CREATED, "");
    server.offers(&[newer_cache(server, "  warmer:\n    image: REGISTRY/acme/warmer:1\n")]).await;
    app.post_empty(&update, &owner.auth).await.assert(StatusCode::CONFLICT, "name_taken");
    assert_eq!(shop.seen(id).await["deployment_id"], json!(waits));

    // One that the catalogue has no more is what it was.
    server.offers(&[queue(server)]).await;
    shop.ready(updates(&owner.auth).await).await;
    assert_eq!(shop.seen(id).await["revision"], "000000000002");

    let audit = format!("/v1/workspaces/{}/audit?limit=100", owner.workspace_id);
    let audit = app.get(&audit, &owner.auth).await;
    let updated = audit.body["data"].as_array().unwrap().iter().filter(|event| event["action"] == "addon.updated");
    let revisions: Vec<_> = updated.map(|event| event["metadata"]["revision"].as_str().unwrap()).collect();
    assert_eq!(revisions, ["000000000002"; 4], "those of a person; the token's is an event of its deployment");
}

#[tokio::test]
async fn its_disks_come_back_from_a_backup_as_an_apps_do() {
    let bucket = FakeS3::start().await;
    let shop = Shop::on(Server::with(&storage(&bucket)).await).await;
    let (server, app, owner) = (&shop.server, &shop.server.app, &shop.server.owner);
    // The night of an add-on is the project's.
    let zone = "INSERT INTO analytics_settings (project_id, time_zone) VALUES ($1, 'Pacific/Kiritimati') \
                ON CONFLICT (project_id) DO UPDATE SET time_zone = EXCLUDED.time_zone";
    sqlx::query(zone).bind(shop.project).execute(&app.owner_db).await.unwrap();
    let id = shop.adds(json!({ "slug": "cache" })).await;
    let first = server.rest().await;
    let (backups, restore) = (format!("/v1/addons/{id}/backups"), format!("/v1/addons/{id}/restore"));
    let page = async || {
        let r = app.get(&backups, &owner.auth).await;
        r.assert(StatusCode::OK, "");
        r.body
    };
    let seen = page().await;
    assert_eq!(
        (&seen["data"], &seen["reason"], each(&seen["disks"], "name")),
        (&json!([]), &Value::Null, vec!["data"])
    );
    let next = OffsetDateTime::parse(seen["next_at"].as_str().unwrap(), &Rfc3339).unwrap();
    // Fourteen hours before the clocks there.
    assert!((11..15).contains(&next.hour()), "{next}");

    // An agent wants one, and somebody says yes.
    let scopes = ["deployments:read", "deployments:write"];
    let (_, token) = app.create_token(&owner.auth, owner.workspace_id, &scopes, None).await;
    let r = app.post_empty(&backups, &token).await;
    r.assert(StatusCode::ACCEPTED, "");
    let of = &r.body["resource"];
    assert_eq!((&r.body["action"], &of["detail"]), (&json!("app.backup"), &json!("Back up the disks of cache")));
    assert_eq!((&of["project_id"], &of["addon_id"]), (&json!(shop.project), &json!(id)));
    assert!(server.orders("disks.backup").await.is_empty());
    shop.approves(&r.body["id"]).await;
    let order = server.order("disks.backup").await;
    server.saves(&order, 50_000_000).await;
    let backup = order["params"]["backup_id"].clone();
    let seen = app.get(&backups, &token).await;
    assert_eq!((&seen.body["data"][0]["id"], &seen.body["data"][0]["state"]), (&backup, &json!("done")));

    // Before it is made anew with another answer it is backed up by itself.
    let r = shop.changes(id, json!({ "values": { "MEMORY": "128" } })).await;
    r.assert(StatusCode::OK, "");
    let second = r.id_at("/latest_deployment/id");
    server.settle().await;
    server.run().await;
    server.settle().await;
    let order = server.order("disks.backup").await;
    assert_eq!(order["params"]["why"], "update");
    server.saves(&order, 50_000_000).await;
    shop.ready(second).await;
    server.rest().await;

    // Back to the first one, on a disk of its own, and within a day to what was there until then.
    let r = app.post(&restore, &owner.auth, json!({ "backup_id": backup })).await;
    r.assert(StatusCode::CREATED, "");
    let order = server.order("disks.restore").await;
    server.fills(&order).await;
    shop.ready(r.id_at("/deployment_id")).await;
    let filled = order["params"]["disks"][0]["volume_id"].as_str().unwrap();
    assert_eq!(disks_of(server.rest().await.spec("cache")), [(filled, "/data")]);
    assert_eq!(shop.seen(id).await["volumes"][0]["id"], filled);
    let r = app.delete(&restore, &owner.auth).await;
    r.assert(StatusCode::CREATED, "");
    shop.ready(r.id_at("/deployment_id")).await;
    assert_eq!(disks_of(server.rest().await.spec("cache")), disks_of(first.spec("cache")));
    assert_eq!(page().await["restore"]["undo"], true);

    // How they are made can be changed as an app's.
    let r = app.patch(&backups, &owner.auth, json!({ "stop_app": true })).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["stop_app"], true);

    // One that was removed shows them. It has to come back before another one is made.
    shop.removes(&owner.auth, id).await.assert(StatusCode::NO_CONTENT, "");
    assert_eq!(page().await["data"].as_array().unwrap().len(), 2);
    app.post_empty(&backups, &owner.auth).await.assert(StatusCode::CONFLICT, "conflict");
    app.post(&restore, &owner.auth, json!({ "backup_id": backup })).await.assert(StatusCode::CONFLICT, "conflict");
}

// ------------------------------------------------------------------ gone, for a day

#[tokio::test]
async fn after_a_lost_server_its_disks_come_back_by_themselves() {
    let bucket = FakeS3::start().await;
    let mut shop = Shop::on(Server::with(&storage(&bucket)).await).await;
    let id = shop.adds(json!({ "slug": "cache" })).await;
    shop.deploys(shop.production).await;
    let before = shop.server.rest().await;
    let (seen, given) = (shop.seen(id).await, shop.gives(id).await);
    let path = format!("/v1/addons/{id}/backups");
    let r = shop.server.app.post_empty(&path, &shop.server.owner.auth).await;
    r.assert(StatusCode::CREATED, "");
    let order = shop.server.order("disks.backup").await;
    shop.server.saves(&order, 50_000_000).await;
    let backup = order["params"]["backup_id"].clone();

    let config = shop.server.app.state.config.clone();
    let done = shop.server.restored(config).await;
    assert_eq!(done.disk_lost, 1, "{done:?}");
    shop.server.node.version = "0.8.0-sim".to_owned();
    assert!(shop.server.rest().await.names().is_empty(), "it would be an empty one");

    // The newest backup comes back, and with it what the project knows it by.
    let server = &shop.server;
    backups::tick(&server.app.state).await;
    let order = server.order("disks.restore").await;
    assert_eq!(order["params"]["newest"], true, "{order}");
    let result = json!({ "backup_id": backup, "disks": ["data"], "files": 3, "bytes": 1500, "left_out": 0 });
    server.says(&order, json!({ "state": "succeeded", "result": result })).await;
    let page = server.app.get(&path, &server.owner.auth).await;
    page.assert(StatusCode::OK, "");
    shop.ready(page.id_at("/restore/deployment_id")).await;
    let after = server.rest().await;
    assert_eq!(after.names(), ["cache"]);
    // The router is another one: it was on the server that is gone.
    for part in ["/secret_env", "/stack", "/isolation/group"] {
        let (after, before) = (after.spec("cache").pointer(part), before.spec("cache").pointer(part));
        assert!(after.is_some() && after == before, "{part}: {after:?}, and not {before:?}");
    }
    let filled = order["params"]["disks"][0]["volume_id"].as_str().unwrap();
    assert_eq!(disks_of(after.spec("cache")), [(filled, "/data")]);
    let now = shop.seen(id).await;
    for name in ["name", "services", "variables", "questions", "memory_mb", "latest_deployment"] {
        assert_eq!(now[name], seen[name], "{name}");
    }
    assert_eq!(shop.gives(id).await, given);
    assert_eq!(shop.own().await["web"]["stack"], json!({ "id": shop.production, "joins": true }));
}

#[tokio::test]
async fn it_can_come_back_for_a_day() {
    let shop = Shop::start().await;
    let (server, app, owner) = (&shop.server, &shop.server.app, &shop.server.owner.auth);
    let id = shop.adds(json!({ "slug": "cache", "variables": { "CACHE_URL": "STORE" } })).await;
    let web = shop.deploys(shop.production).await;
    let before = server.rest().await;
    let (seen, given, own) = (shop.seen(id).await, shop.gives(id).await, shop.own().await);
    let one = format!("/v1/addons/{id}");

    let r = app.delete_json(&one, owner, json!({ "confirm_name": "Cache" })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "confirmation_mismatch");
    shop.recovers(owner, id).await.assert(StatusCode::CONFLICT, "conflict");
    assert_eq!(shop.seen(id).await, seen);
    let r = shop.removes(owner, id).await;
    r.assert(StatusCode::NO_CONTENT, "");

    // It ends, and what it gave is gone. The project's own services go on with what they started with.
    assert!(server.asked().await.names().is_empty());
    assert_eq!(shop.own().await, own);
    assert_eq!(server.services(shop.production).await.len(), 1);
    let variables = app.get(&format!("/v1/environments/{}/variables", shop.production), owner).await;
    assert!(!each(&variables.body["data"], "key").contains(&"STORE"), "{}", variables.text);
    let gone = shop.seen(id).await;
    for name in ["name", "title", "revision", "volumes", "added_at", "previews"] {
        assert_eq!(gone[name], seen[name], "{name}");
    }
    for name in ["services", "variables", "questions"] {
        assert_eq!(gone[name], json!([]), "{name}");
    }
    for name in ["deployment_id", "latest_deployment", "update"] {
        assert_eq!(gone[name], Value::Null, "{name}");
    }
    let at = |name: &str| OffsetDateTime::parse(gone[name].as_str().unwrap(), &Rfc3339).unwrap();
    assert_eq!(at("purge_at") - at("removed_at"), time::Duration::hours(24));
    assert_eq!(app.get(&shop.path(), owner).await.body, json!({ "data": [gone] }));

    // Nothing else can be done with it. What it did can still be read.
    let service = seen["services"][0]["service_id"].as_str().unwrap();
    let restart = format!("/v1/environments/{}/restart", shop.production);
    for r in [
        app.patch(&one, owner, json!({ "previews": "none" })).await,
        app.post_empty(&format!("{one}/update"), owner).await,
        app.delete_json(&one, owner, json!({ "confirm_name": "cache" })).await,
    ] {
        r.assert(StatusCode::CONFLICT, "conflict");
    }
    let r = app.post(&restart, owner, json!({ "service_ids": [service] })).await;
    assert_eq!(wrong(&r), [("service_ids", "not_found")]);
    let deployments = format!("/v1/environments/{}/deployments?addon_id={id}", shop.production);
    assert_eq!(app.get(&deployments, owner).await.body["data"][0]["id"], seen["deployment_id"]);

    // It comes back as it was, passwords and disks and all, and its services with their ids.
    let r = shop.recovers(owner, id).await;
    r.assert(StatusCode::CREATED, "");
    assert_eq!((&r.body["removed_at"], &r.body["purge_at"]), (&Value::Null, &Value::Null), "{}", r.text);
    assert_eq!(r.body["deployment_id"], Value::Null, "nothing serves before it has started");
    assert_eq!(shop.gives(id).await, given);
    shop.ready(r.id_at("/latest_deployment/id")).await;
    let back = server.rest().await;
    for part in ["secret_env", "volumes", "stack", "isolation"] {
        assert_eq!(back.spec("cache")[part], before.spec("cache")[part], "{part}");
    }
    let now = shop.seen(id).await;
    for (name, was) in seen.as_object().unwrap() {
        if name != "deployment_id" {
            assert_eq!(now[name], *was, "{name}");
        }
    }
    assert_eq!(server.deployment(web).await["status"], "ready", "nothing of the project was started for it");
    assert_eq!(shop.own().await, own);

    let audit = app.get(&format!("/v1/workspaces/{}/audit?limit=100", shop.server.owner.workspace_id), owner).await;
    let told = |action: &str| {
        let events = audit.body["data"].as_array().unwrap().iter();
        let about: Vec<_> = events.filter(|event| event["action"] == action).collect();
        let [one] = about[..] else { panic!("{action}: {about:?}") };
        assert_eq!(one["resource"], json!({ "type": "addon", "id": id, "name": "cache" }));
        one["metadata"]["variables"].clone()
    };
    let names = json!(["CACHE_LIMIT", "STORE"]);
    assert_eq!([told("addon.removed"), told("addon.recovered")], [names.clone(), names]);
}

/// What others have got meanwhile stays theirs.
#[tokio::test]
async fn what_comes_back_takes_nobodys_name() {
    let shop = Shop::start().await;
    let (server, app, owner) = (&shop.server, &shop.server.app, &shop.server.owner.auth);
    let first = shop.adds(json!({ "slug": "cache" })).await;
    let service = shop.seen(first).await["services"][0]["service_id"].clone();
    shop.removes(owner, first).await.assert(StatusCode::NO_CONTENT, "");
    let second = shop.adds(json!({ "slug": "cache" })).await;
    let theirs = shop.seen(second).await;
    assert_eq!(
        (&theirs["name"], each(&theirs["variables"], "key")),
        (&json!("cache"), vec!["CACHE_LIMIT", "CACHE_URL"])
    );

    let r = shop.recovers(owner, first).await;
    r.assert(StatusCode::CREATED, "");
    shop.ready(r.id_at("/latest_deployment/id")).await;
    let seen = shop.seen(first).await;
    assert_eq!((&seen["name"], &seen["services"][0]["service_name"]), (&json!("cache-2"), &json!("cache-2")), "{seen}");
    assert_eq!(seen["services"][0]["service_id"], service, "what it has logged is still its own");
    assert_eq!(each(&seen["variables"], "key"), ["CACHE_2_CACHE_LIMIT", "CACHE_2_CACHE_URL"]);
    assert!(shop.gives(first).await["CACHE_2_CACHE_URL"].ends_with("@cache-2:6379"));
    assert_eq!(shop.seen(second).await, theirs);
    assert_eq!(server.rest().await.names(), ["cache", "cache-2"]);

    // Removed once more it finds its last name again, and not the one that is free by now.
    shop.removes(owner, second).await.assert(StatusCode::NO_CONTENT, "");
    shop.removes(owner, first).await.assert(StatusCode::NO_CONTENT, "");
    let r = shop.recovers(owner, first).await;
    r.assert(StatusCode::CREATED, "");
    assert_eq!(r.body["name"], "cache-2");

    // A name of its file is the same whatever it is called itself.
    let queue = shop.adds(json!({ "slug": "queue" })).await;
    shop.removes(owner, queue).await.assert(StatusCode::NO_CONTENT, "");
    let services = format!("/v1/projects/{}/services", shop.project);
    let r = app.post(&services, owner, json!({ "name": "disk", "kind": "worker" })).await;
    r.assert(StatusCode::CREATED, "");
    shop.recovers(owner, queue).await.assert(StatusCode::CONFLICT, "name_taken");
    assert!(shop.seen(queue).await["removed_at"].is_string());

    // Ten are the most, also when one comes back.
    for _ in 2..=10 {
        shop.wants(owner, json!({ "slug": "cache" })).await.assert(StatusCode::CREATED, "");
    }
    shop.recovers(owner, second).await.assert(StatusCode::CONFLICT, "addon_limit_reached");
}

/// Somebody has changed their mind while it was starting.
#[tokio::test]
async fn it_never_comes_back_empty() {
    let mut shop = Shop::start().await;
    let removed = shop.adds(json!({ "slug": "cache" })).await;
    let there = shop.adds(json!({ "slug": "queue" })).await;
    // One that never ran has kept nothing.
    let r = shop.wants(&shop.server.owner.auth, json!({ "slug": "cache", "name": "young" })).await;
    r.assert(StatusCode::CREATED, "");
    let young = r.id_at("/id");
    shop.server.settle().await;
    for id in [removed, young] {
        shop.removes(&shop.server.owner.auth, id).await.assert(StatusCode::NO_CONTENT, "");
    }
    assert_eq!(shop.seen(removed).await["volumes"].as_array().unwrap().len(), 1);

    // The server is gone, and another one goes on with the backup of the platform.
    let config = shop.server.app.state.config.clone();
    let done = shop.server.restored(config).await;
    assert_eq!((done.nodes.len(), done.disk_lost), (1, 1), "only one of the three waits for its disks: {done:?}");
    shop.server.node.version = "0.8.0-sim".to_owned();
    shop.server.run().await;
    let (app, owner) = (&shop.server.app, &shop.server.owner);

    let r = shop.recovers(&owner.auth, removed).await;
    r.assert(StatusCode::CONFLICT, "disks_lost");
    assert!(r.body["detail"].as_str().unwrap().contains("Add a new one"), "{}", r.text);
    let (_, token) = app.create_token(&owner.auth, owner.workspace_id, &["deployments:write"], None).await;
    shop.recovers(&token, removed).await.assert(StatusCode::CONFLICT, "disks_lost");
    let gone = shop.seen(removed).await;
    assert!(gone["removed_at"].is_string() && gone["volumes"] == json!([]), "{gone}");
    let r = shop.recovers(&owner.auth, young).await;
    r.assert(StatusCode::CREATED, "");
    shop.ready(r.id_at("/latest_deployment/id")).await;

    // Nor does one that was there all the time begin anew before somebody says so.
    let update = format!("/v1/addons/{there}/update");
    app.post(&update, &owner.auth, json!({})).await.assert(StatusCode::CONFLICT, "disks_lost");
    let r = app.post(&update, &owner.auth, json!({ "empty_disks": true })).await;
    r.assert(StatusCode::CREATED, "");
    shop.ready(r.id_at("/deployment_id")).await;
    assert_eq!(shop.server.rest().await.names(), ["queue", "queue-disk", "young"]);
}

#[tokio::test]
async fn one_that_never_ran_comes_back_too() {
    let shop = Shop::start().await;
    let (server, owner) = (&shop.server, &shop.server.owner.auth);
    let r = shop.wants(owner, json!({ "slug": "queue" })).await;
    r.assert(StatusCode::CREATED, "");
    let (id, deployment) = (r.id_at("/id"), r.id_at("/latest_deployment/id"));
    server.settle().await;
    assert_eq!(server.asked().await.names(), ["queue-disk"], "the first of its containers starts");
    shop.removes(owner, id).await.assert(StatusCode::NO_CONTENT, "");
    server.settle().await;
    assert_eq!(server.deployment(deployment).await["status"], "canceled");
    assert!(server.rest().await.names().is_empty());
    assert_eq!(shop.seen(id).await["revision"], "000000000001");

    let r = shop.recovers(owner, id).await;
    r.assert(StatusCode::CREATED, "");
    shop.ready(r.id_at("/latest_deployment/id")).await;
    assert_eq!(server.rest().await.names(), ["queue", "queue-disk"]);
}

/// The database that the server has for it has the same day as its disks.
#[tokio::test]
async fn nobody_gets_into_its_database_meanwhile() {
    let shop = Shop::on(Server::with(&DATABASES).await).await;
    let owner = &shop.server.owner.auth;
    let id = shop.adds(json!({ "slug": "tracker" })).await;
    let databases = async || -> Vec<(String, bool, Option<i64>)> {
        let all = "SELECT name, locked_at IS NULL, ceil(extract(epoch FROM delete_after - now()) / 3600)::bigint \
                   FROM app_databases WHERE deleted_at IS NULL ORDER BY id";
        sqlx::query_as(all).fetch_all(&shop.server.app.owner_db).await.unwrap()
    };
    let before = databases().await;
    let [(name, true, None)] = &before[..] else { panic!("{before:?}") };
    shop.removes(owner, id).await.assert(StatusCode::NO_CONTENT, "");
    assert_eq!(databases().await, [(name.clone(), false, Some(24))]);
    let r = shop.recovers(owner, id).await;
    r.assert(StatusCode::CREATED, "");
    shop.ready(r.id_at("/latest_deployment/id")).await;
    assert_eq!(databases().await, before);
}

#[tokio::test]
async fn after_its_day_nothing_of_it_is_left() {
    let shop = Shop::start().await;
    let (server, app, owner) = (&shop.server, &shop.server.app, &shop.server.owner.auth);
    let count = async || -> (i64, i64, i64) {
        let of = "SELECT (SELECT count(*) FROM projects), (SELECT count(*) FROM environments), \
                         (SELECT count(*) FROM services)";
        sqlx::query_as(of).fetch_one(&app.owner_db).await.unwrap()
    };
    let before = count().await;
    let id = shop.adds(json!({ "slug": "cache" })).await;
    let disk = shop.seen(id).await["volumes"][0]["id"].clone();
    shop.removes(owner, id).await.assert(StatusCode::NO_CONTENT, "");
    server.settle().await;
    assert!(shop.seen(id).await["removed_at"].is_string(), "its day has only begun");
    assert!(server.orders("volume.delete").await.is_empty());

    // In the last minute it is too late: the server may be deleting them.
    let soon = "UPDATE addons SET purge_at = now() + interval '30 seconds'";
    sqlx::query(soon).execute(&app.owner_db).await.unwrap();
    shop.recovers(owner, id).await.assert(StatusCode::CONFLICT, "conflict");
    for over in [
        "UPDATE addons SET purge_at = now()",
        "UPDATE service_volumes SET delete_after = now() WHERE deleted_at < now()",
    ] {
        sqlx::query(over).execute(&app.owner_db).await.unwrap();
    }
    server.settle().await;
    app.get(&format!("/v1/addons/{id}"), owner).await.assert(StatusCode::NOT_FOUND, "not_found");
    assert_eq!(app.get(&shop.path(), owner).await.body, json!({ "data": [] }));
    assert_eq!(count().await, before);
    let order = server.order("volume.delete").await;
    assert_eq!(order["params"]["volume_id"], disk);
}

// ------------------------------------------------------------------ the network

#[tokio::test]
async fn the_projects_services_find_it_from_their_next_start_on() {
    let mut shop = Shop::start().await;
    let (production, owner) = (shop.production, shop.server.owner.auth.clone());
    let image = format!("{}/acme/site@{}", shop.server.registry.host, digest(&image("acme/site").0));
    let config = "[services.web]\nkind = \"web\"\n\n[services.nightly]\nkind = \"cron\"\nstart = \"node nightly.js\"\n\
                  schedule = \"0 18 * * *\"\n\n[release]\ncommand = \"node migrate.js\"\nservice = \"web\"\n";
    let images = json!({ "web": image, "nightly": image });
    let code = json!({ "source": { "type": "images", "images": images, "config": config } });
    let path = format!("/v1/environments/{production}/deployments");
    let r = shop.server.app.post(&path, &owner, code.clone()).await;
    r.assert(StatusCode::CREATED, "");
    shop.ready(r.id_at("/id")).await;
    shop.server.rest().await;
    let before = shop.own().await;
    assert_eq!(before.keys().collect::<Vec<_>>(), ["nightly", "web"]);
    assert!(before.values().all(|spec| spec["stack"].is_null()), "{before:?}");

    // Adding something starts none of them again.
    let id = shop.adds(json!({ "slug": "cache" })).await;
    assert_eq!(shop.own().await, before);

    // From their next start on they are in its network, without a name there, and otherwise as before.
    let joins = json!({ "id": production, "joins": true });
    let restarted = shop.server.restart(production, json!({})).await;
    shop.ready(restarted).await;
    shop.server.rest().await;
    let after = shop.own().await;
    assert_eq!(after.keys().collect::<Vec<_>>(), ["nightly", "web"]);
    for (name, spec) in &after {
        assert_eq!(spec["stack"], joins, "{name}");
        for key in ["image", "command", "resources", "ports", "health", "restart", "schedule", "sandbox", "isolation"] {
            assert_eq!(spec[key], before[name][key], "{key} of {name}");
        }
    }

    // What a release does first finds it too.
    let r = shop.server.app.post(&path, &owner, code).await;
    r.assert(StatusCode::CREATED, "");
    shop.server.settle().await;
    let asked = shop.server.node.desired(0, 0).await.body;
    let migrates = |i: &&Value| i["spec"]["command"] == json!(["/bin/sh", "-c", "node migrate.js"]);
    let first = asked["instances"].as_array().unwrap().iter().find(migrates).expect("the release command");
    assert_eq!(first["spec"]["stack"], joins);
    shop.ready(r.id_at("/id")).await;

    // An older agent would refuse them: they run there as they always have, and nothing more can be added.
    shop.server.node.version = "0.7.3-sim".to_owned();
    shop.server.run().await;
    assert!(shop.own().await.values().all(|spec| spec["stack"].is_null()));
    assert_eq!(shop.server.asked().await.names(), ["cache"]);
    let r = shop.wants(&owner, json!({ "slug": "queue" })).await;
    r.assert(StatusCode::CONFLICT, "agent_outdated");
    assert!(r.body["detail"].as_str().unwrap().contains("older than 0.8.0"), "{}", r.text);
    shop.check(json!({ "slug": "queue" })).await.assert(StatusCode::CONFLICT, "agent_outdated");
    assert_eq!(shop.seen(id).await["latest_deployment"], Value::Null, "what is there goes on");
}

/// On the way back to an older release the installer takes the word for it out of the settings, because the agent there
/// would refuse them. With this release they have it again, without a new start.
#[tokio::test]
async fn after_a_way_back_the_projects_services_find_it_again() {
    let shop = Shop::start().await;
    let (production, owner) = (shop.production, shop.server.owner.auth.clone());
    let image = format!("{}/acme/site@{}", shop.server.registry.host, digest(&image("acme/site").0));
    let code = json!({ "source": { "type": "images", "images": { "web": image }, "config": "[services.web]\nkind = \"web\"\n" } });
    let r = shop.server.app.post(&format!("/v1/environments/{production}/deployments"), &owner, code).await;
    r.assert(StatusCode::CREATED, "");
    shop.ready(r.id_at("/id")).await;
    shop.adds(json!({ "slug": "cache" })).await;
    let restarted = shop.server.restart(production, json!({})).await;
    shop.ready(restarted).await;
    shop.server.rest().await;
    let before = shop.own().await;
    assert_eq!(before["web"]["stack"], json!({ "id": production, "joins": true }));

    let out = "UPDATE instances SET spec = spec - 'stack' WHERE spec #> '{stack,joins}' = 'true'";
    assert_eq!(sqlx::query(out).execute(&shop.server.app.owner_db).await.unwrap().rows_affected(), 1);
    assert!(shop.own().await["web"]["stack"].is_null());
    // What it does first of all after its start.
    oxarium_backend::compute::resync(&shop.server.app.state).await;
    shop.server.rest().await;
    assert_eq!(shop.own().await, before);
}

/// Names lead to containers of the same server only.
#[tokio::test]
async fn the_projects_services_go_to_its_server() {
    let shop = Shop::start().await;
    let (server, app, owner) = (&shop.server, &shop.server.app, &shop.server.owner);
    shop.adds(json!({ "slug": "cache" })).await;
    let first = server.node.node_id.unwrap();
    let fleet = app.start_fleet().await;
    let second = app.ready_node(&fleet, &owner.auth, "compute", "server-2").await.node_id.unwrap();
    let (_, other) = app.create_project(&owner.auth, owner.workspace_id, "Other").await;
    let deploys = async |environment: Uuid, service: &str| {
        let path = format!("/v1/environments/{environment}/deployments");
        let r = app.post(&path, &owner.auth, shop.code(service)).await;
        r.assert(StatusCode::CREATED, "");
        server.settle().await;
        let id = r.id_at("/id");
        let on = "SELECT node_id FROM instances WHERE deployment_id = $1";
        let on: Vec<Uuid> = sqlx::query_scalar(on).bind(id).fetch_all(&app.owner_db).await.unwrap();
        (id, on)
    };
    // The new server is the first choice for everything else.
    assert_eq!(deploys(other, "web").await.1, [second]);
    let (id, on) = deploys(shop.production, "web").await;
    assert_eq!(on, [first]);
    shop.ready(id).await;

    // No room there is no room, as always. (One that runs already would begin once the old one is gone.)
    let less = "UPDATE nodes SET memory_bytes = 1 WHERE id = $1";
    sqlx::query(less).bind(first).execute(&app.owner_db).await.unwrap();
    let (id, on) = deploys(shop.production, "api").await;
    let d = server.finish(id).await;
    assert_eq!((on, &d["status_message"]), (vec![], &json!("insufficient_capacity")), "{d}");
}

// ------------------------------------------------------------------ previews

/// What production has, a new preview has too: the same version with the same names and answers, but empty, and with
/// passwords of its own.
#[tokio::test]
async fn a_new_preview_has_its_own() {
    let shop = Shop::start().await;
    let (server, app, owner) = (&shop.server, &shop.server.app, &shop.server.owner.auth);
    let older = app.create_environment(owner, shop.project, "older").await;
    let id = shop
        .adds(json!({
            "slug": "cache", "name": "store", "values": { "MEMORY": "128" }, "variables": { "CACHE_URL": "STORE" },
        }))
        .await;
    shop.adds(json!({ "slug": "queue", "previews": "none" })).await;
    let removed = shop.adds(json!({ "slug": "cache", "name": "gone" })).await;
    shop.removes(owner, removed).await.assert(StatusCode::NO_CONTENT, "");
    // The catalogue has a newer one by now. Production does not.
    server.offers(&[newer_cache(server, ""), queue(server)]).await;

    // One that somebody makes, and one that a branch gets.
    let r = app.post(&format!("/v1/projects/{}/environments", shop.project), owner, json!({ "name": "by-hand" })).await;
    r.assert(StatusCode::CREATED, "");
    assert_eq!(r.body["variables_count"], 2);
    let by_hand = r.id_at("/id");
    let (of_a_branch, first) = shop.branch("feature/login").await;
    shop.ready(first).await;
    let asked = server.rest().await;
    assert_eq!(asked.names(), ["queue", "queue-disk", "store", "store", "store"]);

    let before = shop.seen(id).await;
    let mut disks = BTreeSet::from([before["volumes"][0]["id"].to_string()]);
    let mut urls = BTreeSet::from([shop.gives(id).await["STORE"].clone()]);
    for preview in [by_hand, of_a_branch] {
        let all = shop.all(preview).await;
        assert_eq!(all.keys().collect::<Vec<_>>(), ["store"]);
        let its = shop.seen(all["store"]).await;
        for same in ["slug", "revision", "title", "previews", "questions", "variables", "update", "memory_mb"] {
            assert_eq!(its[same], before[same], "{same}");
        }
        assert_eq!((&its["revision"], &its["update"]["revision"]), (&json!("000000000001"), &json!("000000000002")));
        assert_eq!((&its["project_id"], &its["environment_id"]), (&json!(shop.project), &json!(preview)));
        assert!(its["deployment_id"].is_string() && its["latest_deployment"].is_null(), "{its}");
        assert!(disks.insert(its["volumes"][0]["id"].to_string()), "it has a disk of its own");
        let gives = shop.gives(all["store"]).await;
        assert_eq!(gives["CACHE_LIMIT"], "128");
        assert!(gives["STORE"].starts_with("cache://:") && gives["STORE"].ends_with("@store:6379"));
        assert!(urls.insert(gives["STORE"].clone()), "it has a password of its own");
        let of_it = |i: &&(String, Value)| i.1["spec"]["stack"]["id"] == json!(preview);
        assert_eq!(asked.0.iter().filter(of_it).count(), 1, "it is in the network of its preview");
    }

    // The code there has what belongs to the preview, and production keeps what it had.
    let its = shop.all(of_a_branch).await["store"];
    let has = shop.has(first).await;
    assert_eq!((&has["STORE"], &has["CACHE_LIMIT"]), (&json!(shop.gives(its).await["STORE"]), &json!("128")));
    assert_eq!(has["QUEUE_URL"], Value::Null, "nobody wants a queue in previews");
    assert_eq!(shop.seen(id).await, before);
    assert!(shop.all(older).await.is_empty(), "one that was there before gets nothing");
}

/// The first code that is deployed to a preview finds there what was made with it.
#[tokio::test]
async fn the_first_deployment_of_a_preview_waits() {
    let shop = Shop::start().await;
    let (server, app) = (&shop.server, &shop.server.app);
    shop.adds(json!({ "slug": "cache" })).await;
    let awaited = async |preview: Uuid| json!([{ "id": shop.all(preview).await["cache"], "name": "cache" }]);
    let says = async |deployment: Uuid| {
        let mut d = server.deployment(deployment).await;
        (d["status"].take(), d["awaited_addons"].take())
    };

    // Its server has not said yet that the cache runs.
    let (preview, first) = shop.branch("one").await;
    server.settle().await;
    assert_eq!(says(first).await, (json!("planned"), awaited(preview).await));
    assert!(shop.own().await.is_empty());
    // As soon as it does, the deployment goes on.
    server.run().await;
    server.settle().await;
    server.settle().await;
    let (status, awaits) = says(first).await;
    assert!(status != "planned" && awaits.is_null(), "{status}: {awaits}");
    assert_eq!(shop.own().await.len(), 1);
    assert_eq!(shop.ready(first).await["awaited_addons"], Value::Null);

    // One that takes its time holds nobody up for longer than five minutes. What the code began without stays there.
    let (preview, second) = shop.branch("two").await;
    server.settle().await;
    assert_eq!(says(second).await, (json!("planned"), awaited(preview).await));
    for later in [
        "UPDATE deployments SET created_at = created_at - interval '5 minutes'",
        "UPDATE compute_attention SET due_at = now()",
    ] {
        sqlx::query(later).execute(&app.owner_db).await.unwrap();
    }
    server.settle().await;
    let (status, awaits) = says(second).await;
    assert!(status != "planned" && awaits == awaited(preview).await, "{status}: {awaits}");
    assert_eq!(shop.ready(second).await["awaited_addons"], awaited(preview).await);
    // There is nothing to wait for afterwards.
    let (same, again) = shop.branch("two").await;
    assert_eq!(same, preview);
    assert_eq!(shop.ready(again).await["awaited_addons"], Value::Null);

    // One that cannot start holds nobody up at all.
    let fails = json!({ "state": "failed", "healthy": null, "message": "exit 1" });
    server.goes.lock().unwrap().insert("cache", fails);
    let (preview, third) = shop.branch("three").await;
    assert_eq!(shop.ready(third).await["awaited_addons"], awaited(preview).await);
    let cache = shop.seen(shop.all(preview).await["cache"]).await;
    assert_eq!(cache["latest_deployment"]["status"], "failed", "{cache}");
}

/// A preview has no secret of production's, and a name that somebody has given to a variable stays theirs.
#[tokio::test]
async fn a_preview_learns_no_secret_of_production() {
    let shop = Shop::start().await;
    let (server, app, owner) = (&shop.server, &shop.server.app, &shop.server.owner.auth);
    server.offers(&[relay(server, "relay", false), relay(server, "strict", true)]).await;
    let staging = app.create_environment(owner, shop.project, "staging").await;
    server.sets(staging, "RELAY_URL", Some("http://elsewhere")).await;
    let settings = format!("/v1/projects/{}/deploy-settings", shop.project);
    app.patch(&settings, owner, json!({ "preview_variables_from": staging })).await.assert(StatusCode::OK, "");
    let values = json!({
        "LICENSE": "the-license-of-production", "UPSTREAM": "https://us:the-word-of-production@relay.example.com",
        "REGION": "us",
    });
    for slug in ["relay", "strict"] {
        shop.adds(json!({ "slug": slug, "values": values })).await;
    }

    let (preview, first) = shop.branch("try").await;
    let all = shop.all(preview).await;
    assert_eq!(all.keys().collect::<Vec<_>>(), ["relay"], "the other one cannot run without its license");
    shop.ready(first).await;
    let asked = server.rest().await;
    let its = asked.0.iter().find(|(_, i)| i["spec"]["stack"]["id"] == json!(preview)).unwrap();
    let has =
        |name: &str| ["env", "secret_env"].map(|of| its.1["spec"][of][name].as_str().unwrap_or_default()).concat();
    assert_eq!(["LICENSE", "UPSTREAM", "REGION"].map(has), ["", "https://relay.example.com", "us"]);
    assert!(!its.1.to_string().contains("of-production"));
    let seen = shop.seen(all["relay"]).await;
    assert!(!seen.to_string().contains("of-production"));

    assert_eq!(each(&seen["variables"], "key"), ["RELAY_RELAY_URL"]);
    let code = shop.has(first).await;
    assert_eq!(code["RELAY_URL"], "http://elsewhere");
    assert_eq!(code["RELAY_RELAY_URL"], "http://relay:8000");
}

/// Whoever deploys to a preview may change what it has, without a yes of somebody else. There are no backups of it.
#[tokio::test]
async fn one_of_a_preview_is_changed_as_that_of_production() {
    let shop = Shop::start().await;
    let (server, app, owner) = (&shop.server, &shop.server.app, &shop.server.owner);
    let of_production = shop.adds(json!({ "slug": "cache" })).await;
    let preview = app.create_environment(&owner.auth, shop.project, "try").await;
    let id = shop.all(preview).await["cache"];
    shop.ready(shop.seen(id).await["latest_deployment"]["id"].as_str().unwrap().parse().unwrap()).await;
    let before = shop.seen(of_production).await;

    let (_, token) = app.create_token(&owner.auth, owner.workspace_id, &["deployments:write"], None).await;
    let one = format!("/v1/addons/{id}");
    let r =
        app.patch(&one, &token, json!({ "values": { "MEMORY": "32" }, "variables": { "CACHE_URL": "STORE" } })).await;
    r.assert(StatusCode::OK, "");
    shop.ready(r.id_at("/latest_deployment/id")).await;
    app.patch(&one, &token, json!({ "previews": "none" })).await.assert(StatusCode::CONFLICT, "not_in_preview");
    server.offers(&[newer_cache(server, "")]).await;
    let r = app.post_empty(&format!("{one}/update"), &token).await;
    r.assert(StatusCode::CREATED, "");
    shop.ready(r.id_at("/deployment_id")).await;
    assert_eq!(each(&shop.seen(id).await["variables"], "key"), ["CACHE_HOST", "CACHE_LIMIT", "STORE"]);
    for r in [
        app.get(&format!("{one}/backups"), &owner.auth).await,
        app.post_empty(&format!("{one}/backups"), &owner.auth).await,
        app.delete(&format!("{one}/restore"), &owner.auth).await,
    ] {
        r.assert(StatusCode::NOT_FOUND, "not_found");
    }
    shop.removes(&token, id).await.assert(StatusCode::NO_CONTENT, "");
    let r = shop.recovers(&token, id).await;
    r.assert(StatusCode::CREATED, "");
    shop.ready(r.id_at("/latest_deployment/id")).await;

    // Production's knows nothing of all that, but that there is a newer version.
    let mut after = shop.seen(of_production).await;
    assert_eq!(after["update"]["revision"], "000000000002");
    after["update"] = Value::Null;
    assert_eq!(after, before);
}

/// It ends with its preview, disks and all, and at once: nobody could bring it back any more.
#[tokio::test]
async fn what_a_preview_has_ends_with_it() {
    let shop = Shop::on(Server::with_databases().await).await;
    let (server, app, owner) = (&shop.server, &shop.server.app, &shop.server.owner.auth);
    for slug in ["cache", "tracker"] {
        shop.adds(json!({ "slug": slug })).await;
    }
    let by_hand = app.create_environment(owner, shop.project, "by-hand").await;
    let (of_a_branch, first) = shop.branch("feature/login").await;
    shop.ready(first).await;
    assert_eq!(server.rest().await.names(), ["cache", "cache", "cache", "tracker", "tracker", "tracker"]);
    // Somebody has removed these before.
    for id in shop.all(of_a_branch).await.into_values() {
        shop.removes(owner, id).await.assert(StatusCode::NO_CONTENT, "");
    }

    // How many go now, how many in a day, and how many stay.
    let disks = "SELECT count(*) FILTER (WHERE delete_after <= now() + interval '3 minutes'), \
                        count(*) FILTER (WHERE delete_after > now() + interval '23 hours'), \
                        count(*) FILTER (WHERE delete_after IS NULL) FROM service_volumes";
    let databases = "SELECT count(*) FILTER (WHERE delete_after <= now()), \
                            count(*) FILTER (WHERE delete_after > now() + interval '23 hours'), \
                            count(*) FILTER (WHERE delete_after IS NULL) FROM app_databases";
    let count =
        async |sql: &'static str| -> (i64, i64, i64) { sqlx::query_as(sql).fetch_one(&app.owner_db).await.unwrap() };
    assert_eq!((count(disks).await, count(databases).await), ((0, 1, 2), (0, 1, 2)));
    for preview in [by_hand, of_a_branch] {
        let r = app.delete(&format!("/v1/environments/{preview}"), owner).await;
        r.assert(StatusCode::NO_CONTENT, "");
    }
    assert_eq!((count(disks).await, count(databases).await), ((2, 0, 1), (2, 0, 1)));
    assert_eq!(server.asked().await.names(), ["cache", "tracker"]);
    let left = "SELECT (SELECT count(*) FROM projects), (SELECT count(*) FROM environments), \
                       (SELECT count(*) FROM addons)";
    assert_eq!(count(left).await, (3, 3, 2), "the project, and what production has");

    // The disks as soon as their containers have had the time to stop.
    let later = "UPDATE service_volumes SET delete_after = now() WHERE deleted_at IS NOT NULL";
    sqlx::query(later).execute(&app.owner_db).await.unwrap();
    server.settle().await;
    assert_eq!(server.orders("volume.delete").await.len(), 2);
}

// ------------------------------------------------------------------ what it is made of

/// Where in an answer a text stands: the names of the last two things around it, as in `addon.id`.
fn places(of: &Value, text: &str, around: &str, found: &mut BTreeSet<String>) {
    match of {
        Value::Object(fields) => {
            for (name, value) in fields {
                if value == text {
                    found.insert(format!("{around}.{name}"));
                }
                places(value, text, name, found);
            }
        }
        Value::Array(list) => {
            for value in list {
                if value == text {
                    found.insert(around.to_owned());
                }
                places(value, text, around, found);
            }
        }
        _ => {}
    }
}

/// An add-on is an app in a project of its own, which nobody is told of.
#[tokio::test]
async fn nobody_sees_the_project_that_it_is_inside() {
    let shop = Shop::on(Server::with_databases().await).await;
    let (server, app, owner) = (&shop.server, &shop.server.app, &shop.server.owner);
    let addon = shop.adds(json!({ "slug": "cache" })).await;
    let own = shop.deploys(shop.production).await;
    let (_, token) = app.create_token(&owner.auth, owner.workspace_id, &["deployments:write"], None).await;
    let r = app.patch(&format!("/v1/addons/{addon}"), &token, json!({ "previews": "none" })).await;
    r.assert(StatusCode::ACCEPTED, "");
    let approval = r.id_at("/id");
    let one = async |sql: &'static str| -> Uuid { sqlx::query_scalar(sql).fetch_one(&app.owner_db).await.unwrap() };
    let inside = one("SELECT inside_id FROM addons").await;
    let node = one("SELECT id FROM nodes").await;
    let theirs = shop.seen(addon).await["deployment_id"].as_str().unwrap().to_owned();
    let services = server.services(shop.production).await;
    let service = |added: bool| {
        let mut found = services.iter().filter(|s| s["addon"].is_object() == added);
        found.next().unwrap()["service_id"].as_str().unwrap().to_owned()
    };
    // What each part of a path stands for, with the ids of the add-on or those of the project's own code.
    let id = |name: &str, project: Uuid, environment: Uuid, added: bool| match name {
        "workspace_id" => owner.workspace_id.to_string(),
        "account_id" => owner.account_id.to_string(),
        "project_id" => project.to_string(),
        "environment_id" => environment.to_string(),
        "addon_id" => addon.to_string(),
        "approval_id" => approval.to_string(),
        "node_id" => node.to_string(),
        "app_slug" => "cache".to_owned(),
        "service_id" => service(added),
        "deployment_id" if added => theirs.clone(),
        "deployment_id" => own.to_string(),
        _ => Uuid::now_v7().to_string(),
    };

    // Whoever finds its ids somewhere gets the answer that ids of nothing get.
    let mut wrong = Vec::new();
    for (method, path) in routes::all() {
        if !path.contains("{project_id}") && !path.contains("{environment_id}") {
            continue;
        }
        let answer = async |project: Uuid, environment: Uuid| {
            let path = routes::filled(path, |name| id(name, project, environment, true));
            let body = (method != Method::GET).then(|| json!({}));
            let r = app.call(method.clone(), &path, &owner.auth, body).await;
            (r.status, r.code().to_owned())
        };
        let (known, unknown) = (answer(addon, inside).await, answer(Uuid::now_v7(), Uuid::now_v7()).await);
        if known != unknown || known.0.is_success() {
            wrong.push(format!("{method} {path}: {known:?}, and {unknown:?} of nothing"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");

    // And no answer has them. Its own id is that of an add-on everywhere.
    let mut answered = 0;
    for (method, path) in routes::all() {
        let streams = ["/stream", "/terminal", "/tunnel"].iter().any(|end| path.ends_with(end));
        if method != Method::GET || streams {
            continue;
        }
        for added in [false, true] {
            let path = routes::filled(path, |name| id(name, shop.project, shop.production, added));
            let r = app.get(&path, &owner.auth).await;
            answered += usize::from(r.status.is_success());
            let mut found = BTreeSet::new();
            places(&r.body, &addon.to_string(), "", &mut found);
            found.retain(|at| !at.ends_with("addon.id") && !at.ends_with(".addon_id") && at != "resource.id");
            if path.contains("/addons") {
                found.retain(|at| at != ".id" && at != "data.id");
            }
            if !found.is_empty() || r.text.contains(&inside.to_string()) {
                wrong.push(format!("{path}: {found:?} in {}", r.text));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert!(answered > 100, "only {answered} answers were looked at");
}

#[tokio::test]
async fn its_services_start_again_by_themselves() {
    let shop = Shop::start().await;
    let (server, app, owner) = (&shop.server, &shop.server.app, &shop.server.owner.auth);
    let id = shop.adds(json!({ "slug": "queue" })).await;
    let own = shop.deploys(shop.production).await;
    let services = server.services(shop.production).await;
    let named = |name: &str| {
        let found = services.iter().find(|s| s["service_name"] == name).unwrap();
        found["service_id"].as_str().unwrap().to_owned()
    };
    let (web, broker) = (named("web"), named("queue"));
    let containers = async || {
        let asked = server.rest().await;
        asked.0.iter().map(|(name, i)| (name.clone(), i["id"].clone())).collect::<BTreeMap<_, _>>()
    };
    let newest = async || {
        let r = app.get(&format!("/v1/environments/{}/deployments", shop.production), owner).await;
        r.id_at("/data/0/id")
    };
    let before = containers().await;
    let restart = format!("/v1/environments/{}/restart", shop.production);

    // Without a word about it, only the project's own code starts again.
    app.post(&restart, owner, json!({})).await.assert(StatusCode::NO_CONTENT, "");
    let second = newest().await;
    assert_ne!(second, own);
    shop.ready(second).await;
    assert_eq!(containers().await, before);

    // Both at once would be two deployments.
    let r = app.post(&restart, owner, json!({ "service_ids": [web, broker] })).await;
    assert_eq!(wrong(&r), [("service_ids", "conflict")]);

    // One of its services, and nothing else.
    app.post(&restart, owner, json!({ "service_ids": [broker] })).await.assert(StatusCode::NO_CONTENT, "");
    let seen = shop.seen(id).await;
    shop.ready(seen["latest_deployment"]["id"].as_str().unwrap().parse().unwrap()).await;
    assert_eq!(newest().await, second);
    let after = containers().await;
    assert_eq!(after.keys().collect::<Vec<_>>(), before.keys().collect::<Vec<_>>());
    assert_ne!(after["queue"], before["queue"]);
    assert_eq!(after["queue-disk"], before["queue-disk"]);

    // What a service has a page for is there for it too.
    let its = format!("/v1/environments/{}/services/{broker}", shop.production);
    for path in [
        its.clone(),
        format!("{its}/runs"),
        format!("/v1/services/{broker}"),
        format!("/v1/services/{broker}/metrics?environment_id={}", shop.production),
    ] {
        app.get(&path, owner).await.assert(StatusCode::OK, "");
    }
    // This server keeps no logs, and says so to those who may read them.
    for path in [
        format!("/v1/environments/{}/logs?service_id={broker}", shop.production),
        format!("/v1/deployments/{}/logs", seen["latest_deployment"]["id"].as_str().unwrap()),
    ] {
        app.get(&path, owner).await.assert(StatusCode::NOT_IMPLEMENTED, "not_supported");
    }
}

#[tokio::test]
async fn they_end_with_their_project() {
    let shop = Shop::on(Server::with_databases().await).await;
    let (server, app, owner) = (&shop.server, &shop.server.app, &shop.server.owner.auth);
    shop.adds(json!({ "slug": "cache" })).await;
    let tracker = shop.adds(json!({ "slug": "tracker" })).await;
    assert_eq!(shop.gives(tracker).await["TRACKER_URL"], "http://tracker:9000");
    shop.deploys(shop.production).await;

    // Its database is in the Postgres that the apps of the workspace share.
    let asked = server.rest().await;
    assert_eq!(asked.names(), ["cache", "tracker"]);
    assert!(asked.spec("tracker")["hosts"]["db"].is_string(), "{}", asked.spec("tracker"));
    let databases = "SELECT count(*) FROM app_databases WHERE locked_at IS NULL";
    let kept = "SELECT (SELECT count(*) FROM service_volumes WHERE delete_after > now() + interval '23 hours') \
                     + (SELECT count(*) FROM app_databases WHERE delete_after > now() + interval '23 hours')";
    let count = async |sql: &'static str| -> i64 { sqlx::query_scalar(sql).fetch_one(&app.owner_db).await.unwrap() };
    assert_eq!((count(databases).await, count(kept).await), (1, 0));

    let path = format!("/v1/projects/{}", shop.project);
    app.delete_json(&path, owner, json!({ "confirm_name": "Shop" })).await.assert(StatusCode::NO_CONTENT, "");
    assert!(server.asked().await.names().is_empty());
    assert_eq!(count("SELECT count(*) FROM projects").await, 0);
    assert_eq!(count("SELECT count(*) FROM addons").await, 0);
    // The disk of the one and the database of the other are kept for a day.
    assert_eq!((count(databases).await, count(kept).await), (0, 2));
}
