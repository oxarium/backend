//! What a project needs beside its code (compute.md "What a project needs beside its code"): the first deployment makes
//! the keys and the database that its build speaks of, gives the names that the code has for its add-ons, and says the
//! rest.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::time::Duration;

use common::agent::SimAgent;
use common::http_router::HttpRouterSim;
use common::s3::tar_zst;
use common::server::{DATABASES, Server};
use common::{Auth, Resp};
use http::StatusCode;
use oxarium_backend::compute::builds;
use serde_json::{Map, Value, json};
use uuid::Uuid;

/// A project whose code comes from a repository, on a server that builds it.
struct Shop {
    server: Server,
    project: Uuid,
    production: Uuid,
}

impl Shop {
    async fn start() -> Self {
        let mut has = DATABASES.to_vec();
        has.extend([
            ("REGISTRY_HOST", "registry.example.test"),
            ("BUILDER_IMAGE", "registry.example/oxarium-builder:1"),
            ("BUILD_ON_SYSTEM_NODE", "true"),
            ("BUILD_RATE_PER_HOUR", "100"),
        ]);
        let mut server = Server::with(&has).await;
        // The first agent that builds from any Git server.
        server.node.version = "0.8.0-sim".to_owned();
        server.run().await;
        let (app, owner) = (&server.app, &server.owner);
        let (project, production) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
        let link = json!({ "provider": "git", "url": "https://git.example.com/acme/shop" });
        app.put(&format!("/v1/projects/{project}/repository"), &owner.auth, link).await.assert(StatusCode::OK, "");
        Self { server, project, production }
    }

    fn owner(&self) -> &Auth {
        &self.server.owner.auth
    }

    /// Somebody deploys the code: the deployment, and the build that the server is told to run.
    async fn begins(&self, auth: &Auth, environment: Uuid, more: Value) -> (Uuid, Value) {
        let app = &self.server.app;
        let mut body = json!({ "source": { "type": "git", "sha": "ab".repeat(20) } });
        body.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        let r = app.post(&format!("/v1/environments/{environment}/deployments"), auth, body).await;
        r.assert(StatusCode::CREATED, "");
        builds::run(&app.state).await;
        (r.id_at("/id"), self.build().await.expect("a build"))
    }

    async fn build(&self) -> Option<Value> {
        let r = self.server.node.desired(0, 0).await;
        r.assert(200, "");
        r.body["instances"].as_array().unwrap().iter().find(|i| i["kind"] == "build").cloned()
    }

    /// The builder is at its end, and the server says what it left.
    async fn ends(&self, build: &Value, said: Value) {
        let (app, node) = (&self.server.app, &self.server.node);
        let said = json!({
            "id": build["id"], "generation": build["generation"], "state": "stopped", "restarts": 0, "build": said,
        });
        let mut report = SimAgent::report_body(0, json!([said]), json!([]));
        report["agent_version"] = json!(node.version);
        loop {
            let answer = node.call("POST", "/agent/v1/report", Some(&report)).await;
            if answer.status != 429 {
                answer.assert(200, "");
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        builds::run(&app.state).await;
    }

    /// Somebody deploys the code, and its build says that `web` needs `needs`.
    async fn builds(&self, auth: &Auth, environment: Uuid, more: Value, needs: Value) -> Uuid {
        let (id, build) = self.begins(auth, environment, more).await;
        self.ends(&build, built(needs)).await;
        id
    }

    async fn deploys(&self, environment: Uuid, needs: Value) -> Value {
        let id = self.builds(self.owner(), environment, json!({}), needs).await;
        self.ready(id).await
    }

    async fn ready(&self, id: Uuid) -> Value {
        let d = self.server.finish(id).await;
        assert_eq!(d["status"], "ready", "{d}");
        d
    }

    /// The variables of an environment, and whether the platform gives them.
    async fn variables(&self, environment: Uuid) -> Vec<(String, bool)> {
        let r = self.server.app.get(&format!("/v1/environments/{environment}/variables"), self.owner()).await;
        r.assert(StatusCode::OK, "");
        let of = |v: &Value| (v["key"].as_str().unwrap().to_owned(), v["managed"] == true);
        r.body["data"].as_array().unwrap().iter().map(of).collect()
    }

    /// Those that builds see.
    async fn seen(&self, environment: Uuid) -> Vec<String> {
        let r = self.server.app.get(&format!("/v1/environments/{environment}/variables"), self.owner()).await;
        r.assert(StatusCode::OK, "");
        let all = r.body["data"].as_array().unwrap().iter().filter(|v| v["build"] == true);
        all.map(|v| v["key"].as_str().unwrap().to_owned()).collect()
    }

    async fn sets(&self, auth: &Auth, environment: Uuid, name: &str, body: Value) -> Resp {
        self.server.app.put(&format!("/v1/environments/{environment}/variables/{name}"), auth, body).await
    }

    /// What the container of a deployment that serves was started with.
    async fn container(&self, deployment: &Value) -> Value {
        let r = self.server.node.desired(0, 0).await;
        r.assert(200, "");
        let mut instances = r.body["instances"].as_array().unwrap().iter();
        let its = instances
            .find(|i| i["spec"]["service"]["deployment_id"] == deployment["id"] && i["spec"]["restart"] != "never");
        its.unwrap_or_else(|| panic!("{}", r.body))["spec"].clone()
    }

    /// The command before the release of a deployment, as the server is told to run it.
    async fn runs_once(&self) -> Value {
        for _ in 0..12 {
            self.server.settle().await;
            let r = self.server.node.desired(0, 0).await;
            r.assert(200, "");
            let mut instances = r.body["instances"].as_array().unwrap().iter();
            if let Some(its) = instances.find(|i| i["kind"] == "container" && i["spec"]["restart"] == "never") {
                assert_eq!(its.get("one_off"), None, "nothing that an agent does not know: {its}");
                return its["spec"].clone();
            }
            self.server.run().await;
        }
        panic!("no command before the release");
    }

    /// The container that a deployment on its way starts to serve, as the server is told.
    async fn starts_next(&self, deployment: Uuid) -> Value {
        for _ in 0..12 {
            self.server.settle().await;
            let r = self.server.node.desired(0, 0).await;
            r.assert(200, "");
            let its = |i: &&Value| {
                i["spec"]["service"]["deployment_id"] == json!(deployment) && i["spec"]["restart"] != "never"
            };
            if let Some(its) = r.body["instances"].as_array().unwrap().iter().find(its) {
                return its["spec"].clone();
            }
            self.server.run().await;
        }
        panic!("nothing starts for {deployment}");
    }

    /// Whether the containers of `web` run out of memory from now on.
    fn runs_out(&self, it_does: bool) {
        let said = json!({
            "state": "failed", "healthy": null, "message": "out of memory (exit code 137)",
            "app": { "last_exit": "oom", "exit_code": 137 },
        });
        let mut goes = self.server.goes.lock().unwrap();
        goes.clear();
        goes.extend(it_does.then_some(("web", said)));
    }

    /// The containers that are there now were made so many minutes earlier.
    async fn minutes_later(&self, minutes: i32) {
        sqlx::query("UPDATE instances SET created_at = created_at - make_interval(mins => $1)")
            .bind(minutes)
            .execute(&self.server.app.owner_db)
            .await
            .unwrap();
    }

    /// How much memory `web` has, in MiB.
    async fn has(&self) -> i64 {
        mib(&self.server.services(self.production).await[0])
    }

    /// How the login `name` of the project's database is to be, as the server is told.
    async fn login(&self, name: &str) -> Value {
        let r = self.server.node.desired(0, 0).await;
        r.assert(200, "");
        let instances = r.body["instances"].as_array().unwrap();
        let of = |i: &Value| i["spec"]["roles"].as_array().unwrap().iter().find(|role| role["name"] == name).cloned();
        instances.iter().find(|i| i["kind"] == "postgres").and_then(of).unwrap_or_else(|| panic!("{name}: {}", r.body))
    }

    /// The schemas that the server is told to make.
    async fn schemas(&self) -> Value {
        let r = self.server.node.desired(0, 0).await;
        r.assert(200, "");
        let instances = r.body["instances"].as_array().unwrap();
        instances.iter().find(|i| i["kind"] == "postgres").map(|i| i["spec"]["schemas"].clone()).unwrap()
    }

    async fn names_of_services(&self) -> Value {
        let r = self.server.app.get(&format!("/v1/projects/{}/services", self.project), self.owner()).await;
        r.assert(StatusCode::OK, "");
        r.body["data"].as_array().unwrap().iter().map(|service| service["name"].clone()).collect()
    }

    async fn database(&self, environment: Uuid) -> Resp {
        self.server.app.get(&format!("/v1/environments/{environment}/database"), self.owner()).await
    }

    /// From now on the catalogue has a Redis and a MySQL.
    async fn offers(&self) {
        let redis = offered(&self.server, "redis", "redis://default:${STORE_PASSWORD}@${name}:6379");
        let mysql = offered(&self.server, "mysql", "mysql://app:${STORE_PASSWORD}@${name}:3306/app");
        self.server.offers(&[redis, mysql]).await;
    }

    /// The owner adds one of them to production, and it runs.
    async fn adds(&self, body: Value) -> Value {
        let path = format!("/v1/environments/{}/addons", self.production);
        let r = self.server.app.post(&path, self.owner(), body).await;
        r.assert(StatusCode::CREATED, "");
        self.ready(r.id_at("/latest_deployment/id")).await;
        r.body
    }

    /// The names that the project has for the add-ons of an environment.
    async fn names(&self, environment: Uuid) -> Vec<String> {
        let r = self.server.app.get(&format!("/v1/environments/{environment}/addons"), self.owner()).await;
        r.assert(StatusCode::OK, "");
        let of = |addon: &Value| addon["names"].as_array().unwrap().clone();
        let all = r.body["data"].as_array().unwrap().iter().flat_map(of);
        all.map(|name| name["key"].as_str().unwrap().to_owned()).collect()
    }
}

/// The versions of a project whose code has an `oxarium.toml`.
impl Shop {
    /// The server brings the file that the build of a deployment has found.
    async fn brings(&self, deployment: Uuid, file: &str) {
        let left = tar_zst(&[("oxarium.toml", file.as_bytes())]);
        self.server.node.bring(&format!("/agent/v1/builds/{deployment}/artifacts"), left).await.assert(204, "");
    }

    /// Somebody deploys version `n` with this file, or with none, and its build makes these services. Answers with the
    /// deployment, and with what the builder was told: `[name, if_listed, root, start]` of each service.
    async fn version(&self, auth: &Auth, environment: Uuid, n: u8, file: &str, services: &[&str]) -> (Uuid, Value) {
        let (id, build) = self.begins(auth, environment, json!({})).await;
        if !file.is_empty() {
            self.brings(id, file).await;
        }
        self.makes(&build, n, services).await;
        (id, told(&build))
    }

    /// The same with apps that somebody picks for it, and without a file.
    async fn picks(&self, auth: &Auth, environment: Uuid, n: u8, apps: &[&str], services: &[&str]) -> (Uuid, Value) {
        let (id, build) = self.begins(auth, environment, json!({ "apps": apps })).await;
        self.makes(&build, n, services).await;
        (id, told(&build))
    }

    /// A build is done, and has made version `n` of these services.
    async fn makes(&self, build: &Value, n: u8, services: &[&str]) {
        let made = |name: &&str| {
            json!({
                "name": name, "state": "succeeded", "builder": "node", "runtime": "container",
                "digest": digest_of(n), "image_bytes": 81_234_567, "duration_ms": 84_211, "needs": {},
            })
        };
        let services: Vec<Value> = services.iter().map(made).collect();
        self.ends(build, json!({ "phase": "done", "failure": null, "services": services })).await;
    }

    /// The services of the project: `[root, start, what a file has set]` of each one.
    async fn definitions(&self) -> Value {
        let r = self.server.app.get(&format!("/v1/projects/{}/services", self.project), self.owner()).await;
        r.assert(StatusCode::OK, "");
        let of = |s: &Value| {
            let said = json!([s["root"], s["config"]["start"], s["config_keys_from_file"]]);
            (s["name"].as_str().unwrap().to_owned(), said)
        };
        r.body["data"].as_array().unwrap().iter().map(of).collect::<Map<_, _>>().into()
    }

    /// How the containers of a deployment start, by the name of the service. `null`: as their image says.
    async fn starts(&self, deployment: Uuid) -> Value {
        let r = self.server.node.desired(0, 0).await;
        r.assert(200, "");
        let instances = r.body["instances"].as_array().unwrap().iter();
        let its = instances.filter(|i| i["spec"]["service"]["deployment_id"] == json!(deployment));
        let of = |i: &Value| {
            let spec = &i["spec"];
            (spec["env"]["OXARIUM_SERVICE"].as_str().unwrap().to_owned(), spec["command"][2].clone())
        };
        its.map(of).collect::<Map<_, _>>().into()
    }

    /// Which version of each service runs in an environment.
    async fn versions(&self, environment: Uuid) -> Value {
        let of = |s: &Value| {
            let image = s["image"].as_str().unwrap();
            let n = (0..=u8::MAX).find(|n| image.ends_with(&digest_of(*n)));
            (s["service_name"].as_str().unwrap().to_owned(), json!(n))
        };
        self.server.services(environment).await.iter().map(of).collect::<Map<_, _>>().into()
    }
}

fn mib(of: &Value) -> i64 {
    of["resources"]["memory_bytes"].as_i64().unwrap() >> 20
}

/// What the builder was told of the services: `[name, if_listed, root, start]` of each one.
fn told(build: &Value) -> Value {
    let of = |s: &Value| json!([s["name"], s["if_listed"], s["root"], s["start"]]);
    build["spec"]["services"].as_array().unwrap().iter().map(of).collect()
}

fn digest_of(version: u8) -> String {
    format!("sha256:{}", format!("{version:02x}").repeat(32))
}

/// What a build leaves whose `web` needs `needs`.
fn built(needs: Value) -> Value {
    let web = json!({
        "name": "web", "state": "succeeded", "builder": "php", "framework": "Laravel", "runtime": "container",
        "digest": format!("sha256:{}", "5e".repeat(32)), "image_bytes": 81_234_567, "port": 3000, "start": "serve",
        "duration_ms": 84_211, "needs": needs,
    });
    json!({ "phase": "done", "failure": null, "services": [web] })
}

/// An add-on of one container that is spoken to at `address`.
fn offered(server: &Server, slug: &str, address: &str) -> Value {
    let file = "
services:
  store:
    image: REGISTRY/acme/store:8
    environment: { PASSWORD: '${STORE_PASSWORD}' }
";
    let settings = json!({
        "name": slug, "description": "Something for a project", "category": "development", "tags": ["test"],
        "website": "https://apps.example.com", "source": "https://github.com/example/apps", "memory": 80,
        "values": { "STORE_PASSWORD": { "generate": "password" } },
        "gives": { format!("{}_URL", slug.to_uppercase()): address },
    });
    server.entry(slug, "000000000001", &server.file(file), settings)
}

/// What the builder says of code that reads where its Redis is, and the password.
fn cached() -> Value {
    json!({ "addons": { "redis": { "CACHE_HOST": "host", "CACHE_PASSWORD": "password" } } })
}

/// Variables that somebody has to say.
fn asked(keys: &[&str]) -> Value {
    keys.iter().map(|key| json!({ "key": key, "example": "" })).collect()
}

/// What the builder says of a new Laravel project.
fn laravel() -> Value {
    json!({
        "secrets": { "APP_KEY": "base64:32" },
        "database": {
            "DB_CONNECTION": "type:pgsql", "DB_HOST": "host", "DB_PORT": "port", "DB_DATABASE": "name",
            "DB_USERNAME": "user", "DB_PASSWORD": "password",
        },
        "release": "php artisan migrate --force",
        "addons": { "redis": { "REDIS_URL": "url" } },
        "variables": [{ "name": "MAIL_HOST", "example": "smtp.example.com" }, { "name": "APP_KEY", "example": "" }],
    })
}

const OF_THE_DATABASE: [&str; 6] = ["DB_CONNECTION", "DB_DATABASE", "DB_HOST", "DB_PASSWORD", "DB_PORT", "DB_USERNAME"];

/// The password in an address of the database.
fn password(url: &Value) -> &str {
    let url = url.as_str().unwrap();
    url.split_once("://").and_then(|(_, rest)| rest.split_once('@')?.0.split_once(':')).unwrap().1
}

#[tokio::test]
async fn a_new_project_gets_its_keys_and_its_database() {
    let shop = Shop::start().await;
    assert_eq!(shop.names_of_services().await, json!([]), "nobody has named one");
    let first = shop.deploys(shop.production, laravel()).await;
    let made = OF_THE_DATABASE.into_iter().chain(["APP_KEY"]).collect::<Vec<_>>();
    let needs = json!({
        "made": made, "database": "made", "disks": [], "address": [], "build": [],
        "addons": [{ "slug": "redis", "variables": { "REDIS_URL": "url" } }],
        "variables": [{ "key": "MAIL_HOST", "example": "smtp.example.com" }],
    });
    assert_eq!(first["needs"], needs);
    assert_eq!(first["builds"][0]["framework"], "Laravel");
    let command = json!({ "command": "php artisan migrate --force", "service_name": "web", "state": "succeeded" });
    assert_eq!(first["release_command"], command);

    let container = shop.container(&first).await;
    let has = &container["secret_env"];
    let key = has["APP_KEY"].as_str().unwrap().strip_prefix("base64:").unwrap();
    assert_eq!(data_encoding::BASE64.decode(key.as_bytes()).unwrap().len(), 32);
    let url = has["DATABASE_URL"].as_str().unwrap();
    let user = has["DB_USERNAME"].as_str().unwrap();
    assert!(user.starts_with("app.") && url.starts_with(&format!("postgres://{user}:")), "{user}");
    assert_eq!(has["DB_PASSWORD"], password(&has["DATABASE_URL"]));
    let rest = ["DB_CONNECTION", "DB_HOST", "DB_PORT", "DB_DATABASE"].map(|name| has[name].as_str().unwrap());
    assert_eq!(rest, ["pgsql", "db.oxarium.internal", "5432", "main"]);
    assert_eq!(container["env"]["PORT"], "3000", "the port that its image names");
    let services = shop.server.services(shop.production).await;
    let web = &services[0];
    assert_eq!((services.len(), &web["service_name"], &web["kind"]), (1, &json!("web"), &json!("web")), "{web}");
    assert_eq!(web["config"]["port"], Value::Null, "nobody has set one: {web}");

    // They are shown as what they are: the database's belong to it.
    let mut listed: Vec<(String, bool)> = OF_THE_DATABASE.map(|name| (name.to_owned(), true)).to_vec();
    listed.push(("APP_KEY".to_owned(), false));
    listed.extend(["DATABASE_MIGRATION_URL", "DATABASE_URL"].map(|name| (name.to_owned(), true)));
    listed.sort();
    assert_eq!(shop.variables(shop.production).await, listed);
    let r = shop.database(shop.production).await;
    r.assert(StatusCode::OK, "");
    let database = r.id_at("/id");
    let names = r.body["connection"]["variables"].as_array().unwrap();
    assert!(OF_THE_DATABASE.iter().all(|name| names.contains(&json!(name))), "{names:?}");
    let audit = format!("/v1/workspaces/{}/audit", shop.server.owner.workspace_id);
    let audit = shop.server.app.get(&audit, shop.owner()).await.text;
    assert!(audit.contains("Deployment #1 needs it (Laravel).") && audit.contains("database.created"), "{audit}");
    assert!(audit.contains("service.created"), "{audit}");
    assert!(!audit.contains(key) && !audit.contains(password(&has["DATABASE_URL"])));

    // The next one finds everything there.
    let second = shop.deploys(shop.production, laravel()).await;
    assert_eq!((&second["needs"]["made"], &second["needs"]["database"]), (&json!([]), &json!("there")));
    assert_eq!(shop.container(&second).await["secret_env"], *has);

    // Another password of the database is one under all of its names.
    let app = &shop.server.app;
    let rotate = format!("/v1/databases/{database}/credentials/rotate");
    app.post(&rotate, shop.owner(), json!({ "role": "app" })).await.assert(StatusCode::NO_CONTENT, "");
    let third = shop.deploys(shop.production, laravel()).await;
    let now = shop.container(&third).await["secret_env"].clone();
    assert!(now["DB_PASSWORD"] != has["DB_PASSWORD"] && now["DB_PASSWORD"] == password(&now["DATABASE_URL"]));

    // Without the database, its names go too.
    let gone = json!({ "confirm_name": r.body["ref"] });
    app.delete_json(&format!("/v1/databases/{database}"), shop.owner(), gone).await.assert(StatusCode::NO_CONTENT, "");
    assert_eq!(shop.variables(shop.production).await, [("APP_KEY".to_owned(), false)]);
}

/// Frameworks change their tables with the login that they are given: the command before a release has the owner's, by
/// the names that the project has for it, and that of the app may do what the owner may.
#[tokio::test]
async fn code_may_change_the_tables_of_its_database() {
    let shop = Shop::start().await;
    let (first, build) = shop.begins(shop.owner(), shop.production, json!({})).await;
    shop.ends(&build, built(laravel())).await;
    let once = shop.runs_once().await["secret_env"].clone();
    let first = shop.ready(first).await;
    let serves = shop.container(&first).await["secret_env"].clone();
    let owners = &serves["DATABASE_MIGRATION_URL"];
    let user = serves["DB_USERNAME"].as_str().unwrap();
    assert_eq!(user.replace("app.", "migration."), once["DB_USERNAME"].as_str().unwrap());
    assert!(user.starts_with("app.") && serves["DATABASE_URL"] != *owners, "the app goes on with its own: {user}");
    assert_eq!((once["DB_PASSWORD"].as_str(), &once["DATABASE_URL"]), (Some(password(owners)), owners));
    let same = ["APP_KEY", "DATABASE_MIGRATION_URL", "DB_CONNECTION", "DB_DATABASE", "DB_HOST", "DB_PORT"];
    assert!(same.iter().all(|name| once[name] == serves[name] && !once[name].is_null()));
    assert_eq!(shop.login("app").await["as_owner"], true);
    for name in ["migration", "readonly"] {
        assert_eq!(shop.login(name).await.get("as_owner"), None, "{name}");
    }

    // A database of an older release gets that with the next deployment, and not before.
    let db = &shop.server.app.owner_db;
    for sql in [
        "UPDATE databases SET app_as_owner = false",
        "UPDATE instances SET spec = jsonb_set(spec, '{roles,0}', (spec #> '{roles,0}') - 'as_owner') WHERE kind = 'postgres'",
    ] {
        sqlx::query(sql).execute(db).await.unwrap();
    }
    assert_eq!(shop.login("app").await.get("as_owner"), None);
    shop.deploys(shop.production, laravel()).await;
    assert_eq!(shop.login("app").await["as_owner"], true);
}

/// Rails has a database for its cache and one for its jobs: each is a schema of the one that the environment has.
#[tokio::test]
async fn rails_has_a_schema_for_each_of_its_databases() {
    let mut shop = Shop::start().await;
    shop.server.node.version = "0.9.0-sim".to_owned();
    shop.server.run().await;
    let rails = |more: &[&str]| {
        let mut names: serde_json::Map<String, Value> = more
            .iter()
            .map(|name| (format!("{}_DATABASE_URL", name.to_uppercase()), json!(format!("schema:{name}"))))
            .collect();
        names.insert("TOAST_DATABASE_URL".to_owned(), json!("schema:pg_toast"));
        json!({
            "secrets": { "SECRET_KEY_BASE": "hex:64" }, "database": names, "release": "bundle exec rails db:prepare",
            "values": { "SOLID_QUEUE_IN_PUMA": "true", "OXARIUM_URL": "x", "LINES": "a\nb" },
        })
    };
    let (first, build) = shop.begins(shop.owner(), shop.production, json!({})).await;
    shop.ends(&build, built(rails(&["cache"]))).await;
    let once = shop.runs_once().await["secret_env"].clone();
    let first = shop.ready(first).await;
    assert_eq!(first["needs"]["made"], json!(["CACHE_DATABASE_URL", "SECRET_KEY_BASE", "SOLID_QUEUE_IN_PUMA"]));
    let container = shop.container(&first).await;
    let has = &container["secret_env"];
    let into = |url: &Value, schema: &str| json!(format!("{}?schema_search_path={schema}", url.as_str().unwrap()));
    assert_eq!(has["CACHE_DATABASE_URL"], into(&has["DATABASE_URL"], "cache"));
    assert_eq!(once["CACHE_DATABASE_URL"], into(&has["DATABASE_MIGRATION_URL"], "cache"), "the owner makes the tables");
    assert_eq!((&has["SOLID_QUEUE_IN_PUMA"], has.get("LINES")), (&json!("true"), None));
    assert_eq!(shop.schemas().await, json!(["cache"]));

    // Another one comes with a later version, and somebody has said that no jobs run beside the site.
    shop.sets(shop.owner(), shop.production, "SOLID_QUEUE_IN_PUMA", json!({ "value": "" }))
        .await
        .assert(StatusCode::OK, "");
    let second = shop.deploys(shop.production, rails(&["cache", "queue"])).await;
    assert_eq!(second["needs"]["made"], json!(["QUEUE_DATABASE_URL"]));
    assert_eq!(shop.schemas().await, json!(["cache", "queue"]));

    // Another password is one in all of them.
    let database = shop.database(shop.production).await.id_at("/id");
    let rotate = format!("/v1/databases/{database}/credentials/rotate");
    let r = shop.server.app.post(&rotate, shop.owner(), json!({ "role": "app" })).await;
    r.assert(StatusCode::NO_CONTENT, "");
    let third = shop.deploys(shop.production, rails(&["cache", "queue"])).await;
    let now = shop.container(&third).await["secret_env"].clone();
    assert!(now["DATABASE_URL"] != has["DATABASE_URL"]);
    assert_eq!(now["QUEUE_DATABASE_URL"], into(&now["DATABASE_URL"], "queue"));
}

/// Code that takes its database only with TLS gets the port that has it, in every name that leads there, as soon as the
/// routers have one and the server lets apps go to it. What a deployment has stays with it.
#[tokio::test]
async fn code_that_takes_its_database_with_tls_only() {
    let mut shop = Shop::start().await;
    // The database's router, as the server that runs it knows it. It speaks to the console like the other one.
    let runs = shop.server.node.desired(0, 0).await.body;
    let router = runs["instances"].as_array().unwrap().iter().find(|i| i["spec"]["identity"] == "db-router");
    let router = router.expect("a database router")["id"].as_str().unwrap().parse().unwrap();
    let router = HttpRouterSim::start(&shop.server.node, router).await;
    let says = async |said: Value| {
        router.call("POST", "/agent/v1/router/report", Some(&said)).await.assert(204, "");
    };
    let needs = |tls: bool| json!({ "database": { "DB_PORT": "port" }, "release": "bin/migrate", "tls": tls });
    let has = |container: &Value| {
        let of = |name: &str| container["secret_env"][name].as_str().unwrap().to_owned();
        let port = |url: String| url.split_once(".internal:").unwrap().1.split_once('/').unwrap().0.to_owned();
        [port(of("DATABASE_URL")), port(of("DATABASE_MIGRATION_URL")), of("DB_PORT")]
    };
    // The router has no such port yet, and then the server does not lead there.
    says(json!({ "router_version": "0.7.0", "databases": [] })).await;
    let first = shop.deploys(shop.production, needs(true)).await;
    assert_eq!(has(&shop.container(&first).await), ["5432"; 3]);
    says(json!({ "router_version": "0.8.0", "pg_tls": true, "databases": [] })).await;
    let second = shop.deploys(shop.production, needs(true)).await;
    assert_eq!(has(&shop.container(&second).await), ["5432"; 3]);

    shop.server.node.version = "0.9.0-sim".to_owned();
    shop.server.run().await;
    let (third, build) = shop.begins(shop.owner(), shop.production, json!({})).await;
    shop.ends(&build, built(needs(true))).await;
    assert_eq!(has(&shop.runs_once().await), ["5433"; 3], "the command before the release as well");
    let third = shop.ready(third).await;
    assert_eq!(has(&shop.container(&third).await), ["5433"; 3]);
    // Another version of the code may do without, and the one from before comes back as it was.
    let fourth = shop.deploys(shop.production, needs(false)).await;
    assert_eq!(has(&shop.container(&fourth).await), ["5432"; 3]);
    let back = format!("/v1/environments/{}/rollback", shop.production);
    let r = shop.server.app.post_empty(&back, shop.owner()).await;
    r.assert(StatusCode::CREATED, "");
    let fifth = shop.ready(r.id_at("/id")).await;
    assert_eq!(has(&shop.container(&fifth).await), ["5433"; 3]);
}

/// Nobody knows what new code needs: a version that does not serve yet gets twice the memory that it has run out of.
#[tokio::test]
async fn new_code_that_runs_out_of_memory_gets_more() {
    let shop = Shop::start().await;
    let (first, build) = shop.begins(shop.owner(), shop.production, json!({})).await;
    shop.ends(&build, built(laravel())).await;
    assert_eq!(mib(&shop.runs_once().await), 256);
    // The command before its release,
    shop.runs_out(true);
    shop.server.run().await;
    assert_eq!(mib(&shop.runs_once().await), 512);
    shop.runs_out(false);
    assert_eq!(mib(&shop.starts_next(first).await), 512);
    // and the version itself.
    shop.runs_out(true);
    shop.server.run().await;
    assert_eq!(mib(&shop.starts_next(first).await), 1024);
    shop.runs_out(false);
    let first = shop.ready(first).await;
    assert_eq!((mib(&shop.container(&first).await), shop.has().await), (1024, 1024));
    let audit = format!("/v1/workspaces/{}/audit", shop.server.owner.workspace_id);
    let audit = shop.server.app.get(&audit, shop.owner()).await.text;
    assert_eq!(audit.matches("service.updated").count(), 1, "{audit}");

    // The next version may need more again. The one that serves stays as it is meanwhile.
    shop.minutes_later(11).await;
    let second = shop.builds(shop.owner(), shop.production, json!({}), json!({})).await;
    assert_eq!(mib(&shop.starts_next(second).await), 1024);
    shop.runs_out(true);
    shop.server.run().await;
    assert_eq!((mib(&shop.starts_next(second).await), shop.has().await), (2048, 1024));
    shop.runs_out(false);
    shop.ready(second).await;
    assert_eq!(shop.has().await, 2048);

    // A size that somebody has set stays.
    let web = shop.server.services(shop.production).await[0].clone();
    let path = format!("/v1/environments/{}/services/{}", shop.production, web["service_id"].as_str().unwrap());
    let size = json!({ "cpu_millis": web["resources"]["cpu_millis"], "memory_bytes": 512 << 20 });
    let r = shop.server.app.patch(&path, shop.owner(), json!({ "resources": size })).await;
    r.assert(StatusCode::OK, "");
    shop.runs_out(true);
    for (needs, detail) in [
        (laravel(), "the release command ran out of memory: it has 512 MiB, as much as the service"),
        (json!({}), "service `web`: out of memory (exit code 137). It had 512 MiB."),
    ] {
        let next = shop.builds(shop.owner(), shop.production, json!({}), needs).await;
        let d = shop.server.finish(next).await;
        assert_eq!((&d["status"], &d["status_detail"]), (&json!("failed"), &json!(detail)), "{d}");
        assert_eq!(shop.has().await, 512);
    }
}

/// A container that runs out of memory before it was ever ready is `starting` before and after. The console looks at it
/// at once all the same.
#[tokio::test]
async fn new_code_that_runs_out_of_memory_while_it_starts_is_seen_at_once() {
    let shop = Shop::start().await;
    let starts = |app: Value| {
        let mut goes = shop.server.goes.lock().unwrap();
        goes.clear();
        goes.extend([("web", json!({ "state": "starting", "healthy": null, "app": app }))]);
    };
    let is_due = async || {
        let due = "SELECT EXISTS (SELECT 1 FROM compute_attention WHERE due_at <= now())";
        sqlx::query_scalar::<_, bool>(due).fetch_one(&shop.server.app.owner_db).await.unwrap()
    };
    starts(json!({}));
    let first = shop.builds(shop.owner(), shop.production, json!({}), json!({})).await;
    assert_eq!(mib(&shop.starts_next(first).await), 256);
    shop.server.run().await;
    shop.server.settle().await;
    shop.server.run().await;
    assert!(!is_due().await, "nothing is new");
    starts(json!({ "last_exit": "oom", "exit_code": 137 }));
    shop.server.run().await;
    assert!(is_due().await);
    assert_eq!(mib(&shop.starts_next(first).await), 512);
}

/// An app may be ready before it has all that it needs: a version that has just begun to serve gets more too.
#[tokio::test]
async fn an_app_that_runs_out_of_memory_right_after_its_release_gets_more() {
    let shop = Shop::start().await;
    let first = shop.deploys(shop.production, json!({})).await;
    let has = async || {
        shop.server.settle().await;
        (mib(&shop.container(&first).await), shop.has().await)
    };
    assert_eq!(has().await, (256, 256));
    for more in [512, 1024] {
        shop.runs_out(true);
        shop.server.run().await;
        assert_eq!(has().await, (more, more));
    }
    let audit = format!("/v1/workspaces/{}/audit", shop.server.owner.workspace_id);
    let audit = shop.server.app.get(&audit, shop.owner()).await.text;
    assert_eq!(audit.matches("service.updated").count(), 2, "{audit}");
    shop.runs_out(false);
    shop.server.run().await;
    assert_eq!(has().await, (1024, 1024));

    // One that has served for a while has another reason. It is started again as it is, and an alert says why.
    shop.minutes_later(11).await;
    shop.runs_out(true);
    shop.server.run().await;
    assert_eq!(has().await, (1024, 1024));

    // The next version starts with as much.
    shop.runs_out(false);
    let second = shop.deploys(shop.production, json!({})).await;
    assert_eq!((mib(&shop.container(&second).await), shop.has().await), (1024, 1024));
}

/// It ends where the server has no more, or at 2 GiB.
#[tokio::test]
async fn memory_grows_no_further_than_there_is_room() {
    for (server, most) in [(3_i64 << 30, 2048), (900 << 20, 512)] {
        let shop = Shop::start().await;
        *shop.server.node.has.lock().unwrap() =
            json!({ "cpu_millis": 2000, "memory_bytes": server, "disk_bytes": 40_i64 << 30 });
        shop.server.run().await;
        shop.runs_out(true);
        let id = shop.builds(shop.owner(), shop.production, json!({}), json!({})).await;
        let d = shop.server.finish(id).await;
        let detail = format!("service `web`: out of memory (exit code 137). It had {most} MiB.");
        assert_eq!((&d["status_message"], &d["status_detail"]), (&json!("unhealthy"), &json!(detail)), "{d}");
        assert_eq!(shop.has().await, 256, "no version of it has served");
    }
}

/// Code that asks for its own address gets it under the names that it has for it, while it is built and when it runs.
#[tokio::test]
async fn code_knows_its_own_address() {
    let shop = Shop::start().await;
    let (app, owner) = (&shop.server.app, shop.owner());
    let project = app.get(&format!("/v1/projects/{}", shop.project), owner).await;
    let its_ref = project.body["ref"].as_str().unwrap();
    let at = |name: &str| format!("https://{name}-{its_ref}.apps.example.test");
    let reads = json!({
        "address": {
            "APP_URL": "url", "BACK_URL": "url:/back", "SITE_DOMAIN": "host", "ALLOWED_HOSTS": "hostname",
            "PORT": "url", "ODD": "path",
        },
        "variables": [{ "name": "MAIL_HOST", "example": "" }],
    });
    let names = ["ALLOWED_HOSTS", "APP_URL", "BACK_URL", "SITE_DOMAIN"];

    // Before there is a service, a build is told where one of any name will be.
    let (first, build) = shop.begins(owner, shop.production, json!({})).await;
    assert_eq!(build["spec"]["addresses"], json!({ "*": at("*") }));
    shop.ends(&build, built(reads.clone())).await;
    let first = shop.ready(first).await;
    let needs = json!({
        "made": [], "database": null, "disks": [], "addons": [], "address": names, "build": [],
        "variables": [{ "key": "MAIL_HOST", "example": "" }],
    });
    assert_eq!(first["needs"], needs);
    let env = shop.container(&first).await["env"].clone();
    let host = at("web").replace("https://", "");
    assert_eq!(
        names.map(|name| env[name].clone()),
        [json!(host), json!(at("web")), json!(at("web") + "/back"), json!(host)]
    );
    assert_eq!((&env["OXARIUM_SERVICE_URL"], &env["PORT"], env.get("ODD")), (&json!(at("web")), &json!("3000"), None));
    assert!(shop.variables(shop.production).await.is_empty(), "they are nobody's variables");
    let web = &shop.server.services(shop.production).await[0];
    assert_eq!(web["config"].get("address"), None, "nor settings of the service: {web}");

    // A preview is somewhere else.
    let staging = app.create_environment(owner, shop.project, "staging").await;
    let (id, build) = shop.begins(owner, staging, json!({})).await;
    assert_eq!(build["spec"]["addresses"], json!({ "web": at("web-staging") }));
    shop.ends(&build, built(reads.clone())).await;
    let preview = shop.ready(id).await;
    assert_eq!(shop.container(&preview).await["env"]["APP_URL"], at("web-staging"));

    // A domain of its own goes before the default one, and what somebody has set before both.
    sqlx::query(
        "INSERT INTO domains (id, workspace_id, project_id, environment_id, service_id, hostname, status, \
                              verification_token) \
         SELECT $1, e.workspace_id, e.project_id, e.id, s.id, 'shop.example.org', 'active', 'oxv_' \
           FROM environments e JOIN services s ON s.project_id = e.project_id AND s.name = 'web' WHERE e.id = $2",
    )
    .bind(Uuid::now_v7())
    .bind(shop.production)
    .execute(&app.owner_db)
    .await
    .unwrap();
    shop.server.sets(shop.production, "BACK_URL", Some("https://back.example.org")).await;
    let (id, build) = shop.begins(owner, shop.production, json!({})).await;
    assert_eq!(build["spec"]["addresses"], json!({ "*": at("*"), "web": "https://shop.example.org" }));
    shop.ends(&build, built(reads)).await;
    let last = shop.ready(id).await;
    assert_eq!(last["needs"]["address"], json!(["ALLOWED_HOSTS", "APP_URL", "SITE_DOMAIN"]));
    let container = shop.container(&last).await;
    assert_eq!(
        (&container["env"]["APP_URL"], container["env"].get("BACK_URL")),
        (&json!("https://shop.example.org"), None)
    );
    assert_eq!(container["secret_env"], json!({ "BACK_URL": "https://back.example.org" }));
}

/// The services of a project: name, kind, folder and build command.
async fn set_up(shop: &Shop) -> Vec<(String, String, String, Option<String>)> {
    let r = shop.server.app.get(&format!("/v1/projects/{}/services", shop.project), shop.owner()).await;
    r.assert(StatusCode::OK, "");
    let text = |value: &Value| value.as_str().map(str::to_owned);
    let one = |s: &Value| {
        let named = |key: &str| text(&s[key]).unwrap();
        (named("name"), named("kind"), named("root"), text(&s["config"]["build"]))
    };
    r.body["data"].as_array().unwrap().iter().map(one).collect()
}

/// A build that looked for one app and found these.
fn several(apps: &[Value]) -> Value {
    json!({
        "phase": "detecting", "failure": "detection_failed", "services": [],
        "failure_detail": "service web: this repository holds more than one app",
        "choice": { "service": "web", "apps": apps },
    })
}

fn found(name: &str, framework: &str) -> Value {
    json!({ "name": name, "kind": "web", "root": format!("apps/{name}"), "builder": "node", "framework": framework })
}

/// Of several apps in one repository a person says which ones run. Nothing has to be written into the repository.
#[tokio::test]
async fn several_apps_are_a_choice() {
    let shop = Shop::start().await;
    let (app, owner, production) = (&shop.server.app, shop.owner(), shop.production);
    let command = "go build -o server ./cmd/mailer";
    let mailer = json!({ "name": "mailer", "kind": "worker", "root": "server", "builder": "go", "build": command });
    let outside = json!({ "name": "outside", "kind": "web", "root": "../outside", "builder": "node" });
    let all = [found("docs", "Astro"), found("web", "Next.js"), mailer, outside];
    let (id, build) = shop.begins(owner, production, json!({})).await;
    shop.ends(&build, several(&all)).await;
    let d = shop.server.deployment(id).await;
    assert_eq!((&d["status"], &d["status_message"]), (&json!("failed"), &json!("detection_failed")), "{d}");
    let shown = |name: &str, framework: &str| json!({ "name": name, "kind": "web", "root": format!("apps/{name}"), "framework": framework, "build": null });
    let worker = json!({ "name": "mailer", "kind": "worker", "root": "server", "framework": "go", "build": command });
    let apps = json!([shown("docs", "Astro"), shown("web", "Next.js"), worker]);
    assert_eq!(d["choice"], json!({ "service_name": "web", "apps": apps, "compose": null }));
    assert!(set_up(&shop).await.is_empty());
    let left = async || {
        let services = app.get(&format!("/v1/projects/{}/services", shop.project), owner).await;
        let found = services.body["found"].as_array().unwrap().iter();
        found.map(|app| app["name"].as_str().unwrap().to_owned()).collect::<Vec<_>>()
    };
    assert_eq!(left().await, ["docs", "web", "mailer"]);

    // Only what was found can be chosen, and only for something that is built.
    let path = format!("/v1/environments/{production}/deployments");
    let images = json!({ "web": format!("registry.example.com/web@sha256:{}", "5e".repeat(32)) });
    for (source, apps) in [
        (json!({ "type": "git" }), json!(["web", "outside"])),
        (json!({ "type": "git" }), json!(vec!["web"; 21])),
        (json!({ "type": "images", "images": images }), json!(["web"])),
    ] {
        let r = app.post(&path, owner, json!({ "source": source, "apps": apps })).await;
        r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
        assert_eq!(r.body["errors"][0]["field"], "apps", "{}", r.text);
    }
    assert!(set_up(&shop).await.is_empty());

    let service = |name: &str, kind: &str, root: &str, build: Option<&str>| {
        (name.to_owned(), kind.to_owned(), root.to_owned(), build.map(str::to_owned))
    };
    let (_, build) = shop.begins(owner, production, json!({ "apps": ["web", "mailer", "web"] })).await;
    let (mailer, web) = (service("mailer", "worker", "server", Some(command)), service("web", "web", "apps/web", None));
    assert_eq!(set_up(&shop).await, [mailer.clone(), web.clone()]);
    let spec = build["spec"]["services"].as_array().unwrap();
    let asked: Vec<_> = spec.iter().map(|s| (s["name"].clone(), s["root"].clone(), s["build"].clone())).collect();
    assert_eq!(asked[0], (json!("mailer"), json!("server"), json!(command)));
    assert_eq!(asked[1], (json!("web"), json!("apps/web"), json!(null)));
    let audit = app.get(&format!("/v1/workspaces/{}/audit", shop.server.owner.workspace_id), owner).await.text;
    assert_eq!(audit.matches("service.created").count(), 2, "{audit}");

    // Another one can follow, and nothing happens to those that are there.
    assert_eq!(left().await, ["docs"]);
    shop.begins(owner, production, json!({ "apps": ["docs", "web"] })).await;
    assert!(left().await.is_empty());
    assert_eq!(set_up(&shop).await, [service("docs", "web", "apps/docs", None), mailer, web]);
}

/// The service that the build was about is one of the apps from then on, whatever it is called.
#[tokio::test]
async fn a_service_that_is_there_becomes_one_of_the_apps() {
    let shop = Shop::start().await;
    let (app, owner, production) = (&shop.server.app, shop.owner(), shop.production);
    let services = format!("/v1/projects/{}/services", shop.project);
    let web = json!({ "name": "web", "kind": "web", "config": { "port": 4000 } });
    app.post(&services, owner, web).await.assert(StatusCode::CREATED, "");
    assert_eq!(app.get(&services, owner).await.body["found"], json!([]));
    let (_, build) = shop.begins(owner, production, json!({})).await;
    shop.ends(&build, several(&[found("docs", "Astro"), found("shop", "Next.js")])).await;
    shop.begins(owner, production, json!({ "apps": ["shop", "docs"] })).await;
    let roots: Vec<_> = set_up(&shop).await.into_iter().map(|(name, _, root, _)| (name, root)).collect();
    let expected = [("docs", "apps/docs"), ("web", "apps/shop")];
    assert_eq!(roots, expected.map(|(name, root)| (name.to_owned(), root.to_owned())));
    let r = app.get(&services, owner).await;
    let ports: Vec<&Value> = r.body["data"].as_array().unwrap().iter().map(|s| &s["config"]["port"]).collect();
    assert_eq!(ports[1], &json!(4000), "what somebody has set stays: {}", r.text);
}

/// One folder can hold several programs. The service that runs one of them stays with it when another follows.
#[tokio::test]
async fn programs_of_one_folder_follow_one_another() {
    let shop = Shop::start().await;
    let (app, owner, production) = (&shop.server.app, shop.owner(), shop.production);
    let services = format!("/v1/projects/{}/services", shop.project);
    app.post(&services, owner, json!({ "name": "web", "kind": "web" })).await.assert(StatusCode::CREATED, "");
    let command = |name: &str| format!("go build -o server ./cmd/{name}");
    let program =
        |name: &str| json!({ "name": name, "kind": "web", "root": ".", "builder": "go", "build": command(name) });
    let (_, build) = shop.begins(owner, production, json!({})).await;
    shop.ends(&build, several(&[program("api"), program("hooks")])).await;
    let (_, build) = shop.begins(owner, production, json!({ "apps": ["api"] })).await;
    shop.ends(&build, built(json!({}))).await;
    let found = &app.get(&services, owner).await.body["found"];
    assert_eq!((found[0]["name"].as_str(), found[1].as_object()), (Some("hooks"), None), "{found}");
    shop.begins(owner, production, json!({ "apps": ["hooks"] })).await;
    let builds: Vec<_> = set_up(&shop).await.into_iter().map(|(name, _, _, build)| (name, build)).collect();
    let expected = [("hooks", "hooks"), ("web", "api")];
    assert_eq!(builds, expected.map(|(name, program)| (name.to_owned(), Some(command(program)))));
}

/// A branch may have other apps than production. What somebody picks for its environment counts there, also for its next
/// versions, and for the project once such a version is live in production.
#[tokio::test]
async fn another_environment_has_apps_of_its_own() {
    let shop = Shop::start().await;
    let (app, owner, production) = (&shop.server.app, shop.owner(), shop.production);
    let staging = app.create_environment(owner, shop.project, "staging").await;
    let (id, _) = shop.version(owner, production, 1, "", &["web"]).await;
    shop.ready(id).await;
    let (_, build) = shop.begins(owner, staging, json!({})).await;
    shop.ends(&build, several(&[found("admin", "Vite"), found("docs", "Astro"), found("web", "Next.js")])).await;
    let services = app.get(&format!("/v1/projects/{}/services", shop.project), owner).await;
    assert_eq!(services.body["found"], json!([]), "production has one app");

    let (id, said) = shop.picks(owner, staging, 2, &["docs", "web"], &["docs", "web"]).await;
    shop.ready(id).await;
    let (docs, web) = (json!(["docs", false, "apps/docs", null]), json!(["web", false, "apps/web", null]));
    assert_eq!(said, json!([docs, web]));
    let one = json!({ "docs": ["apps/docs", null, []], "web": [".", null, []] });
    assert_eq!(shop.definitions().await, one);

    let (id, said) = shop.version(owner, production, 3, "", &["web"]).await;
    shop.ready(id).await;
    assert_eq!(said, json!([["docs", true, "apps/docs", null], ["web", false, ".", null]]));

    let (id, said) = shop.version(owner, staging, 4, "", &["docs", "web"]).await;
    shop.ready(id).await;
    assert_eq!(said, json!([docs, web]));
    let (id, said) = shop.picks(owner, staging, 5, &["admin"], &["admin", "docs", "web"]).await;
    shop.ready(id).await;
    let all = json!([["admin", false, "apps/admin", null], docs, web]);
    assert_eq!(said, all);
    assert_eq!(shop.definitions().await["web"], one["web"]);

    // The branch has moved them, so its next version is looked at like a new one.
    let (_, build) = shop.begins(owner, staging, json!({})).await;
    let detail = "service docs: root \"apps/docs\" is not a directory of the repository";
    let gone = json!({ "phase": "detecting", "failure": "config_invalid", "failure_detail": detail, "services": [] });
    shop.ends(&build, gone.clone()).await;
    let (_, build) = shop.begins(owner, staging, json!({})).await;
    let bare =
        json!([["admin", true, "apps/admin", null], ["docs", true, "apps/docs", null], ["web", false, ".", null]]);
    assert_eq!(told(&build), bare);
    let moved = |name: &str| json!({ "name": name, "kind": "web", "root": format!("sites/{name}"), "builder": "node" });
    shop.ends(&build, several(&[moved("docs"), moved("web")])).await;
    let (_, said) = shop.picks(owner, staging, 6, &["docs", "web"], &["docs", "web"]).await;
    let there = |name: &str| json!([name, false, format!("sites/{name}"), null]);
    assert_eq!(said, json!([["admin", true, "apps/admin", null], there("docs"), there("web")]));

    let promoted = app.post_empty(&format!("/v1/deployments/{id}/promote"), owner).await;
    promoted.assert(StatusCode::CREATED, "");
    shop.ready(promoted.id_at("/id")).await;
    assert_eq!(shop.definitions().await["web"], json!(["apps/web", null, []]));
    assert_eq!(shop.version(owner, production, 7, "", &["admin", "docs", "web"]).await.1, all);
}

/// What an API token picks for production counts for its own deployment, until a person has said yes and it is live.
#[tokio::test]
async fn an_agent_picks_apps_and_a_person_says_yes() {
    let shop = Shop::start().await;
    let (app, owner, production) = (&shop.server.app, shop.owner(), shop.production);
    let (_, token) = app.create_token(owner, shop.server.owner.workspace_id, &["deployments:write"], None).await;
    let all = several(&[found("docs", "Astro"), found("web", "Next.js")]);
    let (_, build) = shop.begins(&token, production, json!({})).await;
    shop.ends(&build, all.clone()).await;
    let picked = json!([["docs", false, "apps/docs", null], ["web", false, "apps/web", null]]);
    let (id, said) = shop.picks(&token, production, 1, &["web", "docs"], &["docs", "web"]).await;
    let d = shop.server.finish(id).await;
    assert_eq!((said, &d["status"]), (picked.clone(), &json!("awaiting_approval")), "{d}");
    let seen = app.get(&format!("/v1/approvals/{}", d["approval_id"].as_str().unwrap()), owner).await.text;
    assert!(seen.contains(": from now on with web from apps/web and docs from apps/docs; "), "{seen}");

    // Until then nothing of it is built for anybody else, and a person can still pick them.
    let left = async || {
        let services = app.get(&format!("/v1/projects/{}/services", shop.project), owner).await;
        services.body["found"].as_array().unwrap().len()
    };
    assert_eq!(left().await, 2);
    let (_, build) = shop.begins(owner, production, json!({})).await;
    let unless = json!([["docs", true, "apps/docs", null], ["web", true, "apps/web", null]]);
    assert_eq!(told(&build), unless);
    shop.ends(&build, all).await;

    let (id, said) = shop.picks(&token, production, 2, &["web", "docs"], &["docs", "web"]).await;
    assert_eq!(said, picked);
    let d = shop.server.finish(id).await;
    let approve = format!("/v1/approvals/{}/approve", d["approval_id"].as_str().unwrap());
    app.post_empty(&approve, owner).await.assert(StatusCode::OK, "");
    shop.ready(id).await;
    assert_eq!(left().await, 0);
    assert_eq!(shop.version(owner, production, 3, "", &["docs", "web"]).await.1, picked);
}

/// An app that was found in a folder stays there when the repository gets another one.
#[tokio::test]
async fn an_app_stays_where_it_was_found() {
    let shop = Shop::start().await;
    let (owner, production) = (shop.owner(), shop.production);
    let mut said = built(json!({}));
    said["services"][0]["root"] = json!("apps/web");
    let (id, build) = shop.begins(owner, production, json!({})).await;
    shop.ends(&build, said).await;
    shop.ready(id).await;
    let (_, build) = shop.begins(owner, production, json!({})).await;
    assert_eq!(build["spec"]["services"][0]["root"], "apps/web");
}

/// A project that names its services gets no other one from a build that began before.
#[tokio::test]
async fn only_a_project_without_services_gets_one_from_its_build() {
    let shop = Shop::start().await;
    let (id, build) = shop.begins(shop.owner(), shop.production, json!({})).await;
    assert_eq!(build["spec"]["services"], json!([]), "{build}");
    let api = json!({ "name": "api", "kind": "api" });
    let services = format!("/v1/projects/{}/services", shop.project);
    shop.server.app.post(&services, shop.owner(), api).await.assert(StatusCode::CREATED, "");
    shop.ends(&build, built(json!({}))).await;
    let d = shop.server.finish(id).await;
    assert_eq!((&d["status"], &d["status_message"]), (&json!("failed"), &json!("config_invalid")), "{d}");
    assert_eq!(shop.names_of_services().await, json!(["api"]));
}

/// What an `oxarium.toml` says is for the version that it comes with. The project follows what is live in production.
#[tokio::test]
async fn a_file_speaks_for_its_own_version() {
    const WEB: &str = "[services.web]\nkind = \"web\"\n";
    let more =
        "root = \"shop\"\nstart = \"node next.js\"\n[services.jobs]\nkind = \"worker\"\nstart = \"node jobs.js\"\n";
    let both = format!("{WEB}{more}");
    let shop = Shop::start().await;
    let (app, owner, production) = (&shop.server.app, shop.owner(), shop.production);
    let staging = app.create_environment(owner, shop.project, "staging").await;

    // Nobody has named a service, so the first build makes one.
    let (id, told) = shop.version(owner, production, 1, "", &["web"]).await;
    shop.ready(id).await;
    let bare = json!([".", null, []]);
    assert_eq!((told, shop.definitions().await), (json!([]), json!({ "web": bare })));

    // A branch has a file. Its own containers start as it says.
    let (id, told) = shop.version(owner, staging, 2, &both, &["web", "jobs"]).await;
    shop.ready(id).await;
    assert_eq!(told, json!([["web", false, ".", null]]));
    assert_eq!(shop.starts(id).await, json!({ "jobs": "node jobs.js", "web": "node next.js" }));
    let jobs = json!([".", "node jobs.js", ["start"]]);
    let with_jobs = json!({ "jobs": jobs, "web": bare });
    assert_eq!(shop.definitions().await, with_jobs);

    // Production is built and started as before.
    let (id, told) = shop.version(owner, production, 3, "", &["web"]).await;
    shop.ready(id).await;
    assert_eq!(told, json!([["jobs", true, ".", null], ["web", false, ".", null]]));
    assert_eq!(shop.starts(id).await, json!({ "web": null }));
    assert_eq!(shop.definitions().await, with_jobs);

    // The branch is merged. Its file is production's once it is live there, so not before somebody's yes.
    let (_, token) = app.create_token(owner, shop.server.owner.workspace_id, &["deployments:write"], None).await;
    let (id, _) = shop.version(&token, production, 4, &both, &["web", "jobs"]).await;
    let d = shop.server.finish(id).await;
    assert_eq!((&d["status"], shop.definitions().await), (&json!("awaiting_approval"), with_jobs));
    let approve = format!("/v1/approvals/{}/approve", d["approval_id"].as_str().unwrap());
    app.post_empty(&approve, owner).await.assert(StatusCode::OK, "");
    shop.ready(id).await;
    let web = json!(["shop", "node next.js", ["root", "start"]]);
    assert_eq!(shop.definitions().await, json!({ "jobs": jobs, "web": web }));

    // The next one names only one of them. The other one is not built any more, and what runs of it stays.
    let (id, told) = shop.version(owner, production, 5, WEB, &["web"]).await;
    shop.ready(id).await;
    assert_eq!(told, json!([["jobs", true, ".", null], ["web", true, null, null]]));
    assert_eq!(shop.versions(production).await, json!({ "jobs": 4, "web": 5 }));
    let none = json!({ "jobs": bare, "web": bare });
    assert_eq!(shop.definitions().await, none);

    // Back to the one before: it starts as its own file says, and the definitions stay.
    let back = app.post_empty(&format!("/v1/environments/{production}/rollback"), owner).await;
    back.assert(StatusCode::CREATED, "");
    shop.ready(back.id_at("/id")).await;
    assert_eq!(shop.starts(back.id_at("/id")).await["web"], "node next.js");
    assert_eq!(shop.definitions().await, none);

    // A branch changes nothing about what production has, until its version is promoted.
    let third = format!("{WEB}start = \"node third.js\"\n");
    let (id, _) = shop.version(owner, staging, 6, &third, &["web"]).await;
    shop.ready(id).await;
    assert_eq!(shop.definitions().await, none);
    let promoted = app.post_empty(&format!("/v1/deployments/{id}/promote"), owner).await;
    promoted.assert(StatusCode::CREATED, "");
    shop.ready(promoted.id_at("/id")).await;
    assert_eq!(shop.definitions().await["web"], json!([".", "node third.js", ["start"]]));

    // A version without a file has nothing of it.
    let (id, _) = shop.version(owner, production, 7, "", &["web"]).await;
    shop.ready(id).await;
    assert_eq!(shop.starts(id).await, json!({ "web": null }));
    assert_eq!(shop.definitions().await, none);
}

/// The one that a first build has made of a project that named none.
#[tokio::test]
async fn the_first_service_gives_way_to_a_file_and_not_to_a_person() {
    let shop = Shop::start().await;
    let (app, owner, production) = (&shop.server.app, shop.owner(), shop.production);
    let staging = app.create_environment(owner, shop.project, "staging").await;
    let (id, _) = shop.version(owner, staging, 1, "", &["web"]).await;
    shop.ready(id).await;

    // Production has never had it, and its file names another one.
    let (id, told) = shop.version(owner, production, 2, "[services.site]\nkind = \"web\"\n", &["site"]).await;
    shop.ready(id).await;
    assert_eq!(told, json!([["web", true, ".", null]]));

    // Somebody adds one beside it.
    let api = json!({ "name": "api", "kind": "api", "root": "server" });
    let made = app.post(&format!("/v1/projects/{}/services", shop.project), owner, api).await;
    made.assert(StatusCode::CREATED, "");
    let (_, told) = shop.version(owner, production, 3, "", &["api", "web"]).await;
    assert_eq!(told, json!([["api", false, "server", null], ["site", true, ".", null], ["web", false, ".", null]]));
}

#[tokio::test]
async fn what_somebody_has_set_stays() {
    let shop = Shop::start().await;
    shop.server.sets(shop.production, "APP_KEY", Some("mine")).await;
    shop.server.sets(shop.production, "DB_HOST", Some("db.example.com")).await;
    shop.server.sets(shop.production, "REDIS_URL", Some("redis://redis.example.com")).await;
    let d = shop.deploys(shop.production, laravel()).await;
    let missing = ["DB_CONNECTION", "DB_DATABASE", "DB_PASSWORD", "DB_PORT", "DB_USERNAME"];
    let mut asked = vec![json!({ "key": "MAIL_HOST", "example": "smtp.example.com" })];
    asked.extend(missing.map(|key| json!({ "key": key, "example": "" })));
    let needs = json!({
        "made": [], "database": "there", "disks": [], "addons": [], "variables": asked, "address": [], "build": [],
    });
    assert_eq!(d["needs"], needs, "it has a database elsewhere");
    shop.database(shop.production).await.assert(StatusCode::NOT_FOUND, "");
    assert_eq!(shop.container(&d).await["secret_env"]["APP_KEY"], "mine");

    // One that the platform has made already gets the names, and none is written over.
    let staging = shop.server.app.create_environment(shop.owner(), shop.project, "staging").await;
    let path = format!("/v1/environments/{staging}/database");
    shop.server.app.post_empty(&path, shop.owner()).await.assert(StatusCode::CREATED, "");
    shop.server.sets(staging, "DB_USERNAME", Some("mine")).await;
    let d = shop.deploys(staging, laravel()).await;
    let made = json!(["DB_CONNECTION", "DB_DATABASE", "DB_HOST", "DB_PASSWORD", "DB_PORT", "APP_KEY"]);
    assert_eq!((&d["needs"]["database"], &d["needs"]["made"]), (&json!("there"), &made));
    let has = shop.container(&d).await["secret_env"].clone();
    assert_eq!((&has["DB_USERNAME"], &has["DB_HOST"]), (&json!("mine"), &json!("db.oxarium.internal")));
}

/// Whoever says yes to the first release in production reads what comes with it. Before that, nothing is made.
#[tokio::test]
async fn an_approval_names_what_will_be_made() {
    let shop = Shop::start().await;
    let (app, workspace) = (&shop.server.app, shop.server.owner.workspace_id);
    let (_, token) = app.create_token(shop.owner(), workspace, &["deployments:write"], None).await;
    let id = shop.builds(&token, shop.production, json!({}), laravel()).await;
    let d = shop.server.finish(id).await;
    assert_eq!((&d["status"], &d["needs"]), (&json!("awaiting_approval"), &Value::Null), "{d}");
    assert_eq!(shop.variables(shop.production).await, []);
    let approval = d["approval_id"].as_str().unwrap();
    let seen = app.get(&format!("/v1/approvals/{approval}"), shop.owner()).await.text;
    assert!(seen.contains(": makes what the project needs: a PostgreSQL database, APP_KEY; "), "{seen}");
    app.post_empty(&format!("/v1/approvals/{approval}/approve"), shop.owner()).await.assert(StatusCode::OK, "");
    assert_eq!(shop.ready(id).await["needs"]["database"], "made");
}

/// A preview begins with the variables of another environment, but a key that was made for that one stays there.
#[tokio::test]
async fn a_preview_has_keys_of_its_own() {
    let shop = Shop::start().await;
    let app = &shop.server.app;
    let staging = app.create_environment(shop.owner(), shop.project, "staging").await;
    shop.sets(shop.owner(), staging, "GREETING", json!({ "value": "hi", "build": true })).await.ok();
    let before = shop.deploys(staging, laravel()).await;
    let settings = format!("/v1/projects/{}/deploy-settings", shop.project);
    app.patch(&settings, shop.owner(), json!({ "preview_variables_from": staging })).await.assert(StatusCode::OK, "");

    let branch = json!({ "preview": { "branch": "try" } });
    let id = shop.builds(shop.owner(), shop.production, branch, laravel()).await;
    let preview = shop.ready(id).await;
    assert!(preview["needs"]["made"].as_array().unwrap().contains(&json!("APP_KEY")), "{preview}");
    assert_eq!(shop.seen(preview["environment_id"].as_str().unwrap().parse().unwrap()).await, ["GREETING"]);
    let keys = [&before, &preview].map(async |d| shop.container(d).await["secret_env"].clone());
    let [of_staging, of_preview] = futures_util::future::join_all(keys).await.try_into().unwrap();
    assert_eq!(of_preview["GREETING"], "hi");
    assert_ne!(of_preview["APP_KEY"], of_staging["APP_KEY"]);
    assert_ne!(of_preview["DATABASE_URL"], of_staging["DATABASE_URL"]);
}

/// The code is there first: whoever adds a Redis then says nothing about names, and has those that the code reads.
#[tokio::test]
async fn an_add_on_has_the_names_that_the_code_reads() {
    let shop = Shop::start().await;
    shop.offers().await;
    let first = shop.deploys(shop.production, cached()).await;
    let needs = json!({
        "made": [], "database": null, "disks": [], "variables": [], "address": [], "build": [],
        "addons": [{ "slug": "redis", "variables": { "CACHE_HOST": "host", "CACHE_PASSWORD": "password" } }],
    });
    assert_eq!(first["needs"], needs);

    let names = json!([
        { "key": "CACHE_HOST", "part": "host", "text": "redis" },
        { "key": "CACHE_PASSWORD", "part": "password", "text": "••••••••" },
    ]);
    let check = format!("/v1/environments/{}/addons/check", shop.production);
    let r = shop.server.app.post(&check, shop.owner(), json!({ "slug": "redis" })).await;
    assert_eq!(r.body["names"], names, "{}", r.text);
    let none = json!({ "slug": "redis", "names": {} });
    assert_eq!(shop.server.app.post(&check, shop.owner(), none).await.body["names"], json!([]));
    assert_eq!(shop.adds(json!({ "slug": "redis" })).await["names"], names);

    let second = shop.deploys(shop.production, cached()).await;
    let needs = json!({
        "made": [], "database": null, "disks": [], "addons": [], "variables": [], "address": [], "build": [],
    });
    assert_eq!(second["needs"], needs);
    let has = shop.container(&second).await["secret_env"].clone();
    assert_eq!((&has["CACHE_HOST"], &has["CACHE_PASSWORD"]), (&json!("redis"), &json!(password(&has["REDIS_URL"]))));
}

/// The add-on is there first: the deployment that brings the code gives it the names, and has them itself.
#[tokio::test]
async fn a_deployment_gives_an_add_on_the_names_of_its_code() {
    let shop = Shop::start().await;
    shop.offers().await;
    let (app, production) = (&shop.server.app, shop.production);
    let redis = shop.adds(json!({ "slug": "redis" })).await;
    assert_eq!(redis["names"], json!([]));

    // Somebody has said where the project's Redis is. It is another one, and gets no password of this one.
    shop.server.sets(production, "CACHE_HOST", Some("redis.example.com")).await;
    let d = shop.deploys(production, cached()).await;
    let needs = &d["needs"];
    assert_eq!((&needs["made"], &needs["addons"]), (&json!([]), &json!([])));
    assert_eq!(needs["variables"], asked(&["CACHE_PASSWORD"]));
    shop.server.sets(production, "CACHE_HOST", None).await;

    // Whoever has to say yes reads what is given, and nothing is given before.
    let (_, token) = app.create_token(shop.owner(), shop.server.owner.workspace_id, &["deployments:write"], None).await;
    let mut code = cached();
    code["addons"]["mysql"] = json!({ "DATABASE_URL": "url" });
    let id = shop.builds(&token, production, json!({}), code.clone()).await;
    let d = shop.server.finish(id).await;
    assert_eq!(d["status"], "awaiting_approval", "{d}");
    let approval = format!("/v1/approvals/{}", d["approval_id"].as_str().unwrap());
    let seen = app.get(&approval, shop.owner()).await.text;
    let made = ": makes what the project needs: CACHE_HOST of redis, CACHE_PASSWORD of redis; ";
    assert!(seen.contains(made), "{seen}");
    assert!(shop.names(production).await.is_empty());
    app.post_empty(&format!("{approval}/approve"), shop.owner()).await.assert(StatusCode::OK, "");
    let d = shop.ready(id).await;
    let missing = json!([{ "slug": "mysql", "variables": { "DATABASE_URL": "url" } }]);
    let needs = &d["needs"];
    assert_eq!((&needs["made"], &needs["addons"]), (&json!(["CACHE_HOST", "CACHE_PASSWORD"]), &missing));
    assert_eq!(needs["variables"], json!([]));
    let has = shop.container(&d).await["secret_env"].clone();
    assert_eq!((&has["CACHE_HOST"], &has["CACHE_PASSWORD"]), (&json!("redis"), &json!(password(&has["REDIS_URL"]))));
    let audit = format!("/v1/workspaces/{}/audit", shop.server.owner.workspace_id);
    let audit = app.get(&audit, shop.owner()).await;
    let changed = audit.body["data"].as_array().unwrap().iter().find(|event| event["action"] == "addon.changed");
    let changed = changed.unwrap_or_else(|| panic!("{}", audit.text));
    assert_eq!(changed["metadata"]["names"], json!({ "CACHE_HOST": "host", "CACHE_PASSWORD": "password" }));
    assert_eq!(changed["metadata"]["reason"], "Deployment #2 needs it (Laravel).");
    assert!(!audit.text.contains(password(&has["REDIS_URL"])));

    // Newer code reads more, and has one name for both. Those of before stay, for what is rolled back to.
    let mysql = shop.adds(json!({ "slug": "mysql" })).await;
    assert_eq!(mysql["names"][0]["key"], "DATABASE_URL");
    let newer = json!({ "addons": {
        "mysql": { "DATABASE_URL": "url", "DB_PORT": "port", "PASSWORD": "password" },
        "redis": { "CACHE_HOST": "host", "CACHE_PORT": "port", "PASSWORD": "password", "REDIS_URL": "url" },
    } });
    let d = shop.deploys(production, newer).await;
    assert_eq!(d["needs"]["made"], json!(["DB_PORT", "PASSWORD", "CACHE_PORT"]));
    assert_eq!((&d["needs"]["addons"], &d["needs"]["variables"]), (&json!([]), &json!([])));
    let has = shop.container(&d).await["secret_env"].clone();
    assert_eq!(has["PASSWORD"], password(&has["DATABASE_URL"]));
    assert_eq!((&has["DB_PORT"], &has["CACHE_PORT"]), (&json!("3306"), &json!("6379")));
    let all = ["DATABASE_URL", "DB_PORT", "PASSWORD", "CACHE_HOST", "CACHE_PASSWORD", "CACHE_PORT"];
    assert_eq!(shop.names(production).await, all);
    assert_eq!(shop.deploys(production, cached()).await["needs"]["made"], json!([]));
}

/// What the builder says of code that keeps its data in a file.
fn in_a_file() -> Value {
    json!({ "disk": { "path": "/data", "variables": { "SQLITE_FILE": "/data/app.db", "PORT": "1" } } })
}

/// The same as a deployment says it.
fn file_of_web(made: bool) -> Value {
    let variables = json!({ "SQLITE_FILE": "/data/app.db" });
    json!([{ "service_name": "web", "path": "/data", "variables": variables, "made": made, "only_read": false }])
}

impl Shop {
    /// What the settings say of them.
    async fn disks_of_web(&self) -> Value {
        let services = format!("/v1/projects/{}/services", self.project);
        self.server.app.get(&services, self.owner()).await.body["data"][0]["config"]["disks"].clone()
    }

    async fn sets_disks(&self, disks: Value) {
        let services = self.server.services(self.production).await;
        let web = format!("/v1/services/{}", services[0]["service_id"].as_str().unwrap());
        let r = self.server.app.patch(&web, self.owner(), json!({ "config": { "disks": disks } })).await;
        r.assert(StatusCode::OK, "");
    }
}

/// Code that keeps its data in a file has a disk from its first deployment on, in each environment one of its own.
#[tokio::test]
async fn new_code_with_its_data_in_a_file_gets_a_disk() {
    let shop = Shop::start().await;
    let app = &shop.server.app;
    // Whoever has to say yes reads it first.
    let (_, token) = app.create_token(shop.owner(), shop.server.owner.workspace_id, &["deployments:write"], None).await;
    let id = shop.builds(&token, shop.production, json!({}), in_a_file()).await;
    let d = shop.server.finish(id).await;
    assert_eq!(d["status"], "awaiting_approval", "{d}");
    let approval = format!("/v1/approvals/{}", d["approval_id"].as_str().unwrap());
    let seen = app.get(&approval, shop.owner()).await.text;
    assert!(seen.contains(": makes what the project needs: a disk for web at /data, SQLITE_FILE; "), "{seen}");
    assert_eq!(shop.disks_of_web().await, json!({}));
    app.post_empty(&format!("{approval}/approve"), shop.owner()).await.assert(StatusCode::OK, "");

    let first = shop.ready(id).await;
    assert_eq!((&first["needs"]["disks"], &first["needs"]["made"]), (&file_of_web(true), &json!(["SQLITE_FILE"])));
    let container = shop.container(&first).await;
    let volumes = &container["volumes"];
    assert_eq!((volumes.as_array().unwrap().len(), &volumes[0]["path"]), (1, &json!("/data")), "{volumes}");
    assert_eq!(container["secret_env"]["SQLITE_FILE"], "/data/app.db");
    assert_eq!(shop.disks_of_web().await, json!({ "data": "/data" }));
    let summary = app.get(&format!("/v1/projects/{}/summary", shop.project), shop.owner()).await;
    assert_eq!(summary.body["compute"]["disks"], 1, "{}", summary.text);
    let audit = format!("/v1/workspaces/{}/audit", shop.server.owner.workspace_id);
    let audit = app.get(&audit, shop.owner()).await;
    let changed = audit.body["data"].as_array().unwrap().iter().find(|event| event["action"] == "service.updated");
    let changed = changed.unwrap_or_else(|| panic!("{}", audit.text));
    assert_eq!(changed["metadata"]["keys"], json!(["disks"]));
    assert_eq!(changed["metadata"]["reason"], "Deployment #1 needs it (Laravel).");

    // The next one finds it there, and its build knows of it.
    let (id, build) = shop.begins(shop.owner(), shop.production, json!({})).await;
    assert_eq!(build["spec"]["services"][0]["disks"], json!({ "data": "/data" }), "{build}");
    shop.ends(&build, built(in_a_file())).await;
    let second = shop.ready(id).await;
    assert_eq!((&second["needs"]["disks"], &second["needs"]["made"]), (&json!([]), &json!([])));
    assert_eq!(shop.container(&second).await["volumes"][0]["id"], volumes[0]["id"]);

    // Another environment has the settings already. The variable is made for it, and its disk is another one.
    let staging = app.create_environment(shop.owner(), shop.project, "staging").await;
    let there = shop.deploys(staging, in_a_file()).await;
    assert_eq!((&there["needs"]["disks"], &there["needs"]["made"]), (&json!([]), &json!(["SQLITE_FILE"])));
    let of_staging = shop.container(&there).await["volumes"].clone();
    assert!(of_staging[0]["path"] == "/data" && of_staging[0]["id"] != volumes[0]["id"], "{of_staging}");

    // A disk is no help to code that looks elsewhere.
    shop.server.sets(shop.production, "SQLITE_FILE", Some("./app.db")).await;
    let d = shop.deploys(shop.production, in_a_file()).await;
    assert_eq!((&d["needs"]["disks"], &d["needs"]["made"]), (&file_of_web(false), &json!([])));
    shop.server.sets(shop.production, "SQLITE_FILE", Some("libsql://shop.example.com")).await;
    assert_eq!(shop.deploys(shop.production, in_a_file()).await["needs"]["disks"], json!([]), "there is no file");
}

/// Where nobody can be sure, a person says it.
#[tokio::test]
async fn code_with_its_data_in_a_file_asks_for_a_disk() {
    let shop = Shop::start().await;
    // Nothing writes to it: a disk would hide the next version of the file.
    let words = json!({ "disk": { "path": "/data", "only_read": true } });
    let d = shop.deploys(shop.production, words).await;
    let disk = json!([{ "service_name": "web", "path": "/data", "variables": {}, "made": false, "only_read": true }]);
    assert_eq!(d["needs"]["disks"], disk);
    // It has run without one: what it has now would not be on a new disk.
    let d = shop.deploys(shop.production, in_a_file()).await;
    assert_eq!((&d["needs"]["disks"], &d["needs"]["made"]), (&file_of_web(false), &json!([])));
    assert_eq!(shop.variables(shop.production).await, []);
    // One that only knows that there is such a file.
    let d = shop.deploys(shop.production, json!({ "disk": true })).await;
    let disk = json!([{ "service_name": "web", "path": null, "variables": {}, "made": false, "only_read": false }]);
    assert_eq!(d["needs"]["disks"], disk);
    assert_eq!(shop.disks_of_web().await, json!({}));

    // One somewhere else is not the one for this file, unless a variable leads there.
    shop.sets_disks(json!({ "uploads": "/uploads" })).await;
    let d = shop.deploys(shop.production, in_a_file()).await;
    assert_eq!((&d["needs"]["disks"], &d["needs"]["made"]), (&file_of_web(false), &json!([])));
    shop.server.sets(shop.production, "SQLITE_FILE", Some("/uploads/app.db")).await;
    assert_eq!(shop.deploys(shop.production, in_a_file()).await["needs"]["disks"], json!([]));
    shop.server.sets(shop.production, "SQLITE_FILE", None).await;
    shop.sets_disks(json!({ "data": "/data" })).await;
    let d = shop.deploys(shop.production, in_a_file()).await;
    assert_eq!((&d["needs"]["disks"], &d["needs"]["made"]), (&json!([]), &json!(["SQLITE_FILE"])));
    let volumes = shop.container(&d).await["volumes"].clone();
    assert_eq!((volumes.as_array().unwrap().len(), &volumes[0]["path"]), (1, &json!("/data")), "{volumes}");

    // Files alone have nobody who writes: a disk in the settings of such a site is a mistake that it is told.
    let (id, build) = shop.begins(shop.owner(), shop.production, json!({})).await;
    let site = json!({
        "name": "web", "state": "succeeded", "builder": "node", "framework": "Astro", "runtime": "static",
        "digest": format!("sha256:{}", "5f".repeat(32)), "image_bytes": 1_234_567, "duration_ms": 9_000, "needs": {},
    });
    shop.ends(&build, json!({ "phase": "done", "failure": null, "services": [site] })).await;
    let d = shop.server.finish(id).await;
    assert_eq!((&d["status"], &d["status_message"]), (&json!("failed"), &json!("config_invalid")), "{d}");
    assert!(d["status_detail"].as_str().unwrap().starts_with("`web` is a static site, which has no disks"), "{d}");
}

/// Whoever says in the file that there is no disk gets none, whatever the code looks like.
#[tokio::test]
async fn a_file_that_says_no_disk_means_it() {
    for (disks, made) in [("disks = {}\n", false), ("", true)] {
        let shop = Shop::start().await;
        let (id, build) = shop.begins(shop.owner(), shop.production, json!({})).await;
        shop.brings(id, &format!("[services.web]\nkind = \"web\"\n{disks}")).await;
        shop.ends(&build, built(in_a_file())).await;
        assert_eq!(shop.ready(id).await["needs"]["disks"], file_of_web(made));
        let expected = if made { json!({ "data": "/data" }) } else { json!({}) };
        assert_eq!(shop.disks_of_web().await, expected);
    }
}

/// With two of a kind nobody knows which one is meant, until somebody says it.
#[tokio::test]
async fn nobody_guesses_which_add_on_is_meant() {
    let shop = Shop::start().await;
    shop.offers().await;
    let first = shop.adds(json!({ "slug": "redis", "name": "sessions" })).await;
    let second = shop.adds(json!({ "slug": "redis", "name": "jobs" })).await;
    let d = shop.deploys(shop.production, cached()).await;
    let needs = &d["needs"];
    assert_eq!((&needs["made"], &needs["addons"]), (&json!([]), &json!([])));
    assert_eq!(needs["variables"], asked(&["CACHE_HOST", "CACHE_PASSWORD"]));

    // From then on they are what was said, also when only one is left.
    let app = &shop.server.app;
    let of = |addon: &Value| format!("/v1/addons/{}", addon["id"].as_str().unwrap());
    let r = app.patch(&of(&second), shop.owner(), json!({ "names": { "CACHE_HOST": "host" } })).await;
    r.assert(StatusCode::OK, "");
    let r = app.delete_json(&of(&first), shop.owner(), json!({ "confirm_name": "sessions" })).await;
    r.assert(StatusCode::NO_CONTENT, "");
    let d = shop.deploys(shop.production, cached()).await;
    assert_eq!((&d["needs"]["made"], &d["needs"]["variables"]), (&json!([]), &asked(&["CACHE_PASSWORD"])));
    assert_eq!(shop.container(&d).await["secret_env"]["CACHE_HOST"], "jobs");
}

/// The code of a branch may read other names than that of production.
#[tokio::test]
async fn a_preview_gives_the_names_to_its_own_add_on() {
    let shop = Shop::start().await;
    shop.offers().await;
    shop.adds(json!({ "slug": "redis" })).await;
    let branch = json!({ "preview": { "branch": "try" } });
    let id = shop.builds(shop.owner(), shop.production, branch, cached()).await;
    let d = shop.ready(id).await;
    assert_eq!(d["needs"]["made"], json!(["CACHE_HOST", "CACHE_PASSWORD"]), "{d}");
    let preview = d["environment_id"].as_str().unwrap().parse().unwrap();
    assert_eq!(shop.names(preview).await, ["CACHE_HOST", "CACHE_PASSWORD"]);
    assert!(shop.names(shop.production).await.is_empty());
    let has = shop.container(&d).await["secret_env"].clone();
    assert_eq!((&has["CACHE_HOST"], &has["CACHE_PASSWORD"]), (&json!("redis"), &json!(password(&has["REDIS_URL"]))));
}

/// `DATABASE_URL` may lead to an add-on. Then no database of the platform takes its place, whoever wants one.
#[tokio::test]
async fn a_database_takes_no_address_from_an_add_on() {
    let shop = Shop::start().await;
    shop.offers().await;
    let (app, owner, production) = (&shop.server.app, shop.owner(), shop.production);
    let path = format!("/v1/environments/{production}/database");
    let (_, token) = app.create_token(owner, shop.server.owner.workspace_id, &["databases:write"], None).await;
    let held = app.post_empty(&path, &token).await;
    held.assert(StatusCode::ACCEPTED, "");

    let mut code = json!({ "addons": { "mysql": { "DATABASE_URL": "url" } } });
    shop.deploys(production, code.clone()).await;
    let added = shop.adds(json!({ "slug": "mysql" })).await;
    let text = "mysql://app:••••••••@mysql:3306/app";
    assert_eq!(added["names"], json!([{ "key": "DATABASE_URL", "part": "url", "text": text }]));
    let approve = format!("/v1/approvals/{}/approve", held.id_at("/id"));
    for (path, auth) in [(&path, owner), (&path, &token), (&approve, owner)] {
        let r = app.post_empty(path, auth).await;
        r.assert(StatusCode::CONFLICT, "conflict");
        assert!(r.text.contains("`DATABASE_URL` leads to the add-on `mysql` here."), "{}", r.text);
    }
    code["database"] = json!({ "DB_HOST": "host" });
    let d = shop.deploys(production, code).await;
    assert_eq!((&d["needs"]["database"], &d["needs"]["variables"]), (&json!("there"), &asked(&["DB_HOST"])));
    assert!(shop.container(&d).await["secret_env"]["DATABASE_URL"].as_str().unwrap().starts_with("mysql://app:"));
    shop.database(production).await.assert(StatusCode::NOT_FOUND, "");

    // Once it is called something else there is room for one, and none for the add-on under that name.
    let addon = format!("/v1/addons/{}", added["id"].as_str().unwrap());
    app.patch(&addon, owner, json!({ "names": { "SHOP_DB": "url" } })).await.assert(StatusCode::OK, "");
    app.post_empty(&path, owner).await.assert(StatusCode::CREATED, "");
    let r = app.patch(&addon, owner, json!({ "names": { "DATABASE_URL": "url" } })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    assert!(r.text.contains("names.DATABASE_URL"), "{}", r.text);
}

/// A build sees what a framework writes into its pages, what somebody has chosen, and what the project's file lists.
#[tokio::test]
async fn what_a_build_sees() {
    let shop = Shop::start().await;
    let (app, owner, production) = (&shop.server.app, shop.owner(), shop.production);
    for (name, value) in [("NEXT_PUBLIC_API", "https://api.example.com"), ("SENTRY", "s3cret"), ("STRIPE", "sk_1")] {
        let r = shop.sets(owner, production, name, json!({ "value": value })).await;
        assert_eq!((r.status, &r.body["build"]), (StatusCode::OK, &json!(name == "NEXT_PUBLIC_API")));
    }
    let versions = async || -> i64 {
        let version = "SELECT variables FROM environment_versions WHERE environment_id = $1";
        sqlx::query_scalar(version).bind(production).fetch_one(&app.owner_db).await.unwrap()
    };
    let version = versions().await;

    let (id, first) = shop.begins(owner, production, json!({})).await;
    let spec = &first["spec"];
    assert_eq!(spec["build_env"], json!({ "NEXT_PUBLIC_API": "https://api.example.com" }));
    assert_eq!(spec["build_env_unseen"], json!(["SENTRY", "STRIPE"]));
    let stored: Value = sqlx::query_scalar("SELECT spec FROM instances WHERE id = $1::uuid")
        .bind(first["id"].as_str().unwrap())
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(stored["build_env"], json!({}), "nothing of them is written down");

    // Its file lists one of them: it begins again with that one, and nobody has to do anything.
    let missed = |failure: &str, names: Value| {
        let web = json!({ "name": "web", "state": "failed", "build_env": names });
        json!({ "phase": "building", "failure": failure, "failure_detail": "exit code 1", "services": [web] })
    };
    shop.ends(&first, missed("build_env_missed", json!(["SENTRY", "DATABASE_URL", "NOWHERE", "a b", 7]))).await;
    assert_eq!(shop.server.deployment(id).await["status"], "building");
    let mut second = shop.build().await;
    for _ in 0..100 {
        if second.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        second = shop.build().await;
    }
    let second = second.expect("it begins again");
    assert_ne!(second["id"], first["id"]);
    let both = json!({ "NEXT_PUBLIC_API": "https://api.example.com", "SENTRY": "s3cret" });
    assert_eq!((&second["spec"]["build_env"], &second["spec"]["build_env_unseen"]), (&both, &json!(["STRIPE"])));
    assert_eq!(shop.seen(production).await, ["NEXT_PUBLIC_API", "SENTRY"]);
    let audit = app.get(&format!("/v1/workspaces/{}/audit", shop.server.owner.workspace_id), owner).await.text;
    assert!(audit.contains("oxarium.toml lists it for builds."), "{audit}");

    // Of whoever has to wait for a yes nothing is given out before it: a build comes first.
    let (_, token) = app.create_token(owner, shop.server.owner.workspace_id, &["deployments:write"], None).await;
    shop.ends(&second, missed("build_failed", json!([]))).await;
    let (id, asks) = shop.begins(&token, production, json!({})).await;
    shop.ends(&asks, missed("build_env_missed", json!(["STRIPE"]))).await;
    let refused = shop.server.deployment(id).await;
    assert_eq!((&refused["status"], &refused["needs"]["build"]), (&json!("failed"), &json!(["STRIPE"])));
    assert_eq!(shop.seen(production).await, ["NEXT_PUBLIC_API", "SENTRY"]);

    // It fails, and its code reads one that builds do not see.
    let (id, second) = shop.begins(owner, production, json!({})).await;
    shop.ends(&second, missed("build_failed", json!(["STRIPE", "NOWHERE"]))).await;
    let failed = shop.server.deployment(id).await;
    assert_eq!((&failed["status"], &failed["status_message"]), (&json!("failed"), &json!("build_failed")));
    assert_eq!(failed["needs"]["build"], json!(["STRIPE"]));
    let r = shop.sets(owner, production, "STRIPE", json!({ "build": true })).await;
    assert_eq!((r.status, &r.body["build"]), (StatusCode::OK, &json!(true)));
    assert_eq!(versions().await, version, "what runs has the same variables as before");
    let (_, third) = shop.begins(owner, production, json!({})).await;
    assert_eq!(third["spec"]["build_env"]["STRIPE"], "sk_1");
    let marks = [&second, &third].map(|build| build["spec"]["build_env_mark"].as_str().unwrap().to_owned());
    assert!(marks[0] != marks[1] && marks.iter().all(|mark| mark.len() == 16), "{marks:?}");

    shop.sets(owner, production, "STRIPE", json!({})).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "");
    shop.sets(owner, production, "NOWHERE", json!({ "build": true })).await.assert(StatusCode::NOT_FOUND, "");
    // A token asks before it changes that in production.
    let (_, token) = app.create_token(owner, shop.server.owner.workspace_id, &["variables:write"], None).await;
    let asked = shop.sets(&token, production, "STRIPE", json!({ "build": false })).await;
    asked.assert(StatusCode::ACCEPTED, "");
    assert_eq!(asked.body["resource"]["detail"], "builds do not see it");
    assert_eq!(shop.seen(production).await, ["NEXT_PUBLIC_API", "SENTRY", "STRIPE"]);
    app.post_empty(&format!("/v1/approvals/{}/approve", asked.id_at("/id")), owner).await.assert(StatusCode::OK, "");
    assert_eq!(shop.seen(production).await, ["NEXT_PUBLIC_API", "SENTRY"]);
    let value = shop.sets(owner, production, "SENTRY", json!({ "value": "another" })).await;
    assert_eq!(value.body["build"], true, "another value changes nothing about who sees it");
}
