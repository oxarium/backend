//! What a project needs beside its code (compute.md "What a project needs beside its code"): the first deployment makes
//! the keys and the database that its build speaks of, and says the rest.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::time::Duration;

use common::agent::SimAgent;
use common::server::{DATABASES, Server};
use common::{Auth, Resp};
use http::StatusCode;
use oxarium_backend::compute::builds;
use serde_json::{Value, json};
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
        let web = json!({ "name": "web", "kind": "web" });
        let r = app.post(&format!("/v1/projects/{project}/services"), &owner.auth, web).await;
        r.assert(StatusCode::CREATED, "");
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
        let web = json!({
            "name": "web", "state": "succeeded", "builder": "php", "framework": "Laravel", "runtime": "container",
            "digest": format!("sha256:{}", "5e".repeat(32)), "image_bytes": 81_234_567, "port": 3000, "start": "serve",
            "duration_ms": 84_211, "needs": needs,
        });
        self.ends(&build, json!({ "phase": "done", "failure": null, "services": [web] })).await;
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

    async fn database(&self, environment: Uuid) -> Resp {
        self.server.app.get(&format!("/v1/environments/{environment}/database"), self.owner()).await
    }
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
    let first = shop.deploys(shop.production, laravel()).await;
    let made = OF_THE_DATABASE.into_iter().chain(["APP_KEY"]).collect::<Vec<_>>();
    let needs = json!({
        "made": made, "database": "made", "disk": false, "build": [],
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
    assert_eq!(services[0]["config"]["port"], Value::Null, "nobody has set one: {}", services[0]);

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
    let needs =
        json!({ "made": [], "database": "there", "disk": false, "addons": [], "variables": asked, "build": [] });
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
    assert!(seen.contains("; makes what the project needs: a PostgreSQL database, APP_KEY"), "{seen}");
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
