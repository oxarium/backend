//! A compose file of the project's repository (apps.md "A compose file in a repository"): what somebody says about it,
//! what its build is told, what becomes of what that build finds and leaves, and what such a project refuses. The test
//! plays the builder and the server.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "common/commands.rs"]
mod commands;
mod common;

use std::time::Duration;

use axum::body::Body;
use commands::stands_in;
use common::agent::SimAgent;
use common::server::{DATABASES, Server, digest, image, registry};
use common::web::Answer;
use common::{Auth, Resp};
use http::{Method, Request, StatusCode};
use oxa_compose::{FromDockerfile, Image, Repository};
use oxarium_backend::compute::builds;
use serde_json::{Value, json};
use uuid::Uuid;

/// The first agent that builds what a compose file lists.
const AGENT: &str = "0.9.0-sim";
const FILE: &str = "docker-compose.yml";

/// Two pages, a worker, and a store that somebody else has built. `REGISTRY` is the test's.
const VOTING: &str = "
services:
  vote:
    build: ./vote
    ports: ['8080:80']
    environment: { TITLE: '${TITLE:-Cats or dogs}' }
    depends_on: [store]
  result:
    build: ./result
    ports: ['8081:80']
    depends_on: [store]
  worker:
    build: ./worker
    depends_on: [store]
  store:
    image: REGISTRY/acme/store:8
    volumes: ['votes:/data']
volumes:
  votes:
";

/// The same, and it is known when the store is there. What waits for it runs only once then.
fn checked() -> String {
    VOTING.replace("['votes:/data']", "['votes:/data']\n    healthcheck: { test: [CMD, store, ping] }")
}

/// A page that wants to know some things, two of them while it is built.
const SHOP: &str = "
services:
  web:
    build:
      context: .
      args: { SHOP_NAME: '${SHOP_NAME}', SECRET_KEY: '${SECRET_KEY}' }
    ports: ['80:3000']
    environment:
      SECRET_KEY: ${SECRET_KEY}
      SHOP_NAME: ${SHOP_NAME}
      SMTP_HOST: ${SMTP_HOST:?where mail goes}
";

/// A file that builds nothing.
const PASTED: &str = "
services:
  web:
    image: REGISTRY/acme/web:1
    ports: ['80:80']
";

/// What a builder finds in a repository with this file, whose services with a `build` are `built`.
fn repository(server: &Server, compose: &str, built: &[&str]) -> Repository {
    let of = |name: &&str| {
        let build = FromDockerfile { image: (*name).to_owned(), ..FromDockerfile::default() };
        ((*name).to_owned(), build)
    };
    Repository {
        file: FILE.to_owned(),
        compose: server.file(compose),
        builds: built.iter().map(of).collect(),
        ..Repository::default()
    }
}

/// `compose.json` as the only file of a `tar.zst`.
fn packed(repository: &Repository) -> Vec<u8> {
    let (name, data) = ("compose.json", repository.to_json());
    let mut out = vec![0u8; 512];
    out[..name.len()].copy_from_slice(name.as_bytes());
    out[124..135].copy_from_slice(format!("{:011o}", data.len()).as_bytes());
    out[156] = b'0';
    out.extend_from_slice(data.as_bytes());
    out.resize(out.len().div_ceil(512) * 512 + 1024, 0);
    ruzstd::encoding::compress_to_vec(out.as_slice(), ruzstd::encoding::CompressionLevel::Fastest)
}

/// The image of a service, as its build number `round` has made it.
fn image_of(name: &str, round: u8) -> String {
    digest(&format!("{name} {round}"))
}

/// A build that has made these images.
fn made(names: &[&str], round: u8) -> Value {
    let one = |name: &&str| {
        json!({
            "name": name, "state": "succeeded", "builder": "dockerfile", "runtime": "container",
            "digest": image_of(name, round), "image_bytes": 40_000_000, "duration_ms": 20_500,
        })
    };
    json!({ "phase": "done", "failure": null, "services": names.iter().map(one).collect::<Vec<_>>() })
}

/// A build that has not begun, and why.
fn refused(failure: &str, detail: &str) -> Value {
    json!({ "phase": "detecting", "failure": failure, "failure_detail": detail, "services": [] })
}

/// A build that looked for one app, and found these and the compose file.
fn several(apps: &[&str], wanted: bool) -> Value {
    let app = |name: &&str| json!({ "name": name, "kind": "web", "root": format!("apps/{name}"), "builder": "node" });
    let services = json!([
        { "name": "vote", "built": true, "started": true },
        { "name": "store", "image": "acme/store:8", "started": true },
        { "name": "seed", "built": true, "started": false },
    ]);
    let mut said = refused("detection_failed", "service web: this repository holds more than one app");
    said["choice"] = json!({
        "service": "web", "apps": apps.iter().map(app).collect::<Vec<_>>(),
        "compose": { "file": FILE, "services": services, "wanted": wanted },
    });
    said
}

/// A project whose code comes from a repository, on a server that builds it.
struct Site {
    server: Server,
    project: Uuid,
    production: Uuid,
    link: Uuid,
    secret: String,
}

impl Site {
    async fn start() -> Self {
        Self::with(AGENT).await
    }

    async fn with(version: &str) -> Self {
        let mut has = DATABASES.to_vec();
        has.extend([
            ("REGISTRY_HOST", "registry.example.test"),
            ("BUILDER_IMAGE", "registry.example/oxarium-builder:1"),
            ("BUILD_ON_SYSTEM_NODE", "true"),
            ("BUILD_RATE_PER_HOUR", "100"),
        ]);
        let mut server = Server::with(&has).await;
        server.node.version = version.to_owned();
        server.run().await;
        let (app, owner) = (&server.app, &server.owner);
        let (project, production) = app.create_project(&owner.auth, owner.workspace_id, "Voting").await;
        let (link, secret) = linked(&server, project, "https://git.example.com/acme/voting").await;
        Self { server, project, production, link, secret }
    }

    fn owner(&self) -> &Auth {
        &self.server.owner.auth
    }

    /// Somebody wants a deployment of the code, and says this about it.
    async fn asks(&self, auth: &Auth, environment: Uuid, said: Value) -> Resp {
        let path = format!("/v1/environments/{environment}/deployments");
        let mut body = said;
        body["source"]["type"] = json!("git");
        self.server.app.post(&path, auth, body).await
    }

    /// The build that the server is told to run now.
    async fn build(&self) -> Option<Value> {
        builds::run(&self.server.app.state).await;
        let r = self.server.node.desired(0, 0).await;
        r.assert(200, "");
        r.body["instances"].as_array().unwrap().iter().find(|i| i["kind"] == "build").cloned()
    }

    async fn begins(&self, auth: &Auth, source: Value) -> (Uuid, Value) {
        let r = self.asks(auth, self.production, json!({ "source": source })).await;
        r.assert(StatusCode::CREATED, "");
        (r.id_at("/id"), self.build().await.expect("a build"))
    }

    /// The server brings what the builder has found, and says how the build has ended.
    async fn ends(&self, build: &Value, found: Option<&Repository>, said: Value) {
        let (app, node) = (&self.server.app, &self.server.node);
        if let Some(found) = found {
            let deployment = build["spec"]["deployment_id"].as_str().unwrap();
            node.bring(&format!("/agent/v1/builds/{deployment}/artifacts"), packed(found)).await.assert(204, "");
        }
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

    /// The owner deploys the code, and its build makes these images.
    async fn deploys(&self, source: Value, found: &Repository, made: Value) -> Value {
        let (id, build) = self.begins(self.owner(), source).await;
        self.ends(&build, Some(found), made).await;
        self.ready(id).await
    }

    async fn ready(&self, id: Uuid) -> Value {
        let d = self.server.finish(id).await;
        assert_eq!(d["status"], "ready", "{d}");
        d
    }

    /// The deployment has failed for this.
    async fn failed(&self, id: Uuid, message: &str, detail: &str) -> Value {
        let d = self.server.deployment(id).await;
        let said = (&d["status"], &d["status_message"], &d["status_detail"]);
        assert_eq!(said, (&json!("failed"), &json!(message), &json!(detail)), "{d}");
        d
    }

    /// The newest deployment of production.
    async fn newest(&self) -> Value {
        let path = format!("/v1/environments/{}/deployments", self.production);
        let r = self.server.app.get(&path, self.owner()).await;
        r.assert(StatusCode::OK, "");
        r.body["data"][0].clone()
    }

    /// A push as GitLab tells it. Answers with the deployment that it begins.
    async fn pushed(&self, branch: &str, commit: u8) -> Option<Uuid> {
        let sha = format!("{commit:02x}").repeat(20);
        let said = json!({
            "object_kind": "push", "ref": format!("refs/heads/{branch}"), "after": sha, "user_name": "Alice",
            "project": { "default_branch": "main" }, "commits": [{ "id": sha, "message": "More votes" }],
        });
        let req = Request::builder().method(Method::POST).uri(format!("/webhooks/git/{}", self.link));
        let req = req.header("x-gitlab-event", "Push Hook").header("x-gitlab-token", &self.secret);
        let r = self.server.app.send(req.body(Body::from(said.to_string())).unwrap()).await;
        assert!(r.status.is_success(), "{} {}", r.status, r.text);
        r.body["deployment_id"].as_str().map(|id| id.parse().unwrap())
    }

    async fn app(&self) -> Resp {
        self.server.app.get(&format!("/v1/projects/{}/app", self.project), self.owner()).await
    }

    /// What a deployment that failed has found, checked with `said`.
    async fn checks(&self, auth: &Auth, deployment: Uuid, said: Value) -> Resp {
        let mut body = said;
        body["deployment_id"] = json!(deployment);
        let path = format!("/v1/workspaces/{}/apps/check", self.server.owner.workspace_id);
        self.server.app.post(&path, auth, body).await
    }

    /// The approval that a deployment waits for, and what it says.
    async fn approval(&self, d: &Value) -> (String, String) {
        let path = format!("/v1/approvals/{}", d["approval_id"].as_str().unwrap());
        let r = self.server.app.get(&path, self.owner()).await;
        r.assert(StatusCode::OK, "");
        (path, r.body["resource"]["detail"].as_str().unwrap().to_owned())
    }

    /// The names of production's variables, and whether builds see them.
    async fn variables(&self) -> Vec<(String, bool)> {
        let path = format!("/v1/environments/{}/variables", self.production);
        let r = self.server.app.get(&path, self.owner()).await;
        r.assert(StatusCode::OK, "");
        let of = |v: &Value| (v["key"].as_str().unwrap().to_owned(), v["build"] == true);
        r.body["data"].as_array().unwrap().iter().map(of).collect()
    }

    /// The services of the project, and the apps that could follow.
    async fn services(&self) -> Value {
        let r = self.server.app.get(&format!("/v1/projects/{}/services", self.project), self.owner()).await;
        r.assert(StatusCode::OK, "");
        r.body
    }

    /// The images of the containers that run.
    async fn images(&self) -> Vec<(String, String)> {
        let of = |(name, instance): (String, Value)| (name, instance["spec"]["image"].as_str().unwrap().to_owned());
        self.server.rest().await.0.into_iter().map(of).collect()
    }
}

/// The project gets another repository.
async fn linked(server: &Server, project: Uuid, url: &str) -> (Uuid, String) {
    let wanted = json!({ "provider": "git", "url": url, "production_branch": "main", "previews": "all_branches" });
    let path = format!("/v1/projects/{project}/repository");
    let r = server.app.put(&path, &server.owner.auth, wanted).await;
    r.assert(StatusCode::OK, "");
    let link = r.body["git"]["webhook"]["url"].as_str().unwrap().rsplit('/').next().unwrap().parse().unwrap();
    (link, r.body["webhook_secret"].as_str().unwrap_or_default().to_owned())
}

const ALL: [&str; 3] = ["vote", "result", "worker"];
/// What the token of an agent may do.
const TOKEN: [&str; 4] = ["projects:read", "deployments:read", "deployments:write", "variables:write"];

fn asked(names: &[&str]) -> Value {
    names.iter().map(|name| json!({ "key": name, "example": "" })).collect()
}

#[tokio::test]
async fn what_a_file_lists_is_built_and_runs() {
    let site = Site::start().await;
    let server = &site.server;
    let (id, build) = site.begins(site.owner(), json!({ "compose_file": FILE })).await;
    let spec = &build["spec"];
    assert_eq!(spec["compose"], json!({ "file": FILE, "settings": null }));
    assert_eq!((&spec["services"], &spec["timeout_s"]), (&json!([]), &json!(3600)));
    assert_eq!(server.deployment(id).await["source"]["compose_file"], FILE);
    site.app().await.assert(StatusCode::NOT_FOUND, "not_found");

    site.ends(&build, Some(&repository(server, VOTING, &ALL)), made(&ALL, 1)).await;
    let d = site.ready(id).await;
    let asked = server.rest().await;
    assert_eq!(asked.names(), ["result", "store", "vote", "worker"]);
    let ours = spec["push"]["repository_prefix"].as_str().unwrap();
    for name in ALL {
        let image = format!("{ours}/{name}@{}", image_of(name, 1));
        assert_eq!(asked.spec(name)["image"], image);
        let builds = d["builds"].as_array().unwrap();
        let build = builds.iter().find(|build| build["service_name"] == name).unwrap_or_else(|| panic!("{d}"));
        let shown = (&build["image"], &build["image_bytes"], &build["duration_ms"], &build["location"]);
        assert_eq!(shown, (&json!(image), &json!(40_000_000), &json!(20_500), &json!("platform")), "{build}");
    }
    let store = asked.spec("store");
    assert_eq!(store["image"], format!("{}/acme/store:8@{}", server.registry.host, digest(&image("acme/store").0)));
    assert_eq!(store["volumes"][0]["path"], "/data");
    assert_eq!(asked.spec("vote")["secret_env"], json!({ "TITLE": "Cats or dogs" }));

    // Both pages have an address, and nothing else has one.
    let seen = site.app().await;
    seen.assert(StatusCode::OK, "");
    assert_eq!((&seen.body["file"], &seen.body["slug"]), (&json!(FILE), &json!(null)));
    let web = seen.body["web"].as_array().unwrap().iter();
    let web: Vec<_> = web.map(|w| (w["service_name"].as_str().unwrap(), w["url"].is_string())).collect();
    assert_eq!(web, [("vote", true), ("result", true)], "{}", seen.text);
    assert_eq!(server.services(site.production).await.iter().filter(|s| s["url"].is_string()).count(), 2);
    assert_eq!(site.build().await, None);
}

/// A push is about the code, and what others have built stays as it is. Whoever asks for a deployment gets what the
/// names of the images mean by now.
#[tokio::test]
async fn a_push_runs_the_file_of_its_commit() {
    let site = Site::start().await;
    let server = &site.server;
    let mut found = repository(server, VOTING, &ALL);
    // The store says so much about itself that nobody keeps it: it is asked for each time.
    let store = |version: &str| {
        let config =
            json!({ "os": "linux", "architecture": "amd64", "config": { "Cmd": [version, "x".repeat(5000)] } });
        let config = config.to_string();
        let layers = json!([{ "digest": digest("a layer"), "size": 32_000 }]);
        let about = json!({ "digest": digest(&config), "size": 5_100 });
        (json!({ "schemaVersion": 2, "config": about, "layers": layers }).to_string(), config)
    };
    let has = |(manifest, config): (String, String)| {
        server.registry.on(move |seen| {
            let body = match seen.path.as_str() {
                path if path.starts_with("/v2/acme/store/manifests/") => &manifest,
                path if path.starts_with("/v2/acme/store/blobs/") => &config,
                _ => return registry(seen),
            };
            let headers = vec![("docker-content-digest", digest(body))];
            Answer { status: 200, headers, body: body.clone().into_bytes() }
        });
    };
    has(store("8.0"));
    site.deploys(json!({ "compose_file": FILE }), &found, made(&ALL, 1)).await;
    let first = site.images().await;

    let host = server.registry.host.clone();
    has(store("8.1"));
    found.compose =
        found.compose.replace("volumes:\n  votes:", "  mailer:\n    image: REGISTRY/acme/mailer:2\nvolumes:\n  votes:");
    found.compose = server.file(&found.compose);
    let id = site.pushed("main", 2).await.expect("a deployment");
    let build = site.build().await.expect("a build");
    assert_eq!((&build["spec"]["compose"]["file"], &build["spec"]["services"]), (&json!(FILE), &json!([])));
    site.ends(&build, Some(&found), made(&ALL, 2)).await;
    let d = site.ready(id).await;
    assert_eq!((&d["trigger"], &d["source"]["compose_file"]), (&json!("git_push"), &json!(FILE)));
    let ours = build["spec"]["push"]["repository_prefix"].as_str().unwrap();
    let of = |name: &str, round: u8| (name.to_owned(), format!("{ours}/{name}@{}", image_of(name, round)));
    let mailer = format!("{host}/acme/mailer:2@{}", digest(&image("acme/mailer").0));
    let of_store = |version: &str| ("store".to_owned(), format!("{host}/acme/store:8@{}", digest(&store(version).0)));
    let second =
        [("mailer".to_owned(), mailer.clone()), of("result", 2), of_store("8.0"), of("vote", 2), of("worker", 2)];
    assert_eq!(site.images().await, second);

    // It starts again with the same images, and nothing is built for that.
    let id = server.restart(site.production, json!({})).await;
    site.ready(id).await;
    assert_eq!((site.images().await, site.build().await), (second.to_vec(), None));

    let d = site.deploys(json!({}), &found, made(&ALL, 3)).await;
    assert_eq!(d["source"]["compose_file"], FILE, "the project runs it from now on");
    let third = [("mailer".to_owned(), mailer), of("result", 3), of_store("8.1"), of("vote", 3), of("worker", 3)];
    assert_eq!(site.images().await, third);

    // What a rollback brings back is what ran then.
    let path = format!("/v1/environments/{}/rollback", site.production);
    let first_id = server.app.get(&format!("/v1/environments/{}/deployments", site.production), site.owner()).await;
    let first_id = first_id.body["data"].as_array().unwrap().last().unwrap()["id"].clone();
    let r = server.app.post(&path, site.owner(), json!({ "deployment_id": first_id })).await;
    r.assert(StatusCode::CREATED, "");
    site.ready(r.id_at("/id")).await;
    assert_eq!(site.images().await, first);
}

/// A file that wants to know something ends its build before anything is built, and the answers go with the next one.
#[tokio::test]
async fn what_a_file_asks_is_answered_once() {
    let site = Site::start().await;
    let server = &site.server;
    let found = repository(server, SHOP, &["web"]);
    let (first, build) = site.begins(site.owner(), json!({ "compose_file": FILE })).await;
    // The name of the shop may stay empty.
    let detail = format!("`{FILE}` needs a value for SMTP_HOST");
    site.ends(&build, Some(&found), refused("config_invalid", &detail)).await;
    let d = site.failed(first, "config_invalid", &detail).await;
    assert_eq!(d["needs"]["variables"], asked(&["SMTP_HOST"]), "{d}");

    // Who opens the deployment gets the questions, and hears whether the answers are enough.
    let check = site.checks(site.owner(), first, json!({})).await;
    check.assert(StatusCode::OK, "");
    let questions = |check: &Resp| {
        let all = check.body["questions"].as_array().unwrap().iter();
        all.map(|question| question["name"].as_str().unwrap().to_owned()).collect::<Vec<_>>()
    };
    assert_eq!(questions(&check), ["SHOP_NAME", "SECRET_KEY", "SMTP_HOST"], "{}", check.text);
    assert_eq!(check.body["questions"][1]["generated"], true, "{}", check.text);
    let services = &check.body["services"];
    assert_eq!((&services[0]["name"], &services[0]["built"]), (&json!("web"), &json!(true)), "{services}");
    let values = json!({ "SHOP_NAME": "Corner", "SMTP_HOST": "smtp.example.com" });
    let check = site.checks(site.owner(), first, json!({ "values": values })).await;
    check.assert(StatusCode::OK, "");
    assert_eq!(check.body["errors"], json!([]), "{}", check.text);

    // They are variables of production from now on. Builds do not see them yet, and say so.
    let (id, build) = site.begins(site.owner(), json!({ "values": values })).await;
    let named = |key: &str, build: bool| (key.to_owned(), build);
    assert_eq!(site.variables().await, [named("SHOP_NAME", false), named("SMTP_HOST", false)]);
    let spec = &build["spec"];
    assert_eq!((&spec["build_env"], &spec["build_env_unseen"]), (&json!({}), &json!(["SHOP_NAME", "SMTP_HOST"])));
    let detail = format!("`{FILE}` names SECRET_KEY, SHOP_NAME for a build, which does not see it yet");
    site.ends(&build, Some(&found), refused("build_env_missed", &detail)).await;
    assert_eq!(server.deployment(id).await["status"], "building", "it has begun once more");
    let again = site.build().await.expect("a build");
    assert_ne!(again["id"], build["id"]);
    let seen = &again["spec"]["build_env"];
    let secret = seen["SECRET_KEY"].as_str().unwrap_or_else(|| panic!("{seen}")).to_owned();
    assert!(secret.len() >= 20, "a key that somebody could guess");
    assert_eq!(*seen, json!({ "SECRET_KEY": secret, "SHOP_NAME": "Corner" }));
    assert_eq!(again["spec"]["build_env_unseen"], json!(["SMTP_HOST"]));
    assert_eq!(
        site.variables().await,
        [named("SECRET_KEY", true), named("SHOP_NAME", true), named("SMTP_HOST", false)]
    );

    site.ends(&again, Some(&found), made(&["web"], 1)).await;
    let d = site.ready(id).await;
    assert!(d["needs"].is_null() || d["needs"]["variables"] == json!([]), "{d}");
    let has = json!({ "SECRET_KEY": secret, "SHOP_NAME": "Corner", "SMTP_HOST": "smtp.example.com" });
    assert_eq!(server.rest().await.spec("web")["secret_env"], has);
    // Nothing of an earlier one is asked any more.
    let check = site.checks(site.owner(), first, json!({})).await;
    check.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    assert_eq!(check.body["errors"], json!([{ "field": "deployment_id", "code": "not_found" }]));
    for answer in ["smtp.example.com", secret.as_str()] {
        assert_eq!(stands_in(&server.app, answer).await, Vec::<String>::new());
    }
}

/// A commit that asks for something new ends before anything is built, and what runs goes on.
#[tokio::test]
async fn a_push_that_asks_something_changes_nothing() {
    let site = Site::start().await;
    let server = &site.server;
    let mut found = repository(server, VOTING, &ALL);
    site.deploys(json!({ "compose_file": FILE }), &found, made(&ALL, 1)).await;
    let before = site.images().await;
    found.compose = found.compose.replace("{ TITLE:", "{ REGION: '${REGION:?where}', TITLE:");
    let id = site.pushed("main", 2).await.expect("a deployment");
    let build = site.build().await.expect("a build");
    let detail = format!("`{FILE}` needs a value for REGION");
    site.ends(&build, Some(&found), refused("config_invalid", &detail)).await;
    let d = site.failed(id, "config_invalid", &detail).await;
    assert_eq!(d["needs"]["variables"], asked(&["REGION"]));
    assert_eq!(site.images().await, before);
    // A builder that has not seen it does no harm: the console reads the file once more.
    let (id, build) = site.begins(site.owner(), json!({})).await;
    site.ends(&build, Some(&found), made(&ALL, 2)).await;
    let d = site.failed(id, "config_invalid", &detail).await;
    assert_eq!(d["needs"]["variables"], asked(&["REGION"]), "{d}");
    let check = site.checks(site.owner(), id, json!({})).await;
    check.assert(StatusCode::OK, "");
    let names = check.body["questions"].as_array().unwrap().iter().map(|question| &question["name"]);
    assert_eq!(names.collect::<Vec<_>>(), ["REGION"], "{}", check.text);
    let mut other = found.clone();
    other.compose = other.compose.replace("build: ./worker", "build: ./worker\n    privileged: true");
    let (id, build) = site.begins(site.owner(), json!({ "values": { "REGION": "asia" } })).await;
    site.ends(&build, Some(&other), made(&ALL, 2)).await;
    let d = server.deployment(id).await;
    assert_eq!((&d["status"], &d["status_message"]), (&json!("failed"), &json!("config_invalid")), "{d}");
    assert_eq!(d["status_detail"], format!("`{FILE}`: Line 14: No app gets every right on the server"));
    assert_eq!(site.images().await, before);

    // An archive that is none, and a service that is not there.
    let none = "the build has left no compose file behind that can be read";
    let lacks = "the build has left no image behind for `result`";
    for (found, made, detail) in [(None, made(&ALL, 2), none), (Some(&found), made(&["vote"], 2), lacks)] {
        let (id, build) = site.begins(site.owner(), json!({})).await;
        site.ends(&build, found, made).await;
        site.failed(id, "build_failed", detail).await;
    }
    assert_eq!(site.images().await, before);
}

/// A build that finds a compose file beside several apps lets a person choose.
#[tokio::test]
async fn a_file_is_one_of_the_choices() {
    let site = Site::start().await;
    let (server, owner, production) = (&site.server, site.owner(), site.production);
    let found = repository(server, VOTING, &ALL);
    let (first, build) = site.begins(owner, json!({})).await;
    assert!(build["spec"].get("compose").is_none(), "{}", build["spec"]);
    site.ends(&build, Some(&found), several(&["docs", "web"], false)).await;
    let d = server.deployment(first).await;
    let service = |name: &str, built: bool, image: Value, started: bool| json!({ "name": name, "built": built, "image": image, "started": started });
    let services = json!([
        service("vote", true, json!(null), true),
        service("store", false, json!("acme/store:8"), true),
        service("seed", true, json!(null), false),
    ]);
    assert_eq!(d["choice"]["compose"], json!({ "file": FILE, "services": services }), "{d}");
    assert_eq!(d["choice"]["apps"].as_array().unwrap().len(), 2);
    assert_eq!((&d["source"]["compose_file"], &d["needs"]), (&json!(null), &json!(null)));
    assert_eq!(site.services().await["found"].as_array().unwrap().len(), 2);

    // What it would run is known before it is chosen.
    let check = site.checks(owner, first, json!({})).await;
    check.assert(StatusCode::OK, "");
    assert_eq!((&check.body["errors"], check.body["services"].as_array().unwrap().len()), (&json!([]), 4));

    // Another choice is possible as long as nothing of it has run.
    let (_, build) = site.begins(owner, json!({ "compose_file": FILE })).await;
    assert_eq!(build["spec"]["compose"]["file"], FILE);
    assert_eq!(site.services().await["found"], json!([]));
    let r = site.asks(owner, production, json!({ "source": {}, "apps": ["docs"] })).await;
    r.assert(StatusCode::CREATED, "");
    let build = site.build().await.expect("a build");
    assert!(build["spec"].get("compose").is_none() && build["spec"]["services"][0]["name"] == "docs", "{build}");
    // And back, as long as nobody has set anything about the services either.
    let whole = json!({ "source": { "compose_file": FILE } });
    site.asks(owner, production, whole.clone()).await.assert(StatusCode::CREATED, "");
    assert_eq!(site.services().await["data"], json!([]));
    site.asks(owner, production, json!({ "source": {}, "apps": ["docs"] })).await.assert(StatusCode::CREATED, "");
    let docs = site.services().await["data"][0]["id"].as_str().unwrap().to_owned();
    let port = json!({ "config": { "port": 4000 } });
    server.app.patch(&format!("/v1/services/{docs}"), owner, port).await.assert(StatusCode::OK, "");
    site.asks(owner, production, whole.clone()).await.assert(StatusCode::CONFLICT, "conflict");
}

/// Who has written an `oxarium.json` beside the file wants it to run here: nobody is asked.
#[tokio::test]
async fn a_file_with_settings_of_its_own_counts_at_once() {
    let site = Site::start().await;
    let server = &site.server;
    let mut found = repository(server, VOTING, &ALL);
    found.settings = Some(json!({ "name": "Cats or dogs", "web": [{ "service": "result", "port": 80 }] }).to_string());
    let (id, build) = site.begins(site.owner(), json!({})).await;
    site.ends(&build, Some(&found), several(&["docs", "web"], true)).await;
    assert_eq!(server.deployment(id).await["source"]["compose_file"], FILE);
    let build = site.build().await.expect("a build");
    assert_eq!(build["spec"]["compose"], json!({ "file": FILE, "settings": null }));
    site.ends(&build, Some(&found), made(&ALL, 1)).await;
    site.ready(id).await;
    let seen = site.app().await.body;
    assert_eq!((&seen["name"], &seen["web"][0]["service_name"]), (&json!("Cats or dogs"), &json!("result")), "{seen}");

    // What a person sets lies over them.
    let settings = json!({ "name": "Tea or coffee" });
    let (id, build) = site.begins(site.owner(), json!({ "settings": settings })).await;
    assert_eq!(build["spec"]["compose"]["settings"], settings.to_string());
    site.ends(&build, Some(&found), made(&ALL, 2)).await;
    site.ready(id).await;
    let seen = site.app().await.body;
    assert_eq!((&seen["name"], &seen["web"][0]["service_name"]), (&json!("Tea or coffee"), &json!("result")), "{seen}");
}

#[tokio::test]
async fn a_database_of_the_file_is_the_projects_own() {
    let site = Site::start().await;
    let server = &site.server;
    let file = "
services:
  backend:
    build: ./backend
    ports: ['8000:8000']
    environment:
      DATABASE_URL: postgres://app:${POSTGRES_PASSWORD:?set it}@db:5432/app
  db:
    image: postgres:18.7-alpine
    environment: { POSTGRES_USER: app, POSTGRES_PASSWORD: '${POSTGRES_PASSWORD:?set it}' }
    volumes: ['data:/var/lib/postgresql']
volumes:
  data:
";
    let mut found = repository(server, file, &["backend"]);
    let config = Image { ports: vec![8000], command: vec!["serve".to_owned()], ..Image::default() };
    found.builds.get_mut("backend").unwrap().config = Some(config);
    let d = site.deploys(json!({ "compose_file": FILE }), &found, made(&["backend"], 1)).await;
    let asked = server.rest().await;
    assert_eq!(asked.names(), ["backend"], "{d}");
    let url = asked.spec("backend")["secret_env"]["DATABASE_URL"].as_str().unwrap().to_owned();
    assert!(url.starts_with("postgres://app:") && url.ends_with("@db:5432/app"), "{url}");
    let seen = site.app().await.body;
    assert_eq!((&seen["databases"][0]["service"], &seen["databases"][0]["shared"]), (&json!("db"), &json!(true)));
    // The next one finds it with the same password.
    site.deploys(json!({}), &found, made(&["backend"], 2)).await;
    assert_eq!(server.rest().await.spec("backend")["secret_env"]["DATABASE_URL"], url);
}

/// What an API token says waits for a person, whose yes comes after the build.
#[tokio::test]
async fn what_a_token_says_waits_for_a_person() {
    let site = Site::start().await;
    let (server, owner) = (&site.server, site.owner());
    let app = &server.app;
    let file = VOTING.replace("${TITLE:-Cats or dogs}", "${TITLE:?the question}");
    let found = repository(server, &file, &ALL);
    let (_, token) = app.create_token(owner, server.owner.workspace_id, &TOKEN, None).await;
    let (_, weak) = app.create_token(owner, server.owner.workspace_id, &["deployments:write"], None).await;
    let said = json!({ "compose_file": FILE, "values": { "TITLE": "Tea or coffee" } });
    let r = site.asks(&weak, site.production, json!({ "source": said })).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text);

    let (id, build) = site.begins(&token, said).await;
    assert!(site.variables().await.is_empty(), "nothing is made before");
    assert_eq!(build["spec"]["build_env_unseen"], json!(["TITLE"]));
    site.ends(&build, Some(&found), made(&ALL, 1)).await;
    let d = server.finish(id).await;
    assert_eq!(d["status"], "awaiting_approval", "{d}");
    assert!(site.variables().await.is_empty() && server.asked().await.names().is_empty());
    assert_eq!(stands_in(app, "Tea or coffee").await, Vec::<String>::new());
    let (approval, words) = site.approval(&d).await;
    assert!(words.starts_with("Deployment #1 to production: from now on with values for TITLE; "), "{words}");
    app.post_empty(&format!("{approval}/approve"), owner).await.assert(StatusCode::OK, "");
    site.ready(id).await;
    assert_eq!(site.variables().await, [("TITLE".to_owned(), false)]);
    assert_eq!(server.rest().await.spec("vote")["secret_env"]["TITLE"], "Tea or coffee");

    // From now on it is a variable of production, which a token does not change on this way.
    let said = json!({ "values": { "TITLE": "another" } });
    let r = site.asks(&token, site.production, json!({ "source": said })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    assert_eq!(r.body["errors"], json!([{ "field": "values.TITLE", "code": "not_allowed" }]));
}

/// Whoever asks for a build knows what they gave, so their build may see it where the file names it for one.
#[tokio::test]
async fn a_build_sees_what_its_own_token_gave() {
    let site = Site::start().await;
    let (server, owner) = (&site.server, site.owner());
    let app = &server.app;
    let found = repository(server, SHOP, &["web"]);
    let (_, token) = app.create_token(owner, server.owner.workspace_id, &TOKEN, None).await;
    let values = json!({ "SHOP_NAME": "Corner", "SMTP_HOST": "smtp.example.com" });
    let (id, build) = site.begins(&token, json!({ "compose_file": FILE, "values": values })).await;
    let spec = &build["spec"];
    assert_eq!((&spec["build_env"], &spec["build_env_unseen"]), (&json!({}), &json!(["SHOP_NAME", "SMTP_HOST"])));
    let detail = format!("`{FILE}` names SECRET_KEY, SHOP_NAME for a build, which does not see it yet");
    site.ends(&build, Some(&found), refused("build_env_missed", &detail)).await;
    let again = site.build().await.expect("it has begun once more");
    let seen = &again["spec"]["build_env"];
    assert_eq!(seen["SHOP_NAME"], "Corner", "{seen}");
    assert_eq!(again["spec"]["build_env_unseen"], json!(["SMTP_HOST"]));
    let named = |key: &str, build: bool| (key.to_owned(), build);
    assert_eq!(site.variables().await, [named("SECRET_KEY", true)], "what Oxarium makes itself needs no yes");

    site.ends(&again, Some(&found), made(&["web"], 1)).await;
    let d = server.finish(id).await;
    assert_eq!(d["status"], "awaiting_approval", "{d}");
    assert_eq!(site.variables().await, [named("SECRET_KEY", true)]);
    let approve = format!("/v1/approvals/{}/approve", d["approval_id"].as_str().unwrap());
    app.post_empty(&approve, owner).await.assert(StatusCode::OK, "");
    site.ready(id).await;
    let all = [named("SECRET_KEY", true), named("SHOP_NAME", true), named("SMTP_HOST", false)];
    assert_eq!(site.variables().await, all);

    // The next one needs nothing more, whoever asks for it.
    let (_, other) = app.create_token(owner, server.owner.workspace_id, &TOKEN, None).await;
    let (_, build) = site.begins(&other, json!({})).await;
    let spec = &build["spec"];
    assert_eq!((&spec["build_env"]["SHOP_NAME"], &spec["build_env_unseen"]), (&json!("Corner"), &json!(["SMTP_HOST"])));
}

/// What a token gave counts for its own deployments, each of which waits for a yes. Nobody else's has it, and a push
/// gives no yes.
#[tokio::test]
async fn what_a_token_gave_counts_for_no_other_deployment() {
    let site = Site::start().await;
    let (server, owner) = (&site.server, site.owner());
    let app = &server.app;
    let file = VOTING.replace("${TITLE:-Cats or dogs}", "${TITLE:?the question}");
    let found = repository(server, &file, &ALL);
    let (_, token) = app.create_token(owner, server.owner.workspace_id, &TOKEN, None).await;
    let (_, other) = app.create_token(owner, server.owner.workspace_id, &TOKEN, None).await;
    let detail = format!("`{FILE}` needs a value for TITLE");

    // Its build has gone wrong. The same token does not have to say it once more.
    let said = json!({ "compose_file": FILE, "values": { "TITLE": "Tea or coffee" } });
    let (first, build) = site.begins(&token, said).await;
    site.ends(&build, Some(&found), refused("build_failed", "the image `vote`: a step ended with code 1")).await;
    site.failed(first, "build_failed", "the image `vote`: a step ended with code 1").await;
    let check = site.checks(&token, first, json!({})).await;
    check.assert(StatusCode::OK, "");
    assert_eq!(check.body["errors"], json!([]), "{}", check.text);
    for auth in [&other, owner] {
        let check = site.checks(auth, first, json!({})).await;
        check.assert(StatusCode::OK, "");
        assert_eq!(check.body["errors"][0]["key"], "values.TITLE", "{}", check.text);
    }

    for auth in [&other, owner] {
        let (id, build) = site.begins(auth, json!({})).await;
        assert_eq!(build["spec"]["build_env_unseen"], json!([]), "not even that there is one");
        site.ends(&build, Some(&found), made(&ALL, 1)).await;
        let d = site.failed(id, "config_invalid", &detail).await;
        assert_eq!(d["needs"]["variables"], asked(&["TITLE"]), "{d}");
    }
    let id = site.pushed("main", 2).await.expect("a deployment");
    let build = site.build().await.expect("a build");
    site.ends(&build, Some(&found), made(&ALL, 2)).await;
    site.failed(id, "config_invalid", &detail).await;
    assert!(site.variables().await.is_empty() && server.asked().await.names().is_empty());

    // One that waits for a yes, and a push that comes before that.
    let (waits, build) = site.begins(&token, json!({})).await;
    site.ends(&build, Some(&found), made(&ALL, 3)).await;
    let d = server.finish(waits).await;
    assert_eq!(d["status"], "awaiting_approval", "{d}");
    let id = site.pushed("main", 4).await.expect("a deployment");
    let build = site.build().await.expect("a build");
    site.ends(&build, Some(&found), made(&ALL, 4)).await;
    site.failed(id, "config_invalid", &detail).await;
    assert!(site.variables().await.is_empty(), "nobody has said yes");

    let (id, build) = site.begins(owner, json!({ "values": { "TITLE": "Sun or rain" } })).await;
    site.ends(&build, Some(&found), made(&ALL, 5)).await;
    site.ready(id).await;
    assert_eq!(server.rest().await.spec("vote")["secret_env"]["TITLE"], "Sun or rain");
}

/// How a token wants the file to run changes nothing for anybody else until a person says yes, and nothing of it stays
/// after a no.
#[tokio::test]
async fn what_a_token_wants_is_what_the_project_does_after_a_yes() {
    const OTHER: &str = "deploy/compose.yml";
    let site = Site::start().await;
    let (server, owner) = (&site.server, site.owner());
    let app = &server.app;
    let found = repository(server, &checked(), &ALL);
    let other = Repository { file: OTHER.to_owned(), ..repository(server, &checked(), &ALL) };
    site.deploys(json!({ "compose_file": FILE, "settings": { "memory": 300 } }), &found, made(&ALL, 1)).await;
    let (_, token) = app.create_token(owner, server.owner.workspace_id, &TOKEN, None).await;

    // Which file a build is about, and the settings that lie over those of the repository.
    let told = |build: &Value| {
        let compose = &build["spec"]["compose"];
        let settings = compose["settings"].as_str().map(|text| serde_json::from_str(text).unwrap());
        (compose["file"].as_str().unwrap().to_owned(), settings.unwrap_or(Value::Null))
    };
    let release = json!({ "vote": "bin/migrate" });
    let before = (FILE.to_owned(), json!({ "memory": 300 }));
    let wanted = (FILE.to_owned(), json!({ "memory": 300, "release": release }));
    let pushed = async |commit: u8| {
        let id = site.pushed("main", commit).await.expect("a deployment");
        (id, site.build().await.expect("a build"))
    };
    let waits = async |said: Value, found: &Repository, round: u8| {
        let (id, build) = site.begins(&token, said).await;
        site.ends(&build, Some(found), made(&ALL, round)).await;
        let d = server.finish(id).await;
        assert_eq!(d["status"], "awaiting_approval", "{d}");
        (id, told(&build), format!("/v1/approvals/{}", d["approval_id"].as_str().unwrap()))
    };

    // A push that comes before the yes, and one after a no. The token does not ask for it again by itself then.
    let (id, about, _) = waits(json!({ "settings": { "release": release } }), &found, 2).await;
    assert_eq!(about, wanted);
    let (push, build) = pushed(3).await;
    assert_eq!(told(&build), before);
    site.ends(&build, Some(&found), made(&ALL, 3)).await;
    site.ready(push).await;
    assert_eq!(server.deployment(id).await["status"], "superseded");
    let (id, about, approval) = waits(json!({}), &found, 4).await;
    assert_eq!(about, wanted, "it is still what this token wants");
    app.post(&format!("{approval}/reject"), owner, json!({})).await.assert(StatusCode::OK, "");
    let d = server.finish(id).await;
    assert_eq!((&d["status"], &d["status_message"]), (&json!("failed"), &json!("approval_rejected")), "{d}");
    for auth in [owner, &token] {
        let (_, build) = site.begins(auth, json!({})).await;
        assert_eq!(told(&build), before);
    }

    // Another file: what somebody has said about the one before is not about that.
    let login = json!({ "user": "admin", "password": "hunter2" });
    let web = json!([{ "service": "vote", "port": 80 }]);
    let settings = json!({ "login": login, "memory": 400, "release": release, "web": web });
    let (id, about, approval) = waits(json!({ "compose_file": OTHER, "settings": settings }), &other, 5).await;
    let wanted = (OTHER.to_owned(), settings);
    assert_eq!(about, wanted);
    assert_eq!(site.app().await.body["file"], FILE);
    // Whoever says yes reads all that it is for. A list has the beginning of it.
    let (_, words) = site.approval(&server.deployment(id).await).await;
    let what = "runs `bin/migrate` before vote starts; from now on with deploy/compose.yml in place of \
                docker-compose.yml, an address for vote (port 80), 400 MiB of memory, settings for login; result sha256:";
    assert!(words.contains(what) && !words.contains("hunter2"), "{words}");
    assert!(words.contains(", worker sha256:") && !words.contains("vote-release"), "{words}");
    let path = format!("/v1/workspaces/{}/approvals?status=pending", server.owner.workspace_id);
    let listed = app.get(&path, owner).await.body["data"][0]["resource"]["detail"].as_str().unwrap().to_owned();
    assert!(listed.starts_with("[the first ") && listed.contains("runs `bin/migrate`"), "{listed}");
    app.post_empty(&format!("{approval}/approve"), owner).await.assert(StatusCode::OK, "");
    let d = site.ready(id).await;
    let ran = d["builds"].as_array().unwrap().iter().any(|b| b["service_name"] == "vote-release");
    assert!(ran, "{d}");
    assert_eq!(site.app().await.body["file"], OTHER);
    assert_eq!(told(&pushed(6).await.1), wanted);
}

/// What the documents of a repository tell people to run is not always what it needs. Whoever sees that it failed takes
/// it out, from the same form that asks for what a file wants to know.
#[tokio::test]
async fn what_fails_before_a_service_can_be_left_out() {
    let site = Site::start().await;
    let (server, owner) = (&site.server, site.owner());
    let release = [("vote".to_owned(), "bin/migrate".to_owned())].into();
    let found = Repository { release, ..repository(server, &checked(), &ALL) };
    let runs = |d: &Value| d["builds"].as_array().unwrap().iter().any(|b| b["service_name"] == "vote-release");
    server.goes.lock().unwrap().insert("vote-release", json!({ "app": { "exit_code": 1 } }));
    let (id, build) = site.begins(owner, json!({ "compose_file": FILE })).await;
    site.ends(&build, Some(&found), made(&ALL, 1)).await;
    let d = server.finish(id).await;
    assert_eq!((&d["status"], &d["status_message"]), (&json!("failed"), &json!("release_command_failed")), "{d}");
    assert!(runs(&d), "{d}");

    let r = site.checks(owner, id, json!({})).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["release"], json!([{ "service": "vote", "command": "bin/migrate" }]), "{}", r.text);
    let r = site.checks(owner, id, json!({ "settings": { "release": {} } })).await;
    assert_eq!((&r.body["release"], &r.body["errors"]), (&json!([]), &json!([])), "{}", r.text);
    let said = json!({ "compose_file": FILE, "settings": { "release": {} } });
    let d = site.deploys(said, &found, made(&ALL, 2)).await;
    assert!(!runs(&d), "{d}");
    let services = server.services(site.production).await;
    assert!(services.iter().all(|s| s["service_name"] != "vote-release"), "{services:?}");
}

#[tokio::test]
async fn a_deployment_begins_without_a_backup_when_somebody_says_so() {
    let site = Site::start().await;
    let (server, owner) = (&site.server, site.owner());
    let app = &server.app;
    // Services of the project's own code wait for none.
    let r = site.asks(owner, site.production, json!({ "source": {}, "without_backup": true })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    assert_eq!(r.body["errors"], json!([{ "field": "without_backup", "code": "not_allowed" }]));

    let found = repository(server, VOTING, &ALL);
    site.deploys(json!({ "compose_file": FILE }), &found, made(&ALL, 1)).await;
    let scopes = ["projects:read", "deployments:read", "deployments:write"];
    let (_, token) = app.create_token(owner, server.owner.workspace_id, &scopes, None).await;
    for (round, without) in [(2, true), (3, false)] {
        let r = site.asks(&token, site.production, json!({ "source": {}, "without_backup": without })).await;
        r.assert(StatusCode::CREATED, "");
        let build = site.build().await.expect("a build");
        site.ends(&build, Some(&found), made(&ALL, round)).await;
        let d = server.finish(r.id_at("/id")).await;
        assert_eq!(d["status"], "awaiting_approval", "{d}");
        let (_, words) = site.approval(&d).await;
        assert_eq!(words.contains("without a backup of its disks first"), without, "{words}");
    }
}

#[tokio::test]
async fn what_a_project_with_a_file_refuses() {
    let site = Site::start().await;
    let (server, owner) = (&site.server, site.owner());
    let app = &server.app;
    let found = repository(server, VOTING, &ALL);
    let bad = async |source: Value, field: &str| {
        let r = site.asks(owner, site.production, json!({ "source": source })).await;
        r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
        assert_eq!(r.body["errors"][0]["field"], field, "{}", r.text);
    };
    for file in ["/etc/passwd", "../compose.yaml", ""] {
        bad(json!({ "compose_file": file }), "source.compose_file").await;
    }
    // Nobody has said yet which file it is.
    bad(json!({ "values": { "TITLE": "Tea or coffee" } }), "source.compose_file").await;
    let settings = json!({ "compose_file": FILE, "settings": { "nmae": "Votes" } });
    let r = site.asks(owner, site.production, json!({ "source": settings })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "compose_not_supported");
    let images = json!({ "type": "images", "images": {}, "compose_file": FILE });
    let path = format!("/v1/environments/{}/deployments", site.production);
    app.post(&path, owner, json!({ "source": images })).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "");
    let both = json!({ "source": { "compose_file": FILE }, "apps": ["web"] });
    site.asks(owner, site.production, both).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");

    site.deploys(json!({ "compose_file": FILE }), &found, made(&ALL, 1)).await;
    let before = site.images().await;
    let conflict = |r: Resp| r.assert(StatusCode::CONFLICT, "conflict");
    // It has no previews, neither by hand nor by a push.
    conflict(site.asks(owner, site.production, json!({ "source": {}, "preview": { "branch": "try" } })).await);
    assert_eq!(site.pushed("try", 3).await, None);
    // What it runs stands in the repository, and is changed there.
    let own = json!({ "source": { "type": "compose", "compose": server.file(PASTED) } });
    conflict(app.post(&path, owner, own).await);
    conflict(app.post(&format!("/v1/projects/{}/app/update", site.project), owner, json!({ "values": {} })).await);
    let service = json!({ "name": "api", "kind": "api" });
    conflict(app.post(&format!("/v1/projects/{}/services", site.project), owner, service).await);
    let addon = json!({ "compose": server.file("services:\n  cache:\n    image: REGISTRY/acme/cache:7\n") });
    conflict(app.post(&format!("/v1/environments/{}/addons", site.production), owner, addon).await);
    conflict(site.asks(owner, site.production, json!({ "source": {}, "apps": ["web"] })).await);
    assert_eq!(site.images().await, before);

    // Another file of the same repository can take its place.
    let (_, build) = site.begins(owner, json!({ "compose_file": "deploy/compose.yaml" })).await;
    assert_eq!(build["spec"]["compose"]["file"], "deploy/compose.yaml");
}

#[tokio::test]
async fn a_file_needs_a_project_and_an_agent_of_its_own_kind() {
    // Its server's agent would refuse the build.
    let old = Site::with("0.8.0-sim").await;
    let r = old.asks(old.owner(), old.production, json!({ "source": { "compose_file": FILE } })).await;
    r.assert(StatusCode::CONFLICT, "builds_unavailable");
    let r = old.asks(old.owner(), old.production, json!({ "source": {} })).await;
    r.assert(StatusCode::CREATED, "");

    let site = Site::start().await;
    let (server, owner) = (&site.server, site.owner());
    // Another repository has another file, and what was chosen for the first one is gone.
    site.begins(owner, json!({ "compose_file": FILE })).await;
    linked(server, site.project, "https://git.example.com/acme/voting.git").await;
    let (_, build) = site.begins(owner, json!({})).await;
    assert_eq!(build["spec"]["compose"]["file"], FILE, "it is the same one");
    linked(server, site.project, "https://git.example.com/acme/shop").await;
    let (_, build) = site.begins(owner, json!({})).await;
    assert!(build["spec"].get("compose").is_none(), "{build}");

    // One with services of its own.
    let service = json!({ "name": "api", "kind": "api" });
    let services = format!("/v1/projects/{}/services", site.project);
    server.app.post(&services, owner, service).await.assert(StatusCode::CREATED, "");
    let r = site.asks(owner, site.production, json!({ "source": { "compose_file": FILE } })).await;
    r.assert(StatusCode::CONFLICT, "conflict");
    assert!(r.body["detail"].as_str().unwrap().contains(FILE), "{}", r.text);

    // One that somebody has pasted runs here already.
    let (project, environment) = server.app.create_project(owner, server.owner.workspace_id, "Other").await;
    linked(server, project, "https://git.example.com/acme/other").await;
    let own = json!({ "source": { "type": "compose", "compose": server.file(PASTED) } });
    let r = server.app.post(&format!("/v1/environments/{environment}/deployments"), owner, own).await;
    r.assert(StatusCode::CREATED, "");
    site.asks(owner, environment, json!({ "source": { "compose_file": FILE } }))
        .await
        .assert(StatusCode::CONFLICT, "conflict");
}

/// Two builds at once: the older one gives way, and its file is not written over the newer one's.
#[tokio::test]
async fn a_canceled_build_leaves_nothing_behind() {
    let site = Site::start().await;
    let server = &site.server;
    let found = repository(server, VOTING, &ALL);
    let (first, build) = site.begins(site.owner(), json!({ "compose_file": FILE })).await;
    let r = server.app.post_empty(&format!("/v1/deployments/{first}/cancel"), site.owner()).await;
    assert!(r.status.is_success(), "{}", r.text);
    let said = made(&ALL, 1);
    let report = json!({
        "id": build["id"], "generation": build["generation"], "state": "stopped", "restarts": 0, "build": said,
    });
    let mut body = SimAgent::report_body(0, json!([report]), json!([]));
    body["agent_version"] = json!(server.node.version);
    server.node.call("POST", "/agent/v1/report", Some(&body)).await.assert(200, "");
    assert_eq!(site.build().await, None);
    site.app().await.assert(StatusCode::NOT_FOUND, "not_found");
    assert_eq!(site.newest().await["status"], "canceled");
    let d = site.deploys(json!({}), &found, made(&ALL, 2)).await;
    assert_eq!(d["number"], 2);
}
