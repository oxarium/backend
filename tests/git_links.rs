//! Repositories linked by their address (compute.md "Any other Git"): the link and what opens it, builds from it on
//! one server that has no bucket, and the messages about pushes.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "common/commands.rs"]
mod commands;
mod common;

use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use axum::body::Body;
use commands::{logs, stands_in};
use common::agent::{SimAgent, new_key};
use common::{Auth, Resp, TestApp, User, never_comes};
use data_encoding::HEXLOWER;
use http::{Method, Request, StatusCode};
use oxarium_backend::compute::{self, builds, controller};
use oxarium_backend::fleet::scheduler;
use oxarium_backend::service::git;
use serde_json::{Value, json};
use uuid::Uuid;

const WORKER: &str = "[services.jobs]\nkind = \"worker\"\nstart = \"node worker.js\"\n";
const ADDRESS: &str = "https://git.example.com/acme/shop";
const SHA: &str = "da1560886d4f094c3e6c9ef40349f7d38b5d27d7";
/// A key of a Git server, with what `ssh-keygen -l` says of it.
const HOST_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAOhB7/zzhC+HXDdGOdLwJln5NYwm6UNXx3chmQSVTG4";
const FINGERPRINT: &str = "SHA256:lbmsoA0yIEcEiVDRnMWuzm+nV+3ZEEpVIURqFoeSspg";
const GITHUBS: &str = "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU";

/// One server without a bucket: it runs the console, its agent and the builds.
struct Server {
    app: TestApp,
    owner: User,
    node: SimAgent,
    /// The memory that its agent finds free.
    free_mib: AtomicI64,
    free_disk_gib: AtomicI64,
    project: Uuid,
    production: Uuid,
}

impl Server {
    async fn start() -> Self {
        Self::of("0.8.0-sim", 8192).await
    }

    /// With this agent and so much memory. Nobody has said whether it builds.
    async fn of(version: &str, memory_mib: i64) -> Self {
        Self::with(version, memory_mib, &[]).await
    }

    async fn with(version: &str, memory_mib: i64, settings: &[(&str, &str)]) -> Self {
        let app = TestApp::spawn_with(|env| {
            for (name, value) in [
                ("APPS_DOMAIN", "apps.example.test"),
                ("HTTP_ROUTER_IMAGE", "registry.example/http-router:0.4.0"),
                ("REGISTRY_HOST", "registry.example.test"),
                ("BUILDER_IMAGE", "registry.example/oxarium-builder:1"),
                ("BUILD_RATE_PER_HOUR", "100"),
            ]
            .iter()
            .chain(settings)
            {
                env.insert((*name).to_owned(), (*value).to_owned());
            }
        })
        .await;
        let owner = app.setup_owner().await;
        let fleet = app.start_fleet().await;
        compute::startup(&app.state).await.unwrap();
        let token = app.join_token(&owner.auth, "system").await.body["token"].as_str().unwrap().to_owned();
        let mut node = app.agent(&fleet);
        node.version = version.to_owned();
        let mut body = node.join_body(&token, "server-1");
        body["capacity"]["memory_bytes"] = json!(memory_mib << 20);
        node.join_with(&body).await.assert(201, "");
        node.report(0, json!([]), json!([])).await.assert(200, "");
        while scheduler::run_pass(&app.state, true).await.unwrap().skipped {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let (project, production) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
        let (free_mib, free_disk_gib) = (AtomicI64::new(memory_mib / 2), AtomicI64::new(95));
        Self { app, owner, node, free_mib, free_disk_gib, project, production }
    }

    fn at(&self, rest: &str) -> String {
        format!("/v1/projects/{}/repository{rest}", self.project)
    }

    async fn put(&self, wanted: Value) -> Resp {
        self.app.put(&self.at(""), &self.owner.auth, wanted).await
    }

    /// Links the repository `wanted`; answers with the link, its id, and the secret that proves a push.
    async fn linked(&self, wanted: Value) -> (Value, Uuid, String) {
        let r = self.put(wanted).await;
        r.assert(StatusCode::OK, "");
        let secret = r.body["webhook_secret"].as_str().unwrap_or_default().to_owned();
        (r.body.clone(), id_in(&r.body), secret)
    }

    async fn link(&self) -> Value {
        let r = self.app.get(&self.at(""), &self.owner.auth).await;
        r.assert(StatusCode::OK, "");
        r.body
    }

    async fn refused(&self, wanted: Value, field: &str, code: &str) {
        let r = self.put(wanted.clone()).await;
        r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
        let errors = r.body["errors"].as_array().unwrap();
        assert!(
            errors.iter().any(|e| e["field"] == field && e["code"] == code),
            "{field} {code}: {wanted}: {}",
            r.text
        );
    }

    /// The project's guide for agents.
    async fn guide(&self) -> String {
        let r = self.app.get(&format!("/v1/projects/{}/agents.md", self.project), &self.owner.auth).await;
        r.assert(StatusCode::OK, "");
        r.text
    }

    async fn deploy(&self, source: Value) -> Resp {
        let path = format!("/v1/environments/{}/deployments", self.production);
        self.app.post(&path, &self.owner.auth, json!({ "source": source })).await
    }

    async fn deployment(&self, id: Uuid) -> Value {
        let r = self.app.get(&format!("/v1/deployments/{id}"), &self.owner.auth).await;
        r.assert(StatusCode::OK, "");
        r.body
    }

    /// The deployments of an environment, the newest first.
    async fn deployments(&self, environment: Uuid) -> Vec<Value> {
        let r = self.app.get(&format!("/v1/environments/{environment}/deployments"), &self.owner.auth).await;
        r.assert(StatusCode::OK, "");
        r.body["data"].as_array().unwrap().clone()
    }

    async fn previews(&self) -> Vec<Value> {
        let r = self.app.get(&format!("/v1/projects/{}/environments", self.project), &self.owner.auth).await;
        r.body["data"].as_array().unwrap().iter().filter(|e| e["kind"] == "preview").cloned().collect()
    }

    /// The build that the server has to do now.
    async fn build(&self) -> Option<Value> {
        builds::run(&self.app.state).await;
        let desired = self.node.desired(0, 0).await;
        desired.assert(200, "");
        desired.body["instances"].as_array().unwrap().iter().find(|i| i["kind"] == "build").cloned()
    }

    /// The server says how that build goes.
    async fn says(&self, build: &Value, state: &str, block: Value) {
        let generation = self.node.desired(0, 0).await.body["generation"].as_i64().unwrap();
        let said = json!({
            "id": build["id"], "generation": build["generation"], "state": state, "restarts": 0, "build": block,
        });
        self.reports(generation, json!([said])).await;
    }

    async fn has_free(&self, mib: i64) {
        self.free_mib.store(mib, Ordering::Relaxed);
        self.reports(0, json!([])).await;
    }

    /// Of its 100 GiB of disk.
    async fn has_disk(&self, gib: i64) {
        self.free_disk_gib.store(gib, Ordering::Relaxed);
        self.reports(0, json!([])).await;
    }

    async fn reports(&self, generation: i64, instances: Value) {
        let mut report = SimAgent::report_body(generation, instances, json!([]));
        report["agent_version"] = json!(self.node.version);
        report["usage"]["memory_bytes_available"] = json!(self.free_mib.load(Ordering::Relaxed) << 20);
        let free = self.free_disk_gib.load(Ordering::Relaxed);
        report["usage"]["disk_bytes_available"] = json!(free << 30);
        report["usage"]["disk_bytes_used"] = json!((100 - free) << 30);
        self.node.call("POST", "/agent/v1/report", Some(&report)).await.assert(200, "");
    }

    /// A message to the address of a link, as a Git host sends one: no session, no `Origin`.
    async fn tells(&self, link: Uuid, headers: &[(&str, &str)], body: impl Into<Body>) -> Resp {
        let mut req = Request::builder().method(Method::POST).uri(format!("/webhooks/git/{link}"));
        for (name, value) in headers {
            req = req.header(*name, *value);
        }
        self.app.send(req.body(body.into()).unwrap()).await
    }

    /// A push as GitLab tells it.
    async fn pushed(&self, link: Uuid, secret: &str, branch: &str, sha: &str) -> Resp {
        let said = json!({
            "object_kind": "push", "ref": format!("refs/heads/{branch}"), "after": sha, "user_name": "Alice",
            "project": { "default_branch": "main" }, "commits": [{ "id": sha, "message": "Fix the cart" }],
        });
        let headers = [("x-gitlab-event", "Push Hook"), ("x-gitlab-token", secret)];
        self.tells(link, &headers, said.to_string()).await
    }

    async fn deployed(&self) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM deployments").fetch_one(&self.app.owner_db).await.unwrap()
    }
}

/// The id of a link, which stands in the address of its webhook.
fn id_in(link: &Value) -> Uuid {
    let url = link["git"]["webhook"]["url"].as_str().unwrap();
    let id = url.strip_prefix("http://localhost:5180/webhooks/git/").unwrap_or_else(|| panic!("{url}"));
    id.parse().unwrap()
}

fn signature(secret: &str, body: &str) -> String {
    use hmac::{Hmac, KeyInit, Mac};
    let mut mac = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(body.as_bytes());
    HEXLOWER.encode(&mac.finalize().into_bytes())
}

fn commit(n: u8) -> String {
    format!("{n:02x}").repeat(20)
}

fn tar_zst(name: &str, data: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 512];
    out[..name.len()].copy_from_slice(name.as_bytes());
    out[124..135].copy_from_slice(format!("{:011o}", data.len()).as_bytes());
    out[156] = b'0';
    out.extend_from_slice(data);
    out.resize(out.len().div_ceil(512) * 512 + 1024, 0);
    ruzstd::encoding::compress_to_vec(out.as_slice(), ruzstd::encoding::CompressionLevel::Fastest)
}

#[tokio::test]
async fn a_repository_is_linked_by_its_address() {
    let _ = logs();
    let s = &Server::start().await;
    let (app, owner) = (&s.app, &s.owner.auth);
    let ws = s.owner.workspace_id;
    let meta = app.get("/v1/meta", &Auth::None).await;
    let features = meta.body["features"].as_array().unwrap();
    assert!(features.contains(&json!("git")) && !features.contains(&json!("builds")), "{}", meta.text);
    app.get(&s.at(""), owner).await.assert(StatusCode::NOT_FOUND, "not_found");

    // What is no address, and what does not go together.
    for (url, code) in [
        (Value::Null, "required"),
        (json!("shop"), "invalid_format"),
        (json!("http://git.example.com/acme/shop"), "invalid_format"),
        (json!("https://me:secret@git.example.com/acme/shop"), "credentials_in_url"),
        (json!("https://10.0.0.7/acme/shop"), "private_address"),
    ] {
        s.refused(json!({ "provider": "git", "url": url }), "url", code).await;
    }
    let with = |more: Value| {
        let mut wanted = json!({ "provider": "git", "url": ADDRESS });
        wanted.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        wanted
    };
    s.refused(with(json!({ "auth": "password" })), "auth", "invalid_value").await;
    s.refused(with(json!({ "url": "git@git.example.com:acme/shop", "auth": "token" })), "auth", "invalid_value").await;
    s.refused(with(json!({ "url": "https://git.example.com:3000/a/b", "auth": "key" })), "url", "ssh_address_required")
        .await;
    s.refused(with(json!({ "auth": "token" })), "token", "required").await;
    s.refused(with(json!({ "token": "it" })), "token", "invalid_value").await;
    s.refused(with(json!({ "auth": "token", "token": "it", "username": "a:b" })), "username", "invalid_format").await;
    s.refused(with(json!({ "production_branch": "bad branch" })), "production_branch", "invalid_format").await;
    s.refused(with(json!({ "previews": "pull_requests" })), "previews", "invalid_value").await;
    s.refused(json!({ "provider": "svn", "url": ADDRESS }), "provider", "invalid_value").await;
    app.get(&s.at(""), owner).await.assert(StatusCode::NOT_FOUND, "not_found");

    // Admins do it, and only people.
    let developer = app.add_member(owner, ws, "dev@example.com", "developer").await.auth;
    let (_, token) = app.create_token(owner, ws, &["deployments:write", "projects:read"], None).await;
    for who in [&developer, &token] {
        app.put(&s.at(""), who, with(json!({}))).await.assert(StatusCode::FORBIDDEN, "forbidden");
        app.post_empty(&s.at("/webhook-secret"), who).await.assert(StatusCode::FORBIDDEN, "forbidden");
        app.delete(&s.at("/host-key"), who).await.assert(StatusCode::FORBIDDEN, "forbidden");
    }

    // A private one, opened by a key that is made here.
    let private = json!({ "provider": "git", "url": "git@git.example.com:acme/shop.git" });
    let (link, id, secret) = s.linked(private.clone()).await;
    assert_eq!(link["provider"], "git");
    assert_eq!(link["repository"], "acme/shop");
    assert_eq!((&link["installation_id"], &link["production_branch"]), (&Value::Null, &Value::Null), "{link}");
    assert_eq!(link["previews"], "off");
    assert_eq!(link["linked_by"]["type"], "account");
    let by_address = &link["git"];
    assert_eq!(by_address["url"], "ssh://git@git.example.com/acme/shop.git");
    assert_eq!((&by_address["auth"], &by_address["username"]), (&json!("key"), &Value::Null));
    let public_key = by_address["public_key"].as_str().unwrap();
    assert!(public_key.starts_with("ssh-ed25519 AAAA") && public_key.ends_with(" oxarium-shop"), "{public_key}");
    assert!(by_address["host_key"].is_null() && by_address["webhook"]["last_at"].is_null(), "{link}");
    assert!(secret.starts_with("oxw_") && secret.len() == 47, "a secret of 256 bits");
    let seen = app.get(&s.at(""), &developer).await;
    assert_eq!(seen.body["git"], *by_address);
    assert!(!seen.text.contains("webhook_secret") && !seen.text.contains(&secret), "{}", seen.text);

    // The same repository again keeps its key, its address and its secret, however it is reached.
    let (again, same, none) = s.linked(json!({ "provider": "git", "url": ADDRESS, "auth": "key" })).await;
    assert_eq!((same, again["git"]["public_key"].as_str(), none.as_str()), (id, Some(public_key), ""));
    // A password is for the server it was given for.
    let wanted = with(json!({ "auth": "token", "token": "glpat-of-the-shop", "production_branch": "trunk" }));
    let (link, same, _) = s.linked(wanted).await;
    assert_eq!((same, link["production_branch"].as_str()), (id, Some("trunk")));
    assert_eq!((&link["git"]["username"], &link["git"]["public_key"]), (&json!("git"), &Value::Null));
    let (link, ..) = s.linked(with(json!({ "auth": "token", "username": "bot", "previews": "all_branches" }))).await;
    assert_eq!((&link["git"]["username"], &link["production_branch"]), (&json!("bot"), &json!("trunk")), "{link}");
    let moved = "https://git.example.com:3000/acme/shop";
    s.refused(json!({ "provider": "git", "url": moved, "auth": "token" }), "token", "required").await;
    assert_eq!(s.link().await["git"]["url"], ADDRESS);

    // Another repository has nothing of the first one. The large hosts are known.
    let (link, other, second) = s.linked(json!({ "provider": "git", "url": "git@github.com:acme/site" })).await;
    assert!(other != id && second != secret && link["git"]["public_key"].as_str() != Some(public_key), "{link}");
    let known = json!({ "type": "ssh-ed25519", "fingerprint": GITHUBS, "learned": false });
    assert_eq!((&link["git"]["host_key"], &link["production_branch"]), (&known, &Value::Null));
    s.tells(id, &[("authorization", &format!("Bearer {secret}"))], "").await.assert(StatusCode::NOT_FOUND, "not_found");

    // Another secret ends the one before.
    let made = app.post_empty(&s.at("/webhook-secret"), owner).await;
    made.assert(StatusCode::CREATED, "");
    let third = made.body["secret"].as_str().unwrap().to_owned();
    assert_eq!(made.body["url"], link["git"]["webhook"]["url"]);
    let ping = |secret: &str| {
        let proof = format!("Bearer {secret}");
        async move { s.tells(other, &[("authorization", &proof), ("x-github-event", "ping")], "{}").await }
    };
    ping(&second).await.assert(StatusCode::UNAUTHORIZED, "unauthenticated");
    ping(&third).await.assert(StatusCode::NO_CONTENT, "");
    assert_eq!(s.link().await["git"]["webhook"]["last_result"], "ignored");

    // Nothing of it is written down anywhere as it is.
    for what in ["glpat-of-the-shop", &secret, &second, &third] {
        assert_eq!(stands_in(app, what).await, Vec::<String>::new(), "{what}");
        assert!(!logs().text().contains(what), "{what} in the logs");
    }

    app.delete(&s.at(""), &developer).await.assert(StatusCode::FORBIDDEN, "forbidden");
    for _ in 0..2 {
        app.delete(&s.at(""), owner).await.assert(StatusCode::NO_CONTENT, "");
        app.get(&s.at(""), owner).await.assert(StatusCode::NOT_FOUND, "not_found");
    }
    app.post_empty(&s.at("/webhook-secret"), owner).await.assert(StatusCode::NOT_FOUND, "not_found");
    app.delete(&s.at("/host-key"), owner).await.assert(StatusCode::NOT_FOUND, "not_found");
    ping(&third).await.assert(StatusCode::NOT_FOUND, "not_found");
    s.deploy(json!({ "type": "git" })).await.assert(StatusCode::CONFLICT, "repository_not_linked");
    let audit = app.get(&format!("/v1/workspaces/{ws}/audit"), owner).await.text;
    for action in ["repository.linked", "repository.webhook_secret_made", "repository.unlinked"] {
        assert!(audit.contains(action), "{action} in {audit}");
    }
}

#[tokio::test]
async fn a_server_without_a_bucket_builds_it() {
    let _ = logs();
    let s = &Server::start().await;
    let app = &s.app;
    s.linked(json!({ "provider": "git", "url": "git@git.example.com:acme/shop.git" })).await;
    for bad in [json!({ "sha": "abc" }), json!({ "branch": "bad branch" })] {
        let mut source = json!({ "type": "git" });
        source.as_object_mut().unwrap().extend(bad.as_object().unwrap().clone());
        s.deploy(source).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    }

    // Nobody knows its branch yet: the builder takes the repository's own one.
    let r = s.deploy(json!({ "type": "git" })).await;
    r.assert(StatusCode::CREATED, "");
    let id = r.id_at("/id");
    assert_eq!((&r.body["trigger"], &r.body["source"]["type"]), (&json!("api"), &json!("git")));
    assert_eq!(r.body["git"]["repository"], "acme/shop");
    assert!(r.body["git"]["sha"].is_null() && r.body["git"]["branch"].is_null(), "{}", r.text);
    let build = s.build().await.expect("a build");
    let spec = &build["spec"];
    let private_key = spec["source"]["ssh"]["private_key"].as_str().unwrap().to_owned();
    assert!(private_key.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n"));
    let source = json!({
        "type": "git", "clone_url": "ssh://git@git.example.com/acme/shop.git",
        "ssh": { "private_key": private_key, "host_keys": null },
    });
    assert_eq!(spec["source"], source);
    assert!(spec.get("artifacts_url").is_none() && spec["push"]["token"].is_string(), "{spec}");
    assert!(spec.get("ca").is_none() && spec.get("hosts").is_none(), "everybody finds this server");
    assert_eq!(stands_in(app, "OPENSSH PRIVATE KEY").await, Vec::<String>::new());

    // What opens the repository is there until the builder has it. Then the deployment shows what it took, and the
    // link knows the branch and the server.
    s.says(&build, "running", json!({ "phase": "fetching", "services": [], "failure": null })).await;
    assert_eq!(s.build().await.unwrap()["spec"]["source"], source);
    let took = json!({
        "sha": SHA, "branch": "trunk", "message": "Fix the cart\n", "author": "Alice", "host_key": HOST_KEY,
    });
    s.says(&build, "running", json!({ "phase": "building", "services": [], "failure": null, "source": took })).await;
    let spec = s.build().await.unwrap()["spec"].clone();
    assert_eq!(spec["source"], json!({ "type": "git", "clone_url": "ssh://git@git.example.com/acme/shop.git" }));
    let d = s.deployment(id).await;
    let git = json!({
        "repository": "acme/shop", "sha": SHA, "branch": "trunk", "message": "Fix the cart", "author": "Alice",
        "pull_request": null,
    });
    assert_eq!((&d["status"], &d["git"]), (&json!("building"), &git));
    let link = s.link().await;
    assert_eq!(link["production_branch"], "trunk");
    let learned = json!({ "type": "ssh-ed25519", "fingerprint": FINGERPRINT, "learned": true });
    assert_eq!(link["git"]["host_key"], learned);

    // The server brings what the build leaves behind.
    let brings = |deployment: Uuid, bytes: Vec<u8>| async move {
        s.node.bring(&format!("/agent/v1/builds/{deployment}/artifacts"), bytes).await
    };
    brings(Uuid::now_v7(), vec![1]).await.assert(404, "not_found");
    brings(id, tar_zst("oxarium.toml", WORKER.as_bytes())).await.assert(204, "");
    let digest = format!("sha256:{}", "5e".repeat(32));
    let done = json!({ "phase": "done", "failure": null, "source": took, "services": [
        { "name": "jobs", "state": "succeeded", "builder": "node", "runtime": "container", "digest": digest,
          "image_bytes": 81234567, "start": "node worker.js", "duration_ms": 84211 }
    ]});
    s.says(&build, "stopped", done).await;
    assert_eq!(s.build().await, None, "the build is over");
    brings(id, vec![1]).await.assert(404, "not_found");
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM builds WHERE artifacts IS NOT NULL")
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(left, 0, "what it left behind is taken");
    let mut status = Value::Null;
    for _ in 0..12 {
        for _ in 0..20 {
            if !controller::run_pass(&app.state).await.unwrap().more {
                break;
            }
        }
        status = s.deployment(id).await["status"].take();
        if status == "ready" {
            break;
        }
        let desired = s.node.desired(0, 0).await.body;
        s.node.report_running(&desired).await.assert(200, "");
    }
    assert_eq!(status, "ready", "{}", s.deployment(id).await);

    // The next one goes to that branch and to that server only; a commit can be asked for by name.
    s.deploy(json!({ "type": "git" })).await.assert(StatusCode::CREATED, "");
    let build = s.build().await.unwrap();
    let source = &build["spec"]["source"];
    assert_eq!((&source["branch"], &source["ssh"]["host_keys"]), (&json!("trunk"), &json!([HOST_KEY])), "{source}");
    s.deploy(json!({ "type": "git", "sha": SHA })).await.assert(StatusCode::CREATED, "");
    let source = &s.build().await.unwrap()["spec"]["source"];
    assert_eq!((&source["sha"], source.get("branch")), (&json!(SHA), None), "{source}");
    // Its server has another key now: a person says that this is right.
    for _ in 0..2 {
        app.delete(&s.at("/host-key"), &s.owner.auth).await.assert(StatusCode::NO_CONTENT, "");
    }
    assert!(s.link().await["git"]["host_key"].is_null());
    let audit = app.get(&format!("/v1/workspaces/{}/audit", s.owner.workspace_id), &s.owner.auth).await.text;
    assert_eq!(audit.matches("repository.host_key_forgotten").count(), 1, "{audit}");
    assert!(!logs().text().contains("OPENSSH PRIVATE KEY"));
}

/// A server at home often has made its certificates itself, and from the inside its names lead nowhere. A repository may
/// be in one of its own apps.
#[tokio::test]
async fn a_build_finds_a_server_that_nobody_else_knows() {
    const CONSOLE: &str = "console.example.test";
    let (dir, key) = (std::env::temp_dir().join(format!("oxarium-test-{}", Uuid::now_v7().simple())), new_key());
    std::fs::create_dir_all(&dir).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["*.apps.example.test".to_owned()]).unwrap().self_signed(&key);
    let at = |name: &str| dir.join(name).to_str().unwrap().to_owned();
    std::fs::write(at("cert.pem"), cert.unwrap().pem()).unwrap();
    std::fs::write(at("key.pem"), key.serialize_pem()).unwrap();
    std::fs::write(at("ca.pem"), "the CA of this server").unwrap();
    let (cert, key, console) = (at("cert.pem"), at("key.pem"), format!("https://{CONSOLE}"));
    let settings = [
        ("APPS_TLS_CERT_FILE", cert.as_str()),
        ("APPS_TLS_KEY_FILE", key.as_str()),
        ("PUBLIC_DASHBOARD_URL", console.as_str()),
        ("CONSOLE_UPSTREAMS", "10.90.0.1:8080"),
        ("REGISTRY_HOST", CONSOLE),
    ];
    let s = &Server::with("0.8.0-sim", 8192, &settings).await;
    let here = s.node.join_body("", "")["advertise_address"].clone();
    let own = "git-p4k9x2m7qa.apps.example.test";
    for (address, hosts) in [
        (ADDRESS.to_owned(), json!({ (CONSOLE): here })),
        (format!("https://{own}/acme/shop"), json!({ (CONSOLE): here, (own): here })),
        (format!("https://{own}:8443/acme/shop"), json!({ (CONSOLE): here })),
    ] {
        s.put(json!({ "provider": "git", "url": address })).await.assert(StatusCode::OK, "");
        s.deploy(json!({ "type": "git" })).await.assert(StatusCode::CREATED, "");
        let build = s.build().await.expect("a build");
        assert_eq!(
            (&build["spec"]["ca"], &build["spec"]["hosts"]),
            (&json!("the CA of this server"), &hosts),
            "{address}"
        );
        s.says(&build, "stopped", json!({ "phase": "building", "services": [], "failure": "build_failed" })).await;
    }

    // One that an operator has given may belong to something in front of the server.
    std::fs::remove_file(at("ca.pem")).unwrap();
    assert_eq!(s.build().await, None);
    s.deploy(json!({ "type": "git" })).await.assert(StatusCode::CREATED, "");
    let build = s.build().await.expect("a build");
    assert!(build["spec"].get("ca").is_none() && build["spec"].get("hosts").is_none(), "{build}");
    std::fs::remove_dir_all(&dir).unwrap();

    // Those that it gets for its names everybody trusts, and the way to it is the same.
    let s = &Server::with("0.8.0-sim", 8192, &settings[2..]).await;
    s.put(json!({ "provider": "git", "url": ADDRESS })).await.assert(StatusCode::OK, "");
    s.deploy(json!({ "type": "git" })).await.assert(StatusCode::CREATED, "");
    let build = s.build().await.expect("a build");
    assert!(build["spec"].get("ca").is_none(), "{build}");
    assert_eq!(build["spec"]["hosts"], json!({ (CONSOLE): here }));
}

/// The rest of a server does not wait for a build whose link is gone.
#[tokio::test]
async fn a_build_without_its_link_fails_alone() {
    let s = &Server::start().await;
    let (app, owner) = (&s.app, &s.owner.auth);
    s.linked(json!({ "provider": "git", "url": ADDRESS })).await;
    let r = s.deploy(json!({ "type": "git" })).await;
    r.assert(StatusCode::CREATED, "");
    let build = s.build().await.expect("a build");
    assert_eq!(build["spec"]["source"], json!({ "type": "git", "clone_url": ADDRESS }));
    app.delete(&s.at(""), owner).await.assert(StatusCode::NO_CONTENT, "");
    assert_eq!(s.build().await, None);
    builds::run(&app.state).await;
    let d = s.deployment(r.id_at("/id")).await;
    assert_eq!((&d["status"], &d["status_message"]), (&json!("failed"), &json!("source_fetch_failed")), "{d}");
    let desired = s.node.desired(0, 0).await;
    desired.assert(200, "");
    assert!(!desired.body["instances"].as_array().unwrap().is_empty(), "what else the server runs is still there");

    // One that has its source goes on without the link.
    s.linked(json!({ "provider": "git", "url": ADDRESS })).await;
    s.deploy(json!({ "type": "git" })).await.assert(StatusCode::CREATED, "");
    let build = s.build().await.expect("a build");
    s.says(&build, "running", json!({ "phase": "building", "services": [], "failure": null })).await;
    app.delete(&s.at(""), owner).await.assert(StatusCode::NO_CONTENT, "");
    let source = s.build().await.expect("it goes on")["spec"]["source"].clone();
    assert_eq!(source, json!({ "type": "git", "clone_url": ADDRESS }));
}

/// What a build is for can go while it runs: a preview goes with its branch, and that is when its code comes to
/// production. The build goes with it, however far it is, and the next one has its place at once.
#[tokio::test]
async fn a_build_goes_with_what_it_is_for() {
    let s = &Server::start().await;
    let (app, owner) = (&s.app, &s.owner.auth);
    let git = json!({ "source": { "type": "git" } });
    s.linked(json!({ "provider": "git", "url": ADDRESS })).await;
    let web = json!({
        "name": "web", "state": "succeeded", "builder": "node", "runtime": "container", "start": "node a.js",
        "digest": format!("sha256:{}", "5e".repeat(32)), "image_bytes": 81_234_567, "duration_ms": 84_211,
    });
    let building = json!({ "phase": "building", "services": [], "failure": null });
    // Its images are taken, and it still puts its layers away.
    let taken = json!({ "phase": "done", "services": [web], "failure": null });
    let failed = json!({ "phase": "building", "services": [], "failure": "build_failed" });
    // The one that the server is told to do, as soon as it is another one. Nobody asks for it here.
    let after = async |gone: &Value| {
        for _ in 0..100 {
            let desired = s.node.desired(0, 0).await;
            desired.assert(200, "");
            let build = desired.body["instances"].as_array().unwrap().iter().find(|i| i["kind"] == "build").cloned();
            match build {
                Some(build) if build["id"] != gone["id"] => return build,
                _ => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
        panic!("the next build does not begin");
    };

    for said in [building, taken] {
        let preview = app.create_environment(owner, s.project, "cart").await;
        let path = format!("/v1/environments/{preview}/deployments");
        app.post(&path, owner, git.clone()).await.assert(StatusCode::CREATED, "");
        let build = s.build().await.expect("a build");
        s.says(&build, "running", said.clone()).await;
        s.deploy(git["source"].clone()).await.assert(StatusCode::CREATED, "");
        assert_eq!(s.build().await.expect("it goes on")["id"], build["id"], "{said}");
        app.delete(&format!("/v1/environments/{preview}"), owner).await.assert(StatusCode::NO_CONTENT, "");
        let next = after(&build).await;
        // What the server still has to say about the one that is gone changes nothing.
        s.says(&build, "stopped", said).await;
        assert_eq!(s.build().await.expect("production's")["id"], next["id"]);
        s.says(&next, "stopped", failed.clone()).await;
        assert_eq!(s.build().await, None);
    }

    // The same when somebody cancels it.
    let staging = app.create_environment(owner, s.project, "staging").await;
    let r = app.post(&format!("/v1/environments/{staging}/deployments"), owner, git.clone()).await;
    r.assert(StatusCode::CREATED, "");
    let build = s.build().await.expect("a build");
    s.deploy(git["source"].clone()).await.assert(StatusCode::CREATED, "");
    let cancel = format!("/v1/deployments/{}/cancel", r.id_at("/id"));
    app.post_empty(&cancel, owner).await.assert(StatusCode::OK, "");
    let next = after(&build).await;
    s.says(&next, "stopped", failed).await;
    assert_eq!(s.build().await, None);

    // The same with a project.
    let (other, production) = app.create_project(owner, s.owner.workspace_id, "Other").await;
    let link = json!({ "provider": "git", "url": ADDRESS });
    app.put(&format!("/v1/projects/{other}/repository"), owner, link).await.assert(StatusCode::OK, "");
    let path = format!("/v1/environments/{production}/deployments");
    app.post(&path, owner, git.clone()).await.assert(StatusCode::CREATED, "");
    let build = s.build().await.expect("a build");
    s.deploy(git["source"].clone()).await.assert(StatusCode::CREATED, "");
    let sure = json!({ "confirm_name": "Other" });
    app.delete_json(&format!("/v1/projects/{other}"), owner, sure).await.assert(StatusCode::NO_CONTENT, "");
    let next = after(&build).await;

    // And when it went in a way that nobody thought of.
    let gone = "DELETE FROM deployments WHERE id = (SELECT deployment_id FROM builds WHERE instance_id = $1)";
    let id: Uuid = next["id"].as_str().unwrap().parse().unwrap();
    assert_eq!(sqlx::query(gone).bind(id).execute(&app.owner_db).await.unwrap().rows_affected(), 1);
    s.deploy(git["source"].clone()).await.assert(StatusCode::CREATED, "");
    assert_eq!(s.build().await.expect("it stands in the way")["id"], next["id"]);
    builds::end_strays(&app.state).await.unwrap();
    assert_ne!(s.build().await.expect("the last one")["id"], next["id"]);
}

/// A report takes its server's row first, and then those of what runs there. Whatever ends a build does the same: else
/// each waits for the other, and Postgres ends one of them.
#[tokio::test]
async fn a_build_ends_behind_a_report_of_its_server() {
    let s = &Server::start().await;
    let app = &s.app;
    s.linked(json!({ "provider": "git", "url": ADDRESS })).await;
    let r = s.deploy(json!({ "type": "git" })).await;
    r.assert(StatusCode::CREATED, "");
    let build: Uuid = s.build().await.expect("a build")["id"].as_str().unwrap().parse().unwrap();

    let mut report = app.db.begin().await.unwrap();
    let mine: i32 = sqlx::query_scalar("SELECT pg_backend_pid()").fetch_one(&mut *report).await.unwrap();
    sqlx::query("SET LOCAL lock_timeout = '500ms'").execute(&mut *report).await.unwrap();
    let writes = async |report: &mut sqlx::PgConnection, sql: &'static str, id: Uuid| {
        let written = sqlx::query(sql).bind(id).execute(report).await.unwrap_or_else(|e| panic!("{sql}: {e}"));
        assert_eq!(written.rows_affected(), 1, "{sql}");
    };
    writes(&mut report, "UPDATE nodes SET last_report_at = now() WHERE id = $1", s.node.node_id.unwrap()).await;
    let cancel = format!("/v1/deployments/{}/cancel", r.id_at("/id"));
    app.post_empty(&cancel, &s.owner.auth).await.assert(StatusCode::OK, "");
    let state = app.state.clone();
    let ends = tokio::spawn(async move { builds::run(&state).await });
    let behind = "SELECT count(*) FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))";
    for left in (0..500).rev() {
        if sqlx::query_scalar::<_, i64>(behind).bind(mine).fetch_one(&app.db).await.unwrap() > 0 {
            break;
        }
        assert!(left > 0, "nobody waits for the report");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    writes(&mut report, "UPDATE instances SET reported_at = now() WHERE id = $1", build).await;
    writes(&mut report, "UPDATE builds SET instance_state = 'stopped' WHERE instance_id = $1", build).await;
    report.commit().await.unwrap();
    ends.await.unwrap();
    assert_eq!(s.build().await, None);
}

/// A server that builds nothing says why, before anybody tries.
#[tokio::test]
async fn an_old_agent_and_a_small_server_build_nothing() {
    for (version, memory_mib, why, told) in [
        ("0.7.0-sim", 1974, "agent_too_old", "update the server first"),
        ("0.8.0-sim", 968, "too_small", "takes 2 GB of memory"),
    ] {
        let s = &Server::of(version, memory_mib).await;
        let meta = s.app.get("/v1/meta", &Auth::None).await;
        assert!(!meta.body["features"].as_array().unwrap().contains(&json!("git")), "{}", meta.text);
        assert_eq!(meta.body["cannot_build"], why);
        let r = s.put(json!({ "provider": "git", "url": ADDRESS })).await;
        r.assert(StatusCode::CONFLICT, "builds_unavailable");
        assert!(r.body["detail"].as_str().unwrap().contains(told), "{}", r.text);
    }
}

/// Every page of the console asks what is built here, so that is remembered for a moment. When a server is another
/// one, the next answer says so.
#[tokio::test]
async fn what_is_built_here_follows_the_server_at_once() {
    let s = &Server::with("0.8.0-sim", 968, &[("OXARIUM_EDITION", "cloud")]).await;
    let (app, node) = (&s.app, format!("/v1/admin/nodes/{}", s.node.node_id.unwrap()));
    let cannot = async || {
        let meta = app.get("/v1/meta", &Auth::None).await;
        let git = meta.body["features"].as_array().unwrap().contains(&json!("git"));
        assert_eq!(git, meta.body["cannot_build"].is_null(), "{}", meta.text);
        assert_eq!(app.state.fleet.offers.len(), 1, "it is remembered");
        meta.body["cannot_build"].clone()
    };
    assert_eq!(cannot().await, "too_small");

    // It is started again with more memory.
    let mut said = SimAgent::report_body(0, json!([]), json!([]));
    said["agent_version"] = json!(s.node.version);
    said["capacity"] = json!({ "cpu_millis": 4000, "memory_bytes": 4_i64 << 30, "disk_bytes": 100_i64 << 30 });
    s.node.call("POST", "/agent/v1/report", Some(&said)).await.assert(200, "");
    assert_eq!(cannot().await, Value::Null);

    // Somebody takes it out of service, which there is in the cloud only, and puts it back.
    for (action, why) in [("cordon", json!("no_server")), ("uncordon", Value::Null)] {
        app.post_empty(&format!("{node}/{action}"), &s.owner.auth).await.assert(StatusCode::OK, "");
        assert_eq!(cannot().await, why, "{action}");
    }
}

/// One server with 2 GB: a build gets a part of its memory, and never more than is free. It waits for that, and as
/// long as others are built before it.
#[tokio::test]
async fn a_build_takes_what_the_apps_leave() {
    let s = &Server::of("0.8.0-sim", 1974).await;
    let meta = s.app.get("/v1/meta", &Auth::None).await;
    assert!(meta.body["features"].as_array().unwrap().contains(&json!("git")), "{}", meta.text);
    assert!(meta.body["cannot_build"].is_null(), "{}", meta.text);
    s.linked(json!({ "provider": "git", "url": ADDRESS })).await;
    let ago = async |minutes: i32| {
        let sql = "UPDATE builds SET queued_at = now() - make_interval(mins => $1), \
                   finished_at = finished_at - interval '20 minutes'";
        sqlx::query(sql).bind(minutes).execute(&s.app.owner_db).await.unwrap();
    };
    let mib = |build: &Value| build["spec"]["resources"]["memory_bytes"].as_i64().unwrap() >> 20;

    s.has_free(1300).await;
    s.deploy(json!({ "type": "git" })).await.assert(StatusCode::CREATED, "");
    let build = s.build().await.expect("a build");
    let resources = json!({ "cpu_millis": 4000, "memory_bytes": 784 << 20, "disk_bytes": 16_i64 << 30, "pids": 2048 });
    assert_eq!(build["spec"]["resources"], resources);

    // A second one waits for the first, however long that takes.
    let staging = s.app.create_environment(&s.owner.auth, s.project, "staging").await;
    let path = format!("/v1/environments/{staging}/deployments");
    let r = s.app.post(&path, &s.owner.auth, json!({ "source": { "type": "git" } })).await;
    r.assert(StatusCode::CREATED, "");
    let second = r.id_at("/id");
    ago(30).await;
    s.has_free(639).await;
    assert_eq!(s.build().await.unwrap()["id"], build["id"]);
    let failed = json!({ "phase": "building", "services": [], "failure": "build_failed" });
    let full = json!({
        "phase": "building", "services": [], "failure": "build_failed",
        "failure_detail": "no space left: the workspace holds more than 17179869184 bytes",
    });
    s.says(&build, "stopped", full).await;
    assert_eq!(s.build().await, None, "too little is free");
    let detail = s.deployments(s.production).await[0]["status_detail"].clone();
    assert!(detail.as_str().unwrap().starts_with("the build had 16384 MiB of disk and needed more: "), "{detail}");
    assert_eq!(s.deployment(second).await["status"], "queued", "its ten minutes begin when the first is over");
    s.has_free(800).await;
    let build = s.build().await.expect("the second");
    assert_eq!(mib(&build), 672);

    // Nobody else is there, and ten minutes are over.
    s.has_free(400).await;
    s.says(&build, "stopped", failed).await;
    let third = s.deploy(json!({ "type": "git" })).await.id_at("/id");
    ago(9).await;
    // That nothing at all is left says something as well.
    for mib in [400, 0, 400] {
        s.has_free(mib).await;
        assert_eq!(s.build().await, None, "{mib} MiB");
    }
    assert_eq!(s.deployment(third).await["status"], "queued");
    ago(11).await;
    assert_eq!(s.build().await, None);
    let d = s.deployment(third).await;
    assert_eq!((&d["status"], &d["status_message"]), (&json!("failed"), &json!("insufficient_capacity")), "{d}");
    assert!(d["status_detail"].as_str().unwrap().contains("the server had 400 MiB"), "{d}");

    // Nor does one begin that would leave the databases without a disk to write on.
    s.has_free(1300).await;
    s.has_disk(7).await;
    let fourth = s.deploy(json!({ "type": "git" })).await.id_at("/id");
    ago(11).await;
    assert_eq!(s.build().await, None);
    let d = s.deployment(fourth).await;
    assert_eq!((&d["status"], &d["status_message"]), (&json!("failed"), &json!("insufficient_capacity")), "{d}");
    assert!(d["status_detail"].as_str().unwrap().contains("8192 MiB of free disk, and the server had 7168"), "{d}");
    s.has_disk(12).await;
    s.deploy(json!({ "type": "git" })).await.assert(StatusCode::CREATED, "");
    let build = s.build().await.expect("a build");
    assert_eq!(build["spec"]["resources"]["disk_bytes"], json!(6_i64 << 30));
}

/// One that needs more than its part of the server gets all that is free, once, and so do the next ones of its project.
#[tokio::test]
async fn a_build_that_runs_out_of_memory_begins_once_more() {
    let s = &Server::of("0.8.0-sim", 1974).await;
    s.linked(json!({ "provider": "git", "url": ADDRESS })).await;
    let mib = |build: &Value| build["spec"]["resources"]["memory_bytes"].as_i64().unwrap() >> 20;
    let ends = |why: &str| json!({ "phase": "building", "services": [], "failure": why, "failure_detail": "killed" });
    let short = ends("build_out_of_memory");
    let git = json!({ "type": "git" });
    let failed = async |id: Uuid, had: i64| {
        let d = s.deployment(id).await;
        assert_eq!((&d["status"], &d["status_message"]), (&json!("failed"), &json!("build_out_of_memory")), "{d}");
        let detail = d["status_detail"].as_str().unwrap();
        assert!(detail.starts_with(&format!("the build had {had} MiB of memory, all that was free, and")), "{detail}");
    };

    s.has_free(1300).await;
    let first = s.deploy(git.clone()).await.id_at("/id");
    let build = s.build().await.expect("a build");
    assert_eq!(mib(&build), 784);
    // How much is free without it nobody knows before its server has spoken again.
    s.has_free(520).await;
    s.says(&build, "stopped", short.clone()).await;
    assert_eq!(s.build().await, None);
    assert_eq!(s.deployment(first).await["status"], "building");
    s.has_free(1300).await;
    let again = s.build().await.expect("the same once more");
    assert_ne!(again["id"], build["id"]);
    assert_eq!(mib(&again), 1172);
    // There is no third time.
    s.says(&again, "stopped", short.clone()).await;
    assert_eq!(s.build().await, None);
    failed(first, 1172).await;

    // The next one has all of it from the beginning, and less where the apps have it.
    for (free, wanted) in [(1300, 1172), (800, 672)] {
        s.has_free(free).await;
        s.deploy(git.clone()).await.assert(StatusCode::CREATED, "");
        let build = s.build().await.expect("the next one");
        assert_eq!(mib(&build), wanted);
        s.says(&build, "stopped", ends("build_failed")).await;
        assert_eq!(s.build().await, None);
    }
    let last = s.deploy(git.clone()).await.id_at("/id");
    let build = s.build().await.expect("with as little");
    s.says(&build, "stopped", short.clone()).await;
    assert_eq!(s.build().await, None);
    failed(last, 672).await;

    // Another project gets its part, and hardly more is free: it is told so as soon as that is known.
    let forgets = "UPDATE builds SET short_of_bytes = NULL, finished_at = now() - interval '1 hour'";
    sqlx::query(forgets).execute(&s.app.owner_db).await.unwrap();
    s.has_free(1000).await;
    let other = s.deploy(git).await.id_at("/id");
    let build = s.build().await.expect("a build");
    assert_eq!(mib(&build), 784);
    s.says(&build, "stopped", short).await;
    assert_eq!(s.build().await, None);
    assert_eq!(s.deployment(other).await["status"], "building");
    let later = "UPDATE builds SET queued_at = now() - interval '31 seconds' WHERE finished_at IS NULL";
    sqlx::query(later).execute(&s.app.owner_db).await.unwrap();
    assert_eq!(s.build().await, None);
    failed(other, 784).await;
}

#[tokio::test]
async fn pushes_are_deployed() {
    let s = &Server::start().await;
    let (_, link, secret) = s.linked(json!({ "provider": "git", "url": ADDRESS })).await;
    let bearer = format!("Bearer {secret}");
    let latest = |environment: Uuid| async move { s.deployments(environment).await[0].clone() };

    // Without the secret nothing is looked up, and nothing is read.
    let push =
        json!({ "ref": "refs/heads/main", "after": SHA, "repository": { "default_branch": "main" } }).to_string();
    let signed = signature(&secret, &push);
    let wrong = signature("another", &push);
    s.tells(link, &[("x-gitlab-event", "Push Hook")], never_comes())
        .await
        .assert(StatusCode::UNAUTHORIZED, "unauthenticated");
    s.tells(link, &[("x-gitlab-token", "another")], never_comes())
        .await
        .assert(StatusCode::UNAUTHORIZED, "unauthenticated");
    for (event, proof, given) in [
        ("x-github-event", "x-hub-signature-256", format!("sha256={wrong}")),
        ("x-gitea-event", "x-gitea-signature", wrong),
    ] {
        s.tells(link, &[(event, "push"), (proof, &given)], push.clone())
            .await
            .assert(StatusCode::UNAUTHORIZED, "unauthenticated");
    }
    s.tells(Uuid::now_v7(), &[("x-gitlab-token", &secret)], never_comes())
        .await
        .assert(StatusCode::NOT_FOUND, "not_found");
    let large = vec![b' '; (1 << 20) + 1];
    assert_eq!(s.tells(link, &[("authorization", &bearer)], large).await.status, StatusCode::PAYLOAD_TOO_LARGE);
    s.tells(link, &[("authorization", &bearer)], "not JSON").await.assert(StatusCode::BAD_REQUEST, "");
    assert_eq!(s.deployed().await, 0);
    assert!(s.link().await["git"]["webhook"]["last_at"].is_null(), "nothing has come yet");
    let guide = s.guide().await;
    assert!(
        guide.contains(&format!("## Deploying\n\nThe project is built from `{ADDRESS}`, its default branch.")),
        "{guide}"
    );
    assert!(guide.contains("Its host does not tell the server of a push yet"), "{guide}");

    // A push to production's branch, which its host names.
    let r = s.pushed(link, &secret, "main", SHA).await;
    r.assert(StatusCode::ACCEPTED, "");
    let d = latest(s.production).await;
    assert_eq!((&r.body, &d["trigger"]), (&json!({ "deployment_id": d["id"] }), &json!("git_push")));
    let git = json!({
        "repository": "acme/shop", "sha": SHA, "branch": "main", "message": "Fix the cart", "author": "Alice",
        "pull_request": null,
    });
    assert_eq!((&d["git"], &d["created_by"]["type"]), (&git, &json!("system")), "{d}");
    let source = s.build().await.unwrap()["spec"]["source"].clone();
    let expected = json!({ "type": "git", "clone_url": ADDRESS, "branch": "main", "expected": SHA });
    assert_eq!(source, expected, "the code comes from the repository, not from the message");
    let webhook = s.link().await["git"]["webhook"].clone();
    assert!(webhook["last_at"].is_string() && webhook["last_result"] == "deployed", "{webhook}");
    assert!(s.guide().await.contains("A push to it is deployed by itself"), "the guide for agents knows of it");
    // The same again, by the same host or another one, is nothing new.
    s.pushed(link, &secret, "main", SHA).await.assert(StatusCode::NO_CONTENT, "");
    let gitea = [("x-gitea-event", "push"), ("x-gitea-signature", signed.as_str())];
    s.tells(link, &gitea, push.clone()).await.assert(StatusCode::NO_CONTENT, "");
    // Neither are other branches while there are no previews, tags, and whatever else a host tells.
    s.pushed(link, &secret, "cart", &commit(1)).await.assert(StatusCode::NO_CONTENT, "");
    let tag = json!({ "ref": "refs/tags/v1", "after": SHA }).to_string();
    let proof = format!("sha256={}", signature(&secret, &tag));
    let github = [("x-github-event", "push"), ("x-hub-signature-256", proof.as_str())];
    s.tells(link, &github, tag).await.assert(StatusCode::NO_CONTENT, "");
    let issue = [("x-gitlab-event", "Issue Hook"), ("x-gitlab-token", secret.as_str())];
    s.tells(link, &issue, "{}").await.assert(StatusCode::NO_CONTENT, "");
    assert_eq!(s.deployed().await, 1);

    // A script names nothing: production's newest commit.
    let r = s.tells(link, &[("authorization", &bearer)], Body::empty()).await;
    r.assert(StatusCode::ACCEPTED, "");
    let d = latest(s.production).await;
    assert_eq!((&r.body["deployment_id"], &d["git"]["sha"]), (&d["id"], &Value::Null), "{d}");

    // Every branch has a preview until it is gone.
    s.linked(json!({ "provider": "git", "url": ADDRESS, "production_branch": "main", "previews": "all_branches" }))
        .await;
    s.pushed(link, &secret, "feature/cart", &commit(2)).await.assert(StatusCode::ACCEPTED, "");
    s.pushed(link, &secret, "feature/cart", &commit(3)).await.assert(StatusCode::ACCEPTED, "");
    let previews = s.previews().await;
    assert_eq!((previews.len(), &previews[0]["name"]), (1, &json!("feature-cart")), "{previews:?}");
    let preview: Uuid = previews[0]["id"].as_str().unwrap().parse().unwrap();
    assert_eq!(latest(preview).await["git"]["sha"], commit(3));
    assert_eq!(s.deployments(preview).await.len(), 2);
    s.pushed(link, &secret, "feature/cart", &"0".repeat(40)).await.assert(StatusCode::NO_CONTENT, "");
    assert_eq!(s.previews().await, Vec::<Value>::new());
    // Production stays, also when its branch goes.
    let before = s.deployed().await;
    s.pushed(link, &secret, "main", &"0".repeat(40)).await.assert(StatusCode::NO_CONTENT, "");
    assert_eq!(s.deployed().await, before);
}

/// Whoever pushes faster than the server may deploy loses nothing: the newest commit has its turn a little later.
#[tokio::test]
async fn too_many_pushes_wait() {
    let s = &Server::start().await;
    let (_, link, secret) = s.linked(json!({ "provider": "git", "url": ADDRESS })).await;
    s.app.state.limits.git_push_link.check_n(&link, git::AT_ONCE).unwrap();
    for n in 1..4 {
        let r = s.pushed(link, &secret, "main", &commit(n)).await;
        r.assert(StatusCode::ACCEPTED, "");
        assert_eq!(r.body, json!({ "deployment_id": null }));
    }
    git::catch_up(&s.app.state).await.unwrap();
    assert_eq!(s.deployed().await, 0, "it is not its turn yet");
    let mut deployed = 0;
    for _ in 0..60 {
        tokio::time::sleep(Duration::from_millis(500)).await;
        git::catch_up(&s.app.state).await.unwrap();
        deployed = s.deployed().await;
        if deployed > 0 {
            break;
        }
    }
    assert_eq!(deployed, 1);
    let source = s.build().await.unwrap()["spec"]["source"].clone();
    assert_eq!(
        source,
        json!({ "type": "git", "clone_url": ADDRESS }),
        "the newest commit of the repository's own branch"
    );
    git::catch_up(&s.app.state).await.unwrap();
    assert_eq!(s.deployed().await, 1);
}
