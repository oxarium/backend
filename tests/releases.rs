//! A newer release of Oxarium (src/releases.rs): how a console hears of it, and how far an operator's
//! word to install it goes.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use common::web::{Answer, FakeWeb};
use common::{Auth, TestApp};
use http::StatusCode;
use oxarium_backend::releases;
use serde_json::{Value, json};
use uuid::Uuid;

const RELEASE: &str = "/v1/instance/release";
const UPGRADE: &str = "/v1/instance/release/upgrade";

/// A server's `/run`, and the unit that takes the console's word.
struct Server(PathBuf);

impl Server {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("oxarium-release-{}", Uuid::now_v7().simple()));
        std::fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    fn unit(&self) -> PathBuf {
        self.0.join("oxarium-upgrade.path")
    }

    fn request(&self) -> PathBuf {
        self.0.join("upgrade")
    }

    fn state(&self) -> PathBuf {
        self.0.join("state")
    }

    /// Its console, which runs 0.1.1 and asks `web` for releases.
    async fn console(&self, web: &FakeWeb) -> TestApp {
        let text = |path: &Path| path.display().to_string();
        let vars = [
            ("OUTBOUND_ALLOW_HOSTS", web.host.clone()),
            ("RELEASES_URL", web.url("/oxarium/releases")),
            ("OXARIUM_RELEASE", "0.1.1".to_owned()),
            ("RUNTIME_DIRECTORY", text(&self.0)),
            ("UPGRADE_UNIT", text(&self.unit())),
            ("UPGRADE_STATE", text(&self.state())),
        ];
        TestApp::spawn_with(move |env| env.extend(vars.map(|(name, value)| (name.to_owned(), value)))).await
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `latest` answers with this status and leads there.
fn answers(web: &FakeWeb, status: u16, to: Option<String>) {
    web.on(move |_| match &to {
        Some(to) => Answer::empty(status).header("location", to.clone()),
        None => Answer::empty(status),
    });
}

/// The next day a console asks, and the newest release is this one.
async fn newest_is(app: &TestApp, web: &FakeWeb, version: &str) {
    answers(web, 302, Some(web.url(&format!("/oxarium/releases/tag/v{version}"))));
    next_day(app).await;
}

async fn next_day(app: &TestApp) {
    sqlx::query("UPDATE platform_installation SET release_ask_at = now()").execute(&app.owner_db).await.unwrap();
    releases::ask(&app.state).await.unwrap();
}

/// So many hours until a console asks again.
async fn hours_left(app: &TestApp) -> f64 {
    sqlx::query_scalar("SELECT extract(epoch FROM release_ask_at - now())::float8 / 3600 FROM platform_installation")
        .fetch_one(&app.owner_db)
        .await
        .unwrap()
}

async fn view(app: &TestApp, auth: &Auth) -> Value {
    let r = app.get(RELEASE, auth).await;
    r.assert(StatusCode::OK, "");
    r.body
}

#[tokio::test]
async fn a_console_hears_of_a_newer_release() {
    let (web, server) = (FakeWeb::start().await, Server::new());
    let app = server.console(&web).await;
    let owner = app.setup_owner().await;
    let nothing = json!({
        "version": "0.1.1", "newest": null, "checked_at": null, "can_upgrade": false, "upgrade": null,
    });
    assert_eq!(view(&app, &owner.auth).await, nothing);

    // What leads to no full release of ours is no answer, and in an hour it is asked again.
    let releases = web.url("/oxarium/releases");
    let to = |rest: &str| Some(format!("{releases}{rest}"));
    for (status, to) in [
        (404, None),
        (302, None),
        (200, to("/tag/v0.1.2")),
        (302, to("")),
        (302, to("/tag/v0.1.2-rc.1")),
        (302, to("/tag/v0.1.2/../v0.1.0")),
        (302, Some("https://example.com/releases/tag/v0.1.2".to_owned())),
    ] {
        answers(&web, status, to.clone());
        next_day(&app).await;
        assert_eq!(view(&app, &owner.auth).await, nothing, "{status} {to:?}");
        assert!((0.9..=1.0).contains(&hours_left(&app).await), "{status} {to:?}");
    }

    web.clear();
    releases::ask(&app.state).await.unwrap();
    assert!(web.requests().is_empty(), "the hour is not over");

    newest_is(&app, &web, "0.1.2").await;
    let requests = web.requests();
    let [asked] = &requests[..] else { panic!("one question, not {}", requests.len()) };
    assert_eq!(
        (asked.method.as_str(), asked.path.as_str(), asked.query.as_str()),
        ("HEAD", "/oxarium/releases/latest", "")
    );
    assert_eq!(asked.header("user-agent"), Some("oxarium-control-plane"));
    let id: Uuid = sqlx::query_scalar("SELECT id FROM platform_installation").fetch_one(&app.owner_db).await.unwrap();
    let said = format!("{asked:?}");
    assert!(!said.contains("0.1.1") && !said.contains(&id.to_string()), "it names nothing about the server: {said}");
    assert!((23.9..=25.0).contains(&hours_left(&app).await));

    let mut heard = view(&app, &owner.auth).await;
    assert!(heard["checked_at"].take().is_string());
    let mut newer = nothing.clone();
    newer["newest"] = json!({ "version": "0.1.2", "notes_url": format!("{releases}/tag/v0.1.2") });
    assert_eq!(heard, newer);

    // The one that runs is no news, and neither is an older one.
    for version in ["0.1.1", "0.1.0"] {
        newest_is(&app, &web, version).await;
        let mut heard = view(&app, &owner.auth).await;
        assert!(heard["checked_at"].take().is_string());
        assert_eq!(heard, nothing, "{version}");
    }

    let admin = app.add_member(&owner.auth, owner.workspace_id, "admin@example.com", "admin").await;
    app.get(RELEASE, &admin.auth).await.assert(StatusCode::NOT_FOUND, "not_found");
    app.get(RELEASE, &Auth::None).await.assert(StatusCode::UNAUTHORIZED, "unauthenticated");
}

#[tokio::test]
async fn the_console_only_asks_for_an_upgrade() {
    let (web, server) = (FakeWeb::start().await, Server::new());
    let app = server.console(&web).await;
    let owner = app.setup_owner().await;
    let (request, state) = (server.request(), server.state());
    let ask = async |version: &str| app.post(UPGRADE, &owner.auth, json!({ "version": version })).await;
    newest_is(&app, &web, "0.1.2").await;

    ask("0.1.2").await.assert(StatusCode::NOT_IMPLEMENTED, "not_supported");
    std::fs::write(server.unit(), "").unwrap();
    assert_eq!(view(&app, &owner.auth).await["can_upgrade"], true);

    // To the newest release, and to nothing else.
    for (version, code) in [
        ("0.1.1", "not_newest"),
        ("0.1.0", "not_newest"),
        ("0.1.3", "not_newest"),
        ("0.1.2-rc.1", "invalid"),
        ("0.1.2\n0.1.3", "invalid"),
        ("--help", "invalid"),
        ("", "invalid"),
    ] {
        let r = ask(version).await;
        r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
        assert_eq!(r.body["errors"][0]["code"], code, "{version:?}: {}", r.text);
    }
    let admin = app.add_member(&owner.auth, owner.workspace_id, "admin@example.com", "admin").await;
    let body = json!({ "version": "0.1.2" });
    app.post(UPGRADE, &admin.auth, body.clone()).await.assert(StatusCode::NOT_FOUND, "not_found");
    let (_, token) = app.create_token(&owner.auth, owner.workspace_id, &["projects:read"], None).await;
    app.post(UPGRADE, &token, body).await.assert(StatusCode::NOT_FOUND, "not_found");
    assert!(!request.exists(), "root was asked for nothing");

    let r = ask("0.1.2").await;
    r.assert(StatusCode::ACCEPTED, "");
    assert_eq!((&r.body["upgrade"]["version"], &r.body["upgrade"]["state"]), (&json!("0.1.2"), &json!("running")));
    assert_eq!(std::fs::read_to_string(&request).unwrap(), "0.1.2\n");
    let known: Value =
        sqlx::query_scalar("SELECT metadata FROM audit_events WHERE action = 'platform.upgrade_requested'")
            .fetch_one(&app.db)
            .await
            .unwrap();
    assert_eq!(known, json!({ "version": "0.1.2", "from": "0.1.1" }));
    ask("0.1.2").await.assert(StatusCode::CONFLICT, "conflict");

    // Nobody takes it: after a minute that is said, and it can be asked for again.
    let file = std::fs::File::options().write(true).open(&request).unwrap();
    file.set_modified(SystemTime::now() - Duration::from_secs(120)).unwrap();
    let late = view(&app, &owner.auth).await["upgrade"].clone();
    assert_eq!(late["state"], "failed", "{late}");
    ask("0.1.2").await.assert(StatusCode::ACCEPTED, "");

    // Root takes it, and says how it goes.
    std::fs::remove_file(&request).unwrap();
    let says = |lines: &str| std::fs::write(&state, format!("version=0.1.2\nstarted_at=2026-12-27T04:10:00Z\n{lines}"));
    let mut upgrade = json!({
        "version": "0.1.2", "state": "running", "started_at": "2026-12-27T04:10:00Z", "error": null,
    });
    says("state=running\n").unwrap();
    assert_eq!(view(&app, &owner.auth).await["upgrade"], upgrade);
    ask("0.1.2").await.assert(StatusCode::CONFLICT, "conflict");
    says("state=failed\nerror=upgrade to 0.1.2 failed;\t0.1.1 runs again\n").unwrap();
    upgrade["state"] = json!("failed");
    upgrade["error"] = json!("upgrade to 0.1.2 failed;0.1.1 runs again");
    assert_eq!(view(&app, &owner.auth).await["upgrade"], upgrade);
    ask("0.1.2").await.assert(StatusCode::ACCEPTED, "");

    // What is said of a release that is not newer than this one is over.
    std::fs::remove_file(&request).unwrap();
    std::fs::write(&state, "version=0.1.1\nstate=failed\nerror=no\n").unwrap();
    assert_eq!(view(&app, &owner.auth).await["upgrade"], Value::Null);
}
