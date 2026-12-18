//! Analytics v2 shards (insights.md "Shards"): registration, placement,
//! routing by the shard map, re-routing when a shard says `wrong_shard` or
//! `sealed`, the health poll, and (by hand, with real `oxa-analytics`
//! binaries and a bucket) moving an environment under load with no lost event.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use common::TestApp;
use oxarium_backend::analytics::event::WireEvent;
use oxarium_backend::analytics::forward::{self, ShardAddr};
use oxarium_backend::analytics::shards::Shard;
use oxarium_backend::analytics::{self, Chunk};
use serde_json::{Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

/// A fake shard: stores each batch id once, and refuses environments it
/// was told are elsewhere or sealed, as `oxa-analytics` does.
#[derive(Default)]
struct Fake {
    name: String,
    stored: Vec<Value>,
    ids: HashSet<String>,
    released: HashSet<Uuid>,
    sealed: HashSet<Uuid>,
    /// Environments it holds files of (listed for the control plane).
    holding: HashSet<Uuid>,
    /// Uploads started by the control plane.
    started: bool,
    /// `unseal` and `release` calls, in order.
    calls: Vec<String>,
}

fn refusal(wrong: Vec<Uuid>, sealed: Vec<Uuid>) -> axum::response::Response {
    let body = json!({ "wrong_shard": wrong, "sealed": sealed });
    if wrong.is_empty() {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            [("retry-after", "1")],
            axum::Json(json!({ "code": "sealed", "environments": body })),
        )
            .into_response()
    } else {
        (StatusCode::CONFLICT, axum::Json(json!({ "code": "wrong_shard", "environments": body }))).into_response()
    }
}

fn serve(path: &Path, fake: Arc<Mutex<Fake>>) -> tokio::task::JoinHandle<()> {
    let _ = std::fs::remove_file(path);
    let listener = tokio::net::UnixListener::bind(path).unwrap();
    let f1 = fake.clone();
    let ingest = move |headers: HeaderMap, body: Bytes| {
        let fake = f1.clone();
        async move {
            let id = headers.get("x-batch-id").unwrap().to_str().unwrap().to_owned();
            let lines: Vec<Value> = body
                .split(|b| *b == b'\n')
                .filter(|l| !l.is_empty())
                .map(|l| serde_json::from_slice(l).unwrap())
                .collect();
            let mut f = fake.lock().unwrap();
            if f.ids.contains(&id) {
                return StatusCode::ACCEPTED.into_response();
            }
            let envs: HashSet<Uuid> =
                lines.iter().map(|l| l["environment_id"].as_str().unwrap().parse().unwrap()).collect();
            let wrong: Vec<Uuid> = envs.iter().filter(|e| f.released.contains(e)).copied().collect();
            let sealed: Vec<Uuid> = envs.iter().filter(|e| f.sealed.contains(e)).copied().collect();
            if !wrong.is_empty() || !sealed.is_empty() {
                return refusal(wrong, sealed);
            }
            f.ids.insert(id);
            f.stored.extend(lines);
            StatusCode::ACCEPTED.into_response()
        }
    };
    let f2 = fake.clone();
    let overview = move |body: Bytes| {
        let fake = f2.clone();
        async move {
            let q: Value = serde_json::from_slice(&body).unwrap();
            let env: Uuid = q["environment_id"].as_str().unwrap().parse().unwrap();
            let f = fake.lock().unwrap();
            if f.released.contains(&env) {
                return refusal(vec![env], vec![]);
            }
            axum::Json(json!({ "shard": f.name })).into_response()
        }
    };
    let f3 = fake.clone();
    let health = move || {
        let fake = f3.clone();
        async move {
            let held = !fake.lock().unwrap().started;
            axum::Json(json!({ "version": "test", "disk_bytes": 0, "events_per_s": 0.0, "bucket": { "held": held } }))
        }
    };
    let f4 = fake.clone();
    let environments = move || {
        let fake = f4.clone();
        async move {
            let f = fake.lock().unwrap();
            let list: Vec<Value> = f
                .holding
                .iter()
                .map(|id| json!({ "id": id, "state": if f.released.contains(id) { "released" } else { "open" } }))
                .collect();
            axum::Json(json!({ "environments": list }))
        }
    };
    let f5 = fake.clone();
    let start = move || {
        let fake = f5.clone();
        async move {
            fake.lock().unwrap().started = true;
            axum::Json(json!({ "held": false }))
        }
    };
    let f6 = fake.clone();
    let own = move |axum::extract::Path((env, what)): axum::extract::Path<(Uuid, String)>| {
        let fake = f6.clone();
        async move {
            let mut f = fake.lock().unwrap();
            match what.as_str() {
                "release" => {
                    f.released.insert(env);
                }
                "unseal" => {
                    f.sealed.remove(&env);
                }
                _ => return StatusCode::NOT_FOUND.into_response(),
            }
            f.calls.push(format!("{what} {env}"));
            axum::Json(json!({ "environment_id": env })).into_response()
        }
    };
    let router = axum::Router::new()
        .route("/internal/v1/ingest", axum::routing::post(ingest))
        .route("/internal/v1/query/overview", axum::routing::post(overview))
        .route("/internal/v1/health", axum::routing::get(health))
        .route("/internal/v1/environments", axum::routing::get(environments))
        .route("/internal/v1/uploads/start", axum::routing::post(start))
        .route("/internal/v1/environments/{env}/{what}", axum::routing::post(own));
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    })
}

async fn chunk(app: &TestApp, environment: Uuid, events: &[Value]) -> Chunk {
    let target = analytics::target_of_environment(&app.state, environment).await.unwrap().expect("analytics is on");
    let mut chunk = Chunk::with_capacity(events.len());
    let index = chunk.add_target(target);
    let now = OffsetDateTime::now_utc();
    for event in events {
        let text = event.to_string();
        let wire: WireEvent<'_> = serde_json::from_str(&text).unwrap();
        assert!(chunk.push(index, &wire, now), "{event}");
    }
    chunk
}

fn pages(from: usize, n: usize) -> Vec<Value> {
    (from..from + n).map(|i| json!({ "path": format!("/e/{i}"), "visitor": format!("{:016x}", i + 1) })).collect()
}

async fn wait_for(what: &str, secs: u64, mut done: impl FnMut() -> bool) {
    let until = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < until {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

fn stored(f: &Arc<Mutex<Fake>>) -> usize {
    f.lock().unwrap().stored.len()
}

#[tokio::test]
async fn environments_are_placed_routed_and_rerouted() {
    let dir: PathBuf = std::env::temp_dir().join(format!("oxa-shards-{}", Uuid::now_v7().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let (sock_a, sock_b) = (dir.join("a.sock"), dir.join("b.sock"));
    let app = TestApp::spawn_with(|env| {
        common::cloud(env);
        env.insert("APPS_DOMAIN".to_owned(), "apps.example.test".to_owned());
        env.insert("HTTP_ROUTER_IMAGE".to_owned(), "registry.example/oxarium-http-router:0.4.0".to_owned());
        env.insert("ANALYTICS_V2".to_owned(), "on".to_owned());
        env.insert("ANALYTICS_V2_SHARD".to_owned(), format!("unix:{}", sock_a.display()));
    })
    .await;
    let owner = app.setup_owner().await;
    let (project, environment) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
    let r =
        app.patch(&format!("/v1/projects/{project}/analytics/settings"), &owner.auth, json!({ "enabled": true })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let a = Arc::new(Mutex::new(Fake { name: "local".into(), ..Fake::default() }));
    let b = Arc::new(Mutex::new(Fake { name: "b".into(), ..Fake::default() }));
    let servers = [serve(&sock_a, a.clone()), serve(&sock_b, b.clone())];

    // Registering: a socket needs no token; TCP gets a one-time token, kept sealed.
    let shards = "/v1/admin/analytics/shards";
    let body = |name: &str, url: String| json!({ "name": name, "url": url, "capacity_bytes": 1_000_000_000, "capacity_events_s": 100 });
    let r = app.post(shards, &owner.auth, body("b", format!("unix:{}", sock_b.display()))).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    assert_eq!(r.body["token"], Value::Null);
    let r = app.post(shards, &owner.auth, body("c", "http://127.0.0.1:9".into())).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let token = r.body["token"].as_str().unwrap().to_owned();
    assert_eq!(token.len(), 64);
    let c = r.id_at("/shard/id");
    let sealed: Vec<u8> = sqlx::query_scalar("SELECT token_sealed FROM analytics_shards WHERE id = $1")
        .bind(c)
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    assert!(!sealed.windows(token.len()).any(|w| w == token.as_bytes()), "the token is sealed");
    assert_eq!(app.delete(&format!("{shards}/{c}"), &owner.auth).await.status, StatusCode::NO_CONTENT);
    let mut bad_pin = body("e", "https://10.0.0.5:8700".into());
    bad_pin["tls_sha256"] = json!("not-a-pin");
    let mut pin_on_socket = body("f", "unix:/f.sock".into());
    pin_on_socket["tls_sha256"] = json!("ab".repeat(32));
    for (bad, field) in [
        (body("Bad Name", "unix:/x".into()), "name"),
        (body("d", "http://10.0.0.5:8700".into()), "url"),
        (bad_pin, "tls_sha256"),
        (pin_on_socket, "tls_sha256"),
        // Nothing answers there: its certificate cannot be read.
        (body("g", "https://127.0.0.1:9".into()), "url"),
    ] {
        let r = app.post(shards, &owner.auth, bad).await;
        assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{field}: {}", r.text);
    }
    let r = app.post(shards, &owner.auth, body("b", "unix:/elsewhere.sock".into())).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text);
    let member = app.add_member(&owner.auth, owner.workspace_id, "dev@example.com", "admin").await;
    assert_eq!(app.get(shards, &member.auth).await.status, StatusCode::NOT_FOUND, "operators only");

    // Placement: the first events place the environment on a shard.
    let worker = analytics::spawn_worker(&app.state);
    app.state.analytics.push(chunk(&app, environment, &pages(0, 3)).await);
    wait_for("the first events", 10, || stored(&a) + stored(&b) == 3).await;
    let placement = format!("/v1/admin/analytics/environments/{environment}");
    let r = app.get(&placement, &owner.auth).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let list = app.get(shards, &owner.auth).await;
    let named = |id: Uuid| list.body["data"].as_array().unwrap().iter().find(|s| s["id"] == json!(id)).unwrap().clone();
    let src_id = r.id_at("/shard_id");
    let (src, dst) = if named(src_id)["name"] == "local" { (a.clone(), b.clone()) } else { (b.clone(), a.clone()) };
    assert_eq!(stored(&src), 3);
    assert_eq!(named(src_id)["environments"], 1);
    let dst_id = list.body["data"].as_array().unwrap().iter().find(|s| s["id"] != json!(src_id)).unwrap()["id"]
        .as_str()
        .unwrap()
        .parse::<Uuid>()
        .unwrap();

    // A flip this replica has not seen: the source says wrong_shard, the
    // forwarder asks the database and sends the same events to the other.
    let flip = |to: Uuid| {
        sqlx::query("UPDATE analytics_placements SET shard_id = $2, version = version + 1, updated_at = now() WHERE environment_id = $1")
            .bind(environment)
            .bind(to)
            .execute(&app.owner_db)
    };
    flip(dst_id).await.unwrap();
    src.lock().unwrap().released.insert(environment);
    app.state.analytics.push(chunk(&app, environment, &pages(3, 2)).await);
    wait_for("re-routed events", 10, || stored(&dst) == 2).await;
    assert_eq!(stored(&src), 3, "nothing stored on the old shard");
    let forward = app.state.analytics.forward.get().unwrap().clone();
    assert!(forward.stats.rerouted.load(Ordering::Relaxed) >= 2);

    // A query on a stale map: the shard says wrong_shard; asked once more.
    let r = app.post(&format!("/v1/environments/{environment}/analytics/v2/overview"), &owner.auth, json!({})).await;
    assert_eq!(
        (r.status, r.body["shard"].as_str()),
        (StatusCode::OK, Some(dst.lock().unwrap().name.as_str())),
        "{}",
        r.text
    );
    flip(src_id).await.unwrap();
    src.lock().unwrap().released.remove(&environment);
    dst.lock().unwrap().released.insert(environment);
    let r = app.post(&format!("/v1/environments/{environment}/analytics/v2/overview"), &owner.auth, json!({})).await;
    assert_eq!(
        (r.status, r.body["shard"].as_str()),
        (StatusCode::OK, Some(src.lock().unwrap().name.as_str())),
        "{}",
        r.text
    );

    // Sealed: the events wait (503, Retry-After) and arrive once unsealed.
    src.lock().unwrap().sealed.insert(environment);
    app.state.analytics.push(chunk(&app, environment, &pages(5, 2)).await);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(stored(&src), 3, "sealed: nothing stored");
    assert_eq!(forward.buffered(), 2, "sealed: nothing lost");
    src.lock().unwrap().sealed.remove(&environment);
    wait_for("unsealed events", 10, || stored(&src) == 5).await;
    let mut paths: Vec<String> = [&src, &dst]
        .iter()
        .flat_map(|f| {
            f.lock().unwrap().stored.iter().map(|e| e["path"].as_str().unwrap().to_owned()).collect::<Vec<_>>()
        })
        .collect();
    paths.sort();
    paths.dedup();
    assert_eq!(paths.len(), 7, "each event stored once");

    // Refusals.
    assert_eq!(app.delete(&format!("{shards}/{src_id}"), &owner.auth).await.status, StatusCode::CONFLICT);
    let r = app.post(&format!("{placement}/move"), &owner.auth, json!({ "shard_id": src_id })).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "already there: {}", r.text);
    let r = app.post(&format!("{placement}/move"), &owner.auth, json!({ "shard_id": Uuid::now_v7() })).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text);
    let r = app.post_empty(&format!("{shards}/{dst_id}/rebuild"), &owner.auth).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "only a down shard is rebuilt: {}", r.text);

    // Health: answers are recorded. Each shard is reconciled: what it holds
    // but does not own is released (not what it owns or is moving to), then
    // its held uploads start.
    let stray = Uuid::now_v7();
    src.lock().unwrap().holding.extend([environment, stray]);
    // A move cut off 20 minutes ago (its replica stopped) is aborted.
    sqlx::query(
        "UPDATE analytics_placements SET state = 'moving', target_shard_id = $2, phase = 'sealing', \
           updated_at = now() - interval '20 minutes' WHERE environment_id = $1",
    )
    .bind(environment)
    .bind(dst_id)
    .execute(&app.owner_db)
    .await
    .unwrap();
    dst.lock().unwrap().holding.insert(environment);
    dst.lock().unwrap().released.remove(&environment);
    oxarium_backend::service::analytics_shards::poll_health(&app.state).await;
    {
        let s = src.lock().unwrap();
        assert!(s.started && s.released.contains(&stray), "stray released, uploads started");
        assert!(!s.released.contains(&environment), "its own environment stays");
        assert_eq!(s.calls, [format!("release {stray}"), format!("unseal {environment}")]);
    }
    assert!(dst.lock().unwrap().started);
    assert_eq!(
        dst.lock().unwrap().calls,
        [format!("release {environment}")],
        "kept while it was the move's target; released after the abort"
    );
    let r = app.get(&placement, &owner.auth).await;
    assert_eq!(
        (r.body["state"].as_str(), r.body["target_shard_id"].clone(), r.id_at("/shard_id")),
        (Some("active"), Value::Null, src_id),
        "{}",
        r.text
    );

    // A shard unseen for 3 minutes is down, once noticed.
    let seen: i64 = sqlx::query_scalar("SELECT count(*) FROM analytics_shards WHERE last_seen_at IS NOT NULL")
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(seen, 2);
    // `dst` stops answering.
    let dst_is_b = Arc::ptr_eq(&dst, &b);
    servers[usize::from(dst_is_b)].abort();
    let _ = std::fs::remove_file(if dst_is_b { &sock_b } else { &sock_a });
    sqlx::query("UPDATE analytics_shards SET last_seen_at = now() - interval '10 minutes' WHERE id = $1")
        .bind(dst_id)
        .execute(&app.owner_db)
        .await
        .unwrap();
    for _ in 0..2 {
        oxarium_backend::service::analytics_shards::poll_health(&app.state).await;
    }
    let state: String = sqlx::query_scalar("SELECT state FROM analytics_shards WHERE id = $1")
        .bind(dst_id)
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(state, "down");
    let notices: i64 = sqlx::query_scalar("SELECT count(*) FROM operator_notices WHERE kind = 'analytics_shard_down'")
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(notices, 1);
    let audit: Vec<String> =
        sqlx::query_scalar("SELECT action FROM audit_events WHERE action LIKE 'analytics.shard_%' ORDER BY id")
            .fetch_all(&app.owner_db)
            .await
            .unwrap();
    assert_eq!(audit, ["analytics.shard_registered", "analytics.shard_registered", "analytics.shard_removed"]);

    analytics::shutdown(&app.state, worker).await;
    for s in servers {
        s.abort();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// ------------------------------------------------------------ real shards

/// A child process killed when dropped.
struct Child(std::process::Child);

impl Drop for Child {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// `oxa-analytics` for shard `name` (TLS unless `plain`), with its settings.
fn shard_command(
    bin: &str,
    dir: &Path,
    name: &str,
    port: u16,
    token_file: &Path,
    prefix: &str,
    plain: bool,
) -> std::process::Command {
    let data = dir.join(name);
    std::fs::create_dir_all(&data).unwrap();
    let mut cmd = std::process::Command::new(bin);
    cmd.env_clear()
        .env("OXA_ANALYTICS_TLS", if plain { "off" } else { "on" })
        .env("OXA_ANALYTICS_LISTEN", format!("tcp:127.0.0.1:{port}"))
        .env("OXA_ANALYTICS_TOKEN_FILE", token_file)
        .env("OXA_ANALYTICS_DATA_DIR", &data)
        .env("OXA_ANALYTICS_SHARD", name)
        .env("OXA_ANALYTICS_FLUSH_SECS", "1")
        .env("OXA_ANALYTICS_S3_PREFIX", prefix);
    for (key, value) in
        std::env::vars().filter(|(k, _)| k.starts_with("OXA_ANALYTICS_S3_") && k != "OXA_ANALYTICS_S3_PREFIX")
    {
        cmd.env(key, value);
    }
    cmd
}

fn start_shard(mut cmd: std::process::Command, dir: &Path, name: &str) -> Child {
    let log = std::fs::File::create(dir.join(format!("{name}.log"))).unwrap();
    Child(cmd.stdout(log.try_clone().unwrap()).stderr(log).spawn().unwrap())
}

/// The shard as the backend reaches it: plain HTTP on loopback, or TLS with `pin`.
fn shard(name: &str, port: u16, token: &str, pin: Option<&str>) -> Shard {
    let authority = format!("127.0.0.1:{port}");
    Shard {
        id: Uuid::nil(),
        name: name.into(),
        addr: if pin.is_some() { ShardAddr::Https(authority) } else { ShardAddr::Http(authority) },
        token: Some(token.into()),
        tls: pin.map(|p| oxarium_backend::analytics::pin::client(p).unwrap()),
        state: "active".into(),
    }
}

async fn ask(s: &Shard, path: &str, body: Option<Value>) -> Value {
    let body = body.map(|b| Bytes::from(serde_json::to_vec(&b).unwrap()));
    let a = forward::call(s, path, "application/json", None, body, Duration::from_secs(30)).await.unwrap();
    assert!(a.status.is_success(), "{path}: {} {}", a.status, String::from_utf8_lossy(&a.body));
    serde_json::from_slice(&a.body).unwrap()
}

async fn ready(s: &Shard) {
    for _ in 0..100 {
        if forward::call(s, "/internal/v1/health", "", None, None, Duration::from_secs(1))
            .await
            .is_ok_and(|a| a.status == StatusCode::OK)
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("shard {} did not start", s.name);
}

/// Two real `oxa-analytics` shards and a bucket: an environment receiving
/// ~2 000 events a second moves from one to the other; every event is
/// stored once. Needs `OXA_ANALYTICS_BIN` and `OXA_ANALYTICS_S3_*` (a test
/// prefix is added; its objects are deleted at the end).
#[tokio::test]
#[ignore = "needs OXA_ANALYTICS_BIN and a bucket (OXA_ANALYTICS_S3_*); run by hand"]
async fn an_environment_moves_between_real_shards_under_load_with_no_lost_event() {
    let bin = std::env::var("OXA_ANALYTICS_BIN").expect("OXA_ANALYTICS_BIN");
    let base = std::env::var("OXA_TEST_S3_PREFIX").unwrap_or_else(|_| "dev/test/".into());
    assert!(base.ends_with('/') && base.len() > 1);
    let prefix = format!("{base}shard-move-{}/", Uuid::now_v7().simple());
    let dir: PathBuf = std::env::temp_dir().join(format!("oxa-move-{}", Uuid::now_v7().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let (port_a, port_b) = (free_port(), free_port());
    let token_a = data_encoding::HEXLOWER.encode(Uuid::now_v7().as_bytes()) + &Uuid::now_v7().simple().to_string();
    std::fs::write(dir.join("a.token"), &token_a).unwrap();

    let app = TestApp::spawn_with(|env| {
        common::cloud(env);
        env.insert("APPS_DOMAIN".to_owned(), "apps.example.test".to_owned());
        env.insert("HTTP_ROUTER_IMAGE".to_owned(), "registry.example/oxarium-http-router:0.4.0".to_owned());
        env.insert("ANALYTICS_V2".to_owned(), "on".to_owned());
        env.insert("ANALYTICS_V2_SHARD".to_owned(), format!("http://127.0.0.1:{port_a}"));
        env.insert("ANALYTICS_V2_TOKEN_FILE".to_owned(), dir.join("a.token").display().to_string());
    })
    .await;
    // `a`: the configured shard, plain HTTP on loopback.
    let shard_a = start_shard(shard_command(&bin, &dir, "a", port_a, &dir.join("a.token"), &prefix, true), &dir, "a");
    let a = shard("a", port_a, &token_a, None);
    ready(&a).await;
    let owner = app.setup_owner().await;
    let (project, environment) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
    let r =
        app.patch(&format!("/v1/projects/{project}/analytics/settings"), &owner.auth, json!({ "enabled": true })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let worker = analytics::spawn_worker(&app.state);

    // The environment lands on the only shard.
    app.state.analytics.push(chunk(&app, environment, &pages(0, 1)).await);
    let placement = format!("/v1/admin/analytics/environments/{environment}");
    let until = Instant::now() + Duration::from_secs(20);
    while app.get(&placement, &owner.auth).await.status != StatusCode::OK {
        assert!(Instant::now() < until, "never placed");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // The second shard, on TLS as between machines: its certificate's
    // fingerprint first (no token yet), then registered with that pin, then
    // started with its token.
    let b_cmd = || shard_command(&bin, &dir, "b", port_b, &dir.join("b.token"), &prefix, false);
    let printed = b_cmd().arg("fingerprint").output().unwrap();
    assert!(printed.status.success(), "{}", String::from_utf8_lossy(&printed.stderr));
    let pin = String::from_utf8(printed.stdout).unwrap().trim().to_owned();
    assert!(analytics::pin::is_pin(&pin), "{pin}");
    let r = app
        .post(
            "/v1/admin/analytics/shards",
            &owner.auth,
            json!({ "name": "b", "url": format!("https://127.0.0.1:{port_b}"), "tls_sha256": pin,
                    "capacity_bytes": 1_000_000_000, "capacity_events_s": 10_000 }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let b_id = r.id_at("/shard/id");
    let token_b = r.body["token"].as_str().unwrap().to_owned();
    std::fs::write(dir.join("b.token"), &token_b).unwrap();
    let shard_b = start_shard(b_cmd(), &dir, "b");
    let b = shard("b", port_b, &token_b, Some(&pin));
    ready(&b).await;
    // A wrong pin is refused before anything is sent; repin reads the same certificate.
    let wrong = shard("b", port_b, &token_b, Some(&"0".repeat(64)));
    let refused = forward::call(&wrong, "/internal/v1/health", "", None, None, Duration::from_secs(5)).await;
    match refused {
        Err(e) => assert!(e.contains("pinned"), "a wrong pin is refused: {e}"),
        Ok(a) => panic!("a wrong pin answered {}", a.status),
    }
    let r = app.post(&format!("/v1/admin/analytics/shards/{b_id}/repin"), &owner.auth, json!({})).await;
    assert_eq!((r.status, r.body["tls_sha256"].as_str()), (StatusCode::OK, Some(pin.as_str())), "{}", r.text);

    // Load: 20 events every 10 ms, each with its own path.
    let sent = Arc::new(AtomicUsize::new(1));
    let stop = Arc::new(AtomicBool::new(false));
    let load = {
        let (sent, stop, state) = (sent.clone(), stop.clone(), app.state.clone());
        let target = analytics::target_of_environment(&app.state, environment).await.unwrap().unwrap();
        tokio::spawn(async move {
            while !stop.load(Ordering::Relaxed) {
                let from = sent.load(Ordering::Relaxed);
                let mut chunk = Chunk::with_capacity(20);
                let index = chunk.add_target(target.clone());
                let now = OffsetDateTime::now_utc();
                for event in pages(from, 20) {
                    let text = event.to_string();
                    let wire: WireEvent<'_> = serde_json::from_str(&text).unwrap();
                    assert!(chunk.push(index, &wire, now));
                }
                state.analytics.push(chunk);
                sent.fetch_add(20, Ordering::Relaxed);
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
    };
    tokio::time::sleep(Duration::from_secs(3)).await;

    // The move, under load.
    let started = Instant::now();
    let r = app.post(&format!("{placement}/move"), &owner.auth, json!({ "shard_id": b_id })).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text);
    loop {
        let p = app.get(&placement, &owner.auth).await;
        if p.body["shard_id"] == json!(b_id) && p.body["state"] == "active" {
            break;
        }
        assert!(p.body["state"] == "moving", "the move failed: {}", p.text);
        assert!(started.elapsed() < Duration::from_secs(180), "the move took too long: {}", p.text);
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let took = started.elapsed();
    tokio::time::sleep(Duration::from_secs(3)).await;
    stop.store(true, Ordering::Relaxed);
    load.await.unwrap();
    let total = sent.load(Ordering::Relaxed);
    app.state.analytics.flushed().await;
    let forward = app.state.analytics.forward.get().unwrap().clone();
    let until = Instant::now() + Duration::from_secs(60);
    while forward.buffered() > 0 {
        assert!(Instant::now() < until, "{} events never forwarded", forward.buffered());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    ask(&b, "/internal/v1/flush", Some(json!({}))).await;

    // Every event once, all on the new shard.
    let r = app
        .post(
            &format!("/v1/environments/{environment}/analytics/v2/sql"),
            &owner.auth,
            json!({ "sql": "SELECT count(*)::BIGINT AS n, count(DISTINCT path)::BIGINT AS d FROM events" }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let row = &r.body["rows"][0];
    let health_a = ask(&a, "/internal/v1/health", None).await;
    let health_b = ask(&b, "/internal/v1/health", None).await;
    eprintln!(
        "moved under load: {total} events sent, stored {row}, move took {took:?}, re-routed {}, dropped {}, retries {}; \
         a: {health_a}; b: {health_b}",
        forward.stats.rerouted.load(Ordering::Relaxed),
        forward.stats.dropped.load(Ordering::Relaxed),
        forward.stats.retries.load(Ordering::Relaxed)
    );
    assert_eq!(row, &json!([total, total]), "every event stored exactly once");
    assert_eq!(health_a["environments"]["released"], 1);
    assert_eq!(health_b["bucket"]["last_error"], Value::Null);
    assert_eq!(forward.stats.dropped.load(Ordering::Relaxed), 0);

    analytics::shutdown(&app.state, worker).await;
    // The shards stop first (they upload until then); then the objects of
    // this test, and of any earlier run cut short, go.
    drop((shard_a, shard_b));
    let storage = oxarium_backend::config::BackupStorage {
        endpoint: std::env::var("OXA_ANALYTICS_S3_ENDPOINT").unwrap(),
        region: std::env::var("OXA_ANALYTICS_S3_REGION").unwrap_or_else(|_| "auto".into()),
        bucket: std::env::var("OXA_ANALYTICS_S3_BUCKET").unwrap(),
        access_key_id: std::env::var("OXA_ANALYTICS_S3_ACCESS_KEY_ID").unwrap(),
        secret_access_key: std::env::var("OXA_ANALYTICS_S3_SECRET_ACCESS_KEY").unwrap(),
        force_path_style: std::env::var("OXA_ANALYTICS_S3_PATH_STYLE").is_ok_and(|v| v == "true" || v == "1"),
        prefix: base.clone(),
    };
    let s3 = oxarium_backend::db::s3::S3Client::new(&storage, oxarium_backend::fleet::tls::provider()).unwrap();
    let deleted = s3.delete_prefix("shard-move-").await.unwrap();
    eprintln!("deleted {deleted} test objects under {base}shard-move-");
    let _ = std::fs::remove_dir_all(&dir);
}
