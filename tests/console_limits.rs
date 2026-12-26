//! The SQL console from the outside: what it takes of the server's memory while a statement runs, whatever its database
//! says meanwhile (errors, notices, long rows), and what it answers to a statement that writes when its answer is cut.
//!
//! The memory is that of the process, not our own counts: the test runs again in a process of its own ([`alone`]), with
//! the server's allocator set as its unit has it. The stand-ins for the database router and for the agents are in that
//! process too; they keep nothing of what they pass on.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)]

mod common;

use std::process::Command;
use std::time::Duration;

use axum::body::HttpBody;
use common::agent::{Conn, connector, csr_pem, new_key};
use common::router::{FakeRouter, pg_database};
use common::{TestApp, User};
use http::{Method, StatusCode};
use oxarium_backend::db::controller;
use oxarium_backend::fleet::scheduler;
use oxarium_backend::http::answers::BYTES_MAX;
use oxarium_backend::http::extract::PeerAddr;
use serde_json::{Value, json};
use sqlx::{Connection, PgConnection};
use tokio::sync::Mutex;
use tower::ServiceExt;
use uuid::Uuid;

/// The server's allocator (`main.rs`): what it keeps for itself counts too.
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// Set in the process that a measured test has for itself.
const ALONE: &str = "OXARIUM_TEST_ALONE";
/// One test at a time: a measured one has the machine for itself, and no other's database is swept away as left over.
static TURN: Mutex<()> = Mutex::const_new(());

/// What two statements may take at the same time beside the rows that are counted, whatever their database says, and
/// what they may keep of it while they go on.
const AT_ONCE_KIB: u64 = 8 << 10;
const KEPT_KIB: u64 = 3 << 10;
/// The same where an answer was begun: its first piece stays, and with it a page of the allocator, which is 4 MiB long.
/// The row, as it was sent and as a value, takes more than that for each of the two.
const KEPT_BEGUN_KIB: u64 = 6 << 10;

/// Whether this is the process that `test` has for itself. If not, it runs there to its end.
fn alone(test: &str) -> bool {
    if std::env::var_os(ALONE).is_some() {
        return true;
    }
    let ended = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture"])
        .env(ALONE, "yes")
        .env("MIMALLOC_PURGE_DELAY", "0")
        .status()
        .unwrap();
    assert!(ended.success(), "{test} has failed in its own process, see above");
    false
}

/// A number of this process's status.
fn kib(name: &str) -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|line| line.starts_with(name)).unwrap();
    line.split_whitespace().nth(1).unwrap().parse().unwrap()
}

/// What a statement was answered: a long text only by its length.
struct Said {
    status: StatusCode,
    length: u64,
    body: Value,
    again: bool,
}

/// A database with its SQL console, behind a stand-in for the database router.
struct Console {
    app: TestApp,
    owner: User,
    router: FakeRouter,
    id: Uuid,
    db_ref: String,
}

impl Console {
    async fn start() -> Self {
        let router = FakeRouter::bind().await;
        let port = router.port.to_string();
        let app = TestApp::spawn_with(|env| {
            common::cloud(env);
            for (name, value) in [
                ("POSTGRES_IMAGE", "registry.example/oxarium-postgres:18.1-1"),
                ("ROUTER_IMAGE", "registry.example/oxarium-router:0.3.0"),
                ("ROUTER_CONTROL_PORT", port.as_str()),
                ("BACKUP_S3_ENDPOINT", "http://127.0.0.1:9"),
                ("BACKUP_S3_BUCKET", "backups"),
                ("BACKUP_S3_ACCESS_KEY_ID", "test-access-key"),
                ("BACKUP_S3_SECRET_ACCESS_KEY", "test-secret-key-0123456789"),
            ] {
                env.insert(name.to_owned(), value.to_owned());
            }
        })
        .await;
        let owner = app.setup_owner().await;
        let fleet = app.start_fleet().await;

        // A server runs the router, whose control listener is the stand-in's; another runs the database.
        oxarium_backend::db::ensure_router_workload(&app.state).await.unwrap();
        let token = app.join_token(&owner.auth, "edge").await.body["token"].as_str().unwrap().to_owned();
        let mut edge = app.agent(&fleet);
        let mut body = edge.join_body(&token, "edge-1");
        body["advertise_address"] = json!("127.0.0.1");
        edge.join_with(&body).await.assert(201, "");
        edge.report(0, json!([]), json!([])).await.assert(200, "");
        let node = app.ready_node(&fleet, &owner.auth, "db-free", "db-1").await;
        while scheduler::run_pass(&app.state, true).await.unwrap().skipped {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let desired = edge.desired(0, 0).await.body;
        let instances = desired["instances"].as_array().unwrap();
        let instance = instances.iter().find(|i| i["spec"]["identity"] == "db-router").unwrap();
        edge.report_running(&desired).await.assert(200, "");
        let key = new_key();
        let path = format!("/agent/v1/instances/{}/certificate", instance["id"].as_str().unwrap());
        let certificate = edge.call("POST", &path, Some(&json!({ "csr_pem": csr_pem(&key) }))).await;
        certificate.assert(200, "");
        let certificate = certificate.body["certificate_pem"].as_str().unwrap().to_owned();
        router.start(&certificate, &key, &fleet.ca);

        // The database: its agent has made it and says so, and the router learns of it.
        controller::run_pass(&app.state).await.unwrap();
        let (_, environment) = app.create_project(&owner.auth, owner.workspace_id, "shop").await;
        let made = app.post_empty(&format!("/v1/environments/{environment}/database"), &owner.auth).await;
        made.assert(StatusCode::CREATED, "");
        controller::run_pass(&app.state).await.unwrap();
        let desired = node.desired(0, 0).await.body;
        let instance = &desired["instances"][0];
        router.provision(&instance["spec"]).await;
        let report = json!([{
            "id": instance["id"], "generation": instance["generation"], "state": "running", "restarts": 0,
            "healthy": true, "started_at": "2026-01-01T00:00:00Z", "address": "127.0.0.1",
            "postgres": { "size_bytes": 8_000_000, "connections": 1 },
        }]);
        node.report(desired["generation"].as_i64().unwrap(), report, json!([])).await.assert(200, "");
        controller::run_pass(&app.state).await.unwrap();
        let mut agent = Conn::open(fleet.addr, &connector(&fleet.ca, Some((&certificate, &key)))).await.unwrap();
        let routes = agent.send("GET", "/agent/v1/router/routes?since=0&wait=0", None).await.unwrap();
        routes.assert(200, "");
        router.set_routes(routes.body);
        let (id, db_ref) = (made.id_at("/id"), made.body["ref"].as_str().unwrap().to_owned());
        Self { app, owner, router, id, db_ref }
    }

    async fn ask(&self, query: Value) -> Said {
        let path = format!("/v1/databases/{}/query", self.id);
        let mut request = common::build(Method::POST, &path, &self.owner.auth, Some(query));
        request.extensions_mut().insert(PeerAddr(self.app.peer));
        let answer = self.app.router.clone().oneshot(request).await.unwrap();
        let (status, again) = (answer.status(), answer.headers().contains_key("retry-after"));
        let body = answer.into_body();
        let length = body.size_hint().exact().unwrap();
        let body = if length <= 8 << 20 {
            serde_json::from_slice(&axum::body::to_bytes(body, 8 << 20).await.unwrap()).unwrap()
        } else {
            Value::Null
        };
        Said { status, length, body, again }
    }

    async fn read(&self, sql: &str) -> Said {
        self.ask(json!({ "sql": sql })).await
    }

    /// Runs a statement twice at the same time, as often as one database lets it: the answers, and how much more memory
    /// the process had meanwhile than before, at the most.
    async fn twice(&self, sql: &str) -> ([Said; 2], u64) {
        // The highest number begins again.
        std::fs::write("/proc/self/clear_refs", "5").unwrap();
        let before = kib("VmRSS:");
        let (one, other) = tokio::join!(self.read(sql), self.read(sql));
        ([one, other], kib("VmHWM:").saturating_sub(before))
    }

    /// The least that the process has while two statements sleep in the database, over `before`.
    async fn kept(&self, before: u64) -> u64 {
        let mut admin = PgConnection::connect(&self.router.pg.admin_url).await.unwrap();
        let sleeping = "SELECT count(*) FROM pg_stat_activity WHERE datname = $1 AND wait_event = 'PgSleep'";
        let mut least = u64::MAX;
        for _ in 0..3_000 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            let database = pg_database(&self.db_ref);
            let now: i64 = sqlx::query_scalar(sleeping).bind(database).fetch_one(&mut admin).await.unwrap();
            match now {
                2 => least = least.min(kib("RssAnon:").saturating_sub(before)),
                _ if least < u64::MAX => return least,
                _ => {}
            }
        }
        panic!("the statements did not sleep, or did not end");
    }
}

/// An error, a notice and a row as long as a database may send them, of two statements at once.
#[tokio::test]
async fn a_database_may_say_much() {
    let _turn = TURN.lock().await;
    if !alone("a_database_may_say_much") {
        return;
    }
    let c = Console::start().await;
    let mut wrong = Vec::new();
    let mut check = |right: bool, said: String| {
        println!("{said}");
        if !right {
            wrong.push(said);
        }
    };
    // What the first of its kind leaves for good is there before.
    for sql in ["SELECT 1", "SELECT repeat('x', 10)::int", "DO $$ BEGIN RAISE NOTICE 'x'; END $$"] {
        c.twice(sql).await;
    }

    // Postgres repeats the value in the error, and JSON writes six bytes for each of these.
    let (answers, most) = c.twice(r"SELECT repeat(E'\x01', 16000000)::int").await;
    let length = answers[0].length;
    let right = most <= AT_ONCE_KIB && length < 512 << 10;
    check(right, format!("an error that repeats 16 MB: {most} KiB at the most, {length} bytes answered"));
    for said in answers {
        assert_eq!(said.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(said.body.is_null() || said.body["sqlstate"] == "22P02", "{}", said.body);
    }

    // Nobody reads a notice.
    let before = kib("RssAnon:");
    let notice = "DO $$ BEGIN RAISE NOTICE '%', repeat('x', 16000000); PERFORM pg_sleep(2); END $$";
    let ((answers, most), kept) = tokio::join!(c.twice(notice), c.kept(before));
    let right = most <= AT_ONCE_KIB && kept <= KEPT_KIB;
    check(right, format!("a notice of 16 MB: {most} KiB at the most, {kept} KiB while the statement goes on"));
    assert!(answers.iter().all(|said| said.status == StatusCode::OK && said.body["command_tag"] == "DO"));

    // The first row is as long as one may be, and too long for the answer. Those after it push it out of Postgres.
    let before = kib("RssAnon:");
    let row = r"SELECT CASE WHEN g = 1 THEN repeat(E'\x01', 4000000) WHEN g < 30 THEN repeat('x', 1000)
                ELSE pg_sleep(2)::text END FROM generate_series(1, 30) g";
    let ((answers, _), kept) = tokio::join!(c.twice(row), c.kept(before));
    check(
        kept <= KEPT_BEGUN_KIB,
        format!("a row of 4 MB that is not answered: {kept} KiB while the statement goes on"),
    );
    assert!(answers.iter().all(|said| said.status == StatusCode::OK && said.body["truncated"] == true));

    // Where the others leave no room for a row it is not read.
    let others = c.app.state.answers.begin(Some(Uuid::now_v7()));
    assert!(others.grow(BYTES_MAX));
    let (answers, most) = c.twice("SELECT repeat('x', 4000000)").await;
    check(most <= AT_ONCE_KIB / 2, format!("a row of 4 MB without room for it: {most} KiB at the most"));
    for said in answers {
        assert_eq!((said.status, said.again), (StatusCode::SERVICE_UNAVAILABLE, true), "{}", said.body);
    }
    assert_eq!(c.app.state.answers.held(), BYTES_MAX);
    drop(others);
    assert_eq!(c.app.state.answers.held(), 0);
    c.router.drop_database(&c.db_ref).await;
    assert!(wrong.is_empty(), "too much: {wrong:#?}");
}

/// A statement that writes has run when its answer is made: however that is cut, it says what was written, and nobody is
/// asked to send the statement again.
#[tokio::test]
async fn a_statement_that_writes_says_what_it_wrote() {
    let _turn = TURN.lock().await;
    let c = Console::start().await;
    let write = |sql: String, max_rows: u32| c.ask(json!({ "sql": sql, "read_only": false, "max_rows": max_rows }));
    let made = write("CREATE TABLE notes (kind text, n int, text text)".to_owned(), 1).await;
    assert_eq!(made.status, StatusCode::OK, "{}", made.body);
    let mut said = Vec::new();
    for (kind, rows, max_rows, room) in [
        ("whole", 40, 500, true),
        ("cut at 500 rows", 5000, 500, true),
        ("cut at 4 MiB", 5000, 5000, true),
        ("short, without room", 1, 500, false),
        ("without room", 5000, 5000, false),
    ] {
        let others = c.app.state.answers.begin(Some(Uuid::now_v7()));
        assert!(room || others.grow(BYTES_MAX));
        let insert = format!(
            "INSERT INTO notes SELECT '{kind}', g, repeat('x', 2000) FROM generate_series(1, {rows}) g RETURNING n, text"
        );
        let r = write(insert, max_rows).await;
        let answered = r.body["rows"].as_array().map_or(0, Vec::len);
        assert!(answered <= max_rows as usize, "{kind}: {answered} rows");
        drop(others);
        let count = c.read(&format!("SELECT count(*)::int FROM notes WHERE kind = '{kind}'")).await;
        let [tag, row_count, truncated] = ["command_tag", "row_count", "truncated"].map(|name| r.body[name].clone());
        said.push((kind, r.status.as_u16(), tag, row_count, truncated, count.body["rows"][0][0].clone()));
    }
    let right = |kind, rows: u32, cut: bool| {
        (kind, 200_u16, json!(format!("INSERT 0 {rows}")), json!(rows), json!(cut), json!(rows))
    };
    let right = [
        right("whole", 40, false),
        right("cut at 500 rows", 5000, true),
        right("cut at 4 MiB", 5000, true),
        right("short, without room", 1, false),
        right("without room", 5000, true),
    ];
    assert!(said == right, "status, tag, row_count, truncated, and the rows that are there:\n{said:#?}");

    // One that only reads may be sent again, and is asked to be. Its answer takes nothing of the others' room.
    let others = c.app.state.answers.begin(Some(Uuid::now_v7()));
    assert!(others.grow(BYTES_MAX));
    let r = c.read("SELECT repeat('x', 100000)").await;
    assert_eq!((r.status, r.again), (StatusCode::SERVICE_UNAVAILABLE, true), "{}", r.body);
    assert_eq!(c.app.state.answers.held(), BYTES_MAX);
    c.router.drop_database(&c.db_ref).await;
}
