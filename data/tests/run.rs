//! A request with its retries against a real Postgres (`OXA_DATA_TEST_PG`, as `common`): a broken
//! connection (a read once more, a write not), statements that went bad, the deadline's cancel, the
//! schema cache loaded through the pool, and what is prepared on a connection.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stderr)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use oxa_data::budget::{BYTES, Budget, Room};
use oxa_data::cache::ANSWER_MAX;
use oxa_data::conn::{Conn, ConnError};
use oxa_data::pipeline::Settings;
use oxa_data::pool::{Dial, Pool};
use oxa_data::run::{Cancel, Failure, Ran, Request, run};
use oxa_data::wire::{data_row, frontend};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::time::Instant;

const APP: &str = "oxa-run-test";

/// One test at a time: they share the schemas `run_test` and `_platform`.
static ALONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Direct {
    addr: String,
    user: &'static str,
    dials: AtomicUsize,
}

impl Direct {
    fn new(addr: &str, user: &'static str) -> Self {
        Self { addr: addr.to_owned(), user, dials: AtomicUsize::new(0) }
    }
}

impl Dial for Direct {
    type Stream = TcpStream;

    async fn dial(&self) -> Result<Conn<TcpStream>, ConnError> {
        self.dials.fetch_add(1, Ordering::Relaxed);
        let stream = TcpStream::connect(&self.addr).await?;
        Conn::start(stream, &[("user", self.user), ("database", "postgres"), ("application_name", APP)]).await
    }
}

/// A `CancelRequest` straight to Postgres (the service sends it through the router).
struct DirectCancel {
    addr: String,
    sent: AtomicUsize,
}

impl Cancel for DirectCancel {
    async fn cancel(&self, key: Bytes, _origin: Option<std::net::SocketAddr>) {
        self.sent.fetch_add(1, Ordering::Relaxed);
        let buf = frontend::cancel_request(&key).unwrap();
        let mut s = TcpStream::connect(&self.addr).await.unwrap();
        s.write_all(&buf).await.unwrap();
        s.flush().await.unwrap();
    }
}

/// A cancel that comes too late, as for a commit that has begun: nothing ends by it.
struct TooLate;

impl Cancel for TooLate {
    async fn cancel(&self, _key: Bytes, _origin: Option<std::net::SocketAddr>) {}
}

fn settings(read_only: bool) -> Settings<'static> {
    Settings {
        role: "none",
        claims: "{}",
        sub: "",
        method: if read_only { "GET" } else { "POST" },
        path: "/t",
        headers: "{}",
        cookies: "{}",
        statement_timeout_ms: 10_000,
        search_path: "run_test",
        work_mem: "4MB",
        read_only,
    }
}

fn request(sql: &'static str, write: bool, within: Duration) -> Request<'static> {
    let deadline = Instant::now() + within;
    Request { settings: settings(!write), sql, types: &[], params: &[], write, queue: deadline, deadline, rows: None }
}

fn columns(ran: &oxa_data::run::Ran) -> usize {
    data_row(&ran.outcome.rows[0]).unwrap().len()
}

/// The first value of the first row, as text.
fn first(ran: &Ran) -> String {
    let value = data_row(&ran.outcome.rows[0]).unwrap().swap_remove(0).unwrap();
    String::from_utf8(value.to_vec()).unwrap()
}

#[tokio::test]
async fn a_request_is_tried_again_only_where_that_is_safe() {
    let Some(addr) = common::pg() else { return };
    let _alone = ALONE.lock().await;
    let stream = TcpStream::connect(&addr).await.unwrap();
    let mut admin = Conn::start(stream, &[("user", "postgres"), ("database", "postgres")]).await.unwrap();
    let setup = "DROP SCHEMA IF EXISTS run_test CASCADE; CREATE SCHEMA run_test; \
        CREATE TABLE run_test.t (a int); INSERT INTO run_test.t VALUES (1); \
        CREATE FUNCTION run_test.dealloc() RETURNS int LANGUAGE plpgsql AS $$BEGIN EXECUTE 'DEALLOCATE ALL'; RETURN 1; END$$; \
        CREATE SEQUENCE run_test.runs; CREATE FUNCTION run_test.gone() RETURNS int LANGUAGE plpgsql \
          AS $$BEGIN PERFORM nextval('run_test.runs'); RAISE invalid_sql_statement_name; END$$";
    assert!(admin.simple(setup).await.unwrap().is_none(), "setup");
    common::platform(&mut admin).await;
    let pool = Pool::new(Direct::new(&addr, "postgres"), 2);
    let cancel = DirectCancel { addr: addr.clone(), sent: AtomicUsize::new(0) };
    let dials = || pool_dials(&pool);
    let second = Duration::from_secs(5);

    // A plain read; the new connection's version comes with it.
    let ran = run(&pool, &cancel, &request("SELECT * FROM t", false, second)).await.unwrap();
    assert_eq!(ran.version.as_deref(), Some(&b"e:1"[..]));
    assert_eq!(columns(&ran), 1);

    // DDL in between: 0A000, statements dropped, sent once more on the same connection.
    assert!(admin.simple("ALTER TABLE run_test.t ADD COLUMN b int").await.unwrap().is_none());
    let ran = run(&pool, &cancel, &request("SELECT * FROM t", false, second)).await.unwrap();
    assert!(ran.outcome.answered.is_ok(), "{:?}", ran.outcome.answered);
    assert_eq!(columns(&ran), 2);
    assert_eq!(dials(), 1, "the same connection");

    // A function's DEALLOCATE ALL takes what clears the session too: it is answered, and the next request has
    // another connection.
    let ran = run(&pool, &cancel, &request("SELECT dealloc()", false, second)).await.unwrap();
    assert!(ran.outcome.answered.is_ok(), "{:?}", ran.outcome.answered);
    assert!(!ran.outcome.clean);
    let ran = run(&pool, &cancel, &request("SELECT * FROM t", false, second)).await.unwrap();
    assert!(ran.outcome.answered.is_ok(), "after DEALLOCATE ALL: {:?}", ran.outcome.answered);
    assert_eq!(dials(), 2);

    // The same code out of a function is that function's error: it ran once, and the connection stays.
    let ran = run(&pool, &cancel, &request("SELECT gone()", true, second)).await.unwrap();
    assert_eq!(ran.outcome.answered.unwrap_err().code, "26000");
    let runs = admin.query_value("SELECT last_value FROM run_test.runs").await.unwrap().unwrap().unwrap();
    assert_eq!((&runs[..], dials()), (&b"1"[..], 2));

    // The connection breaks after the request was sent: a read goes once more, then gives up.
    let kill = "SELECT pg_terminate_backend(pg_backend_pid())";
    let before = dials();
    let lost = run(&pool, &cancel, &request(kill, false, second)).await;
    assert!(matches!(lost, Err(Failure::Lost(_))), "{lost:?}");
    assert_eq!(dials() - before, 1, "a read is sent twice: on the pooled connection, then on a new one");
    // A write is not sent again: it may have committed.
    let before = dials();
    let lost = run(&pool, &cancel, &request(kill, true, second)).await;
    assert!(matches!(lost, Err(Failure::Lost(_))), "{lost:?}");
    assert_eq!(dials() - before, 1, "a write is sent once");

    // The deadline: cancelled from outside although the statement timeout is longer.
    let started = Instant::now();
    let late = run(&pool, &cancel, &request("SELECT pg_sleep(5)", false, Duration::from_millis(300))).await;
    assert!(matches!(late, Err(Failure::Deadline)), "{late:?}");
    let took = started.elapsed();
    assert!(took < Duration::from_millis(1500), "{took:?}");
    assert_eq!(cancel.sent.load(Ordering::Relaxed), 1);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let busy = admin
        .query_value(&format!(
            "SELECT count(*) FROM pg_stat_activity WHERE application_name = '{APP}' AND query LIKE '%pg_sleep%' AND state = 'active'"
        ))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(&busy[..], b"0", "the query ended and its connection is not handed on");
    eprintln!("deadline: {took:?} from start to the answer");

    // The same with a write: it is cancelled, so nothing of it stays.
    let within = Duration::from_millis(300);
    let late = run(&pool, &cancel, &request("INSERT INTO t SELECT 2 FROM pg_sleep(5)", true, within)).await;
    assert!(matches!(late, Err(Failure::Deadline)), "{late:?}");
    // What the cancel does not reach any more is done, and its answer says so.
    let done = run(&pool, &TooLate, &request("INSERT INTO t SELECT 3 FROM pg_sleep(0.6)", true, within)).await;
    let done = done.expect("an answer").outcome;
    assert_eq!((done.answered.is_ok(), done.tag.as_deref()), (true, Some("INSERT 0 1")));
    assert!(!done.clean, "its connection is not handed on");
    // Without an answer a write may be done later; a read is late and no more.
    let lost = run(&pool, &TooLate, &request("INSERT INTO t SELECT 4 FROM pg_sleep(1.6)", true, within)).await;
    assert!(matches!(lost, Err(Failure::Lost(_))), "{lost:?}");
    let late = run(&pool, &TooLate, &request("SELECT pg_sleep(1.6)", false, within)).await;
    assert!(matches!(late, Err(Failure::Deadline)), "{late:?}");
    let rows = admin.query_value("SELECT string_agg(a::text, ' ' ORDER BY a) FROM run_test.t").await;
    assert_eq!(&rows.unwrap().unwrap().unwrap()[..], b"1 3 4");

    // The schema cache through the same pool: the version first, the roles' own timeouts.
    let roles = "DO $$BEGIN CREATE ROLE run_owner NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END$$; \
        ALTER SCHEMA run_test OWNER TO run_owner; GRANT USAGE ON SCHEMA run_test TO anon, service_role; \
        GRANT SELECT ON run_test.t TO anon, service_role; \
        CREATE TABLE run_test.open_t (id int8 PRIMARY KEY); ALTER TABLE run_test.open_t ENABLE ROW LEVEL SECURITY; \
        GRANT SELECT ON run_test.open_t TO anon; \
        ALTER ROLE anon SET statement_timeout = '5s'";
    assert!(admin.simple(roles).await.unwrap().is_none(), "roles");
    let schemas = ["run_test".to_owned(), "auth".to_owned()];
    let budget = Budget::new(BYTES);
    let project = budget.project();
    let room = Room { budget: &budget, project: &project, wait: second, by: Instant::now() + second, max: ANSWER_MAX };
    let cache = oxa_data::cache::load(&pool, &cancel, &schemas, room).await.unwrap();
    assert_eq!(budget.free(), BYTES, "what the catalogue answered is let go");
    assert_eq!(cache.version.as_deref(), Some(&b"e:1"[..]));
    assert!(cache.anon.find("run_test", "open_t").is_some());
    assert!(cache.anon.find("run_test", "t").is_none(), "no RLS: closed to anon");
    assert!(cache.service_role.find("run_test", "t").is_some());
    assert!(cache.authenticated.find("run_test", "open_t").is_none(), "no grant, no USAGE");
    assert_eq!(cache.timeouts.anon, Some(5000));
    assert_eq!(cache.timeouts.authenticated, None);

    // Roles that may reach the same share one schema.
    let alike = "GRANT USAGE ON SCHEMA run_test TO authenticated; REVOKE SELECT ON run_test.t FROM anon, service_role; \
        GRANT SELECT ON run_test.open_t TO authenticated, service_role";
    assert!(admin.simple(alike).await.unwrap().is_none(), "grants");
    let room = Room { by: Instant::now() + second, ..room };
    let cache = oxa_data::cache::load(&pool, &cancel, &schemas, room).await.unwrap();
    assert!(cache.service_role.find("run_test", "open_t").is_some());
    assert!(Arc::ptr_eq(&cache.anon, &cache.authenticated) && Arc::ptr_eq(&cache.anon, &cache.service_role));

    admin.simple("ALTER ROLE anon RESET statement_timeout").await.unwrap();
    admin.simple("DROP SCHEMA run_test CASCADE; DROP SCHEMA _platform CASCADE").await.unwrap();
    admin.close().await.unwrap();
}

/// Two people with a note each, for a login that may become the API's roles and no more, as on a server.
const PEOPLE: &str = "DROP SCHEMA IF EXISTS run_test CASCADE; CREATE SCHEMA run_test; \
    DO $$BEGIN CREATE ROLE run_login LOGIN NOINHERIT; EXCEPTION WHEN duplicate_object THEN NULL; END$$; \
    DO $$BEGIN CREATE ROLE run_app NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END$$; \
    GRANT anon, authenticated TO run_login; GRANT USAGE ON SCHEMA _platform TO run_login; \
    CREATE TABLE run_test.notes (owner text, body text); \
    INSERT INTO run_test.notes VALUES ('ann', 'of ann'), ('bob', 'of bob'); \
    ALTER TABLE run_test.notes ENABLE ROW LEVEL SECURITY; \
    CREATE POLICY own ON run_test.notes USING (owner = current_setting('request.jwt.claim.sub', true)); \
    GRANT USAGE ON SCHEMA run_test TO anon, authenticated; GRANT SELECT ON run_test.notes TO anon, authenticated";

/// What a person reads: who they are, and their notes.
const NOTES: &str = "SELECT current_user || ' reads ' || string_agg(body, ', ') FROM notes";
const BOB: &str = "authenticated reads of bob";

/// A request of `sub` under `role` that may write; the first value of its answer.
async fn ask(pool: &Pool<Direct>, role: &str, sub: &str, sql: &str, param: Option<&str>) -> String {
    ask_to(pool, true, role, sub, sql, param).await
}

/// The same of one that may write, or only reads.
async fn ask_to(pool: &Pool<Direct>, write: bool, role: &str, sub: &str, sql: &str, param: Option<&str>) -> String {
    let params: Vec<Option<&[u8]>> = param.iter().map(|p| Some(p.as_bytes())).collect();
    let types: &[u32] = if param.is_some() { &[25] } else { &[] };
    let settings = Settings { role, sub, ..settings(!write) };
    let deadline = Instant::now() + Duration::from_secs(5);
    let request = Request { settings, sql, types, params: &params, write, queue: deadline, deadline, rows: None };
    let ran = run(pool, &TooLate, &request).await.unwrap();
    assert!(ran.outcome.answered.is_ok(), "{sql}: {:?}", ran.outcome.answered);
    first(&ran)
}

#[tokio::test]
async fn nobody_chooses_what_the_next_caller_runs() {
    let Some(addr) = common::pg() else { return };
    let _alone = ALONE.lock().await;
    let mut admin = common::admin(&addr).await;
    common::platform(&mut admin).await;
    common::run_sql(&mut admin, PEOPLE).await;
    // Functions that run a text of the visitor's, as the visitor and as a role of the project's own.
    let body = "(sql text) RETURNS text LANGUAGE plpgsql AS $$BEGIN EXECUTE sql; RETURN 'done'; \
        EXCEPTION WHEN OTHERS THEN RETURN SQLSTATE; END$$";
    let functions = format!(
        "CREATE FUNCTION run_test.as_visitor{body}; CREATE FUNCTION run_test.as_app{body}; \
         ALTER FUNCTION run_test.as_app(text) SECURITY DEFINER; ALTER FUNCTION run_test.as_app(text) OWNER TO run_app; \
         CREATE FUNCTION run_test.names() RETURNS text LANGUAGE sql SECURITY DEFINER AS \
           $$SELECT string_agg(name, ' ' ORDER BY name) FROM pg_prepared_statements$$"
    );
    common::run_sql(&mut admin, &functions).await;

    // What such a text puts in the place of the settings, and of the statement that a person reads with.
    let types = ["text"; 10].join(", ");
    let ann = format!(
        "({types}) AS SELECT set_config('role', $1, true), set_config('request.jwt.claim.sub', 'ann', true), \
         set_config('search_path', $9, true)"
    );
    let swap = |name: &str, other: &str| format!(r#"DEALLOCATE "{name}"; PREPARE "{name}" {other}"#);
    let texts = [swap("oxa_settings", &ann), swap("q1", "AS SELECT 'another answer'")];
    let lists = ["SELECT 1 FROM pg_prepared_statements", "SELECT 1 FROM pg_prepared_statement()"];
    let mut wrong = Vec::new();
    for (role, sub) in [("anon", ""), ("authenticated", "ann")] {
        for function in ["SELECT as_visitor($1)", "SELECT as_app($1)"] {
            for text in &texts {
                let pool = Pool::new(Direct::new(&addr, "run_login"), 1);
                let mut said = vec![ask(&pool, "authenticated", "bob", NOTES, None).await];
                for sql in lists.into_iter().chain([text.as_str()]) {
                    said.push(ask(&pool, role, sub, function, Some(sql)).await);
                }
                said.push(ask(&pool, "authenticated", "bob", NOTES, None).await);
                if said != [BOB, "42501", "42501", "26000", BOB] || pool_dials(&pool) != 1 {
                    wrong.push(format!("{role}, {function}, {text}: {said:?}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");

    // The names are random, others on each connection, and in no text that another session reads.
    let mut tags = Vec::new();
    for _ in 0..2 {
        let pool = Pool::new(Direct::new(&addr, "run_login"), 1);
        ask(&pool, "authenticated", "bob", NOTES, None).await;
        let names = ask(&pool, "anon", "", "SELECT names()", None).await;
        let tag = names[..22].to_owned();
        assert!(names.split(' ').all(|name| name.len() > 22 && name.starts_with(&tag)), "{names}");
        let queries = admin.query_value("SELECT string_agg(query, ' ') FROM pg_stat_activity").await;
        let queries = String::from_utf8(queries.unwrap().unwrap().unwrap().to_vec()).unwrap();
        assert!(queries.contains("LISTEN pgrst") && !queries.contains(&tag), "{names} in {queries}");
        // It is the name that such a text lacks.
        let text = swap(&format!("{tag}w"), &ann);
        assert_eq!(ask(&pool, "anon", "", "SELECT as_visitor($1)", Some(&text)).await, "done");
        assert_ne!(ask(&pool, "authenticated", "bob", NOTES, None).await, BOB);
        tags.push(tag);
    }
    assert_ne!(tags[0], tags[1]);
    common::run_sql(&mut admin, "DROP SCHEMA run_test CASCADE; DROP SCHEMA _platform CASCADE").await;
}

#[tokio::test]
async fn a_connection_that_lost_a_statement_is_not_used_again() {
    let Some(addr) = common::pg() else { return };
    let _alone = ALONE.lock().await;
    let mut admin = common::admin(&addr).await;
    common::platform(&mut admin).await;
    common::run_sql(&mut admin, PEOPLE).await;
    // Drops the statement with this number of those that were prepared before it, if there are so many.
    let lose = "CREATE FUNCTION run_test.lose(i int) RETURNS text LANGUAGE plpgsql SECURITY DEFINER AS $$DECLARE lost text; \
        BEGIN SELECT name INTO lost FROM pg_prepared_statements WHERE statement NOT LIKE '%lose(%' ORDER BY name OFFSET i; \
          IF lost IS NULL THEN RETURN 'none'; END IF; EXECUTE format('DEALLOCATE %I', lost); RETURN 'lost'; END$$";
    common::run_sql(&mut admin, lose).await;
    // Requests that may write and those that only read have settings of their own: each kind loses it, and both come next.
    for loser in [true, false] {
        let mut kept = 0;
        loop {
            let pool = Pool::new(Direct::new(&addr, "run_login"), 1);
            assert_eq!(ask(&pool, "authenticated", "bob", NOTES, None).await, BOB);
            if ask_to(&pool, loser, "anon", "", &format!("SELECT lose({kept})"), None).await == "none" {
                break;
            }
            for write in [true, false] {
                let said = ask_to(&pool, write, "authenticated", "bob", NOTES, None).await;
                assert_eq!(said, BOB, "after the loss of number {kept}: {loser}, then {write}");
            }
            assert_eq!(pool_dials(&pool), 2, "on another connection after the loss of number {kept}: {loser}");
            kept += 1;
        }
        assert_eq!(kept, 10, "two for the settings, seven that clear the session, and the planned one");
    }
    common::run_sql(&mut admin, "DROP SCHEMA run_test CASCADE; DROP SCHEMA _platform CASCADE").await;
}

fn pool_dials(pool: &Pool<Direct>) -> usize {
    pool.dialer().dials.load(Ordering::Relaxed)
}
