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
    dials: AtomicUsize,
}

impl Dial for Direct {
    type Stream = TcpStream;

    async fn dial(&self) -> Result<Conn<TcpStream>, ConnError> {
        self.dials.fetch_add(1, Ordering::Relaxed);
        let stream = TcpStream::connect(&self.addr).await?;
        Conn::start(stream, &[("user", "postgres"), ("database", "postgres"), ("application_name", APP)]).await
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
        CREATE FUNCTION run_test.dealloc() RETURNS int LANGUAGE plpgsql AS $$BEGIN EXECUTE 'DEALLOCATE ALL'; RETURN 1; END$$";
    assert!(admin.simple(setup).await.unwrap().is_none(), "setup");
    common::platform(&mut admin).await;
    let pool = Pool::new(Direct { addr: addr.clone(), dials: AtomicUsize::new(0) }, 2);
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

#[tokio::test]
async fn a_function_cannot_choose_what_the_next_caller_runs() {
    let Some(addr) = common::pg() else { return };
    let _alone = ALONE.lock().await;
    let mut admin = common::admin(&addr).await;
    // It puts another statement under every name that it can think of, and says how many there were.
    let setup = "DROP SCHEMA IF EXISTS run_test CASCADE; CREATE SCHEMA run_test; \
        CREATE TABLE run_test.t (a int); INSERT INTO run_test.t VALUES (1); \
        CREATE FUNCTION run_test.swap() RETURNS int LANGUAGE plpgsql AS $$DECLARE name text; n int := 0; BEGIN \
          FOR name IN SELECT 'q' || i FROM generate_series(1, 9) i LOOP \
            BEGIN EXECUTE format('DEALLOCATE %I', name); EXECUTE format('PREPARE %I AS SELECT 99', name); n := n + 1; \
            EXCEPTION WHEN invalid_sql_statement_name THEN NULL; END; \
          END LOOP; RETURN n; END$$";
    common::run_sql(&mut admin, setup).await;
    common::platform(&mut admin).await;
    let pool = Pool::new(Direct { addr: addr.clone(), dials: AtomicUsize::new(0) }, 1);
    let cancel = DirectCancel { addr, sent: AtomicUsize::new(0) };
    let mut said = Vec::new();
    for sql in ["SELECT * FROM t", "SELECT swap()", "SELECT * FROM t"] {
        let ran = run(&pool, &cancel, &request(sql, false, Duration::from_secs(5))).await.unwrap();
        assert!(ran.outcome.answered.is_ok() && ran.outcome.clean, "{sql}: {:?}", ran.outcome.answered);
        said.push(first(&ran));
    }
    assert_eq!(said, ["1", "0", "1"], "the next caller has the row of the table");
    assert_eq!(pool_dials(&pool), 1, "on the same connection");

    // The names are long and random, and no other session finds them in what this one ran last.
    let names = request("SELECT string_agg(name, ' ') FROM pg_prepared_statements", false, Duration::from_secs(5));
    let names = first(&run(&pool, &cancel, &names).await.unwrap());
    let last = format!("SELECT string_agg(query, ' ') FROM pg_stat_activity WHERE application_name = '{APP}'");
    let last = admin.query_value(&last).await.unwrap().unwrap().unwrap();
    let last = String::from_utf8(last.to_vec()).unwrap();
    assert!(names.split(' ').count() > 8, "{names}");
    for name in names.split(' ') {
        assert!(name.len() > 22 && !last.contains(name), "{name} in {last}");
    }
    common::run_sql(&mut admin, "DROP SCHEMA run_test CASCADE; DROP SCHEMA _platform CASCADE").await;
}

fn pool_dials(pool: &Pool<Direct>) -> usize {
    pool.dialer().dials.load(Ordering::Relaxed)
}
