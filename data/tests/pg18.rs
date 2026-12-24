//! The pipeline against a real Postgres (18 in CI): what the design rests on, proved before it is
//! built around (`OXA_DATA_TEST_PG=host:port`, a server that trusts `postgres` on loopback; the
//! test does nothing without it).
//!
//! - the settings of segment A are seen by the next statement, without `BEGIN`;
//! - a write is refused under `transaction_read_only`, and `statement_timeout` holds;
//! - after every kind of error the same connection serves the next request, and segment B clears;
//! - a value a function leaves in the session reaches no next caller;
//! - 1 000 refused requests leave one server connection;
//! - what a prepared statement answers after DDL and after `DEALLOCATE ALL`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stderr)]

use std::time::{Duration, Instant};

use bytes::Bytes;
use oxa_data::conn::{Conn, Outcome};
use oxa_data::pipeline::{Settings, Statement};
use oxa_data::wire::data_row;
use tokio::net::TcpStream;

async fn connect(addr: &str) -> Conn<TcpStream> {
    let stream = TcpStream::connect(addr).await.unwrap();
    Conn::start(stream, &[("user", "postgres"), ("database", "postgres")]).await.unwrap()
}

fn settings(role: &'static str, claims: &'static str, read_only: bool, timeout_ms: u64) -> Settings<'static> {
    Settings {
        role,
        claims,
        sub: "",
        method: "GET",
        path: "/t",
        headers: "{}",
        cookies: "{}",
        statement_timeout_ms: timeout_ms,
        search_path: "public",
        work_mem: "4MB",
        read_only,
    }
}

const ANON: &str = r#"{"role":"anon"}"#;
const USER: &str = r#"{"role":"authenticated","sub":"u1"}"#;

/// A statement without parameters, prepared every time under a name of its own.
async fn run(c: &mut Conn<TcpStream>, s: &Settings<'_>, name: &str, sql: &str) -> Outcome {
    c.exchange(s, &Statement { name, sql, types: &[], prepare: true, close: None }, std::iter::empty()).await.unwrap()
}

fn text(row: &Bytes, i: usize) -> String {
    let values = data_row(row).unwrap();
    String::from_utf8(values[i].clone().unwrap().to_vec()).unwrap()
}

fn code(o: &Outcome) -> String {
    match &o.answered {
        Ok(()) => "ok".to_owned(),
        Err(e) => e.code.clone(),
    }
}

#[tokio::test]
async fn the_pipeline_on_postgres() {
    let Ok(addr) = std::env::var("OXA_DATA_TEST_PG") else {
        eprintln!("OXA_DATA_TEST_PG is not set: nothing tested");
        return;
    };
    let mut admin = connect(&addr).await;
    let setup = "DROP TABLE IF EXISTS d, t; DROP FUNCTION IF EXISTS boom(), leave(), dealloc(); \
        DO $$BEGIN CREATE ROLE anon NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END$$; \
        DO $$BEGIN CREATE ROLE authenticated NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END$$; \
        CREATE TABLE t (id int PRIMARY KEY, v text); INSERT INTO t VALUES (1, 'a'); \
        GRANT SELECT, INSERT ON t TO authenticated; \
        CREATE TABLE d (id int PRIMARY KEY, t_id int REFERENCES t (id) DEFERRABLE INITIALLY DEFERRED); \
        GRANT INSERT ON d TO authenticated; \
        CREATE FUNCTION boom() RETURNS int LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'boom'; END$$; \
        CREATE FUNCTION leave() RETURNS text LANGUAGE sql AS \
          $$SELECT set_config('request.jwt.claims', '{\"sub\":\"leaked\"}', false) || set_config('role', 'authenticated', false)$$; \
        CREATE FUNCTION dealloc() RETURNS void LANGUAGE plpgsql AS $$BEGIN EXECUTE 'DEALLOCATE ALL'; END$$; \
        GRANT EXECUTE ON FUNCTION boom(), leave() TO anon, authenticated";
    assert!(admin.simple(setup).await.unwrap().is_none(), "setup");

    let mut c = connect(&addr).await;
    let pid = run(&mut c, &settings("anon", ANON, true, 3000), "pid", "SELECT pg_backend_pid()::text").await;
    let pid = text(&pid.rows[0], 0);

    // 1. The settings are seen by the next statement, in one implicit transaction.
    let o = run(
        &mut c,
        &settings("authenticated", USER, true, 250),
        "seen",
        "SELECT current_user::text, current_setting('request.jwt.claims'), current_setting('statement_timeout'), \
         current_setting('transaction_read_only'), current_setting('search_path'), current_setting('request.method')",
    )
    .await;
    assert_eq!(code(&o), "ok");
    let row = &o.rows[0];
    assert_eq!(
        (0..6).map(|i| text(row, i)).collect::<Vec<_>>(),
        ["authenticated", USER, "250ms", "on", "public", "GET"],
        "the settings hold for the next statement"
    );
    assert!(o.clean);

    // 2. A write under the read-only setting is refused.
    let o = run(&mut c, &settings("authenticated", USER, true, 3000), "w1", "INSERT INTO t VALUES (2, 'b')").await;
    assert_eq!(code(&o), "25006");
    assert!(o.clean);

    // 3. statement_timeout set there holds for the next statement.
    let started = Instant::now();
    let o = run(&mut c, &settings("anon", ANON, true, 200), "sleep", "SELECT pg_sleep(2)::text").await;
    assert_eq!(code(&o), "57014");
    assert!(started.elapsed() < Duration::from_millis(1500), "the timeout cut it");
    assert!(o.clean);

    // 4. Every kind of error, then the same connection serves the next request.
    let user = settings("authenticated", USER, false, 3000);
    let anon = settings("anon", ANON, true, 3000);
    let cases: [(&Settings<'_>, &str, &str); 6] = [
        (&anon, "SELECT v FROM t", "42501"),
        (&user, "INSERT INTO t VALUES (1, 'dup')", "23505"),
        (&anon, "SELECT boom()::text", "P0001"),
        (&user, "INSERT INTO d VALUES (1, 99)", "23503"),
        (&anon, "SELECT 'x'::int::text", "22P02"),
        (&anon, "SELECT 1/0", "22012"),
    ];
    for (i, (s, sql, want)) in cases.iter().enumerate() {
        let o = run(&mut c, s, &format!("e{i}"), sql).await;
        assert_eq!(code(&o), *want, "{sql}");
        assert!(o.clean, "segment B after {want}");
        let o = run(&mut c, &anon, &format!("after{i}"), "SELECT current_user::text").await;
        assert_eq!((code(&o), text(&o.rows[0], 0)), ("ok".to_owned(), "anon".to_owned()), "after {want}");
    }
    eprintln!("deferred constraint: reported at the Sync, rolled back, connection clean");

    // 5. What a function leaves in the session reaches no next caller.
    let o = run(&mut c, &user, "leave", "SELECT leave()").await;
    assert_eq!(code(&o), "ok");
    let o = run(
        &mut c,
        &anon,
        "next",
        "SELECT current_user::text, current_setting('request.jwt.claims'), current_setting('request.jwt.claim.sub')",
    )
    .await;
    let row = &o.rows[0];
    assert_eq!((0..3).map(|i| text(row, i)).collect::<Vec<_>>(), ["anon", ANON, ""]);

    // 6. 1 000 refused requests: one server connection, the same one.
    let started = Instant::now();
    for i in 0..1000 {
        let st = Statement { name: "refused", sql: "SELECT v FROM t", types: &[], prepare: i == 0, close: None };
        let o = c.exchange(&anon, &st, std::iter::empty()).await.unwrap();
        assert_eq!(code(&o), "42501");
        assert!(o.clean);
    }
    let per = started.elapsed() / 1000;
    let o = run(&mut c, &anon, "pid2", "SELECT pg_backend_pid()::text").await;
    assert_eq!(text(&o.rows[0], 0), pid, "the same server connection");
    let n = run(
        &mut admin,
        &settings("postgres", "{}", true, 3000),
        "count",
        "SELECT count(*)::text FROM pg_stat_activity WHERE backend_type = 'client backend'",
    )
    .await;
    assert_eq!(text(&n.rows[0], 0), "2", "the admin and the one connection");
    eprintln!("1000 refused requests on one connection, {per:?} each");

    // 7. A prepared statement after DDL, and after DEALLOCATE ALL.
    let st = Statement { name: "star", sql: "SELECT * FROM t LIMIT 0", types: &[], prepare: true, close: None };
    let pg = settings("postgres", "{}", true, 3000);
    assert_eq!(code(&c.exchange(&pg, &st, std::iter::empty()).await.unwrap()), "ok");
    assert!(admin.simple("ALTER TABLE t ADD COLUMN w int").await.unwrap().is_none());
    let again = Statement { prepare: false, ..st };
    let o = c.exchange(&pg, &again, std::iter::empty()).await.unwrap();
    eprintln!("after DDL: {:?}", o.answered.as_ref().err().map(|e| (&e.code, &e.message)));
    assert_eq!(code(&o), "0A000");
    assert!(o.clean);
    let o = run(&mut c, &pg, "dealloc", "SELECT dealloc()::text").await;
    eprintln!("DEALLOCATE ALL in a function: {:?}", o.answered.as_ref().err().map(|e| (&e.code, &e.message)));
    if code(&o) == "ok" {
        // Our settings statement went with it: the next request fails at its Bind.
        let o = c.exchange(&anon, &again, std::iter::empty()).await.unwrap();
        eprintln!("after DEALLOCATE ALL: {:?}", o.answered.as_ref().err().map(|e| (&e.code, &e.message)));
        assert_eq!(code(&o), "26000");
        assert!(o.clean);
    }
    c.close().await.unwrap();
    admin.close().await.unwrap();
    the_schema_cache_holds_open_objects_only(&addr).await;
}

/// The schema cache as `anon` sees it: open objects only, readable columns only. (Run after the
/// pipeline's test, not beside it: both create roles.)
async fn the_schema_cache_holds_open_objects_only(addr: &str) {
    let mut admin = connect(addr).await;
    let setup = "DO $$BEGIN CREATE ROLE owner_role NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END$$; \
        CREATE SCHEMA IF NOT EXISTS cache AUTHORIZATION owner_role; SET search_path = cache; \
        DROP VIEW IF EXISTS inv, definer; DROP TABLE IF EXISTS child, open_t, norls CASCADE; DROP MATERIALIZED VIEW IF EXISTS mv; \
        DO $$BEGIN CREATE ROLE anon NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END$$; \
        DO $$BEGIN CREATE ROLE service_role NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END$$; \
        GRANT USAGE ON SCHEMA cache TO anon, service_role; \
        CREATE TABLE open_t (id int8 PRIMARY KEY, secret text, name text); \
        ALTER TABLE open_t ENABLE ROW LEVEL SECURITY; GRANT SELECT (id, name) ON open_t TO anon; \
        CREATE TABLE child (id int8 PRIMARY KEY, open_id int8 REFERENCES open_t (id), note text); \
        ALTER TABLE child ENABLE ROW LEVEL SECURITY; GRANT SELECT ON child TO anon; \
        CREATE TABLE norls (id int8); GRANT SELECT ON norls TO anon; \
        CREATE VIEW inv WITH (security_invoker = true) AS SELECT id, name FROM open_t; GRANT SELECT ON inv TO anon; \
        CREATE VIEW definer AS SELECT 1 AS x; GRANT SELECT ON definer TO anon; \
        CREATE MATERIALIZED VIEW mv AS SELECT 1 AS x; GRANT SELECT ON mv TO anon; \
        GRANT SELECT ON ALL TABLES IN SCHEMA cache TO service_role; RESET search_path";
    assert!(admin.simple(setup).await.unwrap().is_none(), "setup");
    let mut c = connect(addr).await;
    let loader = Settings { role: "none", search_path: "pg_catalog", ..settings("none", "{}", true, 3000) };
    let load = async |c: &mut Conn<TcpStream>, role: &str, name: &str| {
        let st = Statement { name, sql: oxa_data::catalog::LOAD_SQL, types: &[25, 1009], prepare: true, close: None };
        let params = [Some(role.as_bytes()), Some(&b"{cache}"[..])];
        let o = c.exchange(&loader, &st, params.into_iter()).await.unwrap();
        assert_eq!(code(&o), "ok", "{:?}", o.answered);
        let json = data_row(&o.rows[0]).unwrap()[0].clone().unwrap();
        oxa_data::catalog::build(&json).unwrap()
    };
    let anon = load(&mut c, "anon", "load_anon").await;
    let names = |s: &oxa_data::schema::Schema| {
        let mut v: Vec<&str> = ["child", "definer", "inv", "mv", "norls", "open_t"]
            .into_iter()
            .filter(|n| s.find("cache", n).is_some())
            .collect();
        v.sort_unstable();
        v
    };
    assert_eq!(names(&anon), ["child", "inv", "open_t"], "RLS tables and invoker views only");
    let open = anon.relation(anon.find("cache", "open_t").unwrap());
    let cols: Vec<&str> = open.columns.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(cols, ["id", "name"], "the column anon may not read is not in it");
    assert!(open.is_unique(&["id".to_owned()]));
    assert_eq!(anon.foreign_keys().len(), 1);
    let service = load(&mut c, "service_role", "load_service").await;
    assert_eq!(names(&service), ["child", "definer", "inv", "norls", "open_t"], "never a materialized view");
    c.close().await.unwrap();
    admin.close().await.unwrap();
}
