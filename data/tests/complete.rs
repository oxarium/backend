//! Complete input against a real Postgres (`OXA_DATA_TEST_PG`, as `common`): what is answered is bounded.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stderr)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{Signer, Straight, ask, value};
use oxa_data::budget::BYTES;
use oxa_data::conn::Conn;
use oxa_data::server::Service;
use serde_json::json;
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};

static PLATFORM: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();

/// A schema of its own for each test, and a service that exposes it as project `a`.
async fn project(schema: &str, sql: &str, pool: usize) -> Option<(Conn<TcpStream>, Arc<Service<Straight>>)> {
    let addr = common::pg()?;
    let mut admin = common::admin(&addr).await;
    PLATFORM
        .get_or_init(|| async {
            common::platform(&mut common::admin(&addr).await).await;
        })
        .await;
    common::schema(&mut admin, schema).await;
    common::run_sql(&mut admin, &format!("SET search_path = {schema}; {sql}; RESET search_path")).await;
    let service = common::service(&addr, schema, &["a"], pool, &Signer::new());
    // Loaded before anything is measured or timed.
    let (status, _, _) = ask(&service, "a", "GET", "/rest/v1/nothing", &[], "").await;
    assert!(matches!(status, 404 | 503), "{status}");
    Some((admin, service))
}

const PATIENT: Duration = Duration::from_secs(5);

#[tokio::test]
async fn what_is_said_is_bounded() {
    let sql = "CREATE TABLE notes (id int8 PRIMARY KEY, body text); ALTER TABLE notes ENABLE ROW LEVEL SECURITY; \
        CREATE POLICY everyone ON notes USING (true); GRANT SELECT, INSERT ON notes TO anon; \
        CREATE FUNCTION long(n int) RETURNS int LANGUAGE plpgsql AS $$BEGIN \
          RAISE EXCEPTION '%', repeat('\u{e9}', n) USING DETAIL = repeat('d', n), HINT = 'short'; END$$; \
        CREATE FUNCTION tells(n int) RETURNS int LANGUAGE plpgsql AS $$BEGIN \
          RAISE NOTICE '%', repeat('n', n); RETURN 1; END$$; \
        CREATE FUNCTION sets(n int) RETURNS int LANGUAGE plpgsql AS $$BEGIN \
          PERFORM set_config('search_path', repeat('s', n), true); RETURN 1; END$$; \
        GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA cpl_said TO anon";
    let Some((_admin, service)) = project("cpl_said", sql, 1).await else { return };
    let call = |name: &'static str, n: usize| {
        let service = service.clone();
        async move { ask(&service, "a", "POST", &format!("/rest/v1/rpc/{name}"), &[], format!(r#"{{"n":{n}}}"#)).await }
    };
    for n in [100_000, 5 << 20] {
        let (status, _, body) = call("long", n).await;
        assert_eq!(status, 400, "{n}: {}", String::from_utf8_lossy(&body[..body.len().min(200)]));
        assert!(body.len() < 64 << 10, "an error of {n} characters: {} bytes", body.len());
        let e = value(&body);
        assert_eq!((&e["code"], &e["hint"]), (&json!("P0001"), &json!("short")));
        for field in ["message", "details"] {
            assert!(e[field].as_str().is_some_and(|m| m.ends_with('\u{2026}')), "{field} is cut and says so");
        }
    }
    // A short one is whole.
    let (_, _, body) = call("long", 10).await;
    assert_eq!(value(&body)["message"], json!("\u{e9}".repeat(10)));
    // What nobody asked for does not end the call, nor the connection.
    for (name, n) in [("tells", 1000), ("tells", 20 << 20), ("sets", 20 << 20)] {
        let (status, _, body) = call(name, n).await;
        assert_eq!((status, value(&body)), (200, json!(1)), "{name}({n})");
    }
}

#[tokio::test]
async fn an_answer_larger_than_the_limit_says_so() {
    let sql = "CREATE TABLE big (id int8 PRIMARY KEY, body text); \
        INSERT INTO big SELECT i, repeat('x', 10000) FROM generate_series(1, 1000) i; \
        CREATE TABLE one (id int8 PRIMARY KEY, body text); \
        INSERT INTO one VALUES (1, repeat('x', 5000000)), (2, repeat(chr(1), 2000000)); \
        ALTER TABLE big ENABLE ROW LEVEL SECURITY; CREATE POLICY everyone ON big USING (true); \
        ALTER TABLE one ENABLE ROW LEVEL SECURITY; CREATE POLICY everyone ON one USING (true); \
        GRANT SELECT ON big, one TO anon; GRANT UPDATE ON big TO anon";
    let Some((mut admin, service)) = project("cpl_large", sql, 1).await else { return };
    let (status, _, body) = ask(&service, "a", "GET", "/rest/v1/one?id=eq.1&select=body", &[], "").await;
    assert_eq!((status, body.len()), (200, 5_000_013), "a large row is an answer like any other");
    // 1,000 rows of 10 KB; and one row whose JSON is six times its text.
    for uri in ["/rest/v1/big?select=id,body", "/rest/v1/one?id=eq.2&select=body"] {
        let (status, _, body) = ask(&service, "a", "GET", uri, &[], "").await;
        assert_eq!((status, &value(&body)["code"]), (413, &json!("54000")), "{uri}: {}", value(&body));
    }
    let (status, _, _) = ask(&service, "a", "GET", "/rest/v1/big?select=id,body&limit=700", &[], "").await;
    assert_eq!(status, 200, "the connection serves on");
    // A change whose rows are too many was made all the same: the answer says so, and never to try again.
    let prefer = [("prefer", "return=representation")];
    let uri = "/rest/v1/big?id=gt.0&select=id,body";
    let (status, headers, body) = ask(&service, "a", "PATCH", uri, &prefer, r#"{"id":null}"#).await;
    assert_eq!(status, 400, "a change that failed is none: {}", value(&body));
    assert!(!headers.contains_key("retry-after"));
    let patch = format!(r#"{{"body":"{}"}}"#, "y".repeat(10_000));
    let (status, headers, body) = ask(&service, "a", "PATCH", uri, &prefer, patch).await;
    assert_eq!((status, &value(&body)["code"]), (413, &json!("54000")), "{}", value(&body));
    assert!(value(&body)["message"].as_str().is_some_and(|m| m.starts_with("The change was made")), "{}", value(&body));
    assert!(!headers.contains_key("retry-after"));
    let made = admin.query_value("SELECT count(*) FROM cpl_large.big WHERE starts_with(body, 'y')").await;
    assert_eq!(made.unwrap().unwrap().as_deref(), Some(&b"1000"[..]));
    assert_eq!(service.bytes_free(), BYTES, "nothing stays charged");
}

/// A read whose rows go on far past what an answer may have is cancelled, not read to its end.
#[tokio::test]
async fn a_read_far_past_the_limit_is_left() {
    // A row of a MiB every 50 ms, for 50 s.
    let sql = "CREATE FUNCTION slow(i int) RETURNS text LANGUAGE plpgsql VOLATILE AS $$BEGIN \
          PERFORM pg_catalog.pg_sleep(0.05); RETURN repeat('x', 1048576); END$$; \
        CREATE VIEW endless WITH (security_invoker = true) AS SELECT i, cpl_far.slow(i) AS body FROM generate_series(1, 1000) i; \
        CREATE FUNCTION add(a int) RETURNS int LANGUAGE sql AS $$SELECT a$$; \
        GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA cpl_far TO anon; GRANT SELECT ON endless TO anon";
    let Some((mut admin, service)) = project("cpl_far", sql, 1).await else { return };
    let started = std::time::Instant::now();
    let (status, _, body) = ask(&service, "a", "GET", "/rest/v1/endless?select=body", &[], "").await;
    assert_eq!((status, &value(&body)["code"]), (413, &json!("54000")), "{}", value(&body));
    assert!(started.elapsed() < Duration::from_millis(2500), "before its timeout of 3 s: {:?}", started.elapsed());
    let (status, _, body) = ask(&service, "a", "POST", "/rest/v1/rpc/add", &[], r#"{"a":1}"#).await;
    assert_eq!((status, value(&body)), (200, json!(1)), "the place is free for the next");
    let runs = "SELECT count(*) FROM pg_catalog.pg_stat_activity \
        WHERE state = 'active' AND pid <> pg_catalog.pg_backend_pid() AND query LIKE '%\"endless\"%'";
    timeout(PATIENT, async {
        while admin.query_value(runs).await.unwrap().unwrap().as_deref() != Some(&b"0"[..]) {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("nothing of it runs any more");
}
