//! Complete input against a real Postgres (`OXA_DATA_TEST_PG`, as `common`): values reach it as they were
//! written, what is answered is bounded, what a request holds is charged for as long as it is held, and
//! nothing of one call is left for the next.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stderr)]

mod common;

use std::convert::Infallible;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use common::{Straight, ask, project, value};
use http_body_util::BodyExt;
use hyper::Request;
use oxa_data::budget::BYTES;
use oxa_data::conn::Conn;
use oxa_data::server::Service;
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};

const PATIENT: Duration = Duration::from_secs(5);

#[tokio::test]
async fn values_reach_postgres_as_they_were_written() {
    let sql = "CREATE FUNCTION num(v numeric) RETURNS text LANGUAGE sql AS $$SELECT v::text$$; \
        CREATE FUNCTION doc(v json) RETURNS text LANGUAGE sql AS $$SELECT v::text$$; \
        CREATE FUNCTION nums(v numeric[]) RETURNS text LANGUAGE sql AS $$SELECT v::text$$; \
        CREATE FUNCTION docs(v json[]) RETURNS text LANGUAGE sql AS $$SELECT v::text$$; \
        CREATE FUNCTION words(v text[]) RETURNS json LANGUAGE sql AS $$SELECT to_json(v)$$; \
        CREATE FUNCTION word(v text) RETURNS text LANGUAGE sql AS $$SELECT v$$; \
        GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA cpl_values TO anon; \
        CREATE TABLE prices (id int8 PRIMARY KEY, amount numeric DEFAULT 7, note text DEFAULT 'none'); \
        ALTER TABLE prices ENABLE ROW LEVEL SECURITY; CREATE POLICY everyone ON prices USING (true); \
        GRANT SELECT, INSERT ON prices TO anon";
    let Some((_admin, service)) = project("cpl_values", sql, 2).await else { return };
    let call = |name: &'static str, v: String| {
        let service = service.clone();
        async move {
            let (status, _, body) =
                ask(&service, "a", "POST", &format!("/rest/v1/rpc/{name}"), &[], format!(r#"{{"v":{v}}}"#)).await;
            assert_eq!(status, 200, "{name}({v}): {}", value(&body));
            value(&body)
        }
    };
    for n in ["12345678901234567890.12", "1.10"] {
        assert_eq!(call("num", n.to_owned()).await, json!(n));
        assert_eq!(call("doc", n.to_owned()).await, json!(n));
        assert_eq!(call("doc", format!(r#"{{"b": {n}, "a":1}}"#)).await, json!(format!(r#"{{"b": {n}, "a":1}}"#)));
        assert_eq!(call("nums", format!("[{n}, null,{n}]")).await, json!(format!("{{{n},NULL,{n}}}")));
        assert_eq!(call("nums", format!("[[{n}],[{n}]]")).await, json!(format!("{{{{{n}}},{{{n}}}}}")));
    }
    // Text with everything that needs an escape, alone and in an array.
    let odd = "a\"b\\c,{}\n\u{e9}\u{1f600} NULL";
    assert_eq!(call("word", json!(odd).to_string()).await, json!(odd));
    assert_eq!(call("words", json!([odd, "", null, "plain"]).to_string()).await, json!([odd, "", null, "plain"]));
    // A list for an argument that is no array is that list's text, and an element of json[] stays JSON.
    assert_eq!(call("word", r#"[1, "a"]"#.to_owned()).await, json!(r#"[1, "a"]"#));
    assert_eq!(call("docs", r#"["a",{"k":1.10}]"#.to_owned()).await, json!(r#"{"\"a\"","{\"k\":1.10}"}"#));

    // `missing=default` writes the objects in groups: each as it came.
    let rows = r#"[{"id":1,"amount":1.10},{"id":2,"amount":12345678901234567890.12,"note":"x"},{"note":"y","id":3}]"#;
    let prefer = [("prefer", "missing=default")];
    let (status, _, body) =
        ask(&service, "a", "POST", "/rest/v1/prices?columns=id,amount,note", &prefer, rows.to_owned()).await;
    assert_eq!(status, 201, "{}", value(&body));
    let (_, _, body) = ask(&service, "a", "GET", "/rest/v1/prices?select=amount,note&order=id", &[], "").await;
    assert_eq!(
        String::from_utf8_lossy(&body),
        r#"[{"amount":1.10,"note":"none"},{"amount":12345678901234567890.12,"note":"x"},{"amount":7,"note":"y"}]"#
    );
}

/// More values than one `json_build_object` takes: several objects, and the row is still one.
#[tokio::test]
async fn a_row_of_many_values_is_one_object() {
    let sql = "DO $$BEGIN EXECUTE (SELECT format('CREATE TABLE many (%s)', string_agg(format('c%s text', c), ', ')) \
          FROM generate_series(1, 120) c); END$$; \
        INSERT INTO many (c1, c49, c50, c51, c100, c120) VALUES ('{', '}', ',', '{\"a\": [1, 2]}', '\", \"', 'last'); \
        INSERT INTO many (c50) VALUES (NULL); \
        ALTER TABLE many ENABLE ROW LEVEL SECURITY; CREATE POLICY everyone ON many USING (true); \
        GRANT SELECT ON many TO anon";
    let Some((_admin, service)) = project("cpl_many_values", sql, 1).await else { return };
    let read = async |uri: &str| {
        let (status, _, body) = ask(&service, "a", "GET", uri, &[], "").await;
        assert_eq!(status, 200, "{uri}: {}", value(&body));
        body
    };
    let own = value(&read("/rest/v1/many?select=*&order=c1.nullslast").await);
    let made = read("/rest/v1/many?select=*,again:c1&order=c1.nullslast").await;
    let text = String::from_utf8_lossy(&made).into_owned();
    let mut made = value(&made);
    assert_eq!(made[0]["again"], "{");
    assert_eq!(made[1]["again"], Value::Null);
    for row in made.as_array_mut().unwrap() {
        assert_eq!(row.as_object_mut().unwrap().len(), 121);
        row.as_object_mut().unwrap().remove("again");
    }
    assert_eq!(made, own);
    let places: Vec<usize> = (1..=120).map(|c| text.find(&format!("\"c{c}\" : ")).unwrap()).collect();
    assert!(places.is_sorted(), "the keys in the order that was asked for");
}

/// A body that is announced and never comes.
struct Never;

impl hyper::body::Body for Never {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Bytes>, Infallible>>> {
        Poll::Pending
    }
}

#[tokio::test]
async fn a_name_that_nobody_has_is_answered_before_the_body() {
    let sql = "CREATE FUNCTION f(a int) RETURNS int LANGUAGE sql AS $$SELECT a$$; \
        CREATE FUNCTION closed(a int) RETURNS int LANGUAGE sql AS $$SELECT a$$; \
        GRANT EXECUTE ON FUNCTION f(int) TO anon";
    let Some((_admin, service)) = project("cpl_names", sql, 1).await else { return };
    for (uri, code) in
        [("/rest/v1/rpc/nobody", "PGRST202"), ("/rest/v1/rpc/closed", "PGRST202"), ("/rest/v1/nothing", "PGRST205")]
    {
        let req = Request::builder().method("POST").uri(uri).header("host", "a.apps.test").header("apikey", "pka");
        let answer = timeout(PATIENT, service.handle(req.body(Never).unwrap())).await;
        let answer = answer.unwrap_or_else(|_| panic!("{uri}: no answer while its body does not come")).unwrap();
        assert_eq!(answer.status().as_u16(), 404, "{uri}");
        let body = answer.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(value(&body)["code"], code, "{uri}: {}", value(&body));
    }
}

#[tokio::test]
async fn an_object_has_no_more_keys_than_a_table_columns_and_few_sets_of_them() {
    let sql = "CREATE TABLE wide (id int8 GENERATED ALWAYS AS IDENTITY, a int, b int, c int, d int, e int, f int, g int, \
          h int, i int, j int, k int, l int, m int, n int); \
        ALTER TABLE wide ENABLE ROW LEVEL SECURITY; CREATE POLICY everyone ON wide USING (true); \
        GRANT SELECT, INSERT ON wide TO anon";
    let Some((_admin, service)) = project("cpl_keys", sql, 1).await else { return };
    let many: Vec<String> = (0..20_000).map(|i| format!(r#""k{i}":1"#)).collect();
    let (status, _, body) = ask(&service, "a", "POST", "/rest/v1/wide", &[], format!("{{{}}}", many.join(","))).await;
    assert_eq!(status, 400, "{}", value(&body));
    assert!(body.len() < 1024, "a short answer: {} bytes", body.len());

    // Every set of 14 keys once.
    let names = "abcdefghijklmn";
    let object = |set: u32| {
        let keys = names.chars().enumerate().filter(|(i, _)| (set >> i) & 1 == 1);
        format!("{{{}}}", keys.map(|(_, n)| format!(r#""{n}":1"#)).collect::<Vec<_>>().join(","))
    };
    let list = |sets: std::ops::Range<u32>| format!("[{}]", sets.map(object).collect::<Vec<_>>().join(","));
    let columns = names.chars().map(String::from).collect::<Vec<_>>().join(",");
    let uri = format!("/rest/v1/wide?columns={columns}");
    let prefer = [("prefer", "missing=default")];
    let (status, _, body) = ask(&service, "a", "POST", &uri, &prefer, list(0..1 << 14)).await;
    assert_eq!((status, &value(&body)["code"]), (400, &json!("PGRST102")), "{}", value(&body));
    let (_, _, body) = ask(&service, "a", "GET", "/rest/v1/wide?select=count", &[], "").await;
    assert_eq!(value(&body), json!([{ "count": 0 }]), "nothing was written");
    // Six optional keys in every combination are taken.
    let (status, _, body) = ask(&service, "a", "POST", &uri, &prefer, list(0..64)).await;
    assert_eq!(status, 201, "{}", value(&body));
}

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
    // Names that come back in an answer.
    let long = "k".repeat(900 << 10);
    let object = format!(r#"{{"{long}":1}}"#);
    for (uri, status, code) in [("/rest/v1/notes", 400, "PGRST204"), ("/rest/v1/rpc/long", 404, "PGRST202")] {
        let (got, _, body) = ask(&service, "a", "POST", uri, &[], object.clone()).await;
        assert_eq!((got, &value(&body)["code"]), (status, &json!(code)), "{uri}");
        assert!(body.len() < 4096, "{uri}: {} bytes", body.len());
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
    until_running(&mut admin, r#""cpl_far"."endless""#, 0).await;
}

/// Waits until this many statements run that have this name in them.
async fn until_running(admin: &mut Conn<TcpStream>, name: &str, count: usize) {
    let runs = format!(
        "SELECT count(*) = {count} FROM pg_catalog.pg_stat_activity \
         WHERE state = 'active' AND pid <> pg_catalog.pg_backend_pid() AND query LIKE '%{name}%'"
    );
    timeout(PATIENT, async {
        while admin.query_value(&runs).await.unwrap().unwrap().as_deref() != Some(&b"t"[..]) {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("not {count} that run {name}"));
}

/// Waits until less than `BYTES - n` is free, or for a second; what is free then.
async fn free_below(service: &Service<Straight>, n: usize) -> usize {
    for _ in 0..100 {
        if service.bytes_free() <= BYTES - n {
            break;
        }
        sleep(Duration::from_millis(10)).await;
    }
    service.bytes_free()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_a_request_holds_is_charged_until_it_is_let_go() {
    let sql = "CREATE TABLE notes (id int8 PRIMARY KEY, body text); ALTER TABLE notes ENABLE ROW LEVEL SECURITY; \
        CREATE POLICY everyone ON notes USING (true); GRANT SELECT ON notes TO anon; \
        CREATE FUNCTION nap(v text) RETURNS int LANGUAGE sql AS $$SELECT length(v) FROM pg_sleep(1.5)$$; \
        GRANT EXECUTE ON FUNCTION nap(text) TO anon";
    let Some((mut admin, service)) = project("cpl_held", sql, 1).await else { return };
    let half = 512 << 10;
    let body = format!(r#"{{"v":"{}"}}"#, "x".repeat(half));
    let client = tokio::spawn({
        let service = service.clone();
        async move { ask(&service, "a", "POST", "/rest/v1/rpc/nap", &[], body).await.0 }
    });
    until_running(&mut admin, r#""cpl_held"."nap""#, 1).await;
    assert!(service.bytes_free() <= BYTES - half, "the body is charged while the statement runs");
    // The one connection is taken: this request waits, with a statement of 1,000 values.
    let waits = tokio::spawn({
        let service = service.clone();
        let uri = format!("/rest/v1/notes?select={}", vec!["body"; 1000].join(","));
        async move { ask(&service, "a", "GET", &uri, &[], "").await.0 }
    });
    let free = free_below(&service, half + (64 << 10)).await;
    assert!(free <= BYTES - half - (64 << 10), "a statement that waits is charged: {} KiB free", free >> 10);
    // The client goes away; the statement runs on, and what it was made of is still there.
    client.abort();
    sleep(Duration::from_millis(100)).await;
    let free = service.bytes_free();
    assert!(free <= BYTES - half, "held by nobody's request, still charged: {} KiB free", free >> 10);
    assert_eq!(waits.await.unwrap(), 200);
    for _ in 0..100 {
        if service.bytes_free() == BYTES {
            break;
        }
        sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(service.bytes_free(), BYTES, "all of it is given back");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn who_leaves_while_waiting_for_a_connection_is_given_up() {
    let sql = "CREATE TABLE notes (n int); \
        CREATE FUNCTION nap() RETURNS int LANGUAGE sql AS $$SELECT 1 FROM pg_sleep(1.5)$$; \
        CREATE FUNCTION note() RETURNS int LANGUAGE sql SECURITY DEFINER AS \
          $$INSERT INTO cpl_gone.notes VALUES (1) RETURNING 1$$; \
        GRANT EXECUTE ON FUNCTION nap(), note() TO anon";
    let Some((mut admin, service)) = project("cpl_gone", sql, 1).await else { return };
    let call = |uri: &'static str| {
        let service = service.clone();
        tokio::spawn(async move { ask(&service, "a", "POST", uri, &[], "{}").await.0 })
    };
    // One has the only connection, and as many wait as a project may have at a time.
    let naps = call("/rest/v1/rpc/nap");
    sleep(Duration::from_millis(100)).await;
    let waiting: Vec<_> = (1..640).map(|_| call("/rest/v1/rpc/note")).collect();
    sleep(Duration::from_millis(300)).await;
    assert_eq!(call("/rest/v1/rpc/note").await.unwrap(), 503, "no place for one more");
    // They leave: their places are free at once, and what they asked for is not done.
    waiting.iter().for_each(tokio::task::JoinHandle::abort);
    sleep(Duration::from_millis(100)).await;
    assert_eq!(call("/rest/v1/rpc/note").await.unwrap(), 200, "the next one waits and is answered");
    assert_eq!(naps.await.unwrap(), 200);
    let notes = admin.query_value("SELECT count(*) FROM cpl_gone.notes").await.unwrap().unwrap().unwrap();
    assert_eq!(&notes[..], b"1");
}

#[tokio::test]
async fn nothing_of_a_call_is_left_for_the_next() {
    // Both run as an owner who may do more than the API's roles.
    let sql = "CREATE FUNCTION rows_of(v text) RETURNS text LANGUAGE plpgsql SECURITY DEFINER AS $$DECLARE seen text; BEGIN \
          IF to_regclass('pg_temp.mine') IS NOT NULL THEN \
            EXECUTE 'SELECT max(v) FROM pg_temp.mine' INTO seen; RETURN 'met ' || seen; END IF; \
          CREATE TEMP TABLE mine (v text); INSERT INTO mine VALUES (rows_of.v); RETURN 'made'; END$$; \
        CREATE FUNCTION cursor_of() RETURNS text LANGUAGE plpgsql SECURITY DEFINER AS $$BEGIN \
          IF EXISTS (SELECT FROM pg_cursors WHERE name = 'kept') THEN RETURN 'met'; END IF; \
          EXECUTE 'DECLARE kept CURSOR WITH HOLD FOR SELECT 1'; RETURN 'made'; END$$; \
        CREATE SEQUENCE ids; \
        CREATE FUNCTION number_of() RETURNS text LANGUAGE plpgsql SECURITY DEFINER AS $$DECLARE last int8; BEGIN \
          BEGIN last := lastval(); EXCEPTION WHEN object_not_in_prerequisite_state THEN last := NULL; END; \
          PERFORM nextval('cpl_left.ids'); RETURN CASE WHEN last IS NULL THEN 'made' ELSE 'met ' || last END; END$$; \
        GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA cpl_left TO anon";
    let Some((_admin, service)) = project("cpl_left", sql, 1).await else { return };
    let mut said = Vec::new();
    for (uri, body) in [
        ("/rest/v1/rpc/rows_of", r#"{"v":"ann"}"#),
        ("/rest/v1/rpc/rows_of", r#"{"v":"bo"}"#),
        ("/rest/v1/rpc/cursor_of", "{}"),
        ("/rest/v1/rpc/cursor_of", "{}"),
        ("/rest/v1/rpc/number_of", "{}"),
        ("/rest/v1/rpc/number_of", "{}"),
    ] {
        let (status, _, body) = ask(&service, "a", "POST", uri, &[], body).await;
        assert_eq!(status, 200, "{uri}: {}", value(&body));
        said.push(value(&body));
    }
    assert_eq!(said, ["made"; 6]);
}

#[tokio::test]
async fn a_schema_too_large_is_a_state_of_the_project() {
    // 1,000 tables of 30 columns, as a large app has.
    let sql = "DO $$BEGIN FOR t IN 1..1000 LOOP EXECUTE format( \
          'CREATE TABLE cpl_many.a_table_with_a_name_%s (%s)', t, \
          (SELECT string_agg(format('a_column_name_%s int', c), ', ') FROM generate_series(1, 30) c)); \
          EXECUTE format('ALTER TABLE cpl_many.a_table_with_a_name_%s ENABLE ROW LEVEL SECURITY', t); END LOOP; END$$; \
        GRANT SELECT ON ALL TABLES IN SCHEMA cpl_many TO anon, authenticated, service_role; \
        CREATE POLICY everyone ON a_table_with_a_name_7 USING (true)";
    let Some((mut admin, service)) = project("cpl_many", sql, 1).await else { return };
    let load = oxa_data::catalog::LOAD_SQL.replace("$1", "'anon'").replace("$2", "'{cpl_many}'");
    let size = admin.query_value(&format!("SELECT octet_length(v) FROM ({load}) q(v)")).await.unwrap().unwrap();
    eprintln!("the catalogue's answer for 1,000 tables of 30 columns: {:?} bytes a role", size.unwrap());
    let (status, _, body) = ask(&service, "a", "GET", "/rest/v1/a_table_with_a_name_7", &[], "").await;
    assert_eq!((status, value(&body)), (200, json!([])), "served");
    common::run_sql(&mut admin, "DROP SCHEMA cpl_many CASCADE").await;

    // 60,000 columns with the longest names.
    let sql = "DO $$BEGIN FOR t IN 1..40 LOOP EXECUTE format('CREATE TABLE cpl_giant.t%s (%s)', t, \
          (SELECT string_agg(format('%s bool', rpad('c' || c || '_', 63, 'x')), ', ') FROM generate_series(1, 1500) c)); \
          EXECUTE format('ALTER TABLE cpl_giant.t%s ENABLE ROW LEVEL SECURITY', t); END LOOP; END$$; \
        GRANT SELECT ON ALL TABLES IN SCHEMA cpl_giant TO anon, authenticated, service_role";
    let Some((mut admin, service)) = project("cpl_giant", sql, 1).await else { return };
    let (status, _, body) = ask(&service, "a", "GET", "/rest/v1/t1?select=nothing", &[], "").await;
    assert_eq!((status, &value(&body)["code"]), (503, &json!("PGRST002")), "{}", value(&body));
    let report = service.report().take("t", |_| (0, 0));
    let said: Vec<&Value> = report["databases"].as_array().unwrap().iter().filter_map(|d| d.get("error")).collect();
    assert_eq!(said, [&json!("schema_too_large")], "{report}");
    common::run_sql(&mut admin, "DROP SCHEMA cpl_giant CASCADE").await;
}
