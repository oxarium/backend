//! The number of rows of a write or a call against a real Postgres (`OXA_DATA_TEST_PG`, as `common`): what a
//! request takes, what stays of one that has another number, and what the answer says of it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{ask, project, value};
use oxa_data::conn::Conn;
use serde_json::json;
use tokio::net::TcpStream;

/// Three tasks of team 7 and one of team 1. Every statement that changes them is noted in `log` before it does.
/// `add` makes so many more and gives them back, `add_one` one by its type, `of_team` reads, and `numbers` gives values.
fn tables(schema: &str) -> String {
    format!(
        "CREATE TABLE tasks (id int8 PRIMARY KEY, team int DEFAULT 2, title text); \
         INSERT INTO tasks VALUES (1, 7, 'a'), (2, 7, 'b'), (3, 7, 'c'), (4, 1, 'd'); \
         CREATE TABLE log (what text); \
         CREATE FUNCTION noted() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS \
           $$BEGIN INSERT INTO {schema}.log VALUES (TG_OP); RETURN NULL; END$$; \
         CREATE TRIGGER noted BEFORE INSERT OR UPDATE OR DELETE ON tasks FOR EACH STATEMENT EXECUTE FUNCTION noted(); \
         CREATE FUNCTION add(n int) RETURNS SETOF tasks LANGUAGE sql VOLATILE AS \
           $$INSERT INTO {schema}.tasks SELECT (SELECT max(id) FROM {schema}.tasks) + g FROM generate_series(1, n) g \
             RETURNING *$$; \
         CREATE FUNCTION add_one() RETURNS tasks LANGUAGE sql VOLATILE AS \
           $$INSERT INTO {schema}.tasks SELECT max(id) + 1 FROM {schema}.tasks RETURNING *$$; \
         CREATE FUNCTION of_team(n int) RETURNS SETOF tasks LANGUAGE sql STABLE AS \
           $$SELECT * FROM {schema}.tasks WHERE team = n ORDER BY id$$; \
         CREATE FUNCTION numbers(n int) RETURNS SETOF int LANGUAGE sql IMMUTABLE AS $$SELECT generate_series(1, n)$$; \
         ALTER TABLE tasks ENABLE ROW LEVEL SECURITY; CREATE POLICY everyone ON tasks USING (true); \
         GRANT SELECT, INSERT, UPDATE, DELETE ON tasks TO anon; \
         GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA {schema} TO anon"
    )
}

/// The tasks and the number of changes noted.
async fn state(admin: &mut Conn<TcpStream>, schema: &str) -> String {
    let tasks = format!("SELECT string_agg(t::text, ' ' ORDER BY id) FROM {schema}.tasks t");
    let sql = format!("SELECT ({tasks}) || ' noted: ' || (SELECT count(*) FROM {schema}.log)");
    String::from_utf8_lossy(&admin.query_value(&sql).await.unwrap().unwrap().unwrap()).into_owned()
}

const OBJECT: (&str, &str) = ("accept", "application/vnd.pgrst.object+json");

#[tokio::test]
async fn one_object_or_nothing_is_written() {
    let schema = "row_one";
    let Some((mut admin, service)) = project(schema, &tables(schema), 2).await else { return };
    let before = state(&mut admin, schema).await;
    let (change, two) = (r#"{"title":"x"}"#, r#"[{"id":1,"team":8},{"id":6,"team":8}]"#);
    for (method, path, prefer, body, rows) in [
        ("PATCH", "tasks?team=eq.7", "", change, 3),
        ("PATCH", "tasks?team=eq.7&select=id&order=id", "return=representation", change, 3),
        ("PATCH", "tasks?id=eq.99", "", change, 0),
        ("PATCH", "tasks?id=eq.99&select=id", "return=representation", change, 0),
        ("DELETE", "tasks?team=eq.7", "", "", 3),
        ("DELETE", "tasks?team=eq.7", "return=representation", "", 3),
        ("POST", "tasks", "", r#"[{"id":5},{"id":6}]"#, 2),
        ("POST", "tasks?select=id", "return=representation", r#"[{"id":5},{"id":6}]"#, 2),
        ("POST", "tasks", "resolution=merge-duplicates", two, 2),
        ("POST", "tasks", "resolution=merge-duplicates,return=representation", two, 2),
        ("POST", "tasks", "resolution=ignore-duplicates,return=representation", r#"{"id":1,"team":8}"#, 0),
        ("POST", "tasks?columns=id,team", "missing=default", r#"[{"id":5,"team":8},{"id":6}]"#, 2),
        ("POST", "rpc/add", "", r#"{"n":2}"#, 2),
        ("POST", "rpc/add?select=id&limit=2", "", r#"{"n":3}"#, 2),
        ("POST", "rpc/add", "", r#"{"n":0}"#, 0),
    ] {
        let headers = [OBJECT, ("prefer", prefer)];
        let (status, _, answer) = ask(&service, "a", method, &format!("/rest/v1/{path}"), &headers, body).await;
        let (what, answer) = (format!("{method} {path} {prefer}"), value(&answer));
        assert_eq!((status, &answer["code"]), (406, &json!("PGRST116")), "{what}: {answer}");
        assert_eq!(answer["message"], "Cannot coerce the result to a single JSON object", "{what}");
        assert_eq!(answer["details"], json!(format!("The result contains {rows} rows")), "{what}");
        assert_eq!(state(&mut admin, schema).await, before, "{what}: nothing of it stays");
    }
    for (method, path, prefer, body, said) in [
        ("PATCH", "tasks?id=eq.4", "", change, (204, json!(""))),
        ("PATCH", "tasks?id=eq.4&select=id,title", "return=representation", change, (200, json!({"id":4,"title":"x"}))),
        ("POST", "tasks", "", r#"{"id":5}"#, (201, json!(""))),
        ("POST", "tasks?select=id,team", "return=representation", r#"{"id":6}"#, (201, json!({"id":6,"team":2}))),
        ("POST", "tasks", "resolution=merge-duplicates", r#"{"id":6,"team":9}"#, (200, json!(""))),
        ("DELETE", "tasks?id=eq.6&select=team", "return=representation", "", (200, json!({"team":9}))),
        ("POST", "rpc/add?select=id", "", r#"{"n":1}"#, (200, json!({"id":6}))),
        // One row by its type.
        ("POST", "rpc/add_one?select=id", "", "{}", (200, json!({"id":7}))),
    ] {
        let headers = [OBJECT, ("prefer", prefer)];
        let (status, head, answer) = ask(&service, "a", method, &format!("/rest/v1/{path}"), &headers, body).await;
        assert_eq!((status, value(&answer)), said, "{method} {path} {prefer}");
        let object = head.get("content-type").is_none_or(|t| t.as_bytes().starts_with(OBJECT.1.as_bytes()));
        assert!(object, "{method} {path} {prefer}: {head:?}");
    }
    // The upsert is noted twice, as an insert and as an update.
    let end = "(1,7,a) (2,7,b) (3,7,c) (4,1,x) (5,2,) (6,2,) (7,2,) noted: 9";
    assert_eq!(state(&mut admin, schema).await, end);
}

#[tokio::test]
async fn no_more_rows_change_than_the_request_allows() {
    let schema = "row_most";
    let Some((mut admin, service)) = project(schema, &tables(schema), 2).await else { return };
    let before = state(&mut admin, schema).await;
    let change = r#"{"title":"x"}"#;
    let exceeds = "Query result exceeds max-affected preference constraint";
    let returns_one = "Function must return SETOF or TABLE when max-affected preference is used with handling=strict";
    let invalid = "Invalid preferences given with handling=strict";
    for (method, path, prefer, body, code, message, details) in [
        ("PATCH", "tasks?team=eq.7", "max-affected=2", change, "PGRST124", exceeds, json!("The query affects 3 rows")),
        (
            "PATCH",
            "tasks?team=eq.7&select=id",
            "return=representation, max-affected=0",
            change,
            "PGRST124",
            exceeds,
            json!("The query affects 3 rows"),
        ),
        ("DELETE", "tasks?team=eq.7", "max-affected=2", "", "PGRST124", exceeds, json!("The query affects 3 rows")),
        ("POST", "rpc/add", "max-affected=1", r#"{"n":2}"#, "PGRST124", exceeds, json!("The query affects 2 rows")),
        ("GET", "rpc/of_team?n=7", "max-affected=2", "", "PGRST124", exceeds, json!("The query affects 3 rows")),
        ("POST", "rpc/add_one", "max-affected=9", "{}", "PGRST128", returns_one, json!(null)),
        (
            "PATCH",
            "tasks?team=eq.7",
            "max-affected=many",
            change,
            "PGRST122",
            invalid,
            json!("Invalid preferences: max-affected=many"),
        ),
        (
            "PATCH",
            "tasks?team=eq.7",
            "tx=rollback, max-affected=9, count=planned",
            change,
            "PGRST122",
            invalid,
            json!("Invalid preferences: tx=rollback, count=planned"),
        ),
    ] {
        let headers = [("prefer", "handling=strict"), ("prefer", prefer)];
        let (status, _, answer) = ask(&service, "a", method, &format!("/rest/v1/{path}"), &headers, body).await;
        let (what, answer) = (format!("{method} {path} {prefer}"), value(&answer));
        assert_eq!((status, &answer["code"]), (400, &json!(code)), "{what}: {answer}");
        assert_eq!((&answer["message"], &answer["details"]), (&json!(message), &details), "{what}");
        assert_eq!(state(&mut admin, schema).await, before, "{what}: nothing of it stays");
    }
    // One object, and no more than so many: the first is said first.
    let headers = [OBJECT, ("prefer", "handling=strict, max-affected=2")];
    let (status, _, _) = ask(&service, "a", "PATCH", "/rest/v1/tasks?team=eq.7", &headers, change).await;
    assert_eq!(status, 406);
    let headers = [OBJECT, ("prefer", "handling=strict, max-affected=0")];
    let (status, _, _) = ask(&service, "a", "PATCH", "/rest/v1/tasks?id=eq.1", &headers, change).await;
    assert_eq!(status, 400);
    assert_eq!(state(&mut admin, schema).await, before);

    for (method, path, prefer, body, status) in [
        ("PATCH", "tasks?team=eq.7", "handling=strict, max-affected=3", change, 204),
        ("DELETE", "tasks?id=eq.1", "handling=strict, max-affected=3", "", 204),
        ("POST", "rpc/add", "handling=strict, max-affected=2", r#"{"n":2}"#, 200),
        // Not strict: passed over, with everything else that is not known.
        ("PATCH", "tasks?team=eq.7", "max-affected=1", r#"{"title":"y"}"#, 204),
        ("DELETE", "tasks?team=eq.7", "handling=lenient, max-affected=1, nonsense", "", 204),
        ("POST", "rpc/add_one", "max-affected=0", "{}", 200),
        // It says nothing of an insert.
        ("POST", "tasks", "handling=strict, max-affected=1", r#"[{"id":8},{"id":9}]"#, 201),
    ] {
        let headers = [("prefer", prefer)];
        let (said, _, answer) = ask(&service, "a", method, &format!("/rest/v1/{path}"), &headers, body).await;
        assert_eq!(said, status, "{method} {path} {prefer}: {}", value(&answer));
    }
    let end = "(4,1,d) (5,2,) (6,2,) (7,2,) (8,2,) (9,2,) noted: 7";
    assert_eq!(state(&mut admin, schema).await, end);
}

#[tokio::test]
async fn a_write_says_how_many_rows_it_had() {
    let schema = "row_count";
    let Some((mut admin, service)) = project(schema, &tables(schema), 2).await else { return };
    let change = r#"{"title":"x"}"#;
    let nine = r#"[{"id":9,"team":7},{"id":10,"team":7}]"#;
    for (method, path, prefer, body, status, range) in [
        ("POST", "tasks", "", r#"{"id":5}"#, 201, "*/*"),
        ("POST", "tasks", "count=exact", r#"[{"id":6},{"id":7}]"#, 201, "*/2"),
        ("POST", "tasks?select=id", "count=exact, return=representation", r#"{"id":8}"#, 201, "*/1"),
        ("POST", "tasks", "count=exact, resolution=merge-duplicates", nine, 201, "*/2"),
        ("POST", "tasks", "count=exact, resolution=merge-duplicates", nine, 200, "*/2"),
        ("POST", "tasks", "resolution=merge-duplicates", nine, 200, "*/*"),
        ("POST", "tasks", "count=exact, resolution=ignore-duplicates", r#"[{"id":9},{"id":11}]"#, 201, "*/1"),
        ("POST", "tasks?columns=id,team", "count=exact, missing=default", r#"[{"id":12},{"id":13}]"#, 201, "*/2"),
        (
            "POST",
            "tasks?columns=id,team",
            "count=exact, missing=default",
            r#"[{"id":14},{"id":15,"team":1}]"#,
            201,
            "*/2",
        ),
        ("POST", "tasks?columns=id,team", "missing=default", r#"[{"id":16},{"id":17,"team":1}]"#, 201, "*/*"),
        ("PATCH", "tasks?team=eq.7", "", change, 204, "0-4/*"),
        ("PATCH", "tasks?team=eq.7", "count=exact", change, 204, "0-4/5"),
        ("PATCH", "tasks?team=eq.7", "count=exact, handling=strict, max-affected=5", change, 204, "0-4/5"),
        ("PATCH", "tasks?team=eq.7&select=id", "count=exact, return=representation", change, 200, "0-4/5"),
        ("PATCH", "tasks?id=eq.99", "", change, 204, "*/*"),
        ("PATCH", "tasks?id=eq.99", "count=exact", change, 204, "*/0"),
        ("PATCH", "tasks?id=eq.1", "count=exact", "{}", 204, "*/0"),
        ("DELETE", "tasks?id=eq.1", "", "", 204, "*/*"),
        ("DELETE", "tasks?id=in.(2,3)", "count=exact", "", 204, "*/2"),
        ("DELETE", "tasks?id=in.(4,5)&select=id", "count=exact, return=representation", "", 200, "*/2"),
        ("DELETE", "tasks?id=eq.99", "count=exact", "", 204, "*/0"),
    ] {
        let headers = [("prefer", prefer)];
        let (said, head, answer) = ask(&service, "a", method, &format!("/rest/v1/{path}"), &headers, body).await;
        let said = (said, head.get("content-range").and_then(|v| v.to_str().ok()));
        assert_eq!(said, (status, Some(range)), "{method} {path} {prefer}: {}", value(&answer));
    }
    let object = [OBJECT, ("prefer", "count=exact")];
    let (status, head, _) = ask(&service, "a", "PATCH", "/rest/v1/tasks?id=eq.6", &object, change).await;
    assert_eq!((status, head["content-range"].to_str().unwrap()), (204, "0-0/1"));
    let left = state(&mut admin, schema).await;
    assert!(left.starts_with("(6,2,x) (7,2,) (8,2,) (9,7,x) (10,7,x) (11,2,) (12,2,)"), "{left}");
}

#[tokio::test]
async fn a_counted_call_runs_its_function_once() {
    let schema = "row_once";
    let Some((mut admin, service)) = project(schema, &tables(schema), 2).await else { return };
    for (method, path, prefer, body, status, range, said) in [
        ("POST", "add?select=id", "count=exact", r#"{"n":2}"#, 200, "0-1/2", json!([{"id":5},{"id":6}])),
        ("POST", "add?select=id&limit=1", "count=exact", r#"{"n":2}"#, 206, "0-0/2", json!([{"id":7}])),
        ("POST", "add?select=id&id=gt.9", "count=exact", r#"{"n":2}"#, 200, "0-0/1", json!([{"id":10}])),
        ("POST", "add", "count=exact", r#"{"n":0}"#, 200, "*/0", json!([])),
        ("POST", "add_one?select=id", "count=exact", "{}", 200, "0-0/1", json!({"id":11})),
        // The rows are there: a page past them is empty, and no error.
        ("POST", "add?offset=9", "count=exact", r#"{"n":2}"#, 200, "*/2", json!([])),
        ("GET", "of_team?n=7&select=id&limit=2", "count=exact", "", 206, "0-1/3", json!([{"id":1},{"id":2}])),
        ("GET", "of_team?n=7&select=id&offset=2", "count=exact", "", 206, "2-2/3", json!([{"id":3}])),
        ("GET", "of_team?n=7&select=id&limit=2", "", "", 200, "0-1/*", json!([{"id":1},{"id":2}])),
    ] {
        let headers = [("prefer", prefer)];
        let (code, head, answer) = ask(&service, "a", method, &format!("/rest/v1/rpc/{path}"), &headers, body).await;
        let what = format!("{method} {path} {prefer}");
        assert_eq!((code, value(&answer)), (status, said), "{what}");
        assert_eq!(head["content-range"].to_str().unwrap(), range, "{what}");
    }
    let counted = [("prefer", "count=exact")];
    // Nothing can have changed: by GET, or by POST a function that only reads.
    for (method, path, body) in [("GET", "of_team?n=7&offset=9", ""), ("POST", "of_team?offset=9", r#"{"n":7}"#)] {
        let (status, head, _) = ask(&service, "a", method, &format!("/rest/v1/rpc/{path}"), &counted, body).await;
        assert_eq!((status, head["content-range"].to_str().unwrap()), (416, "*/3"), "{method} {path}");
    }
    let added = "(5,2,) (6,2,) (7,2,) (8,2,) (9,2,) (10,2,) (11,2,) (12,2,) (13,2,) noted: 6";
    assert_eq!(state(&mut admin, schema).await, format!("(1,7,a) (2,7,b) (3,7,c) (4,1,d) {added}"));
}

#[tokio::test]
async fn a_set_of_values_is_a_page_as_rows_are() {
    let schema = "row_values";
    // A domain over a row has no columns that the catalogue names: each of the set is one value, the whole row.
    let sql = format!(
        "CREATE TYPE pair AS (s int, f text); CREATE DOMAIN checked AS pair CHECK ((VALUE).s > 0); \
         CREATE FUNCTION pairs(n int) RETURNS SETOF checked LANGUAGE sql IMMUTABLE AS \
           $$SELECT (g, 'x')::{schema}.checked FROM generate_series(1, n) g$$; \
         CREATE FUNCTION words() RETURNS SETOF text LANGUAGE sql IMMUTABLE AS $$VALUES ('a'), (NULL)$$; {}",
        tables(schema)
    );
    let Some((_admin, service)) = project(schema, &sql, 1).await else { return };
    for (method, path, prefer, body, status, range, said) in [
        ("GET", "numbers?n=3", "", "", 200, "0-2/*", json!([1, 2, 3])),
        ("GET", "numbers?n=5&limit=2", "", "", 200, "0-1/*", json!([1, 2])),
        ("GET", "numbers?n=5&limit=2&offset=1", "count=exact", "", 206, "1-2/5", json!([2, 3])),
        ("POST", "numbers?offset=3", "", r#"{"n":5}"#, 200, "3-4/*", json!([4, 5])),
        ("POST", "numbers", "count=exact", r#"{"n":2}"#, 200, "0-1/2", json!([1, 2])),
        ("GET", "numbers?n=0", "count=exact", "", 200, "*/0", json!([])),
        ("GET", "pairs?n=2", "", "", 200, "0-1/*", json!([{"s":1,"f":"x"},{"s":2,"f":"x"}])),
        ("GET", "pairs?n=2&offset=1", "count=exact", "", 206, "1-1/2", json!([{"s":2,"f":"x"}])),
        ("GET", "words", "", "", 200, "0-1/*", json!(["a", null])),
        ("GET", "words", "count=exact", "", 200, "0-1/2", json!(["a", null])),
        // No more than the project's `max_rows`.
        ("GET", "numbers?n=1500", "count=exact", "", 206, "0-999/1500", json!((1..=1000).collect::<Vec<i32>>())),
    ] {
        let headers = [("prefer", prefer)];
        let (code, head, answer) = ask(&service, "a", method, &format!("/rest/v1/rpc/{path}"), &headers, body).await;
        let what = format!("{method} {path} {prefer}");
        assert_eq!((code, value(&answer)), (status, said), "{what}");
        assert_eq!(head["content-range"].to_str().unwrap(), range, "{what}");
    }
    let counted = [("prefer", "count=exact")];
    let (status, _, _) = ask(&service, "a", "GET", "/rest/v1/rpc/numbers?n=5&offset=9", &counted, "").await;
    assert_eq!(status, 416);
}

#[tokio::test]
async fn a_write_that_got_no_answer_says_so() {
    let schema = "row_lost";
    let ends = "LANGUAGE sql SECURITY DEFINER AS $$SELECT pg_terminate_backend(pg_backend_pid())::int$$";
    let sql = format!(
        "CREATE FUNCTION ends() RETURNS int VOLATILE {ends}; CREATE FUNCTION ends_reading() RETURNS int STABLE {ends}; {}",
        tables(schema)
    );
    let Some((mut admin, service)) = project(schema, &sql, 1).await else { return };
    let before = state(&mut admin, schema).await;
    let unknown =
        "The connection to the database ended before it answered: it is not known whether the change was made";
    // Whoever is told to come back does the same again. That is for what only reads.
    for (method, path, retry, message) in [
        ("POST", "ends", None, unknown),
        ("POST", "ends_reading", Some("1"), "The database is not available now"),
        ("GET", "ends", Some("1"), "The database is not available now"),
    ] {
        let body = if method == "GET" { "" } else { "{}" };
        let (status, head, answer) = ask(&service, "a", method, &format!("/rest/v1/rpc/{path}"), &[], body).await;
        let (what, answer) = (format!("{method} {path}"), value(&answer));
        assert_eq!((status, &answer["code"]), (503, &json!("PGRST001")), "{what}: {answer}");
        assert_eq!(answer["message"], message, "{what}");
        assert_eq!(head.get("retry-after").and_then(|v| v.to_str().ok()), retry, "{what}");
    }
    let (status, _, _) = ask(&service, "a", "POST", "/rest/v1/rpc/add", &[], r#"{"n":1}"#).await;
    assert_eq!(status, 200, "the next one has a connection");
    assert_ne!(state(&mut admin, schema).await, before);
}
