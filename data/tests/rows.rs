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
