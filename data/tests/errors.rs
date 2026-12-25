//! What a caller is told of a database error, against a real Postgres (`OXA_DATA_TEST_PG`, as `common`): nobody
//! sees a value of a row that they cannot read, and everybody sees what their own request got wrong.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{SECRET, ask, project, value};
use serde_json::{Value, json};

/// It stands in a table that no visitor may read. Everything here that casts it makes Postgres quote it.
const HIDDEN: &str = "a-hidden-value";

/// `error`'s fields as the API answers them.
fn said(error: &Value) -> [&Value; 4] {
    ["code", "message", "details", "hint"].map(|f| &error[f])
}

#[tokio::test]
async fn a_stored_value_is_in_no_visitors_error() {
    let sql = "CREATE TABLE secrets (id int PRIMARY KEY, value text); INSERT INTO secrets VALUES (1, 'a-hidden-value'); \
        CREATE FUNCTION hidden() RETURNS text LANGUAGE sql STABLE SECURITY DEFINER \
          AS $$SELECT value FROM err_hidden.secrets$$; \
        CREATE TABLE policed (id int, kind text); INSERT INTO policed VALUES (1, 'a-hidden-value'); \
        ALTER TABLE policed ENABLE ROW LEVEL SECURITY; CREATE POLICY casts ON policed USING (kind::int > 0); \
        GRANT SELECT (id) ON policed TO anon, authenticated; \
        CREATE TABLE opened (id int); INSERT INTO opened VALUES (1); ALTER TABLE opened ENABLE ROW LEVEL SECURITY; \
        CREATE POLICY everyone ON opened USING (true); \
        CREATE VIEW viewed WITH (security_invoker = true) AS SELECT id, err_hidden.hidden()::int AS n FROM opened; \
        CREATE FUNCTION called() RETURNS int LANGUAGE sql SECURITY DEFINER \
          AS $$SELECT value::int FROM err_hidden.secrets$$; \
        CREATE FUNCTION named() RETURNS int LANGUAGE plpgsql SECURITY DEFINER AS $$DECLARE n int; BEGIN \
          EXECUTE 'SELECT 1 FROM ' || quote_ident(err_hidden.hidden()) INTO n; RETURN n; END$$; \
        CREATE FUNCTION asserted() RETURNS int LANGUAGE plpgsql SECURITY DEFINER \
          AS $$BEGIN ASSERT false, err_hidden.hidden(); RETURN 1; END$$; \
        CREATE FUNCTION most() RETURNS int LANGUAGE plpgsql STABLE SECURITY DEFINER \
          AS $$BEGIN RETURN err_hidden.hidden()::int; END$$; \
        CREATE TABLE planned (id int); ALTER TABLE planned ENABLE ROW LEVEL SECURITY; \
        CREATE POLICY estimated ON planned USING (id < err_hidden.most()); \
        CREATE DOMAIN checked AS text CHECK (length(VALUE) < err_hidden.hidden()::int); \
        CREATE TABLE domained (id int, v checked); ALTER TABLE domained ENABLE ROW LEVEL SECURITY; \
        CREATE POLICY everyone ON domained USING (true) WITH CHECK (true); GRANT INSERT ON domained TO anon; \
        GRANT SELECT ON opened, viewed, planned, domained TO anon, authenticated, service_role; \
        GRANT EXECUTE ON FUNCTION called(), named(), asserted() TO anon, authenticated, service_role";
    let Some((mut admin, service)) = project("err_hidden", sql, 1).await else { return };

    // Planning alone runs what a condition compares with: the table is empty, and nothing is executed here. So an
    // error before the end of `Bind` can quote a stored value too.
    let explain = "BEGIN; SET LOCAL ROLE anon; EXPLAIN SELECT id FROM err_hidden.planned";
    let raw = admin.simple(explain).await.unwrap().expect("the function runs in planning");
    assert_eq!(raw.message, format!("invalid input syntax for type integer: \"{HIDDEN}\""));
    common::run_sql(&mut admin, "ROLLBACK").await;

    let integer = "invalid input syntax for type integer";
    for (what, method, uri, body, status, code, message) in [
        ("a policy", "GET", "/rest/v1/policed?select=id", "", 400, "22P02", integer),
        ("a view", "GET", "/rest/v1/viewed", "", 400, "22P02", integer),
        ("a function", "POST", "/rest/v1/rpc/called", "{}", 400, "22P02", integer),
        ("a policy, in planning", "GET", "/rest/v1/planned", "", 400, "22P02", integer),
        ("a domain, in reading a filter", "GET", "/rest/v1/domained?v=eq.x", "", 400, "22P02", integer),
        ("a domain, in reading a body", "POST", "/rest/v1/domained", r#"{"id":1,"v":"x"}"#, 400, "22P02", integer),
        ("a statement of a function's own", "POST", "/rest/v1/rpc/named", "{}", 404, "42P01", "undefined table"),
        ("an assertion", "POST", "/rest/v1/rpc/asserted", "{}", 500, "P0004", "assert failure"),
    ] {
        let (got, _, answer) = ask(&service, "a", method, uri, &[], body).await;
        let e = value(&answer);
        assert_eq!(
            (got, said(&e)),
            (status, [&json!(code), &json!(message), &Value::Null, &Value::Null]),
            "{what}: {e}"
        );
        assert!(!String::from_utf8_lossy(&answer).contains("hidden-value"), "{what}: {e}");
    }
    // The project's own server sees all of it.
    for (method, uri) in [("GET", "/rest/v1/viewed"), ("POST", "/rest/v1/rpc/called"), ("POST", "/rest/v1/rpc/named")] {
        let (_, _, answer) = ask(&service, "a", method, uri, &[("apikey", SECRET)], "").await;
        let e = value(&answer);
        assert!(e["message"].as_str().is_some_and(|m| m.contains(HIDDEN)), "{uri}: {e}");
    }
}

#[tokio::test]
async fn what_a_request_got_wrong_is_told() {
    let sql = "CREATE TYPE mood AS ENUM ('glad', 'sad'); \
        CREATE TABLE notes (id int PRIMARY KEY, owner uuid, mood mood, short varchar(5), at timestamptz, \
          n int CONSTRAINT small CHECK (n < 10), code text UNIQUE); INSERT INTO notes (id, code) VALUES (1, 'one'), (2, 'two'); \
        CREATE TABLE replies (id int PRIMARY KEY, note int CONSTRAINT to_note REFERENCES notes); INSERT INTO replies VALUES (1, 1); \
        ALTER TABLE notes ENABLE ROW LEVEL SECURITY; ALTER TABLE replies ENABLE ROW LEVEL SECURITY; \
        CREATE POLICY everyone ON notes USING (true) WITH CHECK (n IS DISTINCT FROM 7); \
        CREATE POLICY everyone ON replies USING (true); \
        CREATE FUNCTION slow() RETURNS int LANGUAGE sql AS $$SELECT 1 FROM pg_sleep(9)$$; \
        GRANT ALL ON notes, replies TO anon, service_role; GRANT EXECUTE ON FUNCTION slow() TO anon";
    let Some((_admin, service)) = project("err_wrong", sql, 2).await else { return };

    // A filter's value is the request's own, so the sentence quotes it.
    for (filter, code, message) in [
        ("id=eq.abc", "22P02", "invalid input syntax for type integer: \"abc\""),
        ("owner=eq.undefined", "22P02", "invalid input syntax for type uuid: \"undefined\""),
        ("id=in.(1,x)", "22P02", "invalid input syntax for type integer: \"x\""),
        ("id=eq.99999999999", "22003", "value \"99999999999\" is out of range for type integer"),
        ("at=gt.yesterdayish", "22007", "invalid input syntax for type timestamp with time zone: \"yesterdayish\""),
        // A type of the project's own may run its functions, so the value stays out.
        ("mood=eq.angry", "22P02", "invalid input value for enum mood"),
    ] {
        let (status, _, answer) = ask(&service, "a", "GET", &format!("/rest/v1/notes?{filter}"), &[], "").await;
        let e = value(&answer);
        assert_eq!(
            (status, said(&e)),
            (400, [&json!(code), &json!(message), &Value::Null, &Value::Null]),
            "{filter}: {e}"
        );
    }

    // A body's value is read while the statement runs, beside stored ones: the sentence without it.
    for (body, code, message) in [
        (r#"{"id":"abc"}"#, "22P02", "invalid input syntax for type integer"),
        (r#"{"id":3,"owner":"nobody"}"#, "22P02", "invalid input syntax for type uuid"),
        (r#"{"id":3,"at":"2024-13-45"}"#, "22008", "date/time field value out of range"),
        (r#"{"id":3,"short":"much too long"}"#, "22001", "value too long for type character varying(5)"),
        (r#"{"id":99999999999}"#, "22003", "value is out of range for type integer"),
    ] {
        let (status, _, answer) = ask(&service, "a", "POST", "/rest/v1/notes", &[], body).await;
        let e = value(&answer);
        assert_eq!(
            (status, said(&e)),
            (400, [&json!(code), &json!(message), &Value::Null, &Value::Null]),
            "{body}: {e}"
        );
    }

    // A constraint: Postgres' own sentence, which `service_role` gets with its details.
    for (method, uri, body, status, code) in [
        ("POST", "/rest/v1/notes", r#"{"id":1}"#, 409, "23505"),
        ("POST", "/rest/v1/notes", r#"{"id":3,"code":"one"}"#, 409, "23505"),
        ("POST", "/rest/v1/notes", r#"{"id":null}"#, 400, "23502"),
        ("POST", "/rest/v1/notes", r#"{"id":3,"n":50}"#, 400, "23514"),
        ("POST", "/rest/v1/replies", r#"{"id":2,"note":99}"#, 409, "23503"),
        ("DELETE", "/rest/v1/notes?id=eq.1", "", 409, "23503"),
    ] {
        let (got, _, answer) = ask(&service, "a", method, uri, &[], body).await;
        let e = value(&answer);
        assert_eq!(
            (got, &e["code"], &e["details"], &e["hint"]),
            (status, &json!(code), &Value::Null, &Value::Null),
            "{e}"
        );
        let (_, _, whole) = ask(&service, "a", method, uri, &[("apikey", SECRET)], body).await;
        let whole = value(&whole);
        assert_eq!(e["message"], whole["message"], "{uri} {body}");
        assert!(whole["details"].is_string(), "{whole}");
    }

    // Names of the schema, and Postgres' own words.
    for (method, uri, body, status, code, message) in [
        (
            "POST",
            "/rest/v1/notes",
            r#"{"id":4,"n":7}"#,
            401,
            "42501",
            "new row violates row-level security policy for table \"notes\"",
        ),
        ("POST", "/rest/v1/rpc/slow", "{}", 500, "57014", "canceling statement due to statement timeout"),
    ] {
        let (got, _, answer) = ask(&service, "a", method, uri, &[], body).await;
        let e = value(&answer);
        assert_eq!((got, said(&e)), (status, [&json!(code), &json!(message), &Value::Null, &Value::Null]), "{e}");
    }
}

#[tokio::test]
async fn an_authors_words_go_out_unchanged() {
    let sql = "CREATE FUNCTION says(code text) RETURNS int LANGUAGE plpgsql AS $$BEGIN \
          RAISE EXCEPTION 'No seats left' USING ERRCODE = code, DETAIL = 'Row 7', HINT = 'Try another day'; END$$; \
        GRANT EXECUTE ON FUNCTION says(text) TO anon";
    let Some((_admin, service)) = project("err_own", sql, 1).await else { return };
    let own = [json!("No seats left"), json!("Row 7"), json!("Try another day")];
    for (code, status, unchanged) in [
        ("P0001", 400, true),
        ("PT402", 402, true),
        // Not a status that an error has.
        ("PT204", 500, true),
        ("PT1XX", 500, true),
        ("OX001", 400, true),
        // Postgres' own code: its condition.
        ("42501", 401, false),
    ] {
        let (got, _, answer) =
            ask(&service, "a", "POST", "/rest/v1/rpc/says", &[], format!(r#"{{"code":"{code}"}}"#)).await;
        let e = value(&answer);
        assert_eq!((got, &e["code"]), (status, &json!(code)), "{e}");
        if unchanged {
            assert_eq!([&e["message"], &e["details"], &e["hint"]], own.each_ref(), "{code}");
        } else {
            assert_eq!(said(&e)[1..], [&json!("insufficient privilege"), &Value::Null, &Value::Null], "{code}");
        }
    }
}
