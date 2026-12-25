//! A database without room takes no writes (`default_transaction_read_only`, which the node's agent sets): the API says so
//! as the database does, and all that only reads is answered as before.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{ask, project, run_sql, value};
use serde_json::{Value, json};

const SETUP: &str = "\
    CREATE TABLE notes (id int PRIMARY KEY, body text); INSERT INTO notes VALUES (1, 'one'); \
    ALTER TABLE notes ENABLE ROW LEVEL SECURITY; \
    CREATE POLICY everyone ON notes USING (true) WITH CHECK (true); \
    GRANT SELECT, INSERT, UPDATE, DELETE ON notes TO anon; \
    CREATE FUNCTION how_many() RETURNS bigint LANGUAGE sql AS $f$SELECT count(*) FROM full_db.notes$f$; \
    CREATE FUNCTION note(body text) RETURNS void LANGUAGE sql AS $f$INSERT INTO full_db.notes VALUES (9, body)$f$; \
    GRANT EXECUTE ON FUNCTION how_many(), note(text) TO anon";

/// As the agent does it: the sessions begin again with the new default.
fn room(is: bool) -> String {
    let change = if is { "RESET default_transaction_read_only" } else { "SET default_transaction_read_only = on" };
    format!(
        "ALTER DATABASE postgres {change}; \
         SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = 'oxa-data-test'"
    )
}

#[tokio::test]
async fn a_database_without_room_goes_on_reading() {
    let Some((mut admin, service)) = project("full_db", SETUP, 1).await else { return };
    let refused = |command: &str| {
        let message = format!("cannot execute {command} in a read-only transaction");
        (405, json!({ "code": "25006", "message": message, "details": null, "hint": null }))
    };
    let rows = json!([{ "id": 1, "body": "one" }]);
    let calls = [
        ("GET", "notes?order=id", "", (200, rows)),
        ("POST", "rpc/how_many", "{}", (200, json!(1))),
        ("GET", "rpc/how_many", "", (200, json!(1))),
        ("POST", "notes", r#"{"id":2,"body":"two"}"#, refused("INSERT")),
        ("PATCH", "notes?id=eq.1", r#"{"body":"new"}"#, refused("UPDATE")),
        ("DELETE", "notes?id=eq.1", "", refused("DELETE")),
        ("POST", "rpc/note", r#"{"body":"nine"}"#, refused("INSERT")),
        ("POST", "rpc/how_many", "{}", (200, json!(1))),
    ];

    run_sql(&mut admin, &room(false)).await;
    let mut wrong: Vec<(&str, &str, u16, Value)> = Vec::new();
    for (method, what, body, wanted) in calls {
        let (status, _, answer) = ask(&service, "a", method, &format!("/rest/v1/{what}"), &[], body).await;
        let answer = value(&answer);
        if (status, &answer) != (wanted.0, &wanted.1) {
            wrong.push((method, what, status, answer));
        }
    }
    // Before anything is asserted: the other tests have the same database.
    run_sql(&mut admin, &room(true)).await;
    // A read finds that its connection has ended and takes another one; a write would not be sent twice.
    ask(&service, "a", "GET", "/rest/v1/notes", &[], "").await;
    let (status, _, _) = ask(&service, "a", "POST", "/rest/v1/notes", &[], r#"{"id":2,"body":"two"}"#).await;
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert_eq!(status, 201, "with room again it writes");
}
