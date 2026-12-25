//! What a project's extensions bring is found without their schema: `citext` compares as in the app's own queries, and a
//! function that sets no `search_path` finds the operators that it was written with.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{admin, ask, pg, project, run_sql, value};
use serde_json::json;

/// As the node's agent sets it up: everybody may use them, and only the superuser makes anything there.
const EXTENSIONS: &str = "CREATE SCHEMA IF NOT EXISTS extensions; GRANT USAGE ON SCHEMA extensions TO PUBLIC; \
    CREATE EXTENSION IF NOT EXISTS citext WITH SCHEMA extensions; \
    CREATE EXTENSION IF NOT EXISTS pg_trgm WITH SCHEMA extensions";

const SETUP: &str = "\
    CREATE TABLE people (id int PRIMARY KEY, email extensions.citext NOT NULL); \
    INSERT INTO people VALUES (1, 'Ada@x.test'), (2, 'bob@x.test'); \
    ALTER TABLE people ENABLE ROW LEVEL SECURITY; CREATE POLICY everyone ON people USING (true); \
    GRANT SELECT ON people TO anon; \
    CREATE FUNCTION nearest(word text) RETURNS text LANGUAGE plpgsql STABLE AS $f$BEGIN \
        RETURN (SELECT p.email::text FROM ext_found.people p ORDER BY p.email::text <-> word LIMIT 1); END$f$; \
    GRANT EXECUTE ON FUNCTION nearest(text) TO anon";

#[tokio::test]
async fn what_an_extension_brings_is_found() {
    let Some(addr) = pg() else { return };
    run_sql(&mut admin(&addr).await, EXTENSIONS).await;
    let Some((_admin, service)) = project("ext_found", SETUP, 2).await else { return };

    let mut wrong = Vec::new();
    for (filter, id) in [
        ("eq.ada@X.test", 1),
        ("neq.ADA@x.test", 2),
        ("in.(ADA@X.TEST,nobody@x.test)", 1),
        ("like.ADA*", 1),
        ("isdistinct.ADA@x.test", 2),
    ] {
        let uri = format!("/rest/v1/people?select=id&email={filter}");
        let (status, _, body) = ask(&service, "a", "GET", &uri, &[], "").await;
        let found = (status, value(&body));
        if found != (200, json!([{ "id": id }])) {
            wrong.push(format!("{filter}: {found:?}"));
        }
    }
    let (status, _, body) = ask(&service, "a", "POST", "/rest/v1/rpc/nearest", &[], r#"{"word":"ada"}"#).await;
    let called = (status, value(&body));
    if called != (200, json!("Ada@x.test")) {
        wrong.push(format!("nearest: {called:?}"));
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
