//! How long a statement may run (`docs/data-api.md` section 4), against a real Postgres (`OXA_DATA_TEST_PG`, as
//! `common`): the project's limit for each role, and in its place the one that a function sets for itself.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::time::{Duration, Instant};

use common::{SECRET, Signer, ask, pg, project, service_with, value};
use serde_json::{Value, json};

#[tokio::test]
async fn a_statement_runs_as_long_as_the_project_or_the_function_says() {
    let wait = "(s float8) RETURNS int LANGUAGE sql";
    let sleep = "AS $f$SELECT 1 FROM pg_sleep(s)$f$";
    let sql = format!(
        "CREATE FUNCTION wait{wait} {sleep}; CREATE FUNCTION patient{wait} SET statement_timeout = '3s' {sleep}; \
         CREATE FUNCTION hasty{wait} SET statement_timeout = 500 {sleep}; \
         CREATE FUNCTION endless{wait} SET statement_timeout = 0 {sleep}; \
         GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA time_limits TO anon, authenticated, service_role"
    );
    let Some((_admin, _)) = project("time_limits", &sql, 1).await else { return };
    let signer = Signer::new();
    let limits = json!({ "anon": 1000, "authenticated": 2000, "service_role": 4000 });
    let service = service_with(&pg().unwrap(), "time_limits", &["a"], 16, &signer, &limits);
    let token = format!("Bearer {}", signer.token("a", "{}"));

    let call = async |who: &str, function: &str, seconds: f64| -> (u16, Value, Duration) {
        let headers: Vec<(&str, &str)> = match who {
            "a user" => vec![("authorization", token.as_str())],
            "the server" => vec![("apikey", SECRET)],
            _ => Vec::new(),
        };
        let started = Instant::now();
        let body = json!({ "s": seconds }).to_string();
        let (status, _, answer) = ask(&service, "a", "POST", &format!("/rest/v1/rpc/{function}"), &headers, body).await;
        (status, value(&answer), started.elapsed())
    };
    // The connections are open and the schema is known before anything is timed.
    assert_eq!(call("a visitor", "wait", 0.0).await.0, 200);

    let (visitor, user, users, server, patient, hasty, endless) = tokio::join!(
        call("a visitor", "wait", 1.5),
        call("a user", "wait", 1.5),
        call("a user", "wait", 2.5),
        call("the server", "wait", 2.5),
        call("a visitor", "patient", 1.5),
        call("the server", "hasty", 1.5),
        call("a visitor", "endless", 1.5),
    );
    for (what, (status, answer, _)) in
        [("a user", &user), ("the server", &server), ("a longer one", &patient), ("one without", &endless)]
    {
        assert_eq!((*status, answer), (200, &json!(1)), "{what}");
    }
    for (what, (status, answer, took), limit) in
        [("a visitor", &visitor, 1000), ("a user", &users, 2000), ("a shorter one", &hasty, 500)]
    {
        assert_eq!((*status, &answer["code"]), (500, &json!("57014")), "{what}: {answer}");
        let (least, most) = (Duration::from_millis(limit), Duration::from_millis(limit + 900));
        assert!(*took >= least && *took < most, "{what}: {took:?}");
    }
}
