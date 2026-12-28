//! The Data API in a database of the test Postgres, as the agent sets it up: with the agent's own SQL
//! (tests/fixtures/data_api.sql, written by scripts/agent_sql.py), so that the tests meet its real event triggers.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use sqlx::PgConnection;

const SQL: &str = include_str!("../fixtures/data_api.sql");
const MESSAGES: &str = include_str!("../fixtures/messages.sql");

/// The roles, which all databases of the cluster share. Nobody logs in as one of them here.
const ROLES: [(&str, &str); 6] = [
    ("anon", ""),
    ("authenticated", ""),
    ("service_role", "BYPASSRLS"),
    ("authenticator", ""),
    ("oxa_service", ""),
    ("oxa_messages", "BYPASSRLS"),
];

/// Creates those of the roles that are not there; other tests may do the same right now.
pub async fn roles(db: &mut PgConnection) {
    for (role, more) in ROLES {
        run(
            db,
            &format!(
                "DO $$ BEGIN CREATE ROLE {role} NOLOGIN NOINHERIT {more}; \
                 EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$"
            ),
        )
        .await;
    }
}

/// Switches the Data API on for `schemas` in the database of `db`, a superuser's connection. The schema `public`
/// belongs to the role `migration` from here on, as in every project's database.
pub async fn switch_on(db: &mut PgConnection, migration: &str, schemas: &[&str]) {
    roles(db).await;
    let list: Vec<String> = schemas.iter().map(|s| format!("'{s}'")).collect();
    let list = list.join(", ");
    run(
        db,
        &format!(
            "BEGIN; SET LOCAL event_triggers = off; \
             CREATE SCHEMA IF NOT EXISTS _platform; CREATE SCHEMA IF NOT EXISTS extensions; \
             ALTER SCHEMA public OWNER TO {migration}; \
             REVOKE ALL ON SCHEMA _platform, public FROM PUBLIC; GRANT USAGE ON SCHEMA extensions TO PUBLIC; \
             DO $$ BEGIN EXECUTE format('ALTER DATABASE %I SET search_path = \"$user\", public, extensions', \
                                        current_database()); END $$;\n\
             {SQL}\n\
             DO $$ BEGIN \
                 INSERT INTO _platform.data_api DEFAULT VALUES ON CONFLICT DO NOTHING; \
                 UPDATE _platform.data_api SET enabled = true, schemas = ARRAY[{list}]::text[]; \
                 PERFORM _platform.data_api_sync(true); \
             END $$; COMMIT;"
        ),
    )
    .await;
}

/// What the agent sets up after it: the schema `realtime`, whose table belongs to the role `migration`.
pub async fn messages(db: &mut PgConnection, migration: &str) {
    let sql = MESSAGES
        .replace("OWNER TO migration;", &format!("OWNER TO {migration};"))
        .replace("TO app;", &format!("TO {migration};"));
    run(db, &format!("BEGIN; SET LOCAL event_triggers = off; {sql} COMMIT;")).await;
}

async fn run(db: &mut PgConnection, sql: &str) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_owned())).execute(db).await.unwrap();
}
