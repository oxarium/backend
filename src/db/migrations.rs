//! System migrations (database.md "Roles and schemas"): versioned SQL the
//! control plane owns for `_platform` and, in Workspace DBs, the locked
//! `auth`, `billing` and `ledger` schemas. The agent applies each through
//! `postgres.system_migration` in one transaction as superuser and records
//! it by name; every script is idempotent as well.

use crate::domain::DatabaseKind;

pub struct SystemMigration {
    pub name: &'static str,
    pub workspace_only: bool,
    /// Only for Workspace DBs of workspaces with end-user sign-in enabled
    /// (auth.md "Workspace DB changes").
    pub auth_only: bool,
    pub sql: &'static str,
}

pub const MIGRATIONS: &[SystemMigration] = &[
    SystemMigration {
        name: "0001_platform",
        workspace_only: false,
        auth_only: false,
        sql: r#"
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'oxarium_admin') THEN
        BEGIN
            CREATE ROLE oxarium_admin NOLOGIN;
        EXCEPTION WHEN duplicate_object OR unique_violation THEN
            NULL; -- created at the same moment by another database of this cluster
        END;
    END IF;
END
$$;
CREATE SCHEMA IF NOT EXISTS _platform AUTHORIZATION oxarium_admin;
ALTER SCHEMA _platform OWNER TO oxarium_admin;
REVOKE ALL ON SCHEMA _platform FROM PUBLIC;
CREATE TABLE IF NOT EXISTS _platform.migrations (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name       text NOT NULL UNIQUE CHECK (char_length(name) BETWEEN 1 AND 255),
    checksum   text,
    applied_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE _platform.migrations OWNER TO oxarium_admin;
REVOKE ALL ON _platform.migrations FROM PUBLIC;
GRANT USAGE ON SCHEMA _platform TO migration;
GRANT SELECT, INSERT ON _platform.migrations TO migration;
"#,
    },
    SystemMigration {
        name: "0002_workspace_schemas",
        workspace_only: true,
        auth_only: false,
        sql: r#"
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'oxarium_system') THEN
        BEGIN
            CREATE ROLE oxarium_system NOLOGIN;
        EXCEPTION WHEN duplicate_object OR unique_violation THEN
            NULL; -- created at the same moment by another database of this cluster
        END;
    END IF;
END
$$;
CREATE SCHEMA IF NOT EXISTS auth AUTHORIZATION oxarium_system;
CREATE SCHEMA IF NOT EXISTS billing AUTHORIZATION oxarium_system;
CREATE SCHEMA IF NOT EXISTS ledger AUTHORIZATION oxarium_system;
ALTER SCHEMA auth OWNER TO oxarium_system;
ALTER SCHEMA billing OWNER TO oxarium_system;
ALTER SCHEMA ledger OWNER TO oxarium_system;
REVOKE ALL ON SCHEMA auth, billing, ledger FROM PUBLIC;
CREATE OR REPLACE VIEW auth.users_view AS
    SELECT NULL::uuid AS id, NULL::text AS email, NULL::text AS name, NULL::timestamptz AS created_at
    WHERE false;
ALTER VIEW auth.users_view OWNER TO oxarium_system;
REVOKE ALL ON auth.users_view FROM PUBLIC;
CREATE SCHEMA IF NOT EXISTS shared AUTHORIZATION migration;
"#,
    },
    // The workspace reads its users (`auth.users_view`) in the table viewer
    // and SQL with or without end-user sign-in: USAGE on `auth` and SELECT
    // on that view, nothing else in `auth` (its tables stay unreachable).
    SystemMigration {
        name: "0003_workspace_users_view_read",
        workspace_only: true,
        auth_only: false,
        sql: r#"
DO $$
DECLARE
    r text;
BEGIN
    FOREACH r IN ARRAY ARRAY['readonly', 'app'] LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
            EXECUTE format('GRANT USAGE ON SCHEMA auth TO %I', r);
            EXECUTE format('GRANT SELECT ON auth.users_view TO %I', r);
        END IF;
    END LOOP;
END
$$;
"#,
    },
    SystemMigration {
        name: "auth_0001_platform_role",
        workspace_only: true,
        auth_only: true,
        sql: crate::enduser::schema::PLATFORM_ROLE_SQL,
    },
    SystemMigration {
        name: crate::enduser::schema::SCHEMA,
        workspace_only: true,
        auth_only: true,
        sql: crate::enduser::schema::SCHEMA_SQL,
    },
    SystemMigration {
        name: crate::enduser::schema::SIGN_IN,
        workspace_only: true,
        auth_only: true,
        sql: crate::enduser::schema::SIGN_IN_SQL,
    },
    SystemMigration {
        name: crate::enduser::schema::USERS,
        workspace_only: true,
        auth_only: true,
        sql: crate::enduser::schema::USERS_SQL,
    },
    SystemMigration {
        name: crate::enduser::schema::ACCOUNTS,
        workspace_only: true,
        auth_only: true,
        sql: crate::enduser::schema::ACCOUNTS_SQL,
    },
    SystemMigration {
        name: crate::enduser::schema::ACCOUNT_EVENTS,
        workspace_only: true,
        auth_only: true,
        sql: crate::enduser::schema::ACCOUNT_EVENTS_SQL,
    },
    SystemMigration {
        name: crate::enduser::schema::WITHDRAWN,
        workspace_only: true,
        auth_only: true,
        sql: crate::enduser::schema::WITHDRAWN_SQL,
    },
    SystemMigration {
        name: crate::enduser::schema::PREVIEW_METADATA,
        workspace_only: true,
        auth_only: true,
        sql: crate::enduser::schema::PREVIEW_METADATA_SQL,
    },
    SystemMigration {
        name: crate::enduser::schema::ADMIN,
        workspace_only: true,
        auth_only: true,
        sql: crate::enduser::schema::ADMIN_SQL,
    },
    SystemMigration {
        name: crate::enduser::schema::WRITERS,
        workspace_only: true,
        auth_only: true,
        sql: crate::enduser::schema::WRITERS_SQL,
    },
    SystemMigration {
        name: crate::enduser::schema::FACTORS,
        workspace_only: true,
        auth_only: true,
        sql: crate::enduser::schema::FACTORS_SQL,
    },
    SystemMigration {
        name: crate::enduser::schema::MOVED,
        workspace_only: true,
        auth_only: true,
        sql: crate::enduser::schema::MOVED_SQL,
    },
    SystemMigration {
        name: crate::enduser::schema::PASSKEYS,
        workspace_only: true,
        auth_only: true,
        sql: crate::enduser::schema::PASSKEYS_SQL,
    },
    SystemMigration {
        name: crate::enduser::schema::NOT_ME,
        workspace_only: true,
        auth_only: true,
        sql: crate::enduser::schema::NOT_ME_SQL,
    },
    // Ledger and Billing (billing.md): they need the `platform` role and
    // `auth.users`, so they follow the auth migrations and share their gate.
    SystemMigration {
        name: crate::billing::schema::LEDGER,
        workspace_only: true,
        auth_only: true,
        sql: crate::billing::schema::LEDGER_SQL,
    },
    SystemMigration {
        name: crate::billing::schema::LATEST,
        workspace_only: true,
        auth_only: true,
        sql: crate::billing::schema::BILLING_SQL,
    },
    // Every view of `auth`, `billing` and `ledger` is a security barrier:
    // its own conditions run before anything the reader adds to the query.
    // After the migrations that create them; a later `CREATE OR REPLACE
    // VIEW` of these must say `WITH (security_barrier = true)` again.
    SystemMigration {
        name: VIEWS_BARRIER,
        workspace_only: true,
        auth_only: true,
        sql: r#"
DO $$
DECLARE
    v record;
BEGIN
    FOR v IN SELECT n.nspname, c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
              WHERE c.relkind = 'v' AND n.nspname IN ('auth', 'billing', 'ledger') LOOP
        EXECUTE format('ALTER VIEW %I.%I SET (security_barrier = true)', v.nspname, v.relname);
    END LOOP;
END
$$;
"#,
    },
    SystemMigration {
        name: VIEWS_PROJECTS,
        workspace_only: true,
        auth_only: true,
        sql: crate::enduser::schema::PROJECT_VIEWS_SQL,
    },
    SystemMigration {
        name: VIEWS_PRODUCTION,
        workspace_only: true,
        auth_only: true,
        sql: crate::enduser::schema::PRODUCTION_VIEWS_SQL,
    },
    SystemMigration {
        name: PREVIEW_LEDGERS,
        workspace_only: true,
        auth_only: true,
        sql: crate::billing::schema::PREVIEW_LEDGERS_SQL,
    },
    SystemMigration {
        name: crate::enduser::schema::WITHDRAWN_VIEWS,
        workspace_only: true,
        auth_only: true,
        sql: crate::enduser::schema::WITHDRAWN_VIEWS_SQL,
    },
    SystemMigration {
        name: ENDED_ACCOUNTS,
        workspace_only: true,
        auth_only: true,
        sql: crate::billing::schema::ENDED_ACCOUNTS_SQL,
    },
];

/// Name of the migration that makes every platform view a security barrier.
pub const VIEWS_BARRIER: &str = "views_0001_barrier";
/// Name of the migration that shows a project only its own accounts.
pub const VIEWS_PROJECTS: &str = "views_0002_projects";
/// Name of the migration after which each login reads the payments of its own
/// kind of environment (`auth.project_roles.production_environment_id`).
pub const VIEWS_PRODUCTION: &str = "views_0003_production";
/// Name of the migration after which what an ended account leaves for the
/// books is under the ending's key (`auth_private.ended_accounts`), and the
/// project's views show the account's id for it. Billing waits for it.
pub const ENDED_ACCOUNTS: &str = "views_0006_ended_accounts";
/// Name of the migration that gives previews balances of their own
/// (`ledger.preview_accounts`, `ledger.preview_entries`). Previews' ledger
/// calls wait for it.
pub const PREVIEW_LEDGERS: &str = "views_0004_preview_ledgers";

/// The migrations a database of `kind` needs, in order (`auth`: the
/// workspace has end-user sign-in enabled). The Postgres of the apps needs none.
pub fn for_kind(kind: DatabaseKind, auth: bool) -> impl Iterator<Item = &'static SystemMigration> {
    MIGRATIONS.iter().filter(move |m| {
        kind != DatabaseKind::Apps && (!m.workspace_only || kind == DatabaseKind::Workspace) && (!m.auth_only || auth)
    })
}

pub fn count(kind: DatabaseKind, auth: bool) -> usize {
    for_kind(kind, auth).count()
}

/// The SQL of a migration for one database: `auth_0001_platform_role`
/// carries the role's SCRAM verifier (`None` without one: not ready yet),
/// `views_0003_production` the production environment of each project of the
/// workspace (`None`: not looked up).
pub fn render(
    migration: &SystemMigration,
    platform_verifier: Option<&str>,
    production: Option<&[(uuid::Uuid, uuid::Uuid)]>,
) -> Option<String> {
    use crate::enduser::schema::{PRODUCTION_PLACEHOLDER, VERIFIER_PLACEHOLDER};
    let mut sql = migration.sql.to_owned();
    if sql.contains(VERIFIER_PLACEHOLDER) {
        let verifier = platform_verifier?;
        // A verifier is `SCRAM-SHA-256$<n>:<base64>$<base64>:<base64>`.
        let safe = verifier.starts_with("SCRAM-SHA-256$")
            && verifier.len() <= 200
            && verifier.bytes().all(|b| b.is_ascii_alphanumeric() || b"$:+/=-".contains(&b));
        if !safe {
            return None;
        }
        sql = sql.replace(VERIFIER_PLACEHOLDER, verifier);
    }
    if sql.contains(PRODUCTION_PLACEHOLDER) {
        // Only ids, written by us: a uuid prints as hex and dashes, nothing a
        // string literal would need escaped.
        let list: Vec<serde_json::Value> = production?
            .iter()
            .map(|(project, environment)| serde_json::json!({ "project_id": project, "environment_id": environment }))
            .collect();
        sql = sql.replace(PRODUCTION_PLACEHOLDER, &serde_json::Value::Array(list).to_string());
    }
    Some(sql)
}

/// Whether a migration's SQL needs the workspace's production environments.
pub fn needs_production(migration: &SystemMigration) -> bool {
    migration.sql.contains(crate::enduser::schema::PRODUCTION_PLACEHOLDER)
}

/// Schemas the console and schema browser flag as platform-owned.
pub const LOCKED_SCHEMAS: &[&str] = &["_platform", "auth", "auth_private", "billing", "ledger"];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_ordered_and_valid() {
        let names: Vec<&str> = MIGRATIONS.iter().map(|m| m.name).collect();
        let mut sorted = names.clone();
        sorted.sort_unstable();
        assert_eq!(names, sorted);
        assert!(names.iter().all(|n| n.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')));
        assert_eq!(count(DatabaseKind::Project, false), 1);
        assert_eq!(count(DatabaseKind::Project, true), 1);
        assert_eq!(count(DatabaseKind::Workspace, false), 3);
        assert_eq!(count(DatabaseKind::Workspace, true), 25);
        assert_eq!(MIGRATIONS.last().map(|m| m.name), Some(ENDED_ACCOUNTS));
        assert!(crate::enduser::schema::WITHDRAWN_VIEWS < ENDED_ACCOUNTS);
        // Its views and trigger read `auth_private.ended_accounts`.
        assert!(crate::enduser::schema::WITHDRAWN < ENDED_ACCOUNTS);
        assert!(PREVIEW_LEDGERS < crate::enduser::schema::WITHDRAWN_VIEWS);
        assert!(crate::billing::schema::LATEST < VIEWS_BARRIER);
        // Sign-in works once its own last migration is recorded; billing's come after it.
        assert!(crate::enduser::schema::SIGN_IN < crate::billing::schema::LEDGER);
        // `LATEST` is the last one sign-in reads or writes; the views of
        // payments after it are not waited for by sign-in.
        assert_eq!(crate::enduser::schema::LATEST, crate::enduser::schema::NOT_ME);
        assert!(crate::enduser::schema::WRITERS < crate::enduser::schema::FACTORS);
        assert!(crate::enduser::schema::FACTORS < crate::enduser::schema::MOVED);
        assert!(crate::enduser::schema::MOVED < crate::enduser::schema::PASSKEYS);
        assert!(crate::enduser::schema::PASSKEYS < crate::enduser::schema::NOT_ME);
        assert!(crate::enduser::schema::NOT_ME < crate::billing::schema::LEDGER);
        assert!(crate::enduser::schema::ADMIN < crate::enduser::schema::WRITERS);
        assert!(crate::enduser::schema::WRITERS < crate::billing::schema::LEDGER);
        assert!(crate::enduser::schema::WITHDRAWN < crate::enduser::schema::PREVIEW_METADATA);
        assert!(crate::enduser::schema::PREVIEW_METADATA < crate::enduser::schema::ADMIN);
        assert!(crate::enduser::schema::ADMIN < crate::billing::schema::LEDGER);
        assert!(crate::enduser::schema::PREVIEW_METADATA < crate::billing::schema::LEDGER);
        assert!(crate::enduser::schema::WITHDRAWN < crate::billing::schema::LEDGER);
        assert!(crate::enduser::schema::USERS < crate::billing::schema::LEDGER);
        assert!(crate::enduser::schema::ACCOUNTS < crate::billing::schema::LEDGER);
        assert!(crate::enduser::schema::ACCOUNT_EVENTS < crate::billing::schema::LEDGER);
    }

    #[test]
    fn the_platform_verifier_is_rendered_only_when_well_formed() {
        let role = &MIGRATIONS[3];
        assert_eq!(render(role, None, None), None);
        assert_eq!(render(role, Some("x'; DROP ROLE app; --"), None), None);
        let verifier = "SCRAM-SHA-256$4096:c2FsdHNhbHQ=$c3RvcmVk:c2VydmVy";
        let Some(sql) = render(role, Some(verifier), None) else { panic!("render") };
        assert!(sql.contains(&format!("PASSWORD '{verifier}'")));
        assert!(!sql.contains("{{"));
        assert_eq!(render(&MIGRATIONS[0], None, None).as_deref(), Some(MIGRATIONS[0].sql));
    }

    #[test]
    fn the_production_environments_are_rendered_as_a_json_list() {
        let Some(views) = MIGRATIONS.iter().find(|m| m.name == VIEWS_PRODUCTION) else { panic!("no views_0003") };
        assert!(needs_production(views));
        assert!(!needs_production(&MIGRATIONS[0]));
        assert_eq!(render(views, None, None), None, "not looked up: not rendered");
        let (project, environment) = (uuid::Uuid::from_u128(1), uuid::Uuid::from_u128(2));
        let list = |sql: &str| -> serde_json::Value {
            let start = sql.find("jsonb_to_recordset('").map(|i| i + "jsonb_to_recordset('".len()).unwrap();
            let end = start + sql[start..].find("'::jsonb").unwrap();
            serde_json::from_str(&sql[start..end]).unwrap()
        };
        let Some(sql) = render(views, None, Some(&[(project, environment)])) else { panic!("render") };
        assert_eq!(list(&sql), serde_json::json!([{ "project_id": project, "environment_id": environment }]));
        assert!(!sql.contains("{{"));
        // A workspace without projects fills nothing.
        let Some(empty) = render(views, None, Some(&[])) else { panic!("render") };
        assert_eq!(list(&empty), serde_json::json!([]));
    }
}
