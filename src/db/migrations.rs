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
];

/// Name of the migration that makes every platform view a security barrier.
pub const VIEWS_BARRIER: &str = "views_0001_barrier";
/// Name of the migration that shows a project only its own accounts.
pub const VIEWS_PROJECTS: &str = "views_0002_projects";

/// The migrations a database of `kind` needs, in order (`auth`: the
/// workspace has end-user sign-in enabled).
pub fn for_kind(kind: DatabaseKind, auth: bool) -> impl Iterator<Item = &'static SystemMigration> {
    MIGRATIONS.iter().filter(move |m| (!m.workspace_only || kind == DatabaseKind::Workspace) && (!m.auth_only || auth))
}

pub fn count(kind: DatabaseKind, auth: bool) -> usize {
    for_kind(kind, auth).count()
}

/// The SQL of a migration for one database: `auth_0001_platform_role`
/// carries the role's SCRAM verifier (`None` without one: not ready yet).
pub fn render(migration: &SystemMigration, platform_verifier: Option<&str>) -> Option<String> {
    use crate::enduser::schema::VERIFIER_PLACEHOLDER;
    if !migration.sql.contains(VERIFIER_PLACEHOLDER) {
        return Some(migration.sql.to_owned());
    }
    let verifier = platform_verifier?;
    // A verifier is `SCRAM-SHA-256$<n>:<base64>$<base64>:<base64>`.
    let safe = verifier.starts_with("SCRAM-SHA-256$")
        && verifier.len() <= 200
        && verifier.bytes().all(|b| b.is_ascii_alphanumeric() || b"$:+/=-".contains(&b));
    safe.then(|| migration.sql.replace(VERIFIER_PLACEHOLDER, verifier))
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
        assert_eq!(count(DatabaseKind::Workspace, true), 13);
        assert_eq!(MIGRATIONS.last().map(|m| m.name), Some(VIEWS_PROJECTS));
        assert!(crate::billing::schema::LATEST < VIEWS_BARRIER);
        // Sign-in works once its own last migration is recorded; billing's come after it.
        assert!(crate::enduser::schema::SIGN_IN < crate::billing::schema::LEDGER);
        // Sign-in waits for the last of them (one batch).
        assert_eq!(MIGRATIONS.last().map(|m| m.name), Some(crate::enduser::schema::LATEST));
        assert!(crate::enduser::schema::USERS < crate::billing::schema::LEDGER);
        assert!(crate::enduser::schema::ACCOUNTS < crate::billing::schema::LEDGER);
        assert!(crate::enduser::schema::ACCOUNT_EVENTS < crate::billing::schema::LEDGER);
    }

    #[test]
    fn the_platform_verifier_is_rendered_only_when_well_formed() {
        let role = &MIGRATIONS[3];
        assert_eq!(render(role, None), None);
        assert_eq!(render(role, Some("x'; DROP ROLE app; --")), None);
        let verifier = "SCRAM-SHA-256$4096:c2FsdHNhbHQ=$c3RvcmVk:c2VydmVy";
        let Some(sql) = render(role, Some(verifier)) else { panic!("render") };
        assert!(sql.contains(&format!("PASSWORD '{verifier}'")));
        assert!(!sql.contains("{{"));
        assert_eq!(render(&MIGRATIONS[0], None).as_deref(), Some(MIGRATIONS[0].sql));
    }
}
