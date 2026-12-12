//! System migrations (database.md "Roles and schemas"): versioned SQL the
//! control plane owns for `_platform` and, in Workspace DBs, the locked
//! `auth`, `billing` and `ledger` schemas. The agent applies each through
//! `postgres.system_migration` in one transaction as superuser and records
//! it by name; every script is idempotent as well.

use crate::domain::DatabaseKind;

pub struct SystemMigration {
    pub name: &'static str,
    pub workspace_only: bool,
    pub sql: &'static str,
}

pub const MIGRATIONS: &[SystemMigration] = &[
    SystemMigration {
        name: "0001_platform",
        workspace_only: false,
        sql: r#"
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'oxarium_admin') THEN
        CREATE ROLE oxarium_admin NOLOGIN;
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
        sql: r#"
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'oxarium_system') THEN
        CREATE ROLE oxarium_system NOLOGIN;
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
];

/// The migrations a database of `kind` needs, in order.
pub fn for_kind(kind: DatabaseKind) -> impl Iterator<Item = &'static SystemMigration> {
    MIGRATIONS.iter().filter(move |m| !m.workspace_only || kind == DatabaseKind::Workspace)
}

pub fn count(kind: DatabaseKind) -> usize {
    for_kind(kind).count()
}

/// Schemas the console and schema browser flag as platform-owned.
pub const LOCKED_SCHEMAS: &[&str] = &["_platform", "auth", "billing", "ledger"];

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
        assert_eq!(count(DatabaseKind::Project), 1);
        assert_eq!(count(DatabaseKind::Workspace), 2);
    }
}
