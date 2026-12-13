//! The `auth` and `auth_private` schemas of a Workspace DB (auth.md "Where
//! things are stored", "Workspace DB changes"), as system migrations the
//! node agent applies as superuser in one transaction each
//! ([`crate::db::migrations`]). Every script can run again.
//!
//! Conventions the test kit relies on (it runs these in a shared cluster
//! with per-database role names): role names are always written quoted
//! (`"platform"`) or as a quoted literal (`'platform'`).
//!
//! Deviations from auth.md, both invisible to the views:
//! - `auth.users.email` is `text`, stored lowercase and unique, not `citext`:
//!   the extension belongs to the tenant (it can be added and removed through
//!   the extensions API), and a system table must not depend on it.
//! - `auth.users_view` keeps the column order of the iteration-3 placeholder
//!   and appends the new columns, so `CREATE OR REPLACE VIEW` keeps the
//!   grants and anything a tenant built on the placeholder.

/// Placeholder replaced by the `platform` role's SCRAM verifier.
pub const VERIFIER_PLACEHOLDER: &str = "{{platform_verifier}}";

// Lets `platform` use the slots kept by `reserved_connections` (Postgres
// 16+), so sign-in still connects when tenants hold every ordinary slot.
// Granting a predefined role needs superuser or `ADMIN OPTION` on it.
// System migrations run as superuser, so the grant normally happens; where
// that does not hold, or before Postgres 16 (no such role), it is skipped
// with a `NOTICE` instead of failing the migration.
macro_rules! reserved_connections_sql {
    () => {
        r#"
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pg_use_reserved_connections') THEN
        RAISE NOTICE 'pg_use_reserved_connections does not exist (Postgres < 16): not granted';
    ELSIF (SELECT rolsuper FROM pg_roles WHERE rolname = current_user)
          OR pg_has_role(current_user, 'pg_use_reserved_connections', 'MEMBER WITH ADMIN OPTION') THEN
        BEGIN
            GRANT pg_use_reserved_connections TO "platform";
        EXCEPTION WHEN insufficient_privilege THEN
            RAISE NOTICE 'pg_use_reserved_connections not granted: %', SQLERRM;
        END;
    ELSE
        RAISE NOTICE 'pg_use_reserved_connections not granted: needs superuser or ADMIN OPTION on it';
    END IF;
END
$$;
"#
    };
}

/// The login role of the control plane and the auth runtime. No tenant ever
/// sees its password; the routers admit it only on the `control` listener.
pub const PLATFORM_ROLE_SQL: &str = concat!(
    r#"
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'platform') THEN
        CREATE ROLE "platform" LOGIN;
    END IF;
END
$$;
ALTER ROLE "platform" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS INHERIT
    PASSWORD '{{platform_verifier}}';
ALTER ROLE "platform" SET statement_timeout = '15s';
ALTER ROLE "platform" SET lock_timeout = '5s';
ALTER ROLE "platform" SET idle_in_transaction_session_timeout = '30s';
GRANT oxarium_system TO "platform";
DO $$
BEGIN
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO "platform"', current_database());
END
$$;
"#,
    reserved_connections_sql!()
);

pub const SCHEMA_SQL: &str = r#"
CREATE SCHEMA IF NOT EXISTS auth AUTHORIZATION oxarium_system;
CREATE SCHEMA IF NOT EXISTS auth_private AUTHORIZATION oxarium_system;
ALTER SCHEMA auth OWNER TO oxarium_system;
ALTER SCHEMA auth_private OWNER TO oxarium_system;
REVOKE ALL ON SCHEMA auth, auth_private FROM PUBLIC;

-- `readonly` of a Workspace DB reads what the workspace's migration role
-- owns and the views below: no longer everything (password hashes).
REVOKE pg_read_all_data FROM "readonly";
DO $$
DECLARE
    s record;
BEGIN
    FOR s IN SELECT nspname FROM pg_namespace WHERE nspowner = 'migration'::regrole LOOP
        EXECUTE format('GRANT USAGE ON SCHEMA %I TO "readonly"', s.nspname);
        EXECUTE format('GRANT SELECT ON ALL TABLES IN SCHEMA %I TO "readonly"', s.nspname);
        EXECUTE format('GRANT SELECT ON ALL SEQUENCES IN SCHEMA %I TO "readonly"', s.nspname);
    END LOOP;
END
$$;
ALTER DEFAULT PRIVILEGES FOR ROLE "migration" GRANT SELECT ON TABLES TO "readonly";
ALTER DEFAULT PRIVILEGES FOR ROLE "migration" GRANT SELECT ON SEQUENCES TO "readonly";
GRANT USAGE ON SCHEMA _platform TO "readonly";
GRANT SELECT ON _platform.migrations TO "readonly";

SET LOCAL ROLE oxarium_system;

CREATE TABLE IF NOT EXISTS auth.users (
    id             uuid PRIMARY KEY,
    email          text NOT NULL CHECK (email = lower(email) AND char_length(email) BETWEEN 3 AND 254),
    email_verified boolean NOT NULL DEFAULT false,
    name           text CHECK (name IS NULL OR char_length(name) <= 200),
    picture_url    text CHECK (picture_url IS NULL OR char_length(picture_url) <= 2000),
    status         text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'banned')),
    banned_reason  text CHECK (banned_reason IS NULL OR char_length(banned_reason) <= 500),
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    last_seen_at   timestamptz
);
CREATE UNIQUE INDEX IF NOT EXISTS users_email_key ON auth.users (email);
CREATE INDEX IF NOT EXISTS users_created_idx ON auth.users (created_at);

CREATE TABLE IF NOT EXISTS auth.identities (
    user_id    uuid NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
    provider   text NOT NULL CHECK (provider IN ('google', 'password', 'email')),
    subject    text NOT NULL CHECK (char_length(subject) BETWEEN 1 AND 255),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (provider, subject)
);
CREATE UNIQUE INDEX IF NOT EXISTS identities_user_provider_key ON auth.identities (user_id, provider);

CREATE TABLE IF NOT EXISTS auth.attributes (
    id                 uuid PRIMARY KEY,
    name               text NOT NULL CHECK (name ~ '^[a-z][a-z0-9_]{0,39}$'),
    type               text NOT NULL CHECK (type IN ('string', 'number', 'boolean', 'enum', 'date', 'json')),
    scope              text NOT NULL CHECK (scope IN ('workspace', 'project')),
    project_id         uuid,
    writable_by        text NOT NULL DEFAULT 'backend' CHECK (writable_by IN ('backend', 'user')),
    include_in_session boolean NOT NULL DEFAULT false,
    default_value      jsonb,
    validation         jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT attributes_scope_project CHECK ((scope = 'project') = (project_id IS NOT NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS attributes_workspace_name_key ON auth.attributes (name) WHERE scope = 'workspace';
CREATE UNIQUE INDEX IF NOT EXISTS attributes_project_name_key ON auth.attributes (project_id, name)
    WHERE scope = 'project';

CREATE TABLE IF NOT EXISTS auth.user_attributes (
    user_id      uuid NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
    attribute_id uuid NOT NULL REFERENCES auth.attributes (id) ON DELETE CASCADE,
    -- NULL for workspace scope.
    project_id   uuid,
    value        jsonb NOT NULL,
    updated_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, attribute_id)
);

CREATE TABLE IF NOT EXISTS auth.consents (
    user_id      uuid NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
    project_id   uuid NOT NULL,
    granted_at   timestamptz NOT NULL DEFAULT now(),
    scopes       text[] NOT NULL DEFAULT '{}',
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, project_id)
);
CREATE INDEX IF NOT EXISTS consents_project_idx ON auth.consents (project_id, granted_at);

-- Which project a `project_<ref>` role belongs to (the views filter by it).
CREATE TABLE IF NOT EXISTS auth.project_roles (
    role       text PRIMARY KEY,
    project_id uuid NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS auth_private.passwords (
    user_id    uuid PRIMARY KEY REFERENCES auth.users (id) ON DELETE CASCADE,
    hash       text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- One-time email codes and magic links (hashes only).
CREATE TABLE IF NOT EXISTS auth_private.codes (
    id           uuid PRIMARY KEY,
    email        text NOT NULL,
    purpose      text NOT NULL CHECK (purpose IN ('signin', 'password')),
    code_hash    bytea NOT NULL,
    link_hash    bytea NOT NULL,
    -- The browser that asked (hash of its pre-session cookie).
    browser_hash bytea NOT NULL,
    -- The sealed sign-in it continues.
    flow         text NOT NULL,
    attempts     integer NOT NULL DEFAULT 0,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    consumed_at  timestamptz
);
CREATE INDEX IF NOT EXISTS codes_email_idx ON auth_private.codes (email, created_at);
CREATE INDEX IF NOT EXISTS codes_expiry_idx ON auth_private.codes (expires_at);

CREATE TABLE IF NOT EXISTS auth_private.sessions (
    id           uuid PRIMARY KEY,
    user_id      uuid NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
    token_hash   bytea NOT NULL UNIQUE,
    auth_time    timestamptz NOT NULL DEFAULT now(),
    amr          text[] NOT NULL DEFAULT '{}',
    ip           text,
    user_agent   text,
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_user_idx ON auth_private.sessions (user_id);
CREATE INDEX IF NOT EXISTS sessions_expiry_idx ON auth_private.sessions (expires_at);

-- Authorization codes (hashes only), single use, 60 s.
CREATE TABLE IF NOT EXISTS auth_private.grants (
    code_hash      bytea PRIMARY KEY,
    family_id      uuid NOT NULL,
    client_id      text NOT NULL,
    project_id     uuid NOT NULL,
    redirect_uri   text NOT NULL,
    code_challenge text NOT NULL,
    user_id        uuid NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
    session_id     uuid NOT NULL REFERENCES auth_private.sessions (id) ON DELETE CASCADE,
    scope          text NOT NULL,
    nonce          text,
    env            text NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    expires_at     timestamptz NOT NULL,
    consumed_at    timestamptz
);
CREATE INDEX IF NOT EXISTS grants_expiry_idx ON auth_private.grants (expires_at);

CREATE TABLE IF NOT EXISTS auth_private.refresh_tokens (
    id         uuid PRIMARY KEY,
    family_id  uuid NOT NULL,
    token_hash bytea NOT NULL UNIQUE,
    user_id    uuid NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
    session_id uuid NOT NULL REFERENCES auth_private.sessions (id) ON DELETE CASCADE,
    client_id  text NOT NULL,
    project_id uuid NOT NULL,
    scope      text NOT NULL,
    env        text NOT NULL,
    -- Issued to a client that proved itself with its secret key: a refresh
    -- needs the key again.
    confidential boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    rotated_at timestamptz
);
CREATE INDEX IF NOT EXISTS refresh_tokens_family_idx ON auth_private.refresh_tokens (family_id);
CREATE INDEX IF NOT EXISTS refresh_tokens_session_idx ON auth_private.refresh_tokens (session_id);
CREATE INDEX IF NOT EXISTS refresh_tokens_user_idx ON auth_private.refresh_tokens (user_id, project_id);
CREATE INDEX IF NOT EXISTS refresh_tokens_expiry_idx ON auth_private.refresh_tokens (expires_at);

-- Events for the projects' webhooks, written in the transaction of the
-- change and moved to the control plane (auth.md "Webhooks").
CREATE TABLE IF NOT EXISTS auth_private.outbox (
    id         uuid PRIMARY KEY,
    type       text NOT NULL,
    project_id uuid,
    user_id    uuid NOT NULL,
    payload    jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS outbox_created_idx ON auth_private.outbox (created_at);

-- Failed attempts shared by replicas and restarts (auth.md "Limits"):
-- `kind` is `password_user` or `password_address`, `key` a hash.
CREATE TABLE IF NOT EXISTS auth_private.attempts (
    kind text NOT NULL,
    key  bytea NOT NULL,
    at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS attempts_key_idx ON auth_private.attempts (kind, key, at);
CREATE INDEX IF NOT EXISTS attempts_at_idx ON auth_private.attempts (at);

-- Second line of defence: a role that can read every table (membership in
-- pg_read_all_data granted back by mistake) still sees no row. The owner is
-- exempt (the views below run as the owner); members of the owner, such as
-- `platform`, are not, so they get a policy of their own.
ALTER TABLE auth.users ENABLE ROW LEVEL SECURITY;
ALTER TABLE auth.identities ENABLE ROW LEVEL SECURITY;
ALTER TABLE auth.attributes ENABLE ROW LEVEL SECURITY;
ALTER TABLE auth.user_attributes ENABLE ROW LEVEL SECURITY;
ALTER TABLE auth.consents ENABLE ROW LEVEL SECURITY;
ALTER TABLE auth.project_roles ENABLE ROW LEVEL SECURITY;
ALTER TABLE auth_private.passwords ENABLE ROW LEVEL SECURITY;
ALTER TABLE auth_private.codes ENABLE ROW LEVEL SECURITY;
ALTER TABLE auth_private.sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE auth_private.grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE auth_private.refresh_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE auth_private.outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE auth_private.attempts ENABLE ROW LEVEL SECURITY;

DO $$
DECLARE
    t record;
BEGIN
    FOR t IN SELECT schemaname, tablename FROM pg_tables WHERE schemaname IN ('auth', 'auth_private') LOOP
        EXECUTE format('DROP POLICY IF EXISTS oxarium_system_all ON %I.%I', t.schemaname, t.tablename);
        EXECUTE format('CREATE POLICY oxarium_system_all ON %I.%I TO oxarium_system USING (true) WITH CHECK (true)',
                       t.schemaname, t.tablename);
    END LOOP;
END
$$;

CREATE OR REPLACE VIEW auth.users_view AS
    SELECT u.id, u.email, u.name, u.created_at, u.email_verified, u.picture_url, u.status, u.last_seen_at
      FROM auth.users u;

CREATE OR REPLACE VIEW auth.user_attributes_view AS
    SELECT ua.user_id, a.name, ua.value
      FROM auth.user_attributes ua JOIN auth.attributes a ON a.id = ua.attribute_id
     WHERE a.scope = 'workspace'
        OR a.project_id = (SELECT pr.project_id FROM auth.project_roles pr WHERE pr.role = current_user::text);

CREATE OR REPLACE VIEW auth.project_users_view AS
    SELECT c.user_id, c.granted_at AS first_seen_at, c.last_seen_at
      FROM auth.consents c
     WHERE c.project_id = (SELECT pr.project_id FROM auth.project_roles pr WHERE pr.role = current_user::text);

REVOKE ALL ON ALL TABLES IN SCHEMA auth, auth_private FROM PUBLIC;
GRANT USAGE ON SCHEMA auth TO "app", "readonly";
GRANT SELECT ON auth.users_view, auth.user_attributes_view TO "app", "readonly";
DO $$
DECLARE
    r record;
BEGIN
    FOR r IN SELECT rolname FROM pg_roles WHERE rolname ~ '^project_[a-z0-9]{1,54}$' LOOP
        EXECUTE format('GRANT USAGE ON SCHEMA auth TO %I', r.rolname);
        EXECUTE format(
            'GRANT SELECT ON auth.users_view, auth.user_attributes_view, auth.project_users_view TO %I', r.rolname);
    END LOOP;
END
$$;

RESET ROLE;
"#;

/// Name of the schema migration (tables, views, grants).
pub const SCHEMA: &str = "auth_0002_schema";

/// What the sign-in flows add (only additions: older binaries keep working):
/// the sealed answer a refresh token gives when it is used again within
/// 30 s of its rotation (auth.md "Concurrent refresh"), and the reserved
/// connection slots for `platform` on databases that ran
/// `auth_0001_platform_role` before it granted them.
pub const SIGN_IN_SQL: &str = concat!(
    "ALTER TABLE auth_private.refresh_tokens ADD COLUMN IF NOT EXISTS reply_key_id text;\n",
    "ALTER TABLE auth_private.refresh_tokens ADD COLUMN IF NOT EXISTS reply_sealed bytea;\n",
    reserved_connections_sql!()
);

/// Name of the auth migration sign-in needs: it works once it is recorded.
/// Later auth migrations only add what newer features use, so a database
/// that has not run them yet keeps signing users in.
pub const LATEST: &str = "auth_0003_sign_in";

/// What the user API, the account page and the new-device notice add (only
/// additions): indexes for the user lists (email and name prefix, the
/// attribute filter, a project's users in id order, banned users) and the
/// device cookies seen per user (hashes only, auth.md "Email").
///
/// System migrations run in one transaction, so the indexes cannot be built
/// `CONCURRENTLY`; `auth.users` and `auth.user_attributes` of one workspace
/// are small enough for that (a build holds a `SHARE` lock: reads go on,
/// writes wait for it).
pub const USERS_SQL: &str = r#"
SET LOCAL ROLE oxarium_system;

CREATE INDEX IF NOT EXISTS users_email_prefix_idx ON auth.users (email text_pattern_ops);
CREATE INDEX IF NOT EXISTS users_name_prefix_idx ON auth.users (lower(name) text_pattern_ops)
    WHERE name IS NOT NULL;
CREATE INDEX IF NOT EXISTS users_banned_idx ON auth.users (id) WHERE status = 'banned';
CREATE INDEX IF NOT EXISTS user_attributes_value_idx ON auth.user_attributes (attribute_id, (value #>> '{}'), user_id);
CREATE INDEX IF NOT EXISTS consents_project_user_idx ON auth.consents (project_id, user_id);

-- Browsers a user signed in from (auth.md "Email": "new device"): the
-- SHA-256 of the device cookie, and when it was last seen.
CREATE TABLE IF NOT EXISTS auth_private.devices (
    user_id      uuid NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
    hash         bytea NOT NULL,
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, hash)
);
CREATE INDEX IF NOT EXISTS devices_seen_idx ON auth_private.devices (last_seen_at);
REVOKE ALL ON auth_private.devices FROM PUBLIC;
ALTER TABLE auth_private.devices ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS oxarium_system_all ON auth_private.devices;
CREATE POLICY oxarium_system_all ON auth_private.devices TO oxarium_system USING (true) WITH CHECK (true);

RESET ROLE;
"#;

/// Name of [`USERS_SQL`].
pub const USERS: &str = "auth_0004_users";
