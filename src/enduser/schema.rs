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
/// Placeholder replaced by the production environment of every project of the
/// workspace, as a JSON array of `{"project_id", "environment_id"}`.
pub const PRODUCTION_PLACEHOLDER: &str = "{{production_environments}}";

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
        BEGIN
            CREATE ROLE "platform" LOGIN;
        EXCEPTION WHEN duplicate_object OR unique_violation THEN
            NULL; -- created at the same moment by another database of this cluster
        END;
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

/// Name of [`SIGN_IN_SQL`].
pub const SIGN_IN: &str = "auth_0003_sign_in";

/// The system migration sign-in needs: it works once this is recorded. The
/// pending migrations of a database go out as one batch, so it waits for
/// the auth, billing and view migrations together. Since accounts and
/// bans (phase A) sign-in reads `auth_0006`'s columns and writes
/// `views_0002`'s `preview_seen_at`; since withdrawn consents it reads
/// `auth_0007`'s. On a new database `auth_0007` comes before `views_0002`;
/// both are in the same batch, recorded together. Since a preview's own
/// metadata every account read asks `auth_0008`'s column; since the admin
/// calls every way in asks `auth_0009`'s `deleted_at`; since rule 8 is
/// enforced, a write waits for `auth_0010`'s writers; joining and leaving
/// move the factors of `auth_0011`; a refresh token of another server is
/// looked for in `auth_0012`'s columns; the pages read `auth_0013`'s
/// passkeys; joining carries `auth_0014`'s first sight of a browser over.
pub const LATEST: &str = NOT_ME;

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

/// Accounts and people (auth parity A0), only additions: the previous
/// release keeps working on a database that ran it.
///
/// - `auth.users` is a person, or the holder of an account that has none
///   (`email` null). Status `deleted` is allowed.
/// - `auth.consents` is the account of a project: its own `subject` (null:
///   the user's id), address, who confirmed it, phone, anonymity, timed
///   ban, both metadata objects. `email` is filled for every account: from
///   the user here, and by a trigger for rows an older release inserts.
///   One account per address and one per subject in a project.
/// - Identities of any provider, with an issuer and a project (null: the
///   person's). The old keys stay until a later migration drops them,
///   because the previous release writes with `ON CONFLICT` on them.
/// - Sessions carry their project (null: the person's single sign-on),
///   level, methods and `not_after`.
/// - New: an account's own password, and every single-use secret in
///   `challenges` (the old `codes` stay while the previous release reads
///   them).
/// - A workspace attribute names the projects that may write it. Those made
///   before keep every project the database knows of as writers.
pub const ACCOUNTS_SQL: &str = r#"
SET LOCAL ROLE oxarium_system;

-- People and holders.
ALTER TABLE auth.users ALTER COLUMN email DROP NOT NULL;
ALTER TABLE auth.users DROP CONSTRAINT IF EXISTS users_status_check;
ALTER TABLE auth.users ADD CONSTRAINT users_status_check CHECK (status IN ('active', 'banned', 'deleted'));

-- Accounts.
ALTER TABLE auth.consents
    ADD COLUMN IF NOT EXISTS subject            uuid,
    ADD COLUMN IF NOT EXISTS email              text
        CHECK (email IS NULL OR (email = lower(email) AND char_length(email) BETWEEN 3 AND 254)),
    ADD COLUMN IF NOT EXISTS email_confirmed_at timestamptz,
    ADD COLUMN IF NOT EXISTS confirmed_by       text
        CHECK (confirmed_by IN ('inside', 'outside', 'provider', 'key', 'source')),
    ADD COLUMN IF NOT EXISTS phone              text CHECK (phone IS NULL OR phone ~ '^[0-9]{6,15}$'),
    ADD COLUMN IF NOT EXISTS phone_confirmed_at timestamptz,
    ADD COLUMN IF NOT EXISTS is_anonymous       boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS banned_until       timestamptz,
    ADD COLUMN IF NOT EXISTS user_metadata      jsonb NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(user_metadata) = 'object'),
    ADD COLUMN IF NOT EXISTS app_metadata       jsonb NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(app_metadata) = 'object'),
    ADD COLUMN IF NOT EXISTS updated_at         timestamptz NOT NULL DEFAULT now();

-- Every account so far belongs to a person whose address was proven on
-- our pages (a code, or Google's verified address): vouched for, inside.
UPDATE auth.consents c
   SET email = u.email,
       email_confirmed_at = CASE WHEN u.email_verified THEN c.granted_at END,
       confirmed_by = CASE WHEN u.email_verified THEN 'inside' END
  FROM auth.users u
 WHERE u.id = c.user_id AND c.email IS NULL;

-- Rows an older release inserts get the user's address.
CREATE OR REPLACE FUNCTION auth.consents_fill_email() RETURNS trigger
    LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog AS $$
BEGIN
    IF NEW.email IS NULL AND NOT NEW.is_anonymous THEN
        SELECT u.email, CASE WHEN u.email_verified THEN now() END, CASE WHEN u.email_verified THEN 'inside' END
          INTO NEW.email, NEW.email_confirmed_at, NEW.confirmed_by
          FROM auth.users u WHERE u.id = NEW.user_id;
    END IF;
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION auth.consents_fill_email() FROM PUBLIC;
DROP TRIGGER IF EXISTS consents_fill_email ON auth.consents;
CREATE TRIGGER consents_fill_email BEFORE INSERT ON auth.consents
    FOR EACH ROW EXECUTE FUNCTION auth.consents_fill_email();

CREATE UNIQUE INDEX IF NOT EXISTS consents_project_email_key ON auth.consents (project_id, email);
CREATE UNIQUE INDEX IF NOT EXISTS consents_project_subject_key
    ON auth.consents (project_id, coalesce(subject, user_id));
CREATE UNIQUE INDEX IF NOT EXISTS consents_project_phone_key ON auth.consents (project_id, phone)
    WHERE phone IS NOT NULL;
CREATE INDEX IF NOT EXISTS consents_banned_idx ON auth.consents (project_id, banned_until)
    WHERE banned_until IS NOT NULL;

-- Identities of any provider; `project_id` null: the person's.
ALTER TABLE auth.identities DROP CONSTRAINT IF EXISTS identities_provider_check;
ALTER TABLE auth.identities ADD CONSTRAINT identities_provider_check
    CHECK (provider ~ '^[a-z][a-z0-9-]{0,39}$');
ALTER TABLE auth.identities
    ADD COLUMN IF NOT EXISTS id              uuid NOT NULL DEFAULT gen_random_uuid(),
    ADD COLUMN IF NOT EXISTS issuer          text CHECK (issuer IS NULL OR char_length(issuer) <= 500),
    ADD COLUMN IF NOT EXISTS project_id      uuid,
    ADD COLUMN IF NOT EXISTS email           text CHECK (email IS NULL OR char_length(email) <= 254),
    ADD COLUMN IF NOT EXISTS data            jsonb NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN IF NOT EXISTS last_sign_in_at timestamptz,
    ADD COLUMN IF NOT EXISTS updated_at      timestamptz NOT NULL DEFAULT now();
CREATE UNIQUE INDEX IF NOT EXISTS identities_id_key ON auth.identities (id);
CREATE UNIQUE INDEX IF NOT EXISTS identities_record_key ON auth.identities
    (provider, coalesce(issuer, ''), subject, coalesce(project_id, '00000000-0000-0000-0000-000000000000'::uuid));
CREATE INDEX IF NOT EXISTS identities_user_idx ON auth.identities (user_id, project_id);

-- An account's own password: opens its project only.
CREATE TABLE IF NOT EXISTS auth_private.project_passwords (
    project_id uuid NOT NULL,
    user_id    uuid NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
    hash       text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, user_id)
);
CREATE INDEX IF NOT EXISTS project_passwords_user_idx ON auth_private.project_passwords (user_id);

-- Sessions: `project_id` null is the person's (single sign-on).
ALTER TABLE auth_private.sessions
    ADD COLUMN IF NOT EXISTS project_id uuid,
    ADD COLUMN IF NOT EXISTS aal        text NOT NULL DEFAULT 'aal1' CHECK (aal IN ('aal1', 'aal2')),
    ADD COLUMN IF NOT EXISTS methods    jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(methods) = 'array'),
    ADD COLUMN IF NOT EXISTS not_after  timestamptz;
CREATE INDEX IF NOT EXISTS sessions_project_user_idx ON auth_private.sessions (project_id, user_id);

-- Every single-use secret (hashes only). A sign-up's password waits here
-- as its hash and starts only with this challenge; `contested`: a second
-- sign-up with another password came while it waited, so no password
-- starts from outside.
CREATE TABLE IF NOT EXISTS auth_private.challenges (
    id            uuid PRIMARY KEY,
    kind          text NOT NULL CHECK (kind IN ('signup', 'signin', 'recovery', 'invite', 'email_change_current',
                      'email_change_new', 'reauthentication', 'phone', 'webauthn', 'oauth_state', 'pkce')),
    project_id    uuid,
    user_id       uuid REFERENCES auth.users (id) ON DELETE CASCADE,
    email         text CHECK (email IS NULL OR char_length(email) <= 254),
    phone         text CHECK (phone IS NULL OR phone ~ '^[0-9]{6,15}$'),
    code_hash     bytea,
    link_hash     bytea,
    -- PKCE: the S256 challenge; only the exchange with the verifier is inside.
    pkce_challenge text CHECK (pkce_challenge IS NULL OR pkce_challenge ~ '^[A-Za-z0-9_-]{43}$'),
    browser_hash  bytea,
    password_hash text,
    contested     boolean NOT NULL DEFAULT false,
    -- Sealed with the workspace's key where it holds anything secret.
    key_id        text,
    sealed        bytea,
    data          jsonb NOT NULL DEFAULT '{}'::jsonb,
    attempts      integer NOT NULL DEFAULT 0,
    created_at    timestamptz NOT NULL DEFAULT now(),
    expires_at    timestamptz NOT NULL,
    consumed_at   timestamptz
);
CREATE UNIQUE INDEX IF NOT EXISTS challenges_code_idx ON auth_private.challenges (code_hash)
    WHERE code_hash IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS challenges_link_idx ON auth_private.challenges (link_hash)
    WHERE link_hash IS NOT NULL;
CREATE INDEX IF NOT EXISTS challenges_email_idx ON auth_private.challenges (project_id, email, kind, created_at);
CREATE INDEX IF NOT EXISTS challenges_user_idx ON auth_private.challenges (user_id);
CREATE INDEX IF NOT EXISTS challenges_expiry_idx ON auth_private.challenges (expires_at);

-- Rule 8: the projects that may write a workspace attribute.
ALTER TABLE auth.attributes ADD COLUMN IF NOT EXISTS writers uuid[];
UPDATE auth.attributes
   SET writers = ARRAY(
       SELECT DISTINCT p FROM (
           SELECT project_id FROM auth.project_roles
           UNION SELECT project_id FROM auth.consents
           UNION SELECT project_id FROM auth.user_attributes WHERE project_id IS NOT NULL
       ) known(p) ORDER BY p)
 WHERE scope = 'workspace' AND writers IS NULL;
ALTER TABLE auth.attributes ALTER COLUMN writers SET DEFAULT '{}';
UPDATE auth.attributes SET writers = '{}' WHERE writers IS NULL;
ALTER TABLE auth.attributes ALTER COLUMN writers SET NOT NULL;

REVOKE ALL ON auth_private.project_passwords, auth_private.challenges FROM PUBLIC;
ALTER TABLE auth_private.project_passwords ENABLE ROW LEVEL SECURITY;
ALTER TABLE auth_private.challenges ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS oxarium_system_all ON auth_private.project_passwords;
CREATE POLICY oxarium_system_all ON auth_private.project_passwords TO oxarium_system USING (true) WITH CHECK (true);
DROP POLICY IF EXISTS oxarium_system_all ON auth_private.challenges;
CREATE POLICY oxarium_system_all ON auth_private.challenges TO oxarium_system USING (true) WITH CHECK (true);

RESET ROLE;
"#;

/// Name of [`ACCOUNTS_SQL`].
pub const ACCOUNTS: &str = "auth_0005_accounts";

/// What the accounts of phase A record from their first sign-in, and what
/// cannot be filled in later (only additions):
///
/// - `set_by` of an account's own password and of an identity: `user`,
///   `admin`, `key`, `import`; null for those made before (not known).
/// - `auth_private.account_events`: what happened to an account, with the
///   kinds of the API (`EndUserEvent.kind`: address confirmed or changed,
///   password set or ended, a way in added or removed, joined, banned,
///   unbanned; `by` and `way` in `data`), written in the transaction of the
///   change. No address, no secret, no IP address in it. The newest 100 of
///   an account stay.
/// - Two bans: the project's (`consents.banned_until`, `infinity` until
///   lifted, with `banned_reason`) and the person's (`users.status` with
///   `users.banned_until`). Both are compared with `now()`; nothing lifts
///   them in the background.
pub const ACCOUNT_EVENTS_SQL: &str = r#"
SET LOCAL ROLE oxarium_system;

ALTER TABLE auth_private.project_passwords
    ADD COLUMN IF NOT EXISTS set_by text CHECK (set_by IN ('user', 'admin', 'key', 'import'));
ALTER TABLE auth.identities
    ADD COLUMN IF NOT EXISTS set_by text CHECK (set_by IN ('user', 'admin', 'key', 'import'));
ALTER TABLE auth.consents
    ADD COLUMN IF NOT EXISTS banned_reason text CHECK (banned_reason IS NULL OR char_length(banned_reason) <= 500);
ALTER TABLE auth.users ADD COLUMN IF NOT EXISTS banned_until timestamptz;

CREATE TABLE IF NOT EXISTS auth_private.account_events (
    id         uuid PRIMARY KEY,
    project_id uuid NOT NULL,
    user_id    uuid NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
    at         timestamptz NOT NULL DEFAULT now(),
    kind       text NOT NULL CHECK (kind IN ('address_confirmed', 'address_changed', 'password_set',
                   'password_ended', 'way_added', 'way_removed', 'joined', 'banned', 'unbanned')),
    data       jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(data) = 'object' AND pg_column_size(data) <= 2048)
);
CREATE INDEX IF NOT EXISTS account_events_account_idx ON auth_private.account_events (project_id, user_id, at DESC);
CREATE INDEX IF NOT EXISTS account_events_user_idx ON auth_private.account_events (user_id);

REVOKE ALL ON auth_private.account_events FROM PUBLIC;
ALTER TABLE auth_private.account_events ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS oxarium_system_all ON auth_private.account_events;
CREATE POLICY oxarium_system_all ON auth_private.account_events TO oxarium_system USING (true) WITH CHECK (true);

RESET ROLE;
"#;

/// Name of [`ACCOUNT_EVENTS_SQL`].
pub const ACCOUNT_EVENTS: &str = "auth_0006_account_events";

/// Withdrawn consents, bans kept past an erasure, and identities that can
/// move between a person and their accounts (docs/auth-parity.md 4):
///
/// - `consents.withdrawn_at`: the user withdrew from the project. The row
///   stays (its id, its ban, its metadata), the project sees nothing of the
///   person until they enter again, which clears it.
/// - `auth_private.kept_bans`: a ban that still lasts when the person is
///   erased, by a keyed hash of the address (the key is not in this
///   database), `project_id` null for the workspace's: no id, no address,
///   no reason. A new person or account of that address starts banned
///   until `banned_until`.
/// - `auth_private.ended_accounts`: what an ended account leaves for the
///   books (docs/auth-parity.md "How ending is stored"): its rows that stay
///   are moved to `key`, and the row says which account id the project
///   knew. `(project_id, account_id)` is unique: an id is never given out
///   twice in a project.
/// - `auth.identities`: `id` is the primary key; `(provider, subject)` and
///   `(user_id, provider)` stop being unique, so a person's identity and
///   their account's of the same provider can both exist.
///   `identities_record_key` still keeps one per provider, issuer, subject
///   and project.
pub const WITHDRAWN_SQL: &str = r#"
SET LOCAL ROLE oxarium_system;

ALTER TABLE auth.consents ADD COLUMN IF NOT EXISTS withdrawn_at timestamptz;

CREATE TABLE IF NOT EXISTS auth_private.kept_bans (
    project_id    uuid,
    address_hash  bytea NOT NULL CHECK (octet_length(address_hash) = 32),
    banned_until  timestamptz NOT NULL,
    kept_at       timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS kept_bans_key ON auth_private.kept_bans
    (coalesce(project_id, '00000000-0000-0000-0000-000000000000'::uuid), address_hash);
CREATE INDEX IF NOT EXISTS kept_bans_until_idx ON auth_private.kept_bans (banned_until);

CREATE TABLE IF NOT EXISTS auth_private.ended_accounts (
    key        uuid PRIMARY KEY,
    project_id uuid NOT NULL,
    account_id uuid NOT NULL,
    ended_at   timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS ended_accounts_account_key ON auth_private.ended_accounts (project_id, account_id);

REVOKE ALL ON auth_private.ended_accounts FROM PUBLIC;
ALTER TABLE auth_private.ended_accounts ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS oxarium_system_all ON auth_private.ended_accounts;
CREATE POLICY oxarium_system_all ON auth_private.ended_accounts TO oxarium_system USING (true) WITH CHECK (true);

REVOKE ALL ON auth_private.kept_bans FROM PUBLIC;
ALTER TABLE auth_private.kept_bans ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS oxarium_system_all ON auth_private.kept_bans;
CREATE POLICY oxarium_system_all ON auth_private.kept_bans TO oxarium_system USING (true) WITH CHECK (true);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_constraint
                WHERE conrelid = 'auth.identities'::regclass AND conname = 'identities_pkey'
                  AND cardinality(conkey) = 2) THEN
        ALTER TABLE auth.identities DROP CONSTRAINT identities_pkey;
        ALTER TABLE auth.identities ADD CONSTRAINT identities_pkey PRIMARY KEY USING INDEX identities_id_key;
    END IF;
END
$$;
DROP INDEX IF EXISTS auth.identities_user_provider_key;
CREATE INDEX IF NOT EXISTS identities_subject_idx ON auth.identities (provider, subject);

RESET ROLE;
"#;

/// Name of [`WITHDRAWN_SQL`].
pub const WITHDRAWN: &str = "auth_0007_withdrawn";

/// A preview's own `updateUser({ data })` (auth.md "At a preview's
/// address"): kept apart from the account's `user_metadata`, shown over it
/// only at previews. Only an addition.
pub const PREVIEW_METADATA_SQL: &str = r#"
SET LOCAL ROLE oxarium_system;

ALTER TABLE auth.consents ADD COLUMN IF NOT EXISTS preview_user_metadata jsonb;

RESET ROLE;
"#;

/// Name of [`PREVIEW_METADATA_SQL`].
pub const PREVIEW_METADATA: &str = "auth_0008_preview_metadata";

/// What the admin calls (auth.md "Phase A admin calls (A5)") record on an
/// account: when our invite was last sent (`invited_at`), and a soft delete
/// (`deleted_at`: the id stays, the account has no way in). Only an
/// addition: metadata, no rewrite, no index.
pub const ADMIN_SQL: &str = r#"
SET LOCAL ROLE oxarium_system;

ALTER TABLE auth.consents
    ADD COLUMN IF NOT EXISTS invited_at timestamptz,
    ADD COLUMN IF NOT EXISTS deleted_at timestamptz,
    ADD COLUMN IF NOT EXISTS made_by text;

RESET ROLE;
"#;

/// Name of [`ADMIN_SQL`].
pub const ADMIN: &str = "auth_0009_admin";

/// Rule 8 enforced (docs/auth-parity.md): a project's key and its users
/// write a shared attribute only when its `writers` name the project. So no
/// app loses a write it had, every shared attribute that exists gets every
/// project of the workspace now ([`PRODUCTION_PLACEHOLDER`]: each project
/// has a production environment), beside the projects it named. New ones
/// name none unless asked. Only an update of a few rows (50 at most).
pub const WRITERS_SQL: &str = r#"
SET LOCAL ROLE oxarium_system;

UPDATE auth.attributes a
   SET writers = ARRAY(
       SELECT DISTINCT p FROM unnest(a.writers || ARRAY(
           SELECT r.project_id
             FROM jsonb_to_recordset('{{production_environments}}'::jsonb) AS r(project_id uuid, environment_id uuid)
       )) AS w(p) ORDER BY p)
 WHERE a.scope = 'workspace';

RESET ROLE;
"#;

/// Name of [`WRITERS_SQL`].
pub const WRITERS: &str = "auth_0010_writers";

/// The second step (auth.md "Phase B", docs/auth-parity.md rule 9), only
/// additions:
/// - `auth_private.factors`: an account's (`project_id`) or the person's
///   own (null), with the TOTP secret sealed for this row; and
///   `auth_private.recovery_codes`, hashes only, with their factor.
/// - Which step was passed, on chains of refresh tokens, on codes that
///   become one, and on sessions of the pages. No foreign key: whether the
///   factor is still there and still theirs is asked when it counts, so one
///   that was removed lowers the level by itself.
/// - `auth.consents.factors`: what the user object shows, so that
///   `getUser` reads one row (passkeys are listed by calls of their own). A
///   trigger keeps it; every decision reads the table. It locks the
///   account's row and reads the factors in a statement after that, so of
///   two changes at once the second sees the first. A row that goes with its
///   user (a cascade) shows nothing any more: a second update of the account
///   then would look for the user in vain.
pub const FACTORS_SQL: &str = r#"
SET LOCAL ROLE oxarium_system;

CREATE TABLE IF NOT EXISTS auth_private.factors (
    id                 uuid PRIMARY KEY,
    user_id            uuid NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
    -- The project it was set through; null: the person's, set on /account.
    project_id         uuid,
    kind               text NOT NULL CHECK (kind IN ('totp', 'recovery_code', 'passkey', 'phone')),
    name               text NOT NULL DEFAULT '' CHECK (char_length(name) <= 120),
    set_by             text NOT NULL DEFAULT 'user' CHECK (set_by IN ('user', 'import')),
    -- It stayed as an account joined that nobody had vouched for, and
    -- nobody has passed it since.
    before_proof       boolean NOT NULL DEFAULT false,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now(),
    -- Null: enrolled and not proven; it guards nothing.
    verified_at        timestamptz,
    last_challenged_at timestamptz,
    last_used_at       timestamptz,
    -- TOTP: the secret, sealed with the workspace's key, and the last time
    -- step a code was taken for.
    key_id             text,
    sealed             bytea,
    last_step          bigint NOT NULL DEFAULT 0,
    CHECK (kind <> 'totp' OR (key_id IS NOT NULL AND sealed IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS factors_user_idx ON auth_private.factors (user_id, project_id);
CREATE INDEX IF NOT EXISTS factors_unverified_idx ON auth_private.factors (created_at) WHERE verified_at IS NULL;
-- Per owner: an account, or the person (whose own id stands for no project).
CREATE UNIQUE INDEX IF NOT EXISTS factors_name_key
    ON auth_private.factors (user_id, coalesce(project_id, user_id), name) WHERE name <> '';
CREATE UNIQUE INDEX IF NOT EXISTS factors_recovery_key
    ON auth_private.factors (user_id, coalesce(project_id, user_id)) WHERE kind = 'recovery_code';

CREATE TABLE IF NOT EXISTS auth_private.recovery_codes (
    factor_id uuid NOT NULL REFERENCES auth_private.factors (id) ON DELETE CASCADE,
    -- SHA-256 over the factor's id and the code; of an import its Argon2id string.
    hash      text NOT NULL CHECK (char_length(hash) <= 300),
    used_at   timestamptz,
    PRIMARY KEY (factor_id, hash)
);

ALTER TABLE auth_private.refresh_tokens
    ADD COLUMN IF NOT EXISTS step_factor uuid,
    ADD COLUMN IF NOT EXISTS step_method text,
    ADD COLUMN IF NOT EXISTS step_at     timestamptz;
ALTER TABLE auth_private.grants
    ADD COLUMN IF NOT EXISTS step_factor uuid,
    ADD COLUMN IF NOT EXISTS step_method text,
    ADD COLUMN IF NOT EXISTS step_at     timestamptz;
ALTER TABLE auth_private.sessions
    ADD COLUMN IF NOT EXISTS step_factor uuid,
    ADD COLUMN IF NOT EXISTS step_method text,
    ADD COLUMN IF NOT EXISTS step_at     timestamptz;

-- `factor`: a challenge of the project's API. `second_step`: the pages
-- wait for the code of somebody who has passed the first step.
ALTER TABLE auth_private.challenges DROP CONSTRAINT IF EXISTS challenges_kind_check;
ALTER TABLE auth_private.challenges ADD CONSTRAINT challenges_kind_check
    CHECK (kind IN ('signup', 'signin', 'recovery', 'invite', 'email_change_current', 'email_change_new',
                    'reauthentication', 'phone', 'webauthn', 'oauth_state', 'pkce', 'factor', 'second_step'));

ALTER TABLE auth.consents ADD COLUMN IF NOT EXISTS factors jsonb;

CREATE OR REPLACE FUNCTION auth_private.show_factors() RETURNS trigger
    LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog SET timezone = 'UTC' AS $$
DECLARE
    users    uuid[] := '{}';
    projects uuid[] := '{}';
BEGIN
    IF TG_OP <> 'INSERT' THEN
        users := users || OLD.user_id;
        projects := projects || OLD.project_id;
    END IF;
    IF TG_OP <> 'DELETE' THEN
        users := users || NEW.user_id;
        projects := projects || NEW.project_id;
    END IF;
    FOR i IN 1 .. cardinality(users) LOOP
        CONTINUE WHEN projects[i] IS NULL OR (i = 2 AND users[1] = users[2] AND projects[1] = projects[2]);
        PERFORM 1 FROM auth.consents c
          WHERE c.user_id = users[i] AND c.project_id = projects[i]
            AND EXISTS (SELECT 1 FROM auth.users u WHERE u.id = c.user_id)
            FOR NO KEY UPDATE;
        CONTINUE WHEN NOT FOUND;
        UPDATE auth.consents c
           SET factors = (SELECT jsonb_agg(jsonb_build_object(
                                     'id', f.id, 'factor_type', f.kind,
                                     'status', CASE WHEN f.verified_at IS NULL THEN 'unverified' ELSE 'verified' END,
                                     'created_at', f.created_at, 'updated_at', f.updated_at,
                                     'last_challenged_at', f.last_challenged_at, 'phone', '')
                                   || CASE WHEN f.name = '' THEN '{}'::jsonb
                                           ELSE jsonb_build_object('friendly_name', f.name) END
                                   ORDER BY f.created_at, f.id)
                            FROM auth_private.factors f
                           WHERE f.user_id = users[i] AND f.project_id = projects[i] AND f.kind <> 'passkey')
         WHERE c.user_id = users[i] AND c.project_id = projects[i];
    END LOOP;
    RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION auth_private.show_factors() FROM PUBLIC;
DROP TRIGGER IF EXISTS factors_shown ON auth_private.factors;
CREATE TRIGGER factors_shown AFTER INSERT OR DELETE ON auth_private.factors
    FOR EACH ROW EXECUTE FUNCTION auth_private.show_factors();
DROP TRIGGER IF EXISTS factors_shown_again ON auth_private.factors;
CREATE TRIGGER factors_shown_again AFTER UPDATE ON auth_private.factors
    FOR EACH ROW WHEN (
        (OLD.user_id, OLD.project_id, OLD.name, OLD.updated_at, OLD.verified_at, OLD.last_challenged_at)
        IS DISTINCT FROM
        (NEW.user_id, NEW.project_id, NEW.name, NEW.updated_at, NEW.verified_at, NEW.last_challenged_at)
    ) EXECUTE FUNCTION auth_private.show_factors();

REVOKE ALL ON auth_private.factors, auth_private.recovery_codes FROM PUBLIC;
ALTER TABLE auth_private.factors ENABLE ROW LEVEL SECURITY;
ALTER TABLE auth_private.recovery_codes ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS oxarium_system_all ON auth_private.factors;
CREATE POLICY oxarium_system_all ON auth_private.factors TO oxarium_system USING (true) WITH CHECK (true);
DROP POLICY IF EXISTS oxarium_system_all ON auth_private.recovery_codes;
CREATE POLICY oxarium_system_all ON auth_private.recovery_codes TO oxarium_system USING (true) WITH CHECK (true);

RESET ROLE;
"#;

/// Name of [`FACTORS_SQL`].
pub const FACTORS: &str = "auth_0011_factors";

/// Sessions that came along from another server ([`super::moved`]), only
/// additions. Such a session's first refresh token is that server's:
/// `token_hash` is the MAC that finds it, `parent_hash` that of the one
/// before it, and `moved` (null: a token of ours) keeps what else tells
/// whether it is right, and which import brought it.
///
/// `moved_accounts` has how many sessions an import brought for an account:
/// a cutover that runs again brings what the source has then. Where one is
/// missing somebody was signed out here, and no session of the source is
/// opened for them any more.
pub const MOVED_SQL: &str = r#"
SET LOCAL ROLE oxarium_system;

ALTER TABLE auth_private.refresh_tokens
    ADD COLUMN IF NOT EXISTS parent_hash bytea,
    ADD COLUMN IF NOT EXISTS moved       jsonb;
CREATE INDEX IF NOT EXISTS refresh_tokens_parent_idx
    ON auth_private.refresh_tokens (parent_hash) WHERE parent_hash IS NOT NULL;
CREATE INDEX IF NOT EXISTS refresh_tokens_moved_idx
    ON auth_private.refresh_tokens (project_id, user_id) WHERE moved IS NOT NULL;

CREATE TABLE IF NOT EXISTS auth_private.moved_accounts (
    user_id    uuid NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
    project_id uuid NOT NULL,
    sessions   bigint NOT NULL,
    moved_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, project_id)
);
REVOKE ALL ON auth_private.moved_accounts FROM PUBLIC;
ALTER TABLE auth_private.moved_accounts ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS oxarium_system_all ON auth_private.moved_accounts;
CREATE POLICY oxarium_system_all ON auth_private.moved_accounts TO oxarium_system USING (true) WITH CHECK (true);

RESET ROLE;
"#;

/// Name of [`MOVED_SQL`].
pub const MOVED: &str = "auth_0012_moved_sessions";

/// Passkeys (auth.md "Phase B: passkeys"), only additions: what a factor of
/// that kind is made of, null for every other. A passkey is there once in a
/// project, and once on the pages of the workspace. It is called after the
/// app or device that keeps it, so two may have the same name.
///
/// `rp_id` is the name of the site that it was added under (null for one that
/// came with an import, until its device has said it), and `holder_checked`
/// says that the device had checked who holds it by then: only so is its
/// check at a sign-in the second step.
pub const PASSKEYS_SQL: &str = r#"
SET LOCAL ROLE oxarium_system;

ALTER TABLE auth_private.factors
    ADD COLUMN IF NOT EXISTS credential_id   bytea,
    ADD COLUMN IF NOT EXISTS public_key      bytea,
    ADD COLUMN IF NOT EXISTS rp_id           text,
    ADD COLUMN IF NOT EXISTS sign_count      bigint,
    ADD COLUMN IF NOT EXISTS transports      jsonb,
    ADD COLUMN IF NOT EXISTS aaguid          uuid,
    ADD COLUMN IF NOT EXISTS backup_eligible boolean,
    ADD COLUMN IF NOT EXISTS backed_up       boolean,
    ADD COLUMN IF NOT EXISTS holder_checked  boolean;
ALTER TABLE auth_private.factors DROP CONSTRAINT IF EXISTS factors_passkey_check;
ALTER TABLE auth_private.factors ADD CONSTRAINT factors_passkey_check CHECK (
    kind <> 'passkey'
    OR (num_nulls(credential_id, public_key, sign_count, transports, backup_eligible, backed_up, holder_checked,
                  verified_at) = 0
        AND octet_length(credential_id) BETWEEN 1 AND 1023
        AND coalesce(char_length(rp_id) <= 253, set_by = 'import')
        AND jsonb_typeof(transports) = 'array'));
CREATE UNIQUE INDEX IF NOT EXISTS factors_credential_key
    ON auth_private.factors (credential_id, coalesce(project_id, '00000000-0000-0000-0000-000000000000'))
    WHERE kind = 'passkey';
DROP INDEX IF EXISTS auth_private.factors_name_key;
CREATE UNIQUE INDEX IF NOT EXISTS factors_name_key
    ON auth_private.factors (user_id, coalesce(project_id, user_id), name) WHERE name <> '' AND kind <> 'passkey';

RESET ROLE;
"#;

/// Name of [`PASSKEYS_SQL`].
pub const PASSKEYS: &str = "auth_0013_passkeys";

/// "That was not me" (auth.md, Phase B), only additions:
///
/// - `not_me` among the events of an account; with a null `project_id` it is
///   the person's own, which no project reads. It says what was done and that
///   a link of a mail was used: no other row does.
/// - Since when a browser is known (null: since before this), so that one
///   that a stranger came with is forgotten together with them.
pub const NOT_ME_SQL: &str = r#"
SET LOCAL ROLE oxarium_system;

ALTER TABLE auth_private.account_events ALTER COLUMN project_id DROP NOT NULL;
ALTER TABLE auth_private.account_events DROP CONSTRAINT IF EXISTS account_events_kind_check;
ALTER TABLE auth_private.account_events ADD CONSTRAINT account_events_kind_check
    CHECK (kind IN ('address_confirmed', 'address_changed', 'password_set', 'password_ended', 'way_added',
                    'way_removed', 'joined', 'banned', 'unbanned', 'not_me'));

ALTER TABLE auth_private.devices ADD COLUMN IF NOT EXISTS first_seen_at timestamptz;
ALTER TABLE auth_private.devices ALTER COLUMN first_seen_at SET DEFAULT now();

RESET ROLE;
"#;

/// Name of [`NOT_ME_SQL`].
pub const NOT_ME: &str = "auth_0014_not_me";

/// What a project's login reads in the Workspace DB: the accounts of its own
/// project and nothing of another (auth-parity 8.2).
///
/// - A `project_<ref>` role sees the accounts of the project that
///   `auth.project_roles` names for it, by their subject, with the
///   account's address, status (the project's ban, or the person's while
///   it lasts) and times; a role it does not name sees
///   none. Only `app` and `readonly`, the workspace's own logins, see the
///   people; any other role sees no person.
/// - Attribute values, balances, ledger entries, payments, subscriptions and
///   entitlements only of those accounts (a payment without an account
///   stays listed with `user_id` null);
///   of an entry another project wrote in a shared ledger, the amounts but
///   not `reason`, `reference`, `payment_id` or `project_id`.
/// - A project's preview role (`<role>_preview`, `preview` in
///   `auth.project_roles`) sees only the accounts that signed in through a
///   preview environment (`consents.preview_seen_at`), and no payment
///   without an account. [`PRODUCTION_VIEWS_SQL`] then splits the billing
///   views by environment instead.
/// - The group `auth_reader` holds the reads; the node agent makes every
///   project role a member (its own grants are reset on each apply).
///
/// Same columns as before, so `CREATE OR REPLACE` keeps what tenants built
/// on them; every view stays a security barrier. A view made of a `UNION
/// ALL` selects from it as a subquery: Postgres flattens a view that is a
/// bare `UNION ALL` into its branches, and the branches are no barrier.
pub const PROJECT_VIEWS_SQL: &str = r#"
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'auth_reader') THEN
        BEGIN
            CREATE ROLE "auth_reader" NOLOGIN NOINHERIT;
        EXCEPTION WHEN duplicate_object OR unique_violation THEN
            NULL; -- created at the same moment by another database of this cluster
        END;
    END IF;
END
$$;

SET LOCAL ROLE oxarium_system;

ALTER TABLE auth.project_roles ADD COLUMN IF NOT EXISTS preview boolean NOT NULL DEFAULT false;
ALTER TABLE auth.project_roles DROP CONSTRAINT IF EXISTS project_roles_project_id_key;
CREATE UNIQUE INDEX IF NOT EXISTS project_roles_project_key ON auth.project_roles (project_id, preview);
ALTER TABLE auth.consents ADD COLUMN IF NOT EXISTS preview_seen_at timestamptz;

CREATE OR REPLACE VIEW auth.users_view WITH (security_barrier = true) AS
    SELECT v.id, v.email, v.name, v.created_at, v.email_verified, v.picture_url, v.status, v.last_seen_at FROM (
        SELECT coalesce(c.subject, c.user_id) AS id, c.email, u.name, c.granted_at AS created_at,
               c.email_confirmed_at IS NOT NULL AS email_verified, u.picture_url,
               CASE WHEN u.status = 'banned' AND (u.banned_until IS NULL OR u.banned_until > now()) THEN 'banned'
                    WHEN u.status <> 'deleted' AND c.banned_until > now() THEN 'banned'
                    WHEN u.status = 'banned' THEN 'active'
                    ELSE u.status END AS status,
               c.last_seen_at
          FROM auth.project_roles pr
          JOIN auth.consents c ON c.project_id = pr.project_id AND (NOT pr.preview OR c.preview_seen_at IS NOT NULL)
          JOIN auth.users u ON u.id = c.user_id
         WHERE pr.role = current_user::text
        UNION ALL
        SELECT u.id, u.email, u.name, u.created_at, u.email_verified, u.picture_url,
               CASE WHEN u.status = 'banned' AND u.banned_until <= now() THEN 'active' ELSE u.status END,
               u.last_seen_at
          FROM auth.users u
         WHERE u.email IS NOT NULL AND current_user::text IN ('app', 'readonly')
    ) v;

CREATE OR REPLACE VIEW auth.user_attributes_view WITH (security_barrier = true) AS
    SELECT v.user_id, v.name, v.value FROM (
        SELECT coalesce(c.subject, c.user_id) AS user_id, a.name, ua.value
          FROM auth.project_roles pr
          JOIN auth.consents c ON c.project_id = pr.project_id AND (NOT pr.preview OR c.preview_seen_at IS NOT NULL)
          JOIN auth.user_attributes ua ON ua.user_id = c.user_id
          JOIN auth.attributes a ON a.id = ua.attribute_id
         WHERE pr.role = current_user::text
           AND (a.scope = 'workspace' OR a.project_id = c.project_id)
        UNION ALL
        SELECT ua.user_id, a.name, ua.value
          FROM auth.user_attributes ua JOIN auth.attributes a ON a.id = ua.attribute_id
         WHERE a.scope = 'workspace' AND current_user::text IN ('app', 'readonly')
    ) v;

CREATE OR REPLACE VIEW auth.project_users_view WITH (security_barrier = true) AS
    SELECT coalesce(c.subject, c.user_id) AS user_id, c.granted_at AS first_seen_at, c.last_seen_at
      FROM auth.project_roles pr
      JOIN auth.consents c ON c.project_id = pr.project_id AND (NOT pr.preview OR c.preview_seen_at IS NOT NULL)
     WHERE pr.role = current_user::text;

CREATE OR REPLACE VIEW ledger.balances_view WITH (security_barrier = true) AS
    SELECT coalesce(c.subject, c.user_id) AS user_id, a.ledger, a.balance, a.updated_at
      FROM auth.project_roles pr
      JOIN auth.consents c ON c.project_id = pr.project_id AND (NOT pr.preview OR c.preview_seen_at IS NOT NULL)
      JOIN ledger.accounts a ON a.user_id = c.user_id
      JOIN ledger.definitions d ON d.name = a.ledger
     WHERE pr.role = current_user::text
       AND (d.scope = 'workspace' OR d.project_id = c.project_id);

CREATE OR REPLACE VIEW ledger.entries_view WITH (security_barrier = true) AS
    SELECT e.id, e.ledger, coalesce(c.subject, c.user_id) AS user_id, e.direction, e.amount, e.balance_after,
           CASE WHEN e.project_id = c.project_id THEN e.reason END AS reason,
           CASE WHEN e.project_id = c.project_id THEN e.reference END AS reference,
           CASE WHEN e.project_id = c.project_id THEN e.payment_id END AS payment_id,
           CASE WHEN e.project_id = c.project_id THEN e.project_id END AS project_id,
           e.created_at
      FROM auth.project_roles pr
      JOIN auth.consents c ON c.project_id = pr.project_id AND (NOT pr.preview OR c.preview_seen_at IS NOT NULL)
      JOIN ledger.entries e ON e.user_id = c.user_id
      JOIN ledger.definitions d ON d.name = e.ledger
     WHERE pr.role = current_user::text
       AND (d.scope = 'workspace' OR d.project_id = c.project_id);

CREATE OR REPLACE VIEW billing.payments_view WITH (security_barrier = true) AS
    SELECT p.id, p.environment_id, p.reference, p.status, p.mode, p.amount, p.refunded_amount, p.currency, p.method,
           p.provider, p.product_id, p.product_key, p.kind, coalesce(c.subject, c.user_id) AS user_id, p.metadata,
           p.created_at, p.paid_at
      FROM auth.project_roles pr
      JOIN billing.payments p ON p.project_id = pr.project_id
      LEFT JOIN auth.consents c ON c.user_id = p.user_id AND c.project_id = p.project_id
     WHERE pr.role = current_user::text
       AND (NOT pr.preview OR c.preview_seen_at IS NOT NULL);

CREATE OR REPLACE VIEW billing.subscriptions_view WITH (security_barrier = true) AS
    SELECT s.id, s.environment_id, coalesce(c.subject, c.user_id) AS user_id, s.product_id, s.status, s.interval,
           s.started_at, s.current_period_end, s.canceled_at
      FROM auth.project_roles pr
      JOIN billing.subscriptions s ON s.project_id = pr.project_id
      LEFT JOIN auth.consents c ON c.user_id = s.user_id AND c.project_id = s.project_id
     WHERE pr.role = current_user::text
       AND (NOT pr.preview OR c.preview_seen_at IS NOT NULL);

CREATE OR REPLACE VIEW billing.entitlements_view WITH (security_barrier = true) AS
    SELECT coalesce(c.subject, c.user_id) AS user_id, e.entitlement,
           CASE WHEN bool_or(e.expires_at IS NULL) THEN NULL ELSE max(e.expires_at) END AS expires_at
      FROM auth.project_roles pr
      JOIN billing.entitlements e ON e.project_id = pr.project_id
      LEFT JOIN auth.consents c ON c.user_id = e.user_id AND c.project_id = e.project_id
     WHERE pr.role = current_user::text
       AND (NOT pr.preview OR c.preview_seen_at IS NOT NULL)
       AND e.revoked_at IS NULL AND (e.expires_at IS NULL OR e.expires_at > now())
     GROUP BY coalesce(c.subject, c.user_id), e.entitlement;

RESET ROLE;

GRANT USAGE ON SCHEMA auth, billing, ledger TO "auth_reader";
GRANT SELECT ON auth.users_view, auth.user_attributes_view, auth.project_users_view,
    ledger.balances_view, ledger.entries_view,
    billing.payments_view, billing.subscriptions_view, billing.entitlements_view TO "auth_reader";
"#;

/// The views of a project's logins while a consent is withdrawn
/// (docs/auth-parity.md "Withdrawing is not deleting"): the account stays
/// listed with its id, status and times, but without the person's
/// address, name or picture, and without the workspace's attributes; its
/// project's own attributes stay. Same columns as [`PROJECT_VIEWS_SQL`];
/// the workspace's own logins see the people as before.
pub const WITHDRAWN_VIEWS_SQL: &str = r#"
SET LOCAL ROLE oxarium_system;

CREATE OR REPLACE VIEW auth.users_view WITH (security_barrier = true) AS
    SELECT v.id, v.email, v.name, v.created_at, v.email_verified, v.picture_url, v.status, v.last_seen_at FROM (
        SELECT coalesce(c.subject, c.user_id) AS id, c.email, u.name, c.granted_at AS created_at,
               c.email_confirmed_at IS NOT NULL AS email_verified, u.picture_url,
               CASE WHEN u.status = 'banned' AND (u.banned_until IS NULL OR u.banned_until > now()) THEN 'banned'
                    WHEN u.status <> 'deleted' AND c.banned_until > now() THEN 'banned'
                    WHEN u.status = 'banned' THEN 'active'
                    ELSE u.status END AS status,
               c.last_seen_at
          FROM auth.project_roles pr
          JOIN auth.consents c ON c.project_id = pr.project_id AND (NOT pr.preview OR c.preview_seen_at IS NOT NULL)
          JOIN auth.users u ON u.id = c.user_id
         WHERE pr.role = current_user::text AND c.withdrawn_at IS NULL
        UNION ALL
        -- Withdrawn: a branch of its own, so that a lookup by address still
        -- reads `consents_project_email_key` above and skips this one.
        SELECT coalesce(c.subject, c.user_id), NULL::text, NULL::text, c.granted_at,
               c.email_confirmed_at IS NOT NULL, NULL::text,
               CASE WHEN u.status = 'banned' AND (u.banned_until IS NULL OR u.banned_until > now()) THEN 'banned'
                    WHEN u.status <> 'deleted' AND c.banned_until > now() THEN 'banned'
                    WHEN u.status = 'banned' THEN 'active'
                    ELSE u.status END,
               c.last_seen_at
          FROM auth.project_roles pr
          JOIN auth.consents c ON c.project_id = pr.project_id AND (NOT pr.preview OR c.preview_seen_at IS NOT NULL)
          JOIN auth.users u ON u.id = c.user_id
         WHERE pr.role = current_user::text AND c.withdrawn_at IS NOT NULL
        UNION ALL
        SELECT u.id, u.email, u.name, u.created_at, u.email_verified, u.picture_url,
               CASE WHEN u.status = 'banned' AND u.banned_until <= now() THEN 'active' ELSE u.status END,
               u.last_seen_at
          FROM auth.users u
         WHERE u.email IS NOT NULL AND current_user::text IN ('app', 'readonly')
    ) v;

CREATE OR REPLACE VIEW auth.user_attributes_view WITH (security_barrier = true) AS
    SELECT v.user_id, v.name, v.value FROM (
        SELECT coalesce(c.subject, c.user_id) AS user_id, a.name, ua.value
          FROM auth.project_roles pr
          JOIN auth.consents c ON c.project_id = pr.project_id AND (NOT pr.preview OR c.preview_seen_at IS NOT NULL)
          JOIN auth.user_attributes ua ON ua.user_id = c.user_id
          JOIN auth.attributes a ON a.id = ua.attribute_id
         WHERE pr.role = current_user::text
           AND ((a.scope = 'workspace' AND c.withdrawn_at IS NULL) OR a.project_id = c.project_id)
        UNION ALL
        SELECT ua.user_id, a.name, ua.value
          FROM auth.user_attributes ua JOIN auth.attributes a ON a.id = ua.attribute_id
         WHERE a.scope = 'workspace' AND current_user::text IN ('app', 'readonly')
    ) v;

RESET ROLE;
"#;

/// Name of [`WITHDRAWN_VIEWS_SQL`].
pub const WITHDRAWN_VIEWS: &str = "views_0005_withdrawn";

/// Each login reads its own kind of environment's payments, subscriptions and
/// entitlements (billing.md: payments at a preview are tests): a project's
/// login those of its production environment, its preview login those of its
/// previews (also of guests without an account). `auth.project_roles` names
/// the production environment; a role without one reads none.
///
/// The column is filled in the same script, one transaction with the views
/// ([`PRODUCTION_PLACEHOLDER`], rendered per database), so no login reads an
/// empty column after the views changed. Rows added later carry it from
/// `sync_project_roles`. Same columns in the same order as before.
pub const PRODUCTION_VIEWS_SQL: &str = r#"
SET LOCAL ROLE oxarium_system;

ALTER TABLE auth.project_roles ADD COLUMN IF NOT EXISTS production_environment_id uuid;
UPDATE auth.project_roles pr SET production_environment_id = r.environment_id
  FROM jsonb_to_recordset('{{production_environments}}'::jsonb) AS r(project_id uuid, environment_id uuid)
 WHERE r.project_id = pr.project_id AND pr.production_environment_id IS DISTINCT FROM r.environment_id;

CREATE OR REPLACE VIEW billing.payments_view WITH (security_barrier = true) AS
    SELECT p.id, p.environment_id, p.reference, p.status, p.mode, p.amount, p.refunded_amount, p.currency, p.method,
           p.provider, p.product_id, p.product_key, p.kind, coalesce(c.subject, c.user_id) AS user_id, p.metadata,
           p.created_at, p.paid_at
      FROM auth.project_roles pr
      JOIN billing.payments p ON p.project_id = pr.project_id
      LEFT JOIN auth.consents c ON c.user_id = p.user_id AND c.project_id = p.project_id
     WHERE pr.role = current_user::text
       AND CASE WHEN pr.preview THEN p.environment_id <> pr.production_environment_id
                ELSE p.environment_id = pr.production_environment_id END;

CREATE OR REPLACE VIEW billing.subscriptions_view WITH (security_barrier = true) AS
    SELECT s.id, s.environment_id, coalesce(c.subject, c.user_id) AS user_id, s.product_id, s.status, s.interval,
           s.started_at, s.current_period_end, s.canceled_at
      FROM auth.project_roles pr
      JOIN billing.subscriptions s ON s.project_id = pr.project_id
      LEFT JOIN auth.consents c ON c.user_id = s.user_id AND c.project_id = s.project_id
     WHERE pr.role = current_user::text
       AND CASE WHEN pr.preview THEN s.environment_id <> pr.production_environment_id
                ELSE s.environment_id = pr.production_environment_id END;

-- What an app reads on every request: two branches, each naming the
-- environment to `entitlements_user_idx (environment_id, user_id, …)`, and
-- the account from `consents_project_subject_key`, so a lookup of one user
-- reads that user's rows only. A subquery under the grouping, so the barrier
-- holds (a bare UNION ALL view is flattened into its branches).
CREATE OR REPLACE VIEW billing.entitlements_view WITH (security_barrier = true) AS
    SELECT v.user_id, v.entitlement,
           CASE WHEN bool_or(v.expires_at IS NULL) THEN NULL ELSE max(v.expires_at) END AS expires_at
      FROM (
        SELECT coalesce(c.subject, c.user_id) AS user_id, e.entitlement, e.expires_at
          FROM auth.project_roles pr
          JOIN auth.consents c ON c.project_id = pr.project_id
          JOIN billing.entitlements e ON e.environment_id = pr.production_environment_id
                                     AND e.project_id = pr.project_id AND e.user_id = c.user_id
         WHERE pr.role = current_user::text AND NOT pr.preview
           AND e.revoked_at IS NULL AND (e.expires_at IS NULL OR e.expires_at > now())
        UNION ALL
        SELECT coalesce(c.subject, c.user_id), e.entitlement, e.expires_at
          FROM auth.project_roles pr
          JOIN auth.consents c ON c.project_id = pr.project_id
          JOIN billing.entitlements e ON e.project_id = pr.project_id
                                     AND e.environment_id <> pr.production_environment_id AND e.user_id = c.user_id
         WHERE pr.role = current_user::text AND pr.preview
           AND e.revoked_at IS NULL AND (e.expires_at IS NULL OR e.expires_at > now())
      ) v
     GROUP BY v.user_id, v.entitlement;

RESET ROLE;
"#;
