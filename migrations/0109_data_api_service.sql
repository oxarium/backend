-- The Data API service (fleet-protocol.md "Data API service").
--
-- routes_data: whether the DB routers' routes snapshot carries roles.authenticator and
-- roles.oxa_service and pool.data. It turns true only once every DB router reports a version
-- that knows them (an older one refuses the whole database entry when it meets an unknown role),
-- and changes together with the routes generation, like routes_platform (0016).
--
-- data_generation: the generation of GET /agent/v1/data/projects, bumped with a NOTIFY whenever
-- what oxa-data serves changes.
--
-- data_revocations: tokens oxa-data must refuse before they expire, for projects with the Data API
-- on, issued up to `before`: those of the sessions one statement ended, or every one of an account
-- (ban, deletion). Deleted a minute after the longest token lifetime. Expand only: older control
-- planes ignore all of it.
ALTER TABLE fleet_state ADD COLUMN IF NOT EXISTS routes_data boolean NOT NULL DEFAULT false;
ALTER TABLE fleet_state ADD COLUMN IF NOT EXISTS data_generation bigint NOT NULL DEFAULT 0;
-- data_unused_since: when the workload `data` was first found without a project that has the API
-- on; it goes 10 minutes later.
ALTER TABLE fleet_state ADD COLUMN IF NOT EXISTS data_unused_since timestamptz;

CREATE TABLE IF NOT EXISTS data_revocations (
    -- An identity, not a serial: its nextval needs no grant on a sequence (the runtime role has
    -- none). Not in commit order: the long-poll reads a few seconds back beside `since`.
    seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id uuid NOT NULL,
    session_ids uuid[],
    sub uuid,
    -- Whose tokens it refuses: those of production's address or of a preview's; NULL: both.
    env text CHECK (env IN ('production', 'preview')),
    before timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT data_revocations_one_kind CHECK (
        (session_ids IS NOT NULL AND cardinality(session_ids) > 0 AND sub IS NULL)
        OR (session_ids IS NULL AND sub IS NOT NULL)
    )
);
CREATE INDEX IF NOT EXISTS data_revocations_created_at ON data_revocations (created_at);

-- A database that oxa-data cannot serve as it is set up (`error` of POST /agent/v1/data/report): the
-- environment shows `failed` while a report of the last 60 s named it. One row a database; only
-- the codes the control plane knows.
CREATE TABLE IF NOT EXISTS data_api_errors (
    database_id uuid PRIMARY KEY REFERENCES databases (id) ON DELETE CASCADE,
    error text NOT NULL CHECK (error IN ('embed_function_missing', 'embed_function_denied')),
    seen_at timestamptz NOT NULL
);

-- What GET /agent/v1/data/projects is made of moves data_generation, whoever wrote it: secret keys,
-- signing keys, a project's labels or suspension, sign-in of the workspace, preview environments,
-- databases, the Data API state an agent reports, the DB routers' places, and the setting (every
-- change but switching on, which the code moves after its commit, after this replica knows the
-- project: the switch-on order of fleet-protocol.md). The same for the HTTP routes generation: the
-- `data` platform service (its instances as upstreams) and the paths `/rest/v1` and
-- `/preview/<name>/rest/v1` of the API hosts of projects with the API on.
--
-- fleet_state is one row: taken in the middle of another transaction it would line every writer up
-- until that one commits, and deadlock with one that holds a node or a database and then wants it.
-- So these are row triggers that fire only for a row that really changed, deferred to the commit
-- (CONSTRAINT … INITIALLY DEFERRED: the row is taken last), and they bump once per transaction
-- however many rows changed (a transaction-local setting remembers it).
CREATE OR REPLACE FUNCTION data_generation_bump_once() RETURNS void
LANGUAGE plpgsql AS $$
DECLARE
    g bigint;
BEGIN
    IF current_setting('oxarium.data_bumped', true) IS DISTINCT FROM 'on' THEN
        PERFORM set_config('oxarium.data_bumped', 'on', true);
        UPDATE fleet_state SET data_generation = data_generation + 1 RETURNING data_generation INTO g;
        PERFORM pg_notify('oxarium_data_generation', g::text);
    END IF;
END $$;

CREATE OR REPLACE FUNCTION http_routes_bump_once() RETURNS void
LANGUAGE plpgsql AS $$
DECLARE
    g bigint;
BEGIN
    IF current_setting('oxarium.http_routes_bumped', true) IS DISTINCT FROM 'on' THEN
        PERFORM set_config('oxarium.http_routes_bumped', 'on', true);
        UPDATE fleet_state SET http_routes_generation = http_routes_generation + 1
            RETURNING http_routes_generation INTO g;
        PERFORM pg_notify('oxarium_http_routes', g::text);
    END IF;
END $$;

CREATE OR REPLACE FUNCTION data_generation_bump() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    PERFORM data_generation_bump_once();
    RETURN NULL;
END $$;

CREATE OR REPLACE FUNCTION http_routes_bump() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    PERFORM http_routes_bump_once();
    RETURN NULL;
END $$;

CREATE OR REPLACE FUNCTION data_generation_and_http_routes_bump() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    PERFORM data_generation_bump_once();
    PERFORM http_routes_bump_once();
    RETURN NULL;
END $$;

-- An instance of a system workload: a DB router moves the snapshot (db_routers), a `data` instance
-- the HTTP routes (upstreams).
CREATE OR REPLACE FUNCTION data_instance_bump() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    workload text;
BEGIN
    SELECT CASE WHEN w.name = 'data' THEN 'data' ELSE w.spec->>'identity' END INTO workload
      FROM system_workloads w WHERE w.id = COALESCE(NEW.workload_id, OLD.workload_id);
    IF workload = 'db-router' THEN
        PERFORM data_generation_bump_once();
    ELSIF workload = 'data' THEN
        PERFORM http_routes_bump_once();
    END IF;
    RETURN NULL;
END $$;

-- secret keys (an expired key that is deleted was already out of the snapshot; a delete that finds
-- nothing fires nothing)
DROP TRIGGER IF EXISTS data_generation_secret_keys_insert ON auth_secret_keys;
CREATE CONSTRAINT TRIGGER data_generation_secret_keys_insert AFTER INSERT OR DELETE ON auth_secret_keys
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION data_generation_bump();
DROP TRIGGER IF EXISTS data_generation_secret_keys_update ON auth_secret_keys;
CREATE CONSTRAINT TRIGGER data_generation_secret_keys_update AFTER UPDATE ON auth_secret_keys
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
    WHEN (OLD.key_hash IS DISTINCT FROM NEW.key_hash OR OLD.expires_at IS DISTINCT FROM NEW.expires_at
          OR OLD.environment_id IS DISTINCT FROM NEW.environment_id)
    EXECUTE FUNCTION data_generation_bump();

-- signing keys (added a day before they are due, deleted after the overlap)
DROP TRIGGER IF EXISTS data_generation_signing_keys ON auth_project_signing_keys;
CREATE CONSTRAINT TRIGGER data_generation_signing_keys AFTER INSERT OR DELETE ON auth_project_signing_keys
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION data_generation_bump();

-- projects: the labels, the suspension; and the API hosts with them
DROP TRIGGER IF EXISTS data_generation_projects_update ON projects;
CREATE CONSTRAINT TRIGGER data_generation_projects_update AFTER UPDATE ON projects
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
    WHEN (OLD.api_label IS DISTINCT FROM NEW.api_label OR OLD.suspended_at IS DISTINCT FROM NEW.suspended_at)
    EXECUTE FUNCTION data_generation_bump();
DROP TRIGGER IF EXISTS data_generation_projects_delete ON projects;
CREATE CONSTRAINT TRIGGER data_generation_projects_delete AFTER DELETE ON projects
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION data_generation_bump();

-- sign-in of the workspace
DROP TRIGGER IF EXISTS data_generation_workspace_auth_change ON workspace_auth;
CREATE CONSTRAINT TRIGGER data_generation_workspace_auth_change AFTER INSERT OR DELETE ON workspace_auth
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION data_generation_bump();
DROP TRIGGER IF EXISTS data_generation_workspace_auth_update ON workspace_auth;
CREATE CONSTRAINT TRIGGER data_generation_workspace_auth_update AFTER UPDATE ON workspace_auth
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (OLD.enabled IS DISTINCT FROM NEW.enabled)
    EXECUTE FUNCTION data_generation_bump();

-- preview environments: their names are paths, their suspension takes them out
DROP TRIGGER IF EXISTS data_generation_environments_update ON environments;
CREATE CONSTRAINT TRIGGER data_generation_environments_update AFTER UPDATE ON environments
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
    WHEN (OLD.name IS DISTINCT FROM NEW.name OR OLD.suspended_at IS DISTINCT FROM NEW.suspended_at)
    EXECUTE FUNCTION data_generation_and_http_routes_bump();
DROP TRIGGER IF EXISTS data_generation_environments_delete ON environments;
CREATE CONSTRAINT TRIGGER data_generation_environments_delete AFTER DELETE ON environments
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION data_generation_and_http_routes_bump();

-- databases: their instance and size; one coming or going is a preview path
DROP TRIGGER IF EXISTS data_generation_databases_change ON databases;
CREATE CONSTRAINT TRIGGER data_generation_databases_change AFTER INSERT OR DELETE ON databases
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION data_generation_and_http_routes_bump();
DROP TRIGGER IF EXISTS data_generation_databases_update ON databases;
CREATE CONSTRAINT TRIGGER data_generation_databases_update AFTER UPDATE ON databases
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
    WHEN (OLD.instance_id IS DISTINCT FROM NEW.instance_id OR OLD.deleted_at IS DISTINCT FROM NEW.deleted_at
          OR OLD.memory_bytes IS DISTINCT FROM NEW.memory_bytes)
    EXECUTE FUNCTION data_generation_and_http_routes_bump();

-- a database's tier: pool_data follows it
DROP TRIGGER IF EXISTS data_generation_databases_tier ON databases;
CREATE CONSTRAINT TRIGGER data_generation_databases_tier AFTER UPDATE ON databases
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
    WHEN (OLD.tier IS DISTINCT FROM NEW.tier)
    EXECUTE FUNCTION data_generation_bump();

-- the Data API state an agent reports, and the running max_connections (pool_data follows it)
DROP TRIGGER IF EXISTS data_generation_data_api_state ON instances;
CREATE CONSTRAINT TRIGGER data_generation_data_api_state AFTER UPDATE ON instances
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
    WHEN (OLD.postgres -> 'data_api' IS DISTINCT FROM NEW.postgres -> 'data_api'
          OR OLD.postgres -> 'max_connections' IS DISTINCT FROM NEW.postgres -> 'max_connections')
    EXECUTE FUNCTION data_generation_bump();

-- a node's CPUs: pool_data of a self-hosted database follows them
DROP TRIGGER IF EXISTS data_generation_node_cpus ON nodes;
CREATE CONSTRAINT TRIGGER data_generation_node_cpus AFTER UPDATE ON nodes
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
    WHEN (OLD.cpu_millis IS DISTINCT FROM NEW.cpu_millis)
    EXECUTE FUNCTION data_generation_bump();

-- DB routers and `data` instances: placed, gone, or (for `data`) their state and address
DROP TRIGGER IF EXISTS data_instances_change ON instances;
CREATE CONSTRAINT TRIGGER data_instances_change AFTER INSERT OR DELETE ON instances
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
    EXECUTE FUNCTION data_instance_bump();
DROP TRIGGER IF EXISTS data_instances_update ON instances;
CREATE CONSTRAINT TRIGGER data_instances_update AFTER UPDATE ON instances
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
    WHEN (NEW.workload_id IS NOT NULL AND (OLD.state IS DISTINCT FROM NEW.state
          OR OLD.address IS DISTINCT FROM NEW.address OR OLD.node_id IS DISTINCT FROM NEW.node_id))
    EXECUTE FUNCTION data_instance_bump();

-- the setting: switching off and a change of what the snapshot holds while on move it here, at the
-- commit, so that closing never depends on a call after it (switching on is the code's, above); any
-- change of `enabled` moves the HTTP routes.
DROP TRIGGER IF EXISTS data_generation_setting_update ON project_data_api;
CREATE CONSTRAINT TRIGGER data_generation_setting_update AFTER UPDATE ON project_data_api
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
    WHEN ((OLD.enabled AND NOT NEW.enabled)
          OR (OLD.enabled AND NEW.enabled AND (OLD.schemas IS DISTINCT FROM NEW.schemas
              OR OLD.max_rows IS DISTINCT FROM NEW.max_rows OR OLD.anon_exact_count IS DISTINCT FROM NEW.anon_exact_count)))
    EXECUTE FUNCTION data_generation_bump();
DROP TRIGGER IF EXISTS data_generation_setting_delete ON project_data_api;
CREATE CONSTRAINT TRIGGER data_generation_setting_delete AFTER DELETE ON project_data_api
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (OLD.enabled)
    EXECUTE FUNCTION data_generation_and_http_routes_bump();
DROP TRIGGER IF EXISTS http_routes_setting_insert ON project_data_api;
CREATE CONSTRAINT TRIGGER http_routes_setting_insert AFTER INSERT ON project_data_api
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.enabled)
    EXECUTE FUNCTION http_routes_bump();
DROP TRIGGER IF EXISTS http_routes_setting_update ON project_data_api;
CREATE CONSTRAINT TRIGGER http_routes_setting_update AFTER UPDATE ON project_data_api
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (OLD.enabled IS DISTINCT FROM NEW.enabled)
    EXECUTE FUNCTION http_routes_bump();
