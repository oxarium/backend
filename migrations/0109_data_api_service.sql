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
    before timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT data_revocations_one_kind CHECK (
        (session_ids IS NOT NULL AND cardinality(session_ids) > 0 AND sub IS NULL)
        OR (session_ids IS NULL AND sub IS NOT NULL)
    )
);
CREATE INDEX IF NOT EXISTS data_revocations_created_at ON data_revocations (created_at);

-- What GET /agent/v1/data/projects is made of moves data_generation in the transaction that changed
-- it, whoever wrote it: secret keys, signing keys, a project's labels or suspension, sign-in of the
-- workspace, preview environments, databases, the Data API state an agent reports, and the DB
-- routers' places. The setting itself moves it from the code, after the commit (the switch-on order,
-- fleet-protocol.md). Statement triggers where a statement may touch many rows; row triggers only
-- with a condition. Nothing runs while nothing changes.
CREATE OR REPLACE FUNCTION data_generation_bump() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    g bigint;
BEGIN
    UPDATE fleet_state SET data_generation = data_generation + 1 RETURNING data_generation INTO g;
    PERFORM pg_notify('oxarium_data_generation', g::text);
    RETURN NULL;
END $$;

CREATE OR REPLACE FUNCTION data_generation_bump_router() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM system_workloads w
                WHERE w.id = COALESCE(NEW.workload_id, OLD.workload_id) AND w.spec->>'identity' = 'db-router') THEN
        PERFORM data_generation_bump_now();
    END IF;
    RETURN NULL;
END $$;

CREATE OR REPLACE FUNCTION data_generation_bump_now() RETURNS void
LANGUAGE plpgsql AS $$
DECLARE
    g bigint;
BEGIN
    UPDATE fleet_state SET data_generation = data_generation + 1 RETURNING data_generation INTO g;
    PERFORM pg_notify('oxarium_data_generation', g::text);
END $$;

DROP TRIGGER IF EXISTS data_generation_secret_keys ON auth_secret_keys;
CREATE TRIGGER data_generation_secret_keys AFTER INSERT OR UPDATE OR DELETE ON auth_secret_keys
    FOR EACH STATEMENT EXECUTE FUNCTION data_generation_bump();
DROP TRIGGER IF EXISTS data_generation_signing_keys ON auth_project_signing_keys;
CREATE TRIGGER data_generation_signing_keys AFTER INSERT OR DELETE ON auth_project_signing_keys
    FOR EACH STATEMENT EXECUTE FUNCTION data_generation_bump();
DROP TRIGGER IF EXISTS data_generation_projects ON projects;
CREATE TRIGGER data_generation_projects AFTER UPDATE OF api_label, suspended_at OR DELETE ON projects
    FOR EACH STATEMENT EXECUTE FUNCTION data_generation_bump();
DROP TRIGGER IF EXISTS data_generation_workspace_auth ON workspace_auth;
CREATE TRIGGER data_generation_workspace_auth AFTER INSERT OR UPDATE OF enabled OR DELETE ON workspace_auth
    FOR EACH STATEMENT EXECUTE FUNCTION data_generation_bump();
DROP TRIGGER IF EXISTS data_generation_environments ON environments;
CREATE TRIGGER data_generation_environments AFTER UPDATE OF name, suspended_at OR DELETE ON environments
    FOR EACH STATEMENT EXECUTE FUNCTION data_generation_bump();
DROP TRIGGER IF EXISTS data_generation_databases ON databases;
CREATE TRIGGER data_generation_databases AFTER UPDATE OF instance_id, deleted_at, memory_bytes OR DELETE ON databases
    FOR EACH STATEMENT EXECUTE FUNCTION data_generation_bump();
DROP TRIGGER IF EXISTS data_generation_data_api_state ON instances;
CREATE TRIGGER data_generation_data_api_state AFTER UPDATE OF postgres ON instances
    FOR EACH ROW WHEN (OLD.postgres -> 'data_api' IS DISTINCT FROM NEW.postgres -> 'data_api')
    EXECUTE FUNCTION data_generation_bump();
DROP TRIGGER IF EXISTS data_generation_routers ON instances;
CREATE TRIGGER data_generation_routers AFTER INSERT OR DELETE ON instances
    FOR EACH ROW EXECUTE FUNCTION data_generation_bump_router();

-- The HTTP routers' snapshot names the `data` platform service (its instances as upstreams) and,
-- on the API hosts of projects with the API on, the paths `/rest/v1` and `/preview/<name>/rest/v1`
-- of each preview with a database. What changes them moves the HTTP routes generation, whoever
-- wrote it: the setting, a database coming or going, an instance of `data` changing.
CREATE OR REPLACE FUNCTION http_routes_bump() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    g bigint;
BEGIN
    UPDATE fleet_state SET http_routes_generation = http_routes_generation + 1 RETURNING http_routes_generation INTO g;
    PERFORM pg_notify('oxarium_http_routes', g::text);
    RETURN NULL;
END $$;

CREATE OR REPLACE FUNCTION http_routes_bump_data_instance() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    g bigint;
BEGIN
    IF EXISTS (SELECT 1 FROM system_workloads w
                WHERE w.id = COALESCE(NEW.workload_id, OLD.workload_id) AND w.name = 'data') THEN
        UPDATE fleet_state SET http_routes_generation = http_routes_generation + 1 RETURNING http_routes_generation INTO g;
        PERFORM pg_notify('oxarium_http_routes', g::text);
    END IF;
    RETURN NULL;
END $$;

DROP TRIGGER IF EXISTS http_routes_data_api ON project_data_api;
CREATE TRIGGER http_routes_data_api AFTER INSERT OR UPDATE OF enabled OR DELETE ON project_data_api
    FOR EACH STATEMENT EXECUTE FUNCTION http_routes_bump();
DROP TRIGGER IF EXISTS http_routes_databases ON databases;
CREATE TRIGGER http_routes_databases AFTER INSERT OR UPDATE OF deleted_at OR DELETE ON databases
    FOR EACH STATEMENT EXECUTE FUNCTION http_routes_bump();
DROP TRIGGER IF EXISTS http_routes_data_instances ON instances;
CREATE TRIGGER http_routes_data_instances AFTER INSERT OR DELETE ON instances
    FOR EACH ROW EXECUTE FUNCTION http_routes_bump_data_instance();
DROP TRIGGER IF EXISTS http_routes_data_instance_state ON instances;
CREATE TRIGGER http_routes_data_instance_state AFTER UPDATE OF state, address, healthy ON instances
    FOR EACH ROW WHEN (OLD.state IS DISTINCT FROM NEW.state OR OLD.address IS DISTINCT FROM NEW.address
                       OR OLD.healthy IS DISTINCT FROM NEW.healthy)
    EXECUTE FUNCTION http_routes_bump_data_instance();
