-- Iteration 4, slice 1: compute and deploy (contract/compute.md).
--
-- Services are defined per project and run per environment (a service
-- runtime). A deployment is one environment at one set of images; app
-- instances are `container` instances owned by a service runtime and a
-- deployment instead of a system workload.
--
-- Lock order (extends 0004): database rows, workload rows, environment rows
-- (`FOR NO KEY UPDATE`: every compute change of an environment takes it
-- first), node rows in id order, then instances, operations, deployments and
-- runtimes. Reports lock their node and then their instances; the only
-- compute rows they write are `cron_runs` and `compute_attention`, and no
-- other transaction holds a `compute_attention` row across another lock.

-- ------------------------------------------------------------------ projects

-- `ref`: 10 characters [a-z0-9] starting with a letter; part of every default
-- hostname and image repository, so it never changes.
CREATE FUNCTION oxarium_backfill_project_ref() RETURNS text
LANGUAGE sql VOLATILE AS $$
    SELECT chr(97 + get_byte(b, 0) % 26)
           || string_agg(substr('abcdefghijklmnopqrstuvwxyz0123456789',
                                1 + get_byte(b, CASE WHEN i <= 5 THEN i ELSE i + 4 END) % 36, 1), '' ORDER BY i)
    FROM (SELECT uuid_send(gen_random_uuid()) AS b) r, generate_series(1, 9) AS i
    GROUP BY b
$$;
ALTER TABLE projects ADD COLUMN ref text;
UPDATE projects SET ref = oxarium_backfill_project_ref();
DROP FUNCTION oxarium_backfill_project_ref();
ALTER TABLE projects
    ALTER COLUMN ref SET NOT NULL,
    ADD CONSTRAINT projects_ref_format CHECK (ref ~ '^[a-z][a-z0-9]{9}$'),
    ADD CONSTRAINT projects_ref_key UNIQUE (ref);

CREATE FUNCTION projects_ref_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.ref IS DISTINCT FROM OLD.ref THEN
        RAISE EXCEPTION 'projects.ref is immutable';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER projects_ref_immutable
    BEFORE UPDATE OF ref ON projects
    FOR EACH ROW EXECUTE FUNCTION projects_ref_immutable();

-- ------------------------------------------------------------------ environments

ALTER TABLE environments
    ADD COLUMN git_branch text CHECK (git_branch IS NULL OR char_length(git_branch) <= 255),
    ADD COLUMN auto_created boolean NOT NULL DEFAULT false,
    -- The newest `ready` deployment (FK added below).
    ADD COLUMN active_deployment_id uuid;

-- Counts every change of an environment's variables; a service runtime
-- remembers the value its instances were started with (`config_stale`).
-- A table of its own, so that writing a variable never takes the
-- environment's row lock (the first lock of every compute change; managed
-- variables are written while a database row is locked).
CREATE TABLE environment_versions (
    environment_id uuid PRIMARY KEY REFERENCES environments (id) ON DELETE CASCADE,
    variables      bigint NOT NULL DEFAULT 0
);
INSERT INTO environment_versions (environment_id) SELECT id FROM environments;

CREATE FUNCTION environments_add_version() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO environment_versions (environment_id) VALUES (NEW.id);
    RETURN NULL;
END $$;
CREATE TRIGGER environments_add_version
    AFTER INSERT ON environments
    FOR EACH ROW EXECUTE FUNCTION environments_add_version();

CREATE FUNCTION variables_bump_environment() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    UPDATE environment_versions SET variables = variables + 1
    WHERE environment_id = COALESCE(NEW.environment_id, OLD.environment_id);
    RETURN NULL;
END $$;
CREATE TRIGGER variables_bump_environment
    AFTER INSERT OR UPDATE OR DELETE ON variables
    FOR EACH ROW EXECUTE FUNCTION variables_bump_environment();

-- ------------------------------------------------------------------ services

CREATE TABLE services (
    id           uuid PRIMARY KEY,
    project_id   uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    workspace_id uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    name         text NOT NULL CHECK (name ~ '^[a-z][a-z0-9-]{0,19}$'),
    kind         text NOT NULL CHECK (kind IN ('web', 'api', 'worker', 'cron')),
    root         text NOT NULL DEFAULT '.' CHECK (char_length(root) BETWEEN 1 AND 255),
    -- `ServiceConfig` as set through the API and by the last `oxarium.toml`.
    config       jsonb NOT NULL DEFAULT '{}',
    -- Keys of `config` the last deployment's `oxarium.toml` set.
    config_keys_from_file text[] NOT NULL DEFAULT '{}',
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT services_project_name_key UNIQUE (project_id, name)
);
CREATE INDEX services_workspace_idx ON services (workspace_id);

-- ------------------------------------------------------------------ deployments

CREATE TABLE deployments (
    id              uuid PRIMARY KEY,
    -- Counts up per environment.
    number          integer NOT NULL CHECK (number > 0),
    workspace_id    uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    project_id      uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    environment_id  uuid NOT NULL REFERENCES environments (id) ON DELETE CASCADE,
    status          text NOT NULL CHECK (status IN (
                        'awaiting_upload', 'queued', 'building', 'planned', 'awaiting_approval', 'migrating',
                        'releasing', 'ready', 'failed', 'canceled', 'superseded')),
    status_message  text,
    status_detail   text CHECK (status_detail IS NULL OR char_length(status_detail) <= 2000),
    source_type     text NOT NULL CHECK (source_type IN ('git', 'upload', 'images', 'deployment')),
    source_deployment_id uuid REFERENCES deployments (id) ON DELETE SET NULL,
    source_kind     text CHECK (source_kind IS NULL OR source_kind IN ('promote', 'rollback', 'restart')),
    trigger         text NOT NULL DEFAULT 'api' CHECK (trigger IN ('api', 'github_push', 'github_pull_request')),
    -- `DeploymentGit` (informational for images).
    git             jsonb,
    -- The text of `oxarium.toml` that travelled with the request.
    config_text     text CHECK (config_text IS NULL OR octet_length(config_text) <= 65536),
    -- The migration plan (`MigrationPlan`); NULL = not evaluated.
    migration_plan  jsonb,
    -- `{ command, service_name, state }`.
    release_command jsonb,
    -- A token deploys or promotes to production: held after the plan.
    needs_approval  boolean NOT NULL DEFAULT false,
    approval_id     uuid REFERENCES approvals (id) ON DELETE SET NULL,
    schema_newer    boolean NOT NULL DEFAULT false,
    -- The environment's `variables_version` when the release took its variables.
    variables_version bigint,
    created_by_type text NOT NULL CHECK (created_by_type IN ('account', 'token', 'system')),
    created_by_id   uuid,
    created_by_name text NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    started_at      timestamptz,
    -- When the release's routes were switched (drain timers count from here).
    switched_at     timestamptz,
    finished_at     timestamptz,
    CONSTRAINT deployments_environment_number_key UNIQUE (environment_id, number)
);
CREATE INDEX deployments_environment_idx ON deployments (environment_id, id DESC);
CREATE INDEX deployments_project_idx ON deployments (project_id, id DESC);
CREATE INDEX deployments_workspace_idx ON deployments (workspace_id);
CREATE INDEX deployments_source_idx ON deployments (source_deployment_id) WHERE source_deployment_id IS NOT NULL;
CREATE INDEX deployments_approval_idx ON deployments (approval_id) WHERE approval_id IS NOT NULL;
-- Deployments that are not finished (the controller's work).
CREATE INDEX deployments_open_idx ON deployments (environment_id, number)
    WHERE status NOT IN ('ready', 'failed', 'canceled', 'superseded');

ALTER TABLE environments
    ADD CONSTRAINT environments_active_deployment_fkey
        FOREIGN KEY (active_deployment_id) REFERENCES deployments (id) ON DELETE SET NULL;
CREATE INDEX environments_active_deployment_idx ON environments (active_deployment_id)
    WHERE active_deployment_id IS NOT NULL;

-- One row per service a deployment releases: its image (`builds[]`), the
-- service configuration in effect, and how far its release got.
CREATE TABLE deployment_services (
    deployment_id uuid NOT NULL REFERENCES deployments (id) ON DELETE CASCADE,
    service_id    uuid NOT NULL REFERENCES services (id) ON DELETE CASCADE,
    service_name  text NOT NULL,
    kind          text NOT NULL CHECK (kind IN ('web', 'api', 'worker', 'cron')),
    state         text NOT NULL DEFAULT 'skipped'
                  CHECK (state IN ('pending', 'building', 'succeeded', 'failed', 'skipped')),
    location      text NOT NULL DEFAULT 'external' CHECK (location IN ('external', 'builder', 'system')),
    builder       text,
    runtime       text CHECK (runtime IS NULL OR runtime IN ('container', 'static')),
    start         text,
    -- `repository@sha256:…`
    image         text CHECK (image IS NULL OR char_length(image) <= 512),
    image_bytes   bigint,
    duration_ms   bigint,
    reused        boolean NOT NULL DEFAULT false,
    strategy      text CHECK (strategy IS NULL OR strategy IN ('rolling', 'recreate')),
    -- The effective `ServiceConfig` of this deployment.
    config        jsonb NOT NULL DEFAULT '{}',
    -- Release progress: `pending` → `starting` → `healthy`.
    phase         text NOT NULL DEFAULT 'pending' CHECK (phase IN ('pending', 'starting', 'healthy')),
    phase_since   timestamptz,
    PRIMARY KEY (deployment_id, service_id)
);
CREATE INDEX deployment_services_service_idx ON deployment_services (service_id);

-- Migration files and the seed of a deployment's request, kept for the slice
-- that plans and applies them (never selected with the deployment itself).
CREATE TABLE deployment_files (
    deployment_id uuid NOT NULL REFERENCES deployments (id) ON DELETE CASCADE,
    kind          text NOT NULL CHECK (kind IN ('migration', 'seed')),
    position      integer NOT NULL,
    name          text NOT NULL,
    sha256        bytea NOT NULL CHECK (octet_length(sha256) = 32),
    sql           text NOT NULL CHECK (octet_length(sql) <= 1048576),
    PRIMARY KEY (deployment_id, kind, position)
);

-- The environment's variables as a release took them (one sealed JSON object
-- per deployment): what `secret_env` of the deployment's instances carries.
CREATE TABLE deployment_env (
    deployment_id uuid PRIMARY KEY REFERENCES deployments (id) ON DELETE CASCADE,
    key_id        text NOT NULL,
    sealed        bytea NOT NULL
);

-- ------------------------------------------------------------------ service runtimes

-- A service in one environment. Created by its first deployment there.
CREATE TABLE service_runtimes (
    -- Also the service's id in the HTTP routes snapshot (a service id alone
    -- is not unique there: the same service runs in several environments).
    id             uuid PRIMARY KEY,
    service_id     uuid NOT NULL REFERENCES services (id) ON DELETE CASCADE,
    environment_id uuid NOT NULL REFERENCES environments (id) ON DELETE CASCADE,
    project_id     uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    tier           text NOT NULL DEFAULT 'free' CHECK (tier IN ('free', 'paid')),
    replicas       integer NOT NULL DEFAULT 1 CHECK (replicas BETWEEN 0 AND 10),
    cpu_millis     integer NOT NULL CHECK (cpu_millis BETWEEN 50 AND 4000),
    memory_bytes   bigint NOT NULL CHECK (memory_bytes BETWEEN 33554432 AND 8589934592),
    -- NULL = never sleeps.
    sleep_after_s  integer CHECK (sleep_after_s IS NULL OR sleep_after_s BETWEEN 60 AND 86400),
    public         boolean NOT NULL DEFAULT false,
    -- NULL = the installation's default (`COMPUTE_SANDBOX`).
    sandbox        text CHECK (sandbox IS NULL OR sandbox IN ('gvisor', 'runc')),
    -- What runs: the deployment whose image serves, its image and configuration.
    deployment_id  uuid REFERENCES deployments (id) ON DELETE SET NULL,
    image          text,
    runtime        text CHECK (runtime IS NULL OR runtime IN ('container', 'static')),
    config         jsonb NOT NULL DEFAULT '{}',
    -- `releasing`: the HTTP router holds requests (a `recreate` release).
    route_status   text NOT NULL DEFAULT 'active' CHECK (route_status IN ('active', 'releasing', 'suspended')),
    status_message text,
    variables_version bigint NOT NULL DEFAULT 0,
    -- A "run now" was asked: the next reported run is `manual`.
    manual_run_at  timestamptz,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT service_runtimes_environment_service_key UNIQUE (environment_id, service_id)
);
CREATE INDEX service_runtimes_service_idx ON service_runtimes (service_id);
CREATE INDEX service_runtimes_project_idx ON service_runtimes (project_id);
CREATE INDEX service_runtimes_deployment_idx ON service_runtimes (deployment_id) WHERE deployment_id IS NOT NULL;

-- Environments the deployment controller must look at, and not before when.
-- Written in statements of their own (outside the writers' transactions,
-- except reports): no foreign key, so an insert never waits for a lock on
-- the environment; rows of deleted environments are dropped by the controller.
CREATE TABLE compute_attention (
    environment_id uuid PRIMARY KEY,
    due_at         timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX compute_attention_due_idx ON compute_attention (due_at);

-- ------------------------------------------------------------------ app instances

-- App instances are `container` instances without a system workload.
ALTER TABLE instances
    ADD COLUMN service_id uuid REFERENCES services (id) ON DELETE CASCADE,
    ADD COLUMN environment_id uuid REFERENCES environments (id) ON DELETE CASCADE,
    ADD COLUMN deployment_id uuid REFERENCES deployments (id) ON DELETE CASCADE,
    -- Set when a release switched the routes away from this instance: it is
    -- listed as `draining`, stopped after 30 s and removed after its stop grace.
    ADD COLUMN draining_since timestamptz,
    -- Reports about this generation or a later one describe the container
    -- as it runs now. `hosts`, `isolation`, `sleep_after_s`, `health` and
    -- `schedule` change in place: they raise `generation` but not this, so
    -- a running instance keeps its routes while the agent catches up.
    ADD COLUMN run_generation bigint NOT NULL DEFAULT 1,
    -- The agent's `app` report block (connections, last exit, memory, CPU).
    ADD COLUMN app jsonb;
ALTER TABLE instances DROP CONSTRAINT instances_kind_check;
ALTER TABLE instances ADD CONSTRAINT instances_kind_check CHECK (kind IN ('container', 'postgres', 'build'));
ALTER TABLE instances DROP CONSTRAINT instances_owner;
ALTER TABLE instances ADD CONSTRAINT instances_owner CHECK (
    (kind = 'container' AND workload_id IS NOT NULL AND database_id IS NULL AND service_id IS NULL
        AND environment_id IS NULL AND deployment_id IS NULL)
    OR (kind = 'container' AND workload_id IS NULL AND database_id IS NULL AND service_id IS NOT NULL
        AND environment_id IS NOT NULL AND deployment_id IS NOT NULL)
    OR (kind = 'postgres' AND workload_id IS NULL AND database_id IS NOT NULL AND volume_id IS NOT NULL
        AND service_id IS NULL));
CREATE INDEX instances_environment_idx ON instances (environment_id, service_id) WHERE environment_id IS NOT NULL;
CREATE INDEX instances_service_idx ON instances (service_id) WHERE service_id IS NOT NULL;
CREATE INDEX instances_deployment_idx ON instances (deployment_id) WHERE deployment_id IS NOT NULL;

-- The last 100 runs of a cron service in an environment.
CREATE TABLE cron_runs (
    id            uuid PRIMARY KEY,
    runtime_id    uuid NOT NULL REFERENCES service_runtimes (id) ON DELETE CASCADE,
    scheduled_for timestamptz NOT NULL,
    started_at    timestamptz,
    finished_at   timestamptz,
    state         text NOT NULL CHECK (state IN ('running', 'succeeded', 'failed', 'timeout', 'skipped_overlap')),
    exit_code     integer,
    trigger       text NOT NULL DEFAULT 'schedule' CHECK (trigger IN ('schedule', 'manual')),
    CONSTRAINT cron_runs_runtime_scheduled_key UNIQUE (runtime_id, scheduled_for)
);

-- ------------------------------------------------------------------ operations

ALTER TABLE operations DROP CONSTRAINT operations_kind_check;
ALTER TABLE operations ADD CONSTRAINT operations_kind_check CHECK (kind IN (
    'instance.restart', 'postgres.backup', 'postgres.system_migration', 'postgres.extension_drop',
    'volume.delete', 'instance.run', 'image.prune'));
-- One open "run now" per cron instance, one open prune per node.
CREATE UNIQUE INDEX operations_open_run_key ON operations (instance_id)
    WHERE state IN ('pending', 'running') AND kind = 'instance.run';
CREATE UNIQUE INDEX operations_open_prune_key ON operations (node_id)
    WHERE state IN ('pending', 'running') AND kind = 'image.prune';

-- ------------------------------------------------------------------ approvals

ALTER TABLE approvals DROP CONSTRAINT approvals_action_check;
ALTER TABLE approvals ADD CONSTRAINT approvals_action_check CHECK (action IN (
    'variable.set', 'variable.delete', 'database.create', 'database.backup', 'database.restore',
    'database.credentials_rotate', 'database.extension_add', 'database.extension_remove',
    'database.session', 'database.query', 'database.migration',
    'deployment.release', 'service.update', 'service.remove', 'service.run'));
ALTER TABLE approvals
    -- `deployment.release` only.
    ADD COLUMN deployment_id uuid,
    -- `service.*` only.
    ADD COLUMN service_id uuid;
CREATE INDEX approvals_deployment_idx ON approvals (deployment_id) WHERE deployment_id IS NOT NULL;

-- ------------------------------------------------------------------ HTTP routers

-- Certificates the HTTP routers serve. `operator`: the wildcard certificate
-- of `APPS_TLS_CERT_FILE` (at most one); `acme` comes with custom domains.
CREATE TABLE certificates (
    id         uuid PRIMARY KEY,
    origin     text NOT NULL CHECK (origin IN ('operator', 'acme')),
    names      text[] NOT NULL CHECK (cardinality(names) BETWEEN 1 AND 100),
    chain_pem  text NOT NULL,
    -- The private key (PEM), sealed.
    key_key_id text NOT NULL,
    key_sealed bytea NOT NULL,
    not_after  timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX certificates_operator_key ON certificates (origin) WHERE origin = 'operator';

-- Counters of the HTTP routers per service runtime, summed over routers
-- and reports; latencies and wake times are the last reported ones.
CREATE TABLE http_service_stats (
    runtime_id      uuid PRIMARY KEY REFERENCES service_runtimes (id) ON DELETE CASCADE,
    requests        bigint NOT NULL DEFAULT 0,
    status_2xx      bigint NOT NULL DEFAULT 0,
    status_3xx      bigint NOT NULL DEFAULT 0,
    status_4xx      bigint NOT NULL DEFAULT 0,
    status_5xx      bigint NOT NULL DEFAULT 0,
    bytes_in        bigint NOT NULL DEFAULT 0,
    bytes_out       bigint NOT NULL DEFAULT 0,
    latency_p50_ms  integer,
    latency_p95_ms  integer,
    wakes           bigint NOT NULL DEFAULT 0,
    wake_p50_ms     integer,
    wake_p95_ms     integer,
    wake_max_ms     integer,
    held            bigint NOT NULL DEFAULT 0,
    shed            bigint NOT NULL DEFAULT 0,
    last_request_at timestamptz,
    updated_at      timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE fleet_state
    -- Bumped after every change HTTP routers must see.
    ADD COLUMN http_routes_generation bigint NOT NULL DEFAULT 1,
    -- Router addresses the app instances' specs were built with.
    ADD COLUMN app_routers text[] NOT NULL DEFAULT '{}';
