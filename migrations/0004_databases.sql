-- Iteration 3: managed databases. See contract/database.md and the
-- "Iteration 3 additions" of contract/fleet-protocol.md.
--
-- Lock order (extends 0003): database rows, then workload rows, then node rows
-- in id order, then instance, volume and operation rows. Reports lock their
-- node row and then instances, and never lock database rows: everything the
-- agent reports about a database lives on its instance row (`postgres`) or in
-- tables without foreign keys to `databases` (no KEY SHARE locks either).

-- Platform-written variables (DATABASE_URL, ...): users cannot set or delete them.
ALTER TABLE variables ADD COLUMN managed boolean NOT NULL DEFAULT false;

CREATE TABLE databases (
    id                   uuid PRIMARY KEY,
    -- Immutable: router user names and managed variables carry it.
    ref                  text NOT NULL CHECK (ref ~ '^[a-z][a-z0-9]{13}$'),
    kind                 text NOT NULL CHECK (kind IN ('project', 'workspace')),
    -- Kept (set to NULL) while a deleted database waits for its backups to be
    -- pruned; services refuse to delete projects/workspaces with live databases.
    workspace_id         uuid REFERENCES workspaces (id) ON DELETE SET NULL,
    project_id           uuid REFERENCES projects (id) ON DELETE SET NULL,
    environment_id       uuid REFERENCES environments (id) ON DELETE SET NULL,
    tier                 text NOT NULL DEFAULT 'free' CHECK (tier IN ('free', 'paid')),
    -- Persisted lifecycle; `sleeping` is derived from the serving instance.
    status               text NOT NULL DEFAULT 'provisioning'
                         CHECK (status IN ('provisioning', 'ready', 'restoring', 'moving', 'failed', 'deleting')),
    status_message       text CHECK (status_message IN ('node_down', 'provision_failed', 'restore_failed',
                                                         'image_pull_failed', 'unschedulable')),
    postgres_version     text NOT NULL DEFAULT '18',
    image                text NOT NULL,
    cpu_millis           bigint NOT NULL CHECK (cpu_millis > 0),
    memory_bytes         bigint NOT NULL CHECK (memory_bytes > 0),
    quota_bytes          bigint NOT NULL CHECK (quota_bytes > 0),
    sleep_after_s        integer CHECK (sleep_after_s IS NULL OR sleep_after_s BETWEEN 60 AND 86400),
    statement_timeout_ms integer NOT NULL DEFAULT 30000 CHECK (statement_timeout_ms BETWEEN 1000 AND 600000),
    extensions           text[] NOT NULL DEFAULT '{}',
    -- WAL-G (libsodium) key, 32 random bytes, sealed (AAD `db-backup-key/v1/{id}`).
    backup_key_id        text NOT NULL,
    backup_key_sealed    bytea NOT NULL,
    -- The instance clients are routed to, and the replacement being built by
    -- a restore or move (make-before-break).
    instance_id          uuid,
    target_instance_id   uuid,
    op                   text CHECK (op IN ('restore', 'move')),
    -- restore: { "target": ... }; move: { "reason", "node_id", "force", "phase" }.
    op_params            jsonb,
    op_started_at        timestamptz,
    created_by_type      text NOT NULL CHECK (created_by_type IN ('account', 'token', 'system')),
    created_by_id        uuid,
    created_by_name      text NOT NULL,
    created_at           timestamptz NOT NULL DEFAULT now(),
    updated_at           timestamptz NOT NULL DEFAULT now(),
    deleted_at           timestamptz,
    -- Deleted databases: backups are pruned from storage after this.
    purge_after          timestamptz,
    CONSTRAINT databases_attached CHECK (
        status = 'deleting'
        OR (workspace_id IS NOT NULL
            AND (kind = 'workspace' OR (project_id IS NOT NULL AND environment_id IS NOT NULL)))),
    CONSTRAINT databases_op CHECK ((op IS NULL) = (op_started_at IS NULL))
);
CREATE UNIQUE INDEX databases_ref_key ON databases (ref);
CREATE UNIQUE INDEX databases_environment_key ON databases (environment_id) WHERE status <> 'deleting';
CREATE UNIQUE INDEX databases_workspace_db_key ON databases (workspace_id)
    WHERE kind = 'workspace' AND status <> 'deleting';
CREATE INDEX databases_project_idx ON databases (project_id, id) WHERE status <> 'deleting';
CREATE INDEX databases_attention_idx ON databases (id)
    WHERE status IN ('provisioning', 'restoring', 'moving', 'failed', 'deleting') OR op IS NOT NULL;

-- Per-role credentials. Passwords (32 random bytes, base62) are sealed
-- (AAD `db-password/v1/{database_id}/{role}`) and only opened to write managed
-- variables. Routers get the ClientKey (sealed, AAD `db-client-key/v1/...`)
-- and the SCRAM-SHA-256 verifier parts; nodes get the verifier.
CREATE TABLE database_credentials (
    database_id        uuid NOT NULL REFERENCES databases (id) ON DELETE CASCADE,
    role               text NOT NULL CHECK (role ~ '^(app|migration|readonly|project_[a-z][a-z0-9]{13})$'),
    -- Workspace DB project roles.
    project_id         uuid REFERENCES projects (id) ON DELETE CASCADE,
    -- Workspace DB project roles: table grants on the `shared` schema.
    grants             jsonb NOT NULL DEFAULT '[]'::jsonb,
    password_key_id    text NOT NULL,
    password_sealed    bytea NOT NULL,
    client_key_key_id  text NOT NULL,
    client_key_sealed  bytea NOT NULL,
    iterations         integer NOT NULL CHECK (iterations >= 4096),
    salt               bytea NOT NULL,
    stored_key         bytea NOT NULL,
    server_key         bytea NOT NULL,
    rotated_at         timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (database_id, role),
    CONSTRAINT database_credentials_project CHECK ((project_id IS NULL) = (role !~ '^project_'))
);
CREATE UNIQUE INDEX database_credentials_project_key ON database_credentials (database_id, project_id)
    WHERE project_id IS NOT NULL;

-- Temporary logins `s_<8 base32>` (POST /v1/databases/{id}/sessions): only
-- the verifier is stored; the password is shown once.
CREATE TABLE database_sessions (
    id              uuid PRIMARY KEY,
    database_id     uuid NOT NULL REFERENCES databases (id) ON DELETE CASCADE,
    login           text NOT NULL CHECK (login ~ '^s_[0-9a-z]{8}$'),
    role            text NOT NULL CHECK (role IN ('readonly', 'app', 'migration')),
    iterations      integer NOT NULL,
    salt            bytea NOT NULL,
    stored_key      bytea NOT NULL,
    server_key      bytea NOT NULL,
    created_by_type text NOT NULL CHECK (created_by_type IN ('account', 'token', 'system')),
    created_by_id   uuid,
    created_by_name text NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    expires_at      timestamptz NOT NULL
);
CREATE UNIQUE INDEX database_sessions_login_key ON database_sessions (database_id, login);
CREATE INDEX database_sessions_expiry_idx ON database_sessions (expires_at);

-- Volumes outlive their instances: deleted 24 h after release (volume.delete).
-- No foreign keys to databases (reports write here).
CREATE TABLE volumes (
    id           uuid PRIMARY KEY,
    database_id  uuid NOT NULL,
    node_id      uuid NOT NULL REFERENCES nodes (id),
    instance_id  uuid,
    quota_bytes  bigint NOT NULL,
    driver       text,
    bytes_used   bigint,
    reported_at  timestamptz,
    status       text NOT NULL DEFAULT 'attached' CHECK (status IN ('attached', 'released', 'deleting')),
    delete_after timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT volumes_released CHECK ((status = 'attached') = (delete_after IS NULL))
);
CREATE INDEX volumes_node_idx ON volumes (node_id, id);
CREATE INDEX volumes_gc_idx ON volumes (delete_after) WHERE status = 'released';

-- Backups as reported by the serving instance (WAL-G's list for the prefix).
CREATE TABLE database_backups (
    database_id uuid NOT NULL,
    name        text NOT NULL,
    started_at  timestamptz NOT NULL,
    finished_at timestamptz NOT NULL,
    size_bytes  bigint NOT NULL,
    PRIMARY KEY (database_id, name)
);

-- System migrations applied per database (postgres.system_migration).
CREATE TABLE database_system_migrations (
    database_id uuid NOT NULL,
    name        text NOT NULL,
    applied_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (database_id, name)
);

-- DB router reports (POST /agent/v1/router/report), latest per router and database.
CREATE TABLE router_reports (
    instance_id    uuid PRIMARY KEY,
    node_id        uuid NOT NULL,
    router_version text NOT NULL,
    databases      integer NOT NULL,
    reported_at    timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE database_router_stats (
    database_id        uuid NOT NULL,
    router_instance_id uuid NOT NULL,
    reported_at        timestamptz NOT NULL,
    clients            integer NOT NULL,
    server_connections integer NOT NULL,
    waiting            integer NOT NULL,
    wakes              integer NOT NULL,
    wake_p50_ms        integer,
    wake_p95_ms        integer,
    wake_max_ms        integer,
    errors             integer NOT NULL,
    PRIMARY KEY (database_id, router_instance_id)
);

-- Routes snapshot version (GET /agent/v1/router/routes), the overlay
-- addresses routers had when postgres specs were last refreshed
-- (`ingress_from`), and the routers' shared SCRAM mock secret.
ALTER TABLE fleet_state
    ADD COLUMN routes_generation bigint NOT NULL DEFAULT 1,
    ADD COLUMN db_ingress text[] NOT NULL DEFAULT '{}',
    ADD COLUMN scram_mock_key_id text,
    ADD COLUMN scram_mock_sealed bytea;

-- Instances: postgres instances belong to a database instead of a workload.
ALTER TABLE instances ALTER COLUMN workload_id DROP NOT NULL;
ALTER TABLE instances DROP CONSTRAINT instances_kind_check;
ALTER TABLE instances ADD CONSTRAINT instances_kind_check CHECK (kind IN ('container', 'postgres'));
ALTER TABLE instances DROP CONSTRAINT instances_state_check;
ALTER TABLE instances ADD CONSTRAINT instances_state_check
    CHECK (state IN ('pending', 'pulling', 'starting', 'running', 'stopping', 'stopped', 'failed', 'sleeping'));
ALTER TABLE instances
    ADD COLUMN database_id uuid,
    ADD COLUMN volume_id uuid,
    -- The agent's `postgres` report block (size, connections, archive state).
    ADD COLUMN postgres jsonb,
    ADD CONSTRAINT instances_owner CHECK (
        (kind = 'container' AND workload_id IS NOT NULL AND database_id IS NULL)
        OR (kind = 'postgres' AND workload_id IS NULL AND database_id IS NOT NULL AND volume_id IS NOT NULL));
CREATE INDEX instances_database_idx ON instances (database_id) WHERE database_id IS NOT NULL;

-- Operations: the database ones; `handled_at` marks results the database
-- controller has acted on.
ALTER TABLE operations DROP CONSTRAINT operations_kind_check;
ALTER TABLE operations ADD CONSTRAINT operations_kind_check CHECK (kind IN (
    'instance.restart', 'postgres.backup', 'postgres.system_migration', 'postgres.extension_drop',
    'volume.delete'));
ALTER TABLE operations
    ADD COLUMN database_id uuid,
    ADD COLUMN volume_id uuid,
    ADD COLUMN handled_at timestamptz;
CREATE UNIQUE INDEX operations_open_db_key ON operations (database_id, kind)
    WHERE state IN ('pending', 'running') AND database_id IS NOT NULL;
CREATE UNIQUE INDEX operations_open_volume_key ON operations (volume_id)
    WHERE state IN ('pending', 'running') AND volume_id IS NOT NULL;
CREATE INDEX operations_unhandled_idx ON operations (id)
    WHERE handled_at IS NULL AND state IN ('succeeded', 'failed') AND kind <> 'instance.restart';

-- Approvals: database actions. `key` is variable.* only. Retries of
-- database.session / database.query present the approval id once
-- (`consumed_at`), within 1 h of approval, for the same request
-- (`fingerprint` = SHA-256 of the normalized request).
ALTER TABLE approvals ALTER COLUMN key DROP NOT NULL;
ALTER TABLE approvals DROP CONSTRAINT approvals_action_check;
ALTER TABLE approvals ADD CONSTRAINT approvals_action_check CHECK (action IN (
    'variable.set', 'variable.delete', 'database.create', 'database.backup', 'database.restore',
    'database.credentials_rotate', 'database.extension_add', 'database.extension_remove',
    'database.session', 'database.query'));
ALTER TABLE approvals
    ADD COLUMN database_id uuid,
    ADD COLUMN database_ref text,
    ADD COLUMN detail text CHECK (detail IS NULL OR char_length(detail) <= 300),
    ADD COLUMN params jsonb,
    ADD COLUMN fingerprint bytea,
    ADD COLUMN consumed_at timestamptz,
    ADD CONSTRAINT approvals_key_for_variables CHECK ((action LIKE 'variable.%') = (key IS NOT NULL));
