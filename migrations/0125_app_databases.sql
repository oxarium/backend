-- One Postgres for the apps of a workspace (contract apps.md "Managed services"): a role and a database in it for
-- each service of a compose file that is a plain Postgres.

-- NOT VALID: existing rows satisfy the narrower checks they were written under, so no scan is needed; new rows are
-- checked as usual.
ALTER TABLE databases
    DROP CONSTRAINT databases_kind_check,
    DROP CONSTRAINT databases_attached,
    ADD CONSTRAINT databases_kind_check CHECK (kind IN ('project', 'workspace', 'apps')) NOT VALID,
    ADD CONSTRAINT databases_attached CHECK (
        status = 'deleting'
        OR (workspace_id IS NOT NULL
            AND (kind IN ('workspace', 'apps') OR (project_id IS NOT NULL AND environment_id IS NOT NULL)))) NOT VALID;
CREATE UNIQUE INDEX databases_apps_key ON databases (workspace_id) WHERE kind = 'apps' AND status <> 'deleting';

ALTER TABLE operations
    DROP CONSTRAINT operations_kind_check,
    ADD CONSTRAINT operations_kind_check CHECK (kind IN (
        'instance.restart', 'postgres.backup', 'postgres.system_migration', 'postgres.extension_drop',
        'postgres.app_database.delete', 'volume.delete', 'instance.run', 'image.prune')) NOT VALID;

-- No foreign keys to projects, environments and databases: a row outlives its project by the day in which its
-- database is kept, and a release that writes here locks no database.
-- Lock order: after everything else, as `service_volumes`. Whoever holds a node does not wait here: the controller
-- passes over a row that a release is changing.
CREATE TABLE app_databases (
    id                  uuid PRIMARY KEY,
    workspace_id        uuid NOT NULL,
    project_id          uuid NOT NULL,
    environment_id      uuid NOT NULL,
    -- As the compose file calls the service that this stands in for.
    service             text NOT NULL,
    -- The Postgres that it is in: `databases` of the kind 'apps'.
    database_id         uuid NOT NULL,
    -- Its role there and its database, which have the same name.
    name                text NOT NULL CHECK (name ~ '^a_[a-z0-9]{8}$'),

    -- What the app says, as in its compose file. Of its password only what checks it (SCRAM-SHA-256).
    app_user            text NOT NULL,
    app_database        text NOT NULL,
    iterations          integer NOT NULL,
    salt                bytea NOT NULL,
    stored_key          bytea NOT NULL,
    server_key          bytea NOT NULL,
    -- Since when it says that.
    wished_at           timestamptz NOT NULL DEFAULT now(),
    -- What the release that runs says, while the next one says something else. The same salt.
    previous_user       text,
    previous_database   text,
    previous_stored_key bytea,
    previous_server_key bytea,

    -- The role's own secret, random and told to nobody: how Postgres checks it, and with what the routers log in
    -- (sealed, AAD `db-client-key/v1/{database_id}/{name}`).
    role_iterations     integer NOT NULL,
    role_salt           bytea NOT NULL,
    role_stored_key     bytea NOT NULL,
    role_server_key     bytea NOT NULL,
    client_key_key_id   text NOT NULL,
    client_key_sealed   bytea NOT NULL,

    -- Those that only an administrator can create.
    extensions          text[] NOT NULL DEFAULT '{}',
    connections         integer NOT NULL DEFAULT 100 CHECK (connections BETWEEN 1 AND 1000),
    -- The most it may hold before it only reads. NULL: as much as there is.
    limit_bytes         bigint CHECK (limit_bytes BETWEEN 67108864 AND 70368744177664),

    -- Counts what the server has to be told of this row, and how much of it is in the server's spec.
    revision            bigint NOT NULL DEFAULT 1,
    told                bigint NOT NULL DEFAULT 0,
    -- When a release last asked for it and had to wait.
    asked_at            timestamptz,

    created_at          timestamptz NOT NULL DEFAULT now(),
    -- Nobody gets in any more, and everything stays: the release that runs has no such service.
    locked_at           timestamptz,
    -- Its project went as well: from then on it is dropped.
    delete_after        timestamptz,
    -- Dropped. The row stays as long as the Postgres does: one that goes back to a time before that has the database
    -- again, and `delete_after` is then later than this.
    deleted_at          timestamptz,
    CONSTRAINT app_databases_name_key UNIQUE (database_id, name),
    CONSTRAINT app_databases_previous
        CHECK (num_nulls(previous_user, previous_database, previous_stored_key, previous_server_key) IN (0, 4)),
    CONSTRAINT app_databases_open CHECK (locked_at IS NOT NULL OR (delete_after IS NULL AND deleted_at IS NULL)),
    CONSTRAINT app_databases_deleted CHECK (deleted_at IS NULL OR delete_after IS NOT NULL)
);
CREATE UNIQUE INDEX app_databases_service_key ON app_databases (environment_id, service) WHERE locked_at IS NULL;
CREATE UNIQUE INDEX app_databases_login_key ON app_databases (environment_id, app_user, app_database)
    WHERE locked_at IS NULL;
CREATE INDEX app_databases_environment_idx ON app_databases (environment_id) WHERE deleted_at IS NULL;
CREATE INDEX app_databases_project_idx ON app_databases (project_id) WHERE deleted_at IS NULL;
CREATE INDEX app_databases_told_idx ON app_databases (database_id) WHERE told < revision;
CREATE INDEX app_databases_due_idx ON app_databases (delete_after)
    WHERE delete_after IS NOT NULL AND (deleted_at IS NULL OR deleted_at < delete_after);
