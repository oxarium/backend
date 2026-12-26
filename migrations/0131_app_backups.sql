-- Backups of the disks of apps (contract app-backups.md "Model").

-- NOT VALID: existing rows satisfy the narrower checks they were written under, so no scan is needed; new rows are
-- checked as usual.
ALTER TABLE operations
    DROP CONSTRAINT operations_kind_check,
    ADD CONSTRAINT operations_kind_check CHECK (kind IN (
        'instance.restart', 'postgres.backup', 'postgres.system_migration', 'postgres.extension_drop',
        'postgres.app_database.delete', 'volume.delete', 'instance.run', 'image.prune',
        'disks.backup', 'disks.restore', 'disks.check')) NOT VALID,
    -- How far one is that takes long, as its server says: `phase`, `done_bytes` and `bytes`.
    ADD COLUMN progress jsonb;
-- A server does one of these at a time. It gets the next one when it is done.
CREATE UNIQUE INDEX operations_open_disks_key ON operations (node_id)
    WHERE kind IN ('disks.backup', 'disks.restore', 'disks.check') AND state IN ('pending', 'running');
CREATE INDEX operations_disks_idx ON operations (handled_at, node_id)
    WHERE kind IN ('disks.backup', 'disks.restore', 'disks.check');

ALTER TABLE approvals
    DROP CONSTRAINT approvals_action_check,
    ADD CONSTRAINT approvals_action_check CHECK (action IN (
        'variable.set', 'variable.delete', 'database.create', 'database.backup', 'database.restore',
        'database.credentials_rotate', 'database.extension_add', 'database.extension_remove',
        'database.session', 'database.query', 'database.migration',
        'deployment.release', 'service.update', 'service.remove', 'service.run',
        'user.ban', 'user.unban',
        'billing.connection', 'billing.product', 'billing.entitlement', 'ledger.adjust',
        'migration.cutover', 'auth.passkeys', 'data_api.update',
        'app.backup', 'app.restore', 'app.backup_settings')) NOT VALID;
ALTER TABLE approvals VALIDATE CONSTRAINT approvals_action_check;

ALTER TABLE service_volumes ADD COLUMN backed_up boolean NOT NULL DEFAULT true;
ALTER TABLE project_apps
    -- Its containers end for a backup and start again, instead of standing still for a moment.
    ADD COLUMN stop_for_backup boolean NOT NULL DEFAULT false,
    -- Once a month the newest backup is read, to see whether all of it is there.
    ADD COLUMN check_backups boolean NOT NULL DEFAULT true;

-- All backups of an app from one time on, with one key and in one place. Another server or another bucket begins
-- another set, so no two servers ever write to one.
--
-- No foreign keys to workspaces, projects and environments: a set outlives them by some weeks.
-- Lock order: after everything else, as `service_volumes`. Reports lock their node and then write here.
CREATE TABLE app_backup_sets (
    id             uuid PRIMARY KEY,
    workspace_id   uuid NOT NULL,
    project_id     uuid NOT NULL,
    environment_id uuid NOT NULL,
    -- The server that writes to it.
    node_id        uuid NOT NULL REFERENCES nodes (id),
    -- Where it is: endpoint, region, bucket, prefix and force_path_style. No secrets.
    place          jsonb NOT NULL,
    -- Its key: 32 random bytes (sealed, AAD `app-backup-key/v1/{id}`).
    key_id         text NOT NULL,
    sealed         bytea NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    -- Since when a backup of the platform has this row. Before that, a lost server takes the key with it.
    key_saved_at   timestamptz,
    -- All of it in the bucket.
    stored_bytes   bigint,
    -- The backup that the disks came back from, until the next good one.
    based_on       uuid,
    -- The last look at everything in its newest backup, how much that read, and what was wrong.
    checked_at     timestamptz,
    checked_bytes  bigint,
    damaged        jsonb,
    -- Nobody writes to it any more. From `delete_after` on it is deleted, and its key with it.
    ended_at       timestamptz,
    delete_after   timestamptz,
    CONSTRAINT app_backup_sets_ended CHECK ((ended_at IS NULL) = (delete_after IS NULL))
);
CREATE UNIQUE INDEX app_backup_sets_open_key ON app_backup_sets (environment_id) WHERE ended_at IS NULL;
CREATE INDEX app_backup_sets_environment_idx ON app_backup_sets (environment_id);
CREATE INDEX app_backup_sets_node_idx ON app_backup_sets (node_id);
CREATE INDEX app_backup_sets_gc_idx ON app_backup_sets (delete_after) WHERE ended_at IS NOT NULL;
CREATE INDEX app_backup_sets_unsaved_idx ON app_backup_sets (id) WHERE key_saved_at IS NULL;

-- The backups of a set: those that are in it, as its server says after each one, and what became of the others.
CREATE TABLE app_backups (
    -- In the order of time.
    id             uuid PRIMARY KEY,
    set_id         uuid NOT NULL REFERENCES app_backup_sets (id) ON DELETE CASCADE,
    why            text NOT NULL CHECK (why IN ('night', 'update', 'asked')),
    -- The version of the app that ran.
    deployment_id  uuid,
    state          text NOT NULL CHECK (state IN ('waiting', 'running', 'done', 'failed')),
    -- What its server was told to do.
    operation_id   uuid,
    created_at     timestamptz NOT NULL DEFAULT now(),
    started_at     timestamptz,
    finished_at    timestamptz,
    -- The time of which the disks are.
    moment         timestamptz,
    -- All files are of that one moment.
    whole          boolean,
    stood_still_ms bigint,
    -- Its disks: `key`, `name`, and `files`, `bytes` and `left_out` when they are known.
    disks          jsonb,
    files          bigint,
    bytes          bigint,
    -- What it sent.
    new_bytes      bigint,
    error          text
);
CREATE INDEX app_backups_set_idx ON app_backups (set_id, id);
CREATE UNIQUE INDEX app_backups_waiting_key ON app_backups (set_id) WHERE state = 'waiting';
CREATE UNIQUE INDEX app_backups_running_key ON app_backups (set_id) WHERE state = 'running';
