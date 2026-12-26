-- Disks that come back from a backup (contract app-backups.md "Restore"): a server fills new ones while the app goes on
-- with its own. Then the deployment that has waited for them starts the app with them. The old ones stay for a day.
--
-- No foreign keys to environments and deployments: what a restore has left on a server is cleared also when its app is
-- gone.
-- Lock order: after everything else, as `service_volumes`. Whoever writes here holds the server.
CREATE TABLE app_restores (
    id                uuid PRIMARY KEY,
    environment_id    uuid NOT NULL,
    -- The server of the app, which fills them.
    node_id           uuid NOT NULL REFERENCES nodes (id),
    -- The deployment that starts the app with them, and the one that served when somebody asked.
    deployment_id     uuid NOT NULL,
    deployment_before uuid,
    -- Where they come from. A set without a backup: its newest one.
    set_id            uuid,
    backup_id         uuid,
    -- The restore that this one takes back: the disks from before it are there.
    undoes            uuid,
    state             text NOT NULL CHECK (state IN ('waiting', 'running', 'filled', 'done', 'failed', 'undone')),
    -- What the server was told to do.
    operation_id      uuid,
    -- `key`, `name` and `new`, and once the app runs with them `old`: whose place each has taken.
    disks             jsonb NOT NULL,
    created_at        timestamptz NOT NULL DEFAULT now(),
    started_at        timestamptz,
    finished_at       timestamptz,
    -- `<code>: <text>`
    error             text,
    CONSTRAINT app_restores_from CHECK ((set_id IS NULL) = (undoes IS NOT NULL))
);
CREATE UNIQUE INDEX app_restores_open_key ON app_restores (environment_id)
    WHERE state IN ('waiting', 'running', 'filled');
CREATE INDEX app_restores_open_idx ON app_restores (node_id) WHERE state IN ('waiting', 'running', 'filled');
CREATE INDEX app_restores_environment_idx ON app_restores (environment_id, id);
CREATE INDEX app_restores_deployment_idx ON app_restores (deployment_id);
