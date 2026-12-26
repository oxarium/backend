-- Commands in a running container of a service, and terminals (contract exec.md). A row is the operation that
-- its server gets with its desired state, and what came of it. It goes an hour after its end.
CREATE TABLE service_commands (
    id              uuid        PRIMARY KEY,
    workspace_id    uuid        NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    project_id      uuid        NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    environment_id  uuid        NOT NULL REFERENCES environments (id) ON DELETE CASCADE,
    service_id      uuid        NOT NULL REFERENCES services (id) ON DELETE CASCADE,
    -- Without a foreign key: it says where the command ran when the container is gone.
    instance_id     uuid        NOT NULL,
    node_id         uuid        NOT NULL REFERENCES nodes (id) ON DELETE CASCADE,
    created_by_type text        NOT NULL CHECK (created_by_type IN ('account', 'token')),
    created_by_id   uuid        NOT NULL,
    created_by_name text        NOT NULL,
    -- It is used up by a command that may have run.
    approval_id     uuid,
    -- The console process that has the client of a terminal. NULL: a command.
    console_id      uuid,
    -- Of the operation, without what is secret.
    params          jsonb       NOT NULL,
    -- `env` and `stdin`: until the process has started, or can no longer start.
    secret_key_id   text,
    secret_sealed   bytea,
    -- When its server was given it first. Before that it has certainly not run.
    handed_at       timestamptz,
    state           text        NOT NULL DEFAULT 'waiting'
                                CHECK (state IN ('waiting', 'running', 'ended', 'failed')),
    exit_code       integer,
    problem         text        CHECK (char_length(problem) <= 64),
    -- The server's word for why it did not start.
    refused         text        CHECK (char_length(refused) <= 64),
    stdout          bytea       CHECK (octet_length(stdout) <= 65536),
    stderr          bytea       CHECK (octet_length(stderr) <= 65536),
    truncated       boolean     NOT NULL DEFAULT false,
    created_at      timestamptz NOT NULL DEFAULT now(),
    started_at      timestamptz,
    ended_at        timestamptz,
    -- Nothing more can be heard of it. Until then its server has it in its desired state.
    settled         boolean     NOT NULL DEFAULT false,
    CHECK ((secret_key_id IS NULL) = (secret_sealed IS NULL)),
    CHECK ((ended_at IS NULL) = (state IN ('waiting', 'running')))
);
CREATE INDEX service_commands_open_idx ON service_commands (node_id) WHERE NOT settled;
CREATE INDEX service_commands_ended_idx ON service_commands (ended_at) WHERE ended_at IS NOT NULL;

-- An API token's command on production waits for a person.
ALTER TABLE approvals
    DROP CONSTRAINT approvals_action_check,
    ADD CONSTRAINT approvals_action_check CHECK (action IN (
        'variable.set', 'variable.delete', 'database.create', 'database.backup', 'database.restore',
        'database.credentials_rotate', 'database.extension_add', 'database.extension_remove',
        'database.session', 'database.query', 'database.migration',
        'deployment.release', 'service.update', 'service.remove', 'service.run', 'service.exec',
        'user.ban', 'user.unban',
        'billing.connection', 'billing.product', 'billing.entitlement', 'ledger.adjust',
        'migration.cutover', 'auth.passkeys', 'data_api.update',
        'app.backup', 'app.restore', 'app.backup_settings')) NOT VALID;
ALTER TABLE approvals VALIDATE CONSTRAINT approvals_action_check;
