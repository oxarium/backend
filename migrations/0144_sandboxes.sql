-- Sandboxes (contract sandboxes.md): containers for code that nobody has read yet. A row is what people see of one,
-- until seven days after its end. Its container is the row with the same id in `instances`. That one stays until the
-- server has said that the container is gone, also when the sandbox has ended for everybody or its environment is no
-- more: as long as it is there, nobody else gets its memory, its disk or its address.
CREATE TABLE sandboxes (
    id              uuid        PRIMARY KEY,
    environment_id  uuid        NOT NULL REFERENCES environments (id) ON DELETE CASCADE,
    node_id         uuid        NOT NULL REFERENCES nodes (id) ON DELETE CASCADE,
    -- `app`: the project's own code, with its secret key.
    created_by_type text        NOT NULL CHECK (created_by_type IN ('account', 'token', 'app')),
    created_by_id   uuid,
    created_by_name text        NOT NULL,
    -- As it was asked for.
    image           text        NOT NULL CHECK (char_length(image) <= 512),
    image_digest    text        NOT NULL,
    memory_mb       integer     NOT NULL,
    cpu_millis      integer     NOT NULL,
    disk_mb         integer     NOT NULL,
    folder          text        NOT NULL CHECK (char_length(folder) <= 1024),
    internet        boolean     NOT NULL,
    labels          jsonb       NOT NULL DEFAULT '{}',
    -- How long it lives from the moment it runs, everything that was added later included.
    lifetime_s      integer     NOT NULL,
    -- It ends with the call that has made it.
    of_one_call     boolean     NOT NULL DEFAULT false,
    -- `env`: until it runs, or never will.
    secret_key_id   text,
    secret_sealed   bytea,
    state           text        NOT NULL DEFAULT 'starting' CHECK (state IN ('starting', 'running', 'ended')),
    ended_as        text        CHECK (ended_as IN ('ended', 'time_over', 'out_of_memory', 'too_many_processes',
                                                    'failed', 'server_restarted', 'switched_off')),
    detail          text        CHECK (char_length(detail) <= 1024),
    -- What it has written to its disk, as its server has said last.
    written_bytes   bigint      NOT NULL DEFAULT 0,
    -- Accounts and tokens that went into it without having made it.
    entered_by      uuid[]      NOT NULL DEFAULT '{}',
    created_at      timestamptz NOT NULL DEFAULT now(),
    started_at      timestamptz,
    ended_at        timestamptz,
    CHECK ((created_by_id IS NULL) = (created_by_type = 'app')),
    CHECK ((secret_key_id IS NULL) = (secret_sealed IS NULL)),
    CHECK ((state = 'ended') = (ended_at IS NOT NULL)),
    CHECK ((state = 'ended') = (ended_as IS NOT NULL)),
    CHECK (state <> 'running' OR started_at IS NOT NULL)
);
CREATE INDEX sandboxes_environment_idx ON sandboxes (environment_id, id);
CREATE INDEX sandboxes_open_idx ON sandboxes (node_id) WHERE state <> 'ended';
CREATE INDEX sandboxes_ended_idx ON sandboxes (ended_at) WHERE ended_at IS NOT NULL;
-- Which servers have had an image, or are loading it.
CREATE INDEX sandboxes_image_idx ON sandboxes (image_digest, node_id)
    WHERE started_at IS NOT NULL OR state = 'starting';

-- An address that a sandbox has had rests for a moment before anything else gets it: a router may know it for a little
-- longer.
CREATE TABLE sandbox_rests (
    -- The sandbox's, which may be gone.
    id              uuid        PRIMARY KEY,
    node_id         uuid        NOT NULL REFERENCES nodes (id) ON DELETE CASCADE,
    until           timestamptz NOT NULL
);
CREATE INDEX sandbox_rests_node_idx ON sandbox_rests (node_id);

-- A `sandbox` belongs to no service, as a `build`: whose it is stands in `sandboxes`.
ALTER TABLE instances
    DROP CONSTRAINT instances_kind_check,
    ADD CONSTRAINT instances_kind_check CHECK (kind IN ('container', 'postgres', 'build', 'sandbox')) NOT VALID,
    DROP CONSTRAINT instances_owner,
    ADD CONSTRAINT instances_owner CHECK (
        (kind = 'container' AND workload_id IS NOT NULL AND database_id IS NULL AND service_id IS NULL
            AND environment_id IS NULL AND deployment_id IS NULL)
        OR (kind = 'container' AND workload_id IS NULL AND database_id IS NULL AND service_id IS NOT NULL
            AND environment_id IS NOT NULL AND deployment_id IS NOT NULL)
        OR (kind = 'postgres' AND workload_id IS NULL AND database_id IS NOT NULL AND volume_id IS NOT NULL
            AND service_id IS NULL)
        OR (kind IN ('build', 'sandbox') AND workload_id IS NULL AND database_id IS NULL AND service_id IS NULL
            AND environment_id IS NULL AND deployment_id IS NULL)) NOT VALID;
ALTER TABLE instances VALIDATE CONSTRAINT instances_kind_check;
ALTER TABLE instances VALIDATE CONSTRAINT instances_owner;

-- A server's own word for why it can have no sandbox though its agent knows them. Nothing when it can.
ALTER TABLE nodes
    ADD COLUMN cannot_sandbox text CHECK (char_length(cannot_sandbox) <= 64);

-- Who may start sandboxes in a project: nobody, people and their tokens, or its own code too, with its secret key.
ALTER TABLE projects
    ADD COLUMN sandboxes text NOT NULL DEFAULT 'people' CHECK (sandboxes IN ('off', 'people', 'people_and_app'));
