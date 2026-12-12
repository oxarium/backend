-- Iteration 4, slice 2: builds (compute.md "Build"). One build per
-- deployment whose source is `git` or `upload`.
CREATE TABLE builds (
    deployment_id  uuid PRIMARY KEY REFERENCES deployments (id) ON DELETE CASCADE,
    workspace_id   uuid NOT NULL,
    project_id     uuid NOT NULL,
    environment_id uuid NOT NULL,
    -- upload: { type, key, sha256, size_bytes }; git: { type, repository, sha, installation_id }.
    -- No secret is stored: URLs and tokens are made when a node asks.
    source         jsonb NOT NULL,
    by_token       boolean NOT NULL,
    state          text NOT NULL CHECK (state IN
                       ('awaiting_upload', 'queued', 'building', 'succeeded', 'failed', 'canceled')),
    location       text CHECK (location IS NULL OR location IN ('builder', 'system')),
    instance_id    uuid,
    node_id        uuid,
    artifacts_key  text,
    -- The agent's last `build` block and instance state.
    report         jsonb,
    instance_state text,
    queued_at      timestamptz,
    started_at     timestamptz,
    finished_at    timestamptz,
    created_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX builds_open_idx ON builds (state) WHERE state IN ('queued', 'building');
CREATE INDEX builds_rate_idx ON builds (workspace_id, created_at) WHERE by_token;
CREATE INDEX builds_instance_idx ON builds (instance_id) WHERE instance_id IS NOT NULL;

-- A `build` instance belongs to its row in `builds`, not to a service.
ALTER TABLE instances DROP CONSTRAINT instances_owner;
ALTER TABLE instances ADD CONSTRAINT instances_owner CHECK (
    (kind = 'container' AND workload_id IS NOT NULL AND database_id IS NULL AND service_id IS NULL
        AND environment_id IS NULL AND deployment_id IS NULL)
    OR (kind = 'container' AND workload_id IS NULL AND database_id IS NULL AND service_id IS NOT NULL
        AND environment_id IS NOT NULL AND deployment_id IS NOT NULL)
    OR (kind = 'postgres' AND workload_id IS NULL AND database_id IS NOT NULL AND volume_id IS NOT NULL
        AND service_id IS NULL)
    OR (kind = 'build' AND workload_id IS NULL AND database_id IS NULL AND service_id IS NULL
        AND environment_id IS NULL AND deployment_id IS NULL));
