-- Iteration 4, slice 2: the index of log chunks in object storage
-- (compute.md "Logs"). No foreign keys: a chunk outlives its instance, and
-- the object has to be deleted before its row.
CREATE TABLE log_chunks (
    id             uuid PRIMARY KEY,
    environment_id uuid NOT NULL,
    service_id     uuid,
    deployment_id  uuid,
    instance_id    uuid,
    node_id        uuid,
    -- runtime: an app instance; release / build / migration: output of a
    -- deployment, kept as long as the deployment.
    source         text NOT NULL CHECK (source IN ('runtime', 'release', 'build', 'migration')),
    object_key     text NOT NULL,
    first_ts       timestamptz NOT NULL,
    last_ts        timestamptz NOT NULL,
    lines          integer NOT NULL CHECK (lines >= 0),
    bytes          bigint NOT NULL CHECK (bytes >= 0),
    dropped_lines  integer NOT NULL DEFAULT 0 CHECK (dropped_lines >= 0),
    -- Set when the node reported the upload; unconfirmed chunks are not read.
    confirmed_at   timestamptz,
    created_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX log_chunks_environment_idx ON log_chunks (environment_id, last_ts) WHERE confirmed_at IS NOT NULL;
CREATE INDEX log_chunks_deployment_idx ON log_chunks (deployment_id, first_ts) WHERE source <> 'runtime';
CREATE INDEX log_chunks_node_idx ON log_chunks (node_id) WHERE confirmed_at IS NULL;
CREATE INDEX log_chunks_created_idx ON log_chunks (created_at);

-- Who an app instance belonged to, kept for a day after its row is gone:
-- its last chunks arrive after that (a release command, a stopped replica).
CREATE TABLE removed_instances (
    id             uuid PRIMARY KEY,
    node_id        uuid NOT NULL,
    environment_id uuid NOT NULL,
    service_id     uuid,
    deployment_id  uuid,
    kind           text NOT NULL,
    one_off        boolean NOT NULL,
    removed_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX removed_instances_removed_idx ON removed_instances (removed_at);

CREATE FUNCTION remember_removed_instance() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.environment_id IS NOT NULL THEN
        INSERT INTO removed_instances (id, node_id, environment_id, service_id, deployment_id, kind, one_off)
        VALUES (OLD.id, OLD.node_id, OLD.environment_id, OLD.service_id, OLD.deployment_id, OLD.kind, OLD.one_off)
        ON CONFLICT (id) DO NOTHING;
    END IF;
    RETURN OLD;
END $$;
CREATE TRIGGER instances_remember_removed BEFORE DELETE ON instances
    FOR EACH ROW EXECUTE FUNCTION remember_removed_instance();
