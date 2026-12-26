-- The disks of apps (contract apps.md "Model"): one for each volume of a compose file and each environment.
--
-- No foreign keys to projects and environments: a disk outlives them by a day, as a database's volume does.
-- Lock order: after the instances. Reports lock their node and then write here.
CREATE TABLE service_volumes (
    id             uuid PRIMARY KEY,
    project_id     uuid NOT NULL,
    environment_id uuid NOT NULL,
    -- What it is known by over all versions of the file: its key there, a folder (`./data`), or
    -- `<service>:<path>`.
    key            text NOT NULL,
    name           text NOT NULL,
    -- The server that has it. NULL: no container has been placed with it yet.
    node_id        uuid REFERENCES nodes (id),
    driver         text,
    bytes_used     bigint,
    reported_at    timestamptz,
    created_at     timestamptz NOT NULL DEFAULT now(),
    -- Somebody deleted it, or its project went. From `delete_after` on its server is told to delete it.
    deleted_at     timestamptz,
    delete_after   timestamptz,
    CONSTRAINT service_volumes_deleted CHECK ((deleted_at IS NULL) = (delete_after IS NULL))
);
CREATE UNIQUE INDEX service_volumes_environment_key ON service_volumes (environment_id, key) WHERE deleted_at IS NULL;
CREATE INDEX service_volumes_node_idx ON service_volumes (node_id) WHERE node_id IS NOT NULL;
CREATE INDEX service_volumes_gc_idx ON service_volumes (delete_after) WHERE deleted_at IS NOT NULL;
