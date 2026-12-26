-- Apps from compose files (contract apps.md "Model").

-- What a deployment of a compose file is made from. `sealed` is one JSON text: the file, its settings, where each
-- of its databases is, and each service's image with its digest. People paste passwords into such files.
CREATE TABLE app_sources (
    id         uuid PRIMARY KEY,
    project_id uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    -- The app of the catalogue, and which revision of it. NULL: a file of one's own.
    slug       text,
    revision   text,
    key_id     text NOT NULL,
    sealed     bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT app_sources_revision CHECK ((slug IS NULL) = (revision IS NULL))
);
CREATE INDEX app_sources_project_idx ON app_sources (project_id);

-- A project that was made for one app, and who installed it.
CREATE TABLE project_apps (
    project_id        uuid PRIMARY KEY REFERENCES projects (id) ON DELETE CASCADE,
    -- NULL: a file of one's own.
    slug              text,
    -- As the catalogue or the file's settings call it. NULL: as the project is called.
    name              text,
    installed_by_type text NOT NULL CHECK (installed_by_type IN ('account', 'token', 'system')),
    installed_by_id   uuid,
    installed_by_name text NOT NULL,
    installed_at      timestamptz NOT NULL DEFAULT now()
);

-- The containers of such a deployment with every value filled in, one sealed JSON object by the ids of its
-- services: what an agent is told of their instances beyond `instances.spec`. It is there from the moment on
-- that the deployment takes the variables, for as long as something may run with it.
CREATE TABLE deployment_containers (
    deployment_id uuid PRIMARY KEY REFERENCES deployments (id) ON DELETE CASCADE,
    key_id        text NOT NULL,
    sealed        bytea NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    -- It is released, and nothing of an earlier deployment runs any more.
    settled_at    timestamptz
);

-- NOT VALID in this file: existing rows satisfy the narrower checks they were written under, so no scan is
-- needed; new rows are checked as usual.
ALTER TABLE deployments
    DROP CONSTRAINT deployments_source_type_check,
    ADD CONSTRAINT deployments_source_type_check
        CHECK (source_type IN ('git', 'upload', 'images', 'compose', 'deployment')) NOT VALID,
    -- Also of every restart, promotion and rollback of a compose deployment.
    ADD COLUMN app_source_id uuid REFERENCES app_sources (id) ON DELETE SET NULL;
CREATE INDEX deployments_app_source_idx ON deployments (app_source_id) WHERE app_source_id IS NOT NULL;

-- A compose file says itself what its containers may take, in the range that an agent has.
ALTER TABLE service_runtimes
    DROP CONSTRAINT service_runtimes_cpu_millis_check,
    DROP CONSTRAINT service_runtimes_memory_bytes_check,
    ADD CONSTRAINT service_runtimes_cpu_millis_check CHECK (cpu_millis BETWEEN 10 AND 256000) NOT VALID,
    ADD CONSTRAINT service_runtimes_memory_bytes_check
        CHECK (memory_bytes BETWEEN 8388608 AND 1099511627776) NOT VALID;
