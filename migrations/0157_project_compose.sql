-- Compose files in repositories (contract apps.md "A compose file in a repository").

-- The file that every push to a project runs. `sealed` is one JSON text: the settings that lie over the repository's own
-- ones, which databases Oxarium provides, and the answers that wait for somebody's yes. People paste passwords into them.
CREATE TABLE project_compose (
    project_id uuid PRIMARY KEY REFERENCES projects (id) ON DELETE CASCADE,
    -- Its path from the top of the repository.
    file       text NOT NULL,
    key_id     text NOT NULL,
    sealed     bytea NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- What the newest build of an environment has found in such a file when it failed: the questions that are left are asked
-- about it. Sealed as well.
CREATE TABLE found_compose (
    environment_id uuid PRIMARY KEY REFERENCES environments (id) ON DELETE CASCADE,
    deployment_id  uuid NOT NULL UNIQUE REFERENCES deployments (id) ON DELETE CASCADE,
    key_id         text NOT NULL,
    sealed         bytea NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now()
);
