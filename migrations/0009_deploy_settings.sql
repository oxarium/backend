-- Iteration 4, slice 2: deploy settings per project and image retention.
ALTER TABLE projects
    -- `approval`: every production deployment waits for an admin.
    ADD COLUMN production_deploys text NOT NULL DEFAULT 'auto'
        CHECK (production_deploys IN ('auto', 'approval')),
    -- The environment whose variables a new preview copies (none by default).
    ADD COLUMN preview_variables_from uuid REFERENCES environments (id) ON DELETE SET NULL,
    ADD COLUMN preview_ttl_days integer NOT NULL DEFAULT 7 CHECK (preview_ttl_days BETWEEN 1 AND 90);

ALTER TABLE deployments
    -- Past the retention of its environment: no longer a rollback or promote
    -- source. Its manifests are deleted afterwards (`images_deleted_at`).
    ADD COLUMN images_pruned_at timestamptz,
    ADD COLUMN images_deleted_at timestamptz;
CREATE INDEX deployments_images_to_delete_idx ON deployments (images_pruned_at)
    WHERE images_pruned_at IS NOT NULL AND images_deleted_at IS NULL;
