-- Several apps where a build looked for one: what a person can choose from (compute.md "Several apps in one repository").
ALTER TABLE deployments ADD COLUMN choice jsonb;
-- The newest one of a project is asked for with its services; few deployments have one.
CREATE INDEX deployments_choice_idx ON deployments (project_id, id DESC) WHERE choice IS NOT NULL;
