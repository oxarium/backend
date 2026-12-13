-- Where each end-user attribute definition lives (auth.md "User attributes").
-- The definitions are in the Workspace DBs; this index lets
-- `/v1/attributes/{id}` find the right one. Additive: a new table only.
CREATE TABLE end_user_attributes (
    id           uuid PRIMARY KEY,
    workspace_id uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    project_id   uuid REFERENCES projects (id) ON DELETE CASCADE,
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX end_user_attributes_workspace_idx ON end_user_attributes (workspace_id);
CREATE INDEX end_user_attributes_project_idx ON end_user_attributes (project_id) WHERE project_id IS NOT NULL;
