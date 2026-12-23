-- A deleted project's accounts end too (auth: "An account ends in one place"): its users' addresses,
-- passwords and metadata must not stay in the Workspace DB. The deletion records the project here in
-- its own transaction; a minute job ends the accounts in small batches, and the row goes when nothing
-- of the project is left. Orders and ledger entries stay for the books.
CREATE TABLE auth_project_ends (
    project_id   uuid PRIMARY KEY,
    workspace_id uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    recorded_at  timestamptz NOT NULL DEFAULT now(),
    attempts     integer NOT NULL DEFAULT 0,
    last_error   text CHECK (last_error IS NULL OR char_length(last_error) <= 500)
);
CREATE INDEX auth_project_ends_recorded_idx ON auth_project_ends (recorded_at);
