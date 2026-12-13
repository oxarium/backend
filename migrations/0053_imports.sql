-- Imports from Supabase and Vercel (migration.md, MG-02–MG-04). Additive
-- only: two new tables, and the approvals action check widened by one value.

CREATE TABLE imports (
    id                     uuid PRIMARY KEY,
    workspace_id           uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    project_id             uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    preview_environment_id uuid REFERENCES environments (id) ON DELETE SET NULL,
    sources                text[] NOT NULL
                           CHECK (sources <@ ARRAY['supabase', 'vercel'] AND cardinality(sources) BETWEEN 1 AND 2),
    state                  text NOT NULL CHECK (state IN (
                               'queued', 'importing', 'verifying', 'ready', 'awaiting_approval', 'cutover_queued',
                               'cutting_over', 'completed', 'failed', 'canceled', 'expired')),
    request_cutover        boolean NOT NULL DEFAULT false,
    error_code             text CHECK (error_code IS NULL OR char_length(error_code) <= 40),
    error_message          text CHECK (error_message IS NULL OR char_length(error_message) <= 500),
    report                 jsonb NOT NULL DEFAULT '{}',
    -- The Supabase connection (JSON), sealed with AAD = import id: the cutover
    -- reads the source again. Erased whenever the import ends.
    source_key_id          text,
    source_sealed          bytea,
    approval_id            uuid REFERENCES approvals (id) ON DELETE SET NULL,
    -- Workers that took the current job (3 at most, then `interrupted`).
    attempts               integer NOT NULL DEFAULT 0,
    lease_until            timestamptz,
    created_by_type        text NOT NULL CHECK (created_by_type IN ('account', 'token', 'system')),
    created_by_id          uuid,
    created_by_name        text NOT NULL,
    created_at             timestamptz NOT NULL DEFAULT now(),
    updated_at             timestamptz NOT NULL DEFAULT now(),
    ready_at               timestamptz,
    finished_at            timestamptz,
    CONSTRAINT imports_no_secret_when_ended
        CHECK (state NOT IN ('completed', 'failed', 'canceled', 'expired') OR source_sealed IS NULL)
);
CREATE INDEX imports_project_idx ON imports (project_id, id DESC);
CREATE INDEX imports_workspace_idx ON imports (workspace_id);
-- One open import per project (migration.md "Resource and lifecycle").
CREATE UNIQUE INDEX imports_one_open_key ON imports (project_id)
    WHERE state NOT IN ('completed', 'failed', 'canceled', 'expired');
-- The workers' queue and the lease sweep.
CREATE INDEX imports_runnable_idx ON imports (lease_until)
    WHERE state IN ('queued', 'importing', 'verifying', 'cutover_queued', 'cutting_over');
CREATE INDEX imports_waiting_idx ON imports (ready_at) WHERE state IN ('ready', 'awaiting_approval');
CREATE INDEX imports_approval_idx ON imports (approval_id) WHERE approval_id IS NOT NULL;

-- Vercel production values, sealed with AAD = import id + key, written to
-- production at cutover and deleted with the import's other secrets.
CREATE TABLE import_variables (
    import_id    uuid NOT NULL REFERENCES imports (id) ON DELETE CASCADE,
    key          text NOT NULL CHECK (key ~ '^[A-Z_][A-Z0-9_]{0,127}$'),
    value_key_id text NOT NULL,
    value_sealed bytea NOT NULL,
    PRIMARY KEY (import_id, key)
);

-- NOT VALID: existing rows satisfy the narrower check they were written
-- under, so no scan is needed; new rows are checked as usual.
ALTER TABLE approvals DROP CONSTRAINT approvals_action_check;
ALTER TABLE approvals ADD CONSTRAINT approvals_action_check CHECK (action IN (
    'variable.set', 'variable.delete', 'database.create', 'database.backup', 'database.restore',
    'database.credentials_rotate', 'database.extension_add', 'database.extension_remove',
    'database.session', 'database.query', 'database.migration',
    'deployment.release', 'service.update', 'service.remove', 'service.run',
    'migration.cutover')) NOT VALID;
