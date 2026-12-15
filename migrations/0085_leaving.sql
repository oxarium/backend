-- Leaving the cloud (contract leaving.md): a workspace waits 30 days in `pending_deletion`
-- before it is purged, an account can be deleted (anonymised), and a workspace can be exported.
ALTER TABLE workspaces DROP CONSTRAINT workspaces_status_check;
ALTER TABLE workspaces
    ADD CONSTRAINT workspaces_status_check
        CHECK (status IN ('active', 'pending_payment', 'grace', 'suspended', 'pending_deletion')),
    -- When a workspace pending deletion is purged, and the status a restore returns to.
    ADD COLUMN purge_at timestamptz,
    ADD COLUMN status_before_deletion text,
    ADD CONSTRAINT workspaces_pending_deletion
        CHECK ((status = 'pending_deletion') = (purge_at IS NOT NULL AND status_before_deletion IS NOT NULL));
CREATE INDEX workspaces_purge_idx ON workspaces (purge_at) WHERE status = 'pending_deletion';

-- A deleted account keeps its row (the audit log names its id), anonymised.
ALTER TABLE accounts ADD COLUMN deleted_at timestamptz;

CREATE TABLE workspace_exports (
    id           uuid PRIMARY KEY,
    -- No foreign key: the export of a workspace being deleted is cleaned up by its job.
    workspace_id uuid NOT NULL,
    requested_by uuid NOT NULL,
    status       text NOT NULL DEFAULT 'preparing' CHECK (status IN ('preparing', 'ready', 'failed', 'expired')),
    -- The metadata object, once written, and the dumps it asked for.
    metadata_key text,
    metadata_size bigint,
    downloads    uuid[] NOT NULL DEFAULT '{}',
    error        text,
    requested_at timestamptz NOT NULL DEFAULT now(),
    ready_at     timestamptz,
    expires_at   timestamptz
);
CREATE INDEX workspace_exports_workspace_idx ON workspace_exports (workspace_id, requested_at DESC);
CREATE INDEX workspace_exports_open_idx ON workspace_exports (status) WHERE status IN ('preparing', 'ready');

-- An export's dump is kept as long as its links last and is not one of the database's own
-- downloads of the day.
ALTER TABLE backup_downloads
    ADD COLUMN keep interval NOT NULL DEFAULT interval '24 hours',
    ADD COLUMN export_id uuid;
