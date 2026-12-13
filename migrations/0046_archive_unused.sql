-- Unused free databases are archived (YouTube #44, database.md "Lifecycle").
-- Additive: older binaries never write `archived` and ignore the new columns.
ALTER TABLE databases
    -- From when client connections are known to the control plane: the
    -- creation, or this migration for older databases.
    ADD COLUMN activity_since timestamptz NOT NULL DEFAULT now(),
    -- The latest client connection the agents reported (kept across moves).
    ADD COLUMN last_client_at timestamptz,
    -- Archived at this time unless a client connects before (the warning).
    ADD COLUMN reap_at timestamptz,
    ADD COLUMN archived_at timestamptz,
    -- CPU architecture of the node that wrote the data files.
    ADD COLUMN archived_arch text CHECK (archived_arch IS NULL OR char_length(archived_arch) <= 32);

ALTER TABLE databases DROP CONSTRAINT databases_status_check,
    ADD CONSTRAINT databases_status_check
    CHECK (status IN ('provisioning', 'ready', 'restoring', 'moving', 'failed', 'deleting', 'archived'));
ALTER TABLE databases DROP CONSTRAINT databases_op_check,
    ADD CONSTRAINT databases_op_check CHECK (op IN ('restore', 'move', 'archive'));

-- What the agents last reported, where it is a timestamp.
UPDATE databases d SET last_client_at = (i.postgres->>'last_active_at')::timestamptz
  FROM instances i
 WHERE i.id = d.instance_id
   AND i.postgres->>'last_active_at' ~ '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$';

CREATE INDEX databases_reap_idx ON databases (reap_at) WHERE reap_at IS NOT NULL;
