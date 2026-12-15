-- Backup downloads (database.md "Retention by plan", fleet-protocol.md
-- "Backup download"): a pg_dump of one backup, made from a throwaway
-- restore and kept in the backup storage for 24 hours.
CREATE TABLE backup_downloads (
    id           uuid PRIMARY KEY DEFAULT uuidv7(),
    database_id  uuid NOT NULL REFERENCES databases (id) ON DELETE CASCADE,
    backup       text NOT NULL,
    status       text NOT NULL DEFAULT 'preparing'
                 CHECK (status IN ('preparing', 'ready', 'failed', 'expired')),
    instance_id  uuid,
    node_id      uuid,
    -- The object key under BACKUP_S3_PREFIX.
    object_key   text NOT NULL,
    size_bytes   bigint,
    error        text,
    requested_by text NOT NULL,
    requested_at timestamptz NOT NULL DEFAULT now(),
    ready_at     timestamptz,
    expires_at   timestamptz
);
-- One download preparing per database.
CREATE UNIQUE INDEX backup_downloads_preparing_idx ON backup_downloads (database_id) WHERE status = 'preparing';
CREATE INDEX backup_downloads_database_idx ON backup_downloads (database_id, requested_at DESC);
CREATE INDEX backup_downloads_expiry_idx ON backup_downloads (expires_at) WHERE status = 'ready';
