-- Bytes under each database's backup prefix, counted once a day (#33), and
-- whether the "backup storage high" event was raised for the current run
-- above the threshold. Nullable columns and a constant default: no rewrite.
ALTER TABLE databases
    ADD COLUMN backup_storage_bytes bigint,
    ADD COLUMN backup_storage_at timestamptz,
    ADD COLUMN backup_storage_alerted boolean NOT NULL DEFAULT false;
-- The daily count's claim: databases not counted for a day.
CREATE INDEX databases_backup_storage_idx ON databases (backup_storage_at NULLS FIRST)
    WHERE status = 'ready';
