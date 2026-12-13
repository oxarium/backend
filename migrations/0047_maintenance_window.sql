-- Maintenance window and notice for planned work (YouTube #35, database.md
-- "Maintenance window and notice").

ALTER TABLE databases
    -- {"weekday": "mon".."sun" | null, "hour": 0..23}, UTC.
    ADD COLUMN maintenance_window jsonb
        CHECK (maintenance_window IS NULL OR jsonb_typeof(maintenance_window) = 'object'),
    -- Planned work not finished: {"kind", "reason", "starts_at", "urgent",
    -- "started", "notified"}.
    ADD COLUMN maintenance jsonb
        CHECK (maintenance IS NULL OR jsonb_typeof(maintenance) = 'object');

ALTER TABLE databases DROP CONSTRAINT databases_op_check,
    ADD CONSTRAINT databases_op_check CHECK (op IN ('restore', 'move', 'archive', 'maintenance'));

CREATE INDEX databases_maintenance_idx ON databases (id) WHERE maintenance IS NOT NULL;
