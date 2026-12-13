-- Database annotations (#34, insights.md "Database annotations"): what the
-- audit log does not hold. Wakes only for now; kept 30 days.
CREATE TABLE database_events (
    database_id uuid NOT NULL REFERENCES databases (id) ON DELETE CASCADE,
    at          timestamptz NOT NULL DEFAULT now(),
    kind        text NOT NULL CHECK (kind IN ('wake')),
    detail      jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX database_events_idx ON database_events (database_id, at);
CREATE INDEX database_events_at_idx ON database_events (at);
