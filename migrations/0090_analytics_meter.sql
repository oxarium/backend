-- Analytics v2's stored events for the `analytics_events` meter (platform-billing.md "Meters"):
-- each shard's ingest flush counts (insights.md `GET /internal/v1/counts`), stored once per shard,
-- flush, environment and WIB day. No foreign keys: a deleted project's usage still shows, and
-- counts outlive a replaced shard. Kept 400 days, like platform_usage.
CREATE TABLE analytics_event_counts (
    shard_id       uuid NOT NULL,
    flush_id       text NOT NULL CHECK (char_length(flush_id) <= 64),
    environment_id uuid NOT NULL,
    workspace_id   uuid NOT NULL,
    project_id     uuid NOT NULL,
    day            date NOT NULL,
    events         bigint NOT NULL CHECK (events >= 0),
    PRIMARY KEY (shard_id, flush_id, environment_id, day)
);
CREATE INDEX analytics_event_counts_workspace_idx ON analytics_event_counts (workspace_id, day);

-- How far each shard's counts were read.
CREATE TABLE analytics_count_cursors (
    shard_id  uuid PRIMARY KEY,
    flush_id  text NOT NULL CHECK (char_length(flush_id) <= 64),
    read_at   timestamptz NOT NULL DEFAULT now()
);
