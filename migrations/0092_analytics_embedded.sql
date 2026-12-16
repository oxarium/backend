-- Embedded analytics (self-host default; insights.md "Self-host modes"): the
-- overview's rollups kept in this database by the backend itself, when no
-- oxa-analytics shard runs. No raw events and no user ids are stored.
--
-- Per environment, UTC hour (µs since the epoch, as the shard's rollups),
-- dimension and value: a HyperLogLog sketch of the visitors (oxa-rollup's
-- blob), and page views, goal events and the newest event (µs), exact.
-- Dimension '' is every event; 'path' page views; 'goal' goal events.
CREATE TABLE analytics_rollup_hours (
    environment_id uuid NOT NULL REFERENCES environments (id) ON DELETE CASCADE,
    hour           bigint NOT NULL,
    dim            text NOT NULL CHECK (char_length(dim) <= 20),
    value          text CHECK (char_length(value) <= 200),
    visitors       bytea NOT NULL,
    pageviews      bigint NOT NULL DEFAULT 0,
    events         bigint NOT NULL DEFAULT 0,
    newest         bigint,
    CONSTRAINT analytics_rollup_hours_key UNIQUE NULLS NOT DISTINCT (environment_id, hour, dim, value)
);

-- Sessions over (idle for 31 minutes), by the hour they started and their
-- first source and entry page: how many, how many bounced, their page views
-- and seconds. Added to, never replaced.
CREATE TABLE analytics_rollup_sessions (
    environment_id uuid NOT NULL REFERENCES environments (id) ON DELETE CASCADE,
    hour           bigint NOT NULL,
    dim            text NOT NULL CHECK (char_length(dim) <= 20),
    value          text CHECK (char_length(value) <= 200),
    sessions       bigint NOT NULL DEFAULT 0,
    bounced        bigint NOT NULL DEFAULT 0,
    pv             bigint NOT NULL DEFAULT 0,
    dur            double precision NOT NULL DEFAULT 0,
    CONSTRAINT analytics_rollup_sessions_key UNIQUE NULLS NOT DISTINCT (environment_id, hour, dim, value)
);
