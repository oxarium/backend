-- Restore verification of paid databases (iteration 8, database.md "Restore
-- verification"): one row per throwaway restore. `running` with no
-- instance = waiting for a node.
CREATE TABLE database_verifications (
    id          uuid PRIMARY KEY DEFAULT uuidv7(),
    database_id uuid NOT NULL REFERENCES databases (id) ON DELETE CASCADE,
    instance_id uuid,
    node_id     uuid,
    reason      text NOT NULL CHECK (reason IN ('scheduled', 'operator')),
    result      text NOT NULL DEFAULT 'running' CHECK (result IN ('running', 'passed', 'failed', 'skipped')),
    started_at  timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz,
    detail      jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE UNIQUE INDEX database_verifications_running_idx ON database_verifications (database_id) WHERE result = 'running';
CREATE INDEX database_verifications_database_idx ON database_verifications (database_id, started_at DESC);

-- Database metrics (OB-01, insights.md "Databases, as built"): one row per
-- (database, step, bucket start). 60 s rows are kept a day, 3600 s rows 30
-- days; written by upserts from the agent and router reports.
CREATE TABLE database_metrics (
    database_id  uuid NOT NULL REFERENCES databases (id) ON DELETE CASCADE,
    step_s       integer NOT NULL CHECK (step_s IN (60, 3600)),
    bucket       timestamptz NOT NULL,
    cpu_sum      double precision NOT NULL DEFAULT 0,
    cpu_n        integer NOT NULL DEFAULT 0,
    memory_bytes bigint,
    connections  bigint,
    size_bytes   bigint,
    transactions bigint NOT NULL DEFAULT 0,
    wakes        bigint NOT NULL DEFAULT 0,
    wake_p95_ms  bigint,
    PRIMARY KEY (database_id, step_s, bucket)
);
CREATE INDEX database_metrics_step_idx ON database_metrics (step_s, bucket);

-- State changes of the serving instance (the graphs' `states`), next to the wakes.
ALTER TABLE database_events DROP CONSTRAINT database_events_kind_check;
ALTER TABLE database_events ADD CONSTRAINT database_events_kind_check CHECK (kind IN ('wake', 'state'));
