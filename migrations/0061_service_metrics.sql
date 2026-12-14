-- Service metrics (OB-01, insights.md "Services, as built"): like
-- database_metrics, one row per (runtime, step, bucket start); 60 s rows are
-- kept a day, 3600 s rows 30 days, written by set-based upserts.

-- HTTP router counters (every router adds its own) and restarts.
CREATE TABLE service_metrics (
    runtime_id     uuid NOT NULL REFERENCES service_runtimes (id) ON DELETE CASCADE,
    step_s         integer NOT NULL CHECK (step_s IN (60, 3600)),
    bucket         timestamptz NOT NULL,
    requests       bigint NOT NULL DEFAULT 0,
    errors_5xx     bigint NOT NULL DEFAULT 0,
    latency_p50_ms integer,
    latency_p95_ms integer,
    bytes_out      bigint NOT NULL DEFAULT 0,
    wakes          bigint NOT NULL DEFAULT 0,
    restarts       bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (runtime_id, step_s, bucket)
);
CREATE INDEX service_metrics_step_idx ON service_metrics (step_s, bucket);

-- CPU and memory per app instance (a service's series sum its replicas).
-- No foreign key to instances: the rows outlive replaced instances.
CREATE TABLE service_usage (
    runtime_id   uuid NOT NULL REFERENCES service_runtimes (id) ON DELETE CASCADE,
    instance_id  uuid NOT NULL,
    step_s       integer NOT NULL CHECK (step_s IN (60, 3600)),
    bucket       timestamptz NOT NULL,
    cpu_sum      double precision NOT NULL DEFAULT 0,
    cpu_n        integer NOT NULL DEFAULT 0,
    memory_bytes bigint,
    PRIMARY KEY (runtime_id, step_s, bucket, instance_id)
);
CREATE INDEX service_usage_step_idx ON service_usage (step_s, bucket);

-- State changes of a runtime's app instances (the graphs' `states`), 30 days.
CREATE TABLE service_events (
    runtime_id uuid NOT NULL REFERENCES service_runtimes (id) ON DELETE CASCADE,
    at         timestamptz NOT NULL DEFAULT clock_timestamp(),
    state      text NOT NULL
);
CREATE INDEX service_events_runtime_idx ON service_events (runtime_id, at);
CREATE INDEX service_events_at_idx ON service_events (at);
