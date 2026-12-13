-- The HTTP router's report also says how slow the slowest requests were
-- (max and p99.9 next to p50/p95) and how many bytes went to clients
-- (PlanetScale notes, action 42). Expand only: nullable columns and a
-- constant default are metadata changes, and older routers leave them unset.

ALTER TABLE http_service_stats
    ADD COLUMN latency_p999_ms integer,
    ADD COLUMN latency_max_ms  integer,
    ADD COLUMN bytes_to_client bigint NOT NULL DEFAULT 0;
