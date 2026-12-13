-- DB router report additions (#42, database.md "Routers"): transaction
-- latency and queue wait `{count, p50_ms, p99_ms, p999_ms, max_ms}`, bytes
-- written to clients. The latest values per router and database.
ALTER TABLE database_router_stats
    ADD COLUMN transactions jsonb,
    ADD COLUMN queue_wait jsonb,
    ADD COLUMN bytes_to_client bigint NOT NULL DEFAULT 0;
