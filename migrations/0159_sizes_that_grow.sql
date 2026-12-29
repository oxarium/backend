-- New code that runs out of memory gets more (contract compute.md "Memory that grows").
ALTER TABLE deployment_services
    -- What the version needs that does not serve yet: more than its service has.
    ADD COLUMN memory_bytes bigint CHECK (memory_bytes > 0);

ALTER TABLE service_runtimes
    -- Somebody has set the size: it stays.
    ADD COLUMN memory_chosen boolean NOT NULL DEFAULT false;

UPDATE service_runtimes SET memory_chosen = true WHERE memory_bytes <> 268435456;
