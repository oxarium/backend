-- What all containers of a server may hold together, as its agent says it with what else the server has (contract
-- fleet-protocol.md "Fit"). NULL: it holds them to nothing together.
ALTER TABLE nodes
    ADD COLUMN workload_memory_bytes bigint CHECK (workload_memory_bytes > 0),
    -- The memory that the console may give to instances there, and the only place that says it: what the agent says, or as
    -- before all but 256 MiB of a server that runs everything. Another one has all of its memory for them.
    ADD COLUMN placeable_memory_bytes bigint GENERATED ALWAYS AS (
        CASE
            WHEN pool = 'system' THEN greatest(coalesce(workload_memory_bytes, memory_bytes - 268435456), 0)
            ELSE memory_bytes
        END) STORED;
