-- The most CPUs and memory that a server has had since it joined (contract fleet-protocol.md "Fit"). Whatever is new finds
-- a server with what it has now. What had its place there before it got smaller keeps it by these. NULL: it never was larger.
ALTER TABLE nodes
    ADD COLUMN most_cpu_millis bigint CHECK (most_cpu_millis > 0),
    ADD COLUMN most_memory_bytes bigint CHECK (most_memory_bytes > 0);
