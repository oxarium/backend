-- Plan limits (contract prd.md "Cloud plans", database.md "Plan limits"): a database whose
-- workspace moved to a plan with a smaller disk keeps its volume (nothing is deleted) and
-- turns read-only above this many bytes until the owner removes data or upgrades.
ALTER TABLE databases
    ADD COLUMN write_limit_bytes bigint CHECK (write_limit_bytes IS NULL OR write_limit_bytes > 0);
