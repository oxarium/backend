-- Traffic control, phase 1 (#37, database.md "Traffic control"): the rules
-- a database's routers enforce, and what the routers last reported.
ALTER TABLE databases
    ADD COLUMN traffic jsonb CHECK (traffic IS NULL OR jsonb_typeof(traffic) = 'object');
ALTER TABLE database_router_stats ADD COLUMN traffic jsonb;
