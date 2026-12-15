-- Compute sizes for the cloud plans (compute.md / database.md "Compute sizes").
-- With platform billing on, a service runtime and a database carry a size name
-- from the catalog (configuration, not a table); null with it off (self-host).
-- size_pending: a larger add-on size waiting for its prepaid checkout.
ALTER TABLE service_runtimes
    ADD COLUMN size text,
    ADD COLUMN size_pending text;

ALTER TABLE databases
    ADD COLUMN size text;

-- Backup windows by plan (database.md "Retention by plan"), written by the
-- controller from the workspace's plan when it respecs; null = the tier rules
-- (platform billing off).
ALTER TABLE databases
    ADD COLUMN pitr_days integer CHECK (pitr_days BETWEEN 1 AND 60),
    ADD COLUMN download_days integer CHECK (download_days BETWEEN 1 AND 100);
