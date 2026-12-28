-- Which apps of the repository somebody has picked for one deployment alone, as [{"service", "root", "build"}]: in an
-- environment that is not production, or with an API token that waits for a yes (contract compute.md "Several apps in one
-- repository"). What a person picks for production is written into the services themselves.
ALTER TABLE deployments ADD COLUMN picked jsonb;
-- The next deployment of an environment goes on with them.
CREATE INDEX deployments_picked_idx ON deployments (environment_id, id DESC) WHERE picked IS NOT NULL;
