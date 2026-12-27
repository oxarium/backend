-- The first deployment of a preview waits for a while until what was added to the preview runs (contract addons.md
-- "Previews"). Those that it waits for, and once it has gone on those that it went on without:
-- [{"id": "…", "name": "cache"}]. NULL: there are none.
ALTER TABLE deployments ADD COLUMN awaited_addons jsonb;
