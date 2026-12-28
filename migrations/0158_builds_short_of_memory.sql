-- A build that runs out of memory beside apps begins once more, with all that is free (contract compute.md "Limits of a
-- `build` instance"), and so do the next ones of its project.

-- With this much it ran out.
ALTER TABLE builds ADD COLUMN short_of_bytes bigint;

CREATE INDEX builds_project_idx ON builds (project_id, created_at DESC);
