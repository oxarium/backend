-- Contract migrations run after the route switch (#27) as the deployment job
-- `contract`. The check is replaced in one statement: the new one is added
-- NOT VALID (no scan under the lock) and validated after.
-- Binaries before this never write 'contract' and read the column only for
-- their own jobs, so they keep working on this schema.
ALTER TABLE deployments
    DROP CONSTRAINT deployments_job_check,
    ADD CONSTRAINT deployments_job_check CHECK (job IS NULL OR job IN ('plan', 'migrate', 'contract')) NOT VALID;
ALTER TABLE deployments VALIDATE CONSTRAINT deployments_job_check;
