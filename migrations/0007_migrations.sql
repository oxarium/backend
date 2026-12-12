-- Iteration 4, slice 2: platform migrations and the release command
-- (compute.md "Migrations (DB-04)").
--
-- Planning and applying talk to the user's database, which can take long, so
-- they run outside the controller's transaction as a job of the deployment:
-- `job` names it, `job_state` is its outcome, `job_beat_at` its heartbeat (a
-- job whose process died is started again; every file is applied atomically
-- and recorded, so that is safe).
ALTER TABLE deployments
    ADD COLUMN job text CHECK (job IS NULL OR job IN ('plan', 'migrate')),
    ADD COLUMN job_state text CHECK (job_state IS NULL OR job_state IN ('running', 'done', 'failed')),
    ADD COLUMN job_beat_at timestamptz,
    ADD COLUMN job_error jsonb,
    -- Files this deployment applied (rollbacks to an older deployment are
    -- `schema_newer` when a later one applied any).
    ADD COLUMN migrations_applied integer NOT NULL DEFAULT 0,
    ADD COLUMN migrated_at timestamptz,
    ADD COLUMN release_started_at timestamptz;

-- Which deployment (or who, outside a deployment) applied a migration. The
-- database's own `_platform.migrations` stays the record of what is applied;
-- this adds what that table has no column for.
CREATE TABLE database_migrations (
    database_id   uuid NOT NULL REFERENCES databases (id) ON DELETE CASCADE,
    name          text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 255),
    deployment_id uuid REFERENCES deployments (id) ON DELETE SET NULL,
    applied_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (database_id, name)
);
CREATE INDEX database_migrations_deployment_idx ON database_migrations (deployment_id)
    WHERE deployment_id IS NOT NULL;

-- One-off instances (the release command): owned by a service and a
-- deployment like app instances, but never routed, counted or replaced.
ALTER TABLE instances ADD COLUMN one_off boolean NOT NULL DEFAULT false;
