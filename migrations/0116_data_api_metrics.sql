-- The Data API: how long a statement may run is the project's setting (docs/data-api.md section 4), what the
-- service counts is kept (insights.md "The Data API, as built"), and an API token may ask for a change of the
-- setting (section 3).

ALTER TABLE project_data_api
    ADD COLUMN IF NOT EXISTS anon_timeout_ms integer NOT NULL DEFAULT 3000
        CHECK (anon_timeout_ms BETWEEN 1000 AND 60000),
    ADD COLUMN IF NOT EXISTS user_timeout_ms integer NOT NULL DEFAULT 8000
        CHECK (user_timeout_ms BETWEEN 1000 AND 60000),
    ADD COLUMN IF NOT EXISTS server_timeout_ms integer NOT NULL DEFAULT 8000
        CHECK (server_timeout_ms BETWEEN 1000 AND 60000);

-- The snapshot of GET /agent/v1/data/projects holds them, so a change while the API is on moves its
-- generation (0109).
DROP TRIGGER IF EXISTS data_generation_setting_update ON project_data_api;
CREATE CONSTRAINT TRIGGER data_generation_setting_update AFTER UPDATE ON project_data_api
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
    WHEN ((OLD.enabled AND NOT NEW.enabled)
          OR (OLD.enabled AND NEW.enabled AND (OLD.schemas IS DISTINCT FROM NEW.schemas
              OR OLD.max_rows IS DISTINCT FROM NEW.max_rows OR OLD.anon_exact_count IS DISTINCT FROM NEW.anon_exact_count
              OR OLD.anon_timeout_ms IS DISTINCT FROM NEW.anon_timeout_ms
              OR OLD.user_timeout_ms IS DISTINCT FROM NEW.user_timeout_ms
              OR OLD.server_timeout_ms IS DISTINCT FROM NEW.server_timeout_ms)))
    EXECUTE FUNCTION data_generation_bump();

-- One row per (database, step, bucket start) in which a request came; 60 s rows are kept a day, 3600 s
-- rows 30 days, written by set-based upserts. latency: how many answers fell in each step of
-- fleet-protocol.md "Data API service"; the zeros at its end may be missing.
CREATE TABLE IF NOT EXISTS data_api_metrics (
    database_id uuid NOT NULL REFERENCES databases (id) ON DELETE CASCADE,
    step_s      integer NOT NULL CHECK (step_s IN (60, 3600)),
    bucket      timestamptz NOT NULL,
    requests    bigint NOT NULL,
    errors_4xx  bigint NOT NULL,
    errors_5xx  bigint NOT NULL,
    latency     integer[] NOT NULL,
    PRIMARY KEY (database_id, step_s, bucket)
);
CREATE INDEX IF NOT EXISTS data_api_metrics_step_idx ON data_api_metrics (step_s, bucket);

-- Approval actions: `data_api.update` is new. `auth.passkeys` is of 0115, which widens the same check: both
-- list both, so the order in which they are applied does not matter.
ALTER TABLE approvals
    DROP CONSTRAINT approvals_action_check,
    ADD CONSTRAINT approvals_action_check CHECK (action IN (
        'variable.set', 'variable.delete', 'database.create', 'database.backup', 'database.restore',
        'database.credentials_rotate', 'database.extension_add', 'database.extension_remove',
        'database.session', 'database.query', 'database.migration',
        'deployment.release', 'service.update', 'service.remove', 'service.run',
        'user.ban', 'user.unban',
        'billing.connection', 'billing.product', 'billing.entitlement', 'ledger.adjust',
        'migration.cutover', 'auth.passkeys', 'data_api.update')) NOT VALID;
ALTER TABLE approvals VALIDATE CONSTRAINT approvals_action_check;
