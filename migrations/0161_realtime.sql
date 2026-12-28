-- Realtime (docs/data-api.md section 10): what is below `/realtime/v1`. A project switches it on for itself, while
-- its Data API is on; no project gets it with an update.
ALTER TABLE project_data_api ADD COLUMN IF NOT EXISTS realtime boolean NOT NULL DEFAULT false;
-- Whether only channels that ask `realtime.messages`' policies are left: anybody with the publishable key is in a public one.
ALTER TABLE project_data_api ADD COLUMN IF NOT EXISTS realtime_private_only boolean NOT NULL DEFAULT false;

-- The snapshot of GET /agent/v1/data/projects holds it, so a change while the API is on moves its generation (0116).
DROP TRIGGER IF EXISTS data_generation_setting_update ON project_data_api;
CREATE CONSTRAINT TRIGGER data_generation_setting_update AFTER UPDATE ON project_data_api
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
    WHEN ((OLD.enabled AND NOT NEW.enabled)
          OR (OLD.enabled AND NEW.enabled AND (OLD.schemas IS DISTINCT FROM NEW.schemas
              OR OLD.max_rows IS DISTINCT FROM NEW.max_rows OR OLD.anon_exact_count IS DISTINCT FROM NEW.anon_exact_count
              OR OLD.anon_timeout_ms IS DISTINCT FROM NEW.anon_timeout_ms
              OR OLD.user_timeout_ms IS DISTINCT FROM NEW.user_timeout_ms
              OR OLD.server_timeout_ms IS DISTINCT FROM NEW.server_timeout_ms
              OR OLD.realtime IS DISTINCT FROM NEW.realtime
              OR OLD.realtime_private_only IS DISTINCT FROM NEW.realtime_private_only)))
    EXECUTE FUNCTION data_generation_bump();

-- The HTTP routers send its path to the service only while it is on (0109).
DROP TRIGGER IF EXISTS http_routes_setting_update ON project_data_api;
CREATE CONSTRAINT TRIGGER http_routes_setting_update AFTER UPDATE ON project_data_api
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
    WHEN (OLD.enabled IS DISTINCT FROM NEW.enabled
          OR (NEW.enabled AND OLD.realtime IS DISTINCT FROM NEW.realtime))
    EXECUTE FUNCTION http_routes_bump();
