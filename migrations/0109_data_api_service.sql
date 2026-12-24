-- The Data API service (fleet-protocol.md "Data API service").
--
-- routes_data: whether the DB routers' routes snapshot carries roles.authenticator and
-- roles.oxa_service and pool.data. It turns true only once every DB router reports a version
-- that knows them (an older one refuses the whole database entry when it meets an unknown role),
-- and changes together with the routes generation, like routes_platform (0016).
--
-- data_generation: the generation of GET /agent/v1/data/projects, bumped with a NOTIFY whenever
-- what oxa-data serves changes.
--
-- data_revocations: tokens oxa-data must refuse before they expire, for projects with the Data API
-- on, issued up to `before`: those of the sessions one statement ended, or every one of an account
-- (ban, deletion). Deleted a minute after the longest token lifetime. Expand only: older control
-- planes ignore all of it.
ALTER TABLE fleet_state ADD COLUMN IF NOT EXISTS routes_data boolean NOT NULL DEFAULT false;
ALTER TABLE fleet_state ADD COLUMN IF NOT EXISTS data_generation bigint NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS data_revocations (
    -- An identity, not a serial: its nextval needs no grant on a sequence (the runtime role has
    -- none). Not in commit order: the long-poll reads a few seconds back beside `since`.
    seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id uuid NOT NULL,
    session_ids uuid[],
    sub uuid,
    -- Whose tokens it refuses: those of production's address or of a preview's; NULL: both.
    env text CHECK (env IN ('production', 'preview')),
    before timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT data_revocations_one_kind CHECK (
        (session_ids IS NOT NULL AND cardinality(session_ids) > 0 AND sub IS NULL)
        OR (session_ids IS NULL AND sub IS NOT NULL)
    )
);
CREATE INDEX IF NOT EXISTS data_revocations_created_at ON data_revocations (created_at);
