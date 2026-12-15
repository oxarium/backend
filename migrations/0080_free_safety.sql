-- Free-tier safety for open cloud sign-ups (prd.md "Cloud plans", compute.md "Plan limits"):
-- a Free web service that sees no request for FREE_IDLE_PAUSE_DAYS is paused (its instances
-- leave, routes answer without waking it) after a notice FREE_IDLE_NOTICE_DAYS before; the
-- owner resumes it. Free databases use the archive rule (database.md "Lifecycle").
ALTER TABLE service_runtimes
    -- Idle is counted from the later of the last request and this (created, deployed,
    -- resumed): a resumed service is not paused again the next minute.
    ADD COLUMN activity_since timestamptz NOT NULL DEFAULT now(),
    -- The notice went out: paused at this time unless a request comes first.
    ADD COLUMN pause_at       timestamptz,
    ADD COLUMN paused_at      timestamptz;
CREATE INDEX service_runtimes_pause_idx ON service_runtimes (pause_at) WHERE pause_at IS NOT NULL;
