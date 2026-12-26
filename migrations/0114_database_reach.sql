-- Whether the control plane gets a connection to each Workspace DB where end users sign in, and
-- since when that is so (insights.md "Status page" and "Alerts", auth.md "Readiness"): what the
-- status page, the installation page, the sign-in settings and the alert `sign_in_unavailable` go
-- by. Whichever replica finds a change writes it. A database that nobody has tried yet has no row.
--
-- reason: `database` it does not answer, `router` no database router runs or can be reached,
-- `refused` the login of the platform is refused.
CREATE TABLE IF NOT EXISTS database_reach (
    database_id uuid PRIMARY KEY REFERENCES databases (id) ON DELETE CASCADE,
    answers boolean NOT NULL,
    since timestamptz NOT NULL DEFAULT now(),
    -- While it does not answer: the last try.
    checked_at timestamptz NOT NULL DEFAULT now(),
    reason text CHECK (reason IN ('database', 'router', 'refused')),
    CONSTRAINT database_reach_reason CHECK (answers = (reason IS NULL))
);
CREATE INDEX IF NOT EXISTS database_reach_silent ON database_reach (checked_at) WHERE NOT answers;

-- The rule whose open alert told of the same fault first: channels that heard of it by that rule get
-- no second message.
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS covered_by text;
