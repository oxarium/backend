-- OB-03 status page (contract insights.md "Status page").

-- Per component: the published status, and the reading waiting for a
-- second confirmation before it replaces it.
CREATE TABLE status_components (
    name text PRIMARY KEY,
    status text NOT NULL CHECK (status IN ('operational', 'degraded', 'outage')),
    candidate text CHECK (candidate IN ('operational', 'degraded', 'outage')),
    changed_at timestamptz NOT NULL DEFAULT now()
);

-- The worst published status of each day (UTC), 90 days.
CREATE TABLE status_days (
    name text NOT NULL,
    day date NOT NULL,
    status text NOT NULL CHECK (status IN ('operational', 'degraded', 'outage')),
    PRIMARY KEY (name, day)
);

CREATE TABLE status_incidents (
    id uuid PRIMARY KEY,
    title text NOT NULL,
    components text[] NOT NULL,
    status text NOT NULL CHECK (status IN ('investigating', 'identified', 'monitoring', 'resolved')),
    started_at timestamptz NOT NULL DEFAULT now(),
    resolved_at timestamptz
);
CREATE INDEX status_incidents_open ON status_incidents (started_at) WHERE resolved_at IS NULL;

CREATE TABLE status_incident_updates (
    id uuid PRIMARY KEY,
    incident_id uuid NOT NULL REFERENCES status_incidents(id) ON DELETE CASCADE,
    at timestamptz NOT NULL DEFAULT clock_timestamp(),
    status text NOT NULL CHECK (status IN ('investigating', 'identified', 'monitoring', 'resolved')),
    message text NOT NULL
);
CREATE INDEX status_incident_updates_incident ON status_incident_updates (incident_id, at);
