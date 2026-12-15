-- Operator notifications (platform-billing.md "Operator notifications"): an outbox, so a
-- Telegram outage never blocks billing. Rows are written in the transaction of the event
-- when there is one, and sent by any replica (SKIP LOCKED) with backoff. `link` is a path
-- of the admin console, joined to PUBLIC_DASHBOARD_URL when sent.
CREATE TABLE operator_notices (
    id          uuid PRIMARY KEY,
    kind        text NOT NULL,
    -- One notice per key (a node going down in a window, the capacity guard in an hour).
    dedupe_key  text UNIQUE,
    text        text NOT NULL,
    link        text,
    -- Approve/Reject buttons that open the review page (they never act by themselves).
    review      boolean NOT NULL DEFAULT false,
    created_at  timestamptz NOT NULL DEFAULT now(),
    next_at     timestamptz NOT NULL DEFAULT now(),
    attempts    integer NOT NULL DEFAULT 0,
    sent_at     timestamptz,
    failed_at   timestamptz,
    last_error  text
);
CREATE INDEX operator_notices_due_idx ON operator_notices (next_at) WHERE sent_at IS NULL AND failed_at IS NULL;

-- Auth mail sent through the instance's sender, per workspace and hour (prd.md "Cloud
-- plans": Free 30, Pro 300 an hour). A workspace with its own SMTP is not counted.
CREATE TABLE instance_mail_hours (
    workspace_id uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    hour         timestamptz NOT NULL,
    sent         integer NOT NULL DEFAULT 0,
    refused      integer NOT NULL DEFAULT 0,
    -- The owners were told (once an hour).
    alerted_at   timestamptz,
    PRIMARY KEY (workspace_id, hour)
);
