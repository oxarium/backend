-- ProjectSummary.billing (insights.md, "Numbers of auth and billing"): the
-- counts that need a person or follow a payment, per environment and mode,
-- as the AN-02 counting job last read them from the Workspace DB.
-- Subscriptions carry no mode: the same count is kept on both rows.
CREATE TABLE project_billing_numbers (
    environment_id       uuid NOT NULL REFERENCES environments (id) ON DELETE CASCADE,
    mode                 text NOT NULL CHECK (mode IN ('test', 'live')),
    pending_payments     bigint NOT NULL,
    awaiting_review      bigint NOT NULL,
    active_subscriptions bigint NOT NULL,
    counted_at           timestamptz NOT NULL,
    PRIMARY KEY (environment_id, mode)
);
