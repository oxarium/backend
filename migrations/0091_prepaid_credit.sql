-- Usage above the plan from prepaid credit (platform-billing.md "Usage above the plan", owner's
-- option B). `credit_idr` keeps its name: the balance in the workspace's currency. It may go
-- below zero now: egress never stops, so usage drawn after the balance ran out is owed.
ALTER TABLE workspaces DROP CONSTRAINT IF EXISTS workspaces_credit_idr_check;
ALTER TABLE workspaces
    ADD COLUMN credit_last_topup     bigint CHECK (credit_last_topup > 0),
    -- Below zero since (one operator notice per episode).
    ADD COLUMN credit_negative_since timestamptz,
    -- The deficit reached the plan's price: due at once, suspended after the grace days.
    ADD COLUMN credit_due_since      timestamptz;

-- Unit prices per currency: `unit_prices` in Rupiah, `unit_prices_usd` in US cents.
ALTER TABLE platform_plans
    ADD COLUMN unit_prices_usd jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(unit_prices_usd) = 'object');
-- The proposal for the owner (2026-12-16); operators change them on the Plans page. Compute is
-- sold as sizes, so its meters draw nothing.
UPDATE platform_plans
   SET unit_prices = '{"compute": 0, "database_compute": 0, "database_storage": 100, "egress": 400, "analytics_events": 0.025, "build_minutes": 100}',
       unit_prices_usd = '{"compute": 0, "database_compute": 0, "database_storage": 0.6667, "egress": 5, "analytics_events": 0.0005, "build_minutes": 0.5}',
       updated_at = now()
 WHERE plan IN ('pro', 'team');

-- What was drawn per workspace, month (WIB, YYYY-MM) and meter: each hour draws the month's
-- charge minus this, so no draw is taken twice and a missed hour is caught up.
CREATE TABLE credit_draws (
    workspace_id uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    month        text NOT NULL CHECK (month ~ '^[0-9]{4}-[0-9]{2}$'),
    meter        text NOT NULL,
    amount       bigint NOT NULL CHECK (amount >= 0),
    currency     text NOT NULL CHECK (currency IN ('IDR', 'USD')),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id, month, meter)
);

ALTER TABLE platform_meter_state ADD COLUMN credit_drawn_at timestamptz;

-- A deficit as large as the plan's price is due at once (purpose `usage`).
ALTER TABLE platform_payments DROP CONSTRAINT IF EXISTS platform_payments_purpose_check;
ALTER TABLE platform_payments
    ADD CONSTRAINT platform_payments_purpose_check
    CHECK (purpose IN ('creation', 'renewal', 'upgrade', 'credit', 'add_on', 'usage'));
