-- Prepaid plans (contract platform-billing.md "Prepaid plans"): a paid plan is paid before the
-- period it covers. A workspace created on one waits for its first payment.
ALTER TABLE workspaces
    ADD COLUMN status        text NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'pending_payment', 'grace', 'suspended')),
    -- A pending workspace is deleted, unpaid, at this time.
    ADD COLUMN pending_until timestamptz,
    -- The plan waiting for its payment (a creation; later an upgrade).
    ADD COLUMN pending_plan  text REFERENCES platform_plans (plan),
    -- The paid period (null on free and self_host).
    ADD COLUMN period_start  timestamptz,
    ADD COLUMN period_end    timestamptz,
    -- Prepaid credit for usage above the plan, in Rupiah.
    ADD COLUMN credit_idr    bigint NOT NULL DEFAULT 0 CHECK (credit_idr >= 0),
    ADD CONSTRAINT workspaces_pending_until CHECK ((status = 'pending_payment') = (pending_until IS NOT NULL));
CREATE INDEX workspaces_pending_idx ON workspaces (pending_until) WHERE status = 'pending_payment';

-- The cloud picker offers free and pro, pro per workspace (placeholder price until the owner
-- sets it). Only the seeded proposal is changed; an operator's own price stays.
UPDATE platform_plans SET price_idr = 320000, price_per = 'workspace', updated_at = now()
 WHERE plan = 'pro' AND price_idr = 300000 AND price_per = 'project';

-- Payments of the operator's PLATFORM_BILLING_PROJECT that pay for a workspace. `due_key`
-- names what they pay (one creation, one renewal of a period, one upgrade): at most one open
-- payment per due item, and a due item is applied once. No foreign key to workspaces: a
-- pending workspace may be deleted while its payment is still open.
CREATE TABLE platform_payments (
    payment_id   uuid PRIMARY KEY,
    workspace_id uuid NOT NULL,
    purpose      text NOT NULL CHECK (purpose IN ('creation', 'renewal', 'upgrade', 'credit')),
    plan         text REFERENCES platform_plans (plan),
    due_key      text NOT NULL,
    amount_idr   bigint NOT NULL CHECK (amount_idr > 0),
    expires_at   timestamptz NOT NULL,
    -- open: may still be paid; applied: paid and applied; credited: paid but its item was
    -- already applied or gone, added to credit or reported; expired: not paid in time.
    status       text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'applied', 'credited', 'expired')),
    created_at   timestamptz NOT NULL DEFAULT now(),
    settled_at   timestamptz
);
CREATE UNIQUE INDEX platform_payments_one_open ON platform_payments (due_key) WHERE status = 'open';
CREATE UNIQUE INDEX platform_payments_applied_once ON platform_payments (due_key) WHERE status = 'applied';
CREATE INDEX platform_payments_workspace_idx ON platform_payments (workspace_id);
