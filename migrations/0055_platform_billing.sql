-- Platform billing (contract platform-billing.md, PRD WS-05): the platform's plans, each
-- workspace's plan over time, usage sampled every hour into daily rows, monthly invoices.
-- Nothing here runs or charges unless PLATFORM_BILLING=on; usage is metered either way.

-- A plan is the resource tier it allows plus a price, included usage and overage prices.
-- The numbers are the PRD's proposals; operators change them (PUT /v1/admin/plans/{plan}).
CREATE TABLE platform_plans (
    plan        text PRIMARY KEY CHECK (plan IN ('free', 'pro', 'team', 'enterprise')),
    tier        text NOT NULL CHECK (tier IN ('free', 'paid')),
    price_idr   bigint NOT NULL CHECK (price_idr >= 0),
    price_per   text NOT NULL CHECK (price_per IN ('workspace', 'project')),
    -- {meter: amount per month}; {meter: Rupiah per unit above it}.
    included    jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(included) = 'object'),
    unit_prices jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(unit_prices) = 'object'),
    fee_rate    numeric(6, 5) NOT NULL DEFAULT 0 CHECK (fee_rate >= 0 AND fee_rate <= 0.1),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

INSERT INTO platform_plans (plan, tier, price_idr, price_per, included, unit_prices, fee_rate) VALUES
    ('free', 'free', 0, 'workspace', '{}', '{}', 0),
    ('pro', 'paid', 300000, 'project',
     '{"compute": 750, "database_compute": 750, "database_storage": 300, "egress": 100, "analytics_events": 1000000, "build_minutes": 1000}',
     '{"compute": 250, "database_compute": 350, "database_storage": 60, "egress": 1500, "analytics_events": 0.02, "build_minutes": 100}',
     0.007),
    ('team', 'paid', 2000000, 'workspace',
     '{"compute": 5000, "database_compute": 5000, "database_storage": 3000, "egress": 1000, "analytics_events": 10000000, "build_minutes": 10000}',
     '{"compute": 200, "database_compute": 300, "database_storage": 50, "egress": 1200, "analytics_events": 0.015, "build_minutes": 80}',
     0.005),
    ('enterprise', 'paid', 0, 'workspace', '{}', '{}', 0);

-- A workspace's plans over time. No row: `free` (since the workspace exists). The current
-- plan is the row whose period covers now; a downgrade is a row starting next month.
CREATE TABLE workspace_plans (
    workspace_id uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    plan         text NOT NULL REFERENCES platform_plans (plan),
    starts_at    timestamptz NOT NULL,
    ends_at      timestamptz,
    PRIMARY KEY (workspace_id, starts_at),
    CHECK (ends_at IS NULL OR ends_at > starts_at)
);

-- Usage per workspace, project, day (WIB) and meter, added to by the hourly sample.
-- `project_id` is the nil UUID for what belongs to the workspace itself (its Workspace DB).
-- No foreign key to projects: a deleted project's usage is still billed. Kept 400 days.
CREATE TABLE platform_usage (
    workspace_id uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    project_id   uuid NOT NULL,
    day          date NOT NULL,
    meter        text NOT NULL CHECK (meter IN ('compute', 'database_compute', 'database_storage', 'egress', 'projects')),
    quantity     numeric(20, 6) NOT NULL DEFAULT 0,
    PRIMARY KEY (workspace_id, day, meter, project_id)
);
CREATE INDEX platform_usage_day_idx ON platform_usage (day);

-- The single sampling cursor: when the last hourly sample ran and the last month invoiced.
CREATE TABLE platform_meter_state (
    id             boolean PRIMARY KEY DEFAULT true CHECK (id),
    sampled_at     timestamptz,
    invoiced_month text
);
INSERT INTO platform_meter_state (id) VALUES (true);

-- The last value seen of each cumulative byte counter, to count deltas.
CREATE TABLE platform_meter_counters (
    source text NOT NULL CHECK (source IN ('http', 'database')),
    key    text NOT NULL,
    last   bigint NOT NULL,
    PRIMARY KEY (source, key)
);

-- One invoice per workspace and month; lines as [{kind, meter?, plan?, description, quantity,
-- unit_price, amount_idr}]. No foreign key: an invoice outlives its workspace. `number` is
-- OXA-<month>-<n>, n counted per month by the (single, locked) monthly run.
CREATE TABLE platform_invoices (
    id             uuid PRIMARY KEY,
    workspace_id   uuid NOT NULL,
    workspace_name text NOT NULL,
    number         text NOT NULL UNIQUE,
    month          text NOT NULL CHECK (month ~ '^[0-9]{4}-(0[1-9]|1[0-2])$'),
    status         text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'paid', 'void')),
    total_idr      bigint NOT NULL CHECK (total_idr >= 0),
    lines          jsonb NOT NULL CHECK (jsonb_typeof(lines) = 'array'),
    issued_at      timestamptz NOT NULL DEFAULT now(),
    paid_at        timestamptz,
    voided_at      timestamptz,
    void_reason    text,
    UNIQUE (workspace_id, month)
);
