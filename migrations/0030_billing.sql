-- Iteration 6: Ledger and Billing (billing.md). Configuration lives here:
-- payment connections (credentials sealed), products and their price
-- versions, ledger definitions, each project's billing settings, and the
-- platform's own metering of processed volume. Payments, subscriptions,
-- entitlements, receipts and ledger entries live in each workspace's
-- Workspace DB (schemas `billing` and `ledger`).
--
-- Numbered 0030: 0016–0029 are left to iteration 5, which is built in
-- parallel. Only new tables, so an older binary keeps working beside it.

-- One row per project, created on first use.
CREATE TABLE billing_settings (
    project_id               uuid PRIMARY KEY REFERENCES projects (id) ON DELETE CASCADE,
    workspace_id             uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    currency                 text NOT NULL DEFAULT 'IDR' CHECK (currency ~ '^[A-Z]{3}$'),
    -- Payment references are `<prefix>-<number>`; unique in the workspace.
    reference_prefix         text NOT NULL CHECK (reference_prefix ~ '^[A-Z]{2,6}$'),
    legal_name               text CHECK (legal_name IS NULL OR char_length(legal_name) <= 120),
    legal_address            text CHECK (legal_address IS NULL OR char_length(legal_address) <= 300),
    receipt_footer           text CHECK (receipt_footer IS NULL OR char_length(receipt_footer) <= 300),
    allow_test_in_production boolean NOT NULL DEFAULT false,
    -- Set with the project's first payment: currency and prefix are final.
    locked                   boolean NOT NULL DEFAULT false,
    created_at               timestamptz NOT NULL DEFAULT now(),
    updated_at               timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT billing_settings_prefix_key UNIQUE (workspace_id, reference_prefix)
);

-- A workspace's default connections (`project_id` NULL) and the projects'
-- own. Credentials are one sealed JSON object (AAD = connection id); the
-- bank account of a manual connection is plain, it is shown to payers.
CREATE TABLE billing_connections (
    id                  uuid PRIMARY KEY,
    workspace_id        uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    project_id          uuid REFERENCES projects (id) ON DELETE CASCADE,
    provider            text NOT NULL CHECK (provider IN ('manual', 'midtrans', 'xendit', 'stripe')),
    mode                text NOT NULL CHECK (mode IN ('test', 'live')),
    methods             text[] NOT NULL
                        CHECK (methods <@ ARRAY['qris', 'virtual_account', 'ewallet', 'card', 'manual_transfer']),
    enabled             boolean NOT NULL DEFAULT true,
    -- `connected`, or `error`: the provider refused the credentials last time.
    status              text NOT NULL DEFAULT 'connected' CHECK (status IN ('connected', 'error')),
    status_message      text CHECK (status_message IS NULL OR char_length(status_message) <= 300),
    bank_name           text CHECK (bank_name IS NULL OR char_length(bank_name) <= 60),
    bank_account_number text CHECK (bank_account_number IS NULL OR char_length(bank_account_number) <= 40),
    bank_account_holder text CHECK (bank_account_holder IS NULL OR char_length(bank_account_holder) <= 100),
    credentials_key_id  text,
    credentials_sealed  bytea,
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT billing_connections_credentials CHECK ((credentials_key_id IS NULL) = (credentials_sealed IS NULL))
);
CREATE UNIQUE INDEX billing_connections_workspace_key ON billing_connections (workspace_id, provider, mode)
    WHERE project_id IS NULL;
CREATE UNIQUE INDEX billing_connections_project_key ON billing_connections (project_id, provider, mode)
    WHERE project_id IS NOT NULL;
CREATE INDEX billing_connections_workspace_idx ON billing_connections (workspace_id);

-- Ledger definitions (LG-01). `name` is unique in the workspace; `unit`,
-- `scale` and `scope` never change.
CREATE TABLE ledgers (
    id                   uuid PRIMARY KEY,
    workspace_id         uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    name                 text NOT NULL CHECK (name ~ '^[a-z][a-z0-9_]{0,29}$'),
    unit                 text NOT NULL CHECK (char_length(unit) BETWEEN 1 AND 12),
    scale                integer NOT NULL DEFAULT 0 CHECK (scale BETWEEN 0 AND 6),
    scope                text NOT NULL DEFAULT 'workspace' CHECK (scope IN ('workspace', 'project')),
    project_id           uuid REFERENCES projects (id) ON DELETE CASCADE,
    allow_negative       boolean NOT NULL DEFAULT false,
    min_balance          bigint NOT NULL DEFAULT 0 CHECK (min_balance <= 0),
    credit_by            text NOT NULL DEFAULT 'admins' CHECK (credit_by IN ('admins', 'projects')),
    integrity_status     text NOT NULL DEFAULT 'unchecked' CHECK (integrity_status IN ('ok', 'failed', 'unchecked')),
    integrity_checked_at timestamptz,
    created_at           timestamptz NOT NULL DEFAULT now(),
    updated_at           timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT ledgers_name_key UNIQUE (workspace_id, name),
    CONSTRAINT ledgers_scope_project CHECK ((scope = 'project') = (project_id IS NOT NULL)),
    CONSTRAINT ledgers_floor CHECK (allow_negative OR min_balance = 0)
);

-- Products (BL-03). The columns that make the price (`amount`, `interval`,
-- `credit`, `rate_micros`, `min_amount`, `max_amount`) are the current price
-- version; every version is kept in `product_prices`.
CREATE TABLE products (
    id            uuid PRIMARY KEY,
    workspace_id  uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    project_id    uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    key           text NOT NULL CHECK (key ~ '^[a-z][a-z0-9_]{0,39}$'),
    name          text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 80),
    description   text CHECK (description IS NULL OR char_length(description) <= 300),
    kind          text NOT NULL CHECK (kind IN ('one_time', 'subscription', 'top_up')),
    active        boolean NOT NULL DEFAULT true,
    -- Deleted while it had payments: hidden from lists, kept for history.
    archived_at   timestamptz,
    entitlement   text CHECK (entitlement IS NULL OR entitlement ~ '^[a-z][a-z0-9_]{0,39}$'),
    access_days   integer CHECK (access_days IS NULL OR access_days >= 1),
    grace_days    integer NOT NULL DEFAULT 0 CHECK (grace_days BETWEEN 0 AND 7),
    ledger        text,
    price_version integer NOT NULL DEFAULT 1 CHECK (price_version >= 1),
    amount        bigint CHECK (amount IS NULL OR amount BETWEEN 1 AND 999999999999),
    interval      text CHECK (interval IS NULL OR interval IN ('month', 'year')),
    credit        bigint CHECK (credit IS NULL OR credit >= 1),
    -- Ledger units per currency unit paid, in millionths (a range top-up).
    rate_micros   bigint CHECK (rate_micros IS NULL OR rate_micros >= 1),
    min_amount    bigint CHECK (min_amount IS NULL OR min_amount BETWEEN 1 AND 999999999999),
    max_amount    bigint CHECK (max_amount IS NULL OR max_amount BETWEEN 1 AND 999999999999),
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT products_kind_fields CHECK (
        (kind = 'one_time' AND amount IS NOT NULL AND interval IS NULL AND ledger IS NULL)
        OR (kind = 'subscription' AND amount IS NOT NULL AND interval IS NOT NULL AND ledger IS NULL
            AND entitlement IS NOT NULL)
        OR (kind = 'top_up' AND ledger IS NOT NULL AND interval IS NULL
            AND ((amount IS NOT NULL AND credit IS NOT NULL AND rate_micros IS NULL
                  AND min_amount IS NULL AND max_amount IS NULL)
                 OR (amount IS NULL AND credit IS NULL AND rate_micros IS NOT NULL
                     AND min_amount IS NOT NULL AND max_amount IS NOT NULL AND min_amount <= max_amount)))
    )
);
-- A key names one live product; an archived one frees its key.
CREATE UNIQUE INDEX products_project_key ON products (project_id, key) WHERE archived_at IS NULL;
CREATE INDEX products_project_idx ON products (project_id, id);

CREATE TABLE product_prices (
    product_id  uuid NOT NULL REFERENCES products (id) ON DELETE CASCADE,
    version     integer NOT NULL,
    amount      bigint,
    interval    text,
    credit      bigint,
    rate_micros bigint,
    min_amount  bigint,
    max_amount  bigint,
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (product_id, version)
);

-- What the timers need to know without waking a Workspace DB (billing.md
-- "Sizing"): reconciliation visits a workspace while `open_until` is ahead,
-- the subscription timer while `subscriptions_until` is.
CREATE TABLE billing_workspaces (
    workspace_id        uuid PRIMARY KEY REFERENCES workspaces (id) ON DELETE CASCADE,
    open_until          timestamptz,
    subscriptions_until timestamptz,
    entries_at          timestamptz,
    reconciled_at       timestamptz,
    metered_at          timestamptz,
    integrity_at        timestamptz
);
CREATE INDEX billing_workspaces_open_idx ON billing_workspaces (open_until) WHERE open_until IS NOT NULL;

-- Decision 14: processed volume per workspace, copied from the Workspace
-- DBs' daily rollups (idempotent: a day's row is replaced). Billing it
-- arrives with platform billing in iteration 8.
CREATE TABLE billing_volume_daily (
    workspace_id   uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    project_id     uuid NOT NULL,
    environment_id uuid NOT NULL,
    day            date NOT NULL,
    mode           text NOT NULL CHECK (mode IN ('test', 'live')),
    currency       text NOT NULL,
    paid_amount    bigint NOT NULL DEFAULT 0,
    paid_count     bigint NOT NULL DEFAULT 0,
    refunded_amount bigint NOT NULL DEFAULT 0,
    updated_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id, environment_id, day, currency, mode)
);
CREATE INDEX billing_volume_daily_day_idx ON billing_volume_daily (day);

-- A payment's webhook deliveries are found by its reference, the subject
-- of its events (payment detail in the dashboard).
CREATE INDEX webhook_events_subject_idx ON webhook_events (project_id, subject) WHERE subject IS NOT NULL;
