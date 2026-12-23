//! The `ledger` and `billing` schemas of a Workspace DB (billing.md "Where
//! things are stored"), as system migrations the node agent applies as
//! superuser in one transaction each ([`crate::db::migrations`]). They are
//! queued after the `auth` migrations (the `platform` role and `auth.users`
//! must exist) and only for workspaces with end-user sign-in enabled.
//!
//! Same conventions as [`crate::enduser::schema`]: every script can run
//! again, and role names are written quoted (`"platform"`).
//!
//! Zero downtime: a later change is a new migration that only adds
//! (expand), and a column or table leaves one release after the code stopped
//! using it (contract). The control plane never assumes a migration newer
//! than [`LATEST`] is there.

pub const LEDGER_SQL: &str = r#"
CREATE SCHEMA IF NOT EXISTS ledger AUTHORIZATION oxarium_system;
ALTER SCHEMA ledger OWNER TO oxarium_system;
REVOKE ALL ON SCHEMA ledger FROM PUBLIC;

SET LOCAL ROLE oxarium_system;

-- A copy of the control plane's definition, for the views (which ledgers a
-- project reads) and as the anchor of the foreign keys: a ledger with
-- entries cannot be deleted, and nothing is written to a deleted ledger.
CREATE TABLE IF NOT EXISTS ledger.definitions (
    name       text PRIMARY KEY CHECK (name ~ '^[a-z][a-z0-9_]{0,29}$'),
    scope      text NOT NULL CHECK (scope IN ('workspace', 'project')),
    project_id uuid,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT definitions_scope_project CHECK ((scope = 'project') = (project_id IS NOT NULL))
);

-- One balance per (ledger, user), created by the first entry. No index on
-- the balance: every entry would have to maintain it.
CREATE TABLE IF NOT EXISTS ledger.accounts (
    ledger     text NOT NULL REFERENCES ledger.definitions (name),
    user_id    uuid NOT NULL,
    balance    bigint NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (ledger, user_id)
) WITH (fillfactor = 80);
CREATE INDEX IF NOT EXISTS accounts_user_idx ON ledger.accounts (user_id);

-- Append-only (LG-03). `idempotency_key` carries the caller's namespace
-- (`p:<project>:`, `adm:`, `pay:`, `ref:`), so one caller cannot occupy
-- another's key; `request_hash` tells a replay from a reuse.
CREATE TABLE IF NOT EXISTS ledger.entries (
    id              uuid PRIMARY KEY,
    ledger          text NOT NULL REFERENCES ledger.definitions (name),
    user_id         uuid NOT NULL,
    direction       text NOT NULL CHECK (direction IN ('credit', 'debit')),
    amount          bigint NOT NULL CHECK (amount > 0),
    balance_after   bigint NOT NULL,
    idempotency_key text NOT NULL CHECK (char_length(idempotency_key) BETWEEN 1 AND 160),
    request_hash    bytea NOT NULL,
    reason          text NOT NULL CHECK (char_length(reason) <= 200),
    reference       text CHECK (reference IS NULL OR char_length(reference) <= 100),
    payment_id      uuid,
    project_id      uuid,
    actor           text NOT NULL CHECK (char_length(actor) <= 200),
    -- Written past the floor on purpose (a refunded top-up).
    forced          boolean NOT NULL DEFAULT false,
    created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS entries_idempotency_key ON ledger.entries (idempotency_key);
-- Ids are UUIDv7: `id DESC` is newest first.
CREATE INDEX IF NOT EXISTS entries_ledger_idx ON ledger.entries (ledger, id DESC);
CREATE INDEX IF NOT EXISTS entries_ledger_user_idx ON ledger.entries (ledger, user_id, id DESC);

CREATE OR REPLACE FUNCTION ledger.refuse_change() RETURNS trigger
LANGUAGE plpgsql AS $fn$
BEGIN
    RAISE EXCEPTION 'ledger entries are append-only: a correction is a new entry'
        USING ERRCODE = 'restrict_violation';
END
$fn$;
DROP TRIGGER IF EXISTS entries_append_only ON ledger.entries;
CREATE TRIGGER entries_append_only BEFORE UPDATE OR DELETE ON ledger.entries
    FOR EACH ROW EXECUTE FUNCTION ledger.refuse_change();
DROP TRIGGER IF EXISTS entries_no_truncate ON ledger.entries;
CREATE TRIGGER entries_no_truncate BEFORE TRUNCATE ON ledger.entries
    FOR EACH STATEMENT EXECUTE FUNCTION ledger.refuse_change();

ALTER TABLE ledger.definitions ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.entries ENABLE ROW LEVEL SECURITY;
DO $$
DECLARE
    t record;
BEGIN
    FOR t IN SELECT schemaname, tablename FROM pg_tables WHERE schemaname = 'ledger' LOOP
        EXECUTE format('DROP POLICY IF EXISTS oxarium_system_all ON %I.%I', t.schemaname, t.tablename);
        EXECUTE format('CREATE POLICY oxarium_system_all ON %I.%I TO oxarium_system USING (true) WITH CHECK (true)',
                       t.schemaname, t.tablename);
    END LOOP;
END
$$;

-- What a project's role reads: the workspace's ledgers and its own.
CREATE OR REPLACE VIEW ledger.balances_view AS
    SELECT a.user_id, a.ledger, a.balance, a.updated_at
      FROM ledger.accounts a JOIN ledger.definitions d ON d.name = a.ledger
     WHERE d.scope = 'workspace'
        OR d.project_id = (SELECT pr.project_id FROM auth.project_roles pr WHERE pr.role = current_user::text);

CREATE OR REPLACE VIEW ledger.entries_view AS
    SELECT e.id, e.ledger, e.user_id, e.direction, e.amount, e.balance_after, e.reason, e.reference, e.payment_id,
           e.project_id, e.created_at
      FROM ledger.entries e JOIN ledger.definitions d ON d.name = e.ledger
     WHERE d.scope = 'workspace'
        OR d.project_id = (SELECT pr.project_id FROM auth.project_roles pr WHERE pr.role = current_user::text);

REVOKE ALL ON ALL TABLES IN SCHEMA ledger FROM PUBLIC;
DO $$
DECLARE
    r record;
BEGIN
    FOR r IN SELECT rolname FROM pg_roles WHERE rolname ~ '^project_[a-z0-9]{1,54}$' LOOP
        EXECUTE format('GRANT USAGE ON SCHEMA ledger TO %I', r.rolname);
        EXECUTE format('GRANT SELECT ON ledger.balances_view, ledger.entries_view TO %I', r.rolname);
    END LOOP;
END
$$;

RESET ROLE;
"#;

pub const BILLING_SQL: &str = r#"
CREATE SCHEMA IF NOT EXISTS billing AUTHORIZATION oxarium_system;
ALTER SCHEMA billing OWNER TO oxarium_system;
REVOKE ALL ON SCHEMA billing FROM PUBLIC;

SET LOCAL ROLE oxarium_system;

-- Numbers that count up without gaps, in the transaction that uses them:
-- `reference` (payment references), `receipt:<year>`, `credit_note:<year>`.
CREATE TABLE IF NOT EXISTS billing.counters (
    project_id uuid NOT NULL,
    name       text NOT NULL,
    value      bigint NOT NULL,
    PRIMARY KEY (project_id, name)
);

CREATE TABLE IF NOT EXISTS billing.payments (
    id              uuid PRIMARY KEY,
    project_id      uuid NOT NULL,
    environment_id  uuid NOT NULL,
    reference       text NOT NULL,
    status          text NOT NULL DEFAULT 'pending' CHECK (status IN (
                        'pending', 'awaiting_review', 'paid', 'failed', 'expired', 'refunded', 'partially_refunded')),
    mode            text NOT NULL CHECK (mode IN ('test', 'live')),
    amount          bigint NOT NULL CHECK (amount BETWEEN 1 AND 999999999999),
    unique_code     integer CHECK (unique_code BETWEEN 1 AND 999),
    refunded_amount bigint NOT NULL DEFAULT 0 CHECK (refunded_amount >= 0),
    currency        text NOT NULL CHECK (currency ~ '^[A-Z]{3}$'),
    method          text CHECK (method IN ('qris', 'virtual_account', 'ewallet', 'card', 'manual_transfer')),
    provider        text CHECK (provider IN ('manual', 'midtrans', 'xendit', 'stripe')),
    connection_id   uuid,
    provider_ref    text,
    -- The provider's second id, where refunds name it instead of ours
    -- (Xendit `py-…`, Stripe `pi_…`).
    provider_payment_ref text,
    -- What the payer needs (QR string, account number, redirect), never a credential.
    instructions    jsonb,
    product_id      uuid NOT NULL,
    product_key     text NOT NULL,
    product_name    text NOT NULL,
    kind            text NOT NULL CHECK (kind IN ('one_time', 'subscription', 'top_up')),
    price_version   integer NOT NULL,
    -- What paying grants, as the price version said when the payment was
    -- created: entitlement, access_days, interval, grace_days, ledger, credit.
    grants          jsonb NOT NULL DEFAULT '{}'::jsonb,
    user_id         uuid,
    customer_email  text CHECK (customer_email IS NULL OR char_length(customer_email) <= 254),
    customer_name   text CHECK (customer_name IS NULL OR char_length(customer_name) <= 200),
    metadata        jsonb NOT NULL DEFAULT '{}'::jsonb,
    success_url     text,
    cancel_url      text,
    -- Uploaded proofs of a manual transfer: [{ key, content_type, size, at }].
    proofs          jsonb NOT NULL DEFAULT '[]'::jsonb,
    receipt_number  text,
    -- { decision, note, by, at }
    review          jsonb,
    idempotency_key text CHECK (idempotency_key IS NULL OR char_length(idempotency_key) BETWEEN 8 AND 100),
    request_hash    bytea,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    expires_at      timestamptz NOT NULL,
    paid_at         timestamptz,
    -- When reconciliation last asked the provider.
    checked_at      timestamptz
);
CREATE UNIQUE INDEX IF NOT EXISTS payments_reference_key ON billing.payments (reference);
CREATE UNIQUE INDEX IF NOT EXISTS payments_idempotency_key ON billing.payments (project_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS payments_receipt_key ON billing.payments (receipt_number)
    WHERE receipt_number IS NOT NULL;
CREATE INDEX IF NOT EXISTS payments_project_idx ON billing.payments (project_id, id DESC);
CREATE INDEX IF NOT EXISTS payments_user_idx ON billing.payments (project_id, user_id, id DESC)
    WHERE user_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS payments_status_idx ON billing.payments (project_id, status, id DESC);
CREATE INDEX IF NOT EXISTS payments_open_idx ON billing.payments (expires_at)
    WHERE status IN ('pending', 'awaiting_review');
CREATE INDEX IF NOT EXISTS payments_provider_ref_idx ON billing.payments (connection_id, provider_ref)
    WHERE provider_ref IS NOT NULL;
CREATE INDEX IF NOT EXISTS payments_provider_payment_ref_idx
    ON billing.payments (connection_id, provider_payment_ref) WHERE provider_payment_ref IS NOT NULL;
CREATE INDEX IF NOT EXISTS payments_email_idx ON billing.payments (project_id, customer_email text_pattern_ops)
    WHERE customer_email IS NOT NULL;
CREATE INDEX IF NOT EXISTS payments_reference_search_idx ON billing.payments (project_id, reference text_pattern_ops);
-- The amount a payer sends by manual transfer (amount + unique code) names
-- one open payment of the connection.
CREATE UNIQUE INDEX IF NOT EXISTS payments_unique_code_key ON billing.payments (connection_id, amount, unique_code)
    WHERE unique_code IS NOT NULL AND status IN ('pending', 'awaiting_review');

-- The payment's timeline: what the provider said and what our lookup answered.
CREATE TABLE IF NOT EXISTS billing.payment_events (
    id         uuid PRIMARY KEY,
    payment_id uuid NOT NULL REFERENCES billing.payments (id) ON DELETE CASCADE,
    at         timestamptz NOT NULL DEFAULT now(),
    source     text NOT NULL CHECK (source IN ('checkout', 'notification', 'reconciliation', 'review', 'admin')),
    status     text NOT NULL,
    detail     text CHECK (detail IS NULL OR char_length(detail) <= 300)
);
CREATE INDEX IF NOT EXISTS payment_events_payment_idx ON billing.payment_events (payment_id, id);

-- Provider notifications, stored once (the provider's event id, or
-- payment + status where the provider has none).
CREATE TABLE IF NOT EXISTS billing.provider_events (
    connection_id uuid NOT NULL,
    event_key     text NOT NULL CHECK (char_length(event_key) <= 300),
    payment_id    uuid,
    received_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (connection_id, event_key)
);
CREATE INDEX IF NOT EXISTS provider_events_received_idx ON billing.provider_events (received_at);

CREATE TABLE IF NOT EXISTS billing.refunds (
    id           uuid PRIMARY KEY,
    payment_id   uuid NOT NULL REFERENCES billing.payments (id) ON DELETE CASCADE,
    amount       bigint NOT NULL CHECK (amount > 0),
    reason       text CHECK (reason IS NULL OR char_length(reason) <= 200),
    source       text NOT NULL CHECK (source IN ('provider', 'admin')),
    -- `Idempotency-Key` of an admin's request (unique per payment).
    request_key  text,
    credit_note  text,
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS refunds_payment_idx ON billing.refunds (payment_id, id);
CREATE UNIQUE INDEX IF NOT EXISTS refunds_request_key ON billing.refunds (payment_id, request_key)
    WHERE request_key IS NOT NULL;

-- "Paid until" (BL-08): one per (environment, user, product).
CREATE TABLE IF NOT EXISTS billing.subscriptions (
    id                 uuid PRIMARY KEY,
    project_id         uuid NOT NULL,
    environment_id     uuid NOT NULL,
    user_id            uuid NOT NULL,
    product_id         uuid NOT NULL,
    status             text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'ending', 'expired', 'canceled')),
    interval           text NOT NULL CHECK (interval IN ('month', 'year')),
    grace_days         integer NOT NULL DEFAULT 0,
    entitlement        text NOT NULL,
    started_at         timestamptz NOT NULL DEFAULT now(),
    current_period_end timestamptz NOT NULL,
    -- 0: none, 1: the 7-day reminder went out, 2: the 1-day one too.
    reminders          integer NOT NULL DEFAULT 0,
    reminder_sent_at   timestamptz,
    canceled_at        timestamptz,
    renewals           integer NOT NULL DEFAULT 0,
    last_payment_id    uuid,
    updated_at         timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS subscriptions_user_product_key
    ON billing.subscriptions (environment_id, user_id, product_id);
CREATE INDEX IF NOT EXISTS subscriptions_project_idx ON billing.subscriptions (project_id, id DESC);
CREATE INDEX IF NOT EXISTS subscriptions_user_idx ON billing.subscriptions (project_id, user_id);
CREATE INDEX IF NOT EXISTS subscriptions_due_idx ON billing.subscriptions (current_period_end)
    WHERE status IN ('active', 'ending', 'canceled');

-- Grants (BL-09). A payment or a subscription owns one row per
-- entitlement (`source_id`); manual grants are rows of their own. The
-- longest grant that is not revoked wins.
CREATE TABLE IF NOT EXISTS billing.entitlements (
    id             uuid PRIMARY KEY,
    project_id     uuid NOT NULL,
    environment_id uuid NOT NULL,
    user_id        uuid NOT NULL,
    entitlement    text NOT NULL CHECK (entitlement ~ '^[a-z][a-z0-9_]{0,39}$'),
    source         text NOT NULL CHECK (source IN ('payment', 'subscription', 'manual')),
    source_id      uuid,
    -- NULL: no end.
    expires_at     timestamptz,
    revoked_at     timestamptz,
    reason         text CHECK (reason IS NULL OR char_length(reason) <= 200),
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS entitlements_source_key ON billing.entitlements (source, source_id, entitlement)
    WHERE source_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS entitlements_user_idx ON billing.entitlements (environment_id, user_id, entitlement);

-- Receipts and credit notes (BL-10); the number is unique and gapless per
-- project and year. The page link carries a token derived from the id.
CREATE TABLE IF NOT EXISTS billing.receipts (
    id         uuid PRIMARY KEY,
    payment_id uuid NOT NULL REFERENCES billing.payments (id) ON DELETE CASCADE,
    project_id uuid NOT NULL,
    kind       text NOT NULL CHECK (kind IN ('receipt', 'credit_note')),
    number     text NOT NULL,
    amount     bigint NOT NULL,
    -- A credit note names the receipt it corrects.
    receipt_id uuid,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS receipts_number_key ON billing.receipts (project_id, number);
CREATE INDEX IF NOT EXISTS receipts_payment_idx ON billing.receipts (payment_id, id);

-- Paid and refunded amounts per environment and day (UTC), kept in the
-- transaction of the payment: summaries (BL-11) and the platform's metering.
CREATE TABLE IF NOT EXISTS billing.revenue_daily (
    environment_id  uuid NOT NULL,
    day             date NOT NULL,
    currency        text NOT NULL,
    project_id      uuid NOT NULL,
    mode            text NOT NULL,
    paid_amount     bigint NOT NULL DEFAULT 0,
    paid_count      bigint NOT NULL DEFAULT 0,
    refunded_amount bigint NOT NULL DEFAULT 0,
    failed_count    bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (environment_id, day, currency, mode)
);
CREATE INDEX IF NOT EXISTS revenue_daily_day_idx ON billing.revenue_daily (day);

-- Events for the projects' webhooks (`payment.*`, `subscription.*`,
-- `ledger.*`), written in the transaction of the change; the webhook outbox
-- of auth.md moves them to the control plane. Columns of
-- `auth_private.outbox` plus the environment.
CREATE TABLE IF NOT EXISTS billing.outbox (
    id             uuid PRIMARY KEY,
    type           text NOT NULL,
    project_id     uuid,
    environment_id uuid,
    user_id        uuid,
    payload        jsonb NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS outbox_created_idx ON billing.outbox (created_at);

-- Emails to send (receipts, credit notes, renewal reminders), rendered in
-- the transaction of the change and sent by the instance's mailer.
CREATE TABLE IF NOT EXISTS billing.mail_queue (
    id         uuid PRIMARY KEY,
    project_id uuid NOT NULL,
    kind       text NOT NULL CHECK (kind IN ('receipt', 'credit_note', 'renewal_reminder')),
    recipient  text NOT NULL,
    subject    text NOT NULL,
    body_text  text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    sent_at    timestamptz
);
CREATE INDEX IF NOT EXISTS mail_queue_pending_idx ON billing.mail_queue (created_at) WHERE sent_at IS NULL;

DO $$
DECLARE
    t record;
BEGIN
    FOR t IN SELECT schemaname, tablename FROM pg_tables WHERE schemaname = 'billing' LOOP
        EXECUTE format('ALTER TABLE %I.%I ENABLE ROW LEVEL SECURITY', t.schemaname, t.tablename);
        EXECUTE format('DROP POLICY IF EXISTS oxarium_system_all ON %I.%I', t.schemaname, t.tablename);
        EXECUTE format('CREATE POLICY oxarium_system_all ON %I.%I TO oxarium_system USING (true) WITH CHECK (true)',
                       t.schemaname, t.tablename);
    END LOOP;
END
$$;

-- Rows of the reading project only.
CREATE OR REPLACE VIEW billing.payments_view AS
    SELECT p.id, p.environment_id, p.reference, p.status, p.mode, p.amount, p.refunded_amount, p.currency, p.method,
           p.provider, p.product_id, p.product_key, p.kind, p.user_id, p.metadata, p.created_at, p.paid_at
      FROM billing.payments p
     WHERE p.project_id = (SELECT pr.project_id FROM auth.project_roles pr WHERE pr.role = current_user::text);

CREATE OR REPLACE VIEW billing.subscriptions_view AS
    SELECT s.id, s.environment_id, s.user_id, s.product_id, s.status, s.interval, s.started_at,
           s.current_period_end, s.canceled_at
      FROM billing.subscriptions s
     WHERE s.project_id = (SELECT pr.project_id FROM auth.project_roles pr WHERE pr.role = current_user::text);

CREATE OR REPLACE VIEW billing.entitlements_view AS
    SELECT e.user_id, e.entitlement,
           CASE WHEN bool_or(e.expires_at IS NULL) THEN NULL ELSE max(e.expires_at) END AS expires_at
      FROM billing.entitlements e
     WHERE e.project_id = (SELECT pr.project_id FROM auth.project_roles pr WHERE pr.role = current_user::text)
       AND e.revoked_at IS NULL AND (e.expires_at IS NULL OR e.expires_at > now())
     GROUP BY e.user_id, e.entitlement;

REVOKE ALL ON ALL TABLES IN SCHEMA billing FROM PUBLIC;
DO $$
DECLARE
    r record;
BEGIN
    FOR r IN SELECT rolname FROM pg_roles WHERE rolname ~ '^project_[a-z0-9]{1,54}$' LOOP
        EXECUTE format('GRANT USAGE ON SCHEMA billing TO %I', r.rolname);
        EXECUTE format(
            'GRANT SELECT ON billing.payments_view, billing.subscriptions_view, billing.entitlements_view TO %I',
            r.rolname);
    END LOOP;
END
$$;

RESET ROLE;
"#;

/// The previews' balances (billing.md "previews have balances of their own"):
/// one balance per (project, ledger, user) that all the project's previews
/// share, and their entries. A user's rows go with the user, a ledger's with
/// the ledger, and those of a project when its last preview goes; otherwise
/// entries are never changed. The ledger views of a preview login read these
/// tables, production's login the real ones.
pub const PREVIEW_LEDGERS_SQL: &str = r#"
SET LOCAL ROLE oxarium_system;

CREATE TABLE IF NOT EXISTS ledger.preview_accounts (
    project_id uuid NOT NULL,
    ledger     text NOT NULL REFERENCES ledger.definitions (name) ON DELETE CASCADE,
    user_id    uuid NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
    balance    bigint NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, ledger, user_id)
) WITH (fillfactor = 80);
CREATE INDEX IF NOT EXISTS preview_accounts_user_idx ON ledger.preview_accounts (user_id);
CREATE INDEX IF NOT EXISTS preview_accounts_ledger_idx ON ledger.preview_accounts (ledger);

CREATE TABLE IF NOT EXISTS ledger.preview_entries (
    id              uuid PRIMARY KEY,
    project_id      uuid NOT NULL,
    ledger          text NOT NULL REFERENCES ledger.definitions (name) ON DELETE CASCADE,
    user_id         uuid NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
    direction       text NOT NULL CHECK (direction IN ('credit', 'debit')),
    amount          bigint NOT NULL CHECK (amount > 0),
    balance_after   bigint NOT NULL,
    idempotency_key text NOT NULL CHECK (char_length(idempotency_key) BETWEEN 1 AND 160),
    request_hash    bytea NOT NULL,
    reason          text NOT NULL CHECK (char_length(reason) <= 200),
    reference       text CHECK (reference IS NULL OR char_length(reference) <= 100),
    payment_id      uuid,
    actor           text NOT NULL CHECK (char_length(actor) <= 200),
    forced          boolean NOT NULL DEFAULT false,
    created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS preview_entries_idempotency_key ON ledger.preview_entries (idempotency_key);
CREATE INDEX IF NOT EXISTS preview_entries_ledger_idx ON ledger.preview_entries (project_id, ledger, id DESC);
CREATE INDEX IF NOT EXISTS preview_entries_ledger_user_idx
    ON ledger.preview_entries (project_id, ledger, user_id, id DESC);
CREATE INDEX IF NOT EXISTS preview_entries_user_idx ON ledger.preview_entries (user_id);
CREATE INDEX IF NOT EXISTS preview_entries_def_idx ON ledger.preview_entries (ledger);
-- Never changed; deleted only with their user, ledger or the project's last preview.
DROP TRIGGER IF EXISTS preview_entries_append_only ON ledger.preview_entries;
CREATE TRIGGER preview_entries_append_only BEFORE UPDATE ON ledger.preview_entries
    FOR EACH ROW EXECUTE FUNCTION ledger.refuse_change();

ALTER TABLE ledger.preview_accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.preview_entries ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS oxarium_system_all ON ledger.preview_accounts;
CREATE POLICY oxarium_system_all ON ledger.preview_accounts TO oxarium_system USING (true) WITH CHECK (true);
DROP POLICY IF EXISTS oxarium_system_all ON ledger.preview_entries;
CREATE POLICY oxarium_system_all ON ledger.preview_entries TO oxarium_system USING (true) WITH CHECK (true);
REVOKE ALL ON ledger.preview_accounts, ledger.preview_entries FROM PUBLIC;

-- Same columns in the same order as before. Production's login reads the
-- real balances, a preview's login those of its project's previews only.
CREATE OR REPLACE VIEW ledger.balances_view WITH (security_barrier = true) AS
    SELECT v.user_id, v.ledger, v.balance, v.updated_at FROM (
        SELECT coalesce(c.subject, c.user_id) AS user_id, a.ledger, a.balance, a.updated_at
          FROM auth.project_roles pr
          JOIN auth.consents c ON c.project_id = pr.project_id
          JOIN ledger.accounts a ON a.user_id = c.user_id
          JOIN ledger.definitions d ON d.name = a.ledger
         WHERE pr.role = current_user::text AND NOT pr.preview
           AND (d.scope = 'workspace' OR d.project_id = c.project_id)
        UNION ALL
        SELECT coalesce(c.subject, c.user_id), a.ledger, a.balance, a.updated_at
          FROM auth.project_roles pr
          JOIN auth.consents c ON c.project_id = pr.project_id
          JOIN ledger.preview_accounts a ON a.project_id = pr.project_id AND a.user_id = c.user_id
         WHERE pr.role = current_user::text AND pr.preview
    ) v;

CREATE OR REPLACE VIEW ledger.entries_view WITH (security_barrier = true) AS
    SELECT v.id, v.ledger, v.user_id, v.direction, v.amount, v.balance_after, v.reason, v.reference, v.payment_id,
           v.project_id, v.created_at FROM (
        SELECT e.id, e.ledger, coalesce(c.subject, c.user_id) AS user_id, e.direction, e.amount, e.balance_after,
               CASE WHEN e.project_id = c.project_id THEN e.reason END AS reason,
               CASE WHEN e.project_id = c.project_id THEN e.reference END AS reference,
               CASE WHEN e.project_id = c.project_id THEN e.payment_id END AS payment_id,
               CASE WHEN e.project_id = c.project_id THEN e.project_id END AS project_id,
               e.created_at
          FROM auth.project_roles pr
          JOIN auth.consents c ON c.project_id = pr.project_id
          JOIN ledger.entries e ON e.user_id = c.user_id
          JOIN ledger.definitions d ON d.name = e.ledger
         WHERE pr.role = current_user::text AND NOT pr.preview
           AND (d.scope = 'workspace' OR d.project_id = c.project_id)
        UNION ALL
        SELECT e.id, e.ledger, coalesce(c.subject, c.user_id), e.direction, e.amount, e.balance_after,
               e.reason, e.reference, e.payment_id, e.project_id, e.created_at
          FROM auth.project_roles pr
          JOIN auth.consents c ON c.project_id = pr.project_id
          JOIN ledger.preview_entries e ON e.project_id = pr.project_id AND e.user_id = c.user_id
         WHERE pr.role = current_user::text AND pr.preview
    ) v;

RESET ROLE;
"#;

/// Ended accounts (docs/auth-parity.md "How ending is stored"): what stays
/// for the books is moved from the person's id to the ending's key of
/// `auth_private.ended_accounts`, and the project's views show the account's
/// id for it. Entries stay append-only but for that one change: `user_id`
/// alone, to a key of the ledger's own project, from an id that is no key.
/// Same columns in the same order as before.
pub const ENDED_ACCOUNTS_SQL: &str = r#"
SET LOCAL ROLE oxarium_system;

CREATE OR REPLACE FUNCTION ledger.entries_guard() RETURNS trigger
LANGUAGE plpgsql AS $fn$
BEGIN
    IF TG_OP = 'UPDATE'
       AND (to_jsonb(NEW) - 'user_id') = (to_jsonb(OLD) - 'user_id')
       AND NOT EXISTS (SELECT 1 FROM auth_private.ended_accounts o WHERE o.key = OLD.user_id)
       AND EXISTS (SELECT 1 FROM auth_private.ended_accounts ea
                     JOIN ledger.definitions d ON d.project_id = ea.project_id
                    WHERE ea.key = NEW.user_id AND d.name = OLD.ledger) THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'ledger entries are append-only: a correction is a new entry'
        USING ERRCODE = 'restrict_violation';
END
$fn$;
DROP TRIGGER IF EXISTS entries_append_only ON ledger.entries;
CREATE TRIGGER entries_append_only BEFORE UPDATE OR DELETE ON ledger.entries
    FOR EACH ROW EXECUTE FUNCTION ledger.entries_guard();

CREATE OR REPLACE VIEW billing.payments_view WITH (security_barrier = true) AS
    SELECT p.id, p.environment_id, p.reference, p.status, p.mode, p.amount, p.refunded_amount, p.currency, p.method,
           p.provider, p.product_id, p.product_key, p.kind, coalesce(c.subject, c.user_id, ea.account_id) AS user_id,
           p.metadata, p.created_at, p.paid_at
      FROM auth.project_roles pr
      JOIN billing.payments p ON p.project_id = pr.project_id
      LEFT JOIN auth.consents c ON c.user_id = p.user_id AND c.project_id = p.project_id
      LEFT JOIN auth_private.ended_accounts ea ON ea.key = p.user_id AND ea.project_id = p.project_id
     WHERE pr.role = current_user::text
       AND CASE WHEN pr.preview THEN p.environment_id <> pr.production_environment_id
                ELSE p.environment_id = pr.production_environment_id END;

CREATE OR REPLACE VIEW billing.subscriptions_view WITH (security_barrier = true) AS
    SELECT s.id, s.environment_id, coalesce(c.subject, c.user_id, ea.account_id) AS user_id, s.product_id, s.status,
           s.interval, s.started_at, s.current_period_end, s.canceled_at
      FROM auth.project_roles pr
      JOIN billing.subscriptions s ON s.project_id = pr.project_id
      LEFT JOIN auth.consents c ON c.user_id = s.user_id AND c.project_id = s.project_id
      LEFT JOIN auth_private.ended_accounts ea ON ea.key = s.user_id AND ea.project_id = s.project_id
     WHERE pr.role = current_user::text
       AND CASE WHEN pr.preview THEN s.environment_id <> pr.production_environment_id
                ELSE s.environment_id = pr.production_environment_id END;

-- A third branch: the entries of ended accounts, by the project's own
-- ledgers onto `entries_ledger_user_idx (ledger, user_id, id)`.
CREATE OR REPLACE VIEW ledger.entries_view WITH (security_barrier = true) AS
    SELECT v.id, v.ledger, v.user_id, v.direction, v.amount, v.balance_after, v.reason, v.reference, v.payment_id,
           v.project_id, v.created_at FROM (
        SELECT e.id, e.ledger, coalesce(c.subject, c.user_id) AS user_id, e.direction, e.amount, e.balance_after,
               CASE WHEN e.project_id = c.project_id THEN e.reason END AS reason,
               CASE WHEN e.project_id = c.project_id THEN e.reference END AS reference,
               CASE WHEN e.project_id = c.project_id THEN e.payment_id END AS payment_id,
               CASE WHEN e.project_id = c.project_id THEN e.project_id END AS project_id,
               e.created_at
          FROM auth.project_roles pr
          JOIN auth.consents c ON c.project_id = pr.project_id
          JOIN ledger.entries e ON e.user_id = c.user_id
          JOIN ledger.definitions d ON d.name = e.ledger
         WHERE pr.role = current_user::text AND NOT pr.preview
           AND (d.scope = 'workspace' OR d.project_id = c.project_id)
        UNION ALL
        SELECT e.id, e.ledger, ea.account_id, e.direction, e.amount, e.balance_after,
               CASE WHEN e.project_id = ea.project_id THEN e.reason END,
               CASE WHEN e.project_id = ea.project_id THEN e.reference END,
               CASE WHEN e.project_id = ea.project_id THEN e.payment_id END,
               CASE WHEN e.project_id = ea.project_id THEN e.project_id END,
               e.created_at
          FROM auth.project_roles pr
          JOIN auth_private.ended_accounts ea ON ea.project_id = pr.project_id
          JOIN ledger.definitions d ON d.project_id = pr.project_id
          JOIN ledger.entries e ON e.ledger = d.name AND e.user_id = ea.key
         WHERE pr.role = current_user::text AND NOT pr.preview
        UNION ALL
        SELECT e.id, e.ledger, coalesce(c.subject, c.user_id), e.direction, e.amount, e.balance_after,
               e.reason, e.reference, e.payment_id, e.project_id, e.created_at
          FROM auth.project_roles pr
          JOIN auth.consents c ON c.project_id = pr.project_id
          JOIN ledger.preview_entries e ON e.project_id = pr.project_id AND e.user_id = c.user_id
         WHERE pr.role = current_user::text AND pr.preview
    ) v;

RESET ROLE;
"#;

/// Name of the last billing migration: billing works once it is recorded.
pub const LATEST: &str = "billing_0002_billing";
/// The ledger's migration.
pub const LEDGER: &str = "billing_0001_ledger";
