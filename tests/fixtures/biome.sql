-- A small Biome database for the MG-01 import test (migration.md "MG-01: Biome").
-- Written for Oxarium from Biome's schema as its migrations leave it (the tables
-- and columns the import reads; constraints kept where the import relies on
-- them). Not Biome code: no functions, no grants, no other tables.
CREATE EXTENSION IF NOT EXISTS citext;
CREATE SCHEMA account;
CREATE SCHEMA platform;

CREATE TABLE account.platform_users (
    id             uuid PRIMARY KEY,
    email          citext NOT NULL UNIQUE,
    email_verified boolean NOT NULL DEFAULT false,
    name           text,
    phone          text,
    phone_verified boolean NOT NULL DEFAULT false,
    google_sub     text UNIQUE,
    avatar_url     text,
    status         text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'deleted')),
    last_seen_at   timestamptz,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    username       text UNIQUE CHECK (username ~ '^[a-z0-9_]{3,30}$'),
    locale         text CHECK (locale IN ('id', 'en'))
);

CREATE TABLE platform.gateway_clients (
    id               uuid PRIMARY KEY,
    name             text NOT NULL,
    ref_prefix       text NOT NULL UNIQUE CHECK (ref_prefix ~ '^[A-Z][A-Z0-9]{1,7}$'),
    key_id           text NOT NULL UNIQUE,
    public_key       text NOT NULL,
    callback_url     text NOT NULL,
    return_url       text NOT NULL,
    allowed_ips      cidr[] NOT NULL DEFAULT '{}',
    status           text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    logo_url         text,
    manual_transfers boolean NOT NULL DEFAULT false,
    play_packages    text[] NOT NULL DEFAULT '{}',
    plan_group       text CHECK (plan_group ~ '^[a-z0-9-]{1,32}$')
);

CREATE TABLE account.oidc_clients (
    client_id    text PRIMARY KEY,
    display_name text NOT NULL,
    client_type  text NOT NULL
);
CREATE TABLE account.oidc_client_redirect_uris (
    client_id    text NOT NULL REFERENCES account.oidc_clients (client_id),
    kind         text NOT NULL CHECK (kind IN ('authorization', 'post_logout')),
    redirect_uri text NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (client_id, kind, redirect_uri)
);
CREATE TABLE account.oidc_consents (
    platform_user_id uuid NOT NULL REFERENCES account.platform_users (id),
    client_id        text NOT NULL REFERENCES account.oidc_clients (client_id),
    status           text NOT NULL CHECK (status IN ('pending', 'granted', 'revoked')),
    scopes           text[] NOT NULL,
    granted_at       timestamptz,
    revoked_at       timestamptz,
    PRIMARY KEY (platform_user_id, client_id)
);

CREATE TABLE account.wallet_entries (
    id               uuid PRIMARY KEY,
    platform_user_id uuid NOT NULL REFERENCES account.platform_users (id),
    amount           bigint NOT NULL CHECK (amount <> 0),
    kind             text NOT NULL CHECK (kind IN ('topup', 'purchase', 'usage', 'refund', 'adjustment')),
    reference        text NOT NULL,
    description      text NOT NULL DEFAULT '',
    client_id        uuid REFERENCES platform.gateway_clients (id),
    created_at       timestamptz NOT NULL DEFAULT now(),
    UNIQUE (kind, reference)
);
CREATE INDEX idx_wallet_entries_user ON account.wallet_entries (platform_user_id, created_at DESC, id DESC);
CREATE TABLE account.wallet_grants (
    platform_user_id uuid NOT NULL REFERENCES account.platform_users (id),
    client_id        uuid NOT NULL REFERENCES platform.gateway_clients (id),
    granted_at       timestamptz NOT NULL DEFAULT now(),
    revoked_at       timestamptz,
    PRIMARY KEY (platform_user_id, client_id)
);

CREATE TABLE platform.gateway_payments (
    id               uuid PRIMARY KEY,
    client_id        uuid NOT NULL REFERENCES platform.gateway_clients (id),
    reference        text NOT NULL,
    amount           bigint NOT NULL,
    method           text NOT NULL,
    description      text NOT NULL DEFAULT '',
    status           text NOT NULL DEFAULT 'pending',
    paid_at          timestamptz,
    created_at       timestamptz NOT NULL DEFAULT now(),
    platform_user_id uuid REFERENCES account.platform_users (id),
    UNIQUE (client_id, reference)
);

CREATE TABLE account.plans (
    platform_user_id uuid NOT NULL REFERENCES account.platform_users (id),
    plan_group       text NOT NULL,
    tier             smallint NOT NULL CHECK (tier BETWEEN 1 AND 9),
    until            timestamptz NOT NULL,
    PRIMARY KEY (platform_user_id, plan_group, tier)
);
CREATE TABLE account.plan_grants (
    id               uuid PRIMARY KEY,
    platform_user_id uuid NOT NULL REFERENCES account.platform_users (id),
    plan_group       text NOT NULL,
    tier             smallint NOT NULL,
    days             integer NOT NULL,
    client_id        uuid NOT NULL REFERENCES platform.gateway_clients (id),
    reference        text NOT NULL,
    payment_id       uuid UNIQUE REFERENCES platform.gateway_payments (id),
    created_at       timestamptz NOT NULL DEFAULT now()
);

-- Two products of one plan group; the import brings RINT.
INSERT INTO platform.gateway_clients (id, name, ref_prefix, key_id, public_key, callback_url, return_url, allowed_ips,
                                      logo_url, manual_transfers, plan_group) VALUES
  ('0b000000-0000-4000-8000-000000000001', 'ReIntrview', 'RINT', 'bk_live_000000000000000000000001',
   '-----BEGIN PUBLIC KEY-----x', 'https://reintrview.example/biome/callback', 'https://reintrview.example/paid',
   '{203.0.113.0/24}', 'https://reintrview.example/logo.png', true, 'learn'),
  ('0b000000-0000-4000-8000-000000000002', 'Kaya', 'KAYA', 'bk_live_000000000000000000000002',
   '-----BEGIN PUBLIC KEY-----y', 'https://kaya.example/cb', 'https://kaya.example/paid', '{}', NULL, false, 'learn');
INSERT INTO account.oidc_clients VALUES ('app-rint', 'ReIntrview', 'confidential'), ('app-kaya', 'Kaya', 'confidential');
INSERT INTO account.oidc_client_redirect_uris (client_id, kind, redirect_uri) VALUES
  ('app-rint', 'authorization', 'https://reintrview.example/auth/biome'),
  ('app-rint', 'authorization', 'http://localhost:5173/auth/biome'),
  ('app-rint', 'post_logout', 'https://reintrview.example/'),
  ('app-kaya', 'authorization', 'https://kaya.example/cb');

-- Ana (Google, username, locale), Budi (email link, suspended), Citra (deleted),
-- Dewi (an email the workspace already has under another id), Eka (no wallet).
INSERT INTO account.platform_users (id, email, email_verified, name, phone, google_sub, avatar_url, status,
                                    username, locale, created_at) VALUES
  ('0a000000-0000-4000-8000-00000000000a', 'Ana@Example.test', true, 'Ana', '+628111', 'google-ana',
   'https://lh3.example/ana.png', 'active', 'ana_k', 'id', '2026-06-01T10:00:00Z'),
  ('0a000000-0000-4000-8000-00000000000b', 'budi@example.test', true, 'Budi', NULL, NULL, NULL, 'suspended',
   NULL, 'en', '2026-06-02T10:00:00Z'),
  ('0a000000-0000-4000-8000-00000000000c', 'citra@example.test', true, 'Citra', NULL, NULL, NULL, 'deleted',
   NULL, NULL, '2026-06-03T10:00:00Z'),
  ('0a000000-0000-4000-8000-00000000000d', 'dewi@example.test', false, 'Dewi', NULL, 'google-dewi', NULL, 'active',
   'dewi', NULL, '2026-06-04T10:00:00Z'),
  ('0a000000-0000-4000-8000-00000000000e', 'eka@example.test', true, NULL, NULL, NULL, NULL, 'active',
   NULL, NULL, '2026-06-05T10:00:00Z');
INSERT INTO account.oidc_consents (platform_user_id, client_id, status, scopes, granted_at) VALUES
  ('0a000000-0000-4000-8000-00000000000a', 'app-rint', 'granted', '{openid,profile,email}', '2026-06-01T10:05:00Z'),
  ('0a000000-0000-4000-8000-00000000000d', 'app-rint', 'granted', '{openid,profile,email}', '2026-06-04T10:05:00Z'),
  ('0a000000-0000-4000-8000-00000000000b', 'app-kaya', 'granted', '{openid}', '2026-06-02T10:05:00Z'),
  ('0a000000-0000-4000-8000-00000000000c', 'app-rint', 'granted', '{openid}', '2026-06-03T10:05:00Z');

-- Ana: 150 000 in, 20 000 out, 5 000 back = 135 000. Budi: usage below zero = -2 500.
-- Citra (deleted) keeps 10 000 that is not carried. Dewi: 50 000.
INSERT INTO account.wallet_entries (id, platform_user_id, amount, kind, reference, description, client_id, created_at) VALUES
  ('0e000000-0000-4000-8000-000000000001', '0a000000-0000-4000-8000-00000000000a', 100000, 'topup', 't1', 'Isi saldo DANA', NULL, '2026-07-01T09:00:00Z'),
  ('0e000000-0000-4000-8000-000000000002', '0a000000-0000-4000-8000-00000000000a', -20000, 'purchase', 'RINT:o1', 'Paket Pro', '0b000000-0000-4000-8000-000000000001', '2026-07-02T09:00:00Z'),
  ('0e000000-0000-4000-8000-000000000003', '0a000000-0000-4000-8000-00000000000a', 50000, 'topup', 't2', '', NULL, '2026-07-03T09:00:00Z'),
  ('0e000000-0000-4000-8000-000000000004', '0a000000-0000-4000-8000-00000000000a', 5000, 'refund', 'RINT:o1', 'Refund', '0b000000-0000-4000-8000-000000000001', '2026-07-04T09:00:00Z'),
  ('0e000000-0000-4000-8000-000000000005', '0a000000-0000-4000-8000-00000000000b', -2500, 'usage', 'KAYA:u1', 'Pemakaian', '0b000000-0000-4000-8000-000000000002', '2026-07-05T09:00:00Z'),
  ('0e000000-0000-4000-8000-000000000006', '0a000000-0000-4000-8000-00000000000c', 10000, 'topup', 't3', 'Isi saldo VA BRI', NULL, '2026-07-06T09:00:00Z'),
  ('0e000000-0000-4000-8000-000000000007', '0a000000-0000-4000-8000-00000000000d', 50000, 'adjustment', 'a1', 'Bonus', NULL, '2026-07-07T09:00:00Z');
INSERT INTO account.wallet_grants (platform_user_id, client_id) VALUES
  ('0a000000-0000-4000-8000-00000000000a', '0b000000-0000-4000-8000-000000000001');

INSERT INTO platform.gateway_payments (id, client_id, reference, amount, method, description, status, paid_at,
                                       created_at, platform_user_id) VALUES
  ('0c000000-0000-4000-8000-000000000001', '0b000000-0000-4000-8000-000000000001', 'o1', 20000, 'dana', 'Paket Pro', 'paid',
   '2026-07-02T09:00:00Z', '2026-07-02T08:59:00Z', '0a000000-0000-4000-8000-00000000000a'),
  ('0c000000-0000-4000-8000-000000000002', '0b000000-0000-4000-8000-000000000001', 'o2', 99000, 'va_bri', '', 'expired',
   NULL, '2026-07-08T08:00:00Z', '0a000000-0000-4000-8000-00000000000d'),
  ('0c000000-0000-4000-8000-000000000003', '0b000000-0000-4000-8000-000000000002', 'k1', 15000, 'qris', '', 'paid',
   '2026-07-09T08:00:00Z', '2026-07-09T08:00:00Z', '0a000000-0000-4000-8000-00000000000b');

-- Ana holds tier 2 of "learn" (and so tier 1) until next year; Dewi's plan ended.
INSERT INTO account.plans (platform_user_id, plan_group, tier, until) VALUES
  ('0a000000-0000-4000-8000-00000000000a', 'learn', 1, now() + interval '300 days'),
  ('0a000000-0000-4000-8000-00000000000a', 'learn', 2, now() + interval '300 days'),
  ('0a000000-0000-4000-8000-00000000000d', 'learn', 1, now() - interval '1 day');
INSERT INTO account.plan_grants (id, platform_user_id, plan_group, tier, days, client_id, reference, payment_id, created_at) VALUES
  ('0d000000-0000-4000-8000-000000000001', '0a000000-0000-4000-8000-00000000000a', 'learn', 2, 300,
   '0b000000-0000-4000-8000-000000000001', 'o1', '0c000000-0000-4000-8000-000000000001', '2026-07-02T09:00:00Z');
