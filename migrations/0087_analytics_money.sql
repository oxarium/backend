-- Analytics v2: money, privacy and delivery (contract insights.md "Money, privacy and delivery").

-- Erasures (D 21): the source of truth, because a shard can be replaced. Sent to every shard
-- owning an environment of the workspace until each answers `done`; kept 30 days after.
CREATE TABLE analytics_erasures (
    workspace_id uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    user_id      text NOT NULL CHECK (char_length(user_id) BETWEEN 1 AND 256),
    requested_at timestamptz NOT NULL DEFAULT now(),
    done_at      timestamptz,
    tries        integer NOT NULL DEFAULT 0,
    last_error   text CHECK (char_length(last_error) <= 500),
    PRIMARY KEY (workspace_id, user_id)
);
CREATE INDEX analytics_erasures_pending_idx ON analytics_erasures (requested_at) WHERE done_at IS NULL;

-- Environments whose rows a shard is to delete (a purge). Recorded before the environment
-- goes (its placement goes with it); retried until the shard answers.
CREATE TABLE analytics_drops (
    environment_id uuid NOT NULL,
    shard_id       uuid NOT NULL REFERENCES analytics_shards (id) ON DELETE CASCADE,
    requested_at   timestamptz NOT NULL DEFAULT now(),
    tries          integer NOT NULL DEFAULT 0,
    PRIMARY KEY (environment_id, shard_id)
);

-- Digests and exports (D 23) in the project's analytics settings. Secrets are sealed with
-- ENCRYPTION_KEY and never come back.
ALTER TABLE analytics_settings
    ADD COLUMN digest_schedule text NOT NULL DEFAULT 'off' CHECK (digest_schedule IN ('off', 'daily', 'weekly')),
    ADD COLUMN digest_member_ids uuid[] NOT NULL DEFAULT '{}' CHECK (cardinality(digest_member_ids) <= 20),
    ADD COLUMN digest_telegram_chat_id text CHECK (char_length(digest_telegram_chat_id) <= 64),
    ADD COLUMN digest_telegram_key_id text,
    ADD COLUMN digest_telegram_sealed bytea,
    -- { endpoint, region, bucket, prefix, access_key_id }: everything but the secret.
    ADD COLUMN export_destination jsonb,
    ADD COLUMN export_secret_key_id text,
    ADD COLUMN export_secret_sealed bytea,
    ADD COLUMN export_monthly boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT analytics_settings_telegram_check
        CHECK ((digest_telegram_sealed IS NULL) = (digest_telegram_chat_id IS NULL)),
    ADD CONSTRAINT analytics_settings_export_check
        CHECK ((export_destination IS NULL) = (export_secret_sealed IS NULL));

CREATE TABLE analytics_exports (
    id             uuid PRIMARY KEY,
    environment_id uuid NOT NULL REFERENCES environments (id) ON DELETE CASCADE,
    requested_by   uuid REFERENCES accounts (id) ON DELETE SET NULL,
    from_day       date NOT NULL,
    to_day         date NOT NULL,
    -- `bucket`: the workspace's own; `storage`: Oxarium's backup storage, with signed links.
    destination    text NOT NULL CHECK (destination IN ('bucket', 'storage')),
    monthly        boolean NOT NULL DEFAULT false,
    status         text NOT NULL DEFAULT 'preparing' CHECK (status IN ('preparing', 'ready', 'failed', 'expired')),
    -- [{ day, name, size_bytes, key }]
    files          jsonb NOT NULL DEFAULT '[]',
    error          text CHECK (char_length(error) <= 500),
    tries          integer NOT NULL DEFAULT 0,
    requested_at   timestamptz NOT NULL DEFAULT now(),
    ready_at       timestamptz,
    expires_at     timestamptz,
    CHECK (to_day >= from_day AND to_day - from_day < 400)
);
CREATE INDEX analytics_exports_environment_idx ON analytics_exports (environment_id, requested_at DESC);
CREATE INDEX analytics_exports_preparing_idx ON analytics_exports (requested_at) WHERE status = 'preparing';

-- At most one digest per project and period (`2026-12-14` daily, `2026-W51` weekly).
CREATE TABLE analytics_digest_runs (
    project_id   uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    period       text NOT NULL CHECK (char_length(period) <= 16),
    status       text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'sent', 'skipped')),
    tries        integer NOT NULL DEFAULT 0,
    last_error   text CHECK (char_length(last_error) <= 500),
    created_at   timestamptz NOT NULL DEFAULT now(),
    sent_at      timestamptz,
    PRIMARY KEY (project_id, period)
);
CREATE INDEX analytics_digest_runs_pending_idx ON analytics_digest_runs (created_at) WHERE status = 'pending';
