-- OB-02 alerts (contract insights.md "Alerts"): a workspace's switches and
-- thresholds of the fixed rules, its channels, and the alerts themselves.

-- Only what differs from the defaults in code.
CREATE TABLE alert_rule_settings (
    workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    rule text NOT NULL,
    enabled boolean NOT NULL DEFAULT true,
    thresholds jsonb NOT NULL DEFAULT '{}',
    PRIMARY KEY (workspace_id, rule)
);

CREATE TABLE alert_channels (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    type text NOT NULL CHECK (type IN ('email', 'telegram')),
    name text NOT NULL,
    enabled boolean NOT NULL DEFAULT true,
    status text NOT NULL CHECK (status IN ('pending', 'active', 'failing')),
    -- email: null = the workspace's owners and admins.
    addresses text[],
    -- telegram: the chat, once the bot has seen the link's code in it.
    telegram_chat_id bigint,
    chat_title text,
    link_code text UNIQUE,
    link_expires_at timestamptz,
    -- null = every rule, every project.
    rules text[],
    project_ids uuid[],
    -- Failed sends in a row; `failing` from 3.
    failures integer NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX alert_channels_workspace ON alert_channels (workspace_id);

-- Listed email addresses are sent alerts only once confirmed by a link.
CREATE TABLE alert_channel_addresses (
    channel_id uuid NOT NULL REFERENCES alert_channels(id) ON DELETE CASCADE,
    address text NOT NULL,
    token_hash bytea NOT NULL UNIQUE,
    confirmed_at timestamptz,
    PRIMARY KEY (channel_id, address)
);

CREATE TABLE alerts (
    id uuid PRIMARY KEY,
    workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    rule text NOT NULL,
    -- What one alert is about: the environment of `deploy_failed` (the next
    -- deployment resolves it), else the target itself.
    key text NOT NULL,
    target_type text NOT NULL,
    target_id text NOT NULL,
    target_name text NOT NULL,
    project_id uuid,
    environment_id uuid,
    status text NOT NULL CHECK (status IN ('firing', 'resolved')),
    summary text NOT NULL,
    details jsonb NOT NULL DEFAULT '{}',
    started_at timestamptz NOT NULL DEFAULT now(),
    resolved_at timestamptz,
    -- While firing: since when the condition is gone (rules that resolve
    -- only after a quiet period).
    clear_since timestamptz
);
-- One open alert per (rule, key).
CREATE UNIQUE INDEX alerts_open ON alerts (rule, key) WHERE status = 'firing';
CREATE INDEX alerts_workspace ON alerts (workspace_id, (status = 'firing'), id);
CREATE INDEX alerts_recent ON alerts (rule, key, resolved_at);
