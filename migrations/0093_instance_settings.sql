-- Instance settings set after install (contract self-host.md "Settings after install"): one
-- row per group. `vals` holds the non-secret fields; `secrets` maps each secret field to
-- {"key_id": ..., "blob": base64 of the sealed value}, sealed with Aad::InstanceSetting.
CREATE TABLE instance_settings (
    settings_group text PRIMARY KEY CHECK (settings_group IN ('smtp', 'storage', 'oauth', 'telegram', 'analytics')),
    vals           jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(vals) = 'object'),
    secrets        jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(secrets) = 'object'),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    updated_by     uuid REFERENCES accounts (id) ON DELETE SET NULL
);
