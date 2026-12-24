-- A workspace's sign-in providers besides Google (auth.md "Sign-in providers"): a preset's or a custom
-- record's client, its sealed secret (associated data: workspace, key, field), Apple's signing key and
-- Microsoft's tenant, and a custom record's fields. Google's entry stays in workspace_auth's columns.
CREATE TABLE auth_providers (
    workspace_id             uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    key                      text NOT NULL CHECK (
        key IN ('apple', 'github', 'microsoft', 'facebook', 'discord', 'x', 'linkedin')
        OR key ~ '^custom-[a-z0-9-]{1,30}$'),
    enabled                  boolean NOT NULL DEFAULT false,
    client_id                text CHECK (client_id IS NULL OR char_length(client_id) <= 200),
    secret_key_id            text,
    secret_sealed            bytea,
    apple_team_id            text CHECK (apple_team_id IS NULL OR apple_team_id ~ '^[A-Z0-9]{10}$'),
    apple_key_id             text CHECK (apple_key_id IS NULL OR apple_key_id ~ '^[A-Z0-9]{10}$'),
    apple_private_key_key_id text,
    apple_private_key_sealed bytea,
    microsoft_tenant         text CHECK (microsoft_tenant IS NULL OR microsoft_tenant ~ '^[A-Za-z0-9.-]{1,100}$'),
    custom                   jsonb CHECK ((custom IS NOT NULL) = (key LIKE 'custom-%')),
    updated_at               timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id, key)
);
