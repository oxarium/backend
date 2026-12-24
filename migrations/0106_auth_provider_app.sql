-- What an app may ask of a workspace's sign-in provider (auth.md "Phase A provider calls (A6)"), for every
-- key, Google's too: the client ids of its iOS and Android apps whose ID tokens count, ID tokens without a
-- nonce, scopes on top of the sign-in ones, and the provider's own tokens. A row only where one differs
-- from the default (none, off); replaced with the providers list.
CREATE TABLE auth_provider_app (
    workspace_id           uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    key                    text NOT NULL CHECK (
        key IN ('google', 'apple', 'github', 'microsoft', 'facebook', 'discord', 'x', 'linkedin')
        OR key ~ '^custom-[a-z0-9-]{1,30}$'),
    extra_client_ids       text[] NOT NULL DEFAULT '{}' CHECK (cardinality(extra_client_ids) <= 10),
    id_token_without_nonce boolean NOT NULL DEFAULT false,
    app_scopes             text[] NOT NULL DEFAULT '{}' CHECK (cardinality(app_scopes) <= 20),
    app_tokens             boolean NOT NULL DEFAULT false,
    updated_at             timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id, key)
);
