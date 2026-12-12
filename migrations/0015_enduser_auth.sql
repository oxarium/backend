-- Iteration 5, slice 1: Unified Auth (auth.md). Configuration, OIDC client
-- settings, token signing keys and secret keys live here; users, password
-- hashes, codes and sessions live in each workspace's Workspace DB (schemas
-- `auth` and `auth_private`).

CREATE TABLE workspace_auth (
    workspace_id          uuid PRIMARY KEY REFERENCES workspaces (id) ON DELETE CASCADE,
    enabled               boolean NOT NULL DEFAULT false,
    signup                text NOT NULL DEFAULT 'open' CHECK (signup IN ('open', 'invite_only')),
    method_google         boolean NOT NULL DEFAULT false,
    method_email_code     boolean NOT NULL DEFAULT true,
    method_password       boolean NOT NULL DEFAULT false,
    google_client_id      text CHECK (google_client_id IS NULL OR char_length(google_client_id) <= 200),
    google_secret_key_id  text,
    google_secret_sealed  bytea,
    sender_from           text CHECK (sender_from IS NULL OR char_length(sender_from) <= 200),
    smtp_host             text CHECK (smtp_host IS NULL OR char_length(smtp_host) <= 253),
    smtp_port             integer CHECK (smtp_port IS NULL OR smtp_port IN (465, 587, 2525)),
    smtp_username         text CHECK (smtp_username IS NULL OR char_length(smtp_username) <= 200),
    smtp_password_key_id  text,
    smtp_password_sealed  bytea,
    -- Counters refreshed by the auth runtime (auth.md "Numbers"): reading the
    -- settings never wakes the Workspace DB.
    users_total           bigint NOT NULL DEFAULT 0,
    users_new_7d          bigint NOT NULL DEFAULT 0,
    users_active_7d       bigint NOT NULL DEFAULT 0,
    users_banned          bigint NOT NULL DEFAULT 0,
    users_counted_at      timestamptz,
    created_at            timestamptz NOT NULL DEFAULT now(),
    updated_at            timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE project_auth (
    project_id                uuid PRIMARY KEY REFERENCES projects (id) ON DELETE CASCADE,
    workspace_id              uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    disabled_methods          text[] NOT NULL DEFAULT '{}'
                              CHECK (disabled_methods <@ ARRAY['google', 'email_code', 'password']),
    app_name                  text CHECK (app_name IS NULL OR char_length(app_name) <= 60),
    accent                    text CHECK (accent IS NULL OR accent ~ '^#[0-9a-f]{6}$'),
    logo_url                  text CHECK (logo_url IS NULL OR char_length(logo_url) <= 500),
    terms_url                 text CHECK (terms_url IS NULL OR char_length(terms_url) <= 500),
    privacy_url               text CHECK (privacy_url IS NULL OR char_length(privacy_url) <= 500),
    redirect_uris             text[] NOT NULL DEFAULT '{}' CHECK (cardinality(redirect_uris) <= 20),
    post_logout_redirect_uris text[] NOT NULL DEFAULT '{}' CHECK (cardinality(post_logout_redirect_uris) <= 20),
    users_total               bigint NOT NULL DEFAULT 0,
    users_new_7d              bigint NOT NULL DEFAULT 0,
    users_active_7d           bigint NOT NULL DEFAULT 0,
    users_banned              bigint NOT NULL DEFAULT 0,
    updated_at                timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX project_auth_workspace_idx ON project_auth (workspace_id);

-- Token signing keys (ES256), one current key per workspace; a rotated key
-- stays in the JWKS for 24 h after `rotated_at`.
CREATE TABLE auth_signing_keys (
    id                 uuid PRIMARY KEY,
    workspace_id       uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    -- First 16 hex characters of the key's SHA-256 JWK thumbprint.
    kid                text NOT NULL CHECK (kid ~ '^[0-9a-f]{16}$'),
    -- Uncompressed P-256 point (0x04 || X || Y).
    public_key         bytea NOT NULL CHECK (octet_length(public_key) = 65),
    private_key_id     text NOT NULL,
    private_sealed     bytea NOT NULL,
    created_at         timestamptz NOT NULL DEFAULT now(),
    rotated_at         timestamptz,
    CONSTRAINT auth_signing_keys_kid_key UNIQUE (workspace_id, kid)
);
CREATE UNIQUE INDEX auth_signing_keys_current_idx ON auth_signing_keys (workspace_id) WHERE rotated_at IS NULL;

-- Secret keys of project backends (`oxs_…`), one current key per
-- environment, stored hashed; a rotated key stays valid until `expires_at`.
CREATE TABLE auth_secret_keys (
    id             uuid PRIMARY KEY,
    workspace_id   uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    project_id     uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    environment_id uuid NOT NULL REFERENCES environments (id) ON DELETE CASCADE,
    key_hash       bytea NOT NULL CHECK (octet_length(key_hash) = 32),
    created_at     timestamptz NOT NULL DEFAULT now(),
    expires_at     timestamptz,
    CONSTRAINT auth_secret_keys_hash_key UNIQUE (key_hash)
);
CREATE UNIQUE INDEX auth_secret_keys_current_idx ON auth_secret_keys (environment_id) WHERE expires_at IS NULL;
CREATE INDEX auth_secret_keys_expiry_idx ON auth_secret_keys (expires_at) WHERE expires_at IS NOT NULL;

-- The auth runtime's role in a Workspace DB (`platform`): its credentials are
-- kept like the tenant roles', but it never appears in an instance spec's
-- `roles` or among the routers' logins.
ALTER TABLE database_credentials DROP CONSTRAINT database_credentials_role_check;
ALTER TABLE database_credentials ADD CONSTRAINT database_credentials_role_check
    CHECK (role ~ '^(app|migration|readonly|platform|project_[a-z][a-z0-9]{13})$');
