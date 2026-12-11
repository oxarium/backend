-- Control plane schema, iteration 1.
-- Conventions: UUIDv7 primary keys (time ordered, used for keyset pagination),
-- timestamptz everywhere, enums as text + CHECK, actors denormalised as
-- (type, id, name) so history survives deletions.

-- First-run setup marker. The singleton primary key guarantees that only one
-- setup transaction can ever commit.
CREATE TABLE instance_setup (
    singleton    boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    completed_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE accounts (
    id                  uuid PRIMARY KEY,
    email               text NOT NULL,
    name                text NOT NULL,
    password_hash       text NOT NULL,
    mfa_enabled         boolean NOT NULL DEFAULT false,
    -- TOTP secrets are sealed with XChaCha20-Poly1305 (see crypto::Keyring).
    totp_key_id         text,
    totp_secret         bytea,
    totp_pending_key_id text,
    totp_pending_secret bytea,
    -- Last accepted TOTP time step: replay protection.
    totp_last_step      bigint,
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT accounts_email_lower CHECK (email = lower(email)),
    CONSTRAINT accounts_mfa_secret CHECK (NOT mfa_enabled OR totp_secret IS NOT NULL)
);
CREATE UNIQUE INDEX accounts_email_key ON accounts (email);

CREATE TABLE sessions (
    id           uuid PRIMARY KEY,
    account_id   uuid NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    token_hash   bytea NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    ip           text,
    user_agent   text
);
CREATE UNIQUE INDEX sessions_token_hash_key ON sessions (token_hash);
CREATE INDEX sessions_account_idx ON sessions (account_id);
CREATE INDEX sessions_expires_idx ON sessions (expires_at);

CREATE TABLE mfa_tickets (
    id          uuid PRIMARY KEY,
    account_id  uuid NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    ticket_hash bytea NOT NULL,
    attempts    integer NOT NULL DEFAULT 0,
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL
);
CREATE UNIQUE INDEX mfa_tickets_hash_key ON mfa_tickets (ticket_hash);
CREATE INDEX mfa_tickets_account_idx ON mfa_tickets (account_id);
CREATE INDEX mfa_tickets_expires_idx ON mfa_tickets (expires_at);

CREATE TABLE recovery_codes (
    id         uuid PRIMARY KEY,
    account_id uuid NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    code_hash  bytea NOT NULL,
    used_at    timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX recovery_codes_account_hash_key ON recovery_codes (account_id, code_hash);

CREATE TABLE workspaces (
    id         uuid PRIMARY KEY,
    name       text NOT NULL,
    slug       text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX workspaces_slug_key ON workspaces (slug);

CREATE TABLE memberships (
    workspace_id uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    account_id   uuid NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    role         text NOT NULL CHECK (role IN ('owner', 'admin', 'developer', 'viewer')),
    joined_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id, account_id)
);
CREATE INDEX memberships_account_idx ON memberships (account_id);

CREATE TABLE invitations (
    id              uuid PRIMARY KEY,
    workspace_id    uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    email           text NOT NULL CHECK (email = lower(email)),
    role            text NOT NULL CHECK (role IN ('owner', 'admin', 'developer', 'viewer')),
    token_hash      bytea NOT NULL,
    invited_by_type text NOT NULL CHECK (invited_by_type IN ('account', 'token', 'system')),
    invited_by_id   uuid,
    invited_by_name text NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    expires_at      timestamptz NOT NULL,
    accepted_at     timestamptz
);
CREATE UNIQUE INDEX invitations_token_hash_key ON invitations (token_hash);
CREATE INDEX invitations_workspace_idx ON invitations (workspace_id, created_at DESC);
-- At most one open invitation per (workspace, email); expired ones are purged
-- in the same transaction before a new one is created.
CREATE UNIQUE INDEX invitations_open_email_key ON invitations (workspace_id, email)
    WHERE accepted_at IS NULL;

CREATE TABLE projects (
    id           uuid PRIMARY KEY,
    workspace_id uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    name         text NOT NULL,
    slug         text NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX projects_workspace_slug_key ON projects (workspace_id, slug);
-- Keyset pagination: newest first within a workspace.
CREATE INDEX projects_workspace_id_idx ON projects (workspace_id, id DESC);

CREATE TABLE environments (
    id           uuid PRIMARY KEY,
    project_id   uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    workspace_id uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    name         text NOT NULL,
    kind         text NOT NULL CHECK (kind IN ('production', 'preview')),
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX environments_project_name_key ON environments (project_id, name);
CREATE UNIQUE INDEX environments_one_production_key ON environments (project_id)
    WHERE kind = 'production';
CREATE INDEX environments_workspace_idx ON environments (workspace_id);

CREATE TABLE variables (
    environment_id  uuid NOT NULL REFERENCES environments (id) ON DELETE CASCADE,
    key             text NOT NULL CHECK (key ~ '^[A-Z_][A-Z0-9_]{0,127}$'),
    -- nonce || ciphertext || tag, sealed with key `value_key_id`; AAD binds
    -- the environment id and the key.
    value_key_id    text NOT NULL,
    value_sealed    bytea NOT NULL,
    updated_at      timestamptz NOT NULL DEFAULT now(),
    updated_by_type text NOT NULL CHECK (updated_by_type IN ('account', 'token', 'system')),
    updated_by_id   uuid,
    updated_by_name text NOT NULL,
    PRIMARY KEY (environment_id, key)
);

CREATE TABLE api_tokens (
    id              uuid PRIMARY KEY,
    workspace_id    uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    name            text NOT NULL,
    token_hash      bytea NOT NULL,
    prefix          text NOT NULL,
    scopes          text[] NOT NULL,
    project_id      uuid REFERENCES projects (id) ON DELETE CASCADE,
    expires_at      timestamptz,
    last_used_at    timestamptz,
    created_by      uuid NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    created_by_name text NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    revoked_at      timestamptz
);
CREATE UNIQUE INDEX api_tokens_hash_key ON api_tokens (token_hash);
CREATE INDEX api_tokens_workspace_idx ON api_tokens (workspace_id, created_at DESC);
CREATE INDEX api_tokens_creator_idx ON api_tokens (workspace_id, created_by) WHERE revoked_at IS NULL;
CREATE INDEX api_tokens_project_idx ON api_tokens (project_id) WHERE project_id IS NOT NULL;
CREATE INDEX api_tokens_created_by_idx ON api_tokens (created_by);

CREATE TABLE approvals (
    id                uuid PRIMARY KEY,
    workspace_id      uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    project_id        uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    environment_id    uuid NOT NULL REFERENCES environments (id) ON DELETE CASCADE,
    action            text NOT NULL CHECK (action IN ('variable.set', 'variable.delete')),
    key               text NOT NULL,
    replaces_existing boolean NOT NULL,
    -- Pending value for variable.set, sealed with AAD bound to the approval id.
    -- Cleared as soon as the approval leaves the pending state.
    value_key_id      text,
    value_sealed      bytea,
    status            text NOT NULL DEFAULT 'pending'
                      CHECK (status IN ('pending', 'approved', 'rejected', 'expired')),
    requested_by_type text NOT NULL CHECK (requested_by_type IN ('account', 'token', 'system')),
    requested_by_id   uuid,
    requested_by_name text NOT NULL,
    requested_at      timestamptz NOT NULL DEFAULT now(),
    expires_at        timestamptz NOT NULL,
    decided_by_type   text CHECK (decided_by_type IN ('account', 'token', 'system')),
    decided_by_id     uuid,
    decided_by_name   text,
    decided_at        timestamptz,
    note              text,
    CONSTRAINT approvals_value_only_when_pending
        CHECK (status = 'pending' OR value_sealed IS NULL)
);
CREATE INDEX approvals_workspace_idx ON approvals (workspace_id, id DESC);
CREATE INDEX approvals_workspace_status_idx ON approvals (workspace_id, status, id DESC);
CREATE INDEX approvals_project_idx ON approvals (project_id, id DESC);
CREATE INDEX approvals_environment_idx ON approvals (environment_id);
CREATE INDEX approvals_pending_expiry_idx ON approvals (expires_at) WHERE status = 'pending';

-- Append-only audit log. No foreign keys on purpose: events outlive the
-- workspaces, projects and actors they describe.
CREATE TABLE audit_events (
    id            uuid PRIMARY KEY DEFAULT uuidv7(),
    workspace_id  uuid,
    occurred_at   timestamptz NOT NULL DEFAULT now(),
    actor_type    text NOT NULL CHECK (actor_type IN ('account', 'token', 'system')),
    actor_id      uuid,
    actor_name    text NOT NULL,
    action        text NOT NULL,
    resource_type text,
    resource_id   text,
    resource_name text,
    project_id    uuid,
    ip            text,
    metadata      jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX audit_events_workspace_idx ON audit_events (workspace_id, id DESC);
CREATE INDEX audit_events_workspace_actor_idx ON audit_events (workspace_id, actor_type, id DESC);
CREATE INDEX audit_events_workspace_project_idx ON audit_events (workspace_id, project_id, id DESC)
    WHERE project_id IS NOT NULL;
CREATE INDEX audit_events_workspace_action_idx ON audit_events (workspace_id, action text_pattern_ops);

CREATE FUNCTION audit_events_reject_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_events is append-only (% rejected)', TG_OP
        USING ERRCODE = 'insufficient_privilege';
END;
$$;

CREATE TRIGGER audit_events_no_update_delete
    BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION audit_events_reject_change();

CREATE TRIGGER audit_events_no_truncate
    BEFORE TRUNCATE ON audit_events
    FOR EACH STATEMENT EXECUTE FUNCTION audit_events_reject_change();
