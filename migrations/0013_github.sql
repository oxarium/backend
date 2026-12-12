-- Iteration 4, slice 2: the GitHub App (compute.md "GitHub"). The app's
-- credentials are a sealed instance secret (`instance_secrets`, "github-app").

-- Nonces of signed states, kept until used or expired.
CREATE TABLE github_states (
    nonce        text PRIMARY KEY,
    purpose      text NOT NULL CHECK (purpose IN ('app', 'install')),
    account_id   uuid NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    workspace_id uuid REFERENCES workspaces (id) ON DELETE CASCADE,
    expires_at   timestamptz NOT NULL,
    used_at      timestamptz
);
CREATE INDEX github_states_expires_idx ON github_states (expires_at);

CREATE TABLE github_installations (
    installation_id      bigint PRIMARY KEY,
    workspace_id         uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    account_login        text NOT NULL,
    account_type         text NOT NULL CHECK (account_type IN ('User', 'Organization')),
    repository_selection text NOT NULL CHECK (repository_selection IN ('all', 'selected')),
    suspended            boolean NOT NULL DEFAULT false,
    linked_at            timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX github_installations_workspace_idx ON github_installations (workspace_id);

CREATE TABLE repository_links (
    project_id        uuid PRIMARY KEY REFERENCES projects (id) ON DELETE CASCADE,
    workspace_id      uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    installation_id   bigint NOT NULL REFERENCES github_installations (installation_id) ON DELETE CASCADE,
    repository        text NOT NULL CHECK (char_length(repository) <= 200),
    production_branch text NOT NULL CHECK (char_length(production_branch) <= 255),
    previews          text NOT NULL DEFAULT 'pull_requests' CHECK (previews IN ('pull_requests', 'all_branches', 'off')),
    linked_by_type    text NOT NULL,
    linked_by_id      uuid,
    linked_by_name    text NOT NULL,
    linked_at         timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX repository_links_repository_idx ON repository_links (installation_id, lower(repository));

-- Webhook deliveries already handled (replay protection), kept a week.
CREATE TABLE github_deliveries (
    delivery_id text PRIMARY KEY CHECK (char_length(delivery_id) <= 100),
    received_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX github_deliveries_received_idx ON github_deliveries (received_at);
