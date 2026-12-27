-- A project's repository by its address (compute.md "Any other Git"): GitLab, Gitea, Forgejo, Bitbucket, a Git server of
-- one's own, or GitHub without an app. A project has a row here or in `repository_links`, never in both.
CREATE TABLE git_links (
    project_id        uuid PRIMARY KEY REFERENCES projects (id) ON DELETE CASCADE,
    -- Stands in the address that its host sends its messages to.
    id                uuid NOT NULL UNIQUE,
    workspace_id      uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    url               text NOT NULL CHECK (char_length(url) <= 500),
    auth              text NOT NULL CHECK (auth IN ('none', 'key', 'token')),
    username          text CHECK (char_length(username) <= 200),
    -- The private half of the key, or the token.
    secret_key_id     text,
    secret_sealed     bytea,
    public_key        text,
    -- The key of its server (`ssh-ed25519 AAAA…`), as the first build has seen it.
    host_key          text CHECK (char_length(host_key) <= 4000),
    -- NULL: the repository's own one, which nobody knows before the first build.
    production_branch text CHECK (char_length(production_branch) <= 255),
    previews          text NOT NULL CHECK (previews IN ('all_branches', 'off')),
    webhook_key_id    text NOT NULL,
    webhook_sealed    bytea NOT NULL,
    -- The last message with a proof, and what became of it.
    webhook_last_at   timestamptz,
    webhook_result    text CHECK (webhook_result IN ('deployed', 'ignored')),
    -- Branches that were pushed faster than they are deployed: their turn comes with the next minute.
    waiting           text[] NOT NULL DEFAULT '{}' CHECK (cardinality(waiting) <= 100),
    linked_by_type    text NOT NULL,
    linked_by_id      uuid,
    linked_by_name    text NOT NULL,
    linked_at         timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT git_links_secret CHECK (
        (auth = 'none') = (secret_sealed IS NULL)
        AND (secret_key_id IS NULL) = (secret_sealed IS NULL)
        AND (auth = 'key') = (public_key IS NOT NULL)
        AND (auth = 'token') = (username IS NOT NULL)
    )
);
CREATE INDEX git_links_workspace_idx ON git_links (workspace_id);
CREATE INDEX git_links_waiting_idx ON git_links (project_id) WHERE cardinality(waiting) > 0;

ALTER TABLE deployments DROP CONSTRAINT deployments_trigger_check;
ALTER TABLE deployments ADD CONSTRAINT deployments_trigger_check
    CHECK (trigger IN ('api', 'github_push', 'github_pull_request', 'git_push')) NOT VALID;

-- What a build leaves behind, as the server's agent brings it (fleet-protocol.md "Without `artifacts_url`"): only until
-- the deployment has taken it.
ALTER TABLE builds ADD COLUMN artifacts bytea CHECK (octet_length(artifacts) <= 2097152);
