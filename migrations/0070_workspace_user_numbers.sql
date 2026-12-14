-- WS-06 (insights.md "Workspace summary"): the workspace's own users per rolling
-- window, as the AN-02 counting job counted them (a user of several projects
-- counts once here).
CREATE TABLE workspace_user_numbers (
    workspace_id uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    window_h     integer NOT NULL CHECK (window_h IN (24, 168, 720, 2160)),
    new_users    bigint NOT NULL,
    active_users bigint NOT NULL,
    counted_at   timestamptz NOT NULL,
    PRIMARY KEY (workspace_id, window_h)
);
