-- Analytics annotations (contract insights.md "Answers"): notes on a date of a project's charts.
-- Deployments to production are annotations by themselves, read from `deployments`.
CREATE TABLE analytics_annotations (
    id              uuid PRIMARY KEY,
    project_id      uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    on_date         date NOT NULL,
    body            text NOT NULL CHECK (char_length(body) BETWEEN 1 AND 280),
    created_by_type text NOT NULL CHECK (created_by_type IN ('account', 'token')),
    created_by_id   uuid,
    created_by_name text NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX analytics_annotations_project_idx ON analytics_annotations (project_id, on_date);
