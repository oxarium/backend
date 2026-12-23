-- An end user's analytics are erased per account (insights.md "Who erases"): the `sub` an app
-- identifies them by is unique only in its project, so an erasure names the project, and covers
-- that project's environments only. Null: the whole workspace (an `account:<id>` of the platform,
-- and the erasures recorded before).
ALTER TABLE analytics_erasures ADD COLUMN project_id uuid REFERENCES projects (id) ON DELETE CASCADE;
ALTER TABLE analytics_erasures DROP CONSTRAINT analytics_erasures_pkey;
ALTER TABLE analytics_erasures
    ADD CONSTRAINT analytics_erasures_key UNIQUE NULLS NOT DISTINCT (workspace_id, project_id, user_id);
