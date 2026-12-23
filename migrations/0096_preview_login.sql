-- Previews have a Workspace DB login of their own (database.md): `project_<ref>_preview`, read-only,
-- one per project beside the project's role. The node derives its name from the project role and
-- gets only its verifier (`workspace.projects[].preview_verifier`).

ALTER TABLE database_credentials DROP CONSTRAINT database_credentials_role_check;
ALTER TABLE database_credentials ADD CONSTRAINT database_credentials_role_check
    CHECK (role ~ '^(app|migration|readonly|platform|project_[a-z][a-z0-9]{13}(_preview)?)$');

-- One project role and one preview login per project.
DROP INDEX database_credentials_project_key;
CREATE UNIQUE INDEX database_credentials_project_key ON database_credentials (database_id, project_id)
    WHERE project_id IS NOT NULL AND role !~ '_preview$';
CREATE UNIQUE INDEX database_credentials_preview_key ON database_credentials (database_id, project_id)
    WHERE role ~ '_preview$';
