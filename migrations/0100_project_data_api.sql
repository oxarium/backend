-- The Data API's setting (docs/data-api.md section 3): one switch for the project, every environment.
-- No row: never touched, off. `server_bypasses_rls` null: nobody decided yet; it stays when the API
-- goes off, because it is the app server's setting (database.md, `app` and row level security).
CREATE TABLE project_data_api (
    project_id          uuid PRIMARY KEY REFERENCES projects (id) ON DELETE CASCADE,
    enabled             boolean NOT NULL DEFAULT false,
    enabled_at          timestamptz,
    enabled_by_type     text CHECK (enabled_by_type IN ('account', 'token', 'system')),
    enabled_by_id       uuid,
    enabled_by_name     text,
    schemas             text[] NOT NULL DEFAULT '{public}'
                        CHECK (cardinality(schemas) BETWEEN 1 AND 8),
    auto_rls            boolean NOT NULL DEFAULT true,
    server_bypasses_rls boolean,
    max_rows            integer NOT NULL DEFAULT 1000 CHECK (max_rows BETWEEN 1 AND 10000),
    anon_exact_count    boolean NOT NULL DEFAULT true,
    updated_at          timestamptz NOT NULL DEFAULT now()
);

-- The Data API's two logins in each of the project's databases: the DB router logs in with them for
-- the service (docs/data-api.md "No database password in it"). New at every switch-on and after a
-- restore; gone while the API is off.
ALTER TABLE database_credentials DROP CONSTRAINT database_credentials_role_check;
ALTER TABLE database_credentials ADD CONSTRAINT database_credentials_role_check
    CHECK (role ~ '^(app|migration|readonly|platform|authenticator|oxa_service|project_[a-z][a-z0-9]{13}(_preview)?)$');
