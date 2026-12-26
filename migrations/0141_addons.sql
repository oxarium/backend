-- Add-ons (contract addons.md): something of the catalogue that was added to one environment of a project, such as
-- Redis. Inside each is an app, with a project and an environment of its own that nobody meets as such.

-- The environment that this project was added to. NULL: a project that somebody made.
ALTER TABLE projects ADD COLUMN addon_of uuid REFERENCES environments (id) ON DELETE CASCADE;
CREATE INDEX projects_addon_of_idx ON projects (addon_of) WHERE addon_of IS NOT NULL;

CREATE TABLE addons (
    -- The project that it is inside.
    id             uuid        PRIMARY KEY REFERENCES projects (id) ON DELETE CASCADE,
    -- Where it was added: `projects.addon_of`.
    environment_id uuid        NOT NULL REFERENCES environments (id) ON DELETE CASCADE,
    -- Its own environment.
    inside_id      uuid        NOT NULL UNIQUE REFERENCES environments (id) ON DELETE CASCADE,
    -- Its first service is called so, and the others begin with it.
    name           text        NOT NULL CHECK (name ~ '^[a-z][a-z0-9-]{0,19}$'),
    -- What each variable that it gives is called in the project: {"REDIS_URL": "CACHE_URL"}. Never a value.
    variables      jsonb       NOT NULL CHECK (jsonb_typeof(variables) = 'object'),
    -- What a preview gets that is made from now on: one like it, or none.
    previews       text        NOT NULL DEFAULT 'own' CHECK (previews IN ('own', 'none')),
    removed_at     timestamptz,
    -- Its disks are deleted then.
    purge_at       timestamptz,
    CHECK ((removed_at IS NULL) = (purge_at IS NULL))
);
CREATE UNIQUE INDEX addons_environment_name_key ON addons (environment_id, name) WHERE removed_at IS NULL;
CREATE INDEX addons_environment_idx ON addons (environment_id);

-- A variable of a project that an add-on gives. It is written, renamed and deleted with it.
ALTER TABLE variables ADD COLUMN addon_id uuid REFERENCES addons (id) ON DELETE CASCADE;
CREATE INDEX variables_addon_idx ON variables (addon_id) WHERE addon_id IS NOT NULL;

-- What an API token wants to do with one in production waits for a person.
ALTER TABLE approvals
    DROP CONSTRAINT approvals_action_check,
    ADD CONSTRAINT approvals_action_check CHECK (action IN (
        'variable.set', 'variable.delete', 'database.create', 'database.backup', 'database.restore',
        'database.credentials_rotate', 'database.extension_add', 'database.extension_remove',
        'database.session', 'database.query', 'database.migration',
        'deployment.release', 'service.update', 'service.remove', 'service.run', 'service.exec',
        'user.ban', 'user.unban',
        'billing.connection', 'billing.product', 'billing.entitlement', 'ledger.adjust',
        'migration.cutover', 'auth.passkeys', 'data_api.update',
        'app.backup', 'app.restore', 'app.backup_settings',
        'addon.add', 'addon.change', 'addon.remove')) NOT VALID;
ALTER TABLE approvals VALIDATE CONSTRAINT approvals_action_check;
