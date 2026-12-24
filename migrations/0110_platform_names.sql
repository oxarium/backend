-- The names people reach a self-hosted server by (src/names.rs), as its last start had them: the
-- console's host, the domains of the apps and of the sign-in pages, the registry's host, the port.
-- A start with other ones carries them into what the database holds. The former ones still lead
-- here for a while. `names_restart`: the environments whose apps start again, one after another,
-- to take their new addresses.
ALTER TABLE platform_installation
    ADD COLUMN names         jsonb,
    ADD COLUMN former_names  jsonb NOT NULL DEFAULT '[]',
    ADD COLUMN names_restart uuid[] NOT NULL DEFAULT '{}';
