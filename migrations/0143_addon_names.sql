-- What the code of a project calls the parts of an add-on's address (contract addons.md "Variables"), beside the
-- variables that the catalogue has for it: {"CACHE_HOST": "host"}. Never a value.
ALTER TABLE addons
    ADD COLUMN names jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(names) = 'object'),
    -- Somebody has said them, so no deployment adds to them.
    ADD COLUMN names_said boolean NOT NULL DEFAULT false;
