-- What a project needs beside its code (compute.md "What a project needs beside its code"): the builder finds it in the
-- source, and the first deployment that says so gets it.
ALTER TABLE deployments
    -- What the build reported, checked. What came of it, as the API shows it, and when.
    ADD COLUMN wants    jsonb,
    ADD COLUMN needs    jsonb,
    ADD COLUMN needs_at timestamptz;

-- What people call the thing a service is made with: Next.js, Laravel.
ALTER TABLE deployment_services ADD COLUMN framework text;

-- The names that a project has for the parts of its database's address, and the part that each takes.
ALTER TABLE databases ADD COLUMN names jsonb NOT NULL DEFAULT '{}';

-- A random key that was made for the project. An environment that begins with the variables of another one gets its own.
ALTER TABLE variables ADD COLUMN made boolean NOT NULL DEFAULT false;
