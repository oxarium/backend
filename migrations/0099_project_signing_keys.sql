-- Each project signs its own end-user tokens (auth.md "The project's API host"): one ES256 key for
-- production and one for all its previews, so a token of one project, or of a preview, is worthless
-- at another. The private half is sealed with the project's id, the key's id and its kind as
-- associated data: a row copied to another project or changed to the other kind does not open.
-- The workspace keys of `auth_signing_keys` stay for the hosted sign-in until step 2.
--
-- A key is public before it signs (auth.md "Signing keys"): a rotation adds the next generation
-- with `signs_from` an hour ahead, and every row is in the JWKS. The signer is the newest row whose
-- `signs_from` has come; a row goes 25 h after its successor began to sign. Two replicas that
-- rotate at once make one key (the generation is unique).
CREATE TABLE auth_project_signing_keys (
    id             uuid PRIMARY KEY,
    project_id     uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    kind           text NOT NULL CHECK (kind IN ('production', 'preview')),
    generation     integer NOT NULL CHECK (generation > 0),
    -- First 16 hex characters of the key's SHA-256 JWK thumbprint.
    kid            text NOT NULL CHECK (kid ~ '^[0-9a-f]{16}$'),
    -- Uncompressed P-256 point (0x04 || X || Y).
    public_key     bytea NOT NULL CHECK (octet_length(public_key) = 65),
    private_key_id text NOT NULL,
    private_sealed bytea NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    signs_from     timestamptz NOT NULL,
    CONSTRAINT auth_project_signing_keys_generation_key UNIQUE (project_id, kind, generation),
    CONSTRAINT auth_project_signing_keys_kid_key UNIQUE (project_id, kind, kid)
);
CREATE INDEX auth_project_signing_keys_signs_idx ON auth_project_signing_keys (signs_from);

-- The first label of the API host: the project's ref, or for a project moved from Supabase the old
-- ref, set by the importer from the verified source. Unique on the instance; null means the ref.
-- A Supabase ref is 20 letters and ours are 10, so a label never equals another project's ref, and
-- neither has the hyphen of an app's default hostname.
ALTER TABLE projects ADD COLUMN api_label text
    CHECK (api_label IS NULL OR api_label ~ '^[a-z]{20}$');
CREATE UNIQUE INDEX projects_api_label_key ON projects (api_label) WHERE api_label IS NOT NULL;
