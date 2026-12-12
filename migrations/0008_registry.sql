-- Iteration 4, slice 2: registry tokens and pull credentials
-- (compute.md "Images and the registry").

-- Secrets of the instance itself, one row per name, sealed with the
-- instance's encryption key: the registry token signing key (ES256) and the
-- key that signs short-lived state values.
CREATE TABLE instance_secrets (
    name       text PRIMARY KEY CHECK (char_length(name) BETWEEN 1 AND 64),
    key_id     text NOT NULL,
    sealed     bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

-- Pull credentials of a project for an external registry. The password is
-- sealed and never read back through the API.
CREATE TABLE registry_credentials (
    project_id      uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    host            text NOT NULL CHECK (char_length(host) BETWEEN 1 AND 253 AND host = lower(host)),
    username        text NOT NULL CHECK (char_length(username) BETWEEN 1 AND 256),
    key_id          text NOT NULL,
    password_sealed bytea NOT NULL,
    updated_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, host)
);
