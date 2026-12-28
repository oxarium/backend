-- An address for a port of a sandbox (contract sandboxes.md "An address for a port"): a name below the apps' domain that
-- leads to one port of one sandbox, for whoever has its key. That one is derived, and stands nowhere. No name is given
-- twice: a page may have left something in a browser that would answer for whatever comes under the same name.
CREATE TABLE sandbox_addresses (
    hostname     text        PRIMARY KEY CHECK (char_length(hostname) <= 253),
    sandbox_id   uuid        NOT NULL REFERENCES sandboxes (id) ON DELETE CASCADE,
    port         integer     NOT NULL CHECK (port BETWEEN 1 AND 65535),
    -- What listens there is asked as `localhost:<port>`.
    as_localhost boolean     NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (sandbox_id, port)
);
