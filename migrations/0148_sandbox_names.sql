-- Names for ports of sandboxes, made before somebody asks for one (contract sandboxes.md "An address for a port"). Where
-- no certificate is good for all names below the apps' domain each one has to stand in a certificate, and a CA gives only
-- some dozens a week for one domain: so one certificate has many names.
CREATE TABLE sandbox_names (
    id             uuid        PRIMARY KEY,
    domain         text        NOT NULL,
    -- `ordered`: a CA is asked for the certificate. `good`: names are given out of it. `over`: none is any more, and it
    -- only counts among those of the week.
    state          text        NOT NULL DEFAULT 'ordered' CHECK (state IN ('ordered', 'good', 'over')),
    -- All in the certificate. Its order goes by the first (`acme_orders`).
    names          text[]      NOT NULL CHECK (cardinality(names) BETWEEN 1 AND 100),
    -- Those that nobody has had.
    free           text[]      NOT NULL,
    certificate_id uuid        REFERENCES certificates (id),
    given_until    timestamptz,
    -- What the CA said when it refused, and when it is asked again.
    refused        text,
    next_step_at   timestamptz NOT NULL DEFAULT now(),
    created_at     timestamptz NOT NULL DEFAULT now(),
    CHECK ((state = 'good') = (certificate_id IS NOT NULL AND given_until IS NOT NULL))
);
-- One order at a time.
CREATE UNIQUE INDEX sandbox_names_ordered ON sandbox_names (state) WHERE state = 'ordered';
