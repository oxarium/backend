-- The ACME client's step per hostname (compute.md "The ACME client"): a lease claimed and
-- released in single statements, so no transaction stays open across the CA's answers.
CREATE TABLE acme_leases (
    hostname    text PRIMARY KEY,
    until       timestamptz NOT NULL
);
