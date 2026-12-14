-- ACME certificates for the platform's own hosts (compute.md "Platform hosts", ACME_HOSTS=true): the
-- console host, default hostnames and sign-in hosts, one certificate per name.
CREATE TABLE platform_hosts (
    hostname       text PRIMARY KEY,
    status         text NOT NULL DEFAULT 'issuing' CHECK (status IN ('issuing', 'active', 'failed')),
    status_message text,
    certificate_id uuid REFERENCES certificates (id) ON DELETE SET NULL,
    not_after      timestamptz,
    next_check_at  timestamptz NOT NULL DEFAULT now(),
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX platform_hosts_due ON platform_hosts (next_check_at);

-- Their HTTP-01 challenges belong to no custom domain.
ALTER TABLE acme_challenges ALTER COLUMN domain_id DROP NOT NULL;
