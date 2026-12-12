-- Iteration 4, slice 2: custom domains (compute.md "Hostnames, domains and TLS").
CREATE TABLE domains (
    id                 uuid PRIMARY KEY,
    workspace_id       uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    project_id         uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    environment_id     uuid NOT NULL REFERENCES environments (id) ON DELETE CASCADE,
    service_id         uuid NOT NULL REFERENCES services (id) ON DELETE CASCADE,
    -- One environment on the whole instance.
    hostname           text NOT NULL CHECK (char_length(hostname) BETWEEN 3 AND 253 AND hostname = lower(hostname)),
    status             text NOT NULL DEFAULT 'pending_verification'
                       CHECK (status IN ('pending_verification', 'pending_dns', 'issuing', 'active', 'failed')),
    status_message     text CHECK (status_message IS NULL OR status_message IN
                           ('dns_mismatch', 'acme_failed', 'caa_forbids', 'verification_timeout')),
    redirect_to        text CHECK (redirect_to IS NULL OR char_length(redirect_to) <= 253),
    -- Expected in the TXT record `_oxarium.<hostname>`.
    verification_token text NOT NULL,
    txt_found          boolean NOT NULL DEFAULT false,
    routing_found      boolean NOT NULL DEFAULT false,
    verified_at        timestamptz,
    certificate_id     uuid REFERENCES certificates (id) ON DELETE SET NULL,
    checked_at         timestamptz,
    -- NULL: no automatic check is planned (failed).
    next_check_at      timestamptz DEFAULT now(),
    created_at         timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT domains_hostname_key UNIQUE (hostname)
);
CREATE INDEX domains_environment_idx ON domains (environment_id);
CREATE INDEX domains_due_idx ON domains (next_check_at) WHERE next_check_at IS NOT NULL;

-- HTTP-01 challenges the routers answer while a certificate is being issued.
CREATE TABLE acme_challenges (
    token             text PRIMARY KEY CHECK (char_length(token) BETWEEN 1 AND 512),
    domain_id         uuid NOT NULL REFERENCES domains (id) ON DELETE CASCADE,
    hostname          text NOT NULL,
    key_authorization text NOT NULL CHECK (char_length(key_authorization) BETWEEN 1 AND 1024),
    created_at        timestamptz NOT NULL DEFAULT now()
);
