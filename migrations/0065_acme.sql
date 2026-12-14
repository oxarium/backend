-- The ACME client (compute.md "The ACME client"): one account per directory URL,
-- and at most one order per hostname, kept between the steps of a domain check.
CREATE TABLE acme_accounts (
    directory_url text PRIMARY KEY,
    account_url   text NOT NULL,
    -- The account's P-256 key (PKCS#8 DER), sealed.
    key_key_id    text NOT NULL,
    key_sealed    bytea NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE acme_orders (
    hostname      text PRIMARY KEY,
    directory_url text NOT NULL,
    order_url     text NOT NULL,
    finalize_url  text NOT NULL,
    -- [{ "url", "token", "key_authorization" }]: the HTTP-01 challenges of the order.
    challenges    jsonb NOT NULL,
    -- The CA was told to validate (after the routers had the challenges).
    answered      boolean NOT NULL DEFAULT false,
    -- The certificate's P-256 key (PEM), sealed.
    key_key_id    text NOT NULL,
    key_sealed    bytea NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now()
);
