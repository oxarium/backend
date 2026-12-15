-- Console accounts in the cloud edition (auth.md): GitHub and Google identities of dashboard
-- accounts, the server-side half of an OAuth sign-in, and one-time email sign-in links.

-- At most one identity per provider and account; a (provider, subject) belongs to one account.
CREATE TABLE account_identities (
    account_id uuid NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    provider   text NOT NULL CHECK (provider IN ('github', 'google')),
    subject    text NOT NULL CHECK (length(subject) BETWEEN 1 AND 255),
    -- The provider's verified email when the identity was linked (for display and support).
    email      text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (provider, subject),
    CONSTRAINT account_identities_one_per_provider UNIQUE (account_id, provider)
);

-- An OAuth sign-in between start and callback: keyed by SHA-256 of `state` (the raw state
-- lives only in the browser's cookie and the provider's redirect). The PKCE verifier and the
-- nonce are sealed (crypto::Aad::ConsoleOAuthFlow). Ten minutes, used once.
CREATE TABLE console_oauth_flows (
    state_hash    bytea PRIMARY KEY,
    provider      text NOT NULL CHECK (provider IN ('github', 'google')),
    sealed_key_id text NOT NULL,
    sealed        bytea NOT NULL,
    return_to     text NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    expires_at    timestamptz NOT NULL
);
CREATE INDEX console_oauth_flows_expires_idx ON console_oauth_flows (expires_at);

-- An emailed sign-in link: SHA-256 of the token only. Fifteen minutes, used once.
CREATE TABLE console_email_links (
    token_hash bytea PRIMARY KEY,
    email      text NOT NULL CHECK (email = lower(email)),
    return_to  text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    used_at    timestamptz
);
CREATE INDEX console_email_links_expires_idx ON console_email_links (expires_at);
