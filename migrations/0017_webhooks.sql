-- Webhooks (auth.md "Webhooks", AU-07): endpoints per environment, an
-- Ed25519 signing key per project, events and their deliveries. Built once
-- and reused by billing (iteration 6): nothing here is specific to users.
-- Expand only: older control planes never read these tables.

CREATE TABLE webhook_signing_keys (
    id             uuid PRIMARY KEY,
    project_id     uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    -- `X-Signature-Key`: "whk_" + first 16 hex of SHA-256(public key).
    key_id         text NOT NULL UNIQUE,
    public_key     bytea NOT NULL CHECK (octet_length(public_key) = 32),
    -- PKCS#8 of the key pair, sealed with ENCRYPTION_KEY (AAD = project + key id).
    sealed_key_id  text NOT NULL,
    sealed_private bytea NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    -- Set on the previous key when the project rotates: listed until then.
    retires_at     timestamptz
);
CREATE INDEX webhook_signing_keys_project_idx ON webhook_signing_keys (project_id, created_at DESC);

CREATE TABLE webhook_endpoints (
    id              uuid PRIMARY KEY,
    environment_id  uuid NOT NULL REFERENCES environments (id) ON DELETE CASCADE,
    url             text NOT NULL CHECK (char_length(url) <= 500),
    events          text[] NOT NULL CHECK (cardinality(events) BETWEEN 1 AND 32),
    enabled         boolean NOT NULL DEFAULT true,
    disabled_reason text CHECK (disabled_reason IN ('by_user', 'failing')),
    -- First failure since the last success (cleared by a success): three
    -- days of nothing but failures disable the endpoint.
    failing_since   timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX webhook_endpoints_environment_idx ON webhook_endpoints (environment_id);

-- One row per event and environment, kept 30 days (redelivery sends the
-- same body with the same id).
CREATE TABLE webhook_events (
    id             uuid PRIMARY KEY,
    type           text NOT NULL CHECK (char_length(type) <= 64),
    environment_id uuid NOT NULL REFERENCES environments (id) ON DELETE CASCADE,
    project_id     uuid NOT NULL,
    subject        text CHECK (subject IS NULL OR char_length(subject) <= 320),
    -- The exact JSON body every attempt signs and sends.
    body           text NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX webhook_events_created_idx ON webhook_events (created_at);

CREATE TABLE webhook_deliveries (
    id              uuid PRIMARY KEY,
    endpoint_id     uuid NOT NULL REFERENCES webhook_endpoints (id) ON DELETE CASCADE,
    event_id        uuid NOT NULL REFERENCES webhook_events (id) ON DELETE CASCADE,
    -- `retrying` until delivered or out of attempts (also before the first one).
    status          text NOT NULL DEFAULT 'retrying' CHECK (status IN ('retrying', 'delivered', 'failed')),
    attempts        integer NOT NULL DEFAULT 0,
    -- Due time; while an attempt runs, its lease.
    next_attempt_at timestamptz,
    last_attempt_at timestamptz,
    response_status integer,
    duration_ms     integer,
    error           text CHECK (error IS NULL OR char_length(error) <= 64),
    created_at      timestamptz NOT NULL DEFAULT now()
);
-- The worker's claim: due deliveries in due order.
CREATE INDEX webhook_deliveries_due_idx ON webhook_deliveries (next_attempt_at) WHERE status = 'retrying';
-- The delivery log of an endpoint, newest first (cursor on created_at, id).
CREATE INDEX webhook_deliveries_endpoint_idx ON webhook_deliveries (endpoint_id, created_at DESC, id DESC);
CREATE INDEX webhook_deliveries_event_idx ON webhook_deliveries (event_id);
