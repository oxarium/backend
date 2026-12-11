-- Iteration 2: fleet. Nodes join with single-use tokens and get client
-- certificates from the fleet CA; the scheduler places system workload
-- instances; every node long-polls its desired state (per-node generation).
-- See contract/fleet-protocol.md.

-- The fleet CA (one per installation). The private key is sealed with the
-- instance keyring (AAD `fleet-ca-key/v1/{id}`); it never exists in plaintext
-- outside process memory.
CREATE TABLE fleet_ca (
    singleton  boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    id         uuid NOT NULL,
    cert_pem   text NOT NULL,
    key_key_id text NOT NULL,
    key_sealed bytea NOT NULL,
    pin        text NOT NULL,
    not_after  timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

-- Fleet-wide counters. `peers_version` changes whenever the WireGuard peer
-- set changes (join, removal); the leader propagates it to every node's
-- generation (`peers_applied`), at most once per second.
CREATE TABLE fleet_state (
    singleton     boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    peers_version bigint NOT NULL DEFAULT 0,
    peers_applied bigint NOT NULL DEFAULT 0
);
INSERT INTO fleet_state DEFAULT VALUES;

-- Join tokens `pjt_<base32 id>_<base62 secret>`: only SHA-256(secret) is stored.
CREATE TABLE join_tokens (
    id              uuid PRIMARY KEY,
    secret_hash     bytea NOT NULL,
    pool            text NOT NULL
                    CHECK (pool IN ('system', 'edge', 'db-free', 'db-paid', 'compute', 'builder')),
    expires_at      timestamptz NOT NULL,
    created_by_type text NOT NULL CHECK (created_by_type IN ('account', 'token', 'system')),
    created_by_id   uuid,
    created_by_name text NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    used_at         timestamptz,
    used_by_node    uuid,
    revoked_at      timestamptz
);
CREATE INDEX join_tokens_open_idx ON join_tokens (created_at DESC)
    WHERE used_at IS NULL AND revoked_at IS NULL;

CREATE TABLE nodes (
    id                  uuid PRIMARY KEY,
    hostname            text NOT NULL,
    pool                text NOT NULL
                        CHECK (pool IN ('system', 'edge', 'db-free', 'db-paid', 'compute', 'builder')),
    status              text NOT NULL DEFAULT 'joining'
                        CHECK (status IN ('joining', 'ready', 'cordoned', 'draining', 'removed')),
    health              text NOT NULL DEFAULT 'unknown'
                        CHECK (health IN ('healthy', 'suspect', 'down', 'unknown')),
    labels              jsonb NOT NULL DEFAULT '{}'::jsonb,
    cpu_millis          bigint NOT NULL CHECK (cpu_millis > 0),
    memory_bytes        bigint NOT NULL CHECK (memory_bytes > 0),
    disk_bytes          bigint NOT NULL CHECK (disk_bytes >= 0),
    advertise_address   text NOT NULL,
    wg_public_key       text NOT NULL,
    wg_listen_port      integer NOT NULL CHECK (wg_listen_port BETWEEN 1 AND 65535),
    -- IPAM: one index per node gives its overlay /32 and its instance /24.
    -- Never reused while the record exists (records are kept after removal).
    ipam_index          integer NOT NULL CHECK (ipam_index > 0),
    overlay_address     text NOT NULL,
    instance_subnet     text NOT NULL,
    agent_version       text,
    os                  text,
    arch                text,
    -- Bumped (and NOTIFY'd) on every change to this node's desired state.
    generation          bigint NOT NULL DEFAULT 1,
    observed_generation bigint,
    last_report_at      timestamptz,
    usage               jsonb,
    wireguard           jsonb,
    join_token_id       uuid,
    joined_at           timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now(),
    removed_at          timestamptz
);
CREATE UNIQUE INDEX nodes_ipam_index_key ON nodes (ipam_index);
CREATE UNIQUE INDEX nodes_overlay_address_key ON nodes (overlay_address);
CREATE UNIQUE INDEX nodes_instance_subnet_key ON nodes (instance_subnet);
CREATE INDEX nodes_pool_hostname_idx ON nodes (pool, hostname, id);
CREATE INDEX nodes_active_idx ON nodes (id) WHERE status <> 'removed';

-- Operator-declared system workloads (kind `container`).
CREATE TABLE system_workloads (
    id                   uuid PRIMARY KEY,
    name                 text NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,39}$'),
    pool                 text NOT NULL
                         CHECK (pool IN ('system', 'edge', 'db-free', 'db-paid', 'compute', 'builder')),
    replicas             integer NOT NULL CHECK (replicas BETWEEN 0 AND 100),
    -- Spec generation: bumped on every spec change (rolling replacement).
    generation           bigint NOT NULL DEFAULT 1,
    spec                 jsonb NOT NULL,
    cpu_millis           bigint NOT NULL CHECK (cpu_millis > 0),
    memory_bytes         bigint NOT NULL CHECK (memory_bytes > 0),
    unschedulable_reason text,
    created_at           timestamptz NOT NULL DEFAULT now(),
    updated_at           timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX system_workloads_name_key ON system_workloads (name);

-- Placed instances. A node's desired state lists exactly its rows here.
CREATE TABLE instances (
    id               uuid PRIMARY KEY,
    workload_id      uuid NOT NULL REFERENCES system_workloads (id) ON DELETE CASCADE,
    node_id          uuid NOT NULL REFERENCES nodes (id),
    kind             text NOT NULL DEFAULT 'container' CHECK (kind IN ('container')),
    generation       bigint NOT NULL,
    spec             jsonb NOT NULL,
    cpu_millis       bigint NOT NULL,
    memory_bytes     bigint NOT NULL,
    desired_state    text NOT NULL DEFAULT 'running' CHECK (desired_state IN ('running', 'stopped')),
    -- When the current generation was assigned (rollout progress / timeout).
    generation_since timestamptz NOT NULL DEFAULT now(),
    -- Make-before-break: set while this instance waits for its replacement.
    replaced_by      uuid,
    retiring_since   timestamptz,
    -- Last state reported by the node agent.
    state            text NOT NULL DEFAULT 'pending'
                     CHECK (state IN ('pending', 'pulling', 'starting', 'running', 'stopping', 'stopped', 'failed')),
    state_generation bigint,
    message          text,
    restarts         integer NOT NULL DEFAULT 0,
    started_at       timestamptz,
    healthy          boolean,
    address          text,
    reported_at      timestamptz,
    created_at       timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT instances_retiring CHECK ((replaced_by IS NULL) = (retiring_since IS NULL))
);
CREATE INDEX instances_node_idx ON instances (node_id, id);
CREATE INDEX instances_workload_idx ON instances (workload_id, id);

-- Typed operations for one node, executed at most once.
CREATE TABLE operations (
    id              uuid PRIMARY KEY,
    node_id         uuid NOT NULL REFERENCES nodes (id),
    instance_id     uuid,
    kind            text NOT NULL CHECK (kind IN ('instance.restart')),
    params          jsonb NOT NULL,
    state           text NOT NULL DEFAULT 'pending'
                    CHECK (state IN ('pending', 'running', 'succeeded', 'failed')),
    message         text,
    result          jsonb,
    deadline        timestamptz NOT NULL,
    created_by_type text NOT NULL CHECK (created_by_type IN ('account', 'token', 'system')),
    created_by_id   uuid,
    created_by_name text NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    completed_at    timestamptz
);
CREATE INDEX operations_node_open_idx ON operations (node_id, id) WHERE state IN ('pending', 'running');
CREATE UNIQUE INDEX operations_open_restart_key ON operations (instance_id)
    WHERE state IN ('pending', 'running') AND kind = 'instance.restart';
CREATE INDEX operations_deadline_idx ON operations (deadline) WHERE state IN ('pending', 'running');
