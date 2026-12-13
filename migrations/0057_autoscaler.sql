-- Pool autoscaler (iteration 8, contract fleet-protocol.md "Pool autoscaler").
-- provider_nodes: each machine the autoscaler asked a provider driver for,
-- from the request to its release. Nodes joined by hand never appear here.
CREATE TABLE provider_nodes (
    id            uuid PRIMARY KEY,
    pool          text NOT NULL,
    size          text NOT NULL,
    spot          boolean NOT NULL DEFAULT false,
    driver        text NOT NULL,
    provider_id   text,
    join_token_id uuid NOT NULL,
    node_id       uuid REFERENCES nodes (id),
    status        text NOT NULL
                  CHECK (status IN ('requested', 'joined', 'releasing', 'released', 'failed', 'expired')),
    error         text,
    -- joined: since when nothing has been placed on the node.
    idle_since    timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX provider_nodes_open_idx ON provider_nodes (pool)
    WHERE status IN ('requested', 'joined', 'releasing');
CREATE INDEX provider_nodes_recent_idx ON provider_nodes (pool, updated_at);

-- Since when each pool has shown `add_node` (the signal must hold 5 minutes).
CREATE TABLE autoscale_pools (
    pool           text PRIMARY KEY,
    add_node_since timestamptz
);
