-- Analytics v2 shards (contract insights.md "Shards"): the oxa-analytics instances, and which
-- one owns each environment's events. Self-host has one shard, registered at start.
CREATE TABLE analytics_shards (
    id                uuid PRIMARY KEY,
    name              text NOT NULL UNIQUE CHECK (char_length(name) BETWEEN 1 AND 63),
    -- unix:<path>, or http(s)://<host>:<port> on a private network.
    url               text NOT NULL UNIQUE CHECK (char_length(url) <= 300),
    region            text NOT NULL DEFAULT '' CHECK (char_length(region) <= 40),
    state             text NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'draining', 'down', 'retired')),
    capacity_bytes    bigint NOT NULL CHECK (capacity_bytes > 0),
    capacity_events_s integer NOT NULL CHECK (capacity_events_s > 0),
    -- The bearer token, sealed with ENCRYPTION_KEY (AAD: the shard id); none for a Unix socket.
    token_key_id      text,
    token_sealed      bytea,
    -- The certificate fingerprint pinned at the first health check (https only).
    tls_sha256        text,
    -- The last health answer (version, disk, staged rows, events per second, PSS, last flush/upload).
    health            jsonb NOT NULL DEFAULT '{}'::jsonb,
    last_seen_at      timestamptz,
    created_at        timestamptz NOT NULL DEFAULT now(),
    CHECK ((token_key_id IS NULL) = (token_sealed IS NULL))
);

CREATE TABLE analytics_placements (
    environment_id  uuid PRIMARY KEY REFERENCES environments (id) ON DELETE CASCADE,
    shard_id        uuid NOT NULL REFERENCES analytics_shards (id),
    state           text NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'moving')),
    target_shard_id uuid REFERENCES analytics_shards (id),
    phase           text CHECK (phase IN ('copying', 'sealing', 'flipped')),
    -- Goes up when the environment changes shard: replicas reload their map.
    version         bigint NOT NULL DEFAULT 1,
    updated_at      timestamptz NOT NULL DEFAULT now(),
    CHECK ((state = 'moving') = (target_shard_id IS NOT NULL AND phase IS NOT NULL)),
    CHECK (target_shard_id IS DISTINCT FROM shard_id)
);
CREATE INDEX analytics_placements_shard_idx ON analytics_placements (shard_id);
CREATE INDEX analytics_placements_target_idx ON analytics_placements (target_shard_id) WHERE target_shard_id IS NOT NULL;
