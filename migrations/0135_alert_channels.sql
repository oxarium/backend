-- Alerts to Discord, Slack and any webhook, and news that is not a fault
-- (contract insights.md "Alerts", "More ways to be told").

ALTER TABLE alert_channels DROP CONSTRAINT alert_channels_type_check;
ALTER TABLE alert_channels
    ADD CONSTRAINT alert_channels_type_check CHECK (type IN ('email', 'telegram', 'discord', 'slack', 'webhook')),
    -- discord, slack, webhook: the address. Whoever has it can write there, so it is sealed, and
    -- `url_hint` is all that is ever shown of it.
    ADD COLUMN url_key_id text,
    ADD COLUMN url_sealed bytea,
    ADD COLUMN url_hint text,
    -- webhook: the key of its signatures, sealed.
    ADD COLUMN secret_key_id text,
    ADD COLUMN secret_sealed bytea,
    -- News: a deployment of production went live, somebody waits for an approval.
    ADD COLUMN deployments boolean NOT NULL DEFAULT false,
    ADD COLUMN approvals boolean NOT NULL DEFAULT false,
    -- What went wrong with the last message (`{code, status, at}`); NULL once one has arrived.
    ADD COLUMN last_error jsonb,
    -- Messages that did not fit into the queue any more; the next one says how many.
    ADD COLUMN missed integer NOT NULL DEFAULT 0,
    ADD CONSTRAINT alert_channels_address_check
        CHECK ((type IN ('discord', 'slack', 'webhook')) = (url_sealed IS NOT NULL)
               AND (type = 'webhook') = (secret_sealed IS NOT NULL));

-- Messages on their way, the oldest of a channel first: what they say, never an address or a key.
CREATE TABLE alert_messages (
    id         uuid PRIMARY KEY,
    channel_id uuid NOT NULL REFERENCES alert_channels (id) ON DELETE CASCADE,
    message    jsonb NOT NULL,
    tries      integer NOT NULL DEFAULT 0,
    -- When it may be sent; while somebody sends it, when somebody else may.
    next_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX alert_messages_channel_idx ON alert_messages (channel_id, id);

-- Whether the channels that want to know have been told. What is older than this counts as told.
ALTER TABLE deployments ADD COLUMN told boolean NOT NULL DEFAULT true;
ALTER TABLE deployments ALTER COLUMN told SET DEFAULT false;
CREATE INDEX deployments_untold_idx ON deployments (id) WHERE status = 'ready' AND NOT told;
ALTER TABLE approvals ADD COLUMN told boolean NOT NULL DEFAULT true;
ALTER TABLE approvals ALTER COLUMN told SET DEFAULT false;
CREATE INDEX approvals_untold_idx ON approvals (id) WHERE status = 'pending' AND NOT told;
