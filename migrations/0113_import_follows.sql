-- What an import still needs of its source after the cutover (migration.md "Sessions"). The browsers go on
-- there until the app's address leads here, and get newer refresh tokens; the import looks for these once a
-- minute, for a day at most. The connection is sealed as in `imports` (AAD = import id), where it is erased
-- with the cutover. Deleting the row erases it here.
CREATE TABLE import_follows (
    import_id     uuid PRIMARY KEY REFERENCES imports (id) ON DELETE CASCADE,
    source_key_id text NOT NULL,
    source_sealed bytea NOT NULL,
    until         timestamptz NOT NULL DEFAULT now() + interval '24 hours',
    -- The source has not answered since.
    silent_since  timestamptz,
    -- When the next look begins. One that is under way is over before that.
    due_at        timestamptz NOT NULL DEFAULT now(),
    -- Ids of the source's `auth.refresh_tokens`: the highest one seen, and the one after which the next look
    -- reads. It reads what the last one saw again: a transaction may end after one that began later.
    seen_id       bigint NOT NULL,
    after_id      bigint NOT NULL,
    -- Sessions that the cutover brought, that got a newer token since, and that were new since.
    brought       bigint NOT NULL,
    renewed       bigint NOT NULL DEFAULT 0,
    opened        bigint NOT NULL DEFAULT 0
);
