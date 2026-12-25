-- What an import still needs of its source after the cutover (migration.md "After the cutover"). The browsers go
-- on there until the app's address leads here, and get newer refresh tokens; the import looks for these once a
-- minute, for a day at most. The connection is sealed for this row (AAD = workspace id + import id); in `imports`
-- it is erased with the cutover. Whatever ends the looks deletes the row, and so does the end of the project or
-- the workspace. No platform backup holds it.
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
    -- Whoever signed out at the source, was banned or deleted there gets no newer token. So the looks also go
    -- round everybody who has a session from there: this is the account that they came to.
    round_after   uuid NOT NULL,
    -- Sessions that the cutover brought; since then got a newer token, were new, and ended at the source.
    brought       bigint NOT NULL,
    renewed       bigint NOT NULL DEFAULT 0,
    opened        bigint NOT NULL DEFAULT 0,
    ended         bigint NOT NULL DEFAULT 0
);
