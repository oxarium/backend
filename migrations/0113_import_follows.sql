-- What an import still needs of its source after the cutover (migration.md "After the cutover"). The browsers go
-- on there until the app's address leads here, so the import looks once a minute what became of the sessions that
-- came along and that nobody has used here, for a day at most. The connection is sealed for this row (AAD =
-- workspace id + import id); in `imports` it is erased with the cutover. Whatever ends the looks deletes the row,
-- and so does the end of the project or the workspace. No platform backup holds it.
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
    -- round all accounts for which a session waits here: this is the one that they came to.
    round_after   uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000',
    -- Sessions that got a newer token, and that ended at the source before anybody used them here.
    renewed       bigint NOT NULL DEFAULT 0,
    ended         bigint NOT NULL DEFAULT 0
);
