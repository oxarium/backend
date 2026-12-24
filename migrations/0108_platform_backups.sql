-- The platform's own backup (self-host.md "The platform's own backup, and a lost server").
-- Every attempt of `oxarium-backend platform-backup`: a good one has its object and bytes, a failed
-- one its error. `fingerprint` is what was saved (the newest audit event and the databases' rows):
-- a run ends at once when it equals the last good one's and that one is younger than 24 hours.
CREATE TABLE platform_backups (
    id          uuid PRIMARY KEY DEFAULT uuidv7(),
    started_at  timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz,
    trigger     text NOT NULL CHECK (trigger IN ('timer', 'now', 'file')),
    object_key  text,
    bytes       bigint CHECK (bytes >= 0),
    key_id      text CHECK (key_id ~ '^[0-9a-f]{16}$'),
    fingerprint text,
    error       text CHECK (char_length(error) <= 2000),
    CHECK (error IS NULL OR object_key IS NULL)
);
CREATE INDEX platform_backups_started_idx ON platform_backups (started_at DESC);

-- The installation itself, one row: its id and epoch (`recover` raises the epoch; a server with a
-- lower one stops backing itself up, and its databases' WAL archiving and base backups, from
-- `superseded_at`), and whether an admin said the recovery key is kept safe.
CREATE TABLE platform_installation (
    singleton        boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    id               uuid NOT NULL DEFAULT uuidv7(),
    epoch            bigint NOT NULL DEFAULT 1 CHECK (epoch >= 1),
    -- Made by every recover: two restores of one backup at the same epoch tell each other apart.
    restore_id       uuid,
    recovered_at     timestamptz,
    recovered_from   timestamptz,
    superseded_at    timestamptz,
    superseded_epoch bigint,
    key_id           text CHECK (key_id ~ '^[0-9a-f]{16}$'),
    key_confirmed_at timestamptz,
    key_confirmed_by uuid REFERENCES accounts (id) ON DELETE SET NULL,
    -- Since when backups to the bucket are late (platform.backup_late was sent); NULL: on time.
    backup_late_at   timestamptz
);
INSERT INTO platform_installation DEFAULT VALUES;
