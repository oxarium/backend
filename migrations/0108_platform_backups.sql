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
    backup_late_at   timestamptz,
    -- Since when a bucket is configured (the hourly sweep keeps it): 24 h without a good backup
    -- count from here when there was none yet.
    bucket_since     timestamptz
);
INSERT INTO platform_installation DEFAULT VALUES;

-- Since when a database's backups go where they go now, when that came or changed after the
-- database was made (db/storage.rs); its first backup there has 26 hours before anybody is alerted.
ALTER TABLE databases ADD COLUMN backup_since timestamptz;

-- recover (self-host.md "Getting a server back"): a database that no backup in the bucket can
-- bring back says so instead of waiting in the restore queue.
ALTER TABLE databases DROP CONSTRAINT databases_status_message_check;
ALTER TABLE databases ADD CONSTRAINT databases_status_message_check CHECK (status_message IN
    ('node_down', 'provision_failed', 'restore_failed', 'image_pull_failed', 'unschedulable', 'no_backup'));
