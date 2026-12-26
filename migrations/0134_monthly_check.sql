-- The monthly check of the backups of an app's disks, and since when they are due (contract app-backups.md).

-- A check reads from the storage, for hours when there is much, and nobody waits for it. So a server has one of them
-- beside the backup or the restore that it is at.
DROP INDEX operations_open_disks_key;
CREATE UNIQUE INDEX operations_open_disks_key ON operations (node_id)
    WHERE kind IN ('disks.backup', 'disks.restore') AND state IN ('pending', 'running');
CREATE UNIQUE INDEX operations_open_check_key ON operations (node_id)
    WHERE kind = 'disks.check' AND state IN ('pending', 'running');

-- Since when a disk is one of those that are backed up. No backup of it is late before that.
ALTER TABLE service_volumes ADD COLUMN backed_up_since timestamptz NOT NULL DEFAULT now();
