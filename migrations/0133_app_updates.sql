-- What somebody said of an app's disks when they updated it, and the backup that the update waits for (contract
-- app-backups.md "Before an update").
CREATE TABLE app_updates (
    deployment_id  uuid    PRIMARY KEY REFERENCES deployments (id) ON DELETE CASCADE,
    without_backup boolean NOT NULL,
    -- Its disks went with a lost server, and it begins with empty ones.
    empty_disks    boolean NOT NULL DEFAULT false,
    -- NULL: nobody has asked for one yet. Without a foreign key: backups go before the deployments do.
    backup_id      uuid
);
