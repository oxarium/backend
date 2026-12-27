-- Disks of a project's own services (contract compute.md "Disks").
ALTER TABLE projects
    -- What `project_apps` says of an app: its containers end for a backup and start again, and once a month the newest
    -- backup is read.
    ADD COLUMN stop_for_backup boolean NOT NULL DEFAULT false,
    ADD COLUMN check_backups boolean NOT NULL DEFAULT true;

ALTER TABLE app_restores
    -- Nobody has chosen a backup: it is the newest one there is. What its server says of it is in `backup_id` later.
    ADD COLUMN newest boolean NOT NULL DEFAULT false;
