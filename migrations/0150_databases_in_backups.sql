-- The databases of apps in the same backups as their disks (contract app-backups.md "Model").

-- Those that are in it: `service`, and `bytes` and `disk_bytes` when they are known. NULL: one from before, without any.
ALTER TABLE app_backups ADD COLUMN databases jsonb;

ALTER TABLE app_restores
    -- Those that come back: `service` and `new`, and once the app uses them `old`, whose place each has taken. Both are
    -- rows of `app_databases`.
    ADD COLUMN databases jsonb NOT NULL DEFAULT '[]',
    -- Since when it does. No container from before runs by then.
    ADD COLUMN databases_at timestamptz;

ALTER TABLE app_databases
    -- The restore that fills it. Nobody is led there before the app starts with it.
    ADD COLUMN filled_by uuid,
    -- For an app without disks: since when it has backups.
    ADD COLUMN backed_up_since timestamptz NOT NULL DEFAULT now(),
    ADD CONSTRAINT app_databases_filled CHECK (filled_by IS NULL OR locked_at IS NOT NULL);
