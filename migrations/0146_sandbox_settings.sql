-- What all sandboxes of a server may have together is set like the rest (contract self-host.md "Settings after install").
ALTER TABLE instance_settings
    DROP CONSTRAINT instance_settings_settings_group_check,
    ADD CONSTRAINT instance_settings_settings_group_check
        CHECK (settings_group IN ('smtp', 'storage', 'oauth', 'telegram', 'analytics', 'sandboxes'));
