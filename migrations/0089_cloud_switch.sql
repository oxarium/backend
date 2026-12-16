-- When `oxarium-backend cloud-switch` put the workspaces made with platform billing off on
-- `enterprise` (cloud-operations.md section 6). Set once; a second run only reports it.
ALTER TABLE platform_meter_state ADD COLUMN cloud_switched_at timestamptz;
