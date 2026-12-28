-- Commands in sandboxes (contract sandboxes.md "Commands"), in the same table as those in the containers of services:
-- the way to a server and back is one, and so is what is kept of them. In a sandbox there are two more kinds of
-- operations: one asks for what a command has printed that runs on, or ends it, and one takes a file in or out.
--
-- A command that runs on is `settled` and has not ended: its server has started it, which is all that was to be heard
-- of the operation, and tells its end with the sandbox.
ALTER TABLE service_commands
    ALTER COLUMN service_id DROP NOT NULL,
    ALTER COLUMN created_by_id DROP NOT NULL,
    -- In place of a service. `instance_id` says the same then.
    ADD COLUMN sandbox_id uuid REFERENCES sandboxes (id) ON DELETE CASCADE,
    -- The operation that its server gets.
    ADD COLUMN kind text NOT NULL DEFAULT 'instance.exec'
        CHECK (kind IN ('instance.exec', 'sandbox.command', 'sandbox.file')),
    -- Its server may start it for so long after it was asked for: longer in a sandbox that does not run yet.
    ADD COLUMN start_s integer NOT NULL DEFAULT 30,
    -- The disk of its sandbox was full when it ended.
    ADD COLUMN disk_full boolean NOT NULL DEFAULT false,
    DROP CONSTRAINT service_commands_created_by_type_check,
    ADD CONSTRAINT service_commands_created_by_type_check
        CHECK (created_by_type IN ('account', 'token', 'app')) NOT VALID,
    -- `app`: the project's own code.
    ADD CONSTRAINT service_commands_created_by CHECK ((created_by_id IS NULL) = (created_by_type = 'app')) NOT VALID,
    ADD CONSTRAINT service_commands_place CHECK (
        (service_id IS NOT NULL AND sandbox_id IS NULL AND kind = 'instance.exec')
        OR (service_id IS NULL AND sandbox_id IS NOT NULL AND sandbox_id = instance_id)) NOT VALID;
ALTER TABLE service_commands VALIDATE CONSTRAINT service_commands_created_by_type_check;
ALTER TABLE service_commands VALIDATE CONSTRAINT service_commands_created_by;
ALTER TABLE service_commands VALIDATE CONSTRAINT service_commands_place;
CREATE INDEX service_commands_sandbox_idx ON service_commands (sandbox_id) WHERE sandbox_id IS NOT NULL;
