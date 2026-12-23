-- A rotation that does not interrupt the app (database.md "A rotation does not interrupt the app"):
-- the old keys stay valid next to the new ones until `previous_until`, or earlier, once nothing
-- that was started with the old value runs any more. The old password itself is not kept: only
-- its ClientKey (sealed as the current one, and moved as it is) and its verifier keys. Salt and
-- iterations are the current ones: the new password is minted with them, so one SCRAM exchange
-- checks both.
ALTER TABLE database_credentials
    ADD COLUMN previous_client_key_key_id text,
    ADD COLUMN previous_client_key_sealed bytea,
    ADD COLUMN previous_stored_key bytea,
    ADD COLUMN previous_server_key bytea,
    ADD COLUMN previous_until timestamptz,
    -- Environment id → the first `variables_version` that holds the new value. The old keys end
    -- when no instance, service runtime or open deployment of these took an older version.
    ADD COLUMN previous_waits jsonb,
    ADD CONSTRAINT database_credentials_previous CHECK (
        num_nulls(previous_client_key_key_id, previous_client_key_sealed, previous_stored_key,
                  previous_server_key, previous_until, previous_waits) IN (0, 6)
        AND (previous_waits IS NULL OR jsonb_typeof(previous_waits) = 'object'));
-- Maintenance looks for rotations to end.
CREATE INDEX database_credentials_previous_idx ON database_credentials (previous_until)
    WHERE previous_until IS NOT NULL;
