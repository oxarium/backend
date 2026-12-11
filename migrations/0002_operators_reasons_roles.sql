-- Iteration 1 close-out: instance operators, change reasons on approvals,
-- instance-level audit listing, and the grant function for the runtime role.

-- Instance operators manage servers. They are not workspace members by virtue
-- of the role.
CREATE TABLE operators (
    account_id      uuid PRIMARY KEY REFERENCES accounts (id) ON DELETE CASCADE,
    granted_at      timestamptz NOT NULL DEFAULT now(),
    granted_by_type text NOT NULL CHECK (granted_by_type IN ('account', 'token', 'system')),
    granted_by_id   uuid,
    granted_by_name text NOT NULL
);

-- An installation that already ran first-run setup: its setup account (the
-- first account) becomes the first operator.
INSERT INTO operators (account_id, granted_by_type, granted_by_name)
SELECT id, 'system', 'system' FROM accounts ORDER BY created_at, id LIMIT 1;

-- X-Change-Reason of the request that created an approval.
ALTER TABLE approvals ADD COLUMN reason text
    CONSTRAINT approvals_reason_length CHECK (reason IS NULL OR char_length(reason) <= 500);

-- Instance-level events (no workspace): `/v1/admin/audit`.
CREATE INDEX audit_events_instance_idx ON audit_events (id DESC) WHERE workspace_id IS NULL;
CREATE INDEX audit_events_instance_action_idx ON audit_events (action text_pattern_ops)
    WHERE workspace_id IS NULL;

-- Grants the API's runtime role exactly the DML it needs: read/write on the
-- application tables, SELECT + INSERT only on the audit log, nothing on the
-- migration bookkeeping, no DDL (it owns nothing, and gets no CREATE on the
-- schema). Run by the migration (owner) role after every migration; idempotent.
CREATE FUNCTION oxarium_grant_runtime(runtime_role name) RETURNS void
LANGUAGE plpgsql AS $$
DECLARE
    t record;
BEGIN
    IF runtime_role = current_user THEN
        RAISE EXCEPTION 'the runtime role must differ from the migration role';
    END IF;
    EXECUTE format('GRANT USAGE ON SCHEMA public TO %I', runtime_role);
    EXECUTE format('REVOKE CREATE ON SCHEMA public FROM %I', runtime_role);
    FOR t IN
        SELECT c.relname
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
    LOOP
        EXECUTE format('REVOKE ALL ON TABLE public.%I FROM %I', t.relname, runtime_role);
        IF t.relname = 'audit_events' THEN
            EXECUTE format('GRANT SELECT, INSERT ON TABLE public.%I TO %I', t.relname, runtime_role);
        ELSIF t.relname <> '_sqlx_migrations' THEN
            EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.%I TO %I', t.relname, runtime_role);
        END IF;
    END LOOP;
END;
$$;
REVOKE ALL ON FUNCTION oxarium_grant_runtime(name) FROM PUBLIC;
