-- Output of `build` instances is stored with their deployment. A build
-- instance has no environment or deployment of its own (it belongs to its
-- row in `builds`), so the removal trigger of 0011 skipped it and its last
-- chunks, which arrive after the build ended, had no owner.
CREATE OR REPLACE FUNCTION remember_removed_instance() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.environment_id IS NOT NULL THEN
        INSERT INTO removed_instances (id, node_id, environment_id, service_id, deployment_id, kind, one_off)
        VALUES (OLD.id, OLD.node_id, OLD.environment_id, OLD.service_id, OLD.deployment_id, OLD.kind, OLD.one_off)
        ON CONFLICT (id) DO NOTHING;
    ELSIF OLD.kind = 'build' THEN
        INSERT INTO removed_instances (id, node_id, environment_id, service_id, deployment_id, kind, one_off)
        SELECT OLD.id, OLD.node_id, b.environment_id, NULL, b.deployment_id, OLD.kind, false
        FROM builds b WHERE b.instance_id = OLD.id
        ON CONFLICT (id) DO NOTHING;
    END IF;
    RETURN OLD;
END $$;
