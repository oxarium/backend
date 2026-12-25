-- The first label of an app's default hostname (compute.md "Hostnames, domains and TLS"), unique on this
-- instance. Production's service `web-admin` and the service `web` of a preview named `admin` make the
-- same one: production's has it, whichever came first, and the preview's gets one with a hash.
ALTER TABLE service_runtimes ADD COLUMN label text;
CREATE UNIQUE INDEX service_runtimes_label_key ON service_runtimes (label);

-- `form` 0 is the everyday label of a preview, cut and hashed where it would be longer than DNS allows;
-- 1 to 3 have longer hashes, for when the one before is somebody else's. Production's has one form.
CREATE FUNCTION app_label(service text, environment text, kind text, project_ref text, form integer) RETURNS text
LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE
    hash text;
    head text;
BEGIN
    IF kind = 'production' THEN
        RETURN concat_ws('-', service, project_ref);
    END IF;
    IF form = 0 AND length(concat_ws('-', service, environment, project_ref)) <= 63 THEN
        RETURN concat_ws('-', service, environment, project_ref);
    END IF;
    IF form = 0 THEN
        hash := left(encode(sha256(convert_to(environment, 'UTF8')), 'hex'), 6);
    ELSE
        hash := left(encode(sha256(convert_to(concat_ws('/', service, environment), 'UTF8')), 'hex'), 4 + 4 * form);
    END IF;
    head := left(environment, greatest(0, 63 - length(concat_ws('-', service, '', hash, project_ref))));
    RETURN concat_ws('-', service, nullif(rtrim(head, '-'), ''), hash, project_ref);
END $$;

-- The label that a service has, or would get, in an environment.
CREATE FUNCTION free_app_label(of_service uuid, of_environment uuid, first_form integer) RETURNS text
LANGUAGE plpgsql STABLE AS $$
DECLARE
    wanted     text;
    production boolean;
BEGIN
    FOR form IN first_form .. 3 LOOP
        SELECT app_label(s.name, e.name, e.kind, p.ref, form), e.kind = 'production' INTO STRICT wanted, production
          FROM services s, environments e JOIN projects p ON p.id = e.project_id
         WHERE s.id = of_service AND e.id = of_environment;
        IF production OR NOT EXISTS (SELECT FROM service_runtimes r WHERE r.label = wanted
                                        AND (r.service_id, r.environment_id) <> (of_service, of_environment)) THEN
            RETURN wanted;
        END IF;
    END LOOP;
    RAISE EXCEPTION 'every label of service % in environment % is taken', of_service, of_environment;
END $$;

DO $$
DECLARE
    runtime record;
BEGIN
    FOR runtime IN SELECT r.id, r.service_id, r.environment_id
                     FROM service_runtimes r JOIN environments e ON e.id = r.environment_id
                    ORDER BY e.kind = 'production' DESC, r.created_at, r.id LOOP
        UPDATE service_runtimes SET label = free_app_label(runtime.service_id, runtime.environment_id, 0)
         WHERE id = runtime.id;
    END LOOP;
END $$;
ALTER TABLE service_runtimes ALTER COLUMN label SET NOT NULL;

CREATE FUNCTION service_runtimes_label() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    -- `ON CONFLICT DO NOTHING` comes by here with a runtime that is there already.
    SELECT r.label INTO NEW.label FROM service_runtimes r
     WHERE r.environment_id = NEW.environment_id AND r.service_id = NEW.service_id;
    IF NEW.label IS NOT NULL THEN
        RETURN NEW;
    END IF;
    -- Two that want the same label at the same moment take turns.
    PERFORM pg_advisory_xact_lock(hashtextextended('service_runtimes.label:' || NEW.project_id, 0));
    NEW.label := free_app_label(NEW.service_id, NEW.environment_id, 0);
    -- Only production's can be somebody else's: that preview moves. (Its own runtime, made by
    -- somebody else a moment ago, keeps it.)
    UPDATE service_runtimes r SET label = free_app_label(r.service_id, r.environment_id, 1)
     WHERE r.label = NEW.label AND (r.service_id, r.environment_id) <> (NEW.service_id, NEW.environment_id);
    RETURN NEW;
END $$;
CREATE TRIGGER service_runtimes_label
    BEFORE INSERT ON service_runtimes
    FOR EACH ROW EXECUTE FUNCTION service_runtimes_label();
