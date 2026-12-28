-- What the agent has made before (`data_api.sql`), as far as `changes.sql` and `messages.sql` need it.
DO $$BEGIN CREATE ROLE oxa_service NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END$$;
DO $$BEGIN CREATE ROLE migration NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END$$;
DO $$BEGIN CREATE ROLE app NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END$$;
CREATE SCHEMA extensions;
GRANT USAGE ON SCHEMA extensions TO PUBLIC;
CREATE EXTENSION citext SCHEMA extensions;
CREATE TABLE _platform.data_api (error text, error_at timestamptz);
CREATE FUNCTION _platform.data_api_exposed(schema oid) RETURNS boolean LANGUAGE sql STABLE
    AS $$SELECT $1 = 'public'::regnamespace$$;
CREATE FUNCTION _platform.data_api_changed() RETURNS void LANGUAGE sql AS $$SELECT pg_notify('pgrst', '')$$;
CREATE FUNCTION _platform.told() RETURNS event_trigger LANGUAGE plpgsql
    AS $$BEGIN PERFORM _platform.data_api_changed(); END$$;
CREATE EVENT TRIGGER told ON ddl_command_end EXECUTE FUNCTION _platform.told();
CREATE FUNCTION auth.uid() RETURNS uuid LANGUAGE sql STABLE
    AS $$SELECT nullif(current_setting('request.jwt.claims', true)::json ->> 'sub', '')::uuid$$;
ALTER DEFAULT PRIVILEGES GRANT ALL ON TABLES TO anon, authenticated, service_role;
ALTER DEFAULT PRIVILEGES IN SCHEMA _platform REVOKE ALL ON TABLES FROM PUBLIC;
CREATE PUBLICATION supabase_realtime;
