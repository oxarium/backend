-- What each test's database has of a project's own.
DO $$BEGIN CREATE ROLE anon NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END$$;
DO $$BEGIN CREATE ROLE authenticated NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END$$;
DO $$BEGIN CREATE ROLE service_role NOLOGIN BYPASSRLS; EXCEPTION WHEN duplicate_object THEN NULL; END$$;
DO $$BEGIN CREATE ROLE test_owner NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END$$;
REVOKE ALL ON pg_prepared_statements FROM PUBLIC;
REVOKE ALL ON FUNCTION pg_prepared_statement() FROM PUBLIC;
CREATE SCHEMA IF NOT EXISTS _platform;
CREATE OR REPLACE FUNCTION _platform.data_api_version() RETURNS text LANGUAGE sql AS $$SELECT 'e:1'$$;
CREATE SCHEMA IF NOT EXISTS auth;
GRANT USAGE ON SCHEMA auth TO anon, authenticated, service_role;
