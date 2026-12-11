-- Database roles for the control plane (idempotent; run as a superuser or the
-- database owner on every deploy, before the API starts):
--
--   psql "postgres://<superuser>@<host>/<database>" -v ON_ERROR_STOP=1 \
--     -v owner_password="$POSTGRES_OWNER_PASSWORD" -v app_password="$POSTGRES_APP_PASSWORD" \
--     -f scripts/db-roles.sql
--
-- paas_owner  owns the database and every schema object; the API connects
--             with it only to run migrations (MIGRATION_DATABASE_URL).
-- paas_app    the API's runtime role (DATABASE_URL): no DDL. After migrating,
--             the API grants it SELECT/INSERT/UPDATE/DELETE on application
--             tables and only SELECT/INSERT on audit_events
--             (paas_grant_runtime(), migration 0002).
--
-- Existing objects owned by another role (e.g. an earlier single-role setup)
-- are handed to paas_owner.

SELECT 'CREATE ROLE paas_owner LOGIN' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'paas_owner')
\gexec
SELECT 'CREATE ROLE paas_app LOGIN' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'paas_app')
\gexec

ALTER ROLE paas_owner WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'owner_password';
ALTER ROLE paas_app WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT PASSWORD :'app_password';
ALTER DATABASE :"DBNAME" OWNER TO paas_owner;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM paas_app;

DO $$
DECLARE
    r record;
BEGIN
    FOR r IN
        SELECT format('ALTER TABLE public.%I OWNER TO paas_owner', c.relname) AS cmd
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')
          AND pg_get_userbyid(c.relowner) <> 'paas_owner'
          AND NOT (c.relkind = 'S' AND EXISTS (SELECT FROM pg_depend d WHERE d.objid = c.oid AND d.deptype IN ('a', 'i')))
    LOOP
        EXECUTE r.cmd;
    END LOOP;
    FOR r IN
        SELECT format('ALTER %s public.%I(%s) OWNER TO paas_owner',
                      CASE p.prokind WHEN 'p' THEN 'PROCEDURE' ELSE 'FUNCTION' END,
                      p.proname, pg_get_function_identity_arguments(p.oid)) AS cmd
        FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'public' AND pg_get_userbyid(p.proowner) <> 'paas_owner'
    LOOP
        EXECUTE r.cmd;
    END LOOP;
    FOR r IN
        SELECT format('ALTER TYPE public.%I OWNER TO paas_owner', t.typname) AS cmd
        FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
        WHERE n.nspname = 'public' AND t.typtype IN ('e', 'd', 'c', 'r')
          AND (t.typrelid = 0 OR (SELECT relkind FROM pg_class WHERE oid = t.typrelid) = 'c')
          AND pg_get_userbyid(t.typowner) <> 'paas_owner'
    LOOP
        EXECUTE r.cmd;
    END LOOP;
END
$$;
