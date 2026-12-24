-- The database both servers read in the measurement (data/bench/compare.sh): the roles as a
-- project has them, RLS on every table, a policy that lets anon read.
CREATE ROLE anon NOLOGIN;
CREATE ROLE authenticated NOLOGIN;
CREATE ROLE service_role NOLOGIN;
CREATE ROLE authenticator LOGIN NOINHERIT;
GRANT anon, authenticated, service_role TO authenticator;
CREATE ROLE bench_owner NOLOGIN;

CREATE SCHEMA bench AUTHORIZATION bench_owner;
GRANT USAGE ON SCHEMA bench TO anon, authenticated, service_role;
CREATE TABLE bench.items (id int8 PRIMARY KEY, name text NOT NULL, n int NOT NULL);
INSERT INTO bench.items SELECT g, 'item ' || g, g % 100 FROM generate_series(1, 100000) g;
CREATE TABLE bench.authors (id int8 PRIMARY KEY, name text NOT NULL);
INSERT INTO bench.authors SELECT g, 'author ' || g FROM generate_series(1, 1000) g;
CREATE TABLE bench.books (id int8 PRIMARY KEY, author_id int8 NOT NULL REFERENCES bench.authors, title text NOT NULL);
INSERT INTO bench.books SELECT g, g % 1000 + 1, 'book ' || g FROM generate_series(1, 10000) g;
CREATE INDEX ON bench.books (author_id);
ALTER TABLE bench.items ENABLE ROW LEVEL SECURITY;
ALTER TABLE bench.authors ENABLE ROW LEVEL SECURITY;
ALTER TABLE bench.books ENABLE ROW LEVEL SECURITY;
CREATE POLICY read ON bench.items FOR SELECT USING (true);
CREATE POLICY read ON bench.authors FOR SELECT USING (true);
CREATE POLICY read ON bench.books FOR SELECT USING (true);
GRANT SELECT ON ALL TABLES IN SCHEMA bench TO anon, authenticated, service_role;

-- What the platform gives every database with the API on (plan::EMBED_TOO_LARGE_SQL).
CREATE SCHEMA auth;
GRANT USAGE ON SCHEMA auth TO anon, authenticated, service_role;
CREATE OR REPLACE FUNCTION auth.data_api_embed_too_large()
RETURNS pg_catalog.json LANGUAGE plpgsql STABLE PARALLEL SAFE SET search_path = pg_catalog, pg_temp AS $f$ BEGIN
RAISE EXCEPTION USING ERRCODE = '54000', MESSAGE = 'embedded result too large: select fewer rows or columns, or give the database more memory';
END $f$;
REVOKE ALL ON FUNCTION auth.data_api_embed_too_large() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth.data_api_embed_too_large() TO anon, authenticated, service_role;

CREATE SCHEMA _platform;
CREATE FUNCTION _platform.data_api_version() RETURNS text LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp AS $$SELECT 'e:1'$$;
REVOKE ALL ON FUNCTION _platform.data_api_version() FROM PUBLIC;
GRANT USAGE ON SCHEMA _platform TO authenticator;
GRANT EXECUTE ON FUNCTION _platform.data_api_version() TO authenticator;
ANALYZE;
