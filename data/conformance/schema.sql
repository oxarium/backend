-- The database both servers read in the conformance run (data/conformance/compare.sh): the roles as
-- a project has them, RLS on every table with a policy that lets anon read, and the kinds of
-- columns and relationships the planner meets.
CREATE ROLE anon NOLOGIN;
CREATE ROLE authenticated NOLOGIN;
CREATE ROLE service_role NOLOGIN;
CREATE ROLE authenticator LOGIN NOINHERIT;
GRANT anon, authenticated, service_role TO authenticator;
CREATE ROLE api_owner NOLOGIN;

CREATE SCHEMA api AUTHORIZATION api_owner;
GRANT USAGE ON SCHEMA api TO anon, authenticated, service_role;

-- Extensions where a project's database has them, and where both servers look for them.
CREATE SCHEMA extensions;
GRANT USAGE ON SCHEMA extensions TO PUBLIC;
CREATE EXTENSION citext WITH SCHEMA extensions;
CREATE EXTENSION hstore WITH SCHEMA extensions;
CREATE EXTENSION ltree WITH SCHEMA extensions;
CREATE EXTENSION pg_trgm WITH SCHEMA extensions;
CREATE EXTENSION unaccent WITH SCHEMA extensions;

CREATE TYPE api.address AS (street text, city text, zip text);

CREATE TABLE api.authors (
    id int8 PRIMARY KEY,
    name text NOT NULL,
    born date,
    alive bool,
    rating numeric(4, 2),
    tags text[],
    scores int[],
    meta jsonb,
    nick text,
    address api.address,
    "Display Name" text
);
INSERT INTO api.authors
SELECT g,
       (ARRAY['Ada', 'Bo', 'Cleo', 'Dag', 'Eve', 'Finn', 'Gus', 'Hana', 'Ivo', 'Juno'])[1 + (g - 1) % 10]
           || CASE WHEN g > 10 THEN ' ' || g ELSE '' END,
       CASE WHEN g % 7 = 0 THEN NULL ELSE date '1950-01-01' + g * 400 END,
       CASE g % 3 WHEN 0 THEN NULL WHEN 1 THEN true ELSE false END,
       CASE WHEN g % 5 = 0 THEN NULL ELSE (g * 37 % 500) / 100.0 END,
       CASE g % 4 WHEN 0 THEN ARRAY['poetry', 'prose'] WHEN 1 THEN ARRAY['drama'] WHEN 2 THEN ARRAY['essay', 'poetry']
                  ELSE ARRAY[]::text[] END,
       ARRAY[g % 3, g % 5, g],
       jsonb_build_object('kind', (ARRAY['novelist', 'poet', 'critic'])[1 + g % 3], 'score', g % 10,
                          'nested', jsonb_build_object('deep', 'v' || g), 'list', jsonb_build_array(g, g * 2)),
       CASE WHEN g % 4 = 0 THEN NULL ELSE 'n' || (g % 6) END,
       ROW('Street ' || g, (ARRAY['Paris', 'Oslo', 'Lima'])[1 + g % 3], lpad(g::text, 5, '0'))::api.address,
       'Author "' || g || '" ünïcode'
FROM generate_series(1, 20) g;

CREATE TABLE api.author_profiles (author_id int8 PRIMARY KEY REFERENCES api.authors, bio text, site text);
INSERT INTO api.author_profiles SELECT g, 'bio of ' || g, CASE WHEN g % 2 = 0 THEN 'https://example.com/' || g END
FROM generate_series(1, 20, 3) g;

CREATE TABLE api.books (
    id int8 PRIMARY KEY,
    author_id int8 NOT NULL REFERENCES api.authors,
    title text NOT NULL,
    published int,
    price numeric(8, 2),
    pages int4range,
    sold tstzrange,
    doc tsvector,
    data json,
    isbn text UNIQUE
);
INSERT INTO api.books
SELECT g, 1 + (g * 7) % 18,
       (ARRAY['The black cat', 'A dog and a cat', 'Cats of the sea', 'Running dogs', 'The quiet house',
              'Old houses', 'Sea and sky', 'Black and white'])[1 + g % 8] || ' ' || g,
       CASE WHEN g % 9 = 0 THEN NULL ELSE 1990 + g % 30 END,
       (g * 13 % 4000) / 100.0 + 0.5,
       int4range(g * 10, g * 10 + 100 + g % 50),
       tstzrange(timestamptz '2020-01-01 00:00:00+00' + g * interval '9 days',
                 timestamptz '2020-01-01 00:00:00+00' + g * interval '9 days' + interval '30 days'),
       to_tsvector('english', (ARRAY['The black cat', 'A dog and a cat', 'Cats of the sea', 'Running dogs',
                                     'The quiet house', 'Old houses', 'Sea and sky', 'Black and white'])[1 + g % 8]),
       json_build_object('g', g, 'even', g % 2 = 0),
       'isbn-' || lpad(g::text, 4, '0')
FROM generate_series(1, 60) g;
CREATE INDEX ON api.books (author_id);

CREATE TABLE api.publishers (id int8 PRIMARY KEY, name text NOT NULL, country text);
INSERT INTO api.publishers VALUES (1, 'North', 'NO'), (2, 'South', NULL), (3, 'East', 'JP'), (4, 'West', 'US'), (5, 'Nobody', 'FR');

CREATE TABLE api.book_publishers (
    book_id int8 REFERENCES api.books,
    publisher_id int8 REFERENCES api.publishers,
    since int,
    PRIMARY KEY (book_id, publisher_id)
);
INSERT INTO api.book_publishers SELECT g, 1 + g % 4, 2000 + g % 20 FROM generate_series(1, 60) g;
INSERT INTO api.book_publishers SELECT g, 1 + (g + 1) % 4, 2010 FROM generate_series(1, 60, 5) g;

CREATE TABLE api.editions (id int8 PRIMARY KEY, book_id int8 NOT NULL REFERENCES api.books, number int NOT NULL, year int);
INSERT INTO api.editions SELECT g, 1 + g % 30, 1 + g / 30, 2000 + g % 24 FROM generate_series(1, 90) g;

CREATE TABLE api.reviews (
    id int8 PRIMARY KEY,
    book_id int8 NOT NULL REFERENCES api.books,
    reviewer_id int8 NOT NULL REFERENCES api.authors,
    editor_id int8 REFERENCES api.authors,
    stars int,
    body text
);
INSERT INTO api.reviews
SELECT g, 1 + g % 60, 1 + (g * 3) % 20, CASE WHEN g % 3 = 0 THEN NULL ELSE 1 + (g * 5) % 20 END, 1 + g % 5,
       'review ' || g || CASE WHEN g % 4 = 0 THEN ' with "quotes", commas and (parens)' ELSE '' END
FROM generate_series(1, 40) g;

CREATE TABLE api."Weird Names" ("Some Col" int PRIMARY KEY, "a.b" text, "with""quote" text, "UPPER" int);
INSERT INTO api."Weird Names" VALUES (1, 'one', 'q1', 10), (2, 'two', NULL, 20), (3, NULL, 'q3', NULL);

CREATE VIEW api.book_titles WITH (security_invoker = true) AS
SELECT b.id, b.title, b.author_id, a.name AS author, b.published FROM api.books b JOIN api.authors a ON a.id = b.author_id;

-- What the types of extensions bring: members are found by a citext key, and posts refer to it.
CREATE TABLE api.members (
    email extensions.citext PRIMARY KEY,
    nick extensions.citext,
    badges extensions.citext[],
    facts extensions.hstore,
    place extensions.ltree,
    city text
);
INSERT INTO api.members VALUES
    ('Ada@x.test', 'Ada', '{Gold,Blue}', 'a=>1, b=>NULL', 'world.europe.no', 'Ålesund'),
    ('bob@x.test', 'BOB', '{red}', NULL, 'world.asia.jp', 'Osaka'),
    ('Cleo@x.test', NULL, '{}', 'a=>2', 'world.europe.fr', 'Orléans');
CREATE TABLE api.posts (id int8 PRIMARY KEY, author extensions.citext REFERENCES api.members, title text);
INSERT INTO api.posts VALUES (1, 'ADA@x.test', 'one'), (2, 'bob@X.test', 'two'), (3, 'ada@x.test', 'three');
ALTER TABLE api.members ENABLE ROW LEVEL SECURITY;
ALTER TABLE api.posts ENABLE ROW LEVEL SECURITY;
CREATE POLICY everyone ON api.members USING (true);
CREATE POLICY read ON api.posts FOR SELECT USING (true);
GRANT INSERT, UPDATE, DELETE ON api.members TO anon, authenticated, service_role;

ALTER TABLE api.authors ENABLE ROW LEVEL SECURITY;
ALTER TABLE api.author_profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE api.books ENABLE ROW LEVEL SECURITY;
ALTER TABLE api.publishers ENABLE ROW LEVEL SECURITY;
ALTER TABLE api.book_publishers ENABLE ROW LEVEL SECURITY;
ALTER TABLE api.editions ENABLE ROW LEVEL SECURITY;
ALTER TABLE api.reviews ENABLE ROW LEVEL SECURITY;
ALTER TABLE api."Weird Names" ENABLE ROW LEVEL SECURITY;
CREATE POLICY read ON api.authors FOR SELECT USING (true);
CREATE POLICY read ON api.author_profiles FOR SELECT USING (true);
CREATE POLICY read ON api.books FOR SELECT USING (true);
CREATE POLICY read ON api.publishers FOR SELECT USING (true);
CREATE POLICY read ON api.book_publishers FOR SELECT USING (true);
CREATE POLICY read ON api.editions FOR SELECT USING (true);
-- Anon sees only some reviews: a policy that filters.
CREATE POLICY read ON api.reviews FOR SELECT USING (stars >= 2);
CREATE POLICY read ON api."Weird Names" FOR SELECT USING (true);
GRANT SELECT ON ALL TABLES IN SCHEMA api TO anon, authenticated, service_role;

-- Writes (each server writes to its own copy of this database). notes: visitors insert (not a
-- 'forbidden' body), update every row, delete from id 10 up; drop_box: visitors insert and read
-- nothing back.
CREATE TABLE api.notes (
    id int8 PRIMARY KEY, author_id int8 REFERENCES api.authors, body text NOT NULL, tag text UNIQUE,
    created timestamptz NOT NULL DEFAULT '2026-01-01T00:00:00Z'
);
INSERT INTO api.notes (id, author_id, body, tag) VALUES (1, 1, 'first', 'a'), (2, 2, 'second', 'b'), (3, 1, 'third', NULL);
CREATE TABLE api.drop_box (id int8 GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY, message text NOT NULL);
-- tasks: what more or fewer rows than a request takes leave behind.
CREATE TABLE api.tasks (id int8 PRIMARY KEY, team int DEFAULT 2, title text);
INSERT INTO api.tasks VALUES (1, 7, 'a'), (2, 7, 'b'), (3, 7, 'c'), (4, 1, 'd');
ALTER TABLE api.tasks ENABLE ROW LEVEL SECURITY;
CREATE POLICY everyone ON api.tasks USING (true);
GRANT SELECT, INSERT, UPDATE, DELETE ON api.tasks TO anon, authenticated, service_role;
ALTER TABLE api.notes ENABLE ROW LEVEL SECURITY;
ALTER TABLE api.drop_box ENABLE ROW LEVEL SECURITY;
CREATE POLICY read ON api.notes FOR SELECT USING (true);
CREATE POLICY add ON api.notes FOR INSERT WITH CHECK (body <> 'forbidden');
CREATE POLICY change ON api.notes FOR UPDATE USING (true);
CREATE POLICY remove ON api.notes FOR DELETE USING (id >= 10);
CREATE POLICY add ON api.drop_box FOR INSERT WITH CHECK (true);
GRANT SELECT, INSERT, UPDATE, DELETE ON api.notes TO anon, authenticated, service_role;
GRANT SELECT, INSERT ON api.drop_box TO anon, authenticated, service_role;

-- rpc: a function is switched on for the API's roles by a grant of their own; hidden is not.
CREATE FUNCTION api.add(a int, b int DEFAULT 10) RETURNS int LANGUAGE sql IMMUTABLE AS $$ SELECT a + b $$;
CREATE FUNCTION api.authors_named(q text) RETURNS SETOF api.authors LANGUAGE sql STABLE
    AS $$ SELECT * FROM api.authors WHERE name LIKE q || '%' $$;
CREATE FUNCTION api.first_author() RETURNS api.authors LANGUAGE sql STABLE
    AS $$ SELECT * FROM api.authors ORDER BY id LIMIT 1 $$;
CREATE FUNCTION api.pairs(n int) RETURNS TABLE (x int, label text) LANGUAGE sql IMMUTABLE
    AS $$ SELECT g, 'n' || g FROM generate_series(1, n) g $$;
CREATE FUNCTION api.ping() RETURNS void LANGUAGE sql VOLATILE AS $$ SELECT $$;
CREATE FUNCTION api.echo(jsonb) RETURNS jsonb LANGUAGE sql IMMUTABLE AS $$ SELECT $1 $$;
CREATE FUNCTION api.sum_all(xs int[]) RETURNS int LANGUAGE sql IMMUTABLE AS $$ SELECT sum(x)::int FROM unnest(xs) x $$;
CREATE FUNCTION api.add_note(body text) RETURNS int8 LANGUAGE sql VOLATILE
    AS $$ INSERT INTO api.notes (id, body) VALUES (1000 + (SELECT count(*) FROM api.notes), body) RETURNING id $$;
CREATE FUNCTION api.add_tasks(n int) RETURNS SETOF api.tasks LANGUAGE sql VOLATILE
    AS $$ INSERT INTO api.tasks SELECT (SELECT max(id) FROM api.tasks) + g FROM generate_series(1, n) g RETURNING * $$;
CREATE FUNCTION api.add_task() RETURNS api.tasks LANGUAGE sql VOLATILE
    AS $$ INSERT INTO api.tasks SELECT max(id) + 1 FROM api.tasks RETURNING * $$;
CREATE FUNCTION api.of_team(n int) RETURNS SETOF api.tasks LANGUAGE sql STABLE
    AS $$ SELECT * FROM api.tasks WHERE team = n $$;
CREATE FUNCTION api.numbers(n int) RETURNS SETOF int LANGUAGE sql IMMUTABLE
    AS $$ SELECT generate_series(1, n) $$;
-- Written for a path with the extensions in it, as an app's migration is.
SET search_path = public, extensions;
CREATE FUNCTION api.nearest(word text) RETURNS SETOF api.members LANGUAGE sql STABLE
    AS $$ SELECT * FROM api.members ORDER BY email::text <-> word, email LIMIT 2 $$;
CREATE FUNCTION api.member(mail citext) RETURNS SETOF api.members LANGUAGE sql STABLE
    AS $$ SELECT * FROM api.members WHERE email = mail $$;
CREATE FUNCTION api.plain(v text) RETURNS text LANGUAGE plpgsql STABLE AS $$ BEGIN RETURN unaccent(v); END $$;
CREATE FUNCTION api.same(a citext, b citext) RETURNS boolean LANGUAGE plpgsql STABLE AS $$ BEGIN RETURN a = b; END $$;
RESET search_path;
CREATE FUNCTION api.hidden() RETURNS int LANGUAGE sql IMMUTABLE AS $$ SELECT 1 $$;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA api FROM PUBLIC;
GRANT EXECUTE ON FUNCTION api.add, api.authors_named, api.first_author, api.pairs, api.ping, api.echo, api.sum_all,
    api.add_note, api.add_tasks, api.add_task, api.of_team, api.numbers, api.nearest, api.member, api.plain, api.same
    TO anon, authenticated, service_role;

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
