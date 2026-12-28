-- An app's table, and three ways to keep what changed in it for whoever listens.
CREATE ROLE app LOGIN PASSWORD 'x'; CREATE SCHEMA _platform; GRANT CREATE ON SCHEMA public TO app;
GRANT USAGE ON SCHEMA _platform TO PUBLIC;
CREATE UNLOGGED TABLE _platform.changes (rel oid NOT NULL, kind "char" NOT NULL, key text[] NOT NULL, at timestamptz NOT NULL DEFAULT clock_timestamp());
GRANT INSERT ON _platform.changes TO PUBLIC;
CREATE UNLOGGED SEQUENCE _platform.off; CREATE UNLOGGED SEQUENCE _platform.live;
SELECT setval('_platform.off', 1), setval('_platform.live', extract(epoch FROM now())::bigint + 86400);
GRANT SELECT ON SEQUENCE _platform.off, _platform.live TO PUBLIC;
SET ROLE app;
CREATE FUNCTION make(name text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  EXECUTE format('CREATE TABLE %I (id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, room int NOT NULL,
    author uuid NOT NULL DEFAULT gen_random_uuid(), body text NOT NULL, at timestamptz NOT NULL DEFAULT now())', name);
  EXECUTE format('CREATE INDEX ON %I (room, id)', name);
END $$;
SELECT make(n) FROM unnest(ARRAY['plain', 'stmt_off', 'row_off', 'stmt_on', 'row_on', 'row_def']) n;
RESET ROLE;
-- By statement, with what is new in a table of its own.
CREATE FUNCTION _platform.by_statement() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  INSERT INTO _platform.changes (rel, kind, key) SELECT TG_RELID, 'I', ARRAY[n.id::text] FROM (SELECT id FROM new_rows LIMIT 1000) n;
  RETURN NULL;
END $$;
-- By row, as whoever writes; and the same as its owner, with a search path of its own.
CREATE FUNCTION _platform.by_row() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  INSERT INTO _platform.changes (rel, kind, key) VALUES (TG_RELID, 'I', ARRAY[NEW.id::text]);
  RETURN NULL;
END $$;
CREATE FUNCTION _platform.by_row_owner() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  INSERT INTO _platform.changes (rel, kind, key) VALUES (TG_RELID, 'I', ARRAY[NEW.id::text]);
  RETURN NULL;
END $$;
DO $$ DECLARE r record; BEGIN
  FOR r IN SELECT * FROM (VALUES ('stmt_off', 'off', 'by_statement'), ('stmt_on', 'live', 'by_statement'), ('row_off', 'off', 'by_row'),
                                 ('row_on', 'live', 'by_row'), ('row_def', 'live', 'by_row_owner')) v(tab, flag, f) LOOP
    EXECUTE format('CREATE TRIGGER told AFTER INSERT ON %I %s WHEN (pg_catalog.to_timestamp(pg_catalog.pg_sequence_last_value(%L::regclass)::float8) > pg_catalog.now()) EXECUTE FUNCTION _platform.%I()',
      r.tab, CASE WHEN r.f = 'by_statement' THEN 'REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT' ELSE 'FOR EACH ROW' END, '_platform.' || r.flag, r.f);
  END LOOP;
END $$;
