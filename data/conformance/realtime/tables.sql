-- The project whose tables change while compare.mjs listens: both servers have it.
CREATE OR REPLACE FUNCTION auth.uid() RETURNS uuid LANGUAGE sql STABLE
    AS $$SELECT nullif(current_setting('request.jwt.claims', true)::json ->> 'sub', '')::uuid$$;
CREATE EXTENSION IF NOT EXISTS citext WITH SCHEMA extensions;
CREATE TYPE public.mood AS ENUM ('sad', 'ok', 'happy');
CREATE TYPE public.address AS (street text, zip int);
CREATE DOMAIN public.short AS varchar(10);

-- The last change of each step.
CREATE TABLE public.done (id bigint PRIMARY KEY);

CREATE TABLE public.news (id bigint PRIMARY KEY, title text, at date);

CREATE TABLE public.notes (id bigint PRIMARY KEY, owner uuid, title text, secret text);
ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;
CREATE POLICY own ON public.notes FOR SELECT TO authenticated USING ((SELECT auth.uid()) = owner);
CREATE POLICY open ON public.notes FOR SELECT TO anon USING (title LIKE 'open%');

CREATE TABLE public.things (
    id bigint PRIMARY KEY, name text, nick extensions.citext, price numeric, size double precision, open boolean,
    mood public.mood, at timestamptz, day date, owner uuid, code varchar(8), pad char(6)
);

CREATE TABLE public.kinds (
    id int PRIMARY KEY, small smallint, large bigint, exact numeric(8, 3), any_number numeric, single real,
    float double precision, yes boolean, pad char(5), code varchar(5), words text, uid uuid, bytes bytea, day date,
    hour time, hour_there timetz, at timestamp, at_there timestamptz, long interval, doc json, docb jsonb, host inet,
    net cidr, tags text[], numbers int[], deep int[], mood public.mood, moods public.mood[], short public.short,
    address public.address, span int4range, bits bit(3), nick extensions.citext, twice int GENERATED ALWAYS AS (small * 2) STORED
);

CREATE TABLE public.pairs (a int, b text, c text, PRIMARY KEY (b, a));
CREATE TABLE public."Odd names" ("Id" int PRIMARY KEY, "a b" text, "c""d" text, "é" text);
CREATE TABLE public.whole (id int PRIMARY KEY, title text);
ALTER TABLE public.whole REPLICA IDENTITY FULL;
CREATE TABLE public.long (id int PRIMARY KEY, title text, body text);
ALTER TABLE public.long ALTER COLUMN body SET STORAGE EXTERNAL;
CREATE TABLE public.bare (title text);
CREATE TABLE public.closed (id bigint PRIMARY KEY, title text);
REVOKE ALL ON public.closed FROM anon, authenticated;
CREATE TABLE public.partly (id bigint PRIMARY KEY, title text, secret text);
REVOKE ALL ON public.partly FROM anon;
GRANT SELECT (id, title) ON public.partly TO anon;
CREATE TABLE public.silent (id bigint PRIMARY KEY);

ALTER PUBLICATION supabase_realtime ADD TABLE public.done, public.news, public.notes, public.things, public.kinds,
    public.pairs, public."Odd names", public.whole, public.long, public.bare, public.closed, public.partly;
