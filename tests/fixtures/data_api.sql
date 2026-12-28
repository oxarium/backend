-- The Data API in a project's database, as the agent sets it up: src/postgres/data_api.rs of its commit
-- aa385d640c1bd3e5c98814a34144ef59fd52f1ec, written by scripts/agent_sql.py.

CREATE SCHEMA IF NOT EXISTS auth AUTHORIZATION CURRENT_USER;
REVOKE ALL ON SCHEMA auth FROM PUBLIC;
GRANT USAGE ON SCHEMA auth TO PUBLIC;
CREATE OR REPLACE FUNCTION auth.jwt() RETURNS pg_catalog.jsonb
    LANGUAGE sql STABLE PARALLEL SAFE
    RETURN NULLIF(pg_catalog.current_setting('request.jwt.claims', true), '')::pg_catalog.jsonb;
CREATE OR REPLACE FUNCTION auth.uid() RETURNS pg_catalog.uuid
    LANGUAGE sql STABLE PARALLEL SAFE
    RETURN COALESCE(NULLIF(pg_catalog.current_setting('request.jwt.claim.sub', true), ''),
                    auth.jwt() OPERATOR(pg_catalog.->>) 'sub')::pg_catalog.uuid;
CREATE OR REPLACE FUNCTION auth.role() RETURNS pg_catalog.text
    LANGUAGE sql STABLE PARALLEL SAFE
    RETURN auth.jwt() OPERATOR(pg_catalog.->>) 'role';
CREATE OR REPLACE FUNCTION auth.email() RETURNS pg_catalog.text
    LANGUAGE sql STABLE PARALLEL SAFE
    RETURN auth.jwt() OPERATOR(pg_catalog.->>) 'email';
ALTER FUNCTION auth.jwt() OWNER TO CURRENT_USER;
ALTER FUNCTION auth.uid() OWNER TO CURRENT_USER;
ALTER FUNCTION auth.role() OWNER TO CURRENT_USER;
ALTER FUNCTION auth.email() OWNER TO CURRENT_USER;
REVOKE ALL ON FUNCTION auth.jwt(), auth.uid(), auth.role(), auth.email() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth.jwt(), auth.uid(), auth.role(), auth.email() TO PUBLIC;
-- What oxa-data's reads call when an embedded level passes its size cap. It raises, so it is not
-- SQL and cannot be inlined: PL/pgSQL with the fixed path. STABLE PARALLEL SAFE, not the defaults:
-- a parallel-unsafe function anywhere in a statement forbids parallel plans, and a volatile one
-- keeps the subquery from being pulled up. Not IMMUTABLE: the planner would call it and raise.
CREATE OR REPLACE FUNCTION auth.data_api_embed_too_large() RETURNS pg_catalog.json
    LANGUAGE plpgsql STABLE PARALLEL SAFE SET search_path = pg_catalog, pg_temp AS $f$ BEGIN
    RAISE EXCEPTION USING ERRCODE = '54000',
        MESSAGE = 'embedded result too large: select fewer rows or columns, or give the database more memory';
END $f$;
ALTER FUNCTION auth.data_api_embed_too_large() OWNER TO CURRENT_USER;
REVOKE ALL ON FUNCTION auth.data_api_embed_too_large() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth.data_api_embed_too_large() TO anon, authenticated, service_role;
-- The caller's own verified second steps, from the claims: a policy can ask for `aal2` only from those who have
-- one. For everybody, like the helpers: a policy without TO reads it as anon and as the app's server too. The
-- types have GoTrue's names and labels, because Postgres writes them into the text of such a policy. A label that
-- is not known here is null, and its row stays. Made once: replacing a view waits for everybody who reads it.
DO $do$ BEGIN
    IF pg_catalog.to_regclass('auth.mfa_factors') IS NULL THEN
        CREATE TYPE auth.factor_type AS ENUM ('totp', 'webauthn', 'phone', 'recovery_code');
        CREATE TYPE auth.factor_status AS ENUM ('unverified', 'verified');
        CREATE VIEW auth.mfa_factors WITH (security_invoker = true) AS
            SELECT (f.v OPERATOR(pg_catalog.->>) 'id')::pg_catalog.uuid AS id,
                   auth.uid() AS user_id,
                   CASE WHEN pg_catalog.pg_input_is_valid(f.v OPERATOR(pg_catalog.->>) 'factor_type', 'auth.factor_type')
                        THEN (f.v OPERATOR(pg_catalog.->>) 'factor_type')::auth.factor_type END AS factor_type,
                   'verified'::auth.factor_status AS status
              FROM pg_catalog.jsonb_array_elements(auth.jwt() OPERATOR(pg_catalog.->) 'factors') AS f(v);
        ALTER TYPE auth.factor_type OWNER TO CURRENT_USER;
        ALTER TYPE auth.factor_status OWNER TO CURRENT_USER;
        ALTER VIEW auth.mfa_factors OWNER TO CURRENT_USER;
        GRANT SELECT ON auth.mfa_factors TO PUBLIC;
    END IF;
END $do$;
CREATE TABLE IF NOT EXISTS _platform.data_api (
    id       boolean PRIMARY KEY DEFAULT true CHECK (id),
    enabled  boolean NOT NULL DEFAULT false,
    schemas  text[] NOT NULL DEFAULT '{}',
    auto_rls boolean NOT NULL DEFAULT true,
    -- The last failure of an event trigger: one sentence without values.
    error    text,
    error_at timestamptz,
    -- New at every convergence: a restore or PITR never brings back a version a cache has seen.
    schema_epoch uuid NOT NULL DEFAULT pg_catalog.gen_random_uuid()
);
-- The schema's version for the Data API's schema cache is the sum of `n` (`data_api_version()`).
-- A DDL raises a row that nobody else holds (SKIP LOCKED) or adds one, so no schema change waits
-- for another, and every commit makes the sum larger, whatever the order. `writer`: the
-- transaction that wrote it last (xid8), so a trigger finds its own row (and the command id of
-- its previous run in the same transaction, `cmin`).
CREATE TABLE IF NOT EXISTS _platform.data_api_versions (
    slot   bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    n      bigint NOT NULL,
    writer bigint NOT NULL
);
-- Relations the API has seen. `open`: the condition held when it last looked (not: the platform
-- granted). `remembered`: what the roles held when it closed, and what the project granted while
-- it was closed, is in data_api_saved and comes back when it opens. `defaults`: it may get the
-- defaults when its condition starts to hold; a REVOKE while it was closed takes that away.
CREATE TABLE IF NOT EXISTS _platform.data_api_relations (
    oid        oid PRIMARY KEY,
    open       boolean NOT NULL,
    remembered boolean NOT NULL DEFAULT false,
    defaults   boolean NOT NULL DEFAULT true
);
-- The privileges of anon, authenticated, service_role and PUBLIC (grantee 0) on a relation, kept
-- while it is closed; attnum 0 for the table, otherwise the column.
CREATE TABLE IF NOT EXISTS _platform.data_api_saved (
    oid       oid NOT NULL,
    attnum    int2 NOT NULL,
    grantee   oid NOT NULL,
    privilege text NOT NULL,
    PRIMARY KEY (oid, attnum, grantee, privilege)
);
-- What was decided about a function: a replacement that changes one of these loses its grants.
CREATE TABLE IF NOT EXISTS _platform.data_api_functions (
    oid         oid PRIMARY KEY,
    lang        oid NOT NULL,
    owner       oid NOT NULL,
    secdef      boolean NOT NULL,
    search_path text
);
ALTER TABLE _platform.data_api_relations ADD COLUMN IF NOT EXISTS defaults boolean NOT NULL DEFAULT true;
ALTER TABLE _platform.data_api OWNER TO CURRENT_USER;
ALTER TABLE _platform.data_api_versions OWNER TO CURRENT_USER;
ALTER TABLE _platform.data_api_relations OWNER TO CURRENT_USER;
ALTER TABLE _platform.data_api_saved OWNER TO CURRENT_USER;
ALTER TABLE _platform.data_api_functions OWNER TO CURRENT_USER;
REVOKE ALL ON _platform.data_api, _platform.data_api_versions, _platform.data_api_relations,
    _platform.data_api_saved, _platform.data_api_functions FROM PUBLIC;

-- anon, authenticated and service_role.
CREATE OR REPLACE FUNCTION _platform.data_api_roles() RETURNS oid[]
    LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $f$
    SELECT array_agg(oid) FROM pg_catalog.pg_roles WHERE rolname IN ('anon', 'authenticated', 'service_role')
$f$;

-- anon, authenticated and PUBLIC (0): what PUBLIC holds, anon holds.
CREATE OR REPLACE FUNCTION _platform.data_api_visitors() RETURNS oid[]
    LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $f$
    SELECT array_agg(oid) || 0::oid FROM pg_catalog.pg_roles WHERE rolname IN ('anon', 'authenticated')
$f$;

-- `PUBLIC` or the quoted name of a role, for GRANT and REVOKE.
CREATE OR REPLACE FUNCTION _platform.data_api_grantee(g oid) RETURNS text
    LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $f$
    SELECT CASE WHEN g = 0 THEN 'PUBLIC' ELSE (SELECT quote_ident(rolname) FROM pg_catalog.pg_roles WHERE oid = g) END
$f$;

-- Whether an ACL gives one of `roles` anything (or, with `privs`, one of those privileges).
CREATE OR REPLACE FUNCTION _platform.data_api_held(acl aclitem[], roles oid[], privs text[] DEFAULT NULL)
    RETURNS boolean LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $f$
    SELECT EXISTS (SELECT 1 FROM aclexplode(acl) a
                   WHERE a.grantee = ANY (roles) AND (privs IS NULL OR a.privilege_type = ANY (privs)))
$f$;

-- Whether a column of the relation gives one of `roles` anything.
CREATE OR REPLACE FUNCTION _platform.data_api_columns_held(c oid, roles oid[]) RETURNS boolean
    LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $f$
    SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute t, aclexplode(t.attacl) a
                   WHERE t.attrelid = c AND t.attnum <> 0 AND NOT t.attisdropped AND a.grantee = ANY (roles))
$f$;

-- An object of an extension: left alone (`CREATE EXTENSION citext` puts its functions into
-- public, and the app needs their EXECUTE for PUBLIC).
CREATE OR REPLACE FUNCTION _platform.data_api_of_extension(class regclass, o oid) RETURNS boolean
    LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $f$
    SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_depend d WHERE d.classid = class AND d.objid = o AND d.deptype = 'e')
$f$;

-- An exposed schema: named in the settings, never a system schema, never one the system owns.
CREATE OR REPLACE FUNCTION _platform.data_api_exposed(n oid) RETURNS boolean
    LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $f$
    SELECT EXISTS (
        SELECT 1 FROM pg_catalog.pg_namespace s CROSS JOIN _platform.data_api d
        JOIN pg_catalog.pg_roles o ON o.oid = s.nspowner
        WHERE s.oid = n AND d.enabled
          AND s.nspname = ANY (d.schemas)
          AND s.nspname !~ '^pg_'
          AND s.nspname <> ALL (ARRAY['auth', 'auth_private', 'billing', 'ledger', 'extensions',
                                      'information_schema', '_platform']::name[])
          AND NOT o.rolsuper
          AND o.rolname <> ALL (ARRAY['oxarium_admin', 'oxarium_system']::name[]))
$f$;

-- The shape section 2 asks of what visitors may hold: a table with RLS, or a view with
-- security_invoker. Materialized views and foreign tables never.
CREATE OR REPLACE FUNCTION _platform.data_api_shape(c oid) RETURNS boolean
    LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $f$
    SELECT EXISTS (
        SELECT 1 FROM pg_catalog.pg_class k
        WHERE k.oid = c
          AND ((k.relkind IN ('r', 'p') AND k.relrowsecurity)
               OR (k.relkind = 'v'
                   AND EXISTS (SELECT 1 FROM pg_options_to_table(k.reloptions) o
                               WHERE o.option_name = 'security_invoker' AND o.option_value::bool))))
$f$;

-- Whether this session may get defaults: not in a restore (`pg_restore` sets its
-- application_name), not after `SET oxarium.data_api_defaults = off` (the importer). Either can
-- only make less open, so nobody needs to be kept from them.
CREATE OR REPLACE FUNCTION _platform.data_api_defaults() RETURNS boolean
    LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $f$
    SELECT current_setting('application_name') <> 'pg_restore'
           AND coalesce(current_setting('oxarium.data_api_defaults', true), '') <> 'off'
$f$;

-- Every ACL entry of a relation (and its columns, system columns included), a function or a
-- schema; the defaults where the ACL is NULL (a function's give EXECUTE to PUBLIC).
CREATE OR REPLACE FUNCTION _platform.data_api_acls(cls regclass, o oid)
    RETURNS TABLE (grantor oid, grantee oid, privilege_type text, is_grantable boolean)
    LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $f$
    SELECT a.grantor, a.grantee, a.privilege_type, a.is_grantable
      FROM pg_catalog.pg_class k,
           aclexplode(coalesce(k.relacl, acldefault(CASE WHEN k.relkind = 'S' THEN 's' ELSE 'r' END::"char", k.relowner))) a
     WHERE cls = 'pg_catalog.pg_class'::regclass AND k.oid = o
    UNION ALL
    SELECT a.grantor, a.grantee, a.privilege_type, a.is_grantable
      FROM pg_catalog.pg_attribute t, aclexplode(t.attacl) a
     WHERE cls = 'pg_catalog.pg_class'::regclass AND t.attrelid = o AND t.attnum <> 0 AND NOT t.attisdropped
    UNION ALL
    SELECT a.grantor, a.grantee, a.privilege_type, a.is_grantable
      FROM pg_catalog.pg_proc q, aclexplode(coalesce(q.proacl, acldefault('f', q.proowner))) a
     WHERE cls = 'pg_catalog.pg_proc'::regclass AND q.oid = o
    UNION ALL
    SELECT a.grantor, a.grantee, a.privilege_type, a.is_grantable
      FROM pg_catalog.pg_namespace n, aclexplode(coalesce(n.nspacl, acldefault('n', n.nspowner))) a
     WHERE cls = 'pg_catalog.pg_namespace'::regclass AND n.oid = o
$f$;

-- Whether `g` holds one of `privs` (NULL: anything) on the object, granted by anybody.
CREATE OR REPLACE FUNCTION _platform.data_api_holds(cls regclass, o oid, privs text[], g oid) RETURNS boolean
    LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $f$
    SELECT EXISTS (SELECT 1 FROM _platform.data_api_acls(cls, o) a
                   WHERE a.grantee = g AND (privs IS NULL OR a.privilege_type = ANY (privs)))
$f$;

-- Every REVOKE of the platform: `privs` (NULL: ALL) on one object from `g` (0: PUBLIC). Run by a
-- superuser, a REVOKE acts as the object's owner, and an ACL entry is matched by grantee and
-- grantor: what a role granted with a grant option from the owner stays. So the ACL is read again;
-- if `g` still holds it, every role that has a grant option from the owner loses it, with
-- CASCADE; read again. Still there (a role's table-wide grant option used on single columns,
-- whose ACL has no grant option to cascade from): OXA02, and the command is refused.
CREATE OR REPLACE FUNCTION _platform.data_api_take(cls regclass, o oid, privs text[], g oid) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
DECLARE
    target text;
    owner oid;
    r record;
BEGIN
    IF cls = 'pg_catalog.pg_class'::regclass THEN
        SELECT CASE WHEN k.relkind = 'S' THEN 'SEQUENCE ' ELSE 'TABLE ' END || k.oid::regclass::text, k.relowner
          INTO target, owner FROM pg_catalog.pg_class k WHERE k.oid = o;
    ELSIF cls = 'pg_catalog.pg_proc'::regclass THEN
        -- `regprocedure`: an ordered-set aggregate's identity arguments do not parse in a REVOKE.
        SELECT 'ROUTINE ' || q.oid::regprocedure::text, q.proowner INTO target, owner
          FROM pg_catalog.pg_proc q WHERE q.oid = o;
    ELSE
        SELECT 'SCHEMA ' || quote_ident(n.nspname), n.nspowner INTO target, owner
          FROM pg_catalog.pg_namespace n WHERE n.oid = o;
    END IF;
    IF target IS NULL OR NOT _platform.data_api_holds(cls, o, privs, g) THEN
        RETURN;
    END IF;
    EXECUTE format('REVOKE %s ON %s FROM %s', coalesce(array_to_string(privs, ', '), 'ALL'), target,
                   _platform.data_api_grantee(g));
    IF NOT _platform.data_api_holds(cls, o, privs, g) THEN
        RETURN;
    END IF;
    FOR r IN SELECT DISTINCT a.grantee FROM _platform.data_api_acls(cls, o) a
              WHERE a.is_grantable AND a.grantor = owner AND a.grantee <> owner AND a.grantee <> 0
              ORDER BY a.grantee
    LOOP
        EXECUTE format('REVOKE GRANT OPTION FOR ALL PRIVILEGES ON %s FROM %s CASCADE', target,
                       _platform.data_api_grantee(r.grantee));
    END LOOP;
    IF _platform.data_api_holds(cls, o, privs, g) THEN
        RAISE EXCEPTION USING ERRCODE = 'OXA02',
            MESSAGE = format('a grant on %s to %s was made by a role other than its owner, and the Data API cannot take it back',
                             target, _platform.data_api_grantee(g));
    END IF;
END
$f$;

-- What `grantees` hold on the relation now, kept to come back when it opens. `replace`: it
-- closes now, and this is the whole of it; otherwise it is added to what is kept (a grant taken
-- back while the relation is closed).
CREATE OR REPLACE FUNCTION _platform.data_api_save(c oid, grantees oid[], replace boolean)
    RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
BEGIN
    IF replace THEN
        DELETE FROM _platform.data_api_saved WHERE oid = c;
    END IF;
    INSERT INTO _platform.data_api_saved (oid, attnum, grantee, privilege)
    SELECT c, 0::int2, a.grantee, a.privilege_type
      FROM pg_catalog.pg_class k, aclexplode(k.relacl) a
     WHERE k.oid = c AND a.grantee = ANY (grantees) AND a.privilege_type IN ('SELECT', 'INSERT', 'UPDATE', 'DELETE')
    UNION
    SELECT c, t.attnum, a.grantee, a.privilege_type
      FROM pg_catalog.pg_attribute t, aclexplode(t.attacl) a
     WHERE t.attrelid = c AND t.attnum <> 0 AND NOT t.attisdropped
       AND a.grantee = ANY (grantees) AND a.privilege_type IN ('SELECT', 'INSERT', 'UPDATE')
    ON CONFLICT DO NOTHING;
END
$f$;

-- Takes everything from `grantees` (table and columns: a table-level REVOKE covers the columns).
CREATE OR REPLACE FUNCTION _platform.data_api_revoke(c oid, grantees oid[]) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
DECLARE
    g oid;
BEGIN
    FOREACH g IN ARRAY grantees LOOP
        PERFORM _platform.data_api_take('pg_catalog.pg_class', c, NULL, g);
    END LOOP;
END
$f$;

-- Gives back what was kept for the relation, and forgets it.
CREATE OR REPLACE FUNCTION _platform.data_api_restore(c oid) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
DECLARE
    s record;
BEGIN
    FOR s IN SELECT v.attnum, v.grantee, v.privilege, t.attname
               FROM _platform.data_api_saved v
               LEFT JOIN pg_catalog.pg_attribute t ON t.attrelid = c AND t.attnum = v.attnum AND NOT t.attisdropped
              WHERE v.oid = c AND (v.grantee = 0 OR EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE oid = v.grantee))
              ORDER BY v.attnum, v.grantee, v.privilege
    LOOP
        IF s.attnum = 0 THEN
            EXECUTE format('GRANT %s ON %s TO %s', s.privilege, c::regclass, _platform.data_api_grantee(s.grantee));
        ELSIF s.attname IS NOT NULL THEN
            EXECUTE format('GRANT %s (%I) ON %s TO %s', s.privilege, s.attname, c::regclass,
                           _platform.data_api_grantee(s.grantee));
        END IF;
    END LOOP;
    DELETE FROM _platform.data_api_saved WHERE oid = c;
END
$f$;

-- Narrower wins: a column privilege next to a table-wide one of the same kind means somebody
-- wanted less. The table-wide one goes from that role, from PUBLIC (everybody is part of it) and
-- from anon when authenticated has columns: a visitor never holds more than a signed-in user. A
-- table-level REVOKE also takes the columns' privileges, so those are given back.
CREATE OR REPLACE FUNCTION _platform.data_api_narrower(c oid, warn boolean) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
DECLARE
    r record;
    g text;
    anon oid := (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = 'anon');
    signed_in oid := (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = 'authenticated');
    everyone oid[] := _platform.data_api_roles() || 0::oid;
BEGIN
    FOR r IN
        WITH cols AS (
            SELECT DISTINCT a.grantee, a.privilege_type AS priv
              FROM pg_catalog.pg_attribute t, aclexplode(t.attacl) a
             WHERE t.attrelid = c AND t.attnum <> 0 AND NOT t.attisdropped
               AND a.grantee = ANY (everyone) AND a.privilege_type IN ('SELECT', 'INSERT', 'UPDATE')),
        wide AS (
            SELECT DISTINCT a.grantee, a.privilege_type AS priv
              FROM pg_catalog.pg_class k, aclexplode(k.relacl) a
             WHERE k.oid = c AND a.grantee = ANY (everyone) AND a.privilege_type IN ('SELECT', 'INSERT', 'UPDATE'))
        SELECT w.grantee, w.priv,
               (SELECT string_agg(quote_ident(t.attname), ', ' ORDER BY t.attnum)
                  FROM pg_catalog.pg_attribute t, aclexplode(t.attacl) a
                 WHERE t.attrelid = c AND t.attnum <> 0 AND NOT t.attisdropped
                   AND a.grantee = w.grantee AND a.privilege_type = w.priv) AS own_cols
          FROM wide w
         WHERE EXISTS (SELECT 1 FROM cols x WHERE x.priv = w.priv
                         AND (x.grantee = w.grantee OR w.grantee = 0 OR (w.grantee = anon AND x.grantee = signed_in)))
    LOOP
        g := _platform.data_api_grantee(r.grantee);
        PERFORM _platform.data_api_take('pg_catalog.pg_class', c, ARRAY[r.priv], r.grantee);
        IF r.own_cols IS NOT NULL THEN
            EXECUTE format('GRANT %s (%s) ON %s TO %s', r.priv, r.own_cols, c::regclass, g);
        END IF;
        IF warn THEN
            RAISE WARNING 'Data API: % on all of % was taken back from %: a narrower grant of it on some columns wins',
                r.priv, c::regclass, g;
        END IF;
    END LOOP;
END
$f$;

-- A sequence follows its table: USAGE for each of the three roles that may insert into it, nothing
-- for the others (and nothing for PUBLIC unless anon may insert).
CREATE OR REPLACE FUNCTION _platform.data_api_sequences(c oid) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
DECLARE
    s record;
    g oid;
BEGIN
    FOR s IN SELECT q.oid, q.relacl FROM pg_catalog.pg_depend d
               JOIN pg_catalog.pg_class q ON q.oid = d.objid AND q.relkind = 'S'
              WHERE d.classid = 'pg_catalog.pg_class'::regclass AND d.refclassid = 'pg_catalog.pg_class'::regclass
                AND d.refobjid = c AND d.deptype IN ('a', 'i')
    LOOP
        FOREACH g IN ARRAY _platform.data_api_roles() || 0::oid LOOP
            IF g <> 0 AND has_any_column_privilege(g, c, 'INSERT') THEN
                IF NOT _platform.data_api_held(s.relacl, ARRAY[g], ARRAY['USAGE']) THEN
                    EXECUTE format('GRANT USAGE ON SEQUENCE %s TO %s', s.oid::regclass, _platform.data_api_grantee(g));
                END IF;
            ELSIF _platform.data_api_held(s.relacl, ARRAY[g])
                  AND NOT (g = 0 AND has_any_column_privilege((SELECT oid FROM pg_catalog.pg_roles WHERE rolname = 'anon'), c, 'INSERT')) THEN
                PERFORM _platform.data_api_take('pg_catalog.pg_class', s.oid, NULL, g);
            END IF;
        END LOOP;
    END LOOP;
END
$f$;

-- One relation. `may_open`: a command (or switching on, or exposing a schema) may give what
-- opening gives (not in a restore: `data_api_defaults()`); otherwise a pass only takes away and
-- records. `warn`: a WARNING for what is taken back.
CREATE OR REPLACE FUNCTION _platform.data_api_relation(c oid, may_open boolean, warn boolean)
    RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
DECLARE
    k record;
    prev record;
    seen boolean;
    roles oid[] := _platform.data_api_roles();
    visitors oid[] := _platform.data_api_visitors();
    service oid[] := ARRAY(SELECT oid FROM pg_catalog.pg_roles WHERE rolname = 'service_role');
    exposed boolean;
    shape boolean;
    may boolean := may_open AND _platform.data_api_defaults();
    closing oid[];
    g oid;
BEGIN
    SELECT r.oid, r.relkind, r.relnamespace, r.relacl, r.relpersistence INTO k
      FROM pg_catalog.pg_class r WHERE r.oid = c;
    IF NOT FOUND OR k.relkind NOT IN ('r', 'p', 'v', 'm', 'f') OR k.relpersistence = 't'
       OR _platform.data_api_of_extension('pg_catalog.pg_class', c) THEN
        RETURN;
    END IF;
    exposed := _platform.data_api_exposed(k.relnamespace);
    shape := _platform.data_api_shape(c);
    SELECT x.open, x.remembered, x.defaults INTO prev FROM _platform.data_api_relations x WHERE x.oid = c;
    seen := FOUND;

    -- Never, for any of them: TRUNCATE (RLS does not apply), REFERENCES, TRIGGER, MAINTAIN.
    IF _platform.data_api_held(k.relacl, roles || 0::oid, ARRAY['TRUNCATE', 'REFERENCES', 'TRIGGER', 'MAINTAIN']) THEN
        FOREACH g IN ARRAY roles || 0::oid LOOP
            PERFORM _platform.data_api_take('pg_catalog.pg_class', c, ARRAY['TRUNCATE', 'REFERENCES', 'TRIGGER', 'MAINTAIN'], g);
        END LOOP;
        IF warn THEN
            RAISE WARNING 'Data API: TRUNCATE, REFERENCES, TRIGGER and MAINTAIN on % were taken back', c::regclass;
        END IF;
    END IF;

    IF seen AND prev.open AND NOT (exposed AND shape) THEN
        -- It closes (RLS off, security_invoker off, out of the exposed schemas) and remembers.
        closing := visitors;
        IF NOT exposed OR k.relkind IN ('m', 'f') THEN
            closing := closing || service;
        END IF;
        PERFORM _platform.data_api_save(c, closing, true);
        PERFORM _platform.data_api_revoke(c, closing);
        UPDATE _platform.data_api_relations SET open = false, remembered = true WHERE oid = c;
        IF warn THEN
            RAISE WARNING 'Data API: % is closed (%); its grants come back when it opens again', c::regclass,
                CASE WHEN NOT exposed THEN 'its schema is not exposed'
                     WHEN k.relkind = 'v' THEN 'the view has no security_invoker'
                     ELSE 'row level security is off' END;
        END IF;
    ELSIF exposed AND shape THEN
        IF NOT seen OR NOT prev.open THEN
            -- The condition starts to hold: once, what the project said while it was closed, or
            -- the defaults, or (a pass, a restore, after a REVOKE) nothing. It is open either way:
            -- a later ALTER TABLE gives nothing.
            IF may AND seen AND prev.remembered THEN
                PERFORM _platform.data_api_restore(c);
            ELSIF may AND (NOT seen OR prev.defaults)
                  AND NOT _platform.data_api_columns_held(c, visitors) THEN
                -- A table whose columns the project granted one by one keeps that: a table-level
                -- grant would override every column-level revoke.
                EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %s TO anon, authenticated', c::regclass);
            ELSIF seen AND prev.remembered THEN
                -- Nothing comes back by itself, now or later.
                DELETE FROM _platform.data_api_saved WHERE oid = c;
            END IF;
            INSERT INTO _platform.data_api_relations (oid, open) VALUES (c, true)
                ON CONFLICT (oid) DO UPDATE SET open = true, remembered = false;
        END IF;
    ELSIF NOT shape AND (_platform.data_api_held(k.relacl, visitors) OR _platform.data_api_columns_held(c, visitors)) THEN
        -- Not allowed anywhere: a table without RLS, a view without security_invoker, a
        -- materialized view, a foreign table. PUBLIC's grants too, since anon is part of it. What
        -- the project granted is kept, and stands instead of the defaults when it opens.
        PERFORM _platform.data_api_save(c, visitors, false);
        PERFORM _platform.data_api_revoke(c, visitors);
        INSERT INTO _platform.data_api_relations (oid, open, remembered) VALUES (c, false, true)
            ON CONFLICT (oid) DO UPDATE SET remembered = true;
        IF warn THEN
            RAISE WARNING 'Data API: the grant on % was taken back from PUBLIC, anon and authenticated (%); it stands when the table opens',
                c::regclass,
                CASE WHEN k.relkind = 'v' THEN 'the view has no security_invoker'
                     WHEN k.relkind IN ('m', 'f') THEN 'materialized views and foreign tables are never open'
                     ELSE 'row level security is off' END;
        END IF;
    END IF;
    -- Outside the exposed schemas, a table with RLS and an invoker view keep the project's own
    -- grants (policies and invoker views need them); the API names nothing there.

    -- service_role: what is in an exposed schema, from the first time a command shows it.
    IF exposed AND k.relkind IN ('r', 'p', 'v') THEN
        IF may AND NOT seen AND NOT _platform.data_api_columns_held(c, service) THEN
            EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %s TO service_role', c::regclass);
        END IF;
    ELSIF (k.relkind IN ('m', 'f') OR NOT (exposed OR shape))
          AND (_platform.data_api_held(k.relacl, service) OR _platform.data_api_columns_held(c, service)) THEN
        PERFORM _platform.data_api_save(c, service, false);
        PERFORM _platform.data_api_revoke(c, service);
        -- Seen and remembered: moved into an exposed schema later, it gets no wider defaults.
        INSERT INTO _platform.data_api_relations (oid, open, remembered) VALUES (c, false, true)
            ON CONFLICT (oid) DO UPDATE SET remembered = true;
        IF warn THEN
            RAISE WARNING 'Data API: the grant on % was taken back from service_role', c::regclass;
        END IF;
    END IF;
    IF exposed THEN
        INSERT INTO _platform.data_api_relations (oid, open) VALUES (c, shape) ON CONFLICT (oid) DO NOTHING;
    END IF;

    PERFORM _platform.data_api_narrower(c, warn);
    PERFORM _platform.data_api_sequences(c);
END
$f$;

-- What the failure path does with a relation: everything goes from the three roles (and PUBLIC in
-- an exposed schema); if it was open, what they had is remembered. Without a row of its own it
-- was never open, and stays "never open" for the defaults.
CREATE OR REPLACE FUNCTION _platform.data_api_close(c oid) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
DECLARE
    prev record;
    grantees oid[] := _platform.data_api_roles();
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class WHERE oid = c AND relkind IN ('r', 'p', 'v', 'm', 'f')) THEN
        RETURN;
    END IF;
    IF _platform.data_api_exposed((SELECT relnamespace FROM pg_catalog.pg_class WHERE oid = c)) THEN
        grantees := grantees || 0::oid;
    END IF;
    SELECT x.open INTO prev FROM _platform.data_api_relations x WHERE x.oid = c;
    IF FOUND AND prev.open THEN
        PERFORM _platform.data_api_save(c, grantees, true);
        UPDATE _platform.data_api_relations SET open = false, remembered = true WHERE oid = c;
    END IF;
    PERFORM _platform.data_api_revoke(c, grantees);
END
$f$;

-- After a REVOKE on tables, nothing comes back by itself. Postgres does not tell an event trigger
-- which table a REVOKE meant, so it counts for every closed relation that a REVOKE statement in
-- `q` names: what was kept is forgotten and they get no defaults. `q` is the statement (inside a
-- function or dynamic SQL) or the whole script that the client sent; NULL, `everything` (a REVOKE
-- whose check failed), ALL TABLES, a Unicode-escaped name, a script whose REVOKE no part shows:
-- every closed relation. Comments are taken out first; one that holds `revoke` may have been
-- text that only looked like a comment (a comment marker inside a string), so then every closed
-- relation counts too. A name with a quote, `;` or a comment marker counts as named.
CREATE OR REPLACE FUNCTION _platform.data_api_forget(q text, everything boolean) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
DECLARE
    r record;
    names text[] := '{}';
    all_of_them boolean := everything OR q IS NULL;
    script text := lower(coalesce(q, ''));
    revokes text := '';
BEGIN
    IF NOT all_of_them THEN
        all_of_them := strpos(script, 'u&"') > 0
            OR EXISTS (SELECT 1 FROM regexp_matches(script, '/\*.*?\*/', 'g') m WHERE strpos(m[1], 'revoke') > 0);
    END IF;
    IF NOT all_of_them THEN
        script := regexp_replace(script, '/\*.*?\*/', ' ', 'g');
        all_of_them := EXISTS (SELECT 1 FROM regexp_matches(script, '--[^\n]*', 'g') m WHERE strpos(m[1], 'revoke') > 0);
        script := regexp_replace(script, '--[^\n]*', ' ', 'g');
        revokes := coalesce((SELECT string_agg(s, ';') FROM regexp_split_to_table(script, ';') s
                              WHERE strpos(s, 'revoke') > 0), '');
        all_of_them := all_of_them OR revokes = '' OR revokes ~ 'all\s+tables';
    END IF;
    FOR r IN SELECT k.oid FROM pg_catalog.pg_class k
               JOIN pg_catalog.pg_namespace n ON n.oid = k.relnamespace
               LEFT JOIN _platform.data_api_relations x ON x.oid = k.oid
              WHERE k.relkind IN ('r', 'p', 'v', 'm', 'f') AND k.relpersistence <> 't'
                AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast', '_platform', 'auth')
                AND (x.oid IS NULL OR NOT x.open)
                AND (all_of_them OR strpos(revokes, lower(k.relname)) > 0 OR k.relname ~ '["'';]|--|/\*')
              ORDER BY k.oid
    LOOP
        INSERT INTO _platform.data_api_relations (oid, open, remembered, defaults) VALUES (r.oid, false, false, false)
            ON CONFLICT (oid) DO UPDATE SET remembered = false, defaults = false;
        DELETE FROM _platform.data_api_saved WHERE oid = r.oid;
        IF cardinality(names) < 20 THEN
            names := names || r.oid::regclass::text;
        END IF;
    END LOOP;
    IF cardinality(names) > 0 THEN
        RAISE WARNING 'Data API: after this REVOKE, % open with explicit grants only', array_to_string(names, ', ');
    END IF;
END
$f$;

-- One function. `by_command`: a command shows it (CREATE, or moved in by ALTER … SET SCHEMA): new
-- in an exposed schema, it loses EXECUTE for PUBLIC. Functions there at switch-on keep it. A
-- function is on while a role has an EXECUTE grant of its own; no trigger gives one. Outside the
-- exposed schemas, and for an extension's functions, nothing is done: a policy may call
-- `private.is_member()`.
CREATE OR REPLACE FUNCTION _platform.data_api_function(f oid, by_command boolean, warn boolean)
    RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
DECLARE
    p record;
    prev record;
    reason text;
    g oid;
BEGIN
    SELECT q.oid, q.prolang, q.proowner, q.prosecdef, q.pronamespace, q.proacl,
           (SELECT c FROM unnest(q.proconfig) c WHERE c LIKE 'search\_path=%' LIMIT 1) AS search_path
      INTO p FROM pg_catalog.pg_proc q WHERE q.oid = f;
    IF NOT FOUND OR NOT _platform.data_api_exposed(p.pronamespace)
       OR _platform.data_api_of_extension('pg_catalog.pg_proc', f) THEN
        RETURN;
    END IF;
    SELECT * INTO prev FROM _platform.data_api_functions x WHERE x.oid = f;
    IF by_command AND prev.oid IS NULL THEN
        PERFORM _platform.data_api_take('pg_catalog.pg_proc', f, ARRAY['EXECUTE'], 0);
    END IF;
    IF p.prosecdef AND p.search_path IS NULL THEN
        reason := 'a SECURITY DEFINER function needs a fixed search_path';
    ELSIF prev.oid IS NOT NULL
          AND (prev.lang, prev.owner, prev.secdef, prev.search_path)
              IS DISTINCT FROM (p.prolang, p.proowner, p.prosecdef, p.search_path) THEN
        reason := 'it was replaced with another language, owner, SECURITY DEFINER or search_path';
    END IF;
    IF reason IS NOT NULL AND _platform.data_api_held(p.proacl, _platform.data_api_roles()) THEN
        FOREACH g IN ARRAY _platform.data_api_roles() LOOP
            PERFORM _platform.data_api_take('pg_catalog.pg_proc', f, ARRAY['EXECUTE'], g);
        END LOOP;
        IF warn THEN
            RAISE WARNING 'Data API: EXECUTE on % was taken back from anon, authenticated and service_role: %',
                f::regprocedure, reason;
        END IF;
    END IF;
    INSERT INTO _platform.data_api_functions (oid, lang, owner, secdef, search_path)
        VALUES (f, p.prolang, p.proowner, p.prosecdef, p.search_path)
        ON CONFLICT (oid) DO UPDATE SET lang = EXCLUDED.lang, owner = EXCLUDED.owner,
            secdef = EXCLUDED.secdef, search_path = EXCLUDED.search_path;
END
$f$;

-- One schema. `made`: created or renamed now; under an exposed name it gets USAGE at once (a
-- preview has the settings before its migrations). CREATE for nobody of the three, nor PUBLIC.
-- Outside the exposed schemas USAGE is the project's: a policy may need it. `contents`: what is
-- in it is checked as moved in by this command (a rename).
CREATE OR REPLACE FUNCTION _platform.data_api_schema(n oid, made boolean, contents boolean DEFAULT true)
    RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
DECLARE
    s record;
    r record;
    g oid;
BEGIN
    SELECT oid, nspname, nspacl FROM pg_catalog.pg_namespace WHERE oid = n INTO s;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    IF made AND _platform.data_api_exposed(n) THEN
        EXECUTE format('GRANT USAGE ON SCHEMA %I TO anon, authenticated, service_role', s.nspname);
    END IF;
    IF _platform.data_api_held(s.nspacl, _platform.data_api_roles() || 0::oid, ARRAY['CREATE']) THEN
        FOREACH g IN ARRAY _platform.data_api_roles() || 0::oid LOOP
            PERFORM _platform.data_api_take('pg_catalog.pg_namespace', n, ARRAY['CREATE'], g);
        END LOOP;
    END IF;
    IF made AND contents THEN
        -- A rename moves every relation and function in it in or out of the exposed schemas.
        FOR r IN SELECT oid FROM pg_catalog.pg_class WHERE relnamespace = n AND relkind IN ('r', 'p', 'v', 'm', 'f') ORDER BY oid LOOP
            PERFORM _platform.data_api_relation(r.oid, true, true);
        END LOOP;
        FOR r IN SELECT oid FROM pg_catalog.pg_proc WHERE pronamespace = n ORDER BY oid LOOP
            PERFORM _platform.data_api_function(r.oid, true, true);
        END LOOP;
    END IF;
END
$f$;

-- The reconciliation. `opening` (switching on, a newly exposed schema): what holds in the exposed
-- schemas opens; otherwise it only takes away and records (every relation of an exposed schema
-- gets its row, so that "seen for the first time" in a trigger means made or moved in by that
-- command). `since`: only the catalog rows this command wrote, i.e. this transaction's
-- (`age(xmin) <= 0`, with its subtransactions) newer than the command id `since` (a GRANT in a
-- migration). Event triggers do not see restores, PITR or imports; the full check runs at every
-- start of the server.
CREATE OR REPLACE FUNCTION _platform.data_api_sync(opening boolean, since bigint DEFAULT NULL)
    RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
DECLARE
    roles oid[] := _platform.data_api_roles();
    everyone oid[] := _platform.data_api_roles() || 0::oid;
    candidates oid[];
    from_columns oid[] := '{}';
    r record;
BEGIN
    IF since IS NOT NULL THEN
        -- Built-in functions only: a function with SET clauses for each of thousands of rows is
        -- most of the cost of a GRANT. A row that a rolled-back subtransaction touched (`xmax`
        -- set) has a combo command id in `cmin`: it counts whatever that says.
        from_columns := ARRAY(
            SELECT DISTINCT t.attrelid FROM pg_catalog.pg_attribute t
             WHERE age(t.xmin) <= 0 AND (t.cmin::text::bigint > since OR t.xmax::text <> '0') AND t.attnum <> 0);
        candidates := ARRAY(
            SELECT k.oid FROM pg_catalog.pg_class k
             WHERE age(k.xmin) <= 0 AND (k.cmin::text::bigint > since OR k.xmax::text <> '0'))
            || from_columns;
    END IF;
    FOR r IN SELECT DISTINCT coalesce(d.refobjid, k.oid) AS oid
               FROM pg_catalog.pg_class k
               JOIN pg_catalog.pg_namespace n ON n.oid = k.relnamespace
               LEFT JOIN pg_catalog.pg_depend d
                      ON k.relkind = 'S' AND d.classid = 'pg_catalog.pg_class'::regclass AND d.objid = k.oid
                     AND d.refclassid = 'pg_catalog.pg_class'::regclass AND d.deptype IN ('a', 'i')
              WHERE (since IS NULL OR k.oid = ANY (candidates))
                AND k.relkind IN ('r', 'p', 'v', 'm', 'f', 'S') AND k.relpersistence <> 't'
                AND (k.relkind <> 'S' OR d.refobjid IS NOT NULL)
                AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast', '_platform')
                AND (EXISTS (SELECT 1 FROM aclexplode(k.relacl) a WHERE a.grantee = ANY (everyone))
                     OR EXISTS (SELECT 1 FROM pg_catalog.pg_attribute t, aclexplode(t.attacl) a
                                 WHERE t.attrelid = k.oid AND t.attnum <> 0 AND a.grantee = ANY (everyone))
                     OR EXISTS (SELECT 1 FROM _platform.data_api_relations x WHERE x.oid = k.oid AND x.open)
                     OR (since IS NULL AND _platform.data_api_exposed(k.relnamespace)))
              ORDER BY 1
    LOOP
        IF r.oid = ANY (from_columns)
           AND EXISTS (SELECT 1 FROM pg_catalog.pg_class k WHERE k.oid = r.oid AND k.relkind IN ('r', 'p', 'v')) THEN
            -- A column grant writes only pg_attribute, so it does not meet an open ALTER TABLE …
            -- DISABLE ROW LEVEL SECURITY on the pg_class row: wait for that table's own ALTER,
            -- then look.
            EXECUTE format('LOCK TABLE %s IN ACCESS SHARE MODE', r.oid::regclass);
        END IF;
        IF NOT _platform.data_api_of_extension('pg_catalog.pg_class', r.oid) THEN
            PERFORM _platform.data_api_relation(r.oid, opening, NOT opening);
        END IF;
    END LOOP;
    FOR r IN SELECT q.oid FROM pg_catalog.pg_proc q JOIN pg_catalog.pg_namespace n ON n.oid = q.pronamespace
              WHERE n.nspname NOT IN ('pg_catalog', 'information_schema', 'auth', '_platform')
                AND (since IS NULL OR (age(q.xmin) <= 0 AND (q.cmin::text::bigint > since OR q.xmax::text <> '0')))
                AND (EXISTS (SELECT 1 FROM aclexplode(q.proacl) a WHERE a.grantee = ANY (roles))
                     OR (opening AND _platform.data_api_exposed(q.pronamespace)))
              ORDER BY q.oid
    LOOP
        PERFORM _platform.data_api_function(r.oid, false, NOT opening);
    END LOOP;
    FOR r IN SELECT s.oid FROM pg_catalog.pg_namespace s
              WHERE s.nspname !~ '^pg_' AND s.nspname <> 'information_schema'
                AND (since IS NULL OR (age(s.xmin) <= 0 AND (s.cmin::text::bigint > since OR s.xmax::text <> '0')))
    LOOP
        PERFORM _platform.data_api_schema(r.oid, opening AND _platform.data_api_exposed(r.oid), false);
    END LOOP;
    IF since IS NULL THEN
        DELETE FROM _platform.data_api_relations x WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class k WHERE k.oid = x.oid);
        DELETE FROM _platform.data_api_saved x WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class k WHERE k.oid = x.oid);
        DELETE FROM _platform.data_api_functions x WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_proc q WHERE q.oid = x.oid);
    END IF;
END
$f$;

-- A schema change: a version row that nobody else holds goes up (or a new one is added), and the
-- service's open connections hear `pgrst` at the commit. Returns the command id of this
-- transaction's previous raise (-1 without one): the catalog rows newer than it are this
-- command's. The writer is read from the transaction itself, never from a setting the tenant
-- could write.
CREATE OR REPLACE FUNCTION _platform.data_api_changed() RETURNS bigint
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
DECLARE
    me bigint := pg_current_xact_id()::text::bigint;
    since bigint;
    s bigint;
BEGIN
    -- Trusted only on a row that nothing rolled back touched: then `cmin` is a real command id.
    SELECT max(CASE WHEN v.xmax::text = '0' AND age(v.xmin) <= 0 THEN v.cmin::text::bigint ELSE -1 END), min(v.slot)
      INTO since, s FROM _platform.data_api_versions v WHERE v.writer = me;
    IF s IS NULL THEN
        BEGIN
            SELECT v.slot INTO s FROM _platform.data_api_versions v ORDER BY v.slot LIMIT 1 FOR UPDATE SKIP LOCKED;
        EXCEPTION WHEN serialization_failure THEN
            -- REPEATABLE READ, and another transaction raised that row since this one began.
            s := NULL;
        END;
    END IF;
    IF s IS NULL THEN
        INSERT INTO _platform.data_api_versions (n, writer) VALUES (1, me);
    ELSE
        UPDATE _platform.data_api_versions SET n = n + 1, writer = me WHERE slot = s;
    END IF;
    PERFORM pg_notify('pgrst', 'reload schema');
    RETURN coalesce(since, -1);
END
$f$;

-- What the service compares with its cache when it opens a connection (after `LISTEN pgrst`).
-- Only the two logins may call it; after `SET ROLE` to a visitor's role it is out of reach.
CREATE OR REPLACE FUNCTION _platform.data_api_version() RETURNS text
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
    SELECT d.schema_epoch::text || ':' || (SELECT coalesce(sum(v.n), 0) FROM _platform.data_api_versions v)::text
      FROM _platform.data_api d
$f$;

-- ddl_command_end: grant when a condition starts to hold, take away when it stops, in the same
-- transaction as the change. `event_triggers = off` for the function only: what it runs itself
-- (grants, RLS) does not fire it again. Only a superuser can set it; the function's owner is one,
-- the tenant is not.
CREATE OR REPLACE FUNCTION _platform.data_api_ddl() RETURNS event_trigger
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET event_triggers = off AS $f$
DECLARE
    cmd record;
    mine boolean := false;
    since bigint;
    state text;
    settings record;
    ctx text;
    rest text;
    stmt text;
BEGIN
    SELECT d.enabled, d.auto_rls INTO settings FROM _platform.data_api d;
    IF NOT FOUND OR NOT settings.enabled THEN
        RETURN;
    END IF;
    -- Temporary objects first: apps make them all the time, and they are no part of the schema.
    -- Extensions are left alone, and so are the commands that change nothing granted or cached (a
    -- refresh every minute must not make the service read the schema every minute). The version
    -- goes up outside the block below, so a failure there does not undo it.
    IF NOT EXISTS (SELECT 1 FROM pg_event_trigger_ddl_commands() c
                    WHERE c.schema_name IS DISTINCT FROM 'pg_temp' AND NOT c.in_extension
                      AND c.command_tag NOT IN ('REFRESH MATERIALIZED VIEW', 'REINDEX', 'COMMENT', 'SECURITY LABEL')) THEN
        RETURN;
    END IF;
    since := _platform.data_api_changed();
    BEGIN
        FOR cmd IN SELECT * FROM pg_event_trigger_ddl_commands() c
                    WHERE c.schema_name IS DISTINCT FROM 'pg_temp' AND NOT c.in_extension
                      AND c.command_tag NOT IN ('REFRESH MATERIALIZED VIEW', 'REINDEX', 'COMMENT', 'SECURITY LABEL') LOOP
            IF cmd.command_tag IN ('GRANT', 'REVOKE') THEN
                -- A GRANT names no object here: the catalog rows this command wrote.
                mine := true;
                IF cmd.command_tag = 'REVOKE' AND upper(cmd.object_type) = 'TABLE' THEN
                    -- Our own frame alone: the client's script. Below a `SQL statement` frame:
                    -- that statement (dynamic SQL too). Inside anything else (a SQL function,
                    -- another language): nothing to read, so every closed relation.
                    GET DIAGNOSTICS ctx = PG_CONTEXT;
                    IF strpos(ctx, E'\n') = 0 THEN
                        stmt := current_query();
                    ELSE
                        rest := substr(ctx, strpos(ctx, E'\n') + 1);
                        stmt := CASE WHEN rest LIKE 'SQL statement "%'
                                     THEN substr(rest, 16, greatest(0, length(rest) - strpos(reverse(rest), '"') - 15)) END;
                    END IF;
                    PERFORM _platform.data_api_forget(stmt, false);
                END IF;
            ELSIF cmd.classid = 'pg_catalog.pg_class'::regclass THEN
                -- Auto-RLS gives nothing, but a restore keeps the tables as they were at the source.
                IF settings.auto_rls AND _platform.data_api_defaults()
                   AND cmd.command_tag IN ('CREATE TABLE', 'CREATE TABLE AS', 'SELECT INTO')
                   AND EXISTS (SELECT 1 FROM pg_catalog.pg_class k
                                WHERE k.oid = cmd.objid AND k.relkind IN ('r', 'p') AND NOT k.relrowsecurity
                                  AND _platform.data_api_exposed(k.relnamespace)) THEN
                    EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', cmd.objid::regclass);
                END IF;
                PERFORM _platform.data_api_relation(cmd.objid, true, true);
            ELSIF cmd.classid = 'pg_catalog.pg_proc'::regclass THEN
                PERFORM _platform.data_api_function(cmd.objid, true, true);
            ELSIF cmd.classid = 'pg_catalog.pg_namespace'::regclass THEN
                PERFORM _platform.data_api_schema(cmd.objid, true);
            END IF;
        END LOOP;
        IF mine THEN
            PERFORM _platform.data_api_sync(false, since);
        END IF;
    EXCEPTION WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS state = RETURNED_SQLSTATE;
        -- What cannot be closed (a grant, a function, a schema) is refused.
        IF EXISTS (SELECT 1 FROM pg_event_trigger_ddl_commands() c
                    WHERE NOT c.in_extension AND c.schema_name IS DISTINCT FROM 'pg_temp'
                      AND (c.command_tag = 'GRANT'
                           OR c.classid IN ('pg_catalog.pg_proc'::regclass, 'pg_catalog.pg_namespace'::regclass))) THEN
            RAISE EXCEPTION USING ERRCODE = state,
                MESSAGE = format('the Data API could not check this command (SQLSTATE %s), so it is refused', state);
        END IF;
        -- A REVOKE is what somebody runs in an emergency: it goes through, and everything that
        -- was kept for closed relations is forgotten.
        IF EXISTS (SELECT 1 FROM pg_event_trigger_ddl_commands() c WHERE c.command_tag = 'REVOKE') THEN
            PERFORM _platform.data_api_forget('', true);
        END IF;
        -- Fails closed: what this command touched is closed; the reason is kept for the console.
        -- If this fails too, the command is refused.
        FOR cmd IN SELECT * FROM pg_event_trigger_ddl_commands() c
                    WHERE c.classid = 'pg_catalog.pg_class'::regclass AND NOT c.in_extension LOOP
            PERFORM _platform.data_api_close(cmd.objid);
        END LOOP;
        UPDATE _platform.data_api
           SET error = format('An event trigger of the Data API failed (SQLSTATE %s); what that command changed stays closed.', state),
               error_at = now();
        RAISE WARNING 'Data API: the event trigger failed (SQLSTATE %); what this command changed stays closed', state;
    END;
END
$f$;

-- sql_drop: what was remembered about dropped objects goes (their oids may come back).
CREATE OR REPLACE FUNCTION _platform.data_api_drop() RETURNS event_trigger
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_event_trigger_dropped_objects() o WHERE NOT o.is_temporary) THEN
        PERFORM _platform.data_api_changed();
    END IF;
    BEGIN
        DELETE FROM _platform.data_api_relations x USING pg_event_trigger_dropped_objects() o
         WHERE o.classid = 'pg_catalog.pg_class'::regclass AND x.oid = o.objid;
        DELETE FROM _platform.data_api_saved x USING pg_event_trigger_dropped_objects() o
         WHERE o.classid = 'pg_catalog.pg_class'::regclass AND x.oid = o.objid;
        DELETE FROM _platform.data_api_functions x USING pg_event_trigger_dropped_objects() o
         WHERE o.classid = 'pg_catalog.pg_proc'::regclass AND x.oid = o.objid;
    EXCEPTION WHEN OTHERS THEN
        -- A row left behind only keeps a reused oid as it was; the next start prunes it.
        RAISE WARNING 'Data API: could not forget a dropped object';
    END;
END
$f$;

-- Signatures of an earlier draft: `data_api_sync(opening)` would be ambiguous next to them.
DROP FUNCTION IF EXISTS _platform.data_api_sync(boolean, boolean);
DROP FUNCTION IF EXISTS _platform.data_api_open(oid, boolean);
DROP FUNCTION IF EXISTS _platform.data_api_save(oid, oid[]);

DO $do$ DECLARE f regprocedure; BEGIN
    FOR f IN SELECT p.oid::pg_catalog.regprocedure FROM pg_catalog.pg_proc p
              WHERE p.pronamespace = '_platform'::regnamespace AND p.proname LIKE 'data\_api\_%' LOOP
        EXECUTE pg_catalog.format('ALTER FUNCTION %s OWNER TO CURRENT_USER', f);
        EXECUTE pg_catalog.format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    END LOOP;
END $do$;
GRANT USAGE ON SCHEMA _platform TO authenticator, oxa_service;
GRANT EXECUTE ON FUNCTION _platform.data_api_version() TO authenticator, oxa_service;
DROP EVENT TRIGGER IF EXISTS oxarium_data_api_ddl;
CREATE EVENT TRIGGER oxarium_data_api_ddl ON ddl_command_end EXECUTE FUNCTION _platform.data_api_ddl();
DROP EVENT TRIGGER IF EXISTS oxarium_data_api_drop;
CREATE EVENT TRIGGER oxarium_data_api_drop ON sql_drop EXECUTE FUNCTION _platform.data_api_drop();
