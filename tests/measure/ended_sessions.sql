-- Not for main: how long it takes to end all sessions of a workspace, as its tables have them.
\set ON_ERROR_STOP on
CREATE ROLE sys NOLOGIN;
CREATE ROLE platform LOGIN INHERIT PASSWORD 'platform';
GRANT sys TO platform;
CREATE SCHEMA auth AUTHORIZATION sys;
CREATE SCHEMA auth_private AUTHORIZATION sys;
SET ROLE sys;
CREATE TABLE auth.users (id uuid PRIMARY KEY, email text);
CREATE TABLE auth_private.sessions (
    id uuid PRIMARY KEY, user_id uuid NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
    token_hash bytea NOT NULL UNIQUE, auth_time timestamptz NOT NULL DEFAULT now(), amr text[] NOT NULL DEFAULT '{}',
    ip text, user_agent text, created_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(), expires_at timestamptz NOT NULL, project_id uuid);
CREATE INDEX ON auth_private.sessions (user_id);
CREATE INDEX ON auth_private.sessions (expires_at);
CREATE INDEX ON auth_private.sessions (project_id, user_id);
CREATE TABLE auth_private.grants (
    code_hash bytea PRIMARY KEY, family_id uuid NOT NULL, client_id text NOT NULL, project_id uuid NOT NULL,
    redirect_uri text NOT NULL, code_challenge text NOT NULL,
    user_id uuid NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
    session_id uuid NOT NULL REFERENCES auth_private.sessions (id) ON DELETE CASCADE,
    scope text NOT NULL, nonce text, env text NOT NULL, created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL, consumed_at timestamptz);
CREATE INDEX ON auth_private.grants (expires_at);
CREATE TABLE auth_private.refresh_tokens (
    id uuid PRIMARY KEY, family_id uuid NOT NULL, token_hash bytea NOT NULL UNIQUE,
    user_id uuid NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
    session_id uuid NOT NULL REFERENCES auth_private.sessions (id) ON DELETE CASCADE,
    client_id text NOT NULL, project_id uuid NOT NULL, scope text NOT NULL, env text NOT NULL,
    confidential boolean NOT NULL DEFAULT false, created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL, rotated_at timestamptz, reply_key_id text, reply_sealed bytea);
CREATE INDEX ON auth_private.refresh_tokens (family_id);
CREATE INDEX ON auth_private.refresh_tokens (session_id);
CREATE INDEX ON auth_private.refresh_tokens (user_id, project_id);
CREATE INDEX ON auth_private.refresh_tokens (expires_at);
DO $$ DECLARE t text; BEGIN
    FOREACH t IN ARRAY ARRAY['sessions', 'grants', 'refresh_tokens'] LOOP
        EXECUTE format('ALTER TABLE auth_private.%I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('CREATE POLICY all_of_it ON auth_private.%I TO sys USING (true) WITH CHECK (true)', t);
    END LOOP;
END $$;
INSERT INTO auth.users SELECT gen_random_uuid(), n || '@example.test' FROM generate_series(1, 100000) n;
CREATE TABLE auth_private.numbered AS SELECT id, row_number() OVER () AS n FROM auth.users;
INSERT INTO auth_private.sessions (id, user_id, token_hash, amr, ip, user_agent, created_at, last_seen_at, expires_at)
SELECT gen_random_uuid(), u.id, sha256(convert_to(u.id::text || k, 'UTF8')), '{password}', '198.51.100.1',
       repeat('x', 110), now() - (u.n * 3 + k) * interval '8 seconds', now() - (u.n * 3 + k) * interval '8 seconds',
       now() + interval '1 day'
  FROM auth_private.numbered u, generate_series(1, 3) k;
INSERT INTO auth_private.refresh_tokens
       (id, family_id, token_hash, user_id, session_id, client_id, project_id, scope, env, expires_at)
SELECT gen_random_uuid(), s.id, sha256(convert_to(s.id::text || k, 'UTF8')), s.user_id, s.id, 'client', s.id,
       'openid profile email', 'production', now() + interval '1 day'
  FROM auth_private.sessions s, generate_series(1, 3) k;
-- The codes of the last hour: 10,000 sign-ins a day.
INSERT INTO auth_private.grants
       (code_hash, family_id, client_id, project_id, redirect_uri, code_challenge, user_id, session_id, scope, env,
        expires_at)
SELECT sha256(convert_to(s.id::text, 'UTF8')), s.id, 'client', s.id, 'https://app.example.test/callback',
       repeat('c', 43), s.user_id, s.id, 'openid profile email', 'production', now()
  FROM auth_private.sessions s LIMIT 420;
DROP TABLE auth_private.numbered;
RESET ROLE;
VACUUM ANALYZE;
CHECKPOINT;
