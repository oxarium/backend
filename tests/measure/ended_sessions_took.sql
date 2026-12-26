-- As the runtime's role, with its limits lifted: how long each way takes.
\set ON_ERROR_STOP on
\pset format unaligned
\pset tuples_only on
SELECT 'sessions ' || count(*) FROM auth_private.sessions;
SELECT 'tokens ' || count(*) FROM auth_private.refresh_tokens;
SELECT 'codes ' || count(*) FROM auth_private.grants;
\timing on
\echo one statement for all, 420 codes
BEGIN;
DELETE FROM auth_private.refresh_tokens;
WITH ended AS (DELETE FROM auth_private.sessions WHERE true RETURNING id, project_id, last_seen_at)
SELECT count(*) FROM (SELECT id FROM ended ORDER BY last_seen_at DESC LIMIT 10000) t;
ROLLBACK;
\echo the codes first
BEGIN;
DELETE FROM auth_private.grants;
DELETE FROM auth_private.refresh_tokens;
DELETE FROM auth_private.sessions;
ROLLBACK;
\echo batches, each for itself
DELETE FROM auth_private.grants;
DELETE FROM auth_private.refresh_tokens WHERE ctid = ANY(ARRAY(SELECT ctid FROM auth_private.refresh_tokens LIMIT 100000));
DELETE FROM auth_private.refresh_tokens WHERE ctid = ANY(ARRAY(SELECT ctid FROM auth_private.refresh_tokens LIMIT 100000));
DELETE FROM auth_private.refresh_tokens WHERE ctid = ANY(ARRAY(SELECT ctid FROM auth_private.refresh_tokens LIMIT 10000));
WITH ended AS (DELETE FROM auth_private.sessions WHERE id IN (SELECT id FROM auth_private.sessions ORDER BY last_seen_at DESC LIMIT 10000) RETURNING id, last_seen_at)
SELECT count(*) FROM (SELECT id FROM ended ORDER BY last_seen_at DESC LIMIT 10000) t;
DELETE FROM auth_private.sessions WHERE ctid = ANY(ARRAY(SELECT ctid FROM auth_private.sessions LIMIT 10000));
DELETE FROM auth_private.sessions WHERE ctid = ANY(ARRAY(SELECT ctid FROM auth_private.sessions LIMIT 10000));
\echo emptied as a whole
BEGIN;
SELECT count(*) FROM (SELECT id FROM auth_private.sessions ORDER BY last_seen_at DESC LIMIT 10000) t;
TRUNCATE auth_private.sessions, auth_private.grants, auth_private.refresh_tokens;
COMMIT;
SELECT 'left ' || count(*) FROM auth_private.sessions;
