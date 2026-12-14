-- A PITR restore of a Workspace DB brings old sign-in sessions back; until the control plane
-- has deleted them (auth.md "Restore"), the database counts as not ready for sign-in.
ALTER TABLE databases ADD COLUMN revoke_sessions boolean NOT NULL DEFAULT false;
