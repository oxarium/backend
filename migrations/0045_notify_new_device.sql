-- The workspace setting `notify_new_device` (auth.md "Email"): mail a user
-- when they sign in from a browser not seen in 90 days. Off by default; a
-- constant default adds the column without a rewrite, and binaries before
-- this neither read nor write it.
ALTER TABLE workspace_auth ADD COLUMN notify_new_device boolean NOT NULL DEFAULT false;
