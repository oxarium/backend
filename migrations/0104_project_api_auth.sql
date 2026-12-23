-- What a project's API host (supabase-js) allows: its sign-up setting (null: the workspace's), whether a
-- sign-up must confirm its address, anonymous sign-in, manual linking of identities, a recent proof for
-- a password change, the shortest password, and the app's own address for mailed links.
ALTER TABLE project_auth
    ADD COLUMN signup                 text CHECK (signup IN ('open', 'closed')),
    ADD COLUMN confirm_email          boolean NOT NULL DEFAULT true,
    ADD COLUMN anonymous              boolean NOT NULL DEFAULT false,
    ADD COLUMN manual_linking         boolean NOT NULL DEFAULT false,
    ADD COLUMN secure_password_change boolean NOT NULL DEFAULT false,
    ADD COLUMN password_min_length    integer NOT NULL DEFAULT 10 CHECK (password_min_length BETWEEN 10 AND 128),
    ADD COLUMN email_link             text CHECK (email_link IS NULL OR char_length(email_link) <= 2000);
