-- Recent sign-in (console): when a person last proved they are at the keyboard in this session,
-- by signing in or through POST /v1/auth/confirm. A few actions that outlive a session need it
-- within the last 10 minutes. Open sessions count from when they were opened.

ALTER TABLE sessions ADD COLUMN confirmed_at timestamptz;
UPDATE sessions SET confirmed_at = created_at;
ALTER TABLE sessions ALTER COLUMN confirmed_at SET DEFAULT now(), ALTER COLUMN confirmed_at SET NOT NULL;
