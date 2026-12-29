-- The login of a project's app (`DATABASE_URL`) with the rights of the owner of its tables (database.md "The app's own
-- login"): frameworks bring their tables up to date with the one address that they are given. Every database that a
-- project gets from now on has it. An update changes nothing in one that is there: that one gets it with the first
-- deployment whose code asks for a database.
ALTER TABLE databases ADD COLUMN app_as_owner boolean NOT NULL DEFAULT false;
