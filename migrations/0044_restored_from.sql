-- A database restored from another one (restore into a new database, #30):
-- { "database_id", "ref", "target" }. Nullable, no default: no rewrite;
-- binaries before this neither read nor write it.
ALTER TABLE databases ADD COLUMN restored_from jsonb;
