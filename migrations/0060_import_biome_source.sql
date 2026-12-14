-- Imports may come from Biome (migration.md "MG-01: Biome"). Widening a
-- CHECK: NOT VALID first (no scan under the lock), then validated.
ALTER TABLE imports DROP CONSTRAINT imports_sources_check,
    ADD CONSTRAINT imports_sources_check
        CHECK (sources <@ ARRAY['biome', 'supabase', 'vercel'] AND cardinality(sources) BETWEEN 1 AND 2) NOT VALID;
ALTER TABLE imports VALIDATE CONSTRAINT imports_sources_check;
