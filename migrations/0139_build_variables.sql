-- The variables that a build sees too (compute.md "Limits of a `build` instance"): those that a framework writes into its
-- pages, and those that somebody has chosen.
ALTER TABLE variables ADD COLUMN build boolean NOT NULL DEFAULT false;

-- What runs is behind its variables once a value has changed. Whether builds see it changes nothing there.
DROP TRIGGER variables_bump_environment ON variables;
CREATE TRIGGER variables_bump_environment
    AFTER INSERT OR DELETE ON variables
    FOR EACH ROW EXECUTE FUNCTION variables_bump_environment();
CREATE TRIGGER variables_bump_environment_on_change
    AFTER UPDATE ON variables
    FOR EACH ROW WHEN (OLD.value_sealed IS DISTINCT FROM NEW.value_sealed)
    EXECUTE FUNCTION variables_bump_environment();

UPDATE variables SET build = true
WHERE NOT managed
  AND key ~ '^(NEXT_PUBLIC|VITE|PUBLIC|NUXT_PUBLIC|REACT_APP|GATSBY|EXPO_PUBLIC|NG_APP|VUE_APP)_';
