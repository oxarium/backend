"""mutate.py <name>: takes one rule out of the importer; the tests have to notice."""
import sys
CHANGES = {
    # The check before the commit finds nothing.
    "no-check": ("src/imports/access.rs", "    const WATCHED: [usize; 3] = [ANON, SIGNED_IN, PUBLIC];\n",
                 "    const WATCHED: [usize; 3] = [ANON, SIGNED_IN, PUBLIC];\n    if source.schemas.len() < usize::MAX {\n        return None;\n    }\n"),
    # Nothing is taken from the roles by name.
    "nothing-taken": ("src/imports/access.rs", "for part in tables.chunks(BATCH) {", "for part in tables.chunks(BATCH).take(0) {"),
    # A table stays open although a policy of it is missing.
    "open-without-policy": ("src/imports/access.rs", "shut.insert((p.schema.clone(), p.table.clone()));", "let _ = &mut shut;"),
    # Every function is switched on for whoever could call it.
    "all-functions": ("src/imports/access.rs", "[called & 1 != 0, called & 2 != 0, f.callable]", "[true, true, called != 77 && f.callable]"),
    # Everybody may call what nobody could at the source.
    "public-functions": ("src/imports/access.rs", "for part in routines.chunks(BATCH) {", "for part in routines.chunks(BATCH).take(0) {"),
    # Row level security does not come.
    "no-rls": ("src/imports/access.rs", "for t in cat.tables.iter().filter(|t| t.rls) {", "for t in cat.tables.iter().filter(|t| t.rls && t.force) {"),
    # What a policy needs and does not reach is not named.
    "waiting-untold": ("src/imports/access.rs", "if !needs.is_empty() {", "if needs.len() > 9_999 {"),
    # What the app's own server loses is not named.
    "server-untold": ("src/imports/access.rs", "if less == 0 {", "if less < 99 {"),
    # The platform's defaults are on while the import runs.
    "defaults-on": ("src/imports/restore.rs", "SET oxarium.data_api_defaults = off", "SET oxarium.data_api_defaults = on"),
    # The users come after the database.
    "users-last": ("src/imports/job.rs", "                write_users(state, row, lease, &source, &mut src, report, cut).await?;\n", ""),
    # The restore is refused only after the users were written.
    "refused-late": ("src/imports/job.rs", "                open_target(state, row, lease, &order).await?.0.close().await;\n", ""),
    # The cutover does not look whether the Data API is that of the preview.
    "any-data-api": ("src/imports/access.rs", "self.enabled == rls.carried && (!self.enabled || set(&self.schemas) == set(&rls.exposed))",
                     "self.enabled == rls.carried || set(&self.schemas) == set(&rls.exposed)"),
}
name = sys.argv[1]
path, old, new = CHANGES[name]
text = open(path).read()
assert text.count(old) == 1, (name, text.count(old))
open(path, "w").write(text.replace(old, new))
