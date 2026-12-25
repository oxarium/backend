"""Changes one rule of the Data API's list or advisor at a time; the tests have to notice each."""
import re
import subprocess
import sys
import time

SOURCE = "src/db/data_api.rs"
TEST = ["cargo", "test", "--locked", "--test", "data_api_list", "--no-fail-fast"]

# name, old, new: `old` stands exactly once in the source.
MUTANTS = [
    ("a closed table stays closed, as before the repair",
     "ELSE rel.condition IS NULL END AS is_open", "ELSE rel.condition IS NULL AND rel.held END AS is_open"),
    ("what a relation kept does not stand",
     """ \\
                    AND NOT (rel.seen AND (rel.anon <> '{{}}' OR rel.authenticated <> '{{}}')) AS fresh""", " AS fresh"),
    ("a grant on a column does not stand", "NOT rel.serving AND NOT rel.by_column", "NOT rel.serving"),
    ("the advisor knows no defaults", "(rel.fresh OR CASE WHEN t.own = 0", "(false OR CASE WHEN t.own = 0"),
    ("the advisor knows no defaults of the hidden table",
     "(EXISTS (SELECT 1 FROM held h WHERE h.oid = t.hidden AND h.fresh AND h.condition IS NULL)", "(false"),
    ("any number of columns", "WHERE k.n = 1", "WHERE k.n >= 1"),
    ("a partial index is an index", " AND i.indpred IS NULL", ""),
    ("an index that has the column second", "i.indkey[0] = a.attnum))", "a.attnum = ANY (i.indkey)))"),
    ("a comparison from the right", "OR pg_catalog.strpos(q.expr, ' = ' || q.name || ')') > 0", ""),
    ("names without quotes", "pg_catalog.quote_ident(a.attname) AS name", "a.attname::text AS name"),
    ("no IN", "OR pg_catalog.strpos(q.expr, '(' || q.name || ' IN (') > 0", ""),
    ("any policy lets write", "AND w.polcmd IN ('a', 'w', '*') ", ""),
    ("no grant is needed to write",
     "(rel.fresh OR CASE WHEN t.own = 0 THEN pg_catalog.has_any_column_privilege(r.oid, rel.oid, 'INSERT, UPDATE')",
     "(true OR CASE WHEN t.own = 0 THEN pg_catalog.has_any_column_privilege(r.oid, rel.oid, 'INSERT, UPDATE')"),
    ("a uuid can be guessed", "(a.atttypid = 'pg_catalog.uuid'::pg_catalog.regtype ", "(false "),
    ("a key that Postgres fills in", "OR i.indisprimary AND (a.atthasdef OR a.attidentity <> '')", ""),
    ("a foreign key to a number", ", \\\n                                   'pg_catalog.int4'::pg_catalog.regtype, "
     "'pg_catalog.int8'::pg_catalog.regtype)", ")"),
    ("every policy shows every row", " \\\n                                AND pg_catalog.pg_get_expr(s.polqual, "
     "s.polrelid) = 'true')", ")"),
    ("a policy without a grant shows the rows",
     "ELSE pg_catalog.has_column_privilege(r.oid, t.hidden, t.key, 'SELECT') END)", "ELSE true END)"),
]


def run():
    done = subprocess.run(TEST, capture_output=True, text=True, timeout=900)
    text = done.stdout + done.stderr
    compiled = "test result:" in text
    red = sorted(set(re.findall(r"^test (\S+) \.\.\. FAILED", text, re.M)))
    return done.returncode, compiled, red, text


MUTANTS = [m for m in MUTANTS if m[0] in ("a key that Postgres fills in", "a foreign key to a number", "a uuid can be guessed")]
source = open(SOURCE).read()
missing = [name for name, old, _ in MUTANTS if source.count(old) != 1]
if missing:
    sys.exit(f"not exactly once in the source: {missing}")
code, compiled, red, text = run()
if code != 0:
    print(text[-6000:])
    sys.exit(f"red without a change: {red}")
print("without a change: green", flush=True)
survived = []
for name, old, new in MUTANTS:
    start = time.monotonic()
    open(SOURCE, "w").write(source.replace(old, new))
    try:
        code, compiled, red, text = run()
    finally:
        open(SOURCE, "w").write(source)
    if not compiled:
        print(text[-3000:])
        survived.append(f"{name} (did not compile)")
    elif not red:
        survived.append(name)
    print(f"{'RED  ' if red else 'GREEN'} {name}: {', '.join(red) or '-'} ({time.monotonic() - start:.0f} s)", flush=True)
print(f"{len(MUTANTS) - len(survived)} of {len(MUTANTS)} noticed")
if survived:
    sys.exit(f"not noticed: {survived}")
