#!/usr/bin/env python3
"""Writes tests/fixtures/data_api.sql: what the agent runs in a project's database for the Data
API (the helpers in `auth`, the platform's tables and functions, the event triggers), so that the
tests meet the real triggers in the test Postgres. Run from backend/ when the agent's SQL changed:

    python3 scripts/agent_sql.py <commit of the agent>

It reads that commit from ../node and names it in the first line. The fixture is never edited by
hand: a change is one of the agent's."""

import os
import re
import subprocess
import sys

BACKEND = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NODE = os.path.join(os.path.dirname(BACKEND), "node")
SOURCE = "src/postgres/data_api.rs"
OUT = os.path.join(BACKEND, "tests", "fixtures", "data_api.sql")


def git(*args):
    return subprocess.run(["git", "-C", NODE, *args], check=True, capture_output=True, text=True).stdout


def constant(source, name):
    """The text of `const NAME: &str`, raw or without a backslash in it."""
    found = re.search(rf'^const {name}: &str = (?:r#"(.*?)"#|"([^"\\]*)");', source, re.S | re.M)
    if not found:
        sys.exit(f"{SOURCE} has no {name} that this script can read")
    return found[1] or found[2]


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    commit = git("rev-parse", "--verify", sys.argv[1] + "^{commit}").strip()
    source = git("show", f"{commit}:{SOURCE}")
    # Memberships and the rights on the database are the whole cluster's: the tests have none.
    helpers = constant(source, "ROLES_AND_PRIVILEGES")
    helpers = helpers[helpers.index("CREATE SCHEMA IF NOT EXISTS auth "):]
    sql = helpers + constant(source, "PLATFORM") + constant(source, "TRIGGERS")
    # The agent's superuser has this name, the tests' another.
    sql = re.sub(r"\b(AUTHORIZATION|OWNER TO) postgres\b", r"\1 CURRENT_USER", sql)
    if re.search(r"\bpostgres\b", sql):
        sys.exit("the SQL names its superuser elsewhere than as an owner")
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(f"-- The Data API in a project's database, as the agent sets it up: {SOURCE} of its commit\n")
        f.write(f"-- {commit}, written by scripts/agent_sql.py.\n\n{sql}")
    print(f"{OUT}: {sql.count(chr(10))} lines of {commit[:12]}")


if __name__ == "__main__":
    main()
