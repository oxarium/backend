#!/usr/bin/env python3
"""Writes tests/fixtures/data_api.sql and tests/fixtures/messages.sql: what the agent runs in a
project's database for the Data API (the helpers in `auth`, the platform's tables and functions,
the event triggers) and after it for messages (the schema `realtime`), so that the tests meet the
real triggers in the test Postgres. Run from backend/ when the agent's SQL changed:

    python3 scripts/agent_sql.py <commit of the agent>

It reads that commit from ../node and names it in the first line. The fixtures are never edited by
hand: a change is one of the agent's."""

import os
import re
import subprocess
import sys

BACKEND = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NODE = os.path.join(os.path.dirname(BACKEND), "node")
FIXTURES = os.path.join(BACKEND, "tests", "fixtures")
SOURCE = "src/postgres/data_api.rs"
MESSAGES = "src/postgres/messages.sql"


def git(*args):
    return subprocess.run(["git", "-C", NODE, *args], check=True, capture_output=True, text=True).stdout


def constant(source, name):
    """The text of `const NAME: &str`, raw or without a backslash in it."""
    found = re.search(rf'^const {name}: &str = (?:r#"(.*?)"#|"([^"\\]*)");', source, re.S | re.M)
    if not found:
        sys.exit(f"{SOURCE} has no {name} that this script can read")
    return found[1] or found[2]


def write(name, title, source, commit, sql):
    # The agent's superuser has this name, the tests' another.
    sql = re.sub(r"\b(AUTHORIZATION|OWNER TO) postgres\b", r"\1 CURRENT_USER", sql)
    sql = sql.replace("'postgres'", "current_user")
    if re.search(r"\bpostgres\b", sql):
        sys.exit(f"{source} names its superuser elsewhere than as an owner")
    with open(os.path.join(FIXTURES, name), "w", encoding="utf-8") as f:
        f.write(f"-- {title}, as the agent sets it up: {source} of its commit\n")
        f.write(f"-- {commit}, written by scripts/agent_sql.py.\n\n{sql}")
    print(f"tests/fixtures/{name}: {sql.count(chr(10))} lines of {commit[:12]}")


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    commit = git("rev-parse", "--verify", sys.argv[1] + "^{commit}").strip()
    source = git("show", f"{commit}:{SOURCE}")
    # Memberships and the rights on the database are the whole cluster's: the tests have none.
    helpers = constant(source, "ROLES_AND_PRIVILEGES")
    helpers = helpers[helpers.index("CREATE SCHEMA IF NOT EXISTS auth "):]
    sql = helpers + constant(source, "PLATFORM") + constant(source, "TRIGGERS")
    write("data_api.sql", "The Data API in a project's database", SOURCE, commit, sql)
    # Its role is the whole cluster's, too: the tests make it beside the others.
    messages = git("show", f"{commit}:{MESSAGES}")
    messages = messages[messages.index("-- Until when somebody is connected"):]
    write("messages.sql", "Messages and private channels", MESSAGES, commit, messages)


if __name__ == "__main__":
    main()
