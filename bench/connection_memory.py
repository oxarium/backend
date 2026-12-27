#!/usr/bin/env python3
"""Which statements of a control plane that nobody uses make a server process of its Postgres large.

    connection_memory.py NAME=PORT=LOGDIR…      a Postgres each, with a control plane that has run for a while

Prints what each connection holds, then every statement that came, in the order of what planning it takes, and how much a
fresh connection has grown when it has planned them all.
"""
import glob
import json
import re
import sys

import psycopg


def anon(pid):
    with open(f"/proc/{pid}/status") as f:
        return int(re.search(r"RssAnon:\s+(\d+)", f.read())[1])


def statements(logs):
    seen = {}
    for path in sorted(glob.glob(logs + "/*.json")):
        with open(path) as f:
            for line in f:
                row = json.loads(line)
                said = re.match(r"(?:execute [^:]*|statement): (.*)", row.get("message", ""), re.S)
                if said and row.get("user") and re.match(r"\s*(SELECT|WITH|INSERT|UPDATE|DELETE|MERGE)\b", said[1], re.I):
                    entry = seen.setdefault(said[1], [0, set()])
                    entry[0] += 1
                    entry[1].add(row["pid"])
    return seen


def main(words):
    planned, kept = {}, {}
    for word in words:
        name, port, logs = word.split("=")
        with psycopg.connect(f"postgres://oxarium:ci@127.0.0.1:{port}/oxarium", autocommit=True) as db:
            rows = db.execute("SELECT pid, extract(epoch FROM now() - backend_start)::int, wait_event FROM pg_stat_activity "
                              "WHERE backend_type = 'client backend' AND pid <> pg_backend_pid() ORDER BY backend_start").fetchall()
            sizes = [(pid, age, anon(pid)) for pid, age, _ in rows]
            print(f"## {name}: {len(sizes)} connections, {sum(s[2] for s in sizes)} KiB of their own: "
                  + ", ".join(f"{size} ({age} s)" for _, age, size in sizes))
            seen = statements(logs)
            me = db.execute("SELECT pg_backend_pid()").fetchone()[0]
            before, last, out = anon(me), anon(me), {}
            for sql, (calls, pids) in seen.items():
                try:
                    plan = db.execute("EXPLAIN (GENERIC_PLAN, MEMORY, FORMAT JSON) " + sql.replace("%", "%%"), ()).fetchone()[0][0]
                except psycopg.Error as error:
                    out[sql] = (0, 0, calls, len(pids), 0, str(error).split("\n")[0])
                    continue
                now = anon(me)
                memory = plan["Planning"]
                out[sql] = (memory["Memory Used"], memory["Memory Allocated"], calls, len(pids), now - last, "")
                last = now
            held = db.execute("SELECT sum(total_bytes)::bigint / 1024 FROM pg_backend_memory_contexts").fetchone()[0]
            print(f"{len(seen)} statements; a fresh connection had {before} KiB, and {last} after planning each once; its contexts hold {held}\n")
            planned[name] = out
        with psycopg.connect(f"postgres://oxarium:ci@127.0.0.1:{port}/oxarium", autocommit=True) as db:
            size = "SELECT sum(total_bytes)::bigint / 1024 FROM pg_backend_memory_contexts"
            db.execute(size)
            last = db.execute(size).fetchone()[0]
            for n, sql in enumerate(seen):
                try:
                    db.execute(f"PREPARE s{n} AS " + sql)
                except psycopg.Error:
                    continue
                now = db.execute(size).fetchone()[0]
                kept[name, sql], last = now - last, now
    newest = list(planned)[-1]
    others = {sql for name in list(planned)[:-1] for sql in planned[name]}
    print("| planning, KiB (allocated) | grew by | kept when prepared | calls | connections | | statement |\n"
          "| ---: | ---: | ---: | ---: | ---: | --- | --- |")
    for sql, (used, allocated, calls, pids, grew, error) in sorted(planned[newest].items(), key=lambda x: -x[1][1])[:45]:
        short = re.sub(r"\s+", " ", sql)
        print(f"| {used} ({allocated}) | {grew} | {kept.get((newest, sql), '')} | {calls} | {pids} | {'' if sql in others else 'new'} {error[:60]} | `{short[:170]}` {len(short)} |")
    for name, out in planned.items():
        total = sum(v[1] for v in out.values())
        print(f"\n{name}: planning all takes {total} KiB; the ten largest: " + ", ".join(str(v[1]) for v in sorted(out.values(), key=lambda v: -v[1])[:10]))
        print(f"{name}: failed to plan: {sum(bool(v[5]) for v in out.values())}")


main(sys.argv[1:])
