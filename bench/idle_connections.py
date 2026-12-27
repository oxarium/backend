#!/usr/bin/env python3
"""What the connections of consoles that nobody uses hold, minute by minute, and what their Postgres spends.

    idle_connections.py MINUTES NAME=PORT…
"""
import re
import sys
import time

import psycopg

TICK = 100


def one(pid):
    with open(f"/proc/{pid}/status") as f:
        anon = int(re.search(r"RssAnon:\s+(\d+)", f.read())[1])
    with open(f"/proc/{pid}/stat") as f:
        words = f.read().rsplit(")", 1)[1].split()
    return anon, (int(words[11]) + int(words[12])) / TICK


def look(port):
    with psycopg.connect(f"postgres://oxarium:ci@127.0.0.1:{port}/oxarium", autocommit=True) as db:
        rows = db.execute("SELECT pid, extract(epoch FROM now() - backend_start)::int FROM pg_stat_activity "
                          "WHERE backend_type = 'client backend' AND pid <> pg_backend_pid() ORDER BY backend_start").fetchall()
    return {pid: (age, *one(pid)) for pid, age in rows}


def main(minutes, words):
    ports = dict(w.split("=") for w in words)
    before = {name: look(port) for name, port in ports.items()}
    first = before
    for minute in range(1, int(minutes) + 1):
        time.sleep(60)
        print(f"minute {minute}", flush=True)
        for name, port in ports.items():
            now = look(port)
            spent = sum(v[2] - before[name].get(pid, (0, 0, 0))[2] for pid, v in now.items())
            sizes = sorted((v[1] for v in now.values()), reverse=True)
            print(f"  {name:14} {sum(sizes) / 1024:6.1f} MiB of their own: {', '.join(f'{s / 1024:.1f}' for s in sizes)}; CPU of the minute {spent * 1000:.0f} ms")
            before[name] = now
    print("\n| console | connections, MiB | together | CPU of its connections, ms a minute |\n| --- | --- | ---: | ---: |")
    for name in ports:
        now = before[name]
        spent = sum(v[2] - first[name].get(pid, (0, 0, 0))[2] for pid, v in now.items()) / int(minutes)
        sizes = sorted((v[1] for v in now.values()), reverse=True)
        print(f"| {name} | {', '.join(f'{s / 1024:.1f}' for s in sizes)} | {sum(sizes) / 1024:.1f} | {spent * 1000:.0f} |")


main(sys.argv[1], sys.argv[2:])
