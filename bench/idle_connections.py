#!/usr/bin/env python3
"""What the connections of consoles that nobody uses hold after some minutes, and what it is made of.

    idle_connections.py MINUTES NAME=PORT…

For the two connections that work: the memory of the process, what Postgres says of it by kind (pg_log_backend_memory_contexts),
and the rest, which the C library keeps.
"""
import collections
import json
import re
import subprocess
import sys
import time

import psycopg


def anon(pid):
    with open(f"/proc/{pid}/status") as f:
        return int(re.search(r"RssAnon:\s+(\d+)", f.read())[1])


def cpu(pid):
    with open(f"/proc/{pid}/stat") as f:
        words = f.read().rsplit(")", 1)[1].split()
    return (int(words[11]) + int(words[12])) * 10


def heap(pid):
    """The heap and the rest of what the process has for itself, in KiB."""
    sizes, name = collections.Counter(), None
    # Of another user's process, so it takes root.
    for line in subprocess.run(["sudo", "cat", f"/proc/{pid}/smaps"], capture_output=True, text=True, check=True).stdout.splitlines():
        if re.match(r"[0-9a-f]+-[0-9a-f]+ ", line):
            words = line.split(None, 5)
            name = words[5].strip() if len(words) > 5 else "(no name)"
            name = name if name in ("[heap]", "(no name)") else "files"
        elif line.startswith("Anonymous:"):
            sizes[name] += int(line.split()[1])
    return dict(sizes)


def connect(port):
    return psycopg.connect(f"postgres://oxarium:ci@127.0.0.1:{port}/oxarium", autocommit=True)


def workers(db):
    rows = db.execute("SELECT pid FROM pg_stat_activity WHERE backend_type = 'client backend' AND pid <> pg_backend_pid()").fetchall()
    return sorted((pid for pid, in rows), key=anon, reverse=True)


KINDS = ("CachedPlanSource", "CachedPlanQuery", "CachedPlan", "index info", "relation rules", "CacheMemoryContext", "MessageContext",
         "Relcache by OID", "PortalContext", "TopMemoryContext", "not named")


def contexts(name, db, pid):
    """The memory contexts of another connection, by kind: what they have, and how many there are."""
    since = time.time() - 1
    db.execute("SELECT pg_log_backend_memory_contexts(%s)", (pid,))
    time.sleep(2)
    logs = subprocess.run(["docker", "logs", "--since", f"{since:.0f}", f"pg-{name}"], capture_output=True, text=True, check=True)
    total, count, free = collections.Counter(), collections.Counter(), 0
    for line in (logs.stdout + logs.stderr).splitlines():
        if f"[{pid}]" not in line:
            continue
        # Postgres names the newest hundred children of a context and sums up the rest.
        rest = re.search(r"level: \d+; (\d+) more child contexts containing (\d+) total in \d+ blocks; (\d+) free", line)
        m = rest or re.search(r"level: \d+; ([^:]+): (\d+) total in \d+ blocks; (\d+) free", line)
        if m:
            kind = "not named" if rest else next((k for k in KINDS if m[1].startswith(k)), "others")
            total[kind] += int(m[2])
            count[kind] += int(m[1]) if rest else 1
            free += int(m[3])
    return total, count, free


def main(minutes, words):
    ports = dict(w.split("=") for w in words)
    links = {name: connect(port) for name, port in ports.items()}
    spent = {}
    for minute in range(int(minutes) + 1):
        for name, db in links.items():
            spent.setdefault(name, []).append(sum(cpu(pid) for pid in workers(db)))
        if minute < int(minutes):
            time.sleep(60)
    print("| console | connections, MiB | together | CPU, ms a minute |\n| --- | --- | ---: | ---: |")
    for name, db in links.items():
        sizes = [anon(pid) for pid in workers(db)]
        print(f"| {name} | {', '.join(f'{s / 1024:.1f}' for s in sizes)} | {sum(sizes) / 1024:.1f} | {(spent[name][-1] - spent[name][0]) / int(minutes):.0f} |", flush=True)
    print("\nThe two that work, KiB (and how many):\n")
    print("| console | all | " + " | ".join(KINDS) + " | others | contexts together | free in them | beyond them | heap, other |")
    print("| --- | ---: |" + " ---: |" * (len(KINDS) + 5))
    for name, db in links.items():
        for pid in workers(db)[:2]:
            total, count, free = contexts(name, db, pid)
            size, together = anon(pid), sum(total.values())
            cells = [f"{total[k] / 1024:.0f} ({count[k]})" for k in (*KINDS, "others")]
            print(f"| {name} | {size} | " + " | ".join(cells) + f" | {together / 1024:.0f} | {free / 1024:.0f} | {size - together / 1024:.0f} | {json.dumps(heap(pid))} |", flush=True)


main(sys.argv[1], sys.argv[2:])
