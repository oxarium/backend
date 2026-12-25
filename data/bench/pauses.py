#!/usr/bin/env python3
"""What stands still while a bench runs.

  pauses.py sample FILE            every 100 ms until it is ended: how far the WAL has come, what each
                                   process of Postgres waits for, and what the disk does
  pauses.py report FILE WINDOWS    for each run ("window <set> <server> <query> <connections> <from> <to>"
                                   and the bench line after it): the pauses in it, and what was
                                   waited for in them

A pause: two samples or more in a row in which the WAL grew by less than a tenth of the run's median.
"""
import collections
import json
import os
import re
import statistics
import subprocess
import sys

SQL = r"""
SELECT extract(epoch FROM clock_timestamp())::numeric(20, 3) || '|' || (pg_current_wal_insert_lsn() - '0/0') || '|' ||
  (pg_current_wal_flush_lsn() - '0/0') || '|' ||
  coalesce((SELECT string_agg(w || '=' || n, ',') FROM (
    SELECT coalesce(wait_event_type || ':' || wait_event, 'CPU') AS w, count(*) AS n FROM pg_stat_activity
    WHERE backend_type = 'client backend' AND state <> 'idle' AND pid <> pg_backend_pid() GROUP BY 1) a), '') || '|' ||
  coalesce((SELECT string_agg(replace(backend_type, ' ', '_') || '=' || coalesce(wait_event_type || ':' || wait_event, 'CPU') ||
      CASE WHEN backend_type = 'autovacuum worker' THEN '(' || left(regexp_replace(query, '[|,=()\s]+', ' ', 'g'), 60) || ')' ELSE '' END, ',')
    FROM pg_stat_activity WHERE backend_type IN ('checkpointer', 'walwriter', 'background writer', 'autovacuum worker')), '')
\watch 0.1
"""


def disk_of(where):
    """The whole disk under `where`, as /proc/diskstats names it."""
    source = subprocess.run(["findmnt", "-no", "SOURCE", "-T", where], capture_output=True, text=True).stdout.strip()
    name = os.path.basename(os.path.realpath(source.split("[")[0]))
    parent = subprocess.run(["lsblk", "-no", "PKNAME", "/dev/" + name], capture_output=True, text=True).stdout.split()
    return parent[0] if parent else name


def disk(name):
    with open("/proc/diskstats") as f:
        for line in f:
            p = line.split()
            if p[2] == name:
                # writes, sectors written, ms writing, in flight, ms busy, flushes, ms flushing
                return [int(p[7]), int(p[9]), int(p[10]), int(p[11]), int(p[12]), int(p[18]), int(p[19])]
    return [0] * 7


def memory():
    out = {}
    with open("/proc/meminfo") as f:
        for line in f:
            k, v = line.split(":")
            if k in ("Dirty", "Writeback"):
                out[k] = int(v.split()[0]) // 1024
    return [out.get("Dirty", 0), out.get("Writeback", 0)]


def sample(path):
    name = disk_of(os.environ.get("DISK_AT", "/var/lib/docker"))
    psql = subprocess.Popen(["psql", "-X", "-q", "-tA", "-h", "127.0.0.1", "-U", "postgres", "-d", "postgres"],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
    psql.stdin.write(SQL)
    psql.stdin.flush()
    with open(path, "w", buffering=1) as out:
        out.write(json.dumps({"disk": name}) + "\n")
        for line in psql.stdout:
            p = line.rstrip("\n").split("|")
            if len(p) == 5:
                out.write(json.dumps([float(p[0]), int(p[1]), int(p[2]), p[3], p[4], *disk(name), *memory()]) + "\n")


def pairs(text):
    return [tuple(x.split("=", 1)) for x in text.split(",") if "=" in x]


def report(path, windows):
    rows = []
    with open(path) as f:
        print("disk", json.loads(f.readline())["disk"])
        for line in f:
            try:
                rows.append(json.loads(line))
            except ValueError:
                pass  # the last line, cut off when the sampler was ended
    with open(windows) as f:
        lines = [x.split() for x in f]
    bench = [x for x in lines if x and x[0] == "bench"]
    runs = [x for x in lines if x and x[0] == "window"]
    totals = collections.defaultdict(list)
    for w, b in zip(runs, bench):
        _, setting, server, query, conns, start, end = w
        start, end = float(start), float(end)
        s = [r for r in rows if start <= r[0] <= end]
        if len(s) < 10:
            continue
        steps = [(b_[1] - a_[1]) / max(b_[0] - a_[0], 0.001) for a_, b_ in zip(s, s[1:])]
        usual = statistics.median(steps)
        waits = collections.Counter()
        for r in s:
            for k, n in pairs(r[3]):
                waits[k] += int(n)
        everything = sum(waits.values()) or 1
        print(f"\n{setting} {server} {query} {conns}: {b[4]} answers/s p50={b[5]} p95={b[6]} p99={b[7]}; "
              f"WAL {(s[-1][1] - s[0][1]) / 1048576:.0f} MiB, disk {(s[-1][6] - s[0][6]) / 2048:.0f} MiB written")
        print("  waits: " + "; ".join(f"{100 * n / everything:.0f}% {k}" for k, n in waits.most_common(6)))
        i, paused, longest = 0, 0.0, 0.0
        while i < len(steps):
            j = i
            while j < len(steps) and steps[j] < usual / 10:
                j += 1
            if j - i >= 2:
                a, z = s[i], s[j]
                took = z[0] - a[0]
                paused += took
                longest = max(longest, took)
                inside = s[i + 1 : j]
                w_ = collections.Counter()
                other = collections.Counter()
                for r in inside:
                    for k, n in pairs(r[3]):
                        w_[k] += int(n)
                    for k, v in pairs(r[4]):
                        if not v.startswith("Activity:"):
                            other[k + " " + v] += 1
                ios, ms = z[5] - a[5], z[7] - a[7]
                print(f"  pause of {took:.2f} s at +{a[0] - start:.1f} s: " + ", ".join(f"{k} x{n}" for k, n in w_.most_common(4)))
                print("    beside it: " + (", ".join(f"{k} ({n} of {len(inside)})" for k, n in other.most_common(4)) or "nobody"))
                print(f"    disk: {(z[6] - a[6]) / 2048 / took:.0f} MiB/s in {ios / took:.0f} writes/s of {ms / max(ios, 1):.0f} ms, "
                      f"{max(r[8] for r in inside)} in flight; dirty {a[12]} -> {z[12]} MiB, under way {max(r[13] for r in inside)} MiB")
            i = max(j, i + 1)
        totals[(setting, server, query, conns)].append((float(b[4]), b[5], b[6], b[7], paused, longest))
    print("\n== every run: answers/s, p50, p95, p99, time paused, longest pause")
    for key, all_ in totals.items():
        for t in all_:
            print(" ".join(key), f"{t[0]:.0f}/s {t[1]} {t[2]} {t[3]} paused {t[4]:.2f} s, longest {t[5]:.2f} s")


if __name__ == "__main__":
    if sys.argv[1] == "sample":
        sample(sys.argv[2])
    else:
        report(sys.argv[2], sys.argv[3])
