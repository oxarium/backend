"""Instructions per request from callgrind's files, by source file and by function.
cg.py <name> <few requests> <many requests> <few> <many> [<few> <many>]: (many - few) / the difference in requests, for one
build or for two beside each other."""
import collections, re, sys


def short(path):
    path = re.sub(r".*/registry/src/[^/]*/", "", path)
    path = re.sub(r"^/rustc/[0-9a-f]+/", "", path)
    path = re.sub(r"^.*/(data/src/|src/data/src/)", "OXA ", path)
    return path


def read(path):
    """Self cost by (file, function)."""
    names = {"f": {}, "n": {}}
    out = collections.Counter()
    file = home = fn = ""
    call = False

    def name(kind, text):
        m = re.match(r"\((\d+)\)(?: (.*))?$", text)
        if not m:
            return text
        if m[2] is not None:
            names[kind][m[1]] = m[2]
        return names[kind].get(m[1], "?")

    for line in open(path, errors="replace"):
        line = line.rstrip("\n")
        if not line or line[0] == "#":
            continue
        if line[0] in "0123456789+-*":
            if call:
                call = False
                continue
            p = line.split()
            if len(p) > 1:
                out[(file, fn)] += int(p[1])
        elif line.startswith("fl="):
            file = home = name("f", line[3:])
        elif line.startswith("fi=") or line.startswith("fe="):
            file = name("f", line[3:])
        elif line.startswith("fn="):
            fn, file = name("n", line[3:]), home
        elif line.startswith("cfi=") or line.startswith("cfl="):
            name("f", line[4:])
        elif line.startswith("cfn="):
            name("n", line[4:])
        elif line.startswith("calls="):
            call = True
    return out


def per_request(few, many, n):
    a, b = read(few), read(many)
    return {k: (b[k] - a[k]) / n for k in b.keys() | a.keys()}


def grouped(costs, by):
    out = collections.Counter()
    for k, v in costs.items():
        out[by(k)] += v
    return out


title, few, many, *files = sys.argv[1:]
n = int(many) - int(few)
builds = [per_request(files[i], files[i + 1], n) for i in range(0, len(files), 2)]
totals = [sum(b.values()) for b in builds]
print(f"== {title}: instructions a request " + " -> ".join(f"{t:,.0f}" for t in totals)
      + (f" ({100 * (totals[1] / totals[0] - 1):+.1f} %)" if len(totals) > 1 else ""))
for what, by, top in (("file", lambda k: short(k[0]), 45), ("function", lambda k: k[1][:130], 45)):
    g = [grouped(b, by) for b in builds]
    keys = set().union(*g)
    order = sorted(keys, key=lambda k: -abs(g[-1][k] - g[0][k])) if len(g) > 1 else sorted(keys, key=lambda k: -g[0][k])
    print(f"-- by {what}: before after difference")
    for k in order[:top]:
        v = [x[k] for x in g]
        print("   " + " ".join(f"{x:9,.0f}" for x in v) + (f" {v[1] - v[0]:+9,.0f}" if len(v) > 1 else "") + f"  {k}")
    if len(g) > 1:
        print(f"-- the largest by {what}, after")
        for k, v in g[1].most_common(25):
            print(f"   {v:9,.0f} {100 * v / totals[1]:5.1f} %  {k}")
