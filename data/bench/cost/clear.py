"""What Postgres spends on one exchange of the service (settings, a read by key, then the clearing of the
session), with the clearing written in several ways: clear.py [exchanges per turn] [turns].
CPU time of the backend from /proc/<pid>/schedstat, medians over the turns."""
import os, socket, statistics, struct, sys

N, TURNS = (int(a) for a in (sys.argv[1:] + ["4000", "15"])[:2])
SETTINGS = ("SELECT set_config('role', $1, true), set_config('request.jwt.claims', $2, true), "
            "set_config('request.jwt.claim.sub', $3, true), set_config('request.method', $4, true), "
            "set_config('request.path', $5, true), set_config('request.headers', $6, true), "
            "set_config('request.cookies', $7, true), set_config('statement_timeout', $8, true), "
            "set_config('search_path', $9, true), set_config('work_mem', $10, true), "
            "set_config('transaction_read_only', $11, true)")
READ = ('SELECT NULL::text, json_build_object(\'id\', t.id, \'name\', t.name, \'n\', t.n) '
        'FROM "bench"."items" t WHERE t.id = $1 LIMIT 1000')
VALUES = ["anon", '{"role":"anon"}', "", "GET", "/rest/v1/items", '{"host":"bench.local","apikey":"bench"}', "{}",
          "3000ms", '"bench", "auth", "extensions"', "4MB", "on"]


def msg(tag, body):
    return tag + struct.pack("!i", len(body) + 4) + body


def cstr(s):
    return s.encode() + b"\0"


def parse(name, sql, types=()):
    return msg(b"P", cstr(name) + cstr(sql) + struct.pack("!h", len(types)) + b"".join(struct.pack("!I", t) for t in types))


def bind(name, values=()):
    body = cstr("") + cstr(name) + struct.pack("!hh", 0, len(values))
    for v in values:
        v = v.encode()
        body += struct.pack("!i", len(v)) + v
    return msg(b"B", body + struct.pack("!h", 0))


EXECUTE = msg(b"E", b"\0" + struct.pack("!i", 0))
SYNC = msg(b"S", b"")


def query(sql):
    return msg(b"Q", cstr(sql))


class Pg:
    def __init__(self, user):
        self.s = socket.create_connection(("127.0.0.1", 5432))
        self.s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        body = struct.pack("!i", 196608) + b"user\0" + cstr(user) + b"database\0postgres\0\0"
        self.s.sendall(struct.pack("!i", len(body) + 4) + body)
        self.buf = b""
        self.read(1)

    def read(self, readies):
        rows = []
        while readies:
            while len(self.buf) < 5 or len(self.buf) < 1 + struct.unpack_from("!i", self.buf, 1)[0]:
                got = self.s.recv(65536)
                if not got:
                    raise SystemExit("closed")
                self.buf += got
            n = struct.unpack_from("!i", self.buf, 1)[0]
            tag, body, self.buf = self.buf[:1], self.buf[5:1 + n], self.buf[1 + n:]
            if tag == b"E":
                raise SystemExit(repr(body))
            if tag == b"D":
                rows.append(body)
            readies -= tag == b"Z"
        return rows

    def ask(self, data, readies=1):
        self.s.sendall(data)
        return self.read(readies)


def host_pid(inner):
    for p in os.listdir("/proc"):
        if p.isdigit():
            try:
                t = open(f"/proc/{p}/status").read()
            except OSError:
                continue
            if t.startswith("Name:\tpostgres") and f"\t{inner}\n" in t.split("NSpid:")[1].split("\n")[0] + "\n":
                return p
    raise SystemExit("no such process")


def cpu(pid):
    return int(open(f"/proc/{pid}/schedstat").read().split()[0])


pg = Pg("authenticator")
inner = pg.ask(query("SELECT pg_backend_pid()"))[0][6:].decode()
pid = host_pid(inner)
PREPARED = {"c_reset": "RESET ALL", "c_close": "CLOSE ALL", "c_temp": "DISCARD TEMP", "c_seq": "DISCARD SEQUENCES",
            "c_unlock": "SELECT pg_catalog.pg_advisory_unlock_all()", "c_unlisten": "UNLISTEN *", "c_listen": "LISTEN pgrst"}
pg.ask(parse("settings", SETTINGS, [25] * 11) + b"".join(parse(k, v) for k, v in PREPARED.items()) + SYNC)
# As the service does: the statement is prepared by the role that runs it.
pg.ask(bind("settings", VALUES) + EXECUTE + parse("read", READ, [20]) + SYNC)
pg.ask(query("LISTEN pgrst"))
A = bind("settings", VALUES) + EXECUTE + bind("read", ["4242"]) + EXECUTE


def run(*names):
    return b"".join(bind(n) + EXECUTE for n in names) + SYNC


OLD = "RESET ALL; SELECT pg_advisory_unlock_all(); UNLISTEN *; LISTEN pgrst"
VARIANTS = {
    "no clearing": A + SYNC,
    "an empty query": A + SYNC + query(""),
    "RESET ALL": A + SYNC + query("RESET ALL"),
    "RESET ALL; LISTEN": A + SYNC + query("RESET ALL; LISTEN pgrst"),
    "RESET ALL; UNLISTEN; LISTEN": A + SYNC + query("RESET ALL; UNLISTEN *; LISTEN pgrst"),
    "before: + unlock": A + SYNC + query(OLD),
    "reads now: + CLOSE ALL": A + SYNC + query(OLD.replace("ALL; S", "ALL; CLOSE ALL; S", 1)),
    "+ DISCARD TEMP": A + SYNC + query(OLD.replace("ALL; S", "ALL; CLOSE ALL; DISCARD TEMP; S", 1)),
    "+ DISCARD SEQUENCES": A + SYNC + query(OLD.replace("ALL; S", "ALL; CLOSE ALL; DISCARD SEQUENCES; S", 1)),
    "writes now: + both": A + SYNC + query(OLD.replace("ALL; S", "ALL; CLOSE ALL; DISCARD TEMP; DISCARD SEQUENCES; S", 1)),
    "reads, pg_catalog named": A + SYNC + query(OLD.replace("ALL; S", "ALL; CLOSE ALL; S", 1).replace("pg_adv", "pg_catalog.pg_adv")),
    "reads, all prepared": A + SYNC + run("c_reset", "c_close", "c_unlock", "c_unlisten", "c_listen"),
    "writes, all prepared": A + SYNC + run("c_reset", "c_close", "c_temp", "c_seq", "c_unlock", "c_unlisten", "c_listen"),
    "reads, unlock prepared": A + SYNC + query("RESET ALL; CLOSE ALL") + run("c_unlock", "c_unlisten", "c_listen"),
}
READIES = {k: v.count(SYNC) + (b"Q\0\0" in v) for k, v in VARIANTS.items()}
READIES["reads, unlock prepared"] = 3
took = {k: [] for k in VARIANTS}
names = list(VARIANTS)
for turn in range(TURNS + 1):
    for i in range(len(names)):
        k = names[(i + turn) % len(names)]
        data, readies = VARIANTS[k], READIES[k]
        before = cpu(pid)
        for _ in range(N):
            pg.ask(data, readies)
        if turn:
            took[k].append((cpu(pid) - before) / N / 1000)
base = statistics.median(took["before: + unlock"])
print(f"postgres CPU for one exchange (settings, a read by key, the clearing), {N} exchanges, {TURNS} turns")
for k, v in took.items():
    m = statistics.median(v)
    print(f"{k:32} {m:7.2f} us  {m - base:+6.2f}  (quartiles {statistics.quantiles(v, n=4)[0]:.2f} to {statistics.quantiles(v, n=4)[2]:.2f})")
