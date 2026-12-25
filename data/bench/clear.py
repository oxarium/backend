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
pg.ask(parse("q0123456789abcdef0123456789abcdef", PREPARED["c_unlock"]) + SYNC)
pg.ask(parse("short", "SELECT set_config('role', $1, true), set_config('request.jwt.claims', $2, true), "
             "set_config('statement_timeout', $3, true), set_config('search_path', $4, true), "
             "set_config('transaction_read_only', $5, true)", [25] * 5) + SYNC)
pg.ask(query("LISTEN pgrst"))
QUIET = "SELECT num_nulls(" + SETTINGS.removeprefix("SELECT ") + ")"
pg.ask(parse("quiet", QUIET, [25] * 11) + SYNC)
# A signed-in user and a browser: what the request brings is longer.
CLAIMS = '{"iss":"https://web-abcdefghij.apps.example.com/auth/v1","aud":"authenticated","sub":"0198c0de-0000-7000-8000-000000000001",' \
         '"role":"authenticated","aal":"aal1","session_id":"0198c0de-0000-7000-8000-000000000002","email":"someone@example.com",' \
         '"phone":"","is_anonymous":false,"amr":[{"method":"password","timestamp":1766649600}],"app_metadata":{"provider":"email",' \
         '"providers":["email"]},"user_metadata":{"name":"Someone","avatar_url":"https://example.com/a/b/c.png"},"iat":1766649600,"exp":1766653200}'
HEADERS = '{"host":"abcdefghij.apps.example.com","user-agent":"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) ' \
          'Chrome/143.0.0.0 Safari/537.36","accept":"*/*","accept-language":"en-US,en;q=0.9","accept-encoding":"gzip, deflate, br, zstd",' \
          '"origin":"https://app.example.com","referer":"https://app.example.com/","x-client-info":"client-js-web/2.89.0",' \
          '"sec-fetch-dest":"empty","sec-fetch-mode":"cors","sec-fetch-site":"cross-site","accept-profile":"public"}'
LONG = [VALUES[0], CLAIMS, "0198c0de-0000-7000-8000-000000000001", *VALUES[3:5], HEADERS, *VALUES[6:]]
A = bind("settings", VALUES) + EXECUTE + bind("read", ["4242"]) + EXECUTE


def run(*names):
    return b"".join(bind(n) + EXECUTE for n in names) + SYNC


OLD = "RESET ALL; SELECT pg_advisory_unlock_all(); UNLISTEN *; LISTEN pgrst"
TEXT = "RESET ALL; CLOSE ALL; %sUNLISTEN *; LISTEN pgrst"
GONE = "DISCARD TEMP; DISCARD SEQUENCES; "
SHORT = bind("short", [VALUES[0], VALUES[1], VALUES[7], VALUES[8], VALUES[10]]) + EXECUTE + bind("read", ["4242"]) + EXECUTE
VARIANTS = {
    "no clearing": A + SYNC,
    "no clearing, settings only": bind("settings", VALUES) + EXECUTE + SYNC,
    "no clearing, five settings": SHORT + SYNC,
    "before": A + SYNC + query(OLD),
    "reads now": A + SYNC + query(TEXT % "SELECT pg_advisory_unlock_all(); "),
    "writes now": A + SYNC + query(TEXT % (GONE + "SELECT pg_advisory_unlock_all(); ")),
    "reads, no unlock": A + SYNC + query(TEXT % ""),
    "reads, EXECUTE": A + SYNC + query(TEXT % "EXECUTE c_unlock; "),
    "writes, EXECUTE": A + SYNC + query(TEXT % (GONE + "EXECUTE c_unlock; ")),
    "reads, EXECUTE of a long name": A + SYNC + query(TEXT % "EXECUTE q0123456789abcdef0123456789abcdef; "),
    "reads, text then prepared": A + SYNC + query(TEXT % "") + run("c_unlock"),
    "reads, all prepared": A + SYNC + run("c_reset", "c_close", "c_unlock", "c_unlisten", "c_listen"),
    "writes, all prepared": A + SYNC + run("c_reset", "c_close", "c_temp", "c_seq", "c_unlock", "c_unlisten", "c_listen"),
}
CLEAR = run("c_reset", "c_close", "c_unlock", "c_unlisten", "c_listen")
VARIANTS = {k: VARIANTS[k] for k in ("no clearing", "before", "reads now", "reads, all prepared", "writes, all prepared")} | {
    "reads, all prepared, no echo": bind("quiet", VALUES) + EXECUTE + bind("read", ["4242"]) + EXECUTE + SYNC + CLEAR,
    "long values, all prepared": bind("settings", LONG) + EXECUTE + bind("read", ["4242"]) + EXECUTE + SYNC + CLEAR,
    "long values, all prepared, no echo": bind("quiet", LONG) + EXECUTE + bind("read", ["4242"]) + EXECUTE + SYNC + CLEAR,
}
READIES = {k: v.count(SYNC) + (b"Q\0\0" in v) for k, v in VARIANTS.items()}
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
base = statistics.median(took["before"])
print(f"postgres CPU for one exchange (settings, a read by key, the clearing), {N} exchanges, {TURNS} turns")
for k, v in took.items():
    m = statistics.median(v)
    print(f"{k:32} {m:7.2f} us  {m - base:+6.2f}  (quartiles {statistics.quantiles(v, n=4)[0]:.2f} to {statistics.quantiles(v, n=4)[2]:.2f})")
