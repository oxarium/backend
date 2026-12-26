"""What the console holds for clients that do not take their answers, as on an installed server: the backend in the unit
of the release, the HTTP router with the host's network in front of it, clients in a network of their own (not for main).

  held.py run RELEASE BACKEND ROUTES OUT.jsonl NAME=ROUTER...   as root; RELEASE is an unpacked release, NAME stands in
                                                                the table for this backend behind this router
  held.py again RELEASE BACKEND ROUTES OUT.jsonl NAME=ROUTER... the same with clients that come back at once when the
                                                                router closes their connection, for 20 s each
  held.py client JSON                                           one client process, started in its network
  held.py report OUT.jsonl                                      the table, in Markdown

The size of a server decides two things: the router's memory, which the installer sets (128 MiB below 1,800 MiB of
`MemTotal`, 256 from there on), and what the kernel gives all TCP connections together (`tcp_mem`, from the memory at
boot). The unit's limit is the same everywhere.
"""

import http.client
import json
import os
import pathlib
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time

HOST, IP, PORT = "console.example.test", "10.77.0.1", 443
WORK, ETC, OPT = pathlib.Path("/opt/bench"), pathlib.Path("/etc/oxarium"), pathlib.Path("/opt/oxarium")
UNIT, CGROUP = "oxarium-backend.service", pathlib.Path("/sys/fs/cgroup/system.slice/oxarium-backend.service")
SERVERS = {"1 GB": (128, "11532 15376 23064"), "2 GB": (256, "23568 31424 47136"), "4 GB": (256, "46980 62640 93960")}
ADMIN = "postgres://oxarium:ci@127.0.0.1:5480/oxarium"
MIB = 2**20
STREAMS = 100  # of one HTTP/2 connection, the router's limit


# ---- clients

def tls(source, protocol):
    raw = socket.socket()
    raw.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    raw.bind((source, 0))
    raw.settimeout(10)
    raw.connect((IP, PORT))
    context = ssl.create_default_context()
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    context.set_alpn_protocols([protocol])
    return context.wrap_socket(raw, server_hostname=HOST)


def frame(kind, flags, stream, payload=b""):
    return len(payload).to_bytes(3, "big") + bytes([kind, flags]) + stream.to_bytes(4, "big") + payload


def text(value):
    value = value.encode()
    n, head = len(value), b""
    if n < 127:
        head = bytes([n])
    else:
        n -= 127
        head = b"\x7f"
        while n >= 128:
            head += bytes([n % 128 + 128])
            n //= 128
        head += bytes([n])
    return head + value


class Untaken:
    """One HTTP/2 connection whose client reads the heads of its answers and gives no room for their bodies."""

    def __init__(self, source, paths, cookie, most):
        self.paths, self.cookie, self.most = paths, cookie, most
        self.next, self.asked, self.open, self.refused, self.seen, self.over = 1, 0, set(), 0, b"", False
        self.waiting = set()
        self.s = tls(source, "h2")
        # SETTINGS_INITIAL_WINDOW_SIZE 0
        self.s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0, b"\0\x04\0\0\0\0"))
        self.fill()
        self.s.setblocking(False)

    def fill(self):
        out = b""
        while len(self.open) + len(self.waiting) < self.most:
            fields = [(":method", "GET"), (":scheme", "https"), (":path", self.paths[self.asked % len(self.paths)]), (":authority", HOST)]
            if self.cookie:
                fields.append(("cookie", self.cookie))
            out += frame(1, 5, self.next, b"".join(b"\0" + text(n) + text(v) for n, v in fields))
            self.waiting.add(self.next)
            self.next += 2
            self.asked += 1
        try:
            self.s.setblocking(True)
            self.s.settimeout(5)
            self.s.sendall(out)
            self.s.setblocking(False)
        except OSError:
            self.over = True

    def read(self):
        while not self.over:
            try:
                got = self.s.recv(1 << 16)
            except (ssl.SSLWantReadError, BlockingIOError):
                break
            except OSError:
                got = b""
            if not got:
                self.over = True
                self.open.clear()
                self.waiting.clear()
                return
            self.seen += got
        while len(self.seen) >= 9:
            size, kind, flags = int.from_bytes(self.seen[:3], "big"), self.seen[3], self.seen[4]
            if len(self.seen) < 9 + size:
                break
            stream, payload = int.from_bytes(self.seen[5:9], "big"), self.seen[9:9 + size]
            self.seen = self.seen[9 + size:]
            if kind == 1 and stream in self.waiting:  # HEADERS: `:status 200` is the static table's entry 8
                self.waiting.discard(stream)
                if payload[:1] == b"\x88" and not flags & 1:
                    self.open.add(stream)
                else:
                    self.refused += 1
            elif kind == 3 or (kind == 0 and flags & 1):  # RST_STREAM, or an answer that ended
                self.refused += stream in self.waiting
                self.waiting.discard(stream)
                self.open.discard(stream)


def hold(what):
    each, people = max(1, -(-what["asks"] // len(what["from"]))), what.get("people") or [what.get("cookie")]
    wanted = [(source, min(STREAMS, each - at)) for source in what["from"] for at in range(0, each, STREAMS)]
    wanted = [(source, people[at % len(people)], most) for at, (source, most) in enumerate(wanted)]

    def begin(source, cookie, most):
        try:
            return Untaken(source, what["paths"], cookie, most)
        except OSError:
            return None

    connections, refused, closed, seen = [begin(*w) for w in wanted], 0, 0, []
    closed = connections.count(None)
    end, again = time.time() + what["seconds"], time.time() + 0.5
    while time.time() < end:
        for at, c in enumerate(connections):
            if c is not None:
                c.read()
                if c.over:
                    refused, closed, connections[at] = refused + c.refused, closed + 1, None
            elif what.get("again"):
                connections[at] = begin(*wanted[at])
        there = [c for c in connections if c is not None]
        seen.append(sum(len(c.open) for c in there))
        if time.time() > again:
            again += 0.5
            for c in there:
                c.fill()
        time.sleep(0.02)
    refused += sum(c.refused for c in connections if c is not None)
    print(json.dumps({"open": max(seen), "usually": sorted(seen)[len(seen) // 2], "refused": refused, "closed": closed}))
    sys.stdout.flush()
    os._exit(0)


def read(what):
    """Somebody else who is signed in: a large answer every half second, read to its end."""
    took, refused, failed, end = [], 0, [], time.time() + what["seconds"]
    while time.time() < end:
        begun = time.time()
        try:
            c = http.client.HTTPSConnection(HOST, timeout=10)
            c.sock = tls(what["from"][0], "http/1.1")
            c.request("GET", what["paths"][0], headers={"Cookie": what["cookie"]})
            answer = c.getresponse()
            length = len(answer.read())
            c.close()
            if answer.status == 200 and length > 4 * MIB:
                took.append((time.time() - begun) * 1000)
            elif answer.status == 503:
                refused += 1
            else:
                failed.append(f"status {answer.status}, {length} bytes")
        except (OSError, http.client.HTTPException) as e:
            failed.append(type(e).__name__)
        time.sleep(max(0.0, begun + 0.5 - time.time()))
    took.sort()
    print(json.dumps({"whole": len(took), "refused": refused, "failed": failed, "p50": took[len(took) // 2] if took else None}))


def visit(what):
    """A normal visitor: a new connection every 100 ms, the start page and the stylesheet, both read."""
    took, failed, end = [], [], time.time() + what["seconds"]
    while time.time() < end:
        begun = time.time()
        try:
            c = http.client.HTTPSConnection(HOST, timeout=5)
            c.sock = tls(what["from"][0], "http/1.1")
            c.sock.settimeout(5)
            for path in what["paths"]:
                c.request("GET", path)
                answer = c.getresponse()
                answer.read()
                if answer.status != 200:
                    raise OSError(f"status {answer.status}")
            c.close()
            took.append((time.time() - begun) * 1000)
        except (OSError, http.client.HTTPException) as e:
            failed.append(type(e).__name__ if not str(e).startswith("status") else str(e))
        time.sleep(max(0.0, begun + 0.1 - time.time()))
    took.sort()
    print(json.dumps({"visits": len(took), "failed": failed, "p50": took[len(took) // 2] if took else None, "slowest": took[-1] if took else None}))


# ---- the server

def run(*words, **more):
    return subprocess.run(words, check=True, text=True, **more)


def said(*words):
    return subprocess.run(words, text=True, capture_output=True).stdout.strip()


def sql(text, url=ADMIN, **values):
    named = [part for name, value in values.items() for part in ("-v", f"{name}={value}")]
    return run("psql", url, "-qAt", "-v", "ON_ERROR_STOP=1", *named, "-f", "-", input=text, capture_output=True).stdout.strip()


def install(release, backend):
    if subprocess.run(("getent", "passwd", "oxarium"), stdout=subprocess.DEVNULL).returncode:
        run("useradd", "--system", "--user-group", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", "oxarium")
    for folder in (WORK, ETC / "tls", OPT / "releases"):
        folder.mkdir(parents=True, exist_ok=True)
    here = OPT / "releases" / "bench"
    here.mkdir()
    shutil.copytree(release / "dashboard", here / "dashboard")
    # Larger than any file of the release, to see how near it is.
    (here / "dashboard" / "bench-large.js").write_bytes(b"/* large */ " * (MIB // 12))
    shutil.copy(backend, here / "oxarium-backend")
    run("chmod", "-R", "a+rX", str(here))
    (OPT / "current").symlink_to("releases/bench")
    names = "subjectAltName=DNS:example.test,DNS:*.example.test,DNS:*.apps.example.test,DNS:*.auth.example.test"
    run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "30", "-subj", "/CN=example.test",
        "-addext", names, "-keyout", str(ETC / "tls/key.pem"), "-out", str(ETC / "tls/cert.pem"), capture_output=True)
    run("chown", "-R", "root:oxarium", str(ETC))
    run("chmod", "0640", str(ETC / "tls/key.pem"), str(ETC / "tls/cert.pem"))
    run("chmod", "0750", str(ETC), str(ETC / "tls"))
    sql((release / "db-roles.sql").read_text(), owner_password="owner-of-the-bench", app_password="app-of-the-bench")
    images = json.loads((release / "manifest.json").read_text())["images"]
    lines = {
        "DATABASE_URL": "postgres://oxarium_app:app-of-the-bench@127.0.0.1:5480/oxarium",
        "MIGRATION_DATABASE_URL": "postgres://oxarium_owner:owner-of-the-bench@127.0.0.1:5480/oxarium",
        "DB_MAX_CONNECTIONS": "5", "DB_CONNECTION_LIFETIME_SECS": "1800",
        "ENCRYPTION_KEY": said("openssl", "rand", "-base64", "32"), "ENCRYPTION_KEY_ID": "k1", "SETUP_TOKEN": "setup-token-of-the-bench",
        "LOG_FORMAT": "json", "BIND_ADDR": "127.0.0.1:8080", "PUBLIC_DASHBOARD_URL": f"https://{HOST}", "ALLOWED_ORIGINS": f"https://{HOST}",
        "CONSOLE_UPSTREAMS": "127.0.0.1:8080", "TRUSTED_PROXIES": f"127.0.0.1/32,{IP}/32", "FLEET_OVERLAY_CIDR": "10.90.0.0/16",
        "FLEET_INSTANCE_CIDR": "10.96.0.0/12", "AGENT_BIND_ADDR": "127.0.0.1:8443", "AGENT_PUBLIC_URL": "https://127.0.0.1:8443",
        "AGENT_PUBLIC_HOSTS": f"{IP},127.0.0.1,localhost", "ROUTER_CONTROL_ADDR": "127.0.0.1", "DATA_ADDR": ":8444",
        "APPS_DOMAIN": "apps.example.test", "APPS_TLS_CERT_FILE": f"{ETC}/tls/cert.pem", "APPS_TLS_KEY_FILE": f"{ETC}/tls/key.pem",
        "COMPUTE_SANDBOX": "runc", "AUTH_DOMAIN": "auth.example.test", "AUTH_BIND_ADDR": "127.0.0.1:8081", "AUTH_UPSTREAMS": "127.0.0.1:8081",
        "AUTH_TLS_CERT_FILE": f"{ETC}/tls/cert.pem", "AUTH_TLS_KEY_FILE": f"{ETC}/tls/key.pem", "REQUIRE_MFA": "false",
    }
    (ETC / "backend.env").write_text("".join(f"{k}={v}\n" for k, v in lines.items()))
    (ETC / "release.env").write_text(
        f"OXARIUM_RELEASE=bench\nDASHBOARD_DIR={here}/dashboard\nROUTER_IMAGE={images['router']}\nHTTP_ROUTER_IMAGE={images['http_router']}\n"
        f"POSTGRES_IMAGE={images['postgres']}\n" + (f"DATA_IMAGE={images['data']}\n" if images.get("data") else ""))
    for name in (UNIT, "oxarium-api.socket", "oxarium-agent.socket", "oxarium-auth.socket"):
        shutil.copy(release / "selfhost" / name, f"/etc/systemd/system/{name}")
    run("systemctl", "daemon-reload")
    ready()


def ready():
    subprocess.run(("systemctl", "reset-failed", UNIT), stderr=subprocess.DEVNULL)
    run("systemctl", "restart", UNIT)
    restarts, end = number("NRestarts"), time.time() + 60
    while time.time() < end and number("NRestarts") - restarts < 3:
        try:
            if ask("GET", "/readyz", wait=2)[0] == 200:
                return
        except OSError:
            pass
        time.sleep(0.1)
    print(said("journalctl", "-u", UNIT, "-n", "40", "--no-pager", "-o", "cat"))
    raise SystemExit("the backend does not start")


def ask(method, path, body=None, cookie=None, wait=10):
    c = http.client.HTTPConnection("127.0.0.1", 8080, timeout=wait)
    heads = {"Host": HOST, "Origin": f"https://{HOST}"}
    if cookie:
        heads["Cookie"] = cookie
    if body is not None:
        heads["Content-Type"] = "application/json"
    c.request(method, path, None if body is None else json.dumps(body), heads)
    answer = c.getresponse()
    data = answer.read()
    c.close()
    return answer.status, data, answer.headers.get("Set-Cookie", "").split(";")[0]


def members():
    """Somebody who is signed in and an answer as large as the SQL console's largest (4 MiB), and twelve others who may
    ask for it."""
    status, data, cookie = ask("POST", "/v1/auth/setup", {
        "setup_token": "setup-token-of-the-bench", "email": "owner@example.test", "name": "Olivia Owner",
        "password": "correct horse battery staple", "workspace_name": "Acme"})
    assert status == 201, (status, data)
    workspace = json.loads(data)["workspace"]["id"]
    status, data, _ = ask("POST", f"/v1/workspaces/{workspace}/projects", {"name": "Bench"}, cookie)
    assert status == 201, (status, data)
    project = json.loads(data).get("id") or json.loads(data)["project"]["id"]
    environment = json.loads(ask("GET", f"/v1/projects/{project}/environments", None, cookie)[1])["data"][0]["id"]
    path, rows, data = f"/v1/environments/{environment}/variables", 0, b""
    while len(data) < 3.9 * MIB:
        more = 1000 if not rows else int((4 * MIB - len(data)) / (len(data) / rows))
        sql(f"INSERT INTO variables (environment_id, key, value_key_id, value_sealed, updated_by_type, updated_by_name) "
            f"SELECT '{environment}', 'BENCH_' || g, 'k1', '\\x00', 'system', repeat('x', 100) FROM generate_series({rows + 1}, {rows + more}) g")
        rows += more
        status, data, _ = ask("GET", path, None, cookie)
        assert status == 200, status
    print(f"an answer for a member: {len(data) / MIB:.2f} MiB, {rows} variables", flush=True)
    others = []
    for n in range(12):
        status, data, _ = ask("POST", f"/v1/workspaces/{workspace}/invitations", {"email": f"{n}@example.test", "role": "developer"}, cookie)
        assert status == 201, (status, data)
        token = json.loads(data)["accept_url"].rsplit("/", 1)[1]
        status, data, theirs = ask("POST", f"/v1/invitations/{token}/accept", {"name": f"Member {n}", "password": "correct horse battery staple"})
        assert status == 200 and theirs, (status, data)
        assert ask("GET", path, None, theirs)[0] == 200
        others.append(theirs)
    return path, cookie, others


def network():
    for words in ("ip netns add clients", "ip link add bench0 type veth peer name bench1 netns clients", f"ip addr add {IP}/16 dev bench0", "ip link set bench0 up"):
        run(*words.split())
    inside = ("ip", "netns", "exec", "clients")
    run(*inside, "ip", "link", "set", "lo", "up")
    run(*inside, "ip", "link", "set", "bench1", "up")
    for n in range(1, 201):
        run(*inside, "ip", "addr", "add", f"10.77.1.{n}/16", "dev", "bench1")
    for other in ("10.77.2.1", "10.77.2.2"):
        run(*inside, "ip", "addr", "add", f"{other}/16", "dev", "bench1")


def client(what):
    return subprocess.Popen(["ip", "netns", "exec", "clients", "prlimit", "--nofile=65536", sys.executable, "-I", "-B", os.path.abspath(__file__), "client", json.dumps(what)],
                            stdout=subprocess.PIPE, text=True)


def router(binary, megabytes):
    subprocess.run(("systemctl", "stop", "bench-router"), stderr=subprocess.DEVNULL)
    subprocess.run(("systemctl", "reset-failed", "bench-router"), stderr=subprocess.DEVNULL)
    # The agent gives the router's container what the kernel may keep for TCP on top.
    room = int(pathlib.Path("/proc/sys/net/ipv4/tcp_mem").read_text().split()[2]) * 4096
    env = {
        "OXARIUM_NODE_ID": "node-bench", "OXARIUM_INSTANCE_ID": "http-router-bench", "OXARIUM_CONTROL_PLANE_URL": (WORK / "url").read_text(),
        "OXARIUM_IDENTITY_DIR": f"{WORK}/identity", "OXARIUM_HTTP_ROUTER_HTTPS_LISTEN": f"{IP}:443", "OXARIUM_HTTP_ROUTER_HTTP_LISTEN": f"{IP}:80",
        "OXARIUM_HTTP_ROUTER_INTERNAL_LISTEN": "127.0.0.1:9081", "OXARIUM_HTTP_ROUTER_HEALTH_LISTEN": "127.0.0.1:9480",
        "OXARIUM_HTTP_ROUTER_MEMORY_BYTES": str(megabytes * MIB), "OXARIUM_HTTP_ROUTER_LOG": "warn",
    }
    run("systemd-run", "--unit=bench-router", "-q", "-p", f"MemoryMax={megabytes * MIB + room}", "-p", "MemorySwapMax=0", "-p", "LimitNOFILE=65536",
        *(f"--setenv={k}={v}" for k, v in env.items()), str(binary), "serve")
    for _ in range(100):
        if health().get("routes_loaded"):
            return
        time.sleep(0.1)
    print(said("journalctl", "-u", "bench-router", "-n", "40", "--no-pager", "-o", "cat"))
    raise SystemExit("the router has no routes")


def health():
    """What the router says of itself: its requests under way, those it refused, the pressure it sees."""
    try:
        c = http.client.HTTPConnection("127.0.0.1", 9480, timeout=2)
        c.request("GET", "/healthz")
        return json.loads(c.getresponse().read())
    except (OSError, ValueError, http.client.HTTPException):
        return {}


def memory(folder=CGROUP):
    """MiB: the process, the kernel's socket buffers, the whole unit."""
    stat = dict(line.split() for line in (folder / "memory.stat").read_text().splitlines())
    return {"process": int(stat["anon"]) / MIB, "sockets": int(stat["sock"]) / MIB, "unit": int((folder / "memory.current").read_text()) / MIB}


def events():
    """How often the unit was at its limit, and how often that ended a process, since its start."""
    return {k: int(v) for k, v in (line.split() for line in (CGROUP / "memory.events").read_text().splitlines())}


def connections():
    """The console's connections, those with bytes that their peer has not taken, and those bytes in MiB."""
    rows = [line.split() for line in said("ss", "-tnH", "state", "established", "sport = :8080").splitlines()]
    waiting = [int(r[1]) for r in rows if int(r[1])]
    return len(rows), len(waiting), sum(waiting) / MIB


def number(name):
    return int(said("systemctl", "show", UNIT, "-p", name, "--value") or 0)


def one(case, seconds):
    ready()
    before, restarts = memory(), number("NRestarts")
    guest = client({"kind": "visit", "from": ["10.77.2.1"], "paths": case["normal"], "seconds": seconds + 1})
    other = client({"kind": "read", "from": ["10.77.2.2"], "paths": [case["large"]], "cookie": case["member"], "seconds": seconds + 1}) if case.get("again") else None
    time.sleep(0.5)
    wanted = [case["also"]] if "also" in case else []
    first = [client({"kind": "hold", **also, "again": case.get("again"), "seconds": seconds + 0.5}) for also in wanted]
    time.sleep(0.5 if first else 0)
    others = client({"kind": "hold", **{k: case[k] for k in ("from", "paths", "asks")}, "cookie": case.get("cookie"), "people": case.get("people"), "again": case.get("again"), "seconds": seconds})
    most, seen, says, look, at_limit = dict(before), (0, 0, 0.0), {}, 0, {}
    while others.poll() is None:
        try:
            most = {k: max(v, most[k]) for k, v in memory().items()}
            at_limit = {k: max(v, at_limit.get(k, 0)) for k, v in events().items()}
        except (OSError, KeyError, ValueError):
            pass  # between two lives of the unit
        if time.time() > look:
            look, now, said_now = time.time() + 0.5, connections(), health()
            seen = max(seen, now, key=lambda s: (s[2], s[0]))
            says = {k: said_now.get(k) for k in ("connections", "request_bytes_in_flight", "overloaded", "memory_pressure")} if said_now else says
        time.sleep(0.015)
    held, visits = json.loads(others.stdout.read() or "{}"), json.loads(guest.communicate()[0] or "{}")
    also = [json.loads(c.communicate()[0] or "{}") for c in first]
    row = {"before": before, "most": most, "events": at_limit, "also": also, "other": json.loads(other.communicate()[0] or "{}") if other else None, "killed": number("NRestarts") - restarts + (said("systemctl", "show", UNIT, "-p", "SubState", "--value") == "auto-restart"), "connections": seen, "holder": held, "visitor": visits, "says": says}
    try:
        row["router"] = memory(pathlib.Path("/sys/fs/cgroup/system.slice/bench-router.service"))
    except OSError:
        row["router"] = None
    row["router_alive"] = said("systemctl", "is-active", "bench-router") == "active"
    return row


def measure(release, backend, routes, out, routers, again=False):
    install(release, backend)
    network()
    path, cookie, others = members()
    subprocess.Popen([str(routes), str(WORK)], stdout=subprocess.DEVNULL)
    for _ in range(100):
        if (WORK / "url").exists():
            break
        time.sleep(0.1)
    files = sorted(((f.stat().st_size, "/" + str(f.relative_to(release / "dashboard"))) for f in (release / "dashboard").rglob("*")
                    if f.is_file() and f.suffix not in (".br", ".gz") and f.name != "_headers"), reverse=True)
    style = next(name for _, name in files if name.endswith(".css"))
    script = next(name for _, name in files if name.endswith(".js"))
    print("the largest files:", files[:3], script, flush=True)
    many = [f"10.77.1.{n}" for n in range(1, 201)]
    normal = {"normal": ["/", style]}
    cases = [
        {"what": "the stylesheet, 114 KiB", "from": many[:1], "paths": [style], "asks": 1500},
        {"what": "the stylesheet, 114 KiB", "from": many[:80], "paths": [style], "asks": 4000},
        {"what": "the largest script, 63 KiB", "from": many[:80], "paths": [script], "asks": 4000},
        {"what": "every file above 16 KiB in turn", "from": many[:80], "paths": [name for size, name in files if size > 16384], "asks": 4000},
        {"what": "llms-full.txt, 53 KiB", "from": many[:80], "paths": ["/llms-full.txt"], "asks": 4000},
        {"what": "the start page", "from": many[:80], "paths": ["/"], "asks": 4000},
        {"what": "a file of 1 MiB (the release has none)", "from": many[:1], "paths": ["/bench-large.js"], "asks": 1500},
        {"what": "a file of 1 MiB (the release has none)", "from": many[:80], "paths": ["/bench-large.js"], "asks": 4000},
        *({"what": "4 MiB for somebody signed in", "from": many[:1], "paths": [path], "asks": n, "cookie": cookie} for n in (16, 32, 64, 128)),
        {"what": "the stylesheet, and 64 answers of 4 MiB for somebody signed in", "from": many[1:80], "paths": [style], "asks": 4000,
         "also": {"from": many[:1], "paths": [path], "asks": 64, "cookie": cookie}},
    ]
    if again:
        normal |= {"again": True, "large": path, "member": others[-1]}
        cases = [
            {"what": "the stylesheet, 114 KiB", "from": many[:80], "paths": [style], "asks": 4000},
            {"what": "every file above 16 KiB in turn", "from": many[:80], "paths": [name for size, name in files if size > 16384], "asks": 4000},
            *({"what": "4 MiB for one person", "from": many[:n], "paths": [path], "asks": asks, "cookie": cookie} for n, asks in ((1, 64), (1, 300), (4, 256), (64, 64), (100, 100), (128, 128), (200, 200))),
            *({"what": "4 MiB for eleven people", "from": many[:n], "paths": [path], "asks": asks, "people": others[:-1]} for n, asks in ((11, 11), (64, 64), (200, 200))),
            {"what": "the stylesheet, and 64 answers of 4 MiB for somebody signed in", "from": many[1:80], "paths": [style], "asks": 4000,
             "also": {"from": many[:1], "paths": [path], "asks": 64, "cookie": cookie}},
        ]
    with open(out, "a", encoding="utf-8") as rows:
        for server, (megabytes, pages) in SERVERS.items():
            for name, value in (("tcp_mem", pages), ("tcp_rmem", "4096 131072 6291456"), ("tcp_wmem", "4096 16384 4194304")):
                run("sysctl", "-qw", f"net.ipv4.{name}={value}")
            for name, binary in routers:
                for case in cases:
                    router(binary, megabytes)
                    row = {"server": server, "behind": name, "what": case["what"], "addresses": len(case["from"]), "asks": case["asks"], "asks_also": case.get("also", {}).get("asks"), **one({**case, **normal}, 20 if again else 8)}
                    print(json.dumps(row), file=rows, flush=True)
                    print(row, flush=True)


def report(path):
    rows = [json.loads(line) for line in open(path, encoding="utf-8")]
    print("Memory in MiB, each the most of its case; the unit may have 256. Answers open: the most, usually, asked for.\n")
    print("| server | console | what is asked for | addresses | answers open | the process (before) | the kernel for it | the unit | killed (times at the limit) | bytes not taken from the "
          "console, MiB | a visitor: visits, failed, p50 and slowest in ms | another member's 4 MiB: whole, refused, failed, p50 in ms |\n|" + " --- |" * 12)
    for r in rows:
        most, guest, holder = r["most"], r["visitor"], r["holder"]
        times = f", {guest['p50']:.0f} and {guest['slowest']:.0f}" if guest.get("p50") else ""
        opened = lambda h, asks: f"{h.get('open')}, {h.get('usually')}, {asks}"
        more = f"; {opened(r['also'][0], r['asks_also'])}" if r["also"] else ""
        other = r.get("other") or {}
        read = f"{other['whole']}, {other['refused']}, {len(other['failed'])}" + (f", {other['p50']:.0f}" if other.get("p50") else "") if other else ""
        print(f"| {r['server']} | {r['behind']} | {r['what']} | {r['addresses']} | {opened(holder, r['asks'])}{more} | {most['process']:.0f} ({r['before']['process']:.0f}) | "
              f"{most['sockets']:.0f} | {most['unit']:.0f} | {r['killed'] or 'no'} ({r.get('events', {}).get('max', 0)}) | {r['connections'][2]:.0f} on {r['connections'][1]} of {r['connections'][0]} | "
              f"{guest.get('visits')}, {len(guest.get('failed') or [])}{times} | {read} |")


if __name__ == "__main__":
    if sys.argv[1:2] == ["client"] and len(sys.argv) == 3:
        wanted = json.loads(sys.argv[2])
        {"hold": hold, "visit": visit, "read": read}[wanted["kind"]](wanted)
    elif sys.argv[1:2] in (["run"], ["again"]) and len(sys.argv) >= 7:
        given = [pathlib.Path(p).resolve() for p in sys.argv[2:5]]
        routers = [(r.split("=", 1)[0], pathlib.Path(r.split("=", 1)[1]).resolve()) for r in sys.argv[6:]]
        measure(*given, sys.argv[5], routers, again=sys.argv[1] == "again")
    elif sys.argv[1:2] == ["report"] and len(sys.argv) == 3:
        report(sys.argv[2])
    else:
        raise SystemExit(__doc__)
