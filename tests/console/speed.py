"""The console's answers a second with several programs in turn, asked directly at its own ports in the unit of the
release (not for main).

  speed.py run RELEASE OUT.jsonl GROUP ROUNDS SECONDS NAME=BACKEND NAME=BACKEND...   as root; RELEASE is an unpacked
                                                                                     release, every program is compared
                                                                                     with those named before it
  speed.py report OUT.jsonl...                                                       the tables, in Markdown

Every line is measured with every program in each round. Three programs or fewer take every order in turn, more of them
begin with another one in each round. What counts is the change within the same round: the machine is not the same one
from minute to minute. The heads are those of a browser behind the
router, and the clients come from 250 addresses.
"""

import collections
import concurrent.futures
import importlib.util
import itertools
import json
import math
import pathlib
import re
import shutil
import socket
import statistics
import sys
import time

spec = importlib.util.spec_from_file_location("held", pathlib.Path(__file__).with_name("held.py"))
held = importlib.util.module_from_spec(spec)
spec.loader.exec_module(held)

CLIENTS = (10, 60, 600)
SIGN_IN_HOST = "kopi.auth.example.test"
HEADS = {
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36",
    "Accept": "application/json, text/plain, */*", "Accept-Language": "id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7",
    "Referer": f"https://{held.HOST}/acme/shop/production/databases", "Priority": "u=1, i",
    "Sec-Ch-Ua": '"Chromium";v="143", "Google Chrome";v="143", "Not A(Brand";v="24"', "Sec-Ch-Ua-Mobile": "?0", "Sec-Ch-Ua-Platform": '"Linux"',
    "Sec-Fetch-Dest": "empty", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Site": "same-origin", "X-Forwarded-Proto": "https",
    "X-Request-Id": "0193f0a2-7c1e-7d53-9d7b-2f9e6c1a4b58",
}
SCRIPT = """
local requests, n, people = {}, 0, {%s}
init = function(args)
  for name, value in pairs({%s}) do wrk.headers[name] = value end
  for i = 1, 250 do
    wrk.headers["X-Forwarded-For"] = "198.51.100." .. i
    if #people > 0 then wrk.headers["Cookie"] = people[(i - 1) %% #people + 1] end
    requests[i] = wrk.format("%s", (wrk.path:gsub("NUMBER", i)), nil, %s)
  end
end
request = function()
  n = n %% 250 + 1
  return requests[n]
end
"""


def use(binary):
    """The unit runs `binary` from now on."""
    here = held.OPT / "releases" / "bench" / "oxarium-backend"
    held.subprocess.run(("systemctl", "stop", held.UNIT), check=True)
    here.unlink()
    shutil.copy(binary, here)
    here.chmod(0o755)
    held.ready()


def sockets(fixed):
    """The unit's sockets with a size for what the kernel holds of requests that nobody reads, or as the release has them.
    Not 64K: the kernel makes twice as much of it, a socket has that by itself, and systemd sets no size that is there
    already. Only one that was set stays as it is."""
    names = ("oxarium-api.socket", "oxarium-auth.socket")
    held.subprocess.run(("systemctl", "stop", held.UNIT, *names), check=True)
    for name in names:
        more = pathlib.Path(f"/etc/systemd/system/{name}.d/bench.conf")
        more.parent.mkdir(exist_ok=True)
        more.write_text("[Socket]\nReceiveBuffer=65K\n" if fixed else "")
    held.subprocess.run(("systemctl", "daemon-reload"), check=True)
    held.subprocess.run(("systemctl", "start", *names), check=True)


def unread(path, many, seconds, port=8080):
    """So many strangers ask for a file, take nothing of it, and send the body of their request byte by byte: nobody reads
    that. MiB that the kernel holds for the unit then, and that the unit has in all, at the most."""
    clients, length, sent = [], 65_000, 0
    before = held.memory()
    for _ in range(many):
        client = socket.socket()
        client.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        client.connect(("127.0.0.1", port))
        client.sendall(f"GET {path} HTTP/1.1\r\nhost: {held.HOST}\r\ncontent-length: {length}\r\n\r\n".encode())
        client.setblocking(False)
        clients.append(client)
    most, gone, end = dict(before), 0, time.monotonic() + seconds
    for turn in range(length - 1):
        for client in list(clients):
            try:
                sent += client.send(b"a")
            except BlockingIOError:
                pass
            except OSError:
                clients.remove(client)
                gone += 1
        if turn % 250 == 249:
            most = {k: max(v, most[k]) for k, v in held.memory().items()}
            if time.monotonic() > end or not clients:
                break
    most = {k: max(v, most[k]) for k, v in held.memory().items()}
    rows = held.said("ss", "-tmnH", "state", "established", f"sport = :{port}")
    each = sorted((int(n) >> 10 for n in re.findall(r"skmem:\(r(\d+)", rows)), reverse=True)
    for client in clients:
        client.close()
    return {"clients": many, "gone": gone, "sent": sent, "before": before, "most": most, "each_kib": each[:many]}


def cpu():
    return int(re.search(r"^usage_usec (\d+)", (held.CGROUP / "cpu.stat").read_text(), re.M)[1])


def resident():
    """KiB of the unit's process in memory: pages of its program, and its own."""
    pid = held.said("systemctl", "show", held.UNIT, "-p", "MainPID", "--value")
    text = pathlib.Path(f"/proc/{pid}/status").read_text()
    return {name: int(re.search(rf"^{name}:\s+(\d+) kB", text, re.M)[1]) for name in ("RssFile", "RssAnon")}


def shed(since):
    """What the server says since then of requests that it refused for want of room or of a place, by the reason it names:
    at least so many, it says so every few seconds. Its own passes that wait for a quieter moment say it too, with their
    names."""
    found = collections.Counter()
    for line in held.said("journalctl", "-u", held.UNIT, "--since", f"@{since:.0f}", "-g", "requests shed", "-o", "cat", "--no-pager").splitlines():
        if line.startswith("{"):
            said = json.loads(line)
            said = said.get("fields", said)
            if "requests shed" in str(said.get("message")):
                found[said.get("latest_reason", "?")] += int(said.get("shed", 1))
    return found


def at_once(line, many, people=()):
    """The statuses of as many requests that come at the same moment, of one person or of these in turn; and what the
    unit has in MiB meanwhile, at the most."""
    body = line["body"].encode()
    clients = [socket.create_connection(("127.0.0.1", line.get("port", 8080)), timeout=40) for _ in range(many)]

    def one(at):
        client = clients[at]
        theirs = {"Cookie": people[at % len(people)]} if people else {}
        heads = {**HEADS, "Host": held.HOST, **line["heads"], "Content-Length": len(body), **theirs}
        head = "".join((f"{method(line)} {line['path'].replace('NUMBER', '1')} HTTP/1.1\r\n", *(f"{k}: {v}\r\n" for k, v in heads.items()), "\r\n"))
        try:
            client.sendall(head.encode() + body)
        except OSError:
            pass  # answered before all of it was there
        try:
            return client.recv(12)[9:].decode() or "closed"
        except OSError as e:
            return type(e).__name__
        finally:
            client.close()

    most = held.memory()["unit"]
    with concurrent.futures.ThreadPoolExecutor(many) as pool:
        said = [pool.submit(one, at) for at in range(many)]
        while not all(answer.done() for answer in said):
            most = max(most, held.memory()["unit"])
            time.sleep(0.001)
        return collections.Counter(answer.result() for answer in said), most


def quoted(text):
    """A string of Lua."""
    return "nil" if text is None else '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def method(line):
    return line.get("method") or ("POST" if line.get("body") else "GET")


def wrk(line, clients, seconds):
    heads = {**HEADS, "Host": line.get("host", held.HOST), "X-Forwarded-Host": line.get("host", held.HOST), **line.get("heads", {})}
    script = held.WORK / "ask.lua"
    listed = ", ".join(f"[{quoted(k)}] = {quoted(v)}" for k, v in heads.items())
    people = ", ".join(map(quoted, line.get("people", ())))
    script.write_text(SCRIPT % (people, listed, method(line), quoted(line.get("body"))))
    begun = cpu()
    text = held.said("wrk", "-t2", f"-c{clients}", f"-d{seconds}s", "--latency", "--timeout", "10s", "-s", str(script),
                     f"http://127.0.0.1:{line.get('port', 8080)}{line['path']}")
    spent = cpu() - begun
    units = {"us": 0.001, "ms": 1, "s": 1000}
    number = lambda name: next((float(v) * units[u] for v, u in re.findall(rf"^\s+{name}\s+([\d.]+)(us|ms|s)", text, re.M)), None)
    asked = int(re.search(r"(\d+) requests in", text)[1])
    other = sum(map(int, re.findall(r"Non-2xx or 3xx responses: (\d+)", text)))
    broken = sum(map(int, re.findall(r"(?:connect|read|write|timeout) (\d+)", text)))
    # Of a line whose answer is a refusal, the wrong ones are the others.
    wrong = asked - other if line.get("refused") else other
    return {"rate": float(re.search(r"Requests/sec:\s+([\d.]+)", text)[1]), "p50": number("50%"), "p99": number("99%"), "asked": asked, "wrong": wrong, "broken": broken,
            "cpu": spent / max(1, asked)}


def fill(environment, cookie, length):
    """An environment whose list of variables is `length` bytes long."""
    path, rows, data = f"/v1/environments/{environment}/variables", 0, b""
    while len(data) < 0.98 * length:
        more = 50 if not rows else max(1, int((length - len(data)) / (len(data) / rows)))
        held.sql(f"INSERT INTO variables (environment_id, key, value_key_id, value_sealed, updated_by_type, updated_by_name) "
                 f"SELECT '{environment}', 'BENCH_' || g, 'k1', '\\x00', 'system', repeat('x', 100) FROM generate_series({rows + 1}, {rows + more}) g")
        rows += more
        status, data, _ = held.ask("GET", path, None, cookie)
        assert status == 200, status
    print(f"{path}: {len(data)} bytes, {rows} variables", flush=True)
    return path


def members(workspace, cookie):
    """Cookies of 250 members, each a person of their own who is signed in."""
    many, token = 250, "'p' || lpad(g::text, 42, '0')"
    held.sql(f"WITH made AS (INSERT INTO accounts (id, email, name, password_hash) SELECT gen_random_uuid(), 'p' || g || '@example.test', 'Person ' || g, 'x' "
             f"FROM generate_series(1, {many}) g RETURNING id, substr(name, 8)::int AS g), "
             f"joined AS (INSERT INTO memberships (workspace_id, account_id, role) SELECT '{workspace}', id, 'developer' FROM made) "
             f"INSERT INTO sessions (id, account_id, token_hash, expires_at) SELECT gen_random_uuid(), id, sha256(convert_to({token}, 'UTF8')), now() + interval '1 day' FROM made")
    name = cookie.split("=", 1)[0]
    cookies = [f"{name}=p{g:042d}" for g in range(1, many + 1)]
    for theirs in (cookies[0], cookies[-1]):
        status, data, _ = held.ask("GET", "/v1/me", None, theirs)
        assert status == 200, (status, data)
    return cookies


def migrations():
    """A deployment with 1 MiB of migrations, and no images."""
    line = "INSERT INTO products (name, price, note) VALUES ('kopi', 25000, 'a \"dark\" one');\n"
    files = [{"name": f"000{n}_products.sql", "sql": line * ((1 << 18) // len(line) - 16)} for n in range(1, 5)]
    body = json.dumps({"source": {"type": "images", "migrations": files}})
    assert 1_000_000 < len(body) < 1_100_000, len(body)
    return body


def leave(path, cookies):
    """Connections of as many people who ask for this long answer and take no more of it than its head: those that have
    one, and how many were refused."""
    left, refused = [], 0
    for cookie in cookies:
        client = socket.socket()
        client.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        client.settimeout(20)
        client.connect(("127.0.0.1", 8080))
        client.sendall(f"GET {path} HTTP/1.1\r\nhost: {held.HOST}\r\nx-forwarded-for: 198.51.101.7\r\ncookie: {cookie}\r\n\r\n".encode())
        status = client.recv(12)[9:]
        if status == b"200":
            left.append(client)
        else:
            assert status == b"503", status
            refused += 1
            client.close()
    return left, refused


def take(path, cookies):
    """The same people ask for the same answer, one after the other, and take it to its end."""
    for cookie in cookies:
        status, data, _ = held.ask("GET", path, None, cookie)
        assert status == 200 and len(data) > 4_000_000, (status, len(data))


def plans(short, long):
    """What the database does for the short list on a connection that has read short ones before, and on one that has read
    long ones: it keeps one plan for every value once it takes that for no dearer than a new one each time."""
    text = ("PREPARE list (uuid) AS SELECT key, managed, updated_at, updated_by_type, updated_by_id, updated_by_name "
            "FROM variables WHERE environment_id = $1 ORDER BY key;\n")
    for name, first in (("short", short), ("long", long)):
        said = held.sql(f"{text}\\o /dev/null\n" + f"EXECUTE list('{first}');\n" * 8 + f"\\o\nEXPLAIN (ANALYZE, COSTS OFF, TIMING OFF) EXECUTE list('{short}');\n")
        print(f"the short list after eight {name} ones:\n{said}", flush=True)


def check(line):
    """The answer to one request of this line, before anything is measured."""
    c = held.http.client.HTTPConnection("127.0.0.1", line.get("port", 8080), timeout=10)
    theirs = {"Cookie": line["people"][0]} if line.get("people") else {}
    c.request(method(line), line["path"].replace("NUMBER", "1"), line.get("body"), {**HEADS, "Host": line.get("host", held.HOST), **line.get("heads", {}), **theirs})
    answer = c.getresponse()
    said = answer.read()
    c.close()
    print(f"{line['what']}: {answer.status}, {len(said)} bytes: {said[:200]}", flush=True)
    if line.get("refused") == "whatever it says" and 400 <= answer.status < 500:
        line["refused"] = answer.status
    return answer.status == (line.get("refused") or 200)


def measure(release, out, group, rounds, seconds, programs):
    held.install(release, programs[0][1])
    status, data, cookie = held.ask("POST", "/v1/auth/setup", {
        "setup_token": "setup-token-of-the-bench", "email": "owner@example.test", "name": "Olivia Owner",
        "password": "correct horse battery staple", "workspace_name": "Acme"})
    assert status == 201, (status, data)
    workspace = json.loads(data)["workspace"]["id"]
    files = sorted(((f.stat().st_size, "/" + str(f.relative_to(release / "dashboard"))) for f in (release / "dashboard").rglob("*.css")), reverse=True)
    packed, member, change = {"Accept-Encoding": "gzip, deflate, br, zstd"}, {"Cookie": cookie}, {"Origin": f"https://{held.HOST}", "Content-Type": "application/json"}
    if group == "files":
        lines = [
            {"what": "the start page", "path": "/", "heads": packed},
            {"what": "the stylesheet, compressed", "path": files[0][1], "heads": packed},
            {"what": "the stylesheet, 114 KiB", "path": files[0][1]},
        ]
        status, data, _ = held.ask("PUT", f"/v1/workspaces/{workspace}/auth", {"enabled": True, "slug": "kopi"}, cookie)
        print("sign-in for the workspace:", status, data[:300], flush=True)
        lines.append({"what": "the sign-in host's configuration", "path": "/.well-known/openid-configuration", "port": 8081, "host": SIGN_IN_HOST})
    elif group == "small":
        lines = [
            {"what": "/v1/meta", "path": "/v1/meta"},
            {"what": "signed in: /v1/me", "path": "/v1/me", "heads": member},
            {"what": "signed in: a change with a body, refused for its name", "path": f"/v1/workspaces/{workspace}/projects", "heads": {**member, **change},
             "body": '{"name": ""}', "refused": 422},
        ]
    elif group in ("api", "alone"):
        # What a program of somebody's asks with a token, and what the console's own pages ask. `alone`: only the first,
        # from few clients, so that the memory after it is what this one request takes.
        status, data, _ = held.ask("POST", f"/v1/workspaces/{workspace}/projects", {"name": "Shop"}, cookie)
        assert status == 201, (status, data)
        project = json.loads(data)["id"]
        status, data, _ = held.ask("POST", f"/v1/workspaces/{workspace}/tokens", {"name": "bench", "scopes": ["projects:read"], "expires_in_days": 1}, cookie)
        assert status == 201, status
        lines = [
            {"what": "with a token: a project", "path": f"/v1/projects/{project}", "heads": {"Authorization": f"Bearer {json.loads(data)['token']}"}},
            {"what": "signed in: /v1/me", "path": "/v1/me", "heads": member},
            {"what": "/v1/meta", "path": "/v1/meta"},
            {"what": "signed in: /v1/me with a head of 6 KiB", "path": "/v1/me", "heads": {"Cookie": f"{cookie}; theirs={'x' * 5400}"}},
        ]
        if group == "alone":
            lines = [{**lines[0], "clients": CLIENTS[:2]}]
    elif group == "requests":
        # A long answer; and what a request brings: a long head (cookies of other pages of the domain), and a body near
        # the most of a change.
        status, data, _ = held.ask("POST", f"/v1/workspaces/{workspace}/projects", {"name": "Middle"}, cookie)
        assert status == 201, (status, data)
        environment = json.loads(held.ask("GET", f"/v1/projects/{json.loads(data)['id']}/environments", None, cookie)[1])["data"][0]["id"]
        lines = [
            {"what": "signed in: a list of 100 KiB", "path": fill(environment, cookie, 100 << 10), "heads": member},
            {"what": "signed in: /v1/me with a head of 6 KiB", "path": "/v1/me", "heads": {"Cookie": f"{cookie}; theirs={'x' * 5400}"}},
            {"what": "signed in: a change with a body of 60 KiB, refused for its name", "path": f"/v1/workspaces/{workspace}/projects",
             "heads": {**member, **change}, "body": json.dumps({"name": "x" * 60_000}), "refused": 422},
        ]
    elif group in ("carried", "unsynced"):
        # Long changes as people make them: a variable with the longest value there may be, sealed and written with its
        # line in the log; and a deployment with much in it, here refused once it was read. `unsynced`: only what is
        # written, with a database that does not wait for its disk. That one is slower and less even than all the rest.
        if group == "unsynced":
            held.sql("ALTER SYSTEM SET fsync = off; ALTER SYSTEM SET synchronous_commit = off; SELECT pg_reload_conf();")
        status, data, _ = held.ask("POST", f"/v1/workspaces/{workspace}/projects", {"name": "Shop"}, cookie)
        assert status == 201, (status, data)
        environment = json.loads(held.ask("GET", f"/v1/projects/{json.loads(data)['id']}/environments", None, cookie)[1])["data"][0]["id"]
        lines = [
            {"what": "signed in: a variable of 32 KiB is set", "path": f"/v1/environments/{environment}/variables/BENCH_NUMBER", "heads": {**member, **change},
             "method": "PUT", "body": json.dumps({"value": "x" * 32768}), "clients": CLIENTS[:2]},
            {"what": "signed in: a deployment with 1 MiB of migrations, refused for its images", "path": f"/v1/environments/{environment}/deployments",
             "heads": {**member, **change}, "body": migrations(), "refused": 422, "clients": CLIENTS[:2]},
            {"what": "signed in: 1 MiB of text where a deployment has an object, refused", "path": f"/v1/environments/{environment}/deployments",
             "heads": {**member, **change}, "body": json.dumps({"source": "x" * (1 << 20)}), "refused": 422, "clients": CLIENTS[:2]},
        ][:1 if group == "unsynced" else 3]
        if group == "carried":
            # Of many people, as so many clients are: one person has room for 15 of them at once, and 20 wait.
            people = members(workspace, cookie)
            for line in lines[1:]:
                line["people"] = people
    elif group == "unread":
        # The price of a size for what the kernel holds of requests: what brings a body, with and without it.
        status, data, _ = held.ask("POST", f"/v1/workspaces/{workspace}/projects", {"name": "Shop"}, cookie)
        assert status == 201, (status, data)
        environment = json.loads(held.ask("GET", f"/v1/projects/{json.loads(data)['id']}/environments", None, cookie)[1])["data"][0]["id"]
        lines = [
            *({"what": f"signed in: a change with a body of {name}, refused for its name", "path": f"/v1/workspaces/{workspace}/projects",
               "heads": {**member, **change}, "body": json.dumps({"name": text}), "refused": 422} for name, text in (("12 KiB", "x" * 12_000), ("60 KiB", "x" * 60_000))),
            {"what": "signed in: a deployment with 1 MiB of migrations, refused for its images", "path": f"/v1/environments/{environment}/deployments",
             "heads": {**member, **change}, "body": migrations(), "refused": 422, "clients": CLIENTS[:2], "people": members(workspace, cookie)},
        ]
    elif group == "again":
        # What was slower in the first look at the next one, alone: bodies that are counted, and more long ones at the same
        # moment than there is room for, each of somebody else.
        status, data, _ = held.ask("POST", f"/v1/workspaces/{workspace}/projects", {"name": "Shop"}, cookie)
        assert status == 201, (status, data)
        environment = json.loads(held.ask("GET", f"/v1/projects/{json.loads(data)['id']}/environments", None, cookie)[1])["data"][0]["id"]
        lines = [
            *({"what": f"signed in: a change with a body of {name}, refused for its name", "path": f"/v1/workspaces/{workspace}/projects",
               "heads": {**member, **change}, "body": json.dumps({"name": text}), "refused": 422}
              for name, text in (("12 KiB", "x" * 12_000), ("60 KiB", "x" * 60_000), ("60 KiB of SQL", "(1, 'one', '{\"a\": [1, 2]}', now()), " * 1_600))),
            {"what": "signed in: a deployment with 1 MiB of migrations, refused for its images", "path": f"/v1/environments/{environment}/deployments",
             "heads": {**member, **change}, "body": migrations(), "refused": 422, "clients": CLIENTS[:2], "people": members(workspace, cookie)},
        ]
    elif group == "bodies":
        # What a change brings: a word, a long text, near the most there is, and as much of SQL with the signs of JSON.
        row = "(1, 'one', '{\"a\": [1, 2]}', now()), "
        lines = [
            {"what": f"signed in: a change with a body of {name}, refused for its name", "path": f"/v1/workspaces/{workspace}/projects",
             "heads": {**member, **change}, "body": json.dumps({"name": text}), "refused": 422}
            for name, text in (("200 bytes", "x" * 180), ("12 KiB", "x" * 12_000), ("60 KiB", "x" * 60_000), ("60 KiB of SQL", row * 1_600))
        ]
        assert 60_000 < len(lines[-1]["body"]) < 64 << 10, len(lines[-1]["body"])
    else:
        lists = []
        for name, length in (("Short", 8 << 10), ("Middle", 100 << 10), ("Long", 4 << 20)):
            status, data, _ = held.ask("POST", f"/v1/workspaces/{workspace}/projects", {"name": name}, cookie)
            assert status == 201, (status, data)
            environment = json.loads(held.ask("GET", f"/v1/projects/{json.loads(data)['id']}/environments", None, cookie)[1])["data"][0]["id"]
            lists.append(fill(environment, cookie, length))
        # Of many people, as so many clients are: what one person may have of the server at once is limited.
        people = members(workspace, cookie)
        lines = [
            {"what": "signed in: a list of 8 KiB", "path": lists[0], "heads": member, "people": people},
            {"what": "signed in: a list of 100 KiB", "path": lists[1], "heads": member, "people": people},
            {"what": "signed in: a list of 4 MiB", "path": lists[2], "heads": member, "people": people, "clients": CLIENTS[:1]},
        ]
        if group == "check":
            # Whether anything else has moved: whose account it is, and two lists.
            lines = [{"what": "signed in: /v1/me", "path": "/v1/me", "heads": member, "people": people}, *lines[:2]]
        if group == "long":
            # What a connection to the database keeps of a very long list, with and without a plan for every value.
            lines = [{**lines[0], "people": people[:-21], "clients": (CLIENTS[0], CLIENTS[2])}, *lines[1:]]
            plans(*(path.split("/")[3] for path in (lists[0], lists[2])))
        if group == "full":
            # The room for large answers taken by people who do not take theirs, in the rounds of the program `full`:
            # what everybody else gets then. In those of `taken` they have taken them: the database has read as much.
            others = people[:-21]
            lines = [
                {"what": "signed in: /v1/me", "path": "/v1/me", "heads": member, "people": others},
                {"what": "/v1/meta", "path": "/v1/meta"},
                *({**line, "people": others} for line in lines[:2]),
            ]
    lines = [line for line in lines if check(line)]
    with open(out, "a", encoding="utf-8") as rows:
        orders = list(itertools.permutations(programs)) if len(programs) < 4 else [programs[turn:] + programs[:turn] for turn in range(len(programs))]
        for round_ in range(rounds):
            for name, binary in orders[round_ % len(orders)]:
                if group in ("carried", "unsynced"):
                    # Some gigabytes of old values would lie there otherwise, more for each program in turn.
                    held.sql("VACUUM variables")
                begun = time.time()
                if group == "unread":
                    sockets(name == "fixed")
                if group == "long":
                    held.sql("ALTER ROLE oxarium_app " + ("SET plan_cache_mode = force_custom_plan" if name.startswith("planned") else "RESET plan_cache_mode"))
                use(binary)
                left = []
                if name.endswith("full"):
                    left, refused = leave(lists[2], people[-20:])
                    print(f"full {round_}: {len(left)} answers of 4 MiB that nobody takes, {refused} refused", flush=True)
                    assert left and refused, "the room is not full"
                elif name.endswith("taken"):
                    take(lists[2], people[-20:])
                for line in lines[:1 if group == "long" else None]:
                    wrk(line, 10, 1)
                    for many in line.get("clients", CLIENTS):
                        row = {"program": name, "round": round_, "what": line["what"], "clients": many, **wrk(line, many, seconds)}
                        print(json.dumps(row), file=rows, flush=True)
                        place = {programs[0][0]: "base", programs[1][0]: "head"}.get(name, name)
                        print(f"{place} {round_} speed {re.sub('[^a-z0-9/]+', '-', line['what'].lower())} {many} {row['rate']:.1f} p50 {row['p50']} p99 {row['p99']} "
                              f"cpu {row['cpu']:.1f} wrong {row['wrong']} broken {row['broken']}", flush=True)
                if group in ("carried", "again") and round_ < 3:
                    # And what one person gets who sends as many at the same moment. Not in the count of what was refused.
                    long = next(line for line in lines if "deployment" in line["what"])
                    before, (said, _) = shed(begun), at_once(long, CLIENTS[1])
                    row = {"program": name, "round": round_, "what": long["what"], "at_once": CLIENTS[1], "statuses": said, "shed_before": before}
                    print(json.dumps(row), file=rows, flush=True)
                    print(row, flush=True)
                if left:
                    # All of it is still there: another one of its length finds no room.
                    more, refused = leave(lists[2], people[-21:-20])
                    assert not more and refused == 1, "the room is no longer full"
                    for client in left:
                        client.close()
                row = {"program": name, "round": round_, **resident(), "shed": shed(begun)}
                print(json.dumps(row), file=rows, flush=True)
                print(row, flush=True)
            print(held.said("systemctl", "show", held.UNIT, "-p", "NRestarts,MemoryPeak"), flush=True)
        if group == "carried":
            # The longest text where an object belongs, of signs that an error message writes with six: what that takes, with
            # the unit's limit out of the way.
            wrong = {**lines[2], "body": '{"source":"' + "\x7f" * (6 * (1 << 20) - 20) + '"}'}
            for name, binary in programs * 2:
                use(binary)
                held.run("systemctl", "set-property", "--runtime", held.UNIT, "MemoryMax=infinity")
                before = held.memory()["unit"]
                for many in (1, 8):
                    said, most = at_once(wrong, many, people)
                    print({"program": name, "at_once": many, "bytes_each": len(wrong["body"]), "statuses": said, "unit_before": before, "unit_most": most}, flush=True)
        if group == "unread":
            # How much that is, of strangers, with the unit's limit out of the way.
            print("tcp_rmem, tcp_mem:", *(pathlib.Path(f"/proc/sys/net/ipv4/{name}").read_text().split() for name in ("tcp_rmem", "tcp_mem")), held.said("uname", "-r"), flush=True)
            for name, binary in programs * 2:
                sockets(name == "fixed")
                use(binary)
                held.run("systemctl", "set-property", "--runtime", held.UNIT, "MemoryMax=infinity")
                row = {"program": name, "unread": unread(files[0][1], 20, 25)}
                print(json.dumps(row), file=rows, flush=True)
                print(row, flush=True)


def compare(old, new):
    """Of paired rounds: the middle of the changes in percent, the middle half of them, in how many it fell, and how
    likely that is by chance (the sign test)."""
    r = [100 * (b / a - 1) for a, b in zip(old, new)]
    n, fell = len(r), sum(x < 0 for x in r)
    k = max(fell, n - fell)
    p = min(1, 2 * sum(math.comb(n, i) for i in range(k, n + 1)) / 2**n)
    q = statistics.quantiles(r, n=4)
    return statistics.median(r), q[0], q[2], fell, n, p


def report(paths):
    rows = [{**json.loads(line), "machine": at} for at, path in enumerate(paths) for line in open(path, encoding="utf-8")]
    names, every, kept, rows = list(dict.fromkeys(r["program"] for r in rows)), rows, [r for r in rows if "RssFile" in r], [r for r in rows if "rate" in r]
    for old, new in itertools.combinations(names, 2):
        print(f"\n**{old} -> {new}**: the change within the same round, its middle and in brackets its middle half; `p` is the chance of so lopsided a count without a difference.\n")
        print("| what | clients | answers a second | per round | slower in | p | processor time an answer, us | per round | more in | p | p99, ms | wrong or broken |\n|" + " --- |" * 12)
        for what, many in dict.fromkeys((r["what"], r["clients"]) for r in rows):
            of = {name: {(r["machine"], r["round"]): r for r in rows if (r["program"], r["what"], r["clients"]) == (name, what, many)} for name in (old, new)}
            both = sorted(of[old].keys() & of[new].keys())
            if len(both) < 3:
                continue
            a, b = ([of[name][at] for at in both] for name in (old, new))
            middle = lambda side, key: statistics.median(r[key] for r in side)
            rate = compare([r["rate"] for r in a], [r["rate"] for r in b])
            cost = compare([r["cpu"] for r in a], [r["cpu"] for r in b])
            print(f"| {what} | {many} | {middle(a, 'rate'):.0f} -> {middle(b, 'rate'):.0f} | {rate[0]:+.1f} % ({rate[1]:+.1f} to {rate[2]:+.1f}) | {rate[3]} of {rate[4]} | {rate[5]:.3f} | "
                  f"{middle(a, 'cpu'):.1f} -> {middle(b, 'cpu'):.1f} | {cost[0]:+.1f} % ({cost[1]:+.1f} to {cost[2]:+.1f}) | {cost[4] - cost[3]} of {cost[4]} | {cost[5]:.3f} | "
                  f"{middle(a, 'p99'):.2f} -> {middle(b, 'p99'):.2f} | {sum(r['wrong'] + r['broken'] for r in a)} -> {sum(r['wrong'] + r['broken'] for r in b)} |")

    print("\n**What the servers say they refused for want of room or of a place**, at least, in all rounds (their own passes that waited for a quieter moment too, with their names):\n")
    for name in names:
        # A round in which one person sent as many at once: only what was refused before that.
        first = {(r["machine"], r["round"]): r["shed_before"] for r in every if "shed_before" in r and r["program"] == name}
        said = collections.Counter()
        for r in kept:
            if r["program"] == name:
                said.update(first.get((r["machine"], r["round"]), r.get("shed", {})))
        print(f"- {name}: " + (", ".join(f"{n} ({reason})" for reason, n in said.items()) or "none"))
    for r in every:
        if "unread" in r:
            u = r["unread"]
            print(f"- {r['program']}: {u['clients']} strangers whose bodies nobody reads, {u['sent']} bytes one by one: the kernel holds {u['most']['sockets']:.1f} MiB for the unit "
                  f"({u['before']['sockets']:.1f} before), the unit has {u['most']['unit']:.1f}; of the connections in KiB: {u['each_kib']}")
        if "at_once" in r:
            print(f"- {r['program']}, round {r['round']}: {r['at_once']} of one person at the same moment, {r['what']}: {dict(sorted(r['statuses'].items()))}")

    print("\n**In memory after a round's lines**, MiB: the middle of all rounds, and the change within the same round.\n")
    print("| programs | pages of the program | per round | more in | p | its own | per round | more in | p |\n|" + " --- |" * 9)
    for old, new in itertools.combinations(names, 2):
        of = {name: {(r["machine"], r["round"]): r for r in kept if r["program"] == name} for name in (old, new)}
        both = sorted(of[old].keys() & of[new].keys())
        if len(both) < 3:
            continue
        cells = [f"{old} -> {new}"]
        for key in ("RssFile", "RssAnon"):
            a, b = ([of[name][at][key] / 1024 for at in both] for name in (old, new))
            changed = compare(a, b)
            cells += [f"{statistics.median(a):.1f} -> {statistics.median(b):.1f}", f"{statistics.median(y - x for x, y in zip(a, b)):+.2f}",
                      f"{sum(y > x for x, y in zip(a, b))} of {len(both)}", f"{changed[5]:.3f}"]
        print("| " + " | ".join(cells) + " |")


if __name__ == "__main__":
    if sys.argv[1:2] == ["run"] and len(sys.argv) >= 9:
        measure(pathlib.Path(sys.argv[2]).resolve(), sys.argv[3], sys.argv[4], int(sys.argv[5]), int(sys.argv[6]),
                [(p.split("=", 1)[0], pathlib.Path(p.split("=", 1)[1]).resolve()) for p in sys.argv[7:]])
    elif sys.argv[1:2] == ["report"] and len(sys.argv) >= 3:
        report(sys.argv[2:])
    else:
        raise SystemExit(__doc__)
