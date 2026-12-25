#!/usr/bin/env python3
"""What the size of the kernel's buffers of a connection costs and saves in the storage. As root:

  buffers.py run BACKEND OUT.jsonl      BACKEND is one build that reads the size from BENCH_IN_KERNEL
  buffers.py attack BACKEND OUT.jsonl   only the memory, with clients that try to fill it
  buffers.py report OUT.jsonl           the result as Markdown

The clients are in a network of their own behind a veth pair with packets of 1,500 bytes, as a server's instances are.
The sizes take turns in every round, with the same build and the same folder. Speed is measured with the objects in
memory (nothing but the connection and the hashing) and on the disk; the unit's memory with answers that nobody takes.
"""
import concurrent.futures
import datetime
import hashlib
import hmac
import http.client
import json
import os
import pathlib
import re
import socket
import statistics
import subprocess
import sys
import time

HERE, PORT, BUCKET, KEY = "10.77.0.1", 3900, "oxarium-backups", "oxarium-control"
CLIENTS = ("10.77.0.2", "10.77.0.3", "10.77.0.4", "10.77.0.5")
WORK = pathlib.Path("/var/tmp/bench-storage")
SIZES = [0, 64 << 10, 128 << 10, 212_992]  # 0: as the kernel likes; the last is the most a user may ask for
ROUNDS = {"memory": 12, "disk": 8}
LIMIT = "128M"  # the unit's
STEPS = {
    "PUT 4 MiB": {"kind": "put", "mib": 4, "at_once": 1, "count": 24},
    "PUT 16 MiB": {"kind": "put", "mib": 16, "at_once": 1, "count": 10},
    "PUT 16 MiB, 8 at once": {"kind": "put", "mib": 16, "at_once": 8, "count": 24},
    "GET 64 MiB": {"kind": "get", "mib": 64, "at_once": 1, "count": 8},
    "GET 64 MiB, 4 at once": {"kind": "get", "mib": 64, "at_once": 4, "count": 16},
}
EMPTY = hashlib.sha256(b"").hexdigest()


# ---------------------------------------------------------------------------------------------------------- a client
def sign(method, path, digest):
    root = bytes.fromhex((WORK / "root").read_text().strip())
    secret = hmac.new(root, b"key/" + KEY.encode(), hashlib.sha256).hexdigest()
    now = datetime.datetime.now(datetime.timezone.utc)
    stamp, day, host = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d"), f"{HERE}:{PORT}"
    names = "host;x-amz-content-sha256;x-amz-date"
    canonical = f"{method}\n{path}\n\nhost:{host}\nx-amz-content-sha256:{digest}\nx-amz-date:{stamp}\n\n{names}\n{digest}"
    scope = f"{day}/local/s3/aws4_request"
    text = f"AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{hashlib.sha256(canonical.encode()).hexdigest()}"
    k = ("AWS4" + secret).encode()
    for part in (day, "local", "s3", "aws4_request"):
        k = hmac.new(k, part.encode(), hashlib.sha256).digest()
    signature = hmac.new(k, text.encode(), hashlib.sha256).hexdigest()
    return {"Host": host, "x-amz-date": stamp, "x-amz-content-sha256": digest,
            "Authorization": f"AWS4-HMAC-SHA256 Credential={KEY}/{scope}, SignedHeaders={names}, Signature={signature}"}


def client(what):
    def connect():
        return http.client.HTTPConnection(HERE, PORT, timeout=120, source_address=(what["from"], 0))

    def path(name):
        return f"/{BUCKET}/platform/{name}"

    if what["kind"] == "unread":
        held, buffer = [], bytearray(1 << 20)
        for _ in range(what["count"]):
            held.append(connect())
            # The kernel gives a connection more room the faster it was read, and takes none back.
            for _ in range(what.get("first", 0)):
                held[-1].request("GET", path("big"), headers=sign("GET", path("big"), EMPTY))
                answer = held[-1].getresponse()
                while answer.readinto(buffer):
                    pass
            held[-1].request("GET", path("big"), headers=sign("GET", path("big"), EMPTY))
        time.sleep(what["seconds"])
        return []

    size = what["mib"] << 20
    body = os.urandom(size) if what["kind"] == "put" else b""
    digest = hashlib.sha256(body).hexdigest()

    def one_after_another(worker):
        conn, took, buffer = connect(), [], bytearray(1 << 20)
        for _ in range(what["count"] // what["at_once"]):
            method, name = ("PUT", what.get("name") or f"put-{worker}") if body else ("GET", "big")
            headers = sign(method, path(name), digest)
            began = time.perf_counter()
            conn.request(method, path(name), body=body or None, headers=headers)
            answer, came = conn.getresponse(), 0
            while n := answer.readinto(buffer):
                came += n
            took.append((time.perf_counter() - began) * 1000)
            assert answer.status == 200 and came == (0 if body else size), (answer.status, came)
        return took

    with concurrent.futures.ThreadPoolExecutor(what["at_once"]) as pool:
        return [ms for took in pool.map(one_after_another, range(what["at_once"])) for ms in took]


def ask(what, wait=True):
    what = {"from": CLIENTS[0], **what}
    command = ["ip", "netns", "exec", "clients", sys.executable, "-I", "-B", os.path.abspath(__file__), "client", json.dumps(what)]
    process = subprocess.Popen(command, stdout=subprocess.PIPE, text=True)
    if not wait:
        return process
    out, _ = process.communicate()
    assert process.returncode == 0, what
    return json.loads(out)


# ------------------------------------------------------------------------------------------------------- the storage
class Storage:
    """One start of it, as a unit of its own, so that its memory and its CPU time are counted apart."""

    count = 0

    def __init__(self, backend, folder, size, limit=None):
        Storage.count += 1
        self.unit = f"bench-storage-{Storage.count}.service"
        self.group = pathlib.Path("/sys/fs/cgroup/system.slice") / self.unit
        command = ["systemd-run", "--quiet", f"--unit={self.unit}", f"--setenv=BENCH_IN_KERNEL={size}", "-p", "MemoryAccounting=yes",
                   "-p", "CPUAccounting=yes"]
        if limit:
            command += ["-p", f"MemoryMax={limit}", "-p", "MemorySwapMax=0"]
        command += [backend, "storage", "--data", str(folder), "--root", str(WORK / "root"), "--listen", f"{HERE}:{PORT}"]
        subprocess.run(command, check=True)
        for _ in range(100):
            try:
                with socket.create_connection((HERE, PORT), timeout=1):
                    return
            except OSError:
                time.sleep(0.05)
        raise SystemExit("the storage does not answer")

    def stat(self, name):
        lines = (self.group / "memory.stat").read_text().splitlines()
        return next(int(line.split()[1]) for line in lines if line.startswith(f"{name} "))

    def cpu_ms(self):
        return int((self.group / "cpu.stat").read_text().split()[1]) / 1000

    def end(self):
        said = subprocess.run(["systemctl", "show", "-p", "ActiveState,Result", self.unit], capture_output=True, text=True).stdout.split()
        subprocess.run(["systemctl", "stop", self.unit], check=False, capture_output=True)
        subprocess.run(["systemctl", "reset-failed", self.unit], check=False, capture_output=True)
        return said


def prepare():
    WORK.mkdir(mode=0o700)
    (WORK / "root").write_text(os.urandom(32).hex() + "\n")
    folders = {"memory": WORK / "memory", "disk": WORK / "disk"}
    for folder in folders.values():
        folder.mkdir(mode=0o700)
    ip = [
        "netns add clients", "link add veth-s type veth peer name veth-c netns clients", f"addr add {HERE}/24 dev veth-s", "link set veth-s up",
        "-n clients link set lo up", *(f"-n clients addr add {c}/24 dev veth-c" for c in CLIENTS), "-n clients link set veth-c up",
    ]
    for line in ip:
        subprocess.run(["ip", *line.split()], check=True)
    subprocess.run(["mount", "-t", "tmpfs", "-o", "size=10g,mode=0700", "tmpfs", str(folders["memory"])], check=True)
    return folders


def largest(field):
    """The most that `ss` says of one of the storage's connections: `tb` and `rb` are its limits, `w` and `r` what it holds."""
    said = subprocess.run(["ss", "-tmnH", "state", "all", f"sport = :{PORT}"], capture_output=True, text=True).stdout
    return max((int(n) for n in re.findall(rf"[(,]{field}(\d+)", said)), default=0)


def attack(backend, out):
    folder = prepare()["disk"]
    storage = Storage(backend, folder, 0)
    ask({"kind": "put", "mib": 64, "at_once": 1, "count": 1, "name": "big"})
    storage.end()
    with open(out, "a", encoding="utf-8") as results:
        def keep(row):
            print(json.dumps(row), file=results, flush=True)
            print(row, flush=True)

        for size in (0, 128 << 10, 212_992):
            for first in (0, 1, 4):
                for many in (1, 2, 4):
                    storage = Storage(backend, folder, size, LIMIT)
                    what = {"kind": "unread", "count": 16, "first": first, "seconds": 3}
                    clients = [ask({**what, "from": c}, wait=False) for c in CLIENTS[:many]]
                    most = {"sock": 0, "anon": 0}
                    limit = held = 0
                    while any(process.poll() is None for process in clients):
                        try:
                            most = {name: max(n, storage.stat(name)) for name, n in most.items()}
                        except (OSError, StopIteration):
                            break
                        limit, held = max(limit, largest("tb")), max(held, largest("w"))
                        time.sleep(0.02)
                    state = storage.end()
                    for process in clients:
                        process.communicate()
                    keep({"part": "unread", "size": size, "first": first, "answers": 16 * many, **most, "limit": limit, "held": held, "state": state})
            # Bodies that come while the storage stands still, as behind a disk that has stopped.
            storage = Storage(backend, folder, size, LIMIT)
            process = ask({"kind": "put", "mib": 16, "at_once": 16, "count": 160}, wait=False)
            sock = limit = 0
            for _ in range(3):
                time.sleep(0.4)
                subprocess.run(["systemctl", "kill", "-s", "STOP", storage.unit], check=True)
                time.sleep(0.8)
                sock, limit = max(sock, storage.stat("sock")), max(limit, largest("rb"))
                subprocess.run(["systemctl", "kill", "-s", "CONT", storage.unit], check=True)
            process.communicate()
            keep({"part": "bodies", "size": size, "sock": sock, "limit": limit, "state": storage.end()})


def run(backend, out):
    folders = prepare()
    with open(out, "a", encoding="utf-8") as results:
        def keep(row):
            print(json.dumps(row), file=results, flush=True)

        for folder in folders.values():
            storage = Storage(backend, folder, 0)
            ask({"kind": "put", "mib": 64, "at_once": 1, "count": 1, "name": "big"})
            storage.end()
        for where, folder in folders.items():
            for number in range(ROUNDS[where]):
                turn = number % len(SIZES)
                for size in SIZES[turn:] + SIZES[:turn]:
                    storage = Storage(backend, folder, size)
                    ask({"kind": "put", "mib": 16, "at_once": 1, "count": 1})
                    for step, what in STEPS.items():
                        before = storage.cpu_ms()
                        took = ask(what)
                        used = (storage.cpu_ms() - before) / len(took)
                        keep({"part": "speed", "where": where, "size": size, "round": number, "step": step,
                              "p50": round(statistics.median(took), 3), "most": round(max(took), 3), "cpu": round(used, 3)})
                    storage.end()
        for size in SIZES:
            for many in (1, 2):
                storage = Storage(backend, folders["disk"], size, LIMIT)
                clients = [ask({"kind": "unread", "count": 16, "seconds": 4, "from": c}, wait=False) for c in CLIENTS[:many]]
                sock = anon = 0
                for _ in range(60):
                    try:
                        sock, anon = max(sock, storage.stat("sock")), max(anon, storage.stat("anon"))
                    except (OSError, StopIteration):
                        break
                    time.sleep(0.05)
                state = storage.end()
                for process in clients:
                    process.wait()
                keep({"part": "unread", "size": size, "answers": 16 * many, "sock": sock, "anon": anon, "state": state})
            storage = Storage(backend, folders["disk"], size)
            process, sock = ask(STEPS["PUT 16 MiB, 8 at once"], wait=False), 0
            while process.poll() is None:
                sock = max(sock, storage.stat("sock"))
                time.sleep(0.002)
            process.communicate()
            storage.end()
            keep({"part": "bodies", "size": size, "sock": sock})


# -------------------------------------------------------------------------------------------------------- the report
def report(out):
    rows = [json.loads(line) for line in open(out, encoding="utf-8")]
    name = {0: "the kernel's own", 64 << 10: "64 KiB", 128 << 10: "128 KiB", 212_992: "208 KiB"}
    for where in ROUNDS if any(r["part"] == "speed" for r in rows) else ():
        print(f"\n**Objects {'in memory' if where == 'memory' else 'on the disk'}**: p50 in ms, median of {ROUNDS[where]} rounds "
              "(lowest to highest round); CPU of the storage for one, in ms\n")
        print("| | " + " | ".join(name[s] for s in SIZES) + " |\n|" + " --- |" * (len(SIZES) + 1))
        for step in STEPS:
            cells = []
            for size in SIZES:
                found = [r for r in rows if r["part"] == "speed" and (r["where"], r["size"], r["step"]) == (where, size, step)]
                p50 = [r["p50"] for r in found]
                cells.append(f"{statistics.median(p50):.2f} ({min(p50):.2f} to {max(p50):.2f}); {statistics.median(r['cpu'] for r in found):.2f}")
            print(f"| {step} | " + " | ".join(cells) + " |")
    mib = lambda n: f"{n / 2**20:.2f}"
    print(f"\n**Answers that nobody takes, unit with {LIMIT}** (MiB)\n\n| size | answers read before | not read | the kernel's part | the process | "
          "one connection at most | its limit | the unit |\n|" + " --- |" * 8)
    for r in rows:
        if r["part"] == "unread":
            print(f"| {name[r['size']]} | {r.get('first', 0)} | {r['answers']} | {mib(r['sock'])} | {mib(r['anon'])} | {mib(r.get('held', 0))} | "
                  f"{mib(r.get('limit', 0))} | {' '.join(r['state'])} |")
    print("\n**Bodies of 16 MiB at once while the storage is behind: the kernel's part at the most** (MiB)\n")
    for r in rows:
        if r["part"] == "bodies":
            print(f"- {name[r['size']]}: {mib(r['sock'])}, limit of one connection {mib(r.get('limit', 0))}, {' '.join(r.get('state', []))}")


if __name__ == "__main__":
    if sys.argv[1:2] == ["client"]:
        print(json.dumps(client(json.loads(sys.argv[2]))))
    elif sys.argv[1:2] == ["run"] and len(sys.argv) == 4:
        run(os.path.abspath(sys.argv[2]), sys.argv[3])
    elif sys.argv[1:2] == ["attack"] and len(sys.argv) == 4:
        attack(os.path.abspath(sys.argv[2]), sys.argv[3])
    elif sys.argv[1:2] == ["report"] and len(sys.argv) == 3:
        report(sys.argv[2])
    else:
        sys.exit(__doc__)
