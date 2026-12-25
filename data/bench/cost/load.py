"""N requests of a kind, one after another on one connection: load.py <port> <kind> <N>."""
import http.client, json, sys
port, kind, n = int(sys.argv[1]), sys.argv[2], int(sys.argv[3])
H = {"Host": "bench.local", "apikey": "bench"}
J = {**H, "Content-Type": "application/json"}
hundred = json.dumps([{"body": f"row {i}", "n": i} for i in range(1, 101)])
KINDS = {
    "one": lambda i: ("GET", "items?id=eq.4242", None, H),
    "page": lambda i: ("GET", "items?select=id,name,n&order=id&limit=100", None, H),
    "embed": lambda i: ("GET", "authors?select=id,name,books(id,title)&id=lte.10&order=id", None, H),
    "rpc_rows": lambda i: ("GET", "rpc/items_between?lo=4001&hi=4100", None, H),
    "rpc_value": lambda i: ("POST", "rpc/add", json.dumps({"a": i, "b": 2}), J),
    "upsert": lambda i: ("POST", "kv", json.dumps({"id": i % 100000 + 1, "v": "merged", "n": i}), {**J, "Prefer": "resolution=merge-duplicates"}),
    "patch_key": lambda i: ("PATCH", f"kv?id=eq.{i % 100000 + 1}", json.dumps({"n": i}), J),
    "insert_one": lambda i: ("POST", "notes", json.dumps({"body": "one", "n": 1}), J),
    "insert_100": lambda i: ("POST", "notes", hundred, J),
}
c = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
for i in range(n):
    method, url, body, headers = KINDS[kind](i)
    c.request(method, "/rest/v1/" + url, body, headers)
    r = c.getresponse()
    got = r.read()
    if r.status not in (200, 201, 204):
        raise SystemExit(f"{kind}: {r.status} {got[:300]!r}")
