#!/usr/bin/env bash
# Load test with oha (https://github.com/hatoo/oha):
#   (a) GET /healthz
#   (b) authenticated GET /v1/workspaces/{id}/projects (session cookie)
# REQUESTS (default 100000) each at CONCURRENCY (default 100); fails on any non-2xx.
#
# Runs a dedicated backend container from the compose image (same hardening and
# limits as compose.yaml) on 127.0.0.1:${LOADTEST_PORT:-8481} against a throwaway
# database in the compose Postgres (oxarium_owner migrates, the API runs as the
# DML-only oxarium_app), so the dev instance on :8480 is untouched. REQUIRE_MFA is
# off so the scripted owner can seed projects without TOTP.
# Reports throughput, latency percentiles, idle and peak memory (docker stats,
# and VmRSS/VmHWM of the server process).
set -euo pipefail
cd "$(dirname "$0")/.."

REQUESTS=${REQUESTS:-100000}
CONCURRENCY=${CONCURRENCY:-100}
PORT=${LOADTEST_PORT:-8481}
OHA=${OHA:-oha}
IMAGE=${IMAGE:-oxarium-backend:dev}
NAME=oxarium-loadtest
DB=oxarium_loadtest
ORIGIN=http://localhost:5180
EMAIL=loadtest@example.com
PASSWORD=loadtest-password-123
SETUP_TOKEN=loadtest-setup-token
WORK=$(mktemp -d)

command -v "$OHA" >/dev/null || { echo "oha not found (cargo install oha)" >&2; exit 1; }
[[ -f .env ]] || { echo "no .env: run scripts/dev-env.sh first" >&2; exit 1; }
env_value() { grep -E "^$1=" .env | cut -d= -f2-; }
OWNER_PASSWORD=$(env_value POSTGRES_OWNER_PASSWORD)
APP_PASSWORD=$(env_value POSTGRES_APP_PASSWORD)
ENCRYPTION_KEY=$(env_value ENCRYPTION_KEY)
psql_admin() { docker compose exec -T postgres psql -U oxarium -d postgres -qAt "$@"; }

cleanup() {
  [[ -n "${SAMPLER:-}" ]] && kill "$SAMPLER" 2>/dev/null || true
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  psql_admin -c "DROP DATABASE IF EXISTS $DB WITH (FORCE)" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

docker compose up -d --wait postgres >/dev/null
docker compose run --rm db-roles >/dev/null
docker image inspect "$IMAGE" >/dev/null 2>&1 || docker compose build backend
docker rm -f "$NAME" >/dev/null 2>&1 || true
psql_admin -c "DROP DATABASE IF EXISTS $DB WITH (FORCE)" >/dev/null
psql_admin -c "CREATE DATABASE $DB OWNER oxarium_owner" >/dev/null

docker run -d --name "$NAME" --network "${COMPOSE_PROJECT_NAME:-oxarium}_default" \
  --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  --cpus 2 --memory 416m --pids-limit 256 \
  -p "127.0.0.1:${PORT}:8080" \
  -e DATABASE_URL="postgres://oxarium_app:${APP_PASSWORD}@postgres:5432/${DB}" \
  -e MIGRATION_DATABASE_URL="postgres://oxarium_owner:${OWNER_PASSWORD}@postgres:5432/${DB}" \
  -e REQUIRE_MFA=false \
  -e DB_MAX_CONNECTIONS=20 \
  -e ENCRYPTION_KEY="$ENCRYPTION_KEY" \
  -e SETUP_TOKEN="$SETUP_TOKEN" \
  -e COOKIE_SECURE=false \
  -e ALLOWED_ORIGINS="$ORIGIN" \
  -e LOG_FORMAT=json \
  -e ACCESS_LOG="${ACCESS_LOG:-true}" \
  "$IMAGE" >/dev/null

BASE="http://127.0.0.1:${PORT}"
for _ in $(seq 1 60); do
  curl -fsS "$BASE/healthz" >/dev/null 2>&1 && break
  sleep 0.5
done
curl -fsS "$BASE/healthz" >/dev/null
PID=$(docker inspect -f '{{.State.Pid}}' "$NAME")
mem_stats() { docker stats --no-stream --format '{{.MemUsage}}' "$NAME" | cut -d/ -f1 | tr -d ' '; }
proc_kib() { awk -v k="$1:" '$1==k {print $2}' "/proc/$PID/status"; }
sleep 2
FRESH_DOCKER=$(mem_stats)
FRESH_RSS_KIB=$(proc_kib VmRSS)

# First-run setup gives us a session cookie and a workspace.
curl -fsS -D "$WORK/setup.h" -o "$WORK/setup.json" -X POST "$BASE/v1/auth/setup" \
  -H "Origin: $ORIGIN" -H 'Content-Type: application/json' \
  -d "{\"setup_token\":\"$SETUP_TOKEN\",\"email\":\"$EMAIL\",\"name\":\"Load Test\",\"password\":\"$PASSWORD\",\"workspace_name\":\"Load\"}"
SID=$(grep -i '^set-cookie: sid=' "$WORK/setup.h" | sed -E 's/^[Ss]et-[Cc]ookie: sid=([^;]+).*/\1/' | tr -d '\r')
WS=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["workspace"]["id"])' "$WORK/setup.json")
for i in $(seq 1 20); do
  curl -fsS -o /dev/null -X POST "$BASE/v1/workspaces/$WS/projects" \
    -H "Origin: $ORIGIN" -H 'Content-Type: application/json' -H "Cookie: sid=$SID" \
    -d "{\"name\":\"Service $i\"}"
done
curl -fsS -o /dev/null -H "Cookie: sid=$SID" "$BASE/v1/workspaces/$WS/projects"

sleep 2
IDLE_DOCKER=$(mem_stats)
IDLE_RSS_KIB=$(proc_kib VmRSS)

# Sample docker stats while the load runs.
( while true; do mem_stats >> "$WORK/samples"; sleep 0.5; done ) &
SAMPLER=$!

run() {
  local label=$1 url=$2; shift 2
  "$OHA" --no-tui --output-format json -n "$REQUESTS" -c "$CONCURRENCY" "$@" "$url" > "$WORK/$label.json"
}
run healthz "$BASE/healthz"
run projects "$BASE/v1/workspaces/$WS/projects" -H "Cookie: sid=$SID"

kill "$SAMPLER" 2>/dev/null || true
SAMPLER=
PEAK_RSS_KIB=$(proc_kib VmHWM)
AFTER_DOCKER=$(mem_stats)
IMAGE_BYTES=$(docker image inspect -f '{{.Size}}' "$IMAGE")

python3 - "$WORK" "$REQUESTS" "$CONCURRENCY" "$IDLE_DOCKER" "$IDLE_RSS_KIB" "$PEAK_RSS_KIB" "$AFTER_DOCKER" "$IMAGE_BYTES" "$FRESH_DOCKER" "$FRESH_RSS_KIB" <<'PY'
import json, re, sys
work, requests, conc, idle_docker, idle_rss, peak_rss, after_docker, image, fresh_docker, fresh_rss = sys.argv[1:]

def to_mib(v):
    m = re.match(r"([\d.]+)([KMG]i?B)", v)
    if not m:
        return 0.0
    n, unit = float(m.group(1)), m.group(2)
    return n * {"KiB": 1/1024, "KB": 1/1024, "MiB": 1, "MB": 1, "GiB": 1024, "GB": 1024}[unit]

samples = [to_mib(l.strip()) for l in open(f"{work}/samples") if l.strip()]
ok = True
print(f"image size: {int(image)/1e6:.1f} MB")
print(f"idle, fresh start: docker stats {fresh_docker}, process RSS {int(fresh_rss)/1024:.1f} MiB")
print(f"idle, after setup + seeding (one Argon2id hash): docker stats {idle_docker}, process RSS {int(idle_rss)/1024:.1f} MiB")
print(f"during load: docker stats peak {max(samples, default=0):.1f} MiB ({len(samples)} samples); after load {after_docker}")
print(f"process high-water mark (VmHWM, whole run incl. setup): {int(peak_rss)/1024:.1f} MiB")
print()
print(f"| endpoint | requests | concurrency | rps | p50 ms | p95 ms | p99 ms | non-2xx |")
print(f"|---|---|---|---|---|---|---|---|")
for label, path in (("healthz", "GET /healthz"), ("projects", "GET /v1/workspaces/{id}/projects (cookie)")):
    r = json.load(open(f"{work}/{label}.json"))
    codes = {int(k): v for k, v in r.get("statusCodeDistribution", {}).items()}
    total = sum(codes.values())
    bad = sum(v for k, v in codes.items() if not 200 <= k < 300)
    errors = sum(r.get("errorDistribution", {}).values())
    pct = r["latencyPercentiles"]
    print(f"| {path} | {total} | {conc} | {r['summary']['requestsPerSec']:.0f} | "
          f"{pct['p50']*1000:.2f} | {pct['p95']*1000:.2f} | {pct['p99']*1000:.2f} | {bad + errors} |")
    if bad or errors or total < int(requests):
        ok = False
        print(f"  FAIL {label}: codes={codes} errors={r.get('errorDistribution')}")
sys.exit(0 if ok else 1)
PY
