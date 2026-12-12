#!/usr/bin/env bash
# Database scale test: SIM_DATABASES (default 5000) databases on SIM_DB_NODES
# (25) simulated db-free nodes, published to SIM_ROUTERS (3) simulated DB
# routers (examples/db_sim.rs: service certificates, routes long-poll, router
# reports every 10 s), then temporary logins timed until every router has
# them.
#
# Like scripts/fleet-scaletest.sh: a release container from the compose image
# with the same hardening and limits (2 CPUs, 256 MiB) on 127.0.0.1:8485 (API) /
# 127.0.0.1:8495 (agents) against a throwaway database, a fake S3 endpoint
# (backups are never pruned during the run), the dev instance untouched.
# Reports server RSS and CPU, create / ready / report / snapshot / fan-out
# numbers, and fails on any error. SCALE_KEEP_DIR=<dir> keeps the logs.
set -euo pipefail
cd "$(dirname "$0")/.."

DATABASES=${SIM_DATABASES:-5000}
DB_NODES=${SIM_DB_NODES:-25}
ROUTERS=${SIM_ROUTERS:-3}
API_PORT=${SCALE_API_PORT:-8485}
AGENT_PORT=${SCALE_AGENT_PORT:-8495}
IMAGE=${IMAGE:-oxarium-backend:dev}
NAME=oxarium-dbscale
DB=oxarium_dbscale
ORIGIN=http://localhost:5180
EMAIL=scale@example.com
PASSWORD=scale-test-password-123
SETUP_TOKEN=scale-setup-token
WORK=$(mktemp -d)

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

echo "building the simulator (release)..."
cargo build --release --example db_sim --quiet
SIM=target/release/examples/db_sim

docker compose up -d --wait postgres >/dev/null
docker compose run --rm db-roles >/dev/null
docker image inspect "$IMAGE" >/dev/null 2>&1 || docker compose build backend
docker rm -f "$NAME" >/dev/null 2>&1 || true
psql_admin -c "DROP DATABASE IF EXISTS $DB WITH (FORCE)" >/dev/null
psql_admin -c "CREATE DATABASE $DB OWNER oxarium_owner" >/dev/null
psql_admin -d "$DB" -c "REVOKE CREATE ON SCHEMA public FROM PUBLIC" >/dev/null

docker run -d --name "$NAME" --network "${COMPOSE_PROJECT_NAME:-oxarium}_default" \
  --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  --cpus 2 --memory 256m --pids-limit 256 \
  -p "127.0.0.1:${API_PORT}:8080" -p "127.0.0.1:${AGENT_PORT}:8443" \
  -e DATABASE_URL="postgres://oxarium_app:${APP_PASSWORD}@postgres:5432/${DB}" \
  -e MIGRATION_DATABASE_URL="postgres://oxarium_owner:${OWNER_PASSWORD}@postgres:5432/${DB}" \
  -e DB_MAX_CONNECTIONS=20 \
  -e ENCRYPTION_KEY="$ENCRYPTION_KEY" \
  -e SETUP_TOKEN="$SETUP_TOKEN" \
  -e COOKIE_SECURE=false \
  -e ALLOWED_ORIGINS="$ORIGIN" \
  -e REQUIRE_MFA=false \
  -e AGENT_PUBLIC_HOSTS=localhost,127.0.0.1 \
  -e AGENT_PUBLIC_URL="https://localhost:${AGENT_PORT}" \
  -e AGENT_JOIN_RATE_PER_MINUTE=100000 \
  -e POSTGRES_IMAGE=registry.example/oxarium-postgres:18.1-1 \
  -e ROUTER_IMAGE=registry.example/oxarium-router:0.3.0 \
  -e ROUTER_REPLICAS="$ROUTERS" \
  -e BACKUP_S3_ENDPOINT=http://s3.invalid:8333 \
  -e BACKUP_S3_BUCKET=oxarium-backups \
  -e BACKUP_S3_ACCESS_KEY_ID=scale \
  -e BACKUP_S3_SECRET_ACCESS_KEY=scale-secret-key \
  -e LOG_FORMAT=json \
  -e ACCESS_LOG="${ACCESS_LOG:-true}" \
  ${SCALE_DOCKER_ARGS:-} \
  "$IMAGE" >/dev/null

BASE="http://127.0.0.1:${API_PORT}"
# Startup migrates a fresh database and creates the fleet CA: allow 2 min on a busy host.
for _ in $(seq 1 240); do
  curl -fsS "$BASE/healthz" >/dev/null 2>&1 && break
  sleep 0.5
done
curl -fsS "$BASE/healthz" >/dev/null
PID=$(docker inspect -f '{{.State.Pid}}' "$NAME")
proc_kib() { awk -v k="$1:" '$1==k {print $2}' "/proc/$PID/status"; }
cpu_ticks() { awk '{print $14 + $15}' "/proc/$PID/stat"; }
TICKS=$(getconf CLK_TCK)

curl -fsS -D "$WORK/setup.h" -o /dev/null -X POST "$BASE/v1/auth/setup" \
  -H "Origin: $ORIGIN" -H 'Content-Type: application/json' \
  -d "{\"setup_token\":\"$SETUP_TOKEN\",\"email\":\"$EMAIL\",\"name\":\"Scale Test\",\"password\":\"$PASSWORD\",\"workspace_name\":\"Scale\"}"
SID=$(grep -i '^set-cookie: sid=' "$WORK/setup.h" | sed -E 's/^[Ss]et-[Cc]ookie: sid=([^;]+).*/\1/' | tr -d '\r')
sleep 2
IDLE_RSS_KIB=$(proc_kib VmRSS)

( while true; do echo "$(date +%s.%N) $(proc_kib VmRSS) $(cpu_ticks)" >> "$WORK/samples"; sleep 1; done ) &
SAMPLER=$!

SIM_API_ADDR="127.0.0.1:${API_PORT}" SIM_AGENT_ADDR="127.0.0.1:${AGENT_PORT}" SIM_COOKIE="$SID" \
  SIM_ORIGIN="$ORIGIN" SIM_DATABASES="$DATABASES" SIM_DB_NODES="$DB_NODES" SIM_ROUTERS="$ROUTERS" \
  "$SIM" > "$WORK/result.json" 2> "$WORK/sim.log" && SIM_OK=1 || SIM_OK=0
cat "$WORK/sim.log" >&2

kill "$SAMPLER" 2>/dev/null || true
SAMPLER=
PEAK_RSS_KIB=$(proc_kib VmHWM)
END_RSS_KIB=$(proc_kib VmRSS)
RESTARTS=$(docker inspect -f '{{.RestartCount}} {{.State.OOMKilled}}' "$NAME")
docker logs "$NAME" > "$WORK/server.log" 2>&1 || true
LOG_ERRORS=$(grep -c '"level":"ERROR"' "$WORK/server.log" || true)
if [[ -n "${SCALE_KEEP_DIR:-}" ]]; then
  mkdir -p "$SCALE_KEEP_DIR" && cp "$WORK/server.log" "$WORK/result.json" "$WORK/samples" "$WORK/sim.log" "$SCALE_KEEP_DIR/"
fi

python3 - "$WORK" "$IDLE_RSS_KIB" "$PEAK_RSS_KIB" "$END_RSS_KIB" "$TICKS" "$RESTARTS" "$LOG_ERRORS" "$SIM_OK" <<'PY'
import json, sys
work, idle, peak, end, ticks, restarts, log_errors, sim_ok = sys.argv[1:]
ticks = int(ticks)
r = json.loads(open(f"{work}/result.json").read().strip().splitlines()[-1])
samples = [l.split() for l in open(f"{work}/samples") if len(l.split()) == 3]
t = [float(s[0]) for s in samples]; rss = [int(s[1]) for s in samples]; cpu = [int(s[2]) for s in samples]
def idx(ts): return next((i for i, v in enumerate(t) if v >= ts), len(t))
create, steady, fan = idx(r["create_from_unix"]), idx(r["steady_from_unix"]), idx(r["fanout_from_unix"])
def mib(xs): return f"{max(xs)/1024:.1f}" if xs else "n/a"
steady_rss = sorted(rss[steady:fan]) or [0]
def avg_cpu(a, b):
    if b - 1 <= a: return 0.0
    return (cpu[b - 1] - cpu[a]) / ticks / max(t[b - 1] - t[a], 1e-9) * 100
def ms(d): return f"p50 {d['p50_ms']} ms, p99 {d['p99_ms']} ms, max {d['max_ms']} ms (n={d['count']})"
print(f"databases: {r['databases']} on {r['db_nodes']} nodes, {r['routers']} routers; created in {r['create_seconds']} s, "
      f"all ready on every router after {r['all_ready_seconds']} s")
print(f"server RSS: idle {int(idle)/1024:.1f} MiB; while creating max {mib(rss[create:steady])} MiB; "
      f"steady median {steady_rss[len(steady_rss)//2]/1024:.1f} MiB, max {steady_rss[-1]/1024:.1f} MiB; "
      f"fan-out max {mib(rss[fan:])} MiB; end {int(end)/1024:.1f} MiB; high-water mark {int(peak)/1024:.1f} MiB")
print(f"server CPU (% of one core): creating avg {avg_cpu(create, steady):.1f}%; steady avg {avg_cpu(steady, fan):.1f}%")
print(f"create database (API): {ms(r['create'])}")
print(f"node report ({r['db_nodes']} nodes, ~{r['databases']//max(r['db_nodes'],1)} postgres instances each): {ms(r['report'])}")
print(f"router report ({r['databases']} databases each): {ms(r['router_report'])}")
print(f"routes snapshot: {r['snapshot_bytes']/1e6:.2f} MB for {r['snapshot_databases']} databases; full fetch {ms(r['snapshot_full_fetch'])}")
print(f"fan-out (login created -> on every router): from request {ms(r['fanout_from_request'])}; from commit {ms(r['fanout_from_commit'])}")
print(f"errors: {r['errors']}; server ERROR log lines: {log_errors}; restarts/oom: {restarts}")
for e in r["error_samples"]:
    print(f"  error: {e}")
ok = sim_ok == "1" and r["errors"] == 0 and restarts.split()[0] == "0" and restarts.split()[1] == "false"
sys.exit(0 if ok else 1)
PY
