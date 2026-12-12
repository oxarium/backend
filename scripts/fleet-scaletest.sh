#!/usr/bin/env bash
# Fleet scale test: SIM_NODES (default 500) simulated node agents (real TLS 1.3
# with client certificates, examples/fleet_sim.rs) join a release container,
# hold desired-state long-polls and report every 10 s for SIM_STEADY_SECS
# (default 120), while an operator cordons/uncordons nodes; then one workload
# fans out a replica to every node.
#
# The container runs from the compose image with the same hardening and limits
# as compose.yaml (2 CPUs, 256 MiB) on 127.0.0.1:8484 (API) / 127.0.0.1:8494
# (agents) against a throwaway database (oxarium_owner migrates, oxarium_app serves),
# so the dev instance is untouched. Reports server RSS and CPU, report /
# desired / wake / fan-out latency, and fails on any error.
# SCALE_KEEP_DIR=<dir> keeps the server log, samples and results;
# SCALE_DOCKER_ARGS adds `docker run` arguments (e.g. "-e MIMALLOC_PURGE_DELAY=0").
#
# Postgres stall (STALL_SECS > 0): STALL_AFTER_SECS into the steady phase,
# every transaction that writes `nodes` (reports, joins, generation bumps)
# sleeps STALL_COMMIT_MS at its COMMIT (a deferred constraint trigger, once per
# transaction) for STALL_SECS. Commits then hold pool connections until the
# pool runs dry and every request waits: the server must shed load (`503
# overloaded`, counted as `shed`) rather than let memory grow with the backlog.
# Reports the RSS maximum from the stall's start until 15 s after its end; a
# stall run passes when that stays within 50 MiB without restarts (errors and
# missed wake-ups are expected while requests are starved, and only reported).
set -euo pipefail
cd "$(dirname "$0")/.."

NODES=${SIM_NODES:-500}
STEADY=${SIM_STEADY_SECS:-120}
STALL_SECS=${STALL_SECS:-0}
STALL_AFTER_SECS=${STALL_AFTER_SECS:-20}
STALL_COMMIT_MS=${STALL_COMMIT_MS:-2000}
API_PORT=${SCALE_API_PORT:-8484}
AGENT_PORT=${SCALE_AGENT_PORT:-8494}
IMAGE=${IMAGE:-oxarium-backend:dev}
NAME=oxarium-fleetscale
DB=oxarium_fleetscale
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
  [[ -n "${STALLER:-}" ]] && kill "$STALLER" 2>/dev/null || true
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  psql_admin -c "DROP DATABASE IF EXISTS $DB WITH (FORCE)" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

echo "building the simulator (release)..."
cargo build --release --example fleet_sim --quiet
SIM=target/release/examples/fleet_sim

docker compose up -d --wait postgres >/dev/null
# Roles exist once the dev stack ran; (re)create them only when missing.
[[ "$(psql_admin -c "SELECT count(*) FROM pg_roles WHERE rolname IN ('oxarium_owner', 'oxarium_app')")" == 2 ]] \
  || docker compose run --rm db-roles >/dev/null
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
  -e LOG_FORMAT=json \
  -e ACCESS_LOG="${ACCESS_LOG:-true}" \
  ${SCALE_DOCKER_ARGS:-} \
  "$IMAGE" >/dev/null

BASE="http://127.0.0.1:${API_PORT}"
for _ in $(seq 1 60); do
  curl -fsS "$BASE/healthz" >/dev/null 2>&1 && break
  sleep 0.5
done
curl -fsS "$BASE/healthz" >/dev/null
PID=$(docker inspect -f '{{.State.Pid}}' "$NAME")
proc_kib() { awk -v k="$1:" '$1==k {print $2}' "/proc/$PID/status"; }
cpu_ticks() { awk '{print $14 + $15}' "/proc/$PID/stat"; }
TICKS=$(getconf CLK_TCK)

# Operator session (first-run setup makes the account an operator).
curl -fsS -D "$WORK/setup.h" -o /dev/null -X POST "$BASE/v1/auth/setup" \
  -H "Origin: $ORIGIN" -H 'Content-Type: application/json' \
  -d "{\"setup_token\":\"$SETUP_TOKEN\",\"email\":\"$EMAIL\",\"name\":\"Scale Test\",\"password\":\"$PASSWORD\",\"workspace_name\":\"Scale\"}"
SID=$(grep -i '^set-cookie: sid=' "$WORK/setup.h" | sed -E 's/^[Ss]et-[Cc]ookie: sid=([^;]+).*/\1/' | tr -d '\r')
sleep 2
IDLE_RSS_KIB=$(proc_kib VmRSS)

( while true; do echo "$(date +%s.%N) $(proc_kib VmRSS) $(cpu_ticks)" >> "$WORK/samples"; sleep 1; done ) &
SAMPLER=$!

if (( STALL_SECS > 0 )); then
  (
    # Starts STALL_AFTER_SECS after the nodes' loops do (the simulator logs
    # "nodes joined" when they start).
    until grep -q 'nodes joined' "$WORK/sim.log" 2>/dev/null; do sleep 0.5; done
    sleep "$STALL_AFTER_SECS"
    psql_admin -d "$DB" >/dev/null <<SQL
CREATE FUNCTION public.scale_stall() RETURNS trigger LANGUAGE plpgsql AS \$\$
BEGIN
  IF current_setting('scale.stalled', true) IS DISTINCT FROM 'on' THEN
    PERFORM set_config('scale.stalled', 'on', true);
    PERFORM pg_sleep($STALL_COMMIT_MS / 1000.0);
  END IF;
  RETURN NULL;
END \$\$;
CREATE CONSTRAINT TRIGGER scale_stall AFTER INSERT OR UPDATE ON nodes
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.scale_stall();
SQL
    date +%s.%N > "$WORK/stall_from"
    sleep "$STALL_SECS"
    # Ends it without DROP TRIGGER (that waits for every open write on nodes).
    psql_admin -d "$DB" >/dev/null <<'SQL'
CREATE OR REPLACE FUNCTION public.scale_stall() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RETURN NULL;
END $$;
SQL
    date +%s.%N > "$WORK/stall_to"
  ) &
  STALLER=$!
fi

SIM_API_ADDR="127.0.0.1:${API_PORT}" SIM_AGENT_ADDR="127.0.0.1:${AGENT_PORT}" SIM_COOKIE="$SID" \
  SIM_ORIGIN="$ORIGIN" SIM_NODES="$NODES" SIM_STEADY_SECS="$STEADY" \
  "$SIM" > "$WORK/result.json" 2> "$WORK/sim.log" && SIM_OK=1 || SIM_OK=0
cat "$WORK/sim.log" >&2
if [[ -n "${STALLER:-}" ]]; then
  wait "$STALLER" || true
  STALLER=
fi

kill "$SAMPLER" 2>/dev/null || true
SAMPLER=
PEAK_RSS_KIB=$(proc_kib VmHWM)
END_RSS_KIB=$(proc_kib VmRSS)
RESTARTS=$(docker inspect -f '{{.RestartCount}} {{.State.OOMKilled}}' "$NAME")
docker logs "$NAME" > "$WORK/server.log" 2>&1 || true
LOG_ERRORS=$(grep -c '"level":"ERROR"' "$WORK/server.log" || true)
SHED_LOG=$(grep -c '"overloaded: requests shed' "$WORK/server.log" || true)
if [[ -n "${SCALE_KEEP_DIR:-}" ]]; then
  mkdir -p "$SCALE_KEEP_DIR" && cp "$WORK/server.log" "$WORK/result.json" "$WORK/samples" "$WORK/sim.log" "$SCALE_KEEP_DIR/"
fi

python3 - "$WORK" "$IDLE_RSS_KIB" "$PEAK_RSS_KIB" "$END_RSS_KIB" "$TICKS" "$RESTARTS" "$LOG_ERRORS" "$SIM_OK" "$SHED_LOG" <<'PY'
import json, os, sys
work, idle, peak, end, ticks, restarts, log_errors, sim_ok, shed_log = sys.argv[1:]
ticks = int(ticks)
r = json.loads(open(f"{work}/result.json").read().strip().splitlines()[-1])
samples = [l.split() for l in open(f"{work}/samples") if len(l.split()) == 3]
t = [float(s[0]) for s in samples]; rss = [int(s[1]) for s in samples]; cpu = [int(s[2]) for s in samples]
# Steady state: from 15 s after every node joined (first polls and reports
# done) until the fan-out workloads are created; "with fan-out" adds the rest.
start = next((i for i, v in enumerate(t) if v >= r["loops_from_unix"] + 15), 0)
fan = next((i for i, v in enumerate(t) if v >= r["fanout_from_unix"]), len(t))
window = range(start, len(t))
steady_rss = sorted(rss[i] for i in range(start, max(fan, start + 1)) if i < len(t))
fan_rss = sorted(rss[i] for i in range(fan, len(t))) or [0]
cpu_pct = [(cpu[i] - cpu[i - 1]) / ticks / (t[i] - t[i - 1]) * 100 for i in window if i > 0 and t[i] > t[i - 1]]
avg_cpu = (cpu[-1] - cpu[start]) / ticks / max(t[-1] - t[start], 1e-9) * 100

def ms(d): return f"p50 {d['p50_ms']} ms, p99 {d['p99_ms']} ms, max {d['max_ms']} ms (n={d['count']})"
print(f"nodes: {r['nodes']} joined in {r['join_seconds']} s (join {ms(r['join'])})")
print(f"server RSS: idle {int(idle)/1024:.1f} MiB; steady median {steady_rss[len(steady_rss)//2]/1024:.1f} MiB, "
      f"steady max {steady_rss[-1]/1024:.1f} MiB; with fan-out max {fan_rss[-1]/1024:.1f} MiB; end {int(end)/1024:.1f} MiB; "
      f"high-water mark (incl. joins) {int(peak)/1024:.1f} MiB")
print(f"server CPU (steady state, % of one core): avg {avg_cpu:.1f}%, max 1 s sample {max(cpu_pct, default=0):.1f}%")
print(f"report:          {ms(r['report'])}")
print(f"desired (first): {ms(r['desired_initial'])}")
print(f"wake (operator request sent -> node has the change): {ms(r['wake'])}; missed {r['wake_missed']}")
print(f"  of which the operator call itself (cordon/uncordon): {ms(r['operator_call'])}")
print(f"fan-out (workload with one replica per node -> node has it): {ms(r['fanout'])}")
stall_max = None
if os.path.exists(f"{work}/stall_to"):
    s0 = float(open(f"{work}/stall_from").read()); s1 = float(open(f"{work}/stall_to").read())
    during = sorted(rss[i] for i in range(len(t)) if s0 <= t[i] <= s1 + 15) or [0]
    before = sorted(rss[i] for i in range(len(t)) if s0 - 15 <= t[i] < s0) or [0]
    print(f"stall: {s1 - s0:.0f} s; RSS before median {before[len(before)//2]/1024:.1f} MiB, "
          f"during (+15 s) median {during[len(during)//2]/1024:.1f} MiB, max {during[-1]/1024:.1f} MiB; "
          f"shed (503 overloaded) seen by the simulator: {r.get('shed', 0)} (server summary lines: {shed_log})")
    stall_max = during[-1]
print(f"long-poll 204s: {r['poll_timeouts_204']}; errors: {r['errors']}; server ERROR log lines: {log_errors}; restarts/oom: {restarts}")
for e in r["error_samples"]:
    print(f"  error: {e}")
no_restart = restarts.split()[0] == "0" and restarts.split()[1] == "false"
if stall_max is not None:
    ok = no_restart and stall_max <= 50 * 1024
else:
    ok = sim_ok == "1" and r["errors"] == 0 and r["wake_missed"] == 0 and no_restart
sys.exit(0 if ok else 1)
PY
