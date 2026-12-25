#!/usr/bin/env bash
# Where the time of two measurements goes, oxa-data beside PostgREST on one Postgres:
#
# 1. Inserts of 100 rows at 60 connections: as fast as each server can (closed loop), and at one fixed
#    rate for both (four fifths of what PostgREST managed, and all of it), under three settings of Postgres: as it comes, without a
#    checkpoint during a run, and without waiting for the WAL's flush. What the backends wait for is
#    sampled every 100 ms.
# 2. The call that answers 100 rows: planning and execution time of both statements over 2,000
#    requests one after another, and their plans (auto_explain, ANALYZE and BUFFERS).
#
# cause.sh <oxa-data url> <postgrest url>   env: PG_CONTAINER (its log), OHA (the load generator)
set -euo pipefail
OXA=$1 PGRST=$2
ROUNDS=${ROUNDS:-3} SECS=${SECS:-25}
PG=(psql -X -q -tA -h 127.0.0.1 -U postgres -d postgres -v ON_ERROR_STOP=1)
WORK=$(mktemp -d)
{ printf '['; for i in $(seq 1 100); do printf '{"body":"row %d","n":%d},' "$i" "$i"; done | sed 's/,$//'; printf ']'; } > "$WORK/hundred"

load() { # server connections seconds [rate]
  local base=$PGRST h=()
  if [ "$1" = oxa-data ]; then base=$OXA; h=(--host bench.local -H "apikey: bench"); fi
  local rate=(); [ -z "${4:-}" ] || rate=(-q "$4" --latency-correction)
  "$OHA" --no-tui --output-format json -c "$2" -z "${3}s" "${rate[@]}" -m POST -H 'Content-Type: application/json' "${h[@]}" -D "$WORK/hundred" "$base/notes"
}
counters() {
  "${PG[@]}" -F' ' -c "SELECT wal_bytes, wal_fpi, wal_buffers_full, (SELECT num_timed + num_requested FROM pg_stat_checkpointer),
    (SELECT buffers_written FROM pg_stat_checkpointer),
    (SELECT coalesce(sum(fsyncs), 0) FROM pg_stat_io WHERE object = 'wal'),
    (SELECT coalesce(sum(extends), 0) FROM pg_stat_io WHERE object = 'relation') FROM pg_stat_wal"
}
one() { # setting server mode rate
  "${PG[@]}" -c "TRUNCATE bench.notes" -c "CHECKPOINT" > /dev/null
  load "$2" 60 2 > /dev/null   # connections open, statements prepared
  local before after
  echo "at $(date -u +%H:%M:%S)"
  before=$(counters)
  "${PG[@]}" -F' ' > "$WORK/waits" 2> "$WORK/waits.err" <<'SQL' &
SELECT coalesce(wait_event_type || ':' || wait_event, 'on the CPU'), count(*) FROM pg_stat_activity WHERE state <> 'idle' AND backend_type = 'client backend' AND pid <> pg_backend_pid() GROUP BY 1 \watch 0.1
SQL
  local sampler=$!
  load "$2" 60 "$SECS" "${4:-}" > "$WORK/load.json"
  kill "$sampler" 2> /dev/null || true; wait "$sampler" 2> /dev/null || true
  [ -s "$WORK/waits" ] || { echo "nothing was sampled:"; cat "$WORK/waits.err"; }
  sleep 1
  after=$(counters)
  jq -r --arg s "$1" --arg v "$2" --arg m "$3" --arg r "${4:-}" '"insert100 \($s) \($v) \($m)\(if $r == "" then "" else "@" + $r end) rate=\(.summary.requestsPerSec * 10 | round / 10) p50=\(.latencyPercentiles.p50 * 1e3 | . * 10 | round / 10) p95=\(.latencyPercentiles.p95 * 1e4 | round / 10) p99=\(.latencyPercentiles.p99 * 1e4 | round / 10) max=\(.summary.slowest * 1e4 | round / 10) codes=\(.statusCodeDistribution | tostring) errors=\(.errorDistribution | tostring)"' "$WORK/load.json"
  awk -v b="$before" -v a="$after" 'BEGIN { split(b, x, " "); split(a, y, " ");
    printf "  wal=%.0fMiB fpi=%d wal_buffers_full=%d checkpoints=%d checkpoint_buffers=%d wal_fsyncs=%d extends=%d\n",
      (y[1] - x[1]) / 1048576, y[2] - x[2], y[3] - x[3], y[4] - x[4], y[5] - x[5], y[6] - x[6], y[7] - x[7] }'
  awk 'NF >= 2 { n = $NF; $NF = ""; sum[$0] += n; all += n } END { for (w in sum) printf "%.1f%% %s\n", 100 * sum[w] / all, w }' "$WORK/waits" |
    sort -rn | head -8 | paste -sd';' | sed 's/^/  waits: /'
}
setting() { # name statements...
  local s; shift
  "${PG[@]}" -c "ALTER SYSTEM RESET ALL" > /dev/null
  "${PG[@]}" -c "ALTER SYSTEM SET shared_preload_libraries = 'pg_stat_statements'" -c "ALTER SYSTEM SET track_wal_io_timing = on" \
    -c "ALTER SYSTEM SET log_checkpoints = on" -c "ALTER SYSTEM SET autovacuum = off" > /dev/null
  for s in "$@"; do "${PG[@]}" -c "ALTER SYSTEM SET $s" > /dev/null; done
  "${PG[@]}" -c "SELECT pg_reload_conf()" > /dev/null
}

setting default
all=$(load postgrest 60 "$SECS" | jq '.summary.requestsPerSec | floor')
rate=$((all * 4 / 5))
echo "PostgREST manages $all a second; the fixed rates are $rate and $all"
for name in default no_checkpoint no_flush; do
  case $name in
    default) setting x ;;
    no_checkpoint) setting x "max_wal_size = '32GB'" "checkpoint_timeout = '1h'" ;;
    no_flush) setting x "max_wal_size = '32GB'" "checkpoint_timeout = '1h'" "synchronous_commit = off" ;;
  esac
  for round in $(seq 1 "$ROUNDS"); do
    order=(oxa-data postgrest); [ $((round % 2)) = 1 ] || order=(postgrest oxa-data)
    for v in "${order[@]}"; do one "$name" "$v" closed; done
    for v in "${order[@]}"; do one "$name" "$v" fixed "$rate"; done
    for v in "${order[@]}"; do one "$name" "$v" fixed "$all"; done
  done
done
echo "== the checkpoints that Postgres logged"
docker logs "$PG_CONTAINER" 2>&1 | grep -E 'checkpoint (starting|complete)' | grep -v 'immediate force wait' | cut -c1-330 | tail -40

echo "== the call that answers 100 rows"
setting default
"${PG[@]}" -c "ALTER SYSTEM SET pg_stat_statements.track_planning = on" -c "SELECT pg_reload_conf()" > /dev/null
call() { # server times
  local url=$PGRST h=()
  if [ "$1" = oxa-data ]; then url=$OXA; h=(--host bench.local -H "apikey: bench"); fi
  "$OHA" --no-tui --output-format json -c 1 -n "$2" "${h[@]}" "$url/rpc/items_between?lo=4001&hi=4100" | jq -c '{p50_us: (.latencyPercentiles.p50 * 1e6 | round), codes: .statusCodeDistribution}'
}
for round in 1 2 3; do
  for v in oxa-data postgrest; do
    call "$v" 200 > /dev/null
    "${PG[@]}" -c "SELECT pg_stat_statements_reset()" > /dev/null
    echo "rpc_rows $round $v $(call "$v" 2000)"
    "${PG[@]}" -F' | ' -c "SELECT calls, plans, round(mean_plan_time::numeric * 1000, 1) || ' us plan', round(mean_exec_time::numeric * 1000, 1) || ' us run',
        shared_blks_hit / calls || ' blocks', left(regexp_replace(query, '\s+', ' ', 'g'), 90)
      FROM pg_stat_statements s JOIN pg_roles r ON r.oid = s.userid WHERE r.rolname IN ('authenticator', 'anon') AND calls >= 1000 ORDER BY total_exec_time DESC" | sed 's/^/  /'
  done
done
"${PG[@]}" -F' | ' -c "SELECT query FROM pg_stat_statements s JOIN pg_roles r ON r.oid = s.userid WHERE r.rolname IN ('authenticator', 'anon') AND query LIKE '%items_between%'"
# New sessions load auto_explain: both servers' connections are ended first.
"${PG[@]}" -c "ALTER SYSTEM SET session_preload_libraries = 'auto_explain'" -c "ALTER SYSTEM SET auto_explain.log_min_duration = 0" \
  -c "ALTER SYSTEM SET auto_explain.log_analyze = on" -c "ALTER SYSTEM SET auto_explain.log_buffers = on" -c "ALTER SYSTEM SET auto_explain.log_verbose = on" \
  -c "ALTER SYSTEM SET auto_explain.log_nested_statements = on" -c "SELECT pg_reload_conf()" > /dev/null
"${PG[@]}" -c "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE usename = 'authenticator'" > /dev/null
sleep 3
for v in oxa-data postgrest; do
  call "$v" 20 > /dev/null || true
  sleep 1
  from=$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)
  call "$v" 1
  sleep 1
  echo "== plans of $v"
  docker logs --since "$from" "$PG_CONTAINER" 2>&1 | cut -c1-1500 | awk 'NR <= 120'
done
"${PG[@]}" -c "ALTER SYSTEM RESET ALL" -c "SELECT pg_reload_conf()" > /dev/null
rm -rf "$WORK"
