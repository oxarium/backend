#!/usr/bin/env bash
# Why inserts of 100 rows pause: the runs of compare.sh with pauses.py beside them. First as that bench
# has them (the table grows from run to run, autovacuum is on), then with one thing changed at a time,
# and at one rate for both servers.
#
# pauses.sh <oxa-data url> <postgrest url> <oxa-data pid> <postgrest pid>   env: PG_CONTAINER, OHA
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${OUT:-pauses}; mkdir -p "$OUT"
SERVERS=("$@")
PG=(psql -X -q -tA -h 127.0.0.1 -U postgres -d postgres -v ON_ERROR_STOP=1)

echo "$(nproc) CPUs,$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2); dirty_background_ratio $(cat /proc/sys/vm/dirty_background_ratio), dirty_ratio $(cat /proc/sys/vm/dirty_ratio)"
free -m | awk 'NR <= 2'
lsblk -o NAME,SIZE,ROTA,SCHED,MOUNTPOINT
df -h /var/lib/docker | tail -1

phase() { # setting "NAME=value …" (compare.sh) statements…
  local name=$1 env=$2 s; shift 2
  echo; echo "######## $name: $env; $*"
  "${PG[@]}" -c "ALTER SYSTEM RESET ALL"
  "${PG[@]}" -c "ALTER SYSTEM SET shared_preload_libraries = 'pg_stat_statements'" \
    -c "ALTER SYSTEM SET pg_stat_statements.track = 'none'" -c "ALTER SYSTEM SET log_autovacuum_min_duration = 0"
  for s in "$@"; do "${PG[@]}" -c "ALTER SYSTEM SET $s"; done
  "${PG[@]}" -c "SELECT pg_reload_conf()" > /dev/null
  "${PG[@]}" -c "TRUNCATE bench.notes" -c "CHECKPOINT"
  python3 "$HERE/pauses.py" sample "$OUT/$name.samples" & local sampler=$!
  sleep 1
  # shellcheck disable=SC2086 # NAME=value words
  env SETS=writes SETTING="$name" $env bash "$HERE/compare.sh" "${SERVERS[@]}" > "$OUT/$name.runs"
  kill "$sampler"; wait "$sampler" 2> /dev/null || true
  python3 "$HERE/pauses.py" report "$OUT/$name.samples" "$OUT/$name.runs"
}

export ONLY="insert_one insert_100"
phase as_published "ROUNDS=5"
phase no_autovacuum "ROUNDS=3" "autovacuum = off"
phase no_checkpoint "ROUNDS=3" "max_wal_size = '16GB'" "checkpoint_timeout = '1h'"
export ONLY=insert_100 CONNS=60
phase emptied "ROUNDS=5 EMPTY=1"
rate=$(awk '$1 == "bench" && $2 == "postgrest" && $3 == "insert_100" && $4 == 60 { print int($5) }' "$OUT/as_published.runs" | sort -n | awk '{ v[NR] = $1 } END { print v[int((NR + 1) / 2)] }')
phase one_rate "ROUNDS=6 RATE=$rate"

echo; echo "######## what Postgres logged"
docker logs "$PG_CONTAINER" 2>&1 | grep -E 'checkpoint complete|automatic (vacuum|analyze) of table|WAL usage|elapsed' | cut -c1-300 | tail -150
"${PG[@]}" -c "ALTER SYSTEM RESET ALL" -c "SELECT pg_reload_conf()" > /dev/null
