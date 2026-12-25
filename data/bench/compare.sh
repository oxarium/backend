#!/usr/bin/env bash
# oxa-data beside PostgREST on one Postgres: the same reads, writes and calls at 10, 60 and 600
# connections, the servers in turns, ROUNDS rounds. Per run: answers per second, p50/p95/p99 latency,
# errors, and CPU per answer of the server and of Postgres (from /proc, user + system).
#
# compare.sh <oxa-data url> <postgrest url> <oxa-data pid> <postgrest pid>
# FIRST, SECOND: the servers' names in the output; every one but "postgrest" is called as oxa-data is
# (two builds of it beside each other: `data-versions.yml`).
# SETS: "reads", "writes" or both. PGURI: the database, to count what a delete run deleted.
# ONLY: these writes and nothing else; CONNS: the numbers of connections. SETTING: a name for the runs
# (each prints "window <setting> <server> <query> <connections> <from> <to>", for pauses.py). EMPTY=1:
# bench.notes is emptied before each run. RATE: requests per second, the same for both servers, from
# oha (env OHA) in place of wrk, which has no fixed rate.
set -euo pipefail
OXA=$1 PGRST=$2 OXA_PID=$3 PGRST_PID=$4
FIRST=${FIRST:-oxa-data} SECOND=${SECOND:-postgrest}
ROUNDS=${ROUNDS:-3}
SETS=${SETS:-reads writes}
PGURI=${PGURI:-postgres://postgres@127.0.0.1:5432/postgres}
HERE=$(cd "$(dirname "$0")" && pwd)
SECONDS_PER_RUN=${SECONDS_PER_RUN:-10}
TICK=$(getconf CLK_TCK)

declare -A QUERIES=(
  [one]="items?id=eq.4242"
  [page]="items?select=id,name,n&order=id&limit=100"
  [embed]="authors?select=id,name,books(id,title)&id=lte.10&order=id"
  [rpc_rows]="rpc/items_between?lo=4001&hi=4100"
)
# name -> "path kind" (write.lua)
declare -A WRITES=(
  [insert_one]="notes insert1"
  [insert_100]="notes insert100"
  [upsert]="kv upsert"
  [patch_key]="kv patch"
  [delete_key]="doomed delete"
  [rpc_value]="rpc/add rpc"
)
# bench.doomed holds 8 000 000 keys; each delete run (warm-up and measurement) takes its own range.
DELETE_RANGE=$((8000000 / (ROUNDS * 12)))
NEXT_KEY=0

cpu_of() { awk '{print $14 + $15}' "/proc/$1/stat"; }
# "pid ticks" of every postgres process. A run's Postgres CPU is the sum of the deltas of the
# processes alive at both ends: one that ends during a run (the other server closing an idle
# connection) would otherwise take its whole past CPU out of the sum.
pg_cpu() {
  for p in $(pgrep -x postgres || true); do
    awk -v p="$p" '{print p, $14 + $15}' "/proc/$p/stat" 2>/dev/null || true
  done
}
pg_delta() { # before after
  awk 'NR == FNR { a[$1] = $2; next } ($1 in a) { d += $2 - a[$1] } END { print d + 0 }' <(echo "$1") <(echo "$2")
}

# A delete run's keys: the next range, from FIRST_KEY on (not in a subshell: it moves NEXT_KEY).
take_keys() { FIRST_KEY=$NEXT_KEY; NEXT_KEY=$((NEXT_KEY + DELETE_RANGE)); }
deleted_in() { # first key
  local left
  left=$(psql -tA "$PGURI" -c "SELECT count(*) FROM bench.doomed WHERE id > $1 AND id <= $1 + $DELETE_RANGE")
  echo $((DELETE_RANGE - left))
}

# The server's connections to Postgres: "pid" lines (oxa-data names itself; PostgREST's start with
# "PostgREST").
backends() { # server
  local like=oxa-data; [ "$1" = postgrest ] && like='PostgREST%'
  psql -tA "$PGURI" -c "SELECT pid FROM pg_stat_activity WHERE application_name LIKE '$like' ORDER BY pid" || true
}

# Inserts of 100 rows at RATE a second, in the lines of wrk that run() reads.
at_rate() { # server connections url
  local h=() body; if [ "$1" != postgrest ]; then h=(--host bench.local -H "apikey: bench"); fi
  body=$(mktemp)
  { printf '['; for i in $(seq 1 100); do printf '{"body":"row %d","n":%d},' "$i" "$i"; done | sed 's/,$//'; printf ']'; } > "$body"
  "$OHA" --no-tui --output-format json -c "$2" -z "${SECONDS_PER_RUN}s" -q "$RATE" --latency-correction -m POST \
    -H 'Content-Type: application/json' "${h[@]}" -D "$body" "$3" |
    jq -r '"\([.statusCodeDistribution[]] | add) requests in", "Requests/sec: \(.summary.requestsPerSec)",
      (.latencyPercentiles | "50% \(.p50 * 1000)ms", "p95 \(.p95 * 1000)ms", "99% \(.p99 * 1000)ms"),
      "Non-2xx x x x \([.statusCodeDistribution | to_entries[] | select(.key | startswith("2") | not) | .value] | add // 0)"'
  rm -f "$body"
}

run() { # server url pid query-name query connections [write kind]
  local name=$1 base=$2 pid=$3 q_name=$4 q=$5 c=$6 kind=${7:-} extra=() first=0
  if [ "$name" != postgrest ]; then extra=(-H "Host: bench.local" -H "apikey: bench"); fi
  if [ -n "$kind" ]; then extra+=(-s "$HERE/write.lua"); else extra+=(-s "$HERE/latency.lua"); fi
  # Warm: the schema cache, the prepared statements, the pool.
  if [ "$kind" = delete ]; then take_keys; first=$FIRST_KEY; fi
  if [ -n "${EMPTY:-}" ]; then psql -q "$PGURI" -c "TRUNCATE bench.notes" -c "CHECKPOINT"; fi
  KIND=$kind BASE=$first THREADS=4 wrk -t4 -c"$c" -d2s "${extra[@]}" "$base/$q" > /dev/null
  local cpu0 pg0 cpu1 pg1 out
  if [ "$kind" = delete ]; then take_keys; first=$FIRST_KEY; fi
  local b0 b1; b0=$(backends "$name")
  cpu0=$(cpu_of "$pid"); pg0=$(pg_cpu)
  local t0 t1; t0=$(date +%s.%3N)
  if [ -n "${RATE:-}" ]; then
    out=$(at_rate "$name" "$c" "$base/$q")
  else
    out=$(KIND=$kind BASE=$first THREADS=4 wrk -t4 -c"$c" -d"${SECONDS_PER_RUN}s" --latency "${extra[@]}" "$base/$q")
  fi
  t1=$(date +%s.%3N)
  cpu1=$(cpu_of "$pid"); pg1=$(pg_cpu)
  b1=$(backends "$name")
  local n rps p50 p99 bad
  n=$(echo "$out" | awk '/requests in/ {print $1}')
  rps=$(echo "$out" | awk '/Requests\/sec/ {print $2}')
  p50=$(echo "$out" | awk '$1 == "50%" {print $2}')
  local p95; p95=$(echo "$out" | awk '$1 == "p95" {print $2}')
  p99=$(echo "$out" | awk '$1 == "99%" {print $2}')
  bad=$(echo "$out" | awk '/Non-2xx/ {print $5}'); bad=${bad:-0}
  local errs; errs=$(echo "$out" | awk '/Socket errors/ {gsub(",", ""); print $4 + $6 + $8 + $10}'); errs=${errs:-0}
  # CPU per answer in microseconds.
  local us pgus
  us=$(awk -v d=$((cpu1 - cpu0)) -v t="$TICK" -v n="$n" 'BEGIN { printf "%.1f", n ? d / t * 1e6 / n : 0 }')
  pgus=$(awk -v d="$(pg_delta "$pg0" "$pg1")" -v t="$TICK" -v n="$n" 'BEGIN { printf "%.1f", n ? d / t * 1e6 / n : 0 }')
  if [ -n "${SETTING:-}" ]; then echo "window $SETTING $name $q_name $c $t0 $t1"; fi
  echo "bench $name $q_name $c $rps $p50 $p95 $p99 $bad $errs $us $pgus"
  # Connections opened during the run (their CPU is not in pg-cpu: only processes alive at both ends).
  echo "conns $name $q_name $c at_start=$(echo "$b0" | grep -c . || true) at_end=$(echo "$b1" | grep -c . || true) new=$(comm -13 <(echo "$b0") <(echo "$b1") | grep -c . || true)"
  if [ "$kind" = delete ]; then
    local gone; gone=$(deleted_in "$first")
    echo "deleted $name $c $gone rows of $n answers$([ "$gone" -ge "$DELETE_RANGE" ] && echo ' (range used up)')"
  fi
}

echo "# server query connections answers/s p50 p95 p99 non-2xx socket-errors cpu-us/answer pg-cpu-us/answer"
both() { # round name path connections [kind]
  if [ $(($1 % 2)) = 1 ]; then
    run "$FIRST" "$OXA" "$OXA_PID" "$2" "$3" "$4" "${5:-}"; run "$SECOND" "$PGRST" "$PGRST_PID" "$2" "$3" "$4" "${5:-}"
  else
    run "$SECOND" "$PGRST" "$PGRST_PID" "$2" "$3" "$4" "${5:-}"; run "$FIRST" "$OXA" "$OXA_PID" "$2" "$3" "$4" "${5:-}"
  fi
}
for round in $(seq 1 "$ROUNDS"); do
  if [[ " $SETS " == *" reads "* ]]; then
    for q_name in one page embed; do
      for c in 10 60 600; do both "$round" "$q_name" "${QUERIES[$q_name]}" "$c"; done
    done
  fi
  if [[ " $SETS " == *" writes "* ]]; then
    if [ -z "${ONLY:-}" ]; then
      for c in 10 60 600; do both "$round" rpc_rows "${QUERIES[rpc_rows]}" "$c"; done
    fi
    for w_name in ${ONLY:-insert_one insert_100 upsert patch_key delete_key rpc_value}; do
      read -r w_path w_kind <<< "${WRITES[$w_name]}"
      for c in ${CONNS:-10 60 600}; do both "$round" "$w_name" "$w_path" "$c" "$w_kind"; done
    done
  fi
done
echo "rss $FIRST $(awk '/VmHWM/ {print $2}' "/proc/$OXA_PID/status") KiB, $SECOND $(awk '/VmHWM/ {print $2}' "/proc/$PGRST_PID/status") KiB (peak)"
