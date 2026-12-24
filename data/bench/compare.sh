#!/usr/bin/env bash
# oxa-data beside PostgREST on one Postgres: the same reads at 10, 60 and 600 connections, the
# servers in turns, ROUNDS rounds. Per run: answers per second, p50/p99 latency, errors, and CPU per
# answer of the server and of Postgres (from /proc, user + system).
#
# compare.sh <oxa-data url> <postgrest url> <oxa-data pid> <postgrest pid>
set -euo pipefail
OXA=$1 PGRST=$2 OXA_PID=$3 PGRST_PID=$4
ROUNDS=${ROUNDS:-3}
SECONDS_PER_RUN=${SECONDS_PER_RUN:-10}
TICK=$(getconf CLK_TCK)

declare -A QUERIES=(
  [one]="items?id=eq.4242"
  [page]="items?select=id,name,n&order=id&limit=100"
  [embed]="authors?select=id,name,books(id,title)&id=lte.10&order=id"
)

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

run() { # server url pid query-name query connections
  local name=$1 base=$2 pid=$3 q_name=$4 q=$5 c=$6 extra=()
  if [ "$name" = oxa-data ]; then extra=(-H "Host: bench.local" -H "apikey: bench"); fi
  # Warm: the schema cache, the prepared statements, the pool.
  wrk -t4 -c"$c" -d2s "${extra[@]}" "$base/$q" > /dev/null
  local cpu0 pg0 cpu1 pg1 out
  cpu0=$(cpu_of "$pid"); pg0=$(pg_cpu)
  out=$(wrk -t4 -c"$c" -d"${SECONDS_PER_RUN}s" --latency "${extra[@]}" "$base/$q")
  cpu1=$(cpu_of "$pid"); pg1=$(pg_cpu)
  local n rps p50 p99 bad
  n=$(echo "$out" | awk '/requests in/ {print $1}')
  rps=$(echo "$out" | awk '/Requests\/sec/ {print $2}')
  p50=$(echo "$out" | awk '$1 == "50%" {print $2}')
  p99=$(echo "$out" | awk '$1 == "99%" {print $2}')
  bad=$(echo "$out" | awk '/Non-2xx/ {print $5}'); bad=${bad:-0}
  local errs; errs=$(echo "$out" | awk '/Socket errors/ {gsub(",", ""); print $4 + $6 + $8 + $10}'); errs=${errs:-0}
  # CPU per answer in microseconds.
  local us pgus
  us=$(awk -v d=$((cpu1 - cpu0)) -v t="$TICK" -v n="$n" 'BEGIN { printf "%.1f", n ? d / t * 1e6 / n : 0 }')
  pgus=$(awk -v d="$(pg_delta "$pg0" "$pg1")" -v t="$TICK" -v n="$n" 'BEGIN { printf "%.1f", n ? d / t * 1e6 / n : 0 }')
  echo "bench $name $q_name $c $rps $p50 $p99 $bad $errs $us $pgus"
}

echo "# server query connections answers/s p50 p99 non-2xx socket-errors cpu-us/answer pg-cpu-us/answer"
for round in $(seq 1 "$ROUNDS"); do
  for q_name in one page embed; do
    q=${QUERIES[$q_name]}
    for c in 10 60 600; do
      if [ $((round % 2)) = 1 ]; then
        run oxa-data "$OXA" "$OXA_PID" "$q_name" "$q" "$c"; run postgrest "$PGRST" "$PGRST_PID" "$q_name" "$q" "$c"
      else
        run postgrest "$PGRST" "$PGRST_PID" "$q_name" "$q" "$c"; run oxa-data "$OXA" "$OXA_PID" "$q_name" "$q" "$c"
      fi
    done
  done
done
echo "rss oxa-data $(awk '/VmHWM/ {print $2}' "/proc/$OXA_PID/status") KiB, postgrest $(awk '/VmHWM/ {print $2}' "/proc/$PGRST_PID/status") KiB (peak)"
