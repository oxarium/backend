#!/usr/bin/env bash
# The memory a server holds at rest and in normal traffic: PSS and RSS (from /proc/<pid>/smaps_rollup)
# right after the start, after the first request to every project, then sampled every 10 s while
# each project gets RATE requests a minute (reads, writes and calls in turn), and after a quiet
# minute at the end.
#
# memory.sh <name> <pid> <base url> <projects> <rate per project per minute> <minutes>
# A base url that holds "{k}" is a server per project (PostgREST); else one server takes every
# project by its Host (oxa-data: benchk.local, or bench.local for one).
set -euo pipefail
NAME=$1 PID=$2 BASE=$3 PROJECTS=$4 RATE=$5 MINUTES=$6

mem() { # "pss rss" in KiB, every pid summed
  local pss=0 rss=0 p
  for p in $PID; do
    pss=$((pss + $(awk '/^Pss:/ {print $2}' "/proc/$p/smaps_rollup")))
    rss=$((rss + $(awk '/^Rss:/ {print $2}' "/proc/$p/smaps_rollup")))
  done
  echo "$pss $rss"
}
say() { read -r pss rss <<< "$(mem)"; echo "memory $NAME projects=$PROJECTS rate=$RATE $1 pss_kib=$pss rss_kib=$rss"; }

REQUESTS=(
  "GET items?id=eq.4242"
  "GET items?select=id,name,n&order=id&limit=100"
  "GET authors?select=id,name,books(id,title)&id=lte.10&order=id"
  "POST notes {\"body\":\"one\",\"n\":1}"
  "PATCH kv?id=eq.42 {\"n\":42}"
  "POST rpc/add {\"a\":1,\"b\":2}"
  "GET rpc/items_between?lo=4001&hi=4100"
)
ask() { # project k (1-based), request index
  local k=$1 m q body url h=()
  read -r m q body <<< "${REQUESTS[$2]}"
  if [[ "$BASE" == *"{k}"* ]]; then
    url="${BASE//\{k\}/$k}/$q"
  else
    local name=bench
    if [ "$PROJECTS" -gt 1 ]; then name="bench$k"; fi
    url="$BASE/$q"; h=(-H "Host: $name.local" -H "apikey: $name")
  fi
  local code
  code=$(curl -sS -o /dev/null -w '%{http_code}' -X "$m" "${h[@]}" -H 'Content-Type: application/json' \
    ${body:+--data-binary "$body"} "$url")
  case $code in 2*) ;; *) echo "error $NAME $m $q -> $code"; ERRORS=$((ERRORS + 1)) ;; esac
}

ERRORS=0
sleep 2
say start
for k in $(seq 1 "$PROJECTS"); do ask "$k" 0; done
sleep 10
say loaded
# Every project RATE a minute: one request every 60 / (RATE * PROJECTS) seconds, the projects in turn.
GAP=$(awk -v r="$RATE" -v p="$PROJECTS" 'BEGIN { printf "%.3f", 60 / (r * p) }')
END=$((SECONDS + MINUTES * 60)) NEXT_SAY=$((SECONDS + 10)) i=0 peak_pss=0 peak_rss=0 sent=0
while [ "$SECONDS" -lt "$END" ]; do
  ask $((i % PROJECTS + 1)) $(((i / PROJECTS) % ${#REQUESTS[@]}))
  i=$((i + 1)); sent=$((sent + 1))
  if [ "$SECONDS" -ge "$NEXT_SAY" ]; then
    read -r pss rss <<< "$(mem)"
    if [ "$pss" -gt "$peak_pss" ]; then peak_pss=$pss; fi
    if [ "$rss" -gt "$peak_rss" ]; then peak_rss=$rss; fi
    NEXT_SAY=$((SECONDS + 10))
  fi
  sleep "$GAP"
done
say traffic-end
echo "memory $NAME projects=$PROJECTS rate=$RATE traffic-peak pss_kib=$peak_pss rss_kib=$peak_rss requests=$sent errors=$ERRORS"
sleep 60
say quiet
