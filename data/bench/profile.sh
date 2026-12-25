#!/usr/bin/env bash
# Where a request of 4,000 selected values spends its time: profile.sh <binary> <name>
set -euo pipefail
BIN=$1 NAME=$2
"$BIN" 127.0.0.1:5432 authenticator 127.0.0.1:8080 8 bench &
PID=$!
trap 'kill $PID' EXIT
for i in $(seq 1 50); do curl -fs -o /dev/null http://127.0.0.1:8080/healthz && break; sleep 0.2; done
python3 -I - > urls.txt <<'PY'
for i in range(300):
    select = [f"c{2 * k % 14 + ((i >> k) & 1)}" for k in range(10)] + ["*"] * 249
    print('url = "http://127.0.0.1:8080/rest/v1/wide?select=' + ",".join(select) + '"')
    print('output = /dev/null')
PY
ask() { curl -s -g -K urls.txt -H 'Host: bench.local' -H 'apikey: bench' -w '%{http_code}\n' "$@"; }
curl -s -g -H 'Host: bench.local' -H 'apikey: bench' 'http://127.0.0.1:8080/rest/v1/wide?select=*' ; echo
ticks() { awk '{print "user", $14 * 10, "ms, system", $15 * 10, "ms"}' "/proc/$PID/stat"; }
echo "$NAME before: $(ticks)"
S=$(date +%s%N); ask | sort | uniq -c; echo "$NAME: $(( ($(date +%s%N) - S) / 1000000 )) ms for 300 one after another"
echo "$NAME after: $(ticks)"
sudo perf record -q -g -F 1999 -p "$PID" -o "perf-$NAME.data" -- sleep 8 > /dev/null 2>&1 &
REC=$!
sleep 0.5; ask | sort | uniq -c; wait $REC
sudo perf report -i "perf-$NAME.data" --no-children --stdio -g none --percent-limit 0.7 2>/dev/null | grep -v '^#' | grep -v '^$' | head -45
echo "-- callers of page faults"
sudo perf report -i "perf-$NAME.data" --children --stdio -g none --percent-limit 4 2>/dev/null | grep -v '^#' | grep -v '^$' | head -60
sudo strace -f -c -p "$PID" -o "strace-$NAME.txt" & ST=$!
sleep 1; ask | sort | uniq -c; sudo kill -INT $ST; sleep 1; head -20 "strace-$NAME.txt"
