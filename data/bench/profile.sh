#!/usr/bin/env bash
# Where a request of 4,000 selected values spends its time: profile.sh <binary> <name>
set -uo pipefail
BIN=$1 NAME=$2
"$BIN" 127.0.0.1:5432 authenticator 127.0.0.1:8080 8 bench > "serve-$NAME.log" 2>&1 &
PID=$!
trap 'kill $PID; wait $PID 2> /dev/null; sleep 1; cat "serve-$NAME.log"' EXIT
sleep 1
python3 -I - > urls.txt <<'PY'
for i in range(600):
    select = [f"c{2 * k % 14 + ((i >> k) & 1)}" for k in range(10)] + ["*"] * 249
    print('url = "http://127.0.0.1:8080/rest/v1/wide?select=' + ",".join(select) + '"')
    print('output = /dev/null')
PY
ask() { curl -s -g --no-progress-meter -K urls.txt -H 'Host: bench.local' -H 'apikey: bench' -w '%{http_code}\n' "$@" | sort | uniq -c; }
curl -s -g -H 'Host: bench.local' -H 'apikey: bench' 'http://127.0.0.1:8080/rest/v1/wide?select=*' ; echo
ticks() { awk '{print "user", $14 * 10, "ms, system", $15 * 10, "ms"}' "/proc/$PID/stat"; }
for many in 1 8 64 200; do
  echo "== $NAME, $many at once; before: $(ticks)"
  S=$(date +%s%N); ask --parallel --parallel-immediate --parallel-max "$many"
  echo "$NAME, $many at once: $(( ($(date +%s%N) - S) / 1000000 )) ms for 600; after: $(ticks)"
done
sudo timeout -s INT 6 strace -f -c -p "$PID" -o "strace-$NAME.txt" 2> /dev/null & ST=$!
sleep 1; ask --parallel --parallel-immediate --parallel-max 200; wait $ST; head -16 "strace-$NAME.txt"
true
