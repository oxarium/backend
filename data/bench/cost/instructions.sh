#!/usr/bin/env bash
# instructions.sh <before> <after> <kind>…: instructions and system calls per request of two builds of `direct`.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
BEFORE=$1 AFTER=$2; shift 2
FEW=300 MANY=2300
OUT=${OUT:-$(mktemp -d)}
sudo sysctl -q kernel.yama.ptrace_scope=0
settings() { if [ "$1" = after ]; then echo "$AFTER_ENV"; else echo "$BEFORE_ENV"; fi; }
bin() { if [ "$1" = after ]; then echo "$AFTER"; else echo "$BEFORE"; fi; }
up() { for _ in $(seq 1 300); do curl -fs -o /dev/null http://127.0.0.1:8080/healthz && return 0; sleep 0.2; done; echo "not up"; return 1; }
for kind in "$@"; do
  files=()
  for build in before after; do
    for n in $FEW $MANY; do
      f=$OUT/$kind.$build.$n
      # shellcheck disable=SC2046
      env $(settings "$build") valgrind -q --tool=callgrind --callgrind-out-file="$f" "$(bin "$build")" 127.0.0.1:5432 authenticator 127.0.0.1:8080 1 bench 2> "$f.err" &
      pid=$!
      up
      python3 -I "$HERE/load.py" 8080 "$kind" "$n"
      kill -TERM "$pid"; wait "$pid" || true
      [ -s "$f" ] || { echo "no profile"; cat "$f.err"; exit 1; }
      files+=("$f")
    done
  done
  python3 -I "$HERE/cg.py" "$kind" "$FEW" "$MANY" "${files[@]}"
  for build in before after; do
    # shellcheck disable=SC2046
    env $(settings "$build") "$(bin "$build")" 127.0.0.1:5432 authenticator 127.0.0.1:8080 1 bench 2> /dev/null &
    pid=$!
    up
    python3 -I "$HERE/load.py" 8080 "$kind" 200
    strace -f -c -o "$OUT/$kind.$build.strace" -p "$pid" 2> /dev/null &
    tracer=$!
    sleep 1
    python3 -I "$HERE/load.py" 8080 "$kind" 2000
    kill -INT "$tracer"; wait "$tracer" || true
    kill -TERM "$pid"; wait "$pid" || true
    echo "-- system calls a request, $build: $(awk '$4 ~ /^[0-9]+$/ && $4 > 200 { name = $NF; if (name != "total") printf "%s %.2f  ", name, $4 / 2000 }' "$OUT/$kind.$build.strace")"
  done
done
