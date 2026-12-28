#!/bin/bash
# What it costs a write that somebody could listen to its table: a trigger for each statement beside one for each row.
set -euo pipefail
mkdir -p out; IMAGE=postgres:18-trixie; TABLES="plain stmt_off row_off stmt_on row_on row_def"
docker run -d --name db -e POSTGRES_PASSWORD=x -e POSTGRES_HOST_AUTH_METHOD=trust -v "$PWD/try:/try:ro" --shm-size 256m "$IMAGE" \
  -c max_connections=700 -c shared_buffers=128MB -c max_wal_size=2GB -c autovacuum_naptime=10s >/dev/null
until docker exec db pg_isready -q -h 127.0.0.1; do sleep 0.5; done; sleep 1
sql() { docker exec -i db psql -XqAt -v ON_ERROR_STOP=1 -U postgres -h 127.0.0.1 "$@"; }
sql -f /try/setup.sql
put() { docker exec -i db sh -c "cat > /tmp/$1.sql"; }
for t in $TABLES; do
  printf '%s\n' '\set room random(0, 99)' "INSERT INTO $t (room, body) VALUES (:room, 'hello there, this is a message of the usual length');" | put "one-$t"
  for n in 1000 100000; do
    echo "INSERT INTO $t (room, body) SELECT n % 100, 'hello there, this is a message of the usual length' FROM generate_series(1, $n) n;" | put "$n-$t"
  done
done
# The one who listens takes what is there every 100 ms, and tidies up now and then.
reader() {
  local n=0
  while [ -e out/reading ]; do
    echo 'DELETE FROM _platform.changes RETURNING rel \g /dev/null'
    sleep 0.1; n=$((n + 1))
    if [ $((n % 50)) = 0 ]; then echo 'VACUUM (TRUNCATE false) _platform.changes;'; fi
  done | sql
}
run() { # <what> <table> <clients> <how long>
  sql -c 'CHECKPOINT' -c 'TRUNCATE _platform.changes'
  touch out/reading; reader & local r=$!
  # shellcheck disable=SC2086
  docker exec db pgbench -U app -h 127.0.0.1 -n -M prepared -c "$3" -j 4 $4 -f "/tmp/$1-$2.sql" postgres > out/last.txt 2>&1 || { cat out/last.txt; exit 1; }
  rm out/reading; wait $r
  awk -v what="$1" -v table="$2" -v clients="$3" '/latency average/ {l = $4} /^tps/ {t = $3} END {printf "%s\t%s\t%s\t%.0f\t%.3f\n", what, clients, table, t, l}' out/last.txt >> out/writes.tsv
}
for round in 1 2 3; do
  for clients in 1 10 60; do for t in $TABLES; do run one "$t" "$clients" "-T 7"; done; done
  for t in $TABLES; do run 1000 "$t" 1 "-T 5"; done
  for t in $TABLES; do run 100000 "$t" 1 "-t 6"; done
  for t in $TABLES; do sql -c "TRUNCATE $t"; done
done
echo '--- medians: rows in a statement, clients, table, statements a second, ms'
sort -t$'\t' -k1,1n -k2,2n -k3,3 -k4,4n out/writes.tsv | awk -F'\t' '{k = $1 FS $2 FS $3; if (k != last) {if (n) print last FS v[int((n + 1) / 2)] FS l[int((n + 1) / 2)]; n = 0; last = k} v[++n] = $4; l[n] = $5} END {print last FS v[int((n + 1) / 2)] FS l[int((n + 1) / 2)]}' | tee out/medians.tsv
docker logs db 2>&1 | grep -E 'ERROR|FATAL|PANIC' | sort | uniq -c | head
