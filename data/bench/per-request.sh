#!/usr/bin/env bash
# What Postgres does for one request of each kind, oxa-data beside PostgREST: N requests one after
# another (one curl, one connection), the same keys for both servers, after a CHECKPOINT so that both
# start from the same pages. Per request:
# - commits and rollbacks (pg_stat_database), statements and their WAL (pg_stat_statements);
# - WAL records, full-page images and bytes (pg_stat_wal);
# - TCP segments with data between the server and Postgres, each way (tcpdump on lo): a round trip
#   is one client segment the server waits on, so client segments are the round trips at most.
#
# per-request.sh <oxa-data url> <postgrest url> [N]   (autovacuum is off while it runs)
set -euo pipefail
OXA=$1 PGRST=$2 N=${3:-200}
PG=(psql -X -q -tA -h 127.0.0.1 -U postgres -d postgres -v ON_ERROR_STOP=1)
WORK=$(mktemp -d)

"${PG[@]}" -c "ALTER SYSTEM SET autovacuum = off" -c "SELECT pg_reload_conf()" > /dev/null
# Keys of the delete runs: a range of their own above the throughput runs'.
"${PG[@]}" -c "INSERT INTO bench.doomed SELECT generate_series(90000001, 90000000 + 2 * $N) ON CONFLICT DO NOTHING"

hundred=$(for i in $(seq 1 100); do printf '{"body":"row %d","n":%d},' "$i" "$i"; done)
hundred="[${hundred%,}]"

# One curl config entry: method path body [prefer]
entry() {
  local url=$BASE/$2
  printf 'url = "%s"\nrequest = "%s"\noutput = "/dev/null"\nwrite-out = "%%{http_code}\\n"\n' "$url" "$1"
  printf 'header = "Content-Type: application/json"\n'
  if [ "$SERVER" = oxa-data ]; then printf 'header = "Host: bench.local"\nheader = "apikey: bench"\n'; fi
  if [ -n "${4:-}" ]; then printf 'header = "Prefer: %s"\n' "$4"; fi
  if [ -n "${3:-}" ]; then printf 'data-binary = "%s"\n' "$(printf '%s' "$3" | sed 's/\\/\\\\/g; s/"/\\"/g')"; fi
  printf 'next\n'
}

requests() { # kind first last; the i-th request of a kind is the same for both servers but delete's key
  local kind=$1 i
  for i in $(seq "$2" "$3"); do
    case $kind in
      insert_one) entry POST notes '{"body":"one","n":1}' ;;
      insert_100) entry POST notes "$hundred" ;;
      upsert) entry POST kv "{\"id\":$((i * 37)),\"v\":\"merged\",\"n\":$i}" resolution=merge-duplicates ;;
      patch_key) entry PATCH "kv?id=eq.$((i * 41))" "{\"n\":$i}" ;;
      delete_key) entry DELETE "doomed?id=eq.$((90000000 + KEY_BASE + i))" ;;
      rpc_value) entry POST rpc/add "{\"a\":$i,\"b\":2}" ;;
      rpc_rows) entry GET "rpc/items_between?lo=4001&hi=4100" ;;
      read_one) entry GET "items?id=eq.$((i * 43))" ;;
    esac
  done
}

stats() { # commits rollbacks wal_records wal_fpi wal_bytes statements
  "${PG[@]}" -F' ' -c "SELECT d.xact_commit, d.xact_rollback, w.wal_records, w.wal_fpi, w.wal_bytes,
      (SELECT coalesce(sum(calls), 0) FROM pg_stat_statements s JOIN pg_roles r ON r.oid = s.userid
        WHERE r.rolname IN ('authenticator', 'anon'))
    FROM pg_stat_database d, pg_stat_wal w WHERE d.datname = 'postgres'"
}

measure() { # server base kind
  SERVER=$1 BASE=$2
  local kind=$3
  KEY_BASE=0
  if [ "$SERVER" = postgrest ]; then KEY_BASE=$N; fi
  # Request 0 first, not counted: the statement prepared, the connection open.
  # (Without the last "next": curl wants a URL after each.)
  requests "$kind" 0 0 | sed '$d' > "$WORK/first"
  curl -sS -K "$WORK/first" > /dev/null
  requests "$kind" 1 "$N" | sed '$d' > "$WORK/requests"
  "${PG[@]}" -c "CHECKPOINT" -c "SELECT pg_stat_statements_reset()" > /dev/null
  sleep 1
  local before after
  before=$(stats)
  # -Z root: tcpdump would else drop to its own user, who may not write in $WORK.
  sudo tcpdump -Z root -i lo -nn -q -s 96 -w "$WORK/pcap" 'tcp port 5432' 2> "$WORK/tcpdump.log" &
  local dump=$!
  sleep 0.5
  local codes
  codes=$(curl -sS -K "$WORK/requests" | sort | uniq -c | tr -s ' ' | tr '\n' ',')
  sleep 0.5
  sudo kill -INT "$dump"; wait "$dump" || true
  if [ ! -s "$WORK/pcap" ]; then echo "no capture:"; cat "$WORK/tcpdump.log"; exit 1; fi
  # Backends report their counters when idle, at most every 10 s.
  sleep 11
  after=$(stats)
  local to from
  to=$(sudo tcpdump -r "$WORK/pcap" -nn 'tcp dst port 5432 and (((ip[2:2] - ((ip[0]&0xf)<<2)) - ((tcp[12]&0xf0)>>2)) != 0)' 2> /dev/null | wc -l)
  from=$(sudo tcpdump -r "$WORK/pcap" -nn 'tcp src port 5432 and (((ip[2:2] - ((ip[0]&0xf)<<2)) - ((tcp[12]&0xf0)>>2)) != 0)' 2> /dev/null | wc -l)
  # The "before" read is itself one commit (the "after" read is not counted in it).
  awk -v s="$SERVER" -v k="$kind" -v n="$N" -v to="$to" -v from="$from" -v codes="$codes" -v b="$before" -v a="$after" 'BEGIN {
    split(b, x, " "); split(a, y, " ");
    printf "per-request %s %s commits=%.2f rollbacks=%.2f statements=%.2f wal_records=%.2f wal_fpi=%.2f wal_bytes=%.0f segments_to_pg=%.2f segments_from_pg=%.2f answers=%s\n",
      s, k, (y[1] - x[1] - 1) / n, (y[2] - x[2]) / n, (y[6] - x[6]) / n, (y[3] - x[3]) / n, (y[4] - x[4]) / n,
      (y[5] - x[5]) / n, to / n, from / n, codes }'
  # What ran, per request: each statement's calls and WAL bytes.
  "${PG[@]}" -F' | ' -c "SELECT round(calls::numeric / $N, 2), round(wal_bytes / $N), left(regexp_replace(query, '\s+', ' ', 'g'), 110)
      FROM pg_stat_statements s JOIN pg_roles r ON r.oid = s.userid
     WHERE r.rolname IN ('authenticator', 'anon') AND calls >= $N / 2 ORDER BY calls DESC, query" \
    | sed "s/^/  statement $SERVER $kind | /"
}

for kind in insert_one insert_100 upsert patch_key delete_key rpc_value rpc_rows read_one; do
  measure oxa-data "$OXA" "$kind"
  measure postgrest "$PGRST" "$kind"
done
"${PG[@]}" -c "ALTER SYSTEM RESET autovacuum" -c "SELECT pg_reload_conf()" > /dev/null
rm -rf "$WORK"
