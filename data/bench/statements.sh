#!/usr/bin/env bash
# What one statement costs Postgres, in the forms it could have: CPU of the container per answer
# (its cgroup), planning and execution as pg_stat_statements counts them. pgbench runs in a container
# of its own, eight connections, prepared, as `anon` through the policies.
set -euo pipefail
CG=$(find /sys/fs/cgroup -type d -name "docker-$PG_CONTAINER.scope" | awk 'NR == 1')
PG=(psql -X -q -tA -h 127.0.0.1 -U postgres -d postgres -v ON_ERROR_STOP=1)
D=$(mktemp -d); chmod 755 "$D"
"${PG[@]}" -c "ALTER ROLE anon LOGIN" -c "ALTER DATABASE postgres SET track_activities = on"

BIG="auth.data_api_embed_too_large()"
now() { # columns from-and-where
  echo "SELECT c.total, q.n, q.j FROM (SELECT NULL::pg_catalog.int8 AS total) c LEFT JOIN LATERAL (SELECT a2.n, CASE WHEN (COALESCE(pg_catalog.octet_length(a2.c2)::pg_catalog.int8, 0)) > 8388608 THEN $BIG ELSE pg_catalog.json_build_object(:k1::text, a2.c1, :k2::text, a2.c2, :k3::text, a2.c3) END AS j FROM (SELECT p.*, pg_catalog.count(*) OVER () AS n FROM (SELECT t1.\"id\" AS c1, t1.\"name\" AS c2, t1.\"n\" AS c3 FROM $1) p) a2) q ON true"
}
no_window() {
  echo "SELECT c.total, q.j FROM (SELECT NULL::pg_catalog.int8 AS total) c LEFT JOIN LATERAL (SELECT CASE WHEN (COALESCE(pg_catalog.octet_length(a2.c2)::pg_catalog.int8, 0)) > 8388608 THEN $BIG ELSE pg_catalog.json_build_object(:k1::text, a2.c1, :k2::text, a2.c2, :k3::text, a2.c3) END AS j FROM (SELECT t1.\"id\" AS c1, t1.\"name\" AS c2, t1.\"n\" AS c3 FROM $1) a2) q ON true"
}
no_join() {
  echo "SELECT NULL::pg_catalog.int8 AS total, CASE WHEN (COALESCE(pg_catalog.octet_length(a2.\"name\")::pg_catalog.int8, 0)) > 8388608 THEN $BIG ELSE pg_catalog.json_build_object(:k1::text, a2.\"id\", :k2::text, a2.\"name\", :k3::text, a2.\"n\") END AS j FROM (SELECT t1.\"id\", t1.\"name\", t1.\"n\" FROM $1) a2"
}
whole_row() {
  echo "SELECT NULL::pg_catalog.int8 AS total, CASE WHEN (COALESCE(pg_catalog.octet_length(a2.\"name\")::pg_catalog.int8, 0)) > 8388608 THEN $BIG ELSE pg_catalog.row_to_json(a2) END AS j FROM (SELECT t1.\"id\", t1.\"name\", t1.\"n\" FROM $1) a2"
}
unchecked() {
  echo "SELECT NULL::pg_catalog.int8 AS total, pg_catalog.row_to_json(a2) AS j FROM (SELECT t1.\"id\", t1.\"name\", t1.\"n\" FROM $1) a2"
}
one_value() {
  echo "SELECT NULL::pg_catalog.int8 AS total, pg_catalog.json_agg(CASE WHEN (COALESCE(pg_catalog.octet_length(a2.\"name\")::pg_catalog.int8, 0)) > 8388608 THEN $BIG ELSE pg_catalog.row_to_json(a2) END) AS j FROM (SELECT t1.\"id\", t1.\"name\", t1.\"n\" FROM $1) a2"
}
postgrest() {
  echo "WITH pgrst_source AS ($1) SELECT null::bigint AS total_result_set, pg_catalog.count(_postgrest_t) AS page_total, coalesce(json_agg(_postgrest_t), '[]') AS body, nullif(current_setting('response.headers', true), '') AS response_headers, nullif(current_setting('response.status', true), '') AS response_status, '' AS response_inserted FROM (SELECT * FROM pgrst_source) _postgrest_t"
}
RPC='"bench"."items_between"("lo" := :lo::bigint, "hi" := :hi::bigint) t1 WHERE true LIMIT 1000'
PAGE='"bench"."items" t1 WHERE true ORDER BY t1."id" LIMIT 100'
ONE='"bench"."items" t1 WHERE t1."id" = :lo::bigint LIMIT 1000'
inner_now() { # object of the books
  echo "SELECT pg_catalog.json_agg(CASE WHEN x.s > 2621440 THEN $BIG ELSE x.j END) AS j FROM (SELECT y.j, pg_catalog.sum(pg_catalog.pg_column_size(y.j)) OVER (ROWS UNBOUNDED PRECEDING) AS s FROM (SELECT CASE WHEN (COALESCE(pg_catalog.octet_length(a5.\"title\")::pg_catalog.int8, 0)) > 2621440 THEN $BIG ELSE $1 END AS j FROM (SELECT t4.\"id\", t4.\"title\" FROM \"bench\".\"books\" t4 WHERE t4.\"author_id\" = a2.\"id\" LIMIT 1000) a5) y) x"
}
IN_OBJECT='pg_catalog.json_build_object(:k4::text, a5."id", :k5::text, a5."title")'
IN_ROW='pg_catalog.row_to_json(a5)'
AUTHORS='SELECT t1."id", t1."name" FROM "bench"."authors" t1 WHERE t1."id" <= :ten::bigint ORDER BY t1."id" LIMIT 1000'
TOP="CASE WHEN (COALESCE(pg_catalog.octet_length(a2.\"name\")::pg_catalog.int8, 0)) > 8388608 THEN $BIG ELSE pg_catalog.json_build_object(:k1::text, a2.\"id\", :k2::text, a2.\"name\", :k3::text, COALESCE(e3.j, '[]'::pg_catalog.json)) END AS j"

{ for f in now no_window no_join whole_row unchecked one_value; do $f "$RPC" > "$D/rpc.$f"; done
  postgrest 'SELECT "pgrst_call".* FROM "bench"."items_between"("lo" := :lo::bigint, "hi" := :hi::bigint) pgrst_call' > "$D/rpc.postgrest"
  for f in now no_window no_join whole_row; do $f "$PAGE" > "$D/page.$f"; $f "$ONE" > "$D/one.$f"; done
  postgrest 'SELECT "bench"."items"."id", "bench"."items"."name", "bench"."items"."n" FROM "bench"."items" ORDER BY "bench"."items"."id" LIMIT 100 OFFSET 0' > "$D/page.postgrest"
  postgrest 'SELECT "bench"."items".* FROM "bench"."items" WHERE "bench"."items"."id" = :lo::bigint' > "$D/one.postgrest"
  echo "SELECT c.total, q.n, q.j FROM (SELECT NULL::pg_catalog.int8 AS total) c LEFT JOIN LATERAL (SELECT a2.n, $TOP FROM (SELECT p.*, pg_catalog.count(*) OVER () AS n FROM ($AUTHORS) p) a2 LEFT JOIN LATERAL ($(inner_now "$IN_OBJECT")) e3 ON true) q ON true" > "$D/embed.now"
  echo "SELECT NULL::pg_catalog.int8 AS total, $TOP FROM ($AUTHORS) a2 LEFT JOIN LATERAL ($(inner_now "$IN_OBJECT")) e3 ON true" > "$D/embed.no_join"
  echo "SELECT NULL::pg_catalog.int8 AS total, $TOP FROM ($AUTHORS) a2 LEFT JOIN LATERAL ($(inner_now "$IN_ROW")) e3 ON true" > "$D/embed.whole_row"
  postgrest 'SELECT "bench"."authors"."id", "bench"."authors"."name", COALESCE( "authors_books_1"."authors_books_1", $$[]$$) AS "books" FROM "bench"."authors" LEFT JOIN LATERAL ( SELECT json_agg("authors_books_1")::jsonb AS "authors_books_1" FROM (SELECT "books_1"."id", "books_1"."title" FROM "bench"."books" AS "books_1" WHERE "books_1"."author_id" = "bench"."authors"."id" ) AS "authors_books_1" ) AS "authors_books_1" ON TRUE WHERE "bench"."authors"."id" <= :ten::bigint ORDER BY "bench"."authors"."id"' > "$D/embed.postgrest"
}
for f in "$D"/*; do printf '\\set lo random(1, 99000)\n\\set hi :lo + 99\n%s;\n' "$(cat "$f")" > "$f.sql"; done

bench() { # file connections seconds
  docker run --rm --network host -v "$D:/w:ro" postgres:18 pgbench -n -h 127.0.0.1 -U anon -M prepared -c "$2" -j 2 -T "$3" \
    -D k1=id -D k2=name -D k3=n -D k4=id -D k5=title -D ten=10 -f "/w/$1.sql" postgres
}
echo "== the same answers"
for kind in rpc page one embed; do
  for f in "$D/$kind".*.sql; do
    col=j; case $f in *.postgrest.sql) col=body ;; esac
    third=n; [ "$kind" != embed ] || third=books
    { echo "SELECT $col FROM ("
      sed -e 's/:lo::/4001::/g; s/:hi::/4100::/g; s/:ten::/10::/g' -e "s/:k1::/'id'::/g; s/:k2::/'name'::/g; s/:k3::/'$third'::/g; s/:k4::/'id'::/g; s/:k5::/'title'::/g" -e 's/;$//' "$f" | grep -v '^.set'
      echo ") answer;"; } > "$D/check"
    psql -X -q -tA -h 127.0.0.1 -U anon -d postgres -v ON_ERROR_STOP=1 -f "$D/check" | jq -cS 'if type == "array" then .[] else . end' > "$D/rows"
    echo "$(md5sum < "$D/rows" | cut -c1-12) $(wc -l < "$D/rows") rows  $(basename "$f" .sql)"
  done
done
[ -n "$CG" ] || { echo "no cgroup of the container"; exit 1; }
echo "== CPU of Postgres per answer (user + system), planning and execution, answers per second"
for round in 1 2 3; do
  for f in "$D"/*.sql; do
    name=$(basename "$f" .sql)
    for c in 1 8; do
      "${PG[@]}" -c "SELECT pg_stat_statements_reset()" > /dev/null
      a=$(awk '/^(usage|user|system)_usec/ {printf "%s ", $2}' "$CG/cpu.stat")
      out=$(bench "$name" "$c" 5)
      b=$(awk '/^(usage|user|system)_usec/ {printf "%s ", $2}' "$CG/cpu.stat")
      n=$(echo "$out" | awk -F': ' '/number of transactions actually processed/ {print $2 + 0}')
      tps=$(echo "$out" | awk '/^tps/ {print int($3)}')
      s=$("${PG[@]}" -F' ' -c "SELECT round(mean_plan_time::numeric * 1000, 1), round(mean_exec_time::numeric * 1000, 1), plans FROM pg_stat_statements s JOIN pg_roles r ON r.oid = s.userid WHERE rolname = 'anon' ORDER BY calls DESC LIMIT 1")
      echo "$name $c $(awk -v a="$a" -v b="$b" -v n="$n" 'BEGIN { split(a, x, " "); split(b, y, " "); printf "%.1f us (%.1f + %.1f)", (y[1] - x[1]) / n, (y[2] - x[2]) / n, (y[3] - x[3]) / n }') plan/run/plans $s of $n, $tps/s"
    done
  done
done
echo "== plans"
for k in rpc.now rpc.whole_row rpc.postgrest page.now page.whole_row embed.now embed.whole_row; do
  echo "-- $k"
  { echo -n "EXPLAIN (ANALYZE, BUFFERS, VERBOSE, SETTINGS) "; sed -e 's/:lo::/4001::/g; s/:hi::/4100::/g; s/:ten::/10::/g' -e "s/:k1::/'id'::/g; s/:k2::/'name'::/g; s/:k3::/'n'::/g; s/:k4::/'id'::/g; s/:k5::/'title'::/g" "$D/$k.sql" | grep -v '^.set'; } | psql -X -q -tA -h 127.0.0.1 -U anon -d postgres | cut -c1-260
done
echo "== where the time goes"
sudo apt-get install -y -q "linux-tools-$(uname -r)" > /dev/null 2>&1 || echo "no perf for $(uname -r)"
for k in rpc.now rpc.whole_row rpc.postgrest; do
  bench "$k" 8 9 > /dev/null & sleep 2
  sudo perf record -F 499 -a -o "$D/perf.data" -- sleep 5 > /dev/null 2>&1 || { echo "perf does not run here"; wait; break; }
  echo "-- $k"
  sudo perf report -i "$D/perf.data" --comm postgres --sort symbol --stdio 2> /dev/null | grep -v '^#' | grep -v '^$' | awk 'NR <= 45' | cut -c1-110
  wait
done
