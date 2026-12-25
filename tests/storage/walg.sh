#!/usr/bin/env bash
# The real WAL-G against the storage on a server's own disk, with the commands the node agent runs:
# archiving, the unfinished segment, base backups, their list and retention, and a restore that
# replays the archive into another database. The unit tests replay what WAL-G was once recorded
# asking; this one notices when it asks for more.
#
#   tests/storage/walg.sh target/debug/oxarium-backend
#
# Needs Docker (the platform's Postgres image has WAL-G), openssl and jq. The containers and the
# storage end with it; the storage's files stay in a folder of $TMPDIR.
set -euo pipefail

backend=$(realpath "$1")
image=ghcr.io/oxarium/postgres:0.1.0-rc.3@sha256:a8be70ad44592f263f8de7d3406c2fdbaa70012435f875a092b0f68ad61e025f
id=0193aaaa-bbbb-7ccc-8ddd-0000000000db copy=0193aaaa-bbbb-7ccc-8ddd-0000000000dc
port=${STORAGE_PORT:-9390} work=$(mktemp -d) vol=/var/lib/postgresql storage=
first=oxa-walg-$$-first second=oxa-walg-$$-second
stored=$work/store/objects/oxarium-backups/databases~

finish() {
	status=$?
	if [ "$status" -ne 0 ]; then
		echo "--- the storage" >&2
		tail -n 40 "$work/storage.log" >&2 || true
		for box in "$first" "$second"; do
			echo "--- $box" >&2
			docker exec "$box" tail -n 40 /tmp/postgres.log >&2 || true
		done
	fi
	docker rm -fv "$first" "$second" > /dev/null 2>&1 || true
	[ -z "$storage" ] || kill "$storage" 2> /dev/null || true
	exit "$status"
}
trap finish EXIT
fail() { echo "failed: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }

# --- the storage, and each key's secret as it derives it ---
root=$(openssl rand -hex 32) encryption=$(openssl rand -base64 32)
(umask 077; echo "$root" > "$work/root")
mkdir "$work/store"
"$backend" storage --data "$work/store" --root "$work/root" --listen "127.0.0.1:$port" > "$work/storage.log" 2>&1 &
storage=$!
secret() { printf 'key/%s' "$1" | openssl dgst -sha256 -mac HMAC -macopt "hexkey:$root" -r | cut -d' ' -f1; }
for _ in $(seq 50); do
	said=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$port/oxarium-backups" || true)
	[ "$said" != 403 ] || break
	sleep 0.1
done
[ "$said" = 403 ] && kill -0 "$storage" || fail "the storage does not answer on port $port ($said)"

# --- a database as the agent sets it up: 4 MiB segments, WAL-G's configuration in a file ---
box() { # NAME: Postgres and WAL-G, nothing started yet
	docker run -d --name "$1" --network host --user 999:999 -e HOME=/tmp -e TMPDIR=/tmp -e WALG_PG_WAL_SIZE=4 \
		--entrypoint sleep "$image" infinity > /dev/null
	at "$1" "mkdir -m 700 $vol/data $vol/run $vol/secrets $vol/state"
}
at() { docker exec -i "$1" bash -ceu "$2"; }
sql() { docker exec -i "$1" psql -XqAt -v ON_ERROR_STOP=1 -h "$vol/run" -U postgres -d postgres -c "$2"; }
walg() { at "$1" "wal-g --config $vol/secrets/walg.json $2"; }
config() { # NAME FILE KEY-ID DATABASE: this key id, for this database's backups
	jq -n --arg key "$3" --arg secret "$(secret "$3")" --arg prefix "s3://oxarium-backups/databases/$4" \
		--arg endpoint "http://127.0.0.1:$port" --arg encryption "$encryption" --arg run "$vol/run" '{
			WALG_S3_PREFIX: $prefix, AWS_ENDPOINT: $endpoint, AWS_REGION: "local", AWS_S3_FORCE_PATH_STYLE: "true",
			AWS_ACCESS_KEY_ID: $key, AWS_SECRET_ACCESS_KEY: $secret,
			WALG_LIBSODIUM_KEY: $encryption, WALG_LIBSODIUM_KEY_TRANSFORM: "base64",
			WALG_PREVENT_WAL_OVERWRITE: "true", WALG_UPLOAD_CONCURRENCY: "4", WALG_DOWNLOAD_CONCURRENCY: "4",
			PGHOST: $run, PGPORT: "5432", PGUSER: "postgres", PGDATABASE: "postgres"}' |
		at "$1" "umask 077; cat > $vol/secrets/$2"
}
start() { at "$1" "pg_ctl -D $vol/data -s -w -t 90 -l /tmp/postgres.log start"; }
backup() { # NAME: a base backup, its name in \$pushed
	walg "$1" "backup-push $vol/data --add-user-data '{\"arch\":\"x86_64\"}' 2>&1" > "$work/push.txt" ||
		{ cat "$work/push.txt" >&2; fail "a base backup"; }
	pushed=$(sed -n 's/.*Started backup with name \([^ ]*\).*/\1/p' "$work/push.txt")
	[ -n "$pushed" ] || { cat "$work/push.txt" >&2; fail "a base backup without a name"; }
}
backups() { walg "$1" "backup-list --json --detail 2>/dev/null" | jq -r 'map(select(.finish_time and .user_data.arch == "x86_64").backup_name) | sort | join(" ")'; }

box "$first"
config "$first" walg.json "db-$id" "$id"
at "$first" "initdb --pgdata=$vol/data --username=postgres --auth=trust --encoding=UTF8 --locale-provider=builtin \
	--locale=C.UTF-8 --wal-segsize=4 > /dev/null
cat >> $vol/data/postgresql.conf" << CONF
listen_addresses = ''
unix_socket_directories = '$vol/run'
archive_mode = on
archive_command = '/usr/local/bin/wal-g --config $vol/secrets/walg.json wal-push %p'
CONF
start "$first"
sql "$first" "CREATE TABLE t (n int, body text)"

# --- base backups, their list, and what retention leaves ---
rows=0 names=()
for _ in 1 2 3; do
	sql "$first" "INSERT INTO t SELECT g, md5(g::text) FROM generate_series(1, 1000) g"
	rows=$((rows + 1000))
	backup "$first"
	names+=("$pushed")
done
[ "$(backups "$first")" = "${names[*]}" ] || fail "the list has $(backups "$first"), not ${names[*]}"
[ "$(find "$stored/$id~/backup_reservations~" -type f | wc -l)" = 3 ] || fail "each backup reserves its name"
ok "three base backups and their list"
walg "$first" "delete retain FULL 2 --confirm > /tmp/retain.txt 2>&1 || { cat /tmp/retain.txt >&2; exit 1; }"
[ "$(backups "$first")" = "${names[*]:1}" ] || fail "retention kept $(backups "$first"), not ${names[*]:1}"
left=$(find "$stored/$id~/basebackups_005~" -path "*${names[0]}*" | wc -l)
[ "$left" = 0 ] || fail "$left files of the deleted backup are left"
oldest=$(find "$stored/$id~/wal_005~" -type f -printf '%f\n' | sort | head -n 1)
[ "${oldest:0:24}" = "${names[1]#base_}" ] || fail "the archive begins with $oldest, the oldest backup is ${names[1]}"
ok "retention: the backup and the WAL only it needed are gone"

# --- the rest of a backup that found no room; a segment is never overwritten ---
lost=base_0000000100000000000000FF
at "$first" "head -c 100000 /dev/urandom > /tmp/part"
walg "$first" "st put /tmp/part basebackups_005/$lost/tar_partitions/part_001.tar > /dev/null 2>&1"
[ -d "$stored/$id~/basebackups_005~/$lost~" ] || fail "nothing was put"
walg "$first" "st rm basebackups_005/$lost/ > /dev/null 2>&1"
[ ! -e "$stored/$id~/basebackups_005~/$lost~" ] || fail "the parts of a refused backup are left"
sql "$first" "INSERT INTO t VALUES (0, 'one for the next segment')"
rows=$((rows + 1))
sql "$first" "SELECT pg_switch_wal()" > /dev/null
for _ in $(seq 100); do
	segment=$(sql "$first" "SELECT last_archived_wal FROM pg_stat_archiver")
	[[ ! "$segment" =~ ^[0-9A-F]{24}$ ]] || break
	sleep 0.1
done
[[ "$segment" =~ ^[0-9A-F]{24}$ ]] || fail "no segment in the archive: $segment"
kept=$(cat "$stored/$id~/wal_005~/$segment".* | sha256sum)
at "$first" "mkdir /tmp/other; head -c 4194304 /dev/urandom > /tmp/other/$segment
	! wal-g --config $vol/secrets/walg.json wal-push /tmp/other/$segment > /dev/null 2>&1" || fail "another $segment was taken"
[ "$(cat "$stored/$id~/wal_005~/$segment".* | sha256sum)" = "$kept" ] || fail "$segment was overwritten"
ok "the parts of a refused backup go, a segment stays as it was"

# --- the segment being written, twice, and then the server is gone ---
tail_of_wal() {
	sql "$first" "SELECT pg_walfile_name(pg_current_wal_flush_lsn()), (pg_walfile_name_offset(pg_current_wal_flush_lsn())).file_offset" |
		{ IFS='|' read -r file offset; at "$first" "d=$vol/state/wal-tail; rm -rf \$d; mkdir -m 700 \$d
			head -c $offset $vol/data/pg_wal/$file > \$d/$file.partial; truncate -s 4194304 \$d/$file.partial
			WALG_PREVENT_WAL_OVERWRITE=false WALG_UPLOAD_CONCURRENCY=1 \
				wal-g --config $vol/secrets/walg.json wal-push \$d/$file.partial > /tmp/tail.txt 2>&1 || { cat /tmp/tail.txt >&2; exit 1; }"; }
}
for _ in 1 2; do
	sql "$first" "INSERT INTO t SELECT g, 'the last ones' FROM generate_series(1, 10) g"
	rows=$((rows + 10))
	tail_of_wal
done
[ "$(sql "$first" "SELECT failed_count FROM pg_stat_archiver")" = 0 ] || fail "the archive had failures"
at "$first" "pg_ctl -D $vol/data -s -m immediate stop"

# --- another database from it: reads the first one's backups, writes its own ---
box "$second"
config "$second" walg.json "db-$copy" "$copy"
config "$second" walg-restore.json "db-$copy.from-$id" "$id"
fetch="/usr/local/bin/wal-g --config $vol/secrets/walg-restore.json"
at "$second" "$fetch backup-fetch $vol/data LATEST > /tmp/fetch.txt 2>&1 || { cat /tmp/fetch.txt >&2; exit 1; }
	chmod 700 $vol/data; touch $vol/data/recovery.signal; cat >> $vol/data/postgresql.conf" << CONF
restore_command = '$fetch wal-fetch %f %p || $fetch wal-fetch %f.partial %p'
recovery_target_timeline = 'latest'
recovery_target_action = 'promote'
hot_standby = off
CONF
start "$second"
# pg_ctl is content with a consistent state; clients get in once the archive is replayed.
for _ in $(seq 150); do
	! sql "$second" "SELECT" > /dev/null 2>&1 || break
	sleep 0.2
done
[ "$(sql "$second" "SELECT count(*) FROM t")" = "$rows" ] || fail "$(sql "$second" "SELECT count(*) FROM t") rows came back, not $rows"
backup "$second"
[ "$(backups "$second")" = "$pushed" ] || fail "the copy's list has $(backups "$second"), not $pushed"
[ -d "$stored/$copy~/wal_005~" ] || fail "the copy archives nothing of its own"
ok "restored to the last row, and the copy backs itself up"
