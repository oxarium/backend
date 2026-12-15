#!/bin/sh
# cargo with DuckDB's static libraries: scripts/cargo.sh build|test|clippy …
# (through briefs/rust.sh on the shared machine).
set -eu
HERE=$(cd "$(dirname "$0")/.." && pwd)
eval "$(sh "$HERE/scripts/duckdb-lib.sh" "${DUCKDB_LIBC:-gnu}" | sed 's/^/export /')"
cd "$HERE"
exec cargo "$@"
