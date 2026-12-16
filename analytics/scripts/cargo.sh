#!/bin/sh
# cargo with DuckDB's static libraries: scripts/cargo.sh build|test|clippy …
set -eu
HERE=$(cd "$(dirname "$0")/.." && pwd)
eval "$(sh "$HERE/scripts/duckdb-lib.sh" "${DUCKDB_LIBC:-gnu}" | sed 's/^/export /')"
cd "$HERE"
exec cargo "$@"
