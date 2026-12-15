#!/bin/sh
# Fetches DuckDB's released static libraries (pinned version and SHA-256) into
# .duckdb/<version>/<libc>/ and prints the environment cargo needs. DuckDB is never
# compiled from source here or in CI (contract/insights.md "Build and release").
#   scripts/duckdb-lib.sh [gnu|musl]     default: gnu
set -eu
VERSION=v2.0.1
LIBC=${1:-gnu}
case "$LIBC" in
  gnu)  ASSET=duckdb-static-libs-linux-amd64.tar.gz;      SHA=2d5655fd5948dfb0cd16df5fc8f7cdf0b37948374cf0629af995cf4a5e3a4c82 ;;
  musl) ASSET=duckdb-static-libs-linux-amd64-musl.tar.gz; SHA=16b18b670cc6e4c8b9cc6d5716dbb7eb76ec4c1043c022fe01d4e15cae0fd601 ;;
  *) echo "usage: $0 [gnu|musl]" >&2; exit 2 ;;
esac
HERE=$(cd "$(dirname "$0")/.." && pwd)
DIR="$HERE/.duckdb/$VERSION/$LIBC"
if [ ! -f "$DIR/libduckdb_static.a" ]; then
  mkdir -p "$DIR"
  TAR="$HERE/.duckdb/$VERSION/$ASSET"
  [ -f "$TAR" ] || curl -sSfL -o "$TAR" "https://github.com/duckdb/duckdb/releases/download/$VERSION/$ASSET"
  echo "$SHA  $TAR" | sha256sum -c - >&2
  tar -xzf "$TAR" -C "$DIR"
fi
echo "DUCKDB_LIB_DIR=$DIR"
echo "DUCKDB_INCLUDE_DIR=$DIR"
echo "DUCKDB_STATIC=1"
