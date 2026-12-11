#!/usr/bin/env bash
# Runs the full test suite against the compose Postgres (127.0.0.1:5480).
# Each test creates its own database (oxarium_test_*); leftovers are dropped first.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ -f .env ]] || { echo "no .env: run scripts/dev-env.sh first" >&2; exit 1; }
POSTGRES_PASSWORD=$(grep -E '^POSTGRES_PASSWORD=' .env | cut -d= -f2-)
export TEST_DATABASE_URL="postgres://oxarium:${POSTGRES_PASSWORD}@127.0.0.1:5480/postgres"

docker compose exec -T postgres psql -U oxarium -d postgres -Atc \
  "SELECT 'DROP DATABASE IF EXISTS \"' || datname || '\";' FROM pg_database WHERE datname LIKE 'oxarium_test_%'" \
  | docker compose exec -T postgres psql -U oxarium -d postgres -q >/dev/null

if [[ $# -gt 0 ]]; then cargo test "$@"; else cargo test --all-targets; fi
