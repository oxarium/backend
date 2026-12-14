#!/usr/bin/env bash
# Runs the full test suite against the compose Postgres (127.0.0.1:5480).
# To leave the development stack alone, use a second compose project:
#   COMPOSE_PROJECT_NAME=oxarium-betest OXARIUM_POSTGRES_PORT=5582 scripts/test.sh
# (started here when it is not running; remove it with
#  COMPOSE_PROJECT_NAME=oxarium-betest docker compose down -v).
# A second project's Postgres keeps its data in memory without fsync
# (compose.test.yaml). The schema is migrated once into a template
# (oxarium_test_template_*, kept between runs); each test copies it into its
# own database (oxarium_test_*). The database tests' fake router also creates
# oxdb_* databases and oxr_* roles. Leftovers are dropped first.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ -f .env ]] || { echo "no .env: run scripts/dev-env.sh first" >&2; exit 1; }
POSTGRES_PASSWORD=$(grep -E '^POSTGRES_PASSWORD=' .env | cut -d= -f2-)
export TEST_DATABASE_URL="postgres://oxarium:${POSTGRES_PASSWORD}@127.0.0.1:${OXARIUM_POSTGRES_PORT:-5480}/postgres"
# Only a second project is started from here; the development stack is never touched.
if [[ -n "${COMPOSE_PROJECT_NAME:-}" && "$COMPOSE_PROJECT_NAME" != oxarium ]]; then
  export COMPOSE_FILE=compose.yaml:compose.test.yaml
  docker compose up -d --wait postgres >/dev/null 2>&1
  # Pebble for tests/acme.rs; without it that test is skipped.
  if docker compose up -d pebble >/dev/null 2>&1; then
    acme_port=$(docker compose port pebble 14000 | cut -d: -f2)
    management_port=$(docker compose port pebble 15000 | cut -d: -f2)
    export TEST_ACME_CA_FILE="$PWD/target/pebble.minica.pem"
    docker compose cp pebble:/test/certs/pebble.minica.pem "$TEST_ACME_CA_FILE" >/dev/null 2>&1
    export TEST_ACME_DIRECTORY_URL="https://localhost:${acme_port}/dir"
    export TEST_ACME_MANAGEMENT_URL="https://localhost:${management_port}"
  fi
fi

docker compose exec -T postgres psql -U oxarium -d postgres -Atc \
  "SELECT 'DROP DATABASE IF EXISTS \"' || datname || '\" WITH (FORCE);' FROM pg_database
   WHERE (datname LIKE 'oxarium_test_%' OR datname LIKE 'oxdb_%') AND NOT datistemplate" \
  | docker compose exec -T postgres psql -U oxarium -d postgres -q >/dev/null
docker compose exec -T postgres psql -U oxarium -d postgres -Atc \
  "SELECT 'DROP ROLE IF EXISTS \"' || rolname || '\";' FROM pg_roles WHERE rolname LIKE 'oxr\\_%'" \
  | docker compose exec -T postgres psql -U oxarium -d postgres -q >/dev/null

if [[ $# -gt 0 ]]; then cargo test "$@"; else cargo test --all-targets; fi
