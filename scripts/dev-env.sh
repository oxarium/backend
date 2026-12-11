#!/usr/bin/env bash
# Creates backend/.env with random secrets (once) and starts the local stack:
# API on http://127.0.0.1:8480, agent listener https://127.0.0.1:8490,
# Postgres on 127.0.0.1:5480 (compose project "oxarium").
set -euo pipefail
cd "$(dirname "$0")/.."

rand_b64() { head -c "$1" /dev/urandom | base64 | tr -d '\n'; }
rand_hex() { head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'; }

if [[ ! -f .env ]]; then
  umask 077
  cat > .env <<ENV
POSTGRES_PASSWORD=$(rand_hex 24)
ENCRYPTION_KEY=$(rand_b64 32)
ENCRYPTION_KEY_ID=k1
SETUP_TOKEN=$(rand_hex 24)
COOKIE_SECURE=false
ALLOWED_ORIGINS=http://localhost:5180,http://127.0.0.1:5180
PUBLIC_DASHBOARD_URL=http://localhost:5180
LOG_FORMAT=json
LOG_LEVEL=info
ENV
  echo "created .env with fresh secrets"
else
  echo "using existing .env"
fi
# Added in iteration 2 (separate database roles): append to older .env files.
for var in POSTGRES_OWNER_PASSWORD POSTGRES_APP_PASSWORD; do
  if ! grep -qE "^${var}=" .env; then
    echo "${var}=$(rand_hex 24)" >> .env
    echo "added ${var} to .env"
  fi
done

docker compose up -d --build --wait
echo
echo "API:       http://127.0.0.1:8480  (try: curl -s http://127.0.0.1:8480/v1/meta)"
echo "Agents:    https://127.0.0.1:8490  (mutual TLS; join commands come from the dashboard / POST /v1/admin/join-tokens)"
echo "Postgres:  127.0.0.1:5480 (superuser oxarium; runtime role oxarium_app, owner oxarium_owner; passwords in .env)"
echo "First-run setup token: see SETUP_TOKEN in $(pwd)/.env"
