#!/bin/sh
# Records the GoTrue side of the conformance suite: a throwaway GoTrue
# v2.200.0 (default configuration, but a magic-link mail that carries the code
# too, recovery codes and passkeys on; mail to a sink) with its own Postgres on a
# private Docker network, published on 127.0.0.1 only. Runs run.mjs against
# it and writes the recording to $OUT (default: gotrue-v2.200.0.json beside
# this script). Removes every container and the network it made, also on
# failure. Needs docker, node and `npm ci --ignore-scripts` in this folder.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
name=${CONFORMANCE_NAME:-oxa-conformance-$$}
out=${OUT:-$here/gotrue-v2.200.0.json}
gotrue_image=supabase/gotrue:v2.200.0@sha256:d802683e59043f37d2e08be01cdbdc496f0003d971b0baff6963060180cc601e
postgres_image=postgres:18@sha256:768da55bc59463b98ff61568830df30af8bd092a37cd58b96de65ce3ceb8b2a1
node_image=node:22-alpine@sha256:2dcba0c1231f6aeb65339ab6c76a46f4c1e5f697de5a48243abdcbf50edbc498
callback=https://app.example.test/auth/callback

cleanup() {
	status=$?
	if [ "$status" -ne 0 ]; then
		# GoTrue's own log, with the throwaway secrets masked.
		docker logs --tail 60 "$name-auth" 2>&1 | sed -e "s/${db_password:-^$}/***/g" -e "s/${jwt_secret:-^$}/***/g" >&2 || true
	fi
	docker rm -f "$name-auth" "$name-db" "$name-mail" >/dev/null 2>&1 || true
	docker network rm "$name" >/dev/null 2>&1 || true
}
# Throwaway secrets, made fresh per run and never written down.
db_password=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
jwt_secret=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
trap cleanup EXIT
trap 'exit 130' INT TERM
jwt() {
	JWT_SECRET=$jwt_secret ROLE=$1 node -e '
		const c = require("node:crypto");
		const b = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
		const body = b({ alg: "HS256", typ: "JWT" }) + "." + b({ iss: "supabase", role: process.env.ROLE, iat: 1, exp: 4102444800 });
		process.stdout.write(body + "." + c.createHmac("sha256", process.env.JWT_SECRET).update(body).digest("base64url"));'
}
anon_key=$(jwt anon)
service_key=$(jwt service_role)

docker network create --internal=false "$name" >/dev/null
docker run -d --name "$name-db" --network "$name" --memory 512m \
	-e POSTGRES_PASSWORD="$db_password" "$postgres_image" >/dev/null
docker run -d --name "$name-mail" --network "$name" --memory 128m --read-only \
	-v "$here/smtp-sink.mjs:/sink.mjs:ro" -p 127.0.0.1::8025 \
	"$node_image" node /sink.mjs >/dev/null

for _ in $(seq 60); do
	docker exec "$name-db" pg_isready -U postgres -q 2>/dev/null && break
	sleep 1
done
# GoTrue names its tables without a schema: its role finds them through the
# search path, as Supabase's own auth role does.
docker exec "$name-db" psql -U postgres -q -c 'CREATE SCHEMA IF NOT EXISTS auth' \
	-c 'ALTER ROLE postgres SET search_path = auth, public' >/dev/null

# Port first, so the links in GoTrue's mail point at the published address.
port=$(node -e 'const s=require("node:net").createServer().listen(0,"127.0.0.1",()=>{console.log(s.address().port);s.close()})')
docker run -d --name "$name-auth" --network "$name" --memory 256m --read-only \
	-p "127.0.0.1:$port:9999" \
	-e GOTRUE_API_HOST=0.0.0.0 -e PORT=9999 \
	-e API_EXTERNAL_URL="http://127.0.0.1:$port/auth/v1" \
	-e GOTRUE_DB_DRIVER=postgres \
	-e GOTRUE_DB_DATABASE_URL="postgres://postgres:$db_password@$name-db:5432/postgres?sslmode=disable" \
	-e GOTRUE_SITE_URL=https://app.example.test \
	-e GOTRUE_URI_ALLOW_LIST="$callback" \
	-e GOTRUE_JWT_SECRET="$jwt_secret" \
	-e GOTRUE_MFA_RECOVERY_CODES_ENROLL_ENABLED=true -e GOTRUE_MFA_RECOVERY_CODES_VERIFY_ENABLED=true \
	-e GOTRUE_PASSKEY_ENABLED=true -e GOTRUE_WEBAUTHN_RP_ID=app.example.test \
	-e GOTRUE_WEBAUTHN_RP_DISPLAY_NAME=Conformance -e GOTRUE_WEBAUTHN_RP_ORIGINS=https://app.example.test \
	-e GOTRUE_SMTP_HOST="$name-mail" -e GOTRUE_SMTP_PORT=2525 \
	-e GOTRUE_SMTP_ADMIN_EMAIL=noreply@example.test \
	-e GOTRUE_MAILER_TEMPLATES_MAGIC_LINK="http://$name-mail:8025/template" \
	-e GOTRUE_MAILER_TEMPLATES_CONFIRMATION="http://$name-mail:8025/template" \
	-e GOTRUE_MAILER_TEMPLATES_RECOVERY="http://$name-mail:8025/template" \
	-e GOTRUE_MAILER_TEMPLATES_EMAIL_CHANGE="http://$name-mail:8025/template" \
	-e GOTRUE_MAILER_TEMPLATES_REAUTHENTICATION="http://$name-mail:8025/template" \
	-e GOTRUE_MAILER_TEMPLATES_INVITE="http://$name-mail:8025/template" \
	"$gotrue_image" >/dev/null

base="http://127.0.0.1:$port"
for _ in $(seq 60); do
	curl -fsS "$base/health" >/dev/null 2>&1 && break
	sleep 1
done
curl -fsS "$base/health" >/dev/null

email_pw=ana@example.test
password='a long and unusual pass'
made=$(curl -sS --fail-with-body -X POST "$base/admin/users" \
	-H "Authorization: Bearer $service_key" -H 'content-type: application/json' \
	-d "{\"email\":\"$email_pw\",\"password\":\"$password\",\"email_confirm\":true}") || {
	echo "creating the password user failed: $made" >&2
	exit 1
}

email_code=citra@example.test
made=$(curl -sS --fail-with-body -X POST "$base/admin/users" \
	-H "Authorization: Bearer $service_key" -H 'content-type: application/json' \
	-d "{\"email\":\"$email_code\",\"email_confirm\":true}") || {
	echo "creating the code user failed: $made" >&2
	exit 1
}

mail_port=$(docker port "$name-mail" 8025/tcp | head -1 | sed 's/.*://')
cd "$here"
TARGET=gotrue SB_URL="$base" SB_KEY="$anon_key" SERVICE_KEY="$service_key" \
	MAIL_URL="http://127.0.0.1:$mail_port/mail" CALLBACK="$callback" \
	PASSWORD="$password" EMAIL_PW="$email_pw" EMAIL_CODE="$email_code" OUT="$out" node run.mjs
echo "recorded $out"
