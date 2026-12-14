# Oxarium control plane API (iteration 4: compute and deploy, slice 1)

Rust implementation of `../contract/openapi.yaml`, `../contract/fleet-protocol.md`,
`../contract/database.md` and (slice 1: pre-built images) `../contract/compute.md`:
accounts with TOTP MFA (required for owners, admins and operators), workspaces, roles and
invitations, projects and environments, write-only encrypted environment variables, API tokens
for agents, approvals for agent changes to production, an append-only audit log, and the
**fleet**: instance operators, a mutual-TLS agent listener with its own CA, join tokens, node
lifecycle (cordon, drain, remove), health, a desired-state long-poll fan-out and a scheduler
for system workloads; and **managed Postgres**: one database per environment plus a Workspace
DB, placed on `db-free` / `db-paid` nodes, managed `DATABASE_URL` variables, control-plane
generated SCRAM credentials, DB routers fed by a routes long-poll, backups with point-in-time
restore, make-before-break restore / move / tier change, temporary logins, an SQL console,
schema browser and a WebSocket tunnel for the CLI; and **compute**: services, deployments of
pre-built images released make-before-break onto `compute` nodes behind HTTP routers fed by a
routes long-poll, with rollback, promote, restart, cron runs and approvals for agents on
production (see "Compute and deploy").

Stack: Rust 1.100 (edition 2024), axum 0.8 on hyper 1 (HTTP/1.1 only), tokio, sqlx 0.9 +
Postgres 18, rustls 0.23 (TLS 1.3, ring), rcgen 0.14 + x509-parser 0.18 (fleet CA), Argon2id,
XChaCha20-Poly1305, totp-rs, governor, tracing (JSON), mimalloc; iteration 3 adds axum `ws`
(tungstenite), rusty-s3 (SigV4 signing only) and a ~500-line Postgres wire client of its own;
iteration 4 adds `toml` 1.2 (parse only: `oxarium.toml`, at most 64 KiB, into a strict set of
keys; pulls in `toml_parser`, `toml_datetime`, `serde_spanned`, `winnow`; no advisories).
Static musl binary on a `scratch` image.

## Run it

```sh
scripts/dev-env.sh        # creates .env with random secrets (once), then docker compose up -d --build --wait
curl -s http://127.0.0.1:8480/v1/meta
```

- Ports (all bound to 127.0.0.1):

  | port | what |
  | --- | --- |
  | 8480 | public API (HTTP; put TLS in front in production) |
  | 8490 | agent listener (TLS 1.3, mutual TLS; container port 8443) |
  | 5480 | Postgres (`oxarium` superuser for maintenance/tests; the API uses `oxarium_app`, migrations `oxarium_owner`) |
  | 8481 / 8484 + 8494 / 8485 + 8495 | only while `scripts/loadtest.sh` / `scripts/fleet-scaletest.sh` / `scripts/db-scaletest.sh` run |
- Compose project `oxarium`: `postgres`, the one-shot `db-roles` (creates/updates the two roles
  from `scripts/db-roles.sql`, idempotent) and `backend`. Older `.env` files get the two new
  role passwords appended by `scripts/dev-env.sh`.
- First run: `GET /v1/meta` reports `setup_required: true`; `POST /v1/auth/setup` needs the
  `SETUP_TOKEN` from `.env` (if `SETUP_TOKEN` is unset, the server generates one and logs it
  once at startup).
- Development settings: `COOKIE_SECURE=false` (cookie `sid`), CORS/CSRF allow
  `http://localhost:5180` and `http://127.0.0.1:5180`, invitation links point at
  `http://localhost:5180/invite/{token}`.
- `docker compose logs -f backend` for JSON logs; `docker compose down` to stop
  (`down -v` also deletes the database volume).

Without Docker: `cargo run` with the variables below exported (Postgres 18 required; the
schema is migrated at startup).

## Configuration

All variables are read once and validated at startup; every problem is reported together.

| Variable | Default | Meaning |
| --- | --- | --- |
| `DATABASE_URL` | required | runtime role, DML only: `postgres://user:pass@host:5432/db` (TLS via `?sslmode=require`) |
| `MIGRATION_DATABASE_URL` | unset | schema owner: runs migrations, then grants the runtime role (see "Database roles"); unset = `DATABASE_URL` does both, with a warning |
| `ENCRYPTION_KEY` | required | base64 of 32 random bytes (`head -c 32 /dev/urandom \| base64`) |
| `ENCRYPTION_KEY_ID` | `k1` | id stored with every ciphertext (`[a-z0-9_-]{1,16}`) |
| `ENCRYPTION_PREVIOUS_KEYS` | empty | `id:base64,...` old keys still accepted for decryption (rotation) |
| `BIND_ADDR` | `0.0.0.0:8080` | listen address |
| `ALLOWED_ORIGINS` | empty | exact origins for CORS (with credentials) and CSRF |
| `PUBLIC_DASHBOARD_URL` | first allowed origin | base of invitation links; its origin is also CSRF-allowed |
| `COOKIE_SECURE` | `true` | `__Host-sid` + `Secure` + HSTS; `false` only for local HTTP (`sid`) |
| `SETUP_TOKEN` | generated + logged once | first-run setup secret (16–128 chars) |
| `TRUSTED_PROXIES` | empty | IPs/CIDRs whose `X-Forwarded-For` is honoured; also sent to HTTP routers (`trusted_proxies` of the routes snapshot) |
| `REQUEST_TIMEOUT_SECS` | `30` | per-request timeout (`503`) |
| `DB_MAX_CONNECTIONS` | `5` | pool size; idle connections close after 60 s (one stays). Raise it for busy installs |
| `API_MAX_IN_FLIGHT` | `256` | `/v1/*` requests in progress at once; more are answered `503 overloaded` at once (see "Load shedding") |
| `PASSWORD_HASH_CONCURRENCY` | `1` | concurrent Argon2id hashes (~7 MiB each); 16 more may wait per slot, then `503` |
| `DASHBOARD_DIR` | empty | serve a built SPA from this directory (index fallback) |
| `LOG_FORMAT` | `json` | `json` or `pretty` |
| `LOG_LEVEL` (or `RUST_LOG`) | `info` | `info`, `warn,oxarium_backend=debug`, ... |
| `ACCESS_LOG` | `true` | one line per request (method, route template, status, latency, request id) |
| `TOTP_ISSUER` | `Oxarium` | issuer in `otpauth://` URIs |
| `REQUIRE_MFA` | `true` | WS-04: owners/admins/operators must turn on TOTP before changing anything; `false` logs a warning |
| `AGENT_BIND_ADDR` | `0.0.0.0:8443` | agent listener (must differ from `BIND_ADDR`'s port) |
| `AGENT_PUBLIC_HOSTS` | `localhost,127.0.0.1` | names/IPs in the listener's server certificate (≤ 32) |
| `AGENT_PUBLIC_URL` | `https://<first host>:<port>` | written into join commands; host must be in `AGENT_PUBLIC_HOSTS` |
| `AGENT_JOIN_RATE_PER_MINUTE` | `30` | joins per source IP per minute (burst of the same size) |
| `AGENT_MAX_CONNECTIONS` | `10000` | concurrent agent connections; lowered at startup to the open-files limit minus 256 (kept for the API and database). The binary raises its open-files soft limit to the hard limit (Docker: 1024 → 524288) |
| `AGENT_MAX_IN_FLIGHT` | `128` | `/agent/v1/*` requests in progress at once (waiting long-polls do not count); more are answered `503 overloaded` |
| `FLEET_OVERLAY_CIDR` | `10.90.0.0/16` | one overlay `/32` per node, never reused |
| `FLEET_INSTANCE_CIDR` | `10.96.0.0/12` | one instance `/24` per node, never reused; must not overlap |
| `POSTGRES_IMAGE`, `ROUTER_IMAGE` | empty | images for database instances and the `db-router` system workload (`registry/name:tag[@sha256:…]`). Databases are offered (`databases` in `/v1/meta` `features`) only when both and `BACKUP_S3_*` are set; otherwise database endpoints answer `409 database_not_ready` |
| `ROUTER_REPLICAS` | `1` | replicas of the `db-router` system workload (`edge` pool), 0–100 |
| `ROUTER_CONTROL_PORT` | `7432` | port of the routers' `control` listener the API dials (console, schema, tunnel); routers listen on 7432, so change it only behind a port mapping |
| `BACKUP_S3_ENDPOINT`, `BACKUP_S3_BUCKET`, `BACKUP_S3_ACCESS_KEY_ID`, `BACKUP_S3_SECRET_ACCESS_KEY` | empty | one S3 bucket for all backups (`databases/<id>/…`); all four or none |
| `BACKUP_S3_REGION` | `us-east-1` | SigV4 region |
| `BACKUP_S3_FORCE_PATH_STYLE` | `true` | `http://host/bucket/key` URLs; `false` for virtual-hosted style |
| `DB_FREE_CPU_MILLIS` / `_MEMORY_MB` / `_QUOTA_MB` / `_SLEEP_AFTER_S` | `250` / `256` / `1024` / `600` | free tier (`db-free` pool); `SLEEP_AFTER_S` is 60–86400 or `never` |
| `DB_PAID_CPU_MILLIS` / `_MEMORY_MB` / `_QUOTA_MB` / `_SLEEP_AFTER_S` | `1000` / `1024` / `10240` / `never` | paid tier (`db-paid` pool) |
| `APPS_DOMAIN`, `HTTP_ROUTER_IMAGE` | empty | default hostnames are `<service>-<project ref>.<APPS_DOMAIN>`; image of the `http-router` system workload. Compute is offered (`compute` in `/v1/meta` `features`) only when both are set; otherwise compute endpoints answer `409 compute_not_ready` |
| `HTTP_ROUTER_REPLICAS` | `1` | replicas of the `http-router` system workload (`edge` pool, host network), 0–100 |
| `APPS_TLS_CERT_FILE`, `APPS_TLS_KEY_FILE` | empty | the operator's certificate for `*.<APPS_DOMAIN>` (PEM; both or none; needs `APPS_DOMAIN`). Checked at startup, stored with the key sealed, served to routers |
| `COMPUTE_SANDBOX` | `gvisor` | sandbox of tenant containers: `gvisor` or `runc`. Operators can set `runc` per service only when this is `runc` |
| `APP_FREE_CPU_MILLIS` / `_MEMORY_MB` / `_SLEEP_AFTER_S` | `250` / `256` / `300` | free tier: exactly this size, 1 replica, sleeps after at most this idle time (`never` = no sleep) |
| `APP_PAID_CPU_MILLIS` / `_MEMORY_MB` / `_SLEEP_AFTER_S` | `500` / `512` / `never` | paid tier defaults |
| `APP_PAID_MAX_CPU_MILLIS` / `_MAX_MEMORY_MB` / `_MAX_REPLICAS` | `4000` / `8192` / `10` | what a paid service may ask for |
| `APP_STATIC_CPU_MILLIS` / `_MEMORY_MB` | `50` / `32` | size of a service with the `static` runtime |
| `COMPUTE_DRAIN_S` | `30` | seconds an old instance keeps in-flight requests after a release switched (0–300) |
| `REGISTRY_HOST` | empty | the instance's registry (`host[:port]`); enables `GET /v1/registry/token`, `GET /v1/registry/jwks` and pull tokens in instance specs |
| `IMAGE_RETENTION` | `10` | successful deployments per environment whose images are kept (1–100) |
| `PREVIEW_LIMIT` | `10` | preview environments a project may have (0–100) |
| `BUILDER_IMAGE` | — | The builder image; with `REGISTRY_HOST` and `BACKUP_S3_*` it makes builds possible |
| `STATIC_BASE_IMAGE` | — | Image static services are built on |
| `BUILD_MEMORY_MB` / `BUILD_CPU_MILLIS` | by location | Limits of a build (builder: 4096 / 2000; system: 384 / 1000) |
| `BUILD_TIMEOUT_S` | `900` | Wall time of a build |
| `BUILD_RATE_PER_HOUR` | `10` | Builds tokens may start per workspace and hour |
| `GITHUB_URL` | `https://github.com` | GitHub's web address (GitHub Enterprise) |
| `GITHUB_API_URL` | `https://api.github.com` | GitHub's API address |
| `PUBLIC_API_URL` | the dashboard's URL | Where GitHub reaches this API (webhook URL in the app manifest) |
| `VERCEL_API_URL` | `https://api.vercel.com` | Vercel's REST API for imports (`migration.md`); an http(s) URL, reached through the outbound client (a stand-in must be in `OUTBOUND_ALLOW_HOSTS`) |
| `LOG_RETENTION_DAYS` | `7` | Days runtime logs are kept in object storage |
| `DNS_RESOLVER_URL` | `https://cloudflare-dns.com/dns-query` | DNS-over-HTTPS endpoint with JSON answers; checks the records of custom domains |
| `OUTBOUND_ALLOW_HOSTS` | empty | `host[:port]` list exempt from the outbound address check (also over plain `http`): a registry on the operator's own network |
| `RELEASE_COMMAND_TIMEOUT_S` | `900` | how long a deployment's release command may run (1–3600) |
| `BUILD_ON_SYSTEM_NODE` | `false` | builds may run on `system` nodes when there is no `builder` node |
| `AUTH_DOMAIN` | empty | end-user sign-in (iteration 5): sign-in hosts are `<workspace slug>.<AUTH_DOMAIN>`. `auth` is in `/v1/meta` `features` only with it set and databases and compute available; otherwise the auth endpoints answer `409 auth_not_ready` |
| `AUTH_BIND_ADDR` | `0.0.0.0:8081` | the auth runtime's listener (plain HTTP behind the HTTP router; started only with `auth` available) |
| `AUTH_UPSTREAMS` | the listener's address (`127.0.0.1` for `0.0.0.0`) | where HTTP routers reach the auth runtime: comma-separated `ip:port`, at most 16 (the `auth` platform service's upstreams) |
| `AUTH_TLS_CERT_FILE` / `AUTH_TLS_KEY_FILE` | empty | the operator's PEM certificate and key for `*.<AUTH_DOMAIN>` (set together); stored sealed like the `APPS_TLS_*` one and served for the sign-in hosts |
| `MAIL_SMTP_URL` | empty | the instance's sender for sign-in emails: `smtp://[user:pass@]host[:587]` (STARTTLS required), `smtps://…[:465]` (implicit TLS), `smtp://host:port?tls=none` (a local catcher only) |
| `MAIL_FROM` | empty | sender address of `MAIL_SMTP_URL` (`Name <address>`); required with it |
| `MAIL_CAPTURE` | `off` | `on` (development, tests): messages are kept in memory instead of sent |

`.env.example` documents the same set. `oxarium-backend healthcheck` probes `GET /healthz` on
`BIND_ADDR` (used by the image's `HEALTHCHECK`, since the image has no shell).

## Architecture

```
src/
  main.rs        serve | healthcheck | version; tokio runtime; mimalloc; both listeners
  server.rs      hyper http1 accept loop: header timeout/limits, peer address, graceful drain
  http/          router + middleware + extractors + thin handlers + SPA
  service/       business rules, transactions, audit events (one module per area; admin.rs)
  repo/          SQL only (static queries, bind parameters; fleet.rs, workloads.rs, operators.rs)
  fleet/         listener.rs (TLS accept loop, /agent/v1 router), agent.rs (join, renewal,
                 long-poll, reports), pki.rs (CA, CSRs, certificates), tls.rs (rustls config,
                 client verifier, rotating server cert), hub.rs (generation fan-out, LISTEN),
                 scheduler.rs (pure placement + apply), health.rs, ipam.rs, model.rs
  db/            managed databases: controller.rs (lifecycle state machines, runs in the
                 scheduler pass), spec.rs (postgres instance specs, secret injection),
                 routes.rs (routes snapshot + long-poll for DB routers), scram.rs (verifiers,
                 ClientKeys), control.rs (mTLS client of the routers' control listener),
                 pgwire.rs (protocol 3.0 client), console.rs (SQL console, schema browser),
                 tunnel.rs (WebSocket relay), s3.rs (backup retention), migrations.rs (system
                 migrations), model.rs (API types)
  compute/       compute and deploy: config.rs (oxarium.toml, ServiceConfig, cron expressions),
                 hostnames.rs, spec.rs (app instance specs, secret injection), release.rs
                 (release state machine, pure), controller.rs (deployments and steady state,
                 runs in the scheduler loop), routes.rs (routes snapshot + long-poll for HTTP
                 routers, router reports), model.rs (API types)
  policy.rs      the single authorization table (role, token rule, reach per action)
  error.rs       AppError -> RFC 9457 problem+json (stable `code`, `errors[]`, `request_id`)
  config.rs      env parsing/validation      crypto.rs   tokens, hashing, AEAD keyring
  password.rs    Argon2id on spawn_blocking behind a semaphore
  totp.rs, ratelimit.rs, cache.rs, state.rs, jobs.rs, telemetry.rs, models.rs, domain.rs
migrations/0001_init.sql   schema, indexes, append-only audit triggers (embedded, run at startup)
migrations/0002_*.sql      operators, approval reasons, oxarium_grant_runtime(); 0003_fleet.sql: fleet tables
migrations/0004_*.sql      databases, roles, sessions, volumes, backups, router reports, approvals for databases
migrations/0005_compute.sql  project refs, services, runtimes, deployments, app instances, cron runs,
                           certificates, HTTP router stats, the attention queue
```

**Request path.** Middleware, outermost first: `envelope` (request id, problem+json
rendering of every error including router 405s, timeouts and panics, security headers,
access log) → `CatchPanicLayer` → CORS → CSRF → change reason → in-flight cap → body limit →
timeout → route. Handlers only
extract and call one service function. Services load the resource, resolve the caller's
`Access` for its workspace (`policy::workspace_access`, `404` if not a member or another
workspace), ask the policy (`require` / `require_in_project`), and run the change plus its audit
event in one transaction.

**Load shedding.** Each listener caps the requests in progress (`API_MAX_IN_FLIGHT` for
`/v1/*`, `AGENT_MAX_IN_FLIGHT` for `/agent/v1/*`; probes and dashboard files are not counted).
A request that finds the cap full is answered at once with `503 overloaded` and a jittered
`Retry-After` (2–6 s) instead of queueing, so memory stays flat when Postgres stalls and
requests would otherwise pile up waiting for pool connections. Long-polls give their slot back
while they wait and take one again (waiting up to 10 s) when they have a snapshot to build. A
`GET`/`HEAD` that got no pool connection within the 5 s acquire timeout is also `503
overloaded`; an unsafe API request stays `500` (it may have committed before a later read timed
out, and the contract lets clients retry `503`s). On the agent listener every such request is
`503 overloaded`: agents treat all `5xx` alike (fleet-protocol.md). Shed requests are summarized in one `WARN` line per
10 s, and the access log writes `503`s at `WARN`. The node agent backs off on `503`
(exponential 1–60 s with jitter, at least `Retry-After`).

**Authentication.** `Authorization: Bearer oxt_...` (takes precedence) or the session cookie.
Both are 256-bit random values stored as SHA-256. Lookups are cached for 5 s per instance; any
revocation on this instance (logout, session revoke, password change, token revoke, role change,
member removal, project/workspace deletion) removes the cached entries, with an epoch counter so a
lookup racing a revocation cannot re-insert a stale entry. `last_seen_at` / `last_used_at` are
written at most once per minute, off the request path.

**Authorization.** `policy.rs` has one row per action. Humans need a minimum role. Tokens are
denied on human-only actions (`/v1/me/*`, workspace creation and administration, token
management, project deletion, approval decisions) and otherwise need a scope; effective scopes
are the token's scopes intersected with what the creator's current role may grant. Tokens pinned
to a project get `404` for other projects and filtered listings.

**Secrets.** Variable values are sealed with XChaCha20-Poly1305 using AAD
`variable/v1/{environment_id}/{key}` and stored with a key id; there is no API to read them.
A token's change to a production variable is stored as an approval whose value is sealed to the
approval id; approving re-seals it to the variable inside the same transaction that locks the
approval, re-checks pending/unexpired, applies the change, and wipes the pending value. TOTP
secrets are sealed to the account id.

**Data.** UUIDv7 ids everywhere, keyset pagination (`id < cursor ORDER BY id DESC`, opaque
base64url cursors), indexes for every list and filter path, constraint names mapped to `409`s,
no N+1 queries (counts via correlated subqueries / single aggregate query). The audit table has
no foreign keys (history survives deletions) and triggers reject `UPDATE`, `DELETE` and
`TRUNCATE`.

**Background jobs** (every 60 s): expire pending approvals (writing `approval.expired` events),
purge expired sessions and MFA tickets, prune rate limiter and cache state. Reads also report
overdue approvals as `expired` immediately, and deciding one expires it first.

### Behaviour the contract leaves open (decisions)

- CSRF checks apply to **every** unsafe request without a bearer token, including the
  unauthenticated `setup`, `login`, `login/mfa`, `logout` and `invitations/{token}/accept`
  (stricter than "cookie-authenticated"). Browsers always send `Origin` on these requests.
- `PUT /v1/environments/{id}/variables/{key}` accepts bodies up to 256 KiB (all other routes
  64 KiB): a 32 KiB value can grow up to 6x when JSON-escaped. The value itself is limited to
  32 768 bytes (`422 value too_long`).
- A body with a non-JSON `Content-Type` on a bearer request is `415` with code `bad_request`.
  Malformed JSON is `400 bad_request`; wrong field types are `422 validation_failed` with the
  field path.
- Ids in paths that are not UUIDs are `404 not_found`; bad `limit` / `cursor` / filters are `422`.
- `Workspace.role` for a token caller is the narrowest role whose grantable scopes cover the
  token's effective scopes (viewer ⊂ developer ⊂ admin; `members:read` is a viewer scope).
  `GET /v1/auth/token` returns the same role and the token's effective scopes; cookie sessions
  get `404` there.
- Tokens calling human-only endpoints get `403 forbidden` (an invalid token gets `401`), except
  `/v1/admin/*`, which answers `404` to tokens and non-operators alike.
- WS-04: bearer requests are never answered with `mfa_setup_required`; the rule applies to
  cookie sessions of accounts with `mfa_required: true` on unsafe methods outside `/v1/auth/*`,
  `/v1/me[/*]` and `/v1/invitations/*`.
- `X-Change-Reason` is read on unsafe methods only; a repeated header or one that is not UTF-8
  or longer than 500 characters after stripping control characters and trimming is
  `422 validation_failed` (field `X-Change-Reason`); blank means no reason.
- Invitations: inviting an existing member is `409 email_taken`, a second open invitation for
  the same email is `409 conflict`; inviting an owner requires owner. Accepting while signed in
  as a different account, or with an existing account while signed out, is `409 sign_in_required`.
- Workspace slugs are global and get a random suffix on collision; project slugs are derived
  from the name (renaming re-derives it, `409 name_taken` on collision).
- MFA: an unknown/expired/used ticket is `401 session_expired`; a wrong code is
  `401 mfa_invalid`, and a ticket is burned after 5 wrong codes.
- Account security events (login, failed login, MFA changes, password change, session revoke)
  are written to the audit log of every workspace the account belongs to.

## Database roles

The API never needs DDL at runtime. With `MIGRATION_DATABASE_URL` set, startup connects as the
schema owner, applies the embedded migrations, then runs `oxarium_grant_runtime(<runtime role>)`
(migration 0002): `USAGE` on schema `public` (no `CREATE`), `SELECT/INSERT/UPDATE/DELETE` on the
application tables, only `SELECT/INSERT` on `audit_events`, nothing on `_sqlx_migrations`, no
`TRUNCATE`/`REFERENCES`/`TRIGGER` anywhere. The audit triggers stay as a second layer. Startup
warns if `MIGRATION_DATABASE_URL` is unset (single role), if both URLs use the same role, or if
the runtime role is a superuser.

- Compose: `db-roles` runs `scripts/db-roles.sql` as the bootstrap superuser before the API
  starts (every `up`; idempotent): creates/updates `oxarium_owner` and `oxarium_app` (no superuser,
  createdb, createrole, replication, bypassrls), makes `oxarium_owner` the database owner and moves
  ownership of existing objects to it (upgrades from the single-role setup of iteration 1).
- Self-hosting: run the same script once per deploy with your superuser
  (`psql ... -v owner_password=... -v app_password=... -f scripts/db-roles.sql`), or create
  equivalent roles yourself, then set `MIGRATION_DATABASE_URL` (owner) and `DATABASE_URL`
  (runtime). Managed Postgres without a superuser: run it as the database owner.

## Fleet (iteration 2)

**Agent listener** (`AGENT_BIND_ADDR`, separate from the public API): rustls, TLS 1.3 only, ALPN
`http/1.1`, HTTP/1.1, 1 MiB bodies, 75 s request timeout (long-polls wait up to 60 s), 10 s
handshake timeout, 5 s idle keep-alive (below the 10 s report interval, so between reports a node
holds only its long-poll connection; the agent must expect closed idle connections), `AGENT_MAX_CONNECTIONS` cap, `AGENT_MAX_IN_FLIGHT` cap (load shedding), no session tickets,
problem+json errors with `X-Request-Id`. Client certificates are verified against the fleet CA
when presented; only `POST /agent/v1/join` works without one. Do not terminate TLS in front of
it (TCP passthrough only).

**Fleet CA.** Created on first boot (P-256, 10 years, `pathlen 0`), race-safe across replicas
(`INSERT ... ON CONFLICT DO NOTHING`, then everybody loads the winner). The private key is
sealed with the `ENCRYPTION_KEY` keyring (XChaCha20-Poly1305, AAD `fleet-ca-key/v1/<ca id>`) and
only ever decrypted in memory. The CA pin is `sha256:<hex>` of the CA certificate's
SubjectPublicKeyInfo DER. Each replica issues its own server certificate (30 days, SANs =
`AGENT_PUBLIC_HOSTS`, chain = server + CA so agents can pin) at startup and re-issues it when a
third of its lifetime is left (checked hourly, swapped without dropping connections).

**Node identity.** Node certificates: 24 h, `CN=<node id>`, SAN URI `urn:oxarium:node:<id>`, EKUs
clientAuth and serverAuth (since iteration 3: the agent serves the wake API with it), P-256 CSRs only (the agent keeps its key). The mTLS identity is the certificate, never
a request parameter: a node can only read its own desired state and report on its own instances
and operations (reports naming others' ids are ignored). Every call checks the node record
(cached ≤ 5 s per replica, dropped immediately on changes made by that replica): removed or
unknown → `403 node_revoked`. No certificate → `401 client_certificate_required`; expired →
`401 certificate_expired`.

**Join** (`oxj_<26 Crockford base32 of the token UUID>_<43 base62>`, only SHA-256 of the
secret stored): per-IP rate limit, field validation (`422`), then in one transaction: lock the
token row, check unused/unrevoked/unexpired and the secret (constant time), allocate the next
IPAM index under an advisory lock (overlay `/32` + instance `/24`, never reused while the node
record exists, `409 conflict` when the plan is full), insert the node (`joining`), mark the token
used, issue the certificate and audit `node.joined`; after the commit the peer-set version is
bumped (below). Any token
problem is the same `401 join_token_invalid`. Concurrent joins with one token: exactly one wins.

**Desired state.** Every node has a `generation`; anything that changes its desired state bumps
it in the same transaction and `NOTIFY`s `oxarium_fleet` with `id:generation` pairs. Each replica
keeps one `LISTEN` connection and a watch channel per waiting node: a held `GET
/agent/v1/desired?since=&wait=` answers as soon as the generation passes `since` (in-process
wake on the replica that made the change, `NOTIFY` on the others), or `204` after `wait`
seconds (default 55, max 60). A 5 s re-check and a full resync after a lost `LISTEN`
connection cover missed notifications. The snapshot is read in one `REPEATABLE READ READ ONLY`
transaction; the peer list (every other non-removed node: endpoint `advertise_address:port`,
`allowed_ips` = overlay `/32` + instance `/24`) is serialized once per peer-set version and
spliced into each node's response without that node's own entry (O(n) work per peer-set change,
not O(n²)). A join or removal bumps `fleet_state.peers_version` in a short transaction of its
own after it committed (concurrent ones share a bump, as for the routes generation below), so
no join holds that row across its transaction. The scheduler propagates peer-set changes to
all nodes at most once per second and records `peers_applied` after its pass committed. A
failed bump, or a crash between a commit and its bump, is covered: every replica propagates
once after it starts, and a failed bump is owed to the next pass. At most 4 snapshots are built at once per replica (a node with hundreds of database
instances is ~0.5 MB of JSON), which also coalesces bursts of changes. JSON field order is not significant (`network` comes last).

**Reports and health.** `POST /agent/v1/report` stores usage, WireGuard state, observed
generation and instance/operation states; the first report moves `joining → ready` (audited
`node.ready`). Health from the last report: `healthy` < 30 s, `suspect` < 2 min, else `down`
(swept every 5 s). Only transitions into and out of `down` are audited (`node.health_changed`),
so a flapping network does not flood the log.

**Scheduler.** One pass at a time fleet-wide (`pg_try_advisory_xact_lock` per pass; any replica
may run it, so there is no leader to fail over), triggered by changes (local kick or `NOTIFY
oxarium_sched`) and every 5 s. The placement function (`scheduler::plan`) is pure and
deterministic: only `ready` + `healthy` nodes of the workload's pool (or `system`, which accepts
every kind); memory fit with the pool's overcommit (`db-free` 4.0, others 1.0), CPU 1.0; spread
first (own pool before `system`, fewest replicas of the workload, most free memory, id); instances on `down`
nodes are deleted and re-placed; drain is make-before-break (replacement first, old one removed
once the replacement reports `running` or after 60 s; `drained: true` when empty); spec changes
roll one instance at a time (replace in place when there is no room for a second copy); scale-down
prefers draining, then not-running instances. Anything it cannot place sets
`unschedulable_reason` to `no_nodes_in_pool`, `no_ready_nodes`, `insufficient_memory` or
`insufficient_cpu` (also while a drain replacement cannot be placed); `not_enough_nodes_to_spread`
is never used because spreading is a preference.

**Operations.** `POST /v1/admin/instances/{id}/restart` queues `instance.restart` for the
instance's node (`202`, deadline 5 min). At most one open restart per instance (a partial unique
index; a second request is `409 conflict`); the agent runs each operation id at most once and
reports `running`/`succeeded`/`failed`; final states are immutable; operations past their
deadline become `failed`.

**Admin API** (`/v1/admin/*`, operators only, cookie only; tokens and non-operators get `404`,
the operator role is re-read from the database on every call; WS-04 applies). Every change is
audited as an instance-level event in `GET /v1/admin/audit`. Removing a node needs
`confirm_name` = its hostname and the node drained or down (`409 node_not_drained`); it deletes
the node's instances and open operations, fences it (next call `403 node_revoked`, a held
long-poll ends with `403` at once) and drops it from every peer list.

### Adding a server

1. Dashboard → Servers → "Add server" (or `POST /v1/admin/join-tokens {"pool": "compute"}`),
   pick the pool; the response shows the token once and the full command:
   `oxarium-node join --server <AGENT_PUBLIC_URL> --token oxj_... --ca-pin sha256:...`.
2. Run it on the new machine within the token's lifetime (15 min default, 5–1440). The agent
   pins the CA by its key hash, sends a CSR, receives its certificate, overlay address and
   instance subnet, and starts long-polling.
3. The node shows `joining` until its first report, then `ready`/`healthy`; the scheduler starts
   placing work there.
4. To retire it: cordon (no new work) or drain (moves work off, make-before-break), wait for
   `drained: true`, then remove with its hostname as confirmation.

Production: `AGENT_PUBLIC_HOSTS` must list the name nodes use, and port 8443 must be reachable
from them (TCP passthrough). Back up the database: it holds the sealed CA key, and losing it (or
`ENCRYPTION_KEY`) means re-joining every node.

### Fleet decisions the contract leaves open

- Join token ids are the token UUID in lowercase Crockford base32 (26 chars); unknown,
  malformed, wrong-secret, expired, revoked and used tokens all answer `401
  join_token_invalid`. A missing token or invalid fields answer `422 validation_failed` (labels:
  ≤ 16, key pattern from the protocol, `pool`, `node_id` and `oxarium.*` reserved, values ≤ 63 chars).
- An expired but genuine certificate may still call `POST /agent/v1/certificate` for 7 days, so
  a node that was offline for a while recovers without a new join token; every other endpoint
  answers `401 certificate_expired`.
- More than 4 concurrent long-polls per node answer `429`; `since` must be a non-negative
  integer and `wait` 0–60 (`422`). On shutdown held polls answer `204` at once.
- Reports: at most 1000 instances and 1000 operations (`422`), messages clipped to 1024
  characters, operation results over 16 KiB replaced by `{"truncated": true}`, malformed
  instance addresses dropped; per-node rate limit (burst 20, then 2/s). Renewals: burst 5, then
  1/min per node.
- Node actions: cordon from `joining`/`ready`; uncordon from `cordoned`/`draining` (cancels a
  drain); drain from any non-removed status; the same status again is a no-op `200`; anything
  else (e.g. cordon a draining node, act on a removed node) is `409 conflict`.
- Operator grant takes an email (`404 not_found` unknown, `409 conflict` already an operator);
  revoking the last one is `409 last_operator`. Operator changes take effect immediately (the
  role is checked per request).

## Managed databases (iteration 3)

Implements `../contract/database.md` and the database parts of `openapi.yaml` v0.3.0 and
`fleet-protocol.md`. Off unless `POSTGRES_IMAGE`, `ROUTER_IMAGE` and `BACKUP_S3_*` are set.

**Model.** One database per environment (`POST /v1/environments/{id}/database`; tier `free` on
the `db-free` pool, `paid` on `db-paid`) and one Workspace DB per workspace (a production
database with the locked `auth`, `billing`, `ledger` schemas; projects get access through
`/v1/workspaces/{id}/database/access`). Each database has a random 14-character `ref`, roles
`app`, `migration`, `readonly` (plus `project_<random>` roles in the Workspace DB), and the
managed variables `DATABASE_URL` / `DATABASE_MIGRATION_URL` (`409 variable_managed` for anyone
else). Users connect to `db.oxarium.internal:5432` as `<role>.<ref>` through a DB router.

**Credentials.** The control plane generates each role's password (32 random bytes, base62)
and derives once the Postgres SCRAM verifier and the SCRAM ClientKey (`src/db/scram.rs`).
Postgres gets only verifiers, routers get only ClientKeys (they log in upstream as the role
without the password), managed variables get the password. All three are sealed at rest
(XChaCha20-Poly1305, per-slot AAD). Rotation replaces all three and bumps the routes.

**Controller** (`src/db/controller.rs`). Runs in the scheduler loop under the same advisory lock,
up to 200 databases per pass, only those it can move forward now (operations in flight, nodes
going away, instances whose reported state is current: a burst of creations does not make
every pass revisit databases still waiting for their node), one transaction per database (lock order: database row → node rows in id order → instances,
volumes, operations → `fleet_state`; the health sweep and the container scheduler lock node
rows in id order too). It places instances (pool by tier, CPU not overcommitted, `db-free`
memory overcommit 4.0, spread by free memory), turns reports into `ready` / `failed`
(`provision_failed`, `image_pull_failed`, `node_down`; recovers by itself when the node or
instance comes back), and drives:
- **restore** (point in time for `pitr`, a backup name or `latest`): make-before-break, a new
  instance restores from S3 next to the old one, routes switch when it runs, then the old one
  is removed; on failure the old one keeps serving and the database shows
  `failed / restore_failed`.
- **move** (operator, drain, tier change; one database at a time per draining node): stop the
  source cleanly (WAL switch + archive flush), restore `latest` on the target, switch, remove.
  `force: true` skips the stop for a dead source. A target that fails or goes down brings the
  source back.
- **volumes**: a removed instance's volume is `released` and deleted 24 h later through a
  `volume.delete` operation (retried hourly on failure).
- **backups**: reports carry each instance's backup catalogue (stored per database, one
  statement per report); restore targets outside it are `422 restore_target_out_of_range`
  (daily-mode databases accept backup names or times that match a base backup).
  Retention: 7 daily base backups; after a database is deleted its S3 prefix is pruned when
  the retention has passed.
- **system migrations** (`src/db/migrations.rs`): queued in order, one at a time per database.

**Routers.** `db-router` is a system workload (`ROUTER_IMAGE`, `ROUTER_REPLICAS`, `edge` pool,
host ports 5432 on the overlay for instances, 7432 `control` on the advertise address, 9432
health on loopback). A router gets its service certificate through its node
(`POST /agent/v1/instances/{id}/certificate`: only for `db-router` instances on that node,
SAN URI `urn:oxarium:service:db-router:<instance_id>`, no DNS name, EKUs clientAuth + serverAuth,
24 h) and then long-polls `GET /agent/v1/router/routes`
(same `since` / `wait` semantics as desired state; `NOTIFY oxarium_routes` across replicas;
the snapshot is serialized once per generation and shared by every router) and reports
per-database statistics to `POST /agent/v1/router/report` (`204`). Every change routers must
see bumps `fleet_state.routes_generation` (and NOTIFYs) in its own short transaction **after**
the change committed: concurrent API changes on a replica share one bump (the request returns
once a bump that started after its commit is published), and the controller bumps once per
pass. Holding that single row across each caller's transaction serialized every database
change behind the previous commit and exhausted the pool under bulk creation on a slow disk
(found by the scale test). Request paths run the COMMIT and the bumps that follow it in a task
of their own (`Effects::commit`): a request cancelled while its COMMIT is in flight (client gone,
timeout) cannot leave a committed change without its routes or peer-set bump. A failed bump, or a crash between a commit and its bump (the
controller owes one bump at startup), is caught up by the controller's next pass. Postgres instance specs
list the routers' overlay addresses in `ingress_from`.

**Console, schema, tunnel.** The API dials a router's `control` listener (mutual TLS with its
own `urn:oxarium:control-plane` certificate; the router's certificate is verified in the
handshake by chain to the fleet CA plus the exact SAN URI of the dialled instance, no hostname
verification, no SNI, no resumption) and sends a one-line JSON preamble. `POST /v1/databases/{id}/query` and
`GET …/schema` use `trusted` mode: the router logs in as `readonly` (read-only queries, in
`BEGIN READ ONLY … ROLLBACK`) or `migration` (writes) and the API speaks the wire protocol
itself (`src/db/pgwire.rs`): one statement, text results converted to JSON per the contract,
≤ 5000 rows / 4 MiB, `statement_timeout` 100 ms–60 s. `GET …/tunnel` is a WebSocket
(subprotocol `oxarium-tunnel.v1`) relayed byte for byte in `relay` mode; the user logs in
inside it with a temporary login (`POST …/sessions`, TTL 60 s–8 h).

### Database decisions the contract leaves open

- Databases not configured → every database endpoint is `409 database_not_ready`; the routes
  endpoint answers `409` too. A database that is not `ready` answers `409 database_not_ready`
  for console, schema, sessions and tunnel.
- Workspace DB: reads like production data of the workspace (viewer+, tokens with
  `databases:read`: metadata, read-only queries, `readonly` logins, tunnel); writes are human
  admins only (tokens `403`, no approval, since approvals belong to an environment).
- Token writes on production databases are approvals. Create, backup, restore, rotation and
  extension changes are applied when approved; console writes and write logins are
  retry-gated (`X-Approval-Id`, single use, same token and identical request, within 1 h,
  otherwise `409 approval_invalid`).
- Temporary logins: creators may always revoke their own; others need the right to create
  that kind of login (a token that would need an approval gets `403`).
- Routes `logins` include the roles' own logins (`app`, `migration`, `readonly`, project roles;
  `expires_at: null`, mode `transaction`) besides temporary `s_…` logins (mode `session`).
- Project roles in the Workspace DB are `project_<14 random>` (the variable
  `WORKSPACE_DATABASE_URL` in the project's environments). Deleting an environment, project or
  workspace that still has a live database is `409 conflict` ("delete the databases first"),
  also when it races a create (a check constraint backs the service check).
- Tunnels: ≤ 4 per actor per replica (in memory), 4 MiB frames, close `1000 idle` after
  30 min, `1008` on text frames, `1011` on relay failure. Console and tunnel routes are exempt
  from `REQUEST_TIMEOUT_SECS` (their own limits apply; the console gives up after its timeout
  plus 5 s).
- A failed restore leaves the database `failed / restore_failed` while the old instance keeps
  serving; it does not recover by itself (someone should look).
- Instance certificate errors are all `403` (wrong node, not a router, unknown instance, bad CSR
  signature); malformed bodies `422`.
- `extension.version` is `null` until reported; removal checks dependencies like
  `DROP EXTENSION` without `CASCADE` (`409 extension_in_use`).
- Node detail (`GET /v1/admin/nodes/{id}`, `instances[]`) lists postgres instances too
  (`kind: postgres`, `workload_id: null`, `workload_name` = ref, `database_id` set). There is
  no `GET /v1/admin/instances` list (the contract has none).

## Compute and deploy (iteration 4, slice 1)

Implements the control-plane core of `../contract/compute.md`, the compute parts of
`openapi.yaml` and of `fleet-protocol.md` ("App instances", "HTTP router endpoints") for
**pre-built images**: deploy, run, route, roll back. Off unless `APPS_DOMAIN` and
`HTTP_ROUTER_IMAGE` are set (`compute` in `/v1/meta` `features`; otherwise every compute
endpoint answers `409 compute_not_ready`, after `404`/`403`).

**Model.** A project has up to 10 **services** (`web`, `api`, `worker`, `cron`; the definition
is the stored `ServiceConfig`, written by hand through the API or by the `oxarium.toml` of a
deployment, which wins key by key: `config_keys_from_file`). An environment runs a service as a
**service runtime** (`service_runtimes`: tier, replicas, resources, sleep, `public`, the
deployment and image it serves). A **deployment** carries one image per service
(`deployment_services`, with the service's configuration as it was) and moves
`queued → planned → (awaiting_approval) → migrating → releasing → ready`, or ends `failed`,
`canceled`, `superseded`. App instances are rows of `instances` (`kind = 'container'`,
`service_id`/`environment_id`/`deployment_id` set) placed on `compute` nodes (`system` accepts
everything); memory is overcommitted 2.0 there, CPU never.

**Controller** (`src/compute/controller.rs`). There is no task per service or deployment.
Everything that needs a look puts the environment into `compute_attention` (an upsert with a
due time): API changes after their commit, node reports that change an app instance (inside the
report's own statement), node status/health changes, timers the controller sets for itself
(health-gate deadlines, drains), and a resync once a minute. The fleet scheduler's loop (one
leader, advisory lock) takes the due environments after its own pass, at most 8 rounds of 50,
and does one step per environment and transaction under the environment's row lock:

- `queued → planned` (nothing to build or plan in this slice), `planned → awaiting_approval`
  with a `deployment.release` approval when a token deploys or promotes to production,
  `→ migrating → releasing` (migration files are stored, not run). Entering `releasing` seals
  the environment's variables as the deployment takes them (`deployment_env`, XChaCha20-Poly1305
  with the deployment id as AAD) and records the variables version.
- **Release** (`src/compute/release.rs`, pure): services start in rank order (workers and cron,
  then api, then web). The new set of a rank is placed next to the old one and must report
  healthy before the next rank starts (deadline: `health.start_timeout_s` + 120 s for pull and
  placement). When all are healthy the runtimes switch to the new deployment and one routes
  generation moves every service; old instances get `draining_since` (routed: 30 s, then
  `desired_state: stopped`, removed when the agent reports them stopped or after
  `stop_grace_s`; workers stop at once; a cron instance stays while it reports a run in
  progress, up to its timeout). A failed or late instance fails the deployment
  (`unhealthy`, `image_pull_failed`): its instances are removed and the old ones never stopped
  serving.
- **Recreate** when the service asks (`deploy.strategy = "recreate"`) or the new set does not
  fit next to the old one: the old instances are removed, the routed service is marked
  `releasing` (the router holds requests) and the new set starts. Nothing to recreate and no
  room: `failed / insufficient_capacity`.
- **Steady state:** replica count, instances lost with a down node (placed again), instances on
  a draining node and instances whose resources or sandbox no longer match the runtime
  (replaced make-before-break without a deployment), `hosts` / `isolation` / `sleep_after_s` /
  `health` / `schedule` converged in place when routers or settings change, leftovers of failed
  deployments removed. A runtime that cannot be placed says `unschedulable` and is retried
  every 15 s.
- One deployment at a time per environment: a new one supersedes those still waiting (their
  pending approval is closed) and waits in `queued` while another is `migrating`/`releasing`.
  Cancel works until `migrating` starts (`409 deployment_in_progress` after).
- **Rollback** and **promote** are new deployments from the images of an earlier ready one
  (`source: {type: deployment, kind: rollback|promote}`); **restart**
  (`POST /v1/environments/{id}/restart`, and automatically when a managed variable is rotated)
  is one too (`kind: restart`): same images, the variables of now, make-before-break.

**Routes** (`src/compute/routes.rs`). `fleet_state.http_routes_generation` is bumped after every
committed change routers must see; `GET /agent/v1/http-router/routes?since=&wait=` is the same
long-poll machinery as the DB routers' (snapshot built once per generation and replica,
streamed from a repeatable-read cursor, shared by all waiters, `NOTIFY` between replicas).

**Hostnames and certificates.** `<service>-<project ref>.<APPS_DOMAIN>` for production,
`<service>-<environment>-<project ref>.<APPS_DOMAIN>` for previews (cut to 63 characters with
the first 6 hex characters of SHA-256(environment name)). `projects.ref` is 10 random
characters `[a-z0-9]`, first a letter. With `APPS_TLS_CERT_FILE`/`APPS_TLS_KEY_FILE` the
operator's wildcard certificate is checked at startup (chain parses, key matches, DNS names),
stored with its key sealed and handed to routers in the snapshot; hosts it covers reference it.

**Layout.** `src/compute/` (`config.rs` `oxarium.toml` and `ServiceConfig`, `hostnames.rs`,
`spec.rs` desired-state spec and secrets, `release.rs`, `controller.rs`, `routes.rs`,
`model.rs` API bodies, `mod.rs` router workload, operator certificate, maintenance),
`src/service/compute.rs` and `deployments.rs` (authorization, transactions, audit),
`src/repo/compute.rs` (SQL), `src/http/handlers/compute.rs`, `migrations/0005_compute.sql`.
Lock order: approval → deployment rows; environment row (first lock of every compute change)
→ project row → node rows → instances and runtimes. Variable writes do not take the
environment row (their version lives in `environment_versions`).

### API operations of iteration 4

Implemented: `listServices`, `createService`, `getService`, `updateService`, `deleteService`
(`/v1/projects/{id}/services`, `/v1/services/{id}`), `listServiceRuntimes`,
`getServiceRuntime`, `updateServiceRuntime`, `DELETE` (stop running a service in an
environment) under `/v1/environments/{id}/services[/{service_id}]`, `…/runs` (`GET` the last
100 cron runs, `POST` run now), `POST /v1/environments/{id}/restart`,
`PATCH /v1/admin/environments/{id}/services/{service_id}` (tier, resources, sandbox),
`/v1/environments/{id}/deployments` (`GET` paged with `status=`, `POST` for
`source.type = images`), `GET /v1/deployments/{id}`, `…/cancel`, `…/promote`,
`POST /v1/environments/{id}/rollback`, `GET /v1/projects/{id}/summary`,
`GET /v1/workspaces/{id}/approvals?project_id=`, approvals `deployment.release`,
`service.update`, `service.remove`, `service.run`, scopes `deployments:read`,
`deployments:write`, `logs:read`.

Left for later slices (they answer `404`, or as noted): `source.type = git | upload`
(`409 builds_unavailable`) and everything about builds and uploads, migration planning and
execution (`migrations[]` and `seed` are stored; `Deployment.migrations` stays `null`; the
release command is recorded as `skipped`), logs, custom domains and ACME, GitHub, registry
tokens, preview environments per branch (`preview` in the request is `422 not_supported`),
the `static` runtime's image (the sizing and spec rules exist).

### What the node agent must match

App instances arrive in `GET /agent/v1/desired` like other instances (`kind: "container"`,
`workload_id: null`) with this `spec`:

| Field | Value |
| --- | --- |
| `image` | as deployed, always `…@sha256:<64 hex>` |
| `sandbox` | `gvisor` or `runc` (`COMPUTE_SANDBOX`, an operator override per service, `runc` for the `static` runtime) |
| `command` | only when the service has `start`: `["/bin/sh", "-c", <start>]`; absent = the image's own |
| `env` | `PORT`, `OXARIUM_ENVIRONMENT`, `OXARIUM_ENVIRONMENT_KIND`, `OXARIUM_PROJECT_ID`, `OXARIUM_SERVICE`, `OXARIUM_DEPLOYMENT_ID`, and when known `OXARIUM_GIT_SHA`, `OXARIUM_URL` |
| `secret_env` | the environment's variables as the release took them (including managed ones such as `DATABASE_URL`); `{}` for the `static` runtime. Only in the desired state, never stored in clear |
| `image_pull` | absent in this slice (images are pulled anonymously) |
| `resources` | `{cpu_millis, memory_bytes}` |
| `ports` | routed services: `[{name: "http", container_port: <port>, protocol: "tcp"}]`; worker and cron: `[]` |
| `health` | routed: `{http_path, port, interval_s: 10, timeout_s: 2, failure_threshold: 3, start_timeout_s: 60}` (defaults; `http_path: null` = TCP accept on the port); worker and cron: `null` |
| `restart` | `always`; cron `never` |
| `stop_grace_s` | default 10 |
| `sleep_after_s` | routed services: seconds or `null` (never); `null` for worker and cron |
| `service` | `{id, environment_id, deployment_id, kind}` |
| `isolation` | `{group: <environment id>, ingress_from: ["<http router overlay>/32", …], egress_routers: [<router overlay addresses, HTTP and DB>]}` |
| `hosts` | `<service>.internal` for every routed service of the environment → one HTTP router's overlay address; `db.oxarium.internal` → one DB router's |
| `schedule` | cron: `{cron: "<5 fields, UTC>", timeout_s: 900}`; others `null` |

`hosts`, `isolation`, `sleep_after_s`, `health` and `schedule` change in place (same instance
id, new generation); anything else comes as a new instance. `desired_state: stopped` asks for
`SIGTERM`, then `SIGKILL` after `stop_grace_s`. Reports may carry `state: sleeping` and an
`app` block per instance: `{connections, last_active_at, last_exit: oom|error|signal,
exit_code, memory_bytes, cpu_millis, runs: [{scheduled_for, started_at,
finished_at, state: succeeded|failed|timeout|skipped_overlap|running, exit_code}]}` (at most 20
runs per report; a run is reported again when it ends, keyed by `scheduled_for`; while the
newest run is `running` an old cron instance is kept through its drain). A failure
message containing `pull` is shown as `image_pull_failed`, one containing `sandbox` or `runsc`
as `sandbox_unavailable`. Operations: `instance.run` (`params.instance_id`, deadline 10 min;
the run it starts is reported like a scheduled one and recorded as `manual`) and `image.prune`
(`params.keep`: the `sha256:…` digests the node's app instances use; weekly per node, deadline
1 h). The wake endpoint routers call is `https://<node overlay>:8491/node/v1/instances/{id}/wake`.

### What the HTTP router must match

The `http-router` system workload: pool `edge`, host network, `runc`, identity `http-router`,
an empty `env` (the agent supplies the identity variables of fleet-protocol.md:
`OXARIUM_INSTANCE_ID`, `OXARIUM_NODE_ID`, `OXARIUM_CONTROL_PLANE_URL`, `OXARIUM_OVERLAY_ADDRESS`,
`OXARIUM_ADVERTISE_ADDRESS`, `OXARIUM_IDENTITY_DIR`; everything else comes from the routes
snapshot), 500 m / 256 MiB,
health `GET /healthz` on loopback port 9480, host ports 443 and 80 on the advertise address,
80 on the overlay address (allowed from the fleet's instance and overlay ranges). Its service
certificate (`POST /agent/v1/instances/{id}/certificate`) is accepted only on
`/agent/v1/http-router/*`.

`GET /agent/v1/http-router/routes?since=&wait=` → `204` when unchanged, else:

```
{ "generation": 12, "apps_domain": "apps.example.com", "trusted_proxies": ["203.0.113.0/24"],
  "certificates": [{ "id", "names", "chain_pem", "key_pem", "not_after" }],
  "acme_challenges": [{ "hostname", "token", "key_authorization" }],
  "services": [{ "id", "environment_id", "name", "status": "active|releasing",
                 "internal_name": "<name>.internal", "port",
                 "limits": { "max_requests", "max_body_bytes", "response_head_timeout_s" },
                 "upstreams": [{ "instance_id", "node_id", "address", "port",
                                 "state": "running|sleeping|draining", "wake_url" }] }],
  "hosts": [{ "hostname", "service_id", "certificate_id", "redirect_to" }],
  "environments": [{ "id", "sources": ["<instance address>", …] }] }
```

`services[].id` is the service **runtime** id (a service in one environment), so it is unique
in the snapshot; `hosts[].service_id` refers to it. Internal names resolve per environment:
a request arriving on the overlay listener belongs to the environment whose `sources` hold its
peer address. Limits: `max_requests` 200 (free; left out for paid services), `max_body_bytes` 100 MiB,
`response_head_timeout_s` 60. Upstreams list only instances of the deployment being served that
run and are not unhealthy (`running`), sleep (`sleeping`: call `wake_url`, then proxy), or
drain after a switch (`draining`: no new requests). `status: releasing` with no upstream means
"hold requests" (recreate). `POST /agent/v1/http-router/report` (`204`):
`{router_version, services: [{id, requests, status_2xx…5xx, bytes_in, bytes_out,
latency_p50_ms, latency_p95_ms, wakes: {count, p50_ms, p95_ms, max_ms}, held, shed}]}`,
counters since the previous report; unknown ids are ignored.

### Deviations from the contract and open decisions

- `source.type = deployment` is not accepted on create (the openapi enum is
  `git | upload | images`); promote, rollback and restart create such deployments.
- A new deployment also supersedes one that is `planned` or `awaiting_approval`; the pending
  approval is closed as rejected with a note. Canceling a deployment that waits for approval
  closes the approval the same way.
- `oxarium.toml`: `deploy = { strategy = … }` is stored as `deploy_strategy`. A service named in
  the file without an image in the deployment is created or updated but not released. A file
  that would change an existing service's kind fails the deployment (`config_invalid`).
- A `config_invalid` deployment is still created (`201`, `status: failed`,
  `status_detail` names the key); shape errors of the request itself are `422`.
- Creating a deployment creates the service runtime rows it will need (`not_deployed` until
  the first release), also when it then waits for approval or is canceled.
- The service limit and "service still runs somewhere" are `409 conflict`.
- `ServiceRuntime.instances` lists draining instances of the previous deployment too (each
  with its `deployment_id`) until they are asked to stop.
- `ProjectSummary.compute` is `null` when compute is not configured or the caller may not
  read it; `approvals.pending` and `last_activity` likewise fall back to `0` / `null`.
- Runtime changes: tokens on production are held (`service.update`) whoever created them;
  humans need admin there. Removing a service from an environment is admin+ (tokens of
  admins; production → `service.remove` approval).
- A manual cron run is recognised as the first run its instance reports as started after the
  `instance.run` operation was created (reports carry no trigger).
- `COMPUTE_DRAIN_S` (default 30, the contract's value) exists for tests and small installations.
- `services[].status: suspended` follows `projects.suspended_at` / `environments.suspended_at`
  (`compute::suspend`). The contract defines no endpoint that suspends, so none exists yet.

### Migrations and the release command

A deployment's `source.migrations` (and `source.seed`) are stored with it. `queued → planned`
compares them with `_platform.migrations` of the environment's database (plan in
`Deployment.migrations`; a recorded file whose content changed fails the deployment with
`migration_changed`). A plan with a destructive statement (`DROP`, `TRUNCATE`,
`ALTER … TYPE`, `RENAME`, `DELETE`/`UPDATE` without `WHERE`; a textual check that does not
look into dollar-quoted bodies) waits for an admin on production whoever deploys. In
`migrating`: the variables are snapshotted, pending files run in name order as the database's
`migration` role (one transaction per file unless its first line is
`-- oxarium: no-transaction`, statement timeout 15 min, one advisory lock per database), then
the seed once on a preview database, then `[release] command` as a one-off instance of the
new image (`restart: never`, the deployment's variables; exit 0 within
`RELEASE_COMMAND_TIMEOUT_S`). Any failure fails the deployment (`migration_failed` with
`file:line` and SQLSTATE, `release_command_failed`); nothing of the release was placed, so the
previous deployment keeps serving. Files applied before a failure stay applied. Rollback and
restart run neither and set `schema_newer`. Promote plans and runs the source deployment's
files and release command against the target environment.

Database I/O runs in background jobs with a heartbeat (`deployments.job*`), never inside the
controller's transaction; a job whose process died is started again after 45 s.
`/v1/databases/{id}/migrations` (list, `/plan`, apply) use the same engine; apply on
production is held (`database.migration`) for tokens and for destructive plans, and the
approved request is repeated with `X-Approval-Id` (bound to the file names and checksums).

Deviations: which deployment applied a file is kept in the control plane
(`database_migrations`), not in `_platform.migrations`; audit events keep file, line and
SQLSTATE of a failure but not Postgres' message (it can quote row values).

### Registry tokens and pull credentials

`GET /v1/registry/token` is Docker token authentication (HTTP Basic): user `oxa` with an API
token (`deployments:write`: pull and push in the repositories `<project ref>/<service>` the
token reaches), or `oxa-build` with a one-hour password the control plane signs for one
project's build (pull and push there, pull of `oxarium/*`). Valid credentials always get a
token; what they may not do is left out of `access`. Tokens are ES256 JWS, 5 minutes, signed
with a key kept sealed in `instance_secrets` (`compute::registry::signer(..).jwks()` is what
the registry is configured with; the `kid` is the key's RFC 7638 thumbprint).

`GET /v1/registry/jwks` serves that JWK set: no authentication, the public key only
(`kty`, `crv`, `alg`, `use`, `kid`, `x`, `y`), `Cache-Control: public, max-age=300`. It is what
the operator gives `registry:3` as its JWKS (`REGISTRY_AUTH_TOKEN_JWKS` is a file: save the
answer and mount it). Without `REGISTRY_HOST`, or while compute is off, it answers
`501 not_supported` and creates no key; with it, the first call creates the signing key.

`POST /v1/registry/token` (the OAuth2 form current Docker and BuildKit try first) answers
`404 not_found` whatever is sent, so those clients go on with the `GET`. The path is outside
the CSRF check for that reason: the `POST` reads nothing, and the `GET` takes HTTP Basic
credentials only, never the session cookie.

Instance specs carry `image_pull { registry, token }`: for an image on `REGISTRY_HOST` a pull
token for exactly that repository (valid 1 h, minted whenever the desired state is rendered);
for an image on another registry with a credential on the project
(`PUT /v1/projects/{id}/registry-credentials/{host}`, admins, humans only, password sealed and
never returned) the control plane asks that registry's token endpoint itself and hands the
node the bearer token (kept for 60 s). Requests to such hosts go through `outbound`: `https`
only, every resolved address must be public, the connection goes to the checked address, no
redirects. A registry that only does HTTP Basic cannot be used (the agent sends a bearer
token).

Deviations: the `registry` system workload is not placed by the control plane yet; a pull
token from an external registry lives as long as that registry says (usually 5 minutes), so a
node that pulls later than that reports `image_pull_failed` until its desired state is
rendered again.

### Deploy settings and image retention

`GET/PATCH /v1/projects/{id}/deploy-settings` (PATCH: admins, humans only). With
`production_deploys: approval` every deployment and promotion to production waits for an
admin, whoever creates it (rollback and restart never need approval).
`preview_variables_from` must name an environment of the project; `preview_limit` is
`PREVIEW_LIMIT`.

Retention runs hourly: ready deployments beyond the `IMAGE_RETENTION` most recent of an
environment (never the one served) are marked (`images_pruned_at`) and stop being rollback
(`409 no_rollback_target`) and promote sources; then their manifests on `REGISTRY_HOST` are
deleted unless a deployment that is kept or still on its way names the same image. A failed
delete is tried again. Deviation: the registry's weekly garbage collection is not started by
the control plane yet (the registry workload is not placed by it), so deleted manifests free
their layers only when the operator runs it.

### Preview environments

`POST /v1/environments/{production id}/deployments` with `preview: { branch }` deploys to
that branch's preview environment and creates it when missing (`deployments:write` is enough):
`kind: preview`, `auto_created`, `git_branch`, named after the branch (slug; cut and marked
with 6 hex characters of the branch's hash when it is long, reserved or taken). At creation
the user variables of `preview_variables_from` are copied (re-sealed for the new
environment; never production's unless the project names it), and a free-tier database is
created when production has one; the first deployment waits for it (up to 15 min), migrates
and seeds it once. `PREVIEW_LIMIT` counts every preview environment of the project
(`409 preview_limit`, also for environments created by hand).

An auto-created preview is removed with its instances, database (no confirmation; backups
follow retention) and variables: by `DELETE /v1/environments/{id}`, when its branch goes
(`service::previews::remove_for_branch`, called by the GitHub webhook), or by the minute job
after `preview_ttl_days` without a deployment or a request. Environments created by hand are
never removed automatically.

### Custom domains

`GET/POST /v1/environments/{id}/domains`, `GET/DELETE /v1/domains/{id}`,
`POST /v1/domains/{id}/verify` (at most every 10 s per domain, else `429`). Adding, verifying
and removing need admin; on production humans only, on previews also tokens of admins with
`deployments:write`. A hostname (lower-case DNS name, no wildcard, not under `APPS_DOMAIN`)
belongs to one environment on the instance (`409 domain_taken`); 20 per environment. The
list starts with the default hostnames (`kind: default`, id = the service's id in that
environment).

State machine (`compute::domains::advance`, run by the minute job with a back-off of 30 s,
2 min, 10 min, and by `/verify`):

- `pending_verification`: TXT `_oxarium.<hostname>` must hold `oxarium-verify=<token>`, also
  when the name already points here.
- `pending_dns`: a CNAME to the service's default hostname, or A/AAAA records that are all
  edge node addresses (`dns_records` lists a CNAME, or the edge addresses for a two-label
  name).
- `issuing`: the issuer is asked; its HTTP-01 challenges go to the routers as
  `acme_challenges`, the hostname is in `hosts` without a certificate.
- `active`: the certificate (key sealed) is in `certificates`, the host names it;
  `redirect_to` is passed through. Renewal starts 30 days before expiry.
- `failed`: `verification_timeout` / `dns_mismatch` after 72 h, or the issuer's
  `acme_failed` / `caa_forbids`. A failed domain is only checked again by `/verify`.

DNS is asked over DNS-over-HTTPS through the outbound client. The issuer is a trait
(`compute::domains::Issuer`). With `ACME_DIRECTORY_URL` set, `compute::acme` is behind it, an
RFC 8555 HTTP-01 client. It signs with ES256 (ring) and uses the outbound client.
- **One step per domain check**, under an advisory lock per hostname: make the order and
  publish its challenges; tell the CA to validate (the routers have had the challenges since);
  poll; finalize with an rcgen CSR; download the chain.
- **Stored state:** the account (`acme_accounts`) and the order with its certificate key
  (`acme_orders`) live in the database, keys sealed.
- **Errors:** a network error or a busy CA is tried again at the next check. An `invalid`
  order fails the domain (`acme_failed`, `caa_forbids`), and an expired order is replaced.
- **Without the setting** a verified domain waits in `issuing`.
- **Tests:** `tests/compute.rs` uses a double; `tests/acme.rs` runs against Pebble, which
  `scripts/test.sh` starts from `compose.test.yaml` (the test is skipped without it).

Removing a domain deletes its certificate and calls the issuer's `revoke`.

### Logs

Logs live in the instance's bucket (`BACKUP_S3_*`, prefix `logs/<environment>/<service>/`);
the control plane keeps one index row per chunk (`log_chunks`).

- **Agents:** `POST /agent/v1/logs/chunks` answers a presigned `PUT` URL for one chunk of an
  instance the node runs (or ran until a day ago; the signed `content-length` fixes its
  size, at most 8 MiB, 500 unconfirmed uploads per node and hour). `log_chunks` in the report
  confirms uploads; only confirmed chunks are read. `POST /agent/v1/logs/tail` takes NDJSON
  lines for live subscribers; the desired state lists `log_tails` while somebody follows an
  environment.
- **Whose chunks:** app instances (stored with their environment, service and deployment) and
  `build` instances. A build instance has no environment of its own: its row in `builds`
  names the deployment, and its chunks are stored as `source = build` under
  `logs/<environment>/_/`, with the stream `build` when read. `removed_instances` remembers
  both kinds for a day (migration `0014`), so the last chunks of a build that ended are still
  taken. The instance must be placed on the asking node; for every other instance (system
  workloads such as the routers, databases) the answer is `404`. Build instances are not in
  `log_tails`: build output is read from the deployment's logs, not followed live.
- **Search:** `GET /v1/environments/{id}/logs` (`service_id`, `deployment_id`, `instance_id`,
  `stream`, `since` default 1 h ago, `until`, `q`, `direction`, `limit` ≤ 1000, `cursor`).
  Chunks of the range are read in order, decompressed and filtered; a request stops after
  64 MiB of log or 5 s (checked between chunks) and answers `complete: false` with a
  `next_cursor`. Lines of a page are sorted by time; overlapping chunks of different
  instances are read one after the other.
- **Deployment output:** `GET /v1/deployments/{id}/logs`, oldest first: release-command and
  build instances' chunks, and what the control plane wrote about migrations (file names and
  SQLSTATE, never SQL).
- **Live tail:** `GET /v1/environments/{id}/logs/stream` (SSE: `line`, `ping` every 15 s;
  4 streams per account or token, else `429`; ends after 15 min without a line; audited as
  `log.tail_opened`).
- **Who:** developers and tokens with `logs:read`. Lines never reach audit events.
- **Retention:** the minute job deletes runtime chunks after `LOG_RETENTION_DAYS`, output of
  deployments that no longer exist, and uploads never confirmed within a day (objects
  first, then rows).

### Builds

`Meta.features` lists `builds` when `BUILDER_IMAGE`, `REGISTRY_HOST` and object storage are
set and a `builder` node is ready (or `BUILD_ON_SYSTEM_NODE=true`); otherwise a `git` or
`upload` source answers `409 builds_unavailable`.

- **Upload:** `POST …/deployments { source: { type: upload, sha256, size_bytes } }` answers
  `201`, `status: awaiting_upload` and `upload { url, headers, expires_at }` (15 min; the
  signed `content-length` is the size; more than 100 MiB is `413 source_too_large`).
  `POST /v1/deployments/{id}/start` checks the object and queues the build (`409 conflict`
  before the upload or twice).
- **Tokens** may start `BUILD_RATE_PER_HOUR` builds per workspace and hour (`429` with
  `Retry-After`).
- **Build:** `compute::builds::run` (after requests and reports, and every minute) places one
  `build` instance per deployment on a `builder` node (2 at once) or the system node (1);
  10 minutes without room fail it with `insufficient_capacity`. The stored spec has no
  secret: the source URL (or clone token), the 1 h push password and the artifacts URL are
  added when the node fetches its desired state.
- **Result:** the agent's `build` block gives each service's digest; the artifacts archive
  (`tar.zst`, ≤ 2 MiB) gives `oxarium.toml`, `migrations/*.sql` and `seed.sql`. Repositories
  are named by the control plane (`<REGISTRY_HOST>/<project ref>/<service>@<digest>`), and
  file and migrations pass the same checks as an `images` request; what fails them fails the
  deployment (`config_invalid`). The deployment then goes on like one with images
  (`builds[].location` = `builder` or `system`). A reported `failure`, a builder that stops
  without a result, or no report within `BUILD_TIMEOUT_S` + 2 min fail it.
- Cancel or supersede removes the build instance. Source and artifacts are deleted after
  the build.

## Unified Auth (iteration 5, slice 1: control plane)

Implements part of `../contract-it5/auth.md`: end-user sign-in settings, signing keys and
the Workspace DB schemas. The sign-in flows are in "Sign-in flows" below; they reach the
Workspace DB as `platform`, which needs DB routers that report version 0.4.0 or later.

- `auth` is in `Meta.features` when `AUTH_DOMAIN` is set and databases and compute are
  available; otherwise every auth endpoint answers `409 auth_not_ready`.
- `GET/PUT /v1/workspaces/{id}/auth` (read viewer+ / `auth:read`; write admin+, humans only).
  `PUT` replaces the document: left-out fields return to their defaults (`signup: open`,
  methods `email_code` only, no Google client, the instance's sender); only
  `google.client_secret` and `sender.smtp_password` are kept when left out (the SMTP
  password only while the workspace keeps its own sender). Secrets are sealed with
  `ENCRYPTION_KEY` (AAD = workspace + name) and never returned. `enabled: true` checks: a
  method is on; Google needs client id + secret; `email_code`/`password` need a sender
  (instance `MAIL_SMTP_URL` or the workspace's); the slug is a DNS label
  (`^[a-z][a-z0-9-]{0,29}[a-z0-9]$`, not reserved). It then creates the Workspace DB when
  missing, mints the `platform` role's credentials, ensures a signing key, and writes
  `OXARIUM_AUTH_ISSUER`, `OXARIUM_CLIENT_ID` and (once per environment) `OXARIUM_SECRET_KEY`
  as managed variables of every environment (new projects and environments get them at
  creation). `slug` may change only while the workspace has no users (`409 issuer_in_use`;
  `409 name_taken`). `custom_domain` is refused (`422 not_supported`) in this slice.
  Audit: `auth.settings_updated`.
- `GET/PATCH /v1/projects/{id}/auth`: branding, `disabled_methods` (never the last one),
  `redirect_uris` / `post_logout_redirect_uris` (≤ 20, exact, https, `http` on loopback only,
  reverse-domain schemes for native apps; no wildcard, fragment or credentials). Branding and
  methods: developer+ / `auth:write`; URIs decide where production users are sent and need
  admin+ (`auth:write` for tokens). `oidc.automatic_redirect_uris` are `/auth/callback` on the
  default hostnames and active custom domains of the project's public services.
- `POST /v1/environments/{id}/auth/secret-key/rotate` (admin+, humans only): a new `oxs_…`
  key (stored as SHA-256), the old one valid 24 h; `OXARIUM_SECRET_KEY` is rewritten and the
  environment's services restart. Audit `auth.secret_key_rotated`.
- **Signing keys** (`auth_signing_keys`): ES256 (P-256, `ring`), private half sealed (AAD =
  workspace + kid), `kid` = first 16 hex of the RFC 7638 thumbprint. The maintenance job
  rotates keys older than 90 days (`auth.signing_key_rotated`), lists the previous key for
  24 h and deletes it an hour later.
- **Auth runtime** listener (`AUTH_BIND_ADDR`, started only with `auth` available): the
  workspace is chosen by `Host` = `<slug>.<AUTH_DOMAIN>` (one label, any port); unknown
  hosts and disabled workspaces are `404`. Serves `GET /.well-known/jwks.json`
  (`Cache-Control: public, max-age=600`). Every answer carries
  `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`, `X-Frame-Options:
  DENY`, `nosniff`, `Referrer-Policy: no-referrer`.
- **Workspace DB** (system migrations, queued only for workspaces with sign-in enabled):
  `auth_0001_platform_role` creates the login role `platform` (member of `oxarium_system`,
  SCRAM verifier from the control plane, `statement_timeout` 15 s);
  `auth_0002_schema` creates `auth` (users, identities, attributes, user_attributes,
  consents, project_roles) and `auth_private` (passwords, codes, sessions, grants,
  refresh_tokens, outbox, attempts), row security on every table (policy for
  `oxarium_system` members only), the three views of auth.md, revokes `pg_read_all_data`
  from `readonly` and grants it `SELECT` on what `migration` owns instead. Every script runs
  twice without error. Deviation: `auth.users.email` is lower-case `text` with a unique
  index, not `citext` (the extension belongs to the tenant).

### Webhooks (`src/webhooks/`, reused by billing)

auth.md "Webhooks" and the `webhooks` tag of `openapi.yaml`. The module knows nothing about
users: a caller hands over an event type, a `data` JSON and the environment.

**Interface for other modules (billing in iteration 6):**

```rust
use oxarium_backend::webhooks::{self, NewEvent};

// Inside the transaction that makes the change (control-plane database):
let queued: Option<Uuid> = webhooks::enqueue(&mut tx, &NewEvent {
    id: None,                         // Some(stable id) when the same event may be handed over twice
    event_type: "payment.succeeded",  // `<area>.<what>`, lower case, ≤ 64 bytes
    environment_id,                   // whose endpoints receive it
    subject: Some("INV-2026-0042"),   // shown in delivery lists (≤ 320 chars), never sent
    data: &json!({ … }),              // the body's `data`
}).await?;
tx.commit().await?;                   // NOTIFY wakes the worker of every replica
```

- `enqueue` runs two indexed statements and never touches the network: the event row and one
  delivery per enabled endpoint of the environment subscribed to the type or `*` (nothing is
  stored when none is). It returns the event id (`X-Event-Id` = `evt_<32 hex>`).
- **From a Workspace DB:** write a row into an outbox table in the same transaction as the
  change (`id uuid, type text, project_id uuid, payload jsonb, created_at timestamptz`;
  `payload = { "data": …, "subject"?: …, "environment_id"?: … }`, without an environment the
  event goes to every environment of the project), then call
  `webhooks::outbox::relay(&state, &mut workspace_db_conn, OutboxTable::…)`: up to 200 rows
  are enqueued in one control-plane transaction and deleted afterwards. The event id is
  derived from the outbox row and the environment, so a relay repeated after a crash
  between the two commits stores nothing twice. Billing adds its table to `OutboxTable`.
- Endpoint subscriptions accept the names in `service::webhooks::EVENTS`; billing adds its
  own there.
- The body is `{ id, type, created_at, workspace_id, project_id, environment, data }`
  (`environment` = the environment's kind, `production`/`preview`), at most 64 KiB, stored
  once and sent byte for byte on every attempt.

**Delivery.** One worker per replica (`webhooks::spawn_worker`), woken by the `NOTIFY` of
`enqueue` and by finished attempts, otherwise asleep until the next due retry (≤ 30 s). It
claims due deliveries with `FOR UPDATE SKIP LOCKED` and a 60 s lease (a crashed or stopped
replica's attempt is retried by anyone after the lease), at most 32 attempts in flight per
replica. Headers: `X-Event-Id`, `X-Timestamp` (Unix seconds of this attempt),
`X-Signature` (base64 Ed25519 over `<X-Timestamp>.<raw body>`), `X-Signature-Key`.
`2xx` within 10 s is success; otherwise retries after 10 s, 1 min, 5 min, 30 min, 2 h, 6 h,
12 h, 24 h, then `failed`. An endpoint with nothing but failures for 3 days is disabled
(`disabled_reason: failing`, audit `webhook.disabled`, its queued deliveries `failed`);
turning it on again clears that. Events and deliveries are purged after 30 days.

**URLs.** `https` only, checked at create/update and on every attempt: every address the
name resolves to must be public (no private, loopback, link-local, CGNAT, …;
`422 validation_failed` `url`/`private_address`), the connection goes to the address that
was checked, redirects are not followed (a `3xx` is a failure). `http://<service>.internal`
is sent to an HTTP router's `internal` listener (overlay address, port 80).
`OUTBOUND_ALLOW_HOSTS` exempts hosts (tests, an operator's own network).

**Keys.** One Ed25519 key per project (`ring`), PKCS#8 sealed with `ENCRYPTION_KEY`
(AAD = project + key id), `key_id` = `whk_` + 16 hex of SHA-256(public key); created with
the project's first endpoint. Rotation lists the previous key for 24 h (maintenance deletes
it an hour later). The sign-in host serves
`GET /.well-known/oxarium-webhook-keys/<client_id>` = `{ keys: [{ key_id, public_key,
created_at }] }` (`Cache-Control: public, max-age=600`).

**API.** `GET/POST /v1/environments/{id}/webhooks` (≤ 5 per environment,
`409 webhook_limit_reached`; the list carries `limits.webhooks_per_environment` and the
project's `signing_keys`), `PATCH/DELETE /v1/webhooks/{id}`, `POST /v1/webhooks/{id}/test`
(sent at once, not retried, answers the attempt), `GET /v1/webhooks/{id}/deliveries`
(`status`, `event`, cursor; 30 days), `POST /v1/webhook-deliveries/{id}/redeliver` (`202`, same
`X-Event-Id`; `409 conflict` while the endpoint is disabled),
`POST /v1/projects/{id}/webhook-signing-key/rotate`. Permissions (auth.md): reading
endpoints and deliveries developer+ / `auth:read`; endpoints of production admin+ (humans
only), of previews developer+ / `auth:write`; redeliver and test developer+ / `auth:write`;
key rotation admin+ (humans only). Audit `webhook.created|updated|deleted|redelivered|
signing_key_rotated|disabled` (URLs without their query).

### What other repos must change for Unified Auth

- **DB router** (`router`): done on its `iteration-5` branch, but its `Cargo.toml` still says
  `0.3.0`, the same as iteration 4. **It must report `router_version` `0.4.0` or later**: the
  control plane sends `roles.platform` only once every DB router (each instance of the
  `db-router` workload on a node that is not removed) has reported such a version
  (`fleet_state.routes_platform`, re-evaluated after each report and changed together with
  the routes generation). A router that has not reported yet, or reports an older version
  (a new instance, a rollback), gets the same generation without the entry. Until the
  version is bumped the auth runtime cannot reach a Workspace DB, by design.
- **Node agent** (`node`): role convergence must leave the role `platform` alone (it is not
  in the instance spec's `roles`; the system migration creates it and sets its verifier);
  `pg_hba` should admit `platform` only from the routers' addresses. Workspace DB instances
  must stop making `readonly` a member of `pg_read_all_data` (the migration revokes it, a
  re-convergence must not grant it back); `SELECT` grants to new `project_<ref>` roles on
  `auth.user_attributes_view` and `auth.project_users_view` are still to be agreed (the
  migration grants the roles that exist when it runs).
- **HTTP router** (`http-router`): the snapshot now carries the platform service `auth`
  (fixed id `00000000-0000-8000-8000-617574680001`, no `environment_id`, upstreams from
  `AUTH_UPSTREAMS`, `state: running`, `wake_url: null`), one host `<slug>.<AUTH_DOMAIN>` per
  workspace with sign-in enabled (certificate from `AUTH_TLS_*` when it covers the host), and
  `hosts[].paths` (`[{prefix, service_id}]`, longest first, left out when empty) from service
  `mount`s. The router's iteration-5 branch reads all three. Still needed there: webhook
  deliveries to `http://<service>.internal` come from the control plane, which is in no
  environment's `sources`, so the internal listener answers `403`; it must accept the
  control plane's overlay address with the environment named by the request (proposal:
  `X-Oxarium-Environment`, accepted only from control-plane sources).
- **CLI / dashboard**: the three endpoints above (`oxa auth`), `auth:read` / `auth:write`
  token scopes.

### Sign-in flows (iteration 5, slice 2: `src/enduser/`)

On the sign-in host (`<slug>.<AUTH_DOMAIN>`, the auth runtime listener), against the
Workspace DB as `platform` (`src/wsdb.rs`, ≤ 4 connections per workspace):

- `GET /.well-known/openid-configuration` lists exactly the endpoints below (cacheable
  10 min). `/token`, `/userinfo`, `/revoke`, discovery and the JWKS answer
  `Access-Control-Allow-Origin: *` (they never read a cookie).
- `GET /authorize`: authorization code + PKCE (`S256` only, a 43-character challenge),
  `scope` must contain `openid`, `state`/`nonce` passed through, `prompt=none|login|consent`,
  `max_age`, `login_hint`, `ui_locales`. The client and its `redirect_uri` are checked
  first, by **exact** match against the registered and automatic URIs; until both are known
  every error is a page, never a redirect. After that errors go back as `error=…&state=…&iss=…`.
  A repeated parameter is refused. Without an SSO cookie no Workspace DB is touched.
- Pages (`/signin`, `/signin/*`, `/consent`, `/logout`): server-rendered HTML, one stylesheet
  (`/assets/signin.css`, `/assets/accent/<rrggbb>.css` with a contrast-checked text colour),
  no script, English / Bahasa Indonesia, branded for the project, CSP of auth.md with
  `frame-ancestors 'none'`. Every form post carries a CSRF token = MAC of the browser's
  pre-session cookie (`__Host-oxa_pre`). The authorization request travels as a MAC'd
  "flow" parameter (1 h), so nothing is stored before sign-in.
- Methods: password (`/signin/password`; Argon2id behind the semaphore; unknown users cost the
  same hashing work and get the same message), email code + magic link (`/signin/email`,
  `/signin/code`, `/signin/link`: the link asks before it is used, works only in the browser
  that asked, 6 digits stored as an HMAC, 10 min, 5 attempts), sign-up (a code first, then
  `/signin/password/set`) and reset (a code, then a new password; ends every other session).
  Passwords: 10–128 characters, not in a short built-in list of common ones, not containing
  the email's local part.
- Sessions: `__Host-oxa_sso` (`Secure; HttpOnly; SameSite=Lax; Path=/`), a 256-bit token whose
  SHA-256 is the key of `auth_private.sessions`; 30 days sliding; a new token on every
  sign-in. Consent (`auth.consents`) is asked once per project; the first one writes
  `user.created` to `auth_private.outbox` in the same statement.
- `GET /logout`: with a valid `id_token_hint` the session ends at once; otherwise a
  confirmation form (a bare link signs no one out). `post_logout_redirect_uri` must be a
  registered logout URI of the client (exact match).
- `POST /token`: `client_secret_basic`, `client_secret_post` (the environment's `oxs_…` key)
  or public clients. `authorization_code`: single use (a reused code revokes what it issued),
  60 s, bound to client, redirect URI and challenge (constant-time). `refresh_token`
  (`offline_access`): 256-bit, stored hashed, 30 days sliding, rotated on every use; the old
  token used again within 30 s gets the same answer (sealed in
  `refresh_tokens.reply_sealed`), after that the family and the SSO session are revoked.
  ID and access tokens are ES256 JWTs of the workspace key (10 min; access token `sid`,
  `scope`, `env`, `attrs` with the `attributes` scope). Failures answer no sooner than 250 ms.
- `GET|POST /userinfo` (access token, checks the session), `POST /revoke` (RFC 7009, the
  token's family).
- Limits: page loads and posts 60/min per address, `/token` 600/min per client and 30
  failures/min per address, sign-ups 10/h per address, 200 requests/s per workspace (in
  memory); password failures 5 per user and 20 per address in 15 min (`auth_private.attempts`,
  shared by replicas); code emails 1 per address per 60 s and 5 per hour (`auth_private.codes`);
  mail on the instance's sender 100/min and 2 000/day per workspace. IPv6 counts per /64.
- Mailer (`src/mailer/`): a minimal SMTP client (STARTTLS or implicit TLS, `AUTH PLAIN`
  only over TLS), a bounded queue (1 000, codes ahead of notices), 4 sends at a time, two
  retries. `MAIL_CAPTURE=on` keeps messages in memory instead (tests, development).
- Outbox relay (`src/enduser/relay.rs`): right after a change, and a task per replica that
  sweeps every workspace with sign-in enabled whose Workspace DB is awake (4 at a time,
  exponential backoff per database, stops with the listeners); every tenth sweep deletes
  expired codes, sessions and failure rows.
- Workspace DB migration `auth_0003_sign_in` (additive): `refresh_tokens.reply_key_id`,
  `reply_sealed`, and `GRANT pg_use_reserved_connections TO platform` (also in
  `auth_0001_platform_role` for new databases; skipped with a NOTICE where the migration role
  lacks superuser or ADMIN OPTION on it, or before Postgres 16). It only matters where the
  node sets `reserved_connections` > 0.

### Not built yet (rest of iteration 5)

`/account`, the users/attributes API, the server API (`/v1/me`, `/v1/users`), Google sign-in,
custom sign-in domains, the "new device" and "password changed" emails, the bundled list of
10 000 common passwords, user counters (`users` are zero until the runtime counts them).

## Analytics (iteration 7, slice 1: web analytics)

`insights.md` "Web analytics": counters, not trails. No raw event, no address and no cookie
is stored; every table is capped per environment and day and has a retention.

```
HTTP router ── report every 10 s ──▶ /agent/v1/http-router/report ─┐
project backend ── POST /v1/events (sign-in host, secret key) ─────┤
                                                                   ▼
                              parse borrowing from the body, pack into a chunk
                                                                   ▼
                              bounded queue (50 000 events per replica)
                                                                   ▼
                    one writer: ≤ 5 000 events per transaction (src/analytics/count.rs)
                                                                   ▼
        analytics_hourly (48 h) · analytics_daily (400 d) · analytics_days · analytics_seen (unlogged)
```

- **Cheap ingest.** A report's events are validated and packed into fixed-size records plus
  one text buffer (`src/analytics/event.rs`): nothing is allocated per event. The writer
  reduces a batch in memory and sends arrays: one upsert of the day's visitor rows (its
  `RETURNING old.last_at` tells new visitors, new visits and new visitors of the hour), one
  insert of (visitor, dimension, key) marks, one statement for both rollups, one for the day
  rows. One connection per replica, so analytics cannot starve the API.
- **Back-pressure.** Without room in the queue the whole router report is answered
  `503 overloaded` with `Retry-After` *before* its counters are recorded, so the router
  sends the same report again and nothing is counted twice. `POST /v1/events` answers the
  same way. Never `500`. A batch that fails is retried twice, then dropped and logged.
- **Shutdown** drains the queue after the listeners closed (10 s at most). A crash loses what
  was queued: seconds of counts.
- **Caps** (`analytics::Caps`): 300 keys per dimension, environment and day (later keys count
  as `(other)`); 50 custom event names per project (later names are dropped and counted in
  `analytics_days.dropped`); 400 000 `analytics_seen` rows per environment and day counted
  exactly, then one visitor in 16 is tracked and counts 16 times, and at 500 000 the day
  stores nothing more (page views stay exact; the answer says `estimated: true`).
- **Retention** runs every 10 minutes, one `DELETE` per table.
- **Counting rules.** Page views drive `total` (visitors, visits) and `path`. A visitor's
  first page view after 30 minutes of silence starts a visit; referrer and UTM values count
  once per visit, from its first page view. Custom events count in `event` only (a
  server-side event's visitor is a hash of the user id, not a browser). `visitors` of an
  hourly row counts a visitor in the hour of their first sight of the day, so hours add up to
  the day; `active_visitors` (kept for `total`) is the distinct visitors of the hour and is
  what the `24h` series shows.
- **The salt** of visitor hashes is one row per day of Asia/Jakarta (`analytics_salts`,
  deleted after 48 hours), created by whichever replica needs it first and sent with the
  routes snapshot; at the change of day the routes generation is bumped.

### What the HTTP router must match for analytics

The contract does not spell these out yet (reported to the lead); this is what the control
plane takes and sends:

- Routes snapshot: top-level `"analytics": { "day": "YYYY-MM-DD", "salt": "<base64, 32 bytes>" }`
  and, on services whose project collects, `"analytics": { "project_id": "<uuid>" }`
  (absent otherwise: serve neither `/_oxarium/a.js` nor `/_oxarium/e`).
- Report: `services[].analytics[]`, at most 2 000 per service and report (more: `422`), each
  `{ "name"?, "path"?, "referrer"?, "utm_source"?, "utm_medium"?, "utm_campaign"?,
  "visitor"?: "<16 hex digits>", "at"?: RFC 3339, "weight"?: n }`. `name` defaults to
  `pageview`; a page view needs a `path` starting with `/`. Malformed events are skipped, the
  report is still taken. `weight` > 1 marks the day as an estimate.
- The report's body may be 4 MiB (provisional); a router with more sends a second report.
- `503` with `Retry-After`: keep the report and send it again unchanged.
- Also taken per service (PlanetScale notes, action 42): `latency_p999_ms`, `latency_max_ms`,
  `bytes_to_client`. Stored in `http_service_stats`; no API shows them yet.

### What the node agent must match (observability)

- PlanetScale notes, action 31: the instance report's `postgres` block may carry
  `"oom_kills": n` (the cgroup's `memory.events` `oom_kill`, counted since the instance was
  created) and `"last_oom": { "at": RFC 3339, "activity": [{ "queryid", "duration_ms",
  "usename" }] }` (at most 10 entries, never query text). A rise of the counter is the audit
  event `database.oom_killed` (system actor) with `kills`, `total`, `at` and `activity`.

### Not built yet (rest of iteration 7)

The numbers of auth and billing in the analytics answer (`new_users`, `active_users`,
`revenue`, the conversions: `null` until their counters exist here), the workspace summary's
traffic, metrics (OB-01), alerts (OB-02), the status page (OB-03), the agent documents
(AG-06). Analytics is off for every new project: nothing here knows that a project came from
a template.

## Tests

```sh
scripts/test.sh                 # all unit + integration tests (needs the compose Postgres)
scripts/test.sh --test authz    # one file
cargo test --lib                # unit tests only, no database
cargo fmt --check && cargo clippy --all-targets -- -D warnings
cargo audit && cargo deny check
```

`tests/supabase_js.rs` drives the sign-in host's `/auth/v1` adapter with the real
`@supabase/supabase-js` (pinned in `tests/supabase-js/package.json`) and needs Node ≥ 20 and,
once, `npm ci --ignore-scripts` in `tests/supabase-js`.

Integration tests (`tests/`) create a fresh database per test (`TEST_DATABASE_URL`, set by
`scripts/test.sh` from `.env`), migrate it as the owner and run the app as the DML-only role
`oxarium_test_runtime` (like production), and drive the real router in-process. Fleet tests also
start the real agent listener on an ephemeral port and talk to it with a simulated agent
(`tests/common/agent.rs`: rustls client, TLS 1.3, client certificates from `/agent/v1/join`,
hyper HTTP/1.1). Iteration 2 (`tests/fleet.rs`, `tests/admin.rs`): join (valid, reused,
expired, revoked, wrong secret, malformed, unknown, reserved labels, pool binding, 8 concurrent
joins with one token, concurrent IPAM), CA pin computed independently from the CA's SPKI,
node certificate fields, renewal (new key; expired within / beyond grace), foreign-CA and
unknown-node certificates, long-poll (immediate on a newer generation, `204` after `wait`,
wake < 1 s on the same replica and across two replicas via `NOTIFY`, parameter validation),
reports → `ready`/health (`suspect`, `down`, recovery; one audit event per transition into or
out of `down`), scheduler (spread, pools, joining nodes ignored, memory fit with `db-free`
overcommit, `unschedulable_reason` codes, partial placement, workload delete), node down →
reschedule, drain make-before-break (stuck without room, replacement first, `drained: true`),
cordon, removal (`409 node_not_drained`, confirmation, fencing of a held long-poll, revoked
renewal/report, peers updated, addresses not reused), isolation (query parameters cannot
change identity; reports about others' instances/operations ignored), restart operations at
most once (5 concurrent requests → one), rolling update, join rate limit; admin authz
(operator `200`, member/token `404`, no credentials `401`), operator grant/revoke/last operator,
instance audit log and paging, WS-04 MFA rule (owners/admins/operators, exemptions, tokens never
asked, promotion to admin), `X-Change-Reason` (audit metadata, approvals, bounds, UTF-8),
runtime DB role limits (DDL, `TRUNCATE`, audit `UPDATE`/`DELETE`, grant function), `GET
/v1/auth/token`, token-derived roles, `members:read`, rename keeps slug. Iteration 1 tests
cover: setup once and
token checks (including 8 concurrent setups), generic login errors, per-email and per-IP login
rate limits, MFA (enrolment, ticket flow, TOTP replay, recovery codes single use, ticket burn,
disable), session cookie attributes, session listing/revocation/rotation, revocation of other
sessions on password change (with a warm cache), invitations (all accept paths, expiry,
revocation), cross-workspace access to **every** resource as another workspace's owner and
token (`404`), the role matrix, token scopes, project pinning, creator demotion and removal,
last-owner protection, CSRF and CORS, variables and environments, approvals (approve, reject,
delete, expiry by read, by decision and by the sweeper), secret values absent from responses,
headers, every table, ciphertexts and TRACE-level logs, problem+json errors, limits,
pagination, audit filters and append-only enforcement, SPA serving.

Iteration 3 (`tests/databases.rs`, 12 tests) runs a cluster per test: the real agent listener,
a simulated edge node running the `db-router` instance and a simulated `db-free` node, a **fake
DB router** (`tests/common/router.rs`: a TLS 1.3 `control` listener with the router's real
service certificate that requires the control plane's client certificate; in `trusted` mode it
logs in to the test Postgres as `oxr_<ref>_<role>` with the **ClientKey from the routes
snapshot**, in `relay` mode it echoes bytes) and a **fake S3** (`tests/common/s3.rs`: signed
ListObjectsV2 / DeleteObjects). Each database the simulated node is asked to run becomes a real
Postgres database whose roles get the control plane's SCRAM verifiers. Covered: create → ready
with managed variables (values decrypted and checked), a **real PG 18 SCRAM password login with
the generated password and a ClientKey login with the routed key**; secrets absent from stored
specs but present in the node's desired state; console (read-only refusal, writes, SQL errors
with SQLSTATE/position, one statement only, row and byte limits, timeouts `57014`, JSON
conversion of int4/int8/float8/bool/NULL/numeric/date/bytea/jsonb), schema browser, extensions (allowlist, `extension_in_use`, failed drop
restored); every permission row for viewer/developer/admin/owner and read/write tokens; Workspace
DB (production, writes human-only, pinned tokens `404`); approvals (applied on decision,
retry-gated with `X-Approval-Id`, mismatch, reuse, other token); restore (make-before-break,
failure keeps the old instance, `restore_target_out_of_range`, daily window) and volume
collection after 24 h (success and failed `volume.delete`); move to a named node, drain, node
down (`node_down`, recovery), forced move, tier change to `db-paid`; delete with backup pruning
after retention (fake S3); temporary logins in routes with expiry and revoke and **routes
long-poll wake < 1 s measured from the commit**, credential rotation; service certificate
rules (wrong node, non-router instance, bad CSR, deleted router fenced) and router reports;
tunnel through the real listener (happy path, foreign `Origin` rejected, text frame `1008`,
per-actor limit); system migrations queued in order with their SQL run on real Postgres; admin
instance list and node detail with postgres instances.

Iteration 4 (`tests/compute.rs`, 13 tests) runs a cluster per test: the real agent listener, a
simulated edge node running the `http-router` instance, a simulated `compute` node that
reports what it is asked to run (healthy, failed, sleeping, stopped, cron runs), and a
**simulated HTTP router** (`tests/common/http_router.rs`: the instance's real service
certificate, the routes long-poll, reports; it resolves hosts and internal names from the
snapshot the way the router does). The controller is driven pass by pass. Covered: deploy of
images with `oxarium.toml` → services created → rank-ordered release with every spec field
checked (`secret_env` with user and managed variables, isolation, hosts, health, command) →
routes snapshot (host, service, upstream address and port, limits, sources, private api only
internal, workers not routed) → second deployment make-before-break (old `draining`, stopped
after the drain, gone) → a deployment that never becomes healthy leaves the previous one
serving → rollback (and `409 no_rollback_target`) → paging and status filter; promote, cancel
(`409 deployment_in_progress` once releasing), supersede, one deployment at a time; the
approval path for tokens on production (approve, reject, cancel, supersede, expiry, promote;
rollback and restart never held; `service.update` / `service.run` / `service.remove`);
recreate when the new set does not fit and when asked, `insufficient_capacity`,
`image_pull_failed`; tier limits (`422 tier_limit_exceeded` with `limit`), operator tier and
resource changes rolled make-before-break without a deployment, replicas, scale to zero,
`unschedulable`; cron specs, runs recorded (last 100, one row per scheduled time), run now as
an `instance.run` operation recorded as `manual`; service definitions (limits, `name_taken`,
`set_by_file`, strict file with the key named, 64 KiB, digest-pinned images,
`builds_unavailable`, migration files stored and not echoed, delete rules); the permission
table for viewer/developer/admin/owner, read/write/unrelated/pinned tokens and another
workspace; `compute_not_ready` without configuration; the project summary and the approvals
`project_id` filter with paging; the `http-router` identity (node certificates refused on
router endpoints and the reverse), the operator certificate in the snapshot with its key
sealed at rest, long-poll wake, router reports, sleeping and unhealthy upstreams; node drain
and node down (instances placed elsewhere, routes follow), environment and project deletion;
managed variables in `secret_env` and the restart after a credential rotation; no secret in
any API answer, audit row, stored spec or TRACE-level log. Later additions: the registry's
`POST /v1/registry/token` (`404` with and without credentials, `Origin` and a form body) and
`GET /v1/registry/jwks` (public members only, cache header, `501` without a registry), and
`build_output_is_stored_with_the_deployment` (a build instance's chunks are taken from its
node only, read through the deployment's logs, and still taken and read after the instance
row is gone; a router instance's chunk stays `404`). Unit tests cover hostnames,
`oxarium.toml` parsing, cron expressions, the release state machine, drains, upstream states,
the spec builder, compute configuration and the compute permission matrix.

Timing-sensitive tests were made robust against a loaded host without loosening what they
prove: wake-up latency is measured from the commit of the change (not from the request start),
upper bounds that only guard against hangs were widened (e.g. the first desired state 10 s),
and the test apps use a 120 s request timeout (an I/O stall on a busy host made the 30 s default
answer `503` in `auth.rs`).

Results on this machine (2026-12-12, `COMPOSE_PROJECT_NAME=oxarium-betest
OXARIUM_POSTGRES_PORT=5582 scripts/test.sh`, host load average 10–12 on 4 CPUs): **106 unit +
74 integration tests, all passing** (13 compute in 126 s, 12 databases in 86 s, 17 fleet,
5 admin/close-out, 27 from iteration 1; a compute test takes 6–16 s alone, more under load).
After the fixes of the iteration-4 integration run (same command with `-j2 --all-targets
--no-fail-fast`): **134 unit + 84 integration tests, all passing** (20 compute in 112 s,
15 databases in 84 s, 17 fleet, 5 admin, 10 auth, 6 authz, 6 http, 5 variables).
`cargo fmt --check` and `cargo clippy --all-targets -- -D warnings` clean; `cargo audit`:
0 vulnerabilities (1641 advisories, 285 crates); `cargo deny check`: advisories, bans,
licenses, sources ok. Scale and load test results below are from iteration 3; compute has
no scale test yet.

## Container

`Dockerfile`: cargo-chef (dependency layer cached until `Cargo.toml`/`Cargo.lock` change),
`--locked`, digest-pinned base images, release profile `lto = "fat"`, `codegen-units = 1`,
`opt-level = 3`, `strip`, `panic = "unwind"` (so a handler panic is a `500`, not a crash).
Final image: `scratch` + one static binary, UID 65532, `HEALTHCHECK` via the binary, exposes
8080 (API) and 8443 (agent listener). Image size: 16.8 MB (iteration 1: 10.2 MB; iteration 2:
13.0 MB with the rustls server side, rcgen and x509-parser; iteration 3 adds ~3.8 MB: axum's
WebSocket support (tungstenite), the hyper HTTP client and rusty-s3 (with its XML parser) for the backup bucket,
webpki-roots, and the database controller, console and pgwire relay code).

`compose.yaml` (project `oxarium`): `postgres:18-alpine` (named volume, `pg_isready` healthcheck),
the one-shot `db-roles`, and the backend (`depends_on: service_healthy` +
`service_completed_successfully`, `read_only`, `cap_drop: [ALL]`, `no-new-privileges`, 2 CPU /
256 MiB / 256 pids), all ports bound to 127.0.0.1 only.

## Fleet scale test

`scripts/fleet-scaletest.sh` builds `examples/fleet_sim.rs` and starts a release container from
the compose image with the same hardening and limits (2 CPUs, 256 MiB, read-only, access log on)
on `127.0.0.1:8484` (API) / `127.0.0.1:8494` (agents), against a throwaway database. The
simulator creates one join token per node through the admin API, pins the CA from the join
command, and runs `SIM_NODES` (default 500) agents that each join with their own P-256 key,
hold a desired-state long-poll (`wait=55`) and report every 10 s (staggered, all instances
`running`) for `SIM_STEADY_SECS` (default 120). Meanwhile an operator cordons/uncordons 5 nodes
every 2.5 s and the simulator times how long until each node's long-poll returns the change;
then five 100-replica `compute` workloads fan out one instance to every node. It fails on any
error, missed wake-up, server `ERROR` log line, restart or OOM kill. RSS and CPU are sampled
from `/proc` every second.

Iteration 3 reruns (2026-12-12, image 16.8 MB) did not produce a valid result, because Postgres
stalled. In the second rerun 500 nodes joined in 3.0 s (p50 111 ms, p99 495 ms, as in
iteration 2). After that, COMMITs took 3.3 s at p50 and up to 39 s (the host's disk was at
65–91 % I/O pressure). Reports and long-polls then waited for pool connections and failed after
5 s (9 485 `500`s). With thousands of those requests queued, RSS rose to 60 MiB (median) and
66 MiB (max). Iteration 3 does not change the fleet path when databases are off, except that at
most 4 desired-state snapshots are built at once. The iteration 2 numbers below therefore remain
the reference.

**Postgres stall reproduction.** With `STALL_SECS` set, the script injects a stall:
`STALL_AFTER_SECS` (default 20) into the steady phase, every transaction that writes `nodes`
sleeps `STALL_COMMIT_MS` (default 2000) at its COMMIT, for `STALL_SECS`. This uses a deferred
constraint trigger that fires once per transaction. Reports then need more connections than the
pool has, so every request waits for one. A stall run passes when RSS stays within 50 MiB from
the start of the stall until 15 s after its end, with no restart. Errors and missed wake-ups are
reported but expected. The 500-node rerun was deferred while the host's disk was saturated by
other workloads (57–95 % I/O pressure). Reduced runs on 2026-12-12 (150 nodes, 40 s of 2 s
commits, image 16.7 MB, `SIM_STEADY_SECS=90`):

| run | stall | RSS before → during (max) | shed `503 overloaded` | reports p50 / p99 | restarts |
| --- | --- | --- | --- | --- | --- |
| caps on (defaults) | 40 s | 22.9 → 27.2 MiB | 326 | 3.8 s / 9.7 s | 0 |
| caps on, earlier script (the stall ran on while `DROP TRIGGER` waited for row locks) | 105 s | 25.4 → 25.8 MiB | 3 611 | 12.6 s / 68 s | 0 |
| caps off (`*_MAX_IN_FLIGHT=100000`) | 68 s | 29.9 → 30.8 MiB | 2 140 (pool timeouts only) | 4.6 s / 35 s | 0 |

At 150 nodes the backlog is bounded by the nodes themselves (one report and one long-poll
each), so the caps save only 3–5 MiB here. What they add is a bound that does not grow with the
fleet: at most `AGENT_MAX_IN_FLIGHT` + `API_MAX_IN_FLIGHT` requests hold state while they wait
for Postgres. Everything else is answered at once and backs off for at least `Retry-After`. The
first 500-node rerun peaked at 66 MiB, while thousands of requests waited on the pool.

Results (2026-12-11, 500 nodes, image `oxarium-backend:dev` 13.0 MB, same shared laptop as the load
test below; the simulator ran on the same 4 threads):

| metric | result |
| --- | --- |
| join (500 nodes, 50 concurrent) | 2.7 s total; p50 106 ms, p99 436 ms |
| server RSS | idle 12–16 MiB (35 MiB right after setup's Argon2 hash); **steady state with 500 nodes: median 42.8 MiB, max 44.4 MiB**; during fan-out max 43.0 MiB; high-water mark incl. the join storm 45.7 MiB (VmHWM) |
| server CPU (steady state, 2-CPU limit) | average 26 % of one core, max 1 s sample 52 % |
| report (`POST /agent/v1/report`, n = 8 748) | p50 4.2 ms, p99 391 ms, max 836 ms |
| first desired state (500 nodes connect and poll at once, incl. TLS handshake) | p50 1.16 s, p99 1.47 s |
| wake-up: operator request sent → node's long-poll has it (n = 220) | **p50 11.8 ms, p99 51 ms**, max 112 ms; 0 missed (of which the cordon/uncordon call itself: p50 9.6 ms, p99 38 ms) |
| fan-out: workloads created → every node has its instance | p50 739 ms, p99 1.06 s |
| long-polls ending in `204` after 55 s | 1 410 |
| errors / server `ERROR` lines / restarts / OOM | 0 / 0 / 0 / no |

What it took: the first runs failed at 500 nodes with `EMFILE` (Docker's soft limit is 1024
open files; 500 nodes × 2 connections plus the database exhausted it and the API stopped
accepting). The binary now raises its soft limit to the hard limit at startup and keeps 256
descriptors out of reach of agents. The idle keep-alive on the agent listener is 5 s (below the
10 s report interval), and the peer list is serialized once per peer-set version and spliced
per node; together these took steady RSS from ~47 MiB (max 50.2) to ~43 MiB.

## Database scale test

`scripts/db-scaletest.sh` builds `examples/db_sim.rs` and starts a release container from the
compose image with the same hardening and limits (2 CPUs, 256 MiB, read-only, access log on)
on `127.0.0.1:8485` / `127.0.0.1:8495` against a throwaway database, with
`ROUTER_REPLICAS=3`. The simulator joins `SIM_DB_NODES` (25) `db-free` nodes and 3 `edge`
nodes (64 CPUs / 64 GiB each, real TLS client certificates), waits for the `db-router`
instances, obtains each router's service certificate through its node and runs **3 simulated
routers** that long-poll the routes and report statistics for every database every 10 s. It
then creates `SIM_DATABASES` (5 000) databases through the public API (1 000 projects × 5
environments, 16 concurrent clients); the nodes report every postgres instance running (with
a backup catalogue) and the routers wait until every database is `ready` in their snapshot.
After a steady phase it times full snapshot fetches and **fan-out**: a temporary login is
created through the API and timed until all 3 routers' long-polls have it. Server RSS and CPU
are sampled from `/proc` every second; any error fails the run.

Status (2026-12-12): **no complete run yet**; the numbers below are from partial runs and are not a
benchmark. The host was shared with several other build and test workloads; its disk sat at
65–91 % I/O pressure (`/proc/pressure/io`) and a single-row Postgres commit took 0.1–3.6 s
(1–5 ms is normal), so every run ended in pool timeouts. What the partial runs showed, and what
changed because of them:

| run | what happened | change |
| --- | --- | --- |
| 1 | 25 + 3 nodes and 3 routers joined; **5 000 databases created in 506 s** (16 clients). Only 13 were `ready` after 10 more minutes. Each controller pass rescanned every database still waiting for its node, 50 at a time, and bumped the routes generation inside each per-database transaction. RSS peaked at 66 MiB while 25 nodes with ~200 postgres specs each rebuilt their desired state at the same time. | The controller only visits databases it can move forward, takes 200 per pass and bumps the routes generation once per pass. At most 4 desired-state snapshots are built at once. |
| 2 | Up to 1 500 databases: RSS max 37 MiB. Pool timeouts (`500`) appeared on unrelated agent endpoints. 1 051 slow `UPDATE fleet_state SET routes_generation …` statements were waiting on the single row while other API transactions committed. | Every routes bump now happens after the commit. Concurrent changes share one bump, so no caller holds the row across its own transaction. After this change the database integration tests took 30 s instead of 400 s, but host load also differed between those runs. |
| 3 | Stopped by the setup timeout: on this host, startup (migrations and CA) took longer than 30 s. | The script now waits up to 2 min. |

To rerun: `scripts/db-scaletest.sh` (`SIM_DATABASES`, `SIM_DB_NODES`, `SIM_ROUTERS`,
`SCALE_KEEP_DIR`) on a host with a normal disk.

## Load test

`scripts/loadtest.sh` (needs [oha](https://github.com/hatoo/oha)) starts a separate backend
container from the compose image with the same hardening and limits (2 CPUs, 256 MiB, access
log on) on `127.0.0.1:8481`, against a throwaway database in the compose Postgres (migrated by
`oxarium_owner`, served by `oxarium_app`; `REQUIRE_MFA=false` so the scripted owner can seed), so the
dev instance is untouched. It performs first-run setup, seeds 20 projects, then sends 100 000
requests at concurrency 100 to each endpoint and fails on any non-2xx. Memory is sampled with
`docker stats` every 0.5 s and read from `/proc/<pid>/status` (VmRSS / VmHWM).

Results (2026-12-12, iteration 3 image `oxarium-backend:dev`, 16.8 MB; API as the DML-only
`oxarium_app` role):

| endpoint | requests | concurrency | req/s | p50 | p95 | p99 | non-2xx |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `GET /healthz` | 100 000 | 100 | 11 513 | 8.0 ms | 16.0 ms | 21.6 ms | 0 |
| `GET /v1/workspaces/{id}/projects` (session cookie, 20 projects) | 100 000 | 100 | 1 920 | 47.2 ms | 82.4 ms | 111.4 ms | 0 |

(Iteration 2, same host: 11 901 and 2 075 req/s; iteration 1: 9 127 and 1 439 req/s; host load
differs between runs.)

Memory (limit 256 MiB):

| state | docker stats | process RSS |
| --- | --- | --- |
| idle, steady (dev instance, fleet CA loaded, no nodes) | 11.3 MiB | — |
| idle, fresh start (startup computes one dummy Argon2id hash) | 22.7 MiB | 31.2 MiB |
| idle after setup + seeding (one more Argon2id hash) | 27.9 MiB | 36.3 MiB |
| peak during both load runs (0.5 s samples) | 12.8 MiB | — |
| high-water mark over the whole run incl. setup (VmHWM) | — | 36.0 MiB |

Context for the numbers: the host is a 2015 laptop CPU (Intel i5-6200U, 2 cores / 4 threads)
that was shared with other workloads (load average 8–13 during these runs); oha, Postgres
(2 CPUs) and the backend (2 CPUs) all ran on it, and traffic went through Docker's userland
port proxy. An earlier run on the same host measured 12 609 req/s and 1 509 req/s. The access
log costs about 25 % on `/healthz` (13.9k vs 10.8k req/s in a side-by-side run). The
authenticated endpoint is bound by Postgres CPU: each request runs two indexed queries
(membership, project page); the session lookup itself is served from the 5 s cache. Argon2id
(7 MiB per hash) dominates peak memory, not request load.

## Operations

- Health: `GET /healthz` (process up), `GET /readyz` (database answers within 2 s, else `503`).
- Shutdown: on SIGTERM/SIGINT the server stops accepting, drains in-flight requests for up to
  30 s, then closes the pool.
- Key rotation: set a new `ENCRYPTION_KEY` + `ENCRYPTION_KEY_ID` and move the old pair to
  `ENCRYPTION_PREVIOUS_KEYS`; new writes use the new key, old rows still decrypt.
- Behind a proxy: terminate TLS there, keep `COOKIE_SECURE=true`, set `TRUSTED_PROXIES`.

See `SECURITY.md` for the OWASP mapping, dependency review and known limitations.

## GitHub App

One GitHub App per instance, registered by an operator through GitHub's manifest flow.

- `POST /v1/admin/github/app/manifest` (operators, a same-origin form post) answers a small
  HTML page that posts the manifest to GitHub. Its own policy is `default-src 'none';
  script-src 'nonce-…'; form-action <GitHub>; frame-ancestors 'none'`, `no-store`.
  `POST /v1/admin/github/app {code, state}` exchanges the code. The app id, private key,
  webhook secret and client secret are sealed in `instance_secrets` and never returned.
- Every state that goes through GitHub is signed (HMAC-SHA-256), bound to the account
  (and workspace) that asked for it, good for ten minutes and usable once. Any failure is
  `422 github_state_invalid`.
- `POST /v1/github/installations {installation_id, state}`: humans only; the account must
  still be an admin of the state's workspace; GitHub must know the installation as this app's.
- `PUT /v1/projects/{id}/repository`: admins, humans only; the installation must belong to
  the workspace and reach the repository.
- `POST /webhooks/github`: no session; `X-Hub-Signature-256` is checked in constant time
  over the raw body (at most 1 MiB), deliveries are deduplicated by `X-GitHub-Delivery` for
  a week. A verified delivery always gets `204`; everything else `401`. `push` to the
  production branch deploys production, pull requests of the same repository (not forks)
  get a preview, a closed pull request or deleted branch removes it.
- Builders clone with an installation token for that one repository (`contents: read`),
  made when the node fetches its desired state and never stored.
- All requests to GitHub go through the outbound client (SSRF rules, `OUTBOUND_ALLOW_HOSTS`).

## Parts of Compute in `Meta.features`

`domains` (a certificate issuer is in place), `logs` (object storage is configured),
`deploys` (deploy settings and previews), `registries`, `builds` (a builder exists),
`github` (the instance app is registered). Endpoints of `domains`, `logs`, `deploys` and
`registries` answer `501 not_supported` when their part is off.

## Billing and ledger (iteration 6)

Implements `../contract-it6/billing.md`: payments of the end users of hosted apps (products,
checkout, provider notifications, subscriptions, entitlements, receipts, refunds) and ledgers
(balances with idempotent credit and debit). The platform never holds money; every amount is
an integer of the currency's minor unit.

- **Where it runs.** Control-plane endpoints under `/v1/…/billing`, `/products`, `/payments`,
  `/subscriptions`, `/ledgers` (API listener). The server API for project backends
  (`/v1/checkouts`, `/v1/payments`, `/v1/users/{id}/…`, `/v1/ledgers/{name}/…`, authenticated
  with the environment's secret key), provider notifications (`/webhooks/{connection_id}`)
  and the payer's pages (`/pay/{token}`, `/receipts/{token}`) are routes of the auth runtime
  (`AUTH_BIND_ADDR`), on the workspace host.
- **Where it is stored.** Configuration (connections with sealed credentials, products and
  price versions, settings, ledger definitions) in the control-plane database
  (`migrations/0030_billing.sql`). Payments, subscriptions, entitlements, receipts, ledger
  accounts and entries in the workspace's Workspace DB (schemas `billing` and `ledger`,
  `src/billing/schema.rs`), reached as role `platform` through the DB router.
- **Switches.** Billing is offered when end-user sign-in is (`AUTH_DOMAIN`); balances only
  with `LEDGER=on` (off by default). See `.env.example`.
- **Providers.** Midtrans, Xendit and Stripe behind one trait (`src/billing/provider`). A
  notification only names a transaction; the status always comes from a lookup at the
  provider. `BILLING_*_URL` replace a provider's base URL for `test` connections only.
- **Timers** (`src/billing/jobs.rs`, once a minute from the maintenance task): reconciliation
  of open payments (every 5 minutes per workspace, 50 lookups per connection), subscription
  reminders and expiry, the ledger integrity check, and volume metering into
  `billing_volume_daily`.
- **Events and email.** `payment.*`, `subscription.*` and `ledger.*` events are written to
  `billing.outbox`, emails (receipts, credit notes, renewal reminders) to
  `billing.mail_queue`, both in the transaction of the change. `billing::jobs::relay_outbox`
  moves the events into the webhook queue (`webhooks::enqueue`) and deletes them: within a
  second of a change on the replica that made it (one relay per workspace for a busy second),
  and once a minute for every workspace with recent activity. An event of a payment or
  subscription goes to the endpoints of its environment, a workspace-ledger entry to every
  environment of the workspace except the project that made it. The event id is derived from
  the outbox row and the environment, so a relay repeated after a crash stores nothing twice.
  A payment's detail lists the deliveries of its events (found by the payment reference, the
  events' subject). Emails are only queued: this branch has no sender for `billing.mail_queue`.
- **Overload.** A write that carries an `Idempotency-Key` is answered `503` with
  `Retry-After` when no pool connection was free in time, never `500`; sending it again with
  the same key is safe.

Tests (need `TEST_DATABASE_URL`; no provider is ever called, `tests/common/providers.rs`
simulates the three):

```sh
cargo test -j1 --lib billing
cargo test -j1 --test ledger
cargo test -j1 --test billing -- --test-threads=1
```
