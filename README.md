# Oxarium control plane API (iteration 2: fleet)

Rust implementation of `../contract/openapi.yaml` and `../contract/fleet-protocol.md`:
accounts with TOTP MFA (required for owners, admins and operators), workspaces, roles and
invitations, projects and environments, write-only encrypted environment variables, API tokens
for agents, approvals for agent changes to production, an append-only audit log, and the
**fleet**: instance operators, a mutual-TLS agent listener with its own CA, join tokens, node
lifecycle (cordon, drain, remove), health, a desired-state long-poll fan-out and a scheduler
for system workloads.

Stack: Rust 1.100 (edition 2024), axum 0.8 on hyper 1 (HTTP/1.1 only), tokio, sqlx 0.9 +
Postgres 18, rustls 0.23 (TLS 1.3, ring), rcgen 0.14 + x509-parser 0.18 (fleet CA), Argon2id,
XChaCha20-Poly1305, totp-rs, governor, tracing (JSON), mimalloc. Static musl binary on a
`scratch` image.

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
  | 8481 / 8484 + 8494 | only while `scripts/loadtest.sh` / `scripts/fleet-scaletest.sh` run |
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
| `TRUSTED_PROXIES` | empty | IPs/CIDRs whose `X-Forwarded-For` is honoured |
| `REQUEST_TIMEOUT_SECS` | `30` | per-request timeout (`503`) |
| `DB_MAX_CONNECTIONS` | `10` | pool size (compose sets 20) |
| `PASSWORD_HASH_CONCURRENCY` | `2` | concurrent Argon2id hashes (~19 MiB each) |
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
| `FLEET_OVERLAY_CIDR` | `10.90.0.0/16` | one overlay `/32` per node, never reused |
| `FLEET_INSTANCE_CIDR` | `10.96.0.0/12` | one instance `/24` per node, never reused; must not overlap |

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
  policy.rs      the single authorization table (role, token rule, reach per action)
  error.rs       AppError -> RFC 9457 problem+json (stable `code`, `errors[]`, `request_id`)
  config.rs      env parsing/validation      crypto.rs   tokens, hashing, AEAD keyring
  password.rs    Argon2id on spawn_blocking behind a semaphore
  totp.rs, ratelimit.rs, cache.rs, state.rs, jobs.rs, telemetry.rs, models.rs, domain.rs
migrations/0001_init.sql   schema, indexes, append-only audit triggers (embedded, run at startup)
migrations/0002_*.sql      operators, approval reasons, oxarium_grant_runtime(); 0003_fleet.sql: fleet tables
```

**Request path.** Middleware, outermost first: `envelope` (request id, problem+json
rendering of every error including router 405s, timeouts and panics, security headers,
access log) → `CatchPanicLayer` → CORS → timeout → CSRF → body limit → route. Handlers only
extract and call one service function. Services load the resource, resolve the caller's
`Access` for its workspace (`policy::workspace_access`, `404` if not a member or another
workspace), ask the policy (`require` / `require_in_project`), and run the change plus its audit
event in one transaction.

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
holds only its long-poll connection; the agent must expect closed idle connections), `AGENT_MAX_CONNECTIONS` cap, no session tickets,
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

**Node identity.** Node certificates: 24 h, `CN=<node id>`, SAN URI `urn:oxarium:node:<id>`, EKU
clientAuth, P-256 CSRs only (the agent keeps its key). The mTLS identity is the certificate, never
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
used, issue the certificate, bump the peer-set version and audit `node.joined`. Any token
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
not O(n²)). Peer-set changes (join, removal) are propagated to all nodes at most once per
second. JSON field order is not significant (`network` comes last).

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

## Tests

```sh
scripts/test.sh                 # all unit + integration tests (needs the compose Postgres)
scripts/test.sh --test authz    # one file
cargo test --lib                # unit tests only, no database
cargo fmt --check && cargo clippy --all-targets -- -D warnings
cargo audit && cargo deny check
```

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

Results on this machine (2026-12-11): **58 unit + 45 integration tests, all passing** (14 fleet,
5 admin/close-out, 26 from iteration 1); `cargo fmt --check` and `cargo clippy --all-targets --
-D warnings` clean; `cargo audit`: 0 vulnerabilities (1641 advisories); `cargo deny check`:
advisories, bans, licenses, sources ok (duplicate-version warnings only). Fleet scale and load
test results below.

## Container

`Dockerfile`: cargo-chef (dependency layer cached until `Cargo.toml`/`Cargo.lock` change),
`--locked`, digest-pinned base images, release profile `lto = "fat"`, `codegen-units = 1`,
`opt-level = 3`, `strip`, `panic = "unwind"` (so a handler panic is a `500`, not a crash).
Final image: `scratch` + one static binary, UID 65532, `HEALTHCHECK` via the binary, exposes
8080 (API) and 8443 (agent listener). Image size: 13.0 MB (iteration 1: 10.2 MB; rustls server
side, rcgen and x509-parser add ~2.8 MB).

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

## Load test

`scripts/loadtest.sh` (needs [oha](https://github.com/hatoo/oha)) starts a separate backend
container from the compose image with the same hardening and limits (2 CPUs, 256 MiB, access
log on) on `127.0.0.1:8481`, against a throwaway database in the compose Postgres (migrated by
`oxarium_owner`, served by `oxarium_app`; `REQUIRE_MFA=false` so the scripted owner can seed), so the
dev instance is untouched. It performs first-run setup, seeds 20 projects, then sends 100 000
requests at concurrency 100 to each endpoint and fails on any non-2xx. Memory is sampled with
`docker stats` every 0.5 s and read from `/proc/<pid>/status` (VmRSS / VmHWM).

Results (2026-12-11, iteration 2 image `oxarium-backend:dev`, 13.0 MB; the API now runs as the
DML-only `oxarium_app` role):

| endpoint | requests | concurrency | req/s | p50 | p95 | p99 | non-2xx |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `GET /healthz` | 100 000 | 100 | 11 901 | 7.7 ms | 15.5 ms | 21.4 ms | 0 |
| `GET /v1/workspaces/{id}/projects` (session cookie, 20 projects) | 100 000 | 100 | 2 075 | 44.1 ms | 73.9 ms | 92.6 ms | 0 |

(Iteration 1, same host: 9 127 and 1 439 req/s; host load differs between runs.)

Memory (limit 256 MiB):

| state | docker stats | process RSS |
| --- | --- | --- |
| idle, steady (dev instance, fleet CA loaded, no nodes) | 11.3 MiB | — |
| idle, fresh start (startup computes one dummy Argon2id hash) | 25.7 MiB | 32.0 MiB |
| idle after setup + seeding (one more Argon2id hash) | 30.2 MiB | 36.5 MiB |
| peak during both load runs (0.5 s samples) | 16.8 MiB | — |
| high-water mark over the whole run incl. setup (VmHWM) | — | 36.3 MiB |

Context for the numbers: the host is a 2015 laptop CPU (Intel i5-6200U, 2 cores / 4 threads)
that was shared with other workloads (load average 8–13 during these runs); oha, Postgres
(2 CPUs) and the backend (2 CPUs) all ran on it, and traffic went through Docker's userland
port proxy. An earlier run on the same host measured 12 609 req/s and 1 509 req/s. The access
log costs about 25 % on `/healthz` (13.9k vs 10.8k req/s in a side-by-side run). The
authenticated endpoint is bound by Postgres CPU: each request runs two indexed queries
(membership, project page); the session lookup itself is served from the 5 s cache. Argon2id
(19 MiB per hash) dominates peak memory, not request load.

## Operations

- Health: `GET /healthz` (process up), `GET /readyz` (database answers within 2 s, else `503`).
- Shutdown: on SIGTERM/SIGINT the server stops accepting, drains in-flight requests for up to
  30 s, then closes the pool.
- Key rotation: set a new `ENCRYPTION_KEY` + `ENCRYPTION_KEY_ID` and move the old pair to
  `ENCRYPTION_PREVIOUS_KEYS`; new writes use the new key, old rows still decrypt.
- Behind a proxy: terminate TLS there, keep `COOKIE_SECURE=true`, set `TRUSTED_PROXIES`.

See `SECURITY.md` for the OWASP mapping, dependency review and known limitations.
