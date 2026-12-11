# Security

This document maps the control plane API (iterations 1 and 2) to the OWASP Top 10 (2025, with
the 2021 equivalents), lists ASVS-style controls, gives the fleet threat model, and records the
dependency review. Every
control names the test that proves it. Integration tests live in `tests/` and run against a
real Postgres 18 (`scripts/test.sh`); unit tests live next to the code (`cargo test --lib`).

Report vulnerabilities privately to the maintainers; do not open public issues.

## OWASP Top 10 mapping

| OWASP 2025 (2021) | Controls | Proving tests |
| --- | --- | --- |
| **A01 Broken Access Control** (2021 A01) | One policy table (`src/policy.rs`) decides every action: minimum role, token rule (denied / scope), reach (workspace, listing, project). Resources are always loaded together with the caller's membership: anything outside the caller's workspaces is `404` (no existence oracle), a known resource with an insufficient role is `403`. Project-restricted tokens see only their project (`404` for others, listings filtered). Token scopes are intersected with the creator's *current* role on every request; tokens are revoked when the creator leaves. Last-owner protection runs under a workspace row lock. Owner grants/revocations require owner. Approval decisions are human-only, admin+. | `authz::other_workspaces_resources_are_not_found` (every W1 endpoint as a W2 owner and a W2 token), `authz::role_matrix`, `authz::token_scopes_and_project_restriction`, `authz::tokens_cannot_exceed_their_creator`, `authz::last_owner_is_protected`, `variables::token_changes_to_production_need_approval`, unit `policy::tests::*` |
| **A01 (CSRF)** | Cookie-authenticated unsafe requests (all POST/PUT/PATCH/DELETE without a bearer token, including login/logout/setup) must carry an allowed `Origin` or `Sec-Fetch-Site: same-origin`, and any declared body must be `application/json`. Cookies are `HttpOnly; SameSite=Lax; Path=/` (`__Host-` + `Secure` in production). CORS answers only exact allow-listed origins. | `authz::csrf_protection_for_cookie_sessions` (no origin, foreign origin, text/plain, cross-site, logout, same-origin, bearer exemption, CORS preflight), unit `http::middleware::tests::csrf_rules`, `auth::session_cookie_attributes` |
| **A02 Security Misconfiguration** (2021 A05) | Configuration validated at startup, all problems reported at once, secrets redacted from `Debug`. Secure defaults: `COOKIE_SECURE=true`, empty CORS list, JSON logs. Every API response: `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`, HSTS when cookies are secure. Dashboard: strict CSP (`script-src 'self'`, no inline scripts), immutable hashed assets, `no-cache` index. Container: `scratch`, UID 65532, read-only root FS, `cap_drop: ALL`, `no-new-privileges`, pids/memory/CPU limits. HTTP/1.1 only; no HTTP/2 code compiled. | `http::health_meta_and_headers`, `http::serves_the_dashboard_with_spa_fallback`, `auth::session_cookie_attributes` (HSTS + `__Host-`), unit `config::tests::*` |
| **A03 Software Supply Chain Failures** (2021 A06, A08) | `Cargo.lock` committed, `--locked` builds, base images pinned by digest, `cargo-deny` (advisories incl. unmaintained/yanked, licenses allow-list, crates.io only, bans on `h2`/`openssl`/`native-tls`/`chrono`), `cargo audit`. Minimal features (`default-features = false` everywhere). | `cargo deny check` → `advisories ok, bans ok, licenses ok, sources ok`; `cargo audit` → 0 vulnerabilities (232 crates). See the dependency review below. |
| **A04 Cryptographic Failures** (2021 A02) | Variables, pending approval values and TOTP secrets: XChaCha20-Poly1305 (random 192-bit nonce) with AAD binding the ciphertext to its slot (`variable/v1/{env_id}/{key}`, `approval-value/v1/{id}`, `totp-secret/v1/{account}`), key id stored per row, previous keys accepted for rotation. Passwords: Argon2id m=19456 KiB, t=2, p=1 (OWASP), automatic rehash on login when parameters change. Session tokens, MFA tickets, invitation and API tokens: 256 bits from the OS CSPRNG, only SHA-256 stored. Recovery codes: 79 bits, SHA-256 stored, single use. Secret comparisons in constant time (`subtle`). | `variables::secret_values_never_leave_the_server` (no plaintext in any table dump or ciphertext), `variables::encrypted_values_are_bound_to_their_slot`, unit `crypto::tests::seal_open_roundtrip_and_aad_binding`, `crypto::tests::previous_keys_still_decrypt`, `crypto::tests::constant_time_compare`, `password::tests::production_params_are_owasp`, `auth::mfa_login_replay_and_recovery_codes` (hashes only at rest) |
| **A05 Injection** (2021 A03) | All SQL is static text with bind parameters (sqlx 0.9 only accepts `&'static str` or an explicit `AssertSqlSafe`, which the application never uses). `LIKE` prefixes are escaped. Inputs validated with allow-lists (variable keys `^[A-Z_][A-Z0-9_]{0,127}$`, environment names, roles, scopes). Log output is JSON (escaped); the access log records the route template, never the raw URI. | `http::workspaces_and_audit_filters` (`%` treated literally), unit `repo::audit::tests::like_prefix_escapes`, `variables::variables_crud_and_validation`, unit `validation::tests::*` |
| **A06 Insecure Design** (2021 A04) | Agents cannot change production directly: token writes to production become approvals (encrypted pending value, 7-day expiry, atomic apply under a row lock with re-check, value wiped on any decision). Write-only variables (no read API for values). Typed confirmation for destructive deletes. Production environments cannot be deleted. Race-safe first-run setup (singleton row inside the transaction). | `variables::token_changes_to_production_need_approval`, `variables::approvals_expire`, `auth::concurrent_setup_creates_exactly_one_owner`, `authz::role_matrix` (`confirmation_mismatch`), `variables::variables_crud_and_validation` (`production_protected`) |
| **A07 Authentication Failures** (2021 A07) | Generic `invalid_credentials` for unknown email and wrong password, dummy Argon2 verification for unknown emails, failure audit written off the request path. Rate limits (GCRA): login 20 burst/+1 per 6 s per IP, 5 burst/+1 per 30 s per email, MFA 5/30 s per account plus 5 attempts per ticket, setup and invitation endpoints per IP, password/TOTP changes per account; `Retry-After` on `429`. TOTP (RFC 6238, ±1 step) with replay protection (last used step claimed atomically), 5-minute single-use MFA tickets, 10 single-use recovery codes. Sessions: rotated on login, idle 7 d / absolute 30 d enforced in SQL, listable and revocable, all other sessions revoked on password change; the 5 s auth cache is invalidated on revocation so it is immediate on the instance. Setup requires a constant-time-compared token (generated and logged once if not configured). | `auth::login_errors_are_generic`, `auth::login_is_rate_limited_per_email_and_per_ip`, `auth::mfa_login_replay_and_recovery_codes`, `auth::disabling_mfa_requires_password_and_code`, `auth::password_change_revokes_other_sessions` (cache warmed first), `auth::sessions_can_be_listed_and_revoked` (rotation), `auth::setup_runs_once_and_requires_the_token`, `auth::invitation_flows`, unit `totp::tests::rfc6238_vector_and_step`, `ratelimit::tests::*`, `cache::tests::removal_during_lookup_prevents_stale_insert` |
| **A08 Software or Data Integrity Failures** (2021 A08) | Audit log is append-only in the database (`BEFORE UPDATE OR DELETE` row trigger and `BEFORE TRUNCATE` statement trigger raise). Embedded, ordered migrations run at startup. Approvals apply exactly the reviewed change (key, environment, sealed value bound to the approval id). | `http::workspaces_and_audit_filters` (UPDATE/DELETE/TRUNCATE fail), `variables::token_changes_to_production_need_approval` |
| **A09 Security Logging and Alerting Failures** (2021 A09) | Audit events for every state change (workspace, member, invitation, project, environment, variable, token incl. first use, approval incl. expiry) and account security events (login, failed login, MFA on/off, password change, session revocation), with actor (account / token / system), IP, project and non-secret metadata. Structured JSON logs with request id on every line; failed CSRF checks and 5xx logged. Secrets never logged: variable values, tokens, cookies, setup tokens (except the one-time generated setup token, by design), raw URIs. | `http::workspaces_and_audit_filters`, `variables::secret_values_never_leave_the_server` (captures all logs at TRACE, including SQL, and asserts no value, token or cookie appears) |
| **A10 Mishandling of Exceptional Conditions** (2025 new) | One error type renders RFC 9457 problem+json with a stable `code` and `request_id`; internal errors are logged and returned as an opaque `500 internal`. Panics are caught (`CatchPanicLayer`, `panic = "unwind"`) and rendered as problems. No `unwrap`/`expect` outside tests (clippy `deny`). Request timeout (503), 64 KiB body limit (413), header read timeout (10 s), header count (64) and head size (64 KiB) limits (431). Graceful shutdown drains in-flight requests. | `http::errors_are_problem_json` (404, 405, 400, 422, 413), unit `http::extract::tests::json_error_classes`; header limits verified manually against the container (80 headers → 431, 70 KB header → 431, slow headers closed after 10 s) |
| 2021 A10 SSRF | The API makes no outbound requests derived from user input (its only network peer is Postgres). Invitation links are built from configuration, not from request headers. | by design |

## ASVS-style checklist (selected)

- **V2 Authentication**: Argon2id, min 10 / max 256 characters, no composition rules; TOTP
  MFA with recovery codes; no password hints; credential stuffing throttled per IP and per account.
- **V3 Sessions**: opaque 256-bit tokens, hashed at rest, `__Host-` cookie, rotation on every
  sign-in, idle and absolute timeouts, user-visible session list with revoke, logout deletes server-side.
- **V4 Access control**: deny by default, single policy table, workspace isolation enforced
  in every query path, least-privilege tokens (scopes ∩ creator role, optional project pin, optional expiry).
- **V5 Validation**: JSON only (`415` otherwise), field-level `422` errors with paths,
  strict UUID parsing (invalid ids are `404`), length limits on every string, cursor validation.
- **V6 Cryptography**: AEAD with AAD, per-row key ids, CSPRNG only, constant-time comparisons.
- **V7 Errors and logging**: problem+json, no stack traces or SQL errors to clients, request ids.
- **V8 Data protection**: write-only secrets, `Cache-Control: no-store` on all API responses.
- **V9 Communications**: TLS is terminated by the edge proxy; HSTS and `Secure` cookies when
  `COOKIE_SECURE=true`; Postgres connections support TLS (rustls + webpki roots).
- **V13 API**: CSRF and CORS rules above; bearer tokens never accepted on account endpoints.
- **V14 Configuration**: hardened container, no shell in the image, `cargo deny` in the build gate.

## Fleet threat model (iteration 2)

Assets: the fleet CA key (can mint node identities), node identities (read a node's desired
state including workload specs and env; report its state), join tokens, the overlay address plan.
Trust boundary: the agent listener is internet-facing; nodes are semi-trusted (a node is
trusted only about itself).

| Threat | Impact | Controls | Proving tests |
| --- | --- | --- | --- |
| **Stolen join token** | Attacker enrolls a node in the token's pool and receives workloads placed there (their specs/env) and the peer list. | Single use (row lock + `used_at` in the joining transaction: exactly one of N concurrent joins wins), short default lifetime (15 min, max 24 h), bound to one pool chosen by the operator (a join cannot pick its pool), revocable before use, only SHA-256 of the 256-bit secret stored, never listed again after creation, generic `401 join_token_invalid` for every failure, per-IP join rate limit, `node.joined` audit event with the source IP; operators see the new node as `joining` and can remove it (fencing). | `fleet::join_tokens_are_single_use_expiring_and_pool_bound`, `fleet::concurrent_joins_redeem_a_token_once_and_never_share_addresses`, `fleet::join_rate_is_limited_per_address` |
| **Stolen node certificate (+ key)** | Attacker acts as that node: reads its desired state, sends reports for it. Cannot act as other nodes. | Identity = certificate (CN and SAN URI must agree), never a request parameter; certificates live 24 h (renewal needs the current or a recently expired certificate of the same node, and a removed node cannot renew); removal fences immediately (node record checked on every call, held long-polls end with `403 node_revoked`); keys never leave the node (CSR flow). | `fleet::certificates_pin_identity_and_renewal`, `fleet::drain_is_make_before_break_and_removal_fences_the_node`, `fleet::nodes_only_see_and_report_their_own_state` |
| **Malicious node forging reports** | Lies about its own instances (e.g. "running" when not), tries to touch other nodes' instances/operations, floods the API, or sends hostile input. | Reports update only rows whose `node_id` is the caller's (others' ids are ignored), final operation states are immutable, operation ids run at most once; strict schema with bounds (≤ 1000 instances/operations, 1 MiB body, clipped messages, 16 KiB results, validated addresses, labels and WireGuard keys); per-node rate limits; health is derived server-side from report times; peer endpoints come from join data, not reports. A node can still lie about itself: the scheduler trusts its `running` (make-before-break then removes the old copy), so a lying node can degrade capacity it already hosts, not take over others. | `fleet::nodes_only_see_and_report_their_own_state`, `fleet::restart_operations_run_at_most_once`, `fleet::reports_drive_readiness_and_health_with_audited_transitions` |
| **Compromised CA key** | Attacker mints certificates for any node id (impersonating known nodes) and can MITM agents that trust the pin (server certificates). | Key generated in-process, stored only sealed (XChaCha20-Poly1305 with `ENCRYPTION_KEY`, AAD bound to the CA id); never logged or returned; `pathlen 0`; minted certificates for unknown or removed ids are refused by the node-record check (`403 node_revoked`). Recovery: rotate `ENCRYPTION_KEY`, delete the `fleet_ca` row and re-join every node with the new pin (documented manual procedure; automated CA rotation is a follow-up). | `crypto::tests::seal_open_roundtrip_and_aad_binding`, `fleet::pki::tests::*`, `fleet::certificates_pin_identity_and_renewal` (unknown id) |
| Foreign or forged client certificate | — | rustls/webpki verify the chain to the fleet CA only (TLS 1.3, no fallback); anything else fails the handshake. | `fleet::certificates_pin_identity_and_renewal` |
| Resource exhaustion on the listener | DoS | Connection cap (`AGENT_MAX_CONNECTIONS`, lowered automatically to the open-files limit minus 256 descriptors kept for the API and database, so agents cannot lock operators out), 10 s handshake timeout, 5 s idle timeout, header limits, 1 MiB bodies, 75 s request timeout, ≤ 4 held long-polls per node, rate limits on join/renew/report, no TLS session cache/tickets. | `fleet::long_poll_answers_newer_generations_waits_and_wakes_fast`, scale test (README) |
| Operator account takeover | Full fleet control | Admin area needs a cookie session of an operator (role re-checked per request), WS-04 MFA required for operators, CSRF, every action audited in `/v1/admin/audit`, last-operator protection. | `admin::admin_area_is_for_signed_in_operators_only`, `admin::mfa_is_required_for_changes_by_operators_owners_and_admins` |

## Dependency review (CVE / RUSTSEC)

Versions are from `Cargo.lock` (254 crates). Checked against the RustSec database (1641 advisories,
2026-12-11) with `cargo audit` and `cargo deny check advisories`: **no known vulnerability
applies**. `cargo deny check` reports only duplicate-version warnings (base64, getrandom,
hashbrown, syn, synstructure, windows-sys via transitive dependencies).

| Crate (version) | Relevant advisories | Why not affected |
| --- | --- | --- |
| hyper 1.13.1, hyper-util 0.1.22, httparse 1.10.1, http 1.6.0 | RUSTSEC-2021-0078/0079 (CVE-2021-32715/32714, request smuggling via Content-Length / Transfer-Encoding), RUSTSEC-2021-0020, RUSTSEC-2020-0008, RUSTSEC-2022-0022, RUSTSEC-2019-0033/0034 (http) | All fixed in hyper ≥ 0.14.12 / http ≥ 0.1.20; 1.x is unaffected. |
| h2 — **not in the dependency graph** | HTTP/2 Rapid Reset (CVE-2023-44487), RUSTSEC-2023-0034 (CVE-2023-26964), RUSTSEC-2024-0003, CONTINUATION flood RUSTSEC-2024-0332, RUSTSEC-2026-0258 | The server is built with hyper's `http1` feature only; `h2` is banned in `deny.toml`. |
| axum 0.8.9 / axum-core 0.5.6 | RUSTSEC-2022-0055 (CVE-2022-3212, no default body limit) | Fixed in axum-core ≥ 0.3; the app additionally enforces 64 KiB (256 KiB on variable PUT). |
| tower-http 0.7.1, tower 0.5.3 | RUSTSEC-2021-0135, RUSTSEC-2022-0043 (ServeDir Windows path traversal) | Fixed in ≥ 0.2.1; Linux-only deployment. |
| tokio 1.54.1 | RUSTSEC-2026-0384 (`time::Interval` race in 1.54.0), RUSTSEC-2026-0386, RUSTSEC-2025-0023, RUSTSEC-2023-0001/0005, RUSTSEC-2021-0072/0124 | All patched at or below 1.54.1 (0384 is fixed exactly in 1.54.1, which the maintenance job's `Interval` relies on). |
| rustls 0.23.48, rustls-webpki 0.103.17, ring 0.17.14, webpki-roots 1.0.12 | rustls: RUSTSEC-2024-0336 (CVE-2024-32650, `complete_io` loop on close_notify), RUSTSEC-2024-0399 (server panic on fragmented ClientHello), RUSTSEC-2026-0285 (TLS 1.3 messages across encryption levels), 0346 (`Debug` leaks secrets), 0347 (ECH), 0348 (brotli cert decompression), 0349 (ServerHello downgrade). webpki: RUSTSEC-2023-0053 (path-building CPU DoS), RUSTSEC-2026-0049 (CRL distribution points), 0098/0099 (name constraints), 0104 (CRL parsing panic), 0382 (distrusted intermediates). ring: RUSTSEC-2025-0009 (AES overflow panic), RUSTSEC-2025-0010 (unmaintained notice, withdrawn for ≥ 0.17), RUSTSEC-2025-0007 (withdrawn) | All patched in the locked versions (rustls ≥ 0.23.46, webpki ≥ 0.103.16, ring ≥ 0.17.12). Since iteration 2 rustls is also the **agent listener's server** (TLS 1.3 only, no session resumption, no ECH, no certificate compression, no CRLs: revocation is the node record, not CRLs), so 0399/0285/0348 would have been reachable had they not been patched. |
| tokio-rustls 0.26.6 | RUSTSEC-2020-0019 (CVE-2020-35875, unbounded reads) | Patched (≥ 0.13.1). |
| rustix 1.1.6 (`process` only), linux-raw-sys 0.12.1 | RUSTSEC-2026-0486 (unsound xattr functions) | Patched in 1.1.6; the `fs` module is not even enabled. New in iteration 2: safe `getrlimit`/`setrlimit` to raise the open-files soft limit at startup. |
| rcgen 0.14.12, x509-parser 0.18.1 (`verify`), der-parser 10.0.0, asn1-rs 0.7.2, nom 7.1.3, oid-registry 0.8.1, yasna 0.6.0, pem 4.0.0, rustls-pki-types 1.16.0 | none in RustSec | New in iteration 2 for the fleet CA. Parsing attack surface: CSRs from joining nodes (≤ 8 KiB PEM, signature verified, P-256 only) and node certificates that rustls/webpki already verified against the fleet CA. x509-parser is used for reading, never to decide trust; trust decisions are webpki's. |
| sqlx 0.9.1 (core, postgres) | RUSTSEC-2024-0363 (binary protocol misinterpretation via >4 GiB values) | Fixed in ≥ 0.8.1; requests are capped at 64/256 KiB anyway. |
| time 0.3.55 | RUSTSEC-2020-0071 (CVE-2020-26235, `localtime_r`), RUSTSEC-2026-0009 (RFC 2822 formatting) | Patched (≥ 0.2.23, ≥ 0.3.47); local offsets and RFC 2822 are not used. |
| chrono — **not in the graph** | RUSTSEC-2020-0159, RUSTSEC-2026-0543 (unmaintained) | Banned; `time` is used. |
| serde_json 1.0.157 | RUSTSEC-2026-0649/0650/0659 | Patched in 1.0.157. |
| tracing 0.1.44, tracing-subscriber 0.3.23 | RUSTSEC-2023-0078, RUSTSEC-2025-0055 (CVE-2025-58160, ANSI escapes in logs) | Patched (≥ 0.1.40, ≥ 0.3.20); logs are JSON. |
| sha2 0.11.3 | RUSTSEC-2021-0100 (CVE-2021-45696, AVX2 miscomputation) | Fixed in ≥ 0.9.8. |
| totp-rs 6.0.0 | RUSTSEC-2022-0018 (CVE-2022-29185, timing attack) | Fixed in ≥ 1.1.0; codes are also compared per step with replay protection. |
| mimalloc 0.1.52 / libmimalloc-sys 0.1.49 | RUSTSEC-2022-0094 (bad alignment) | Fixed in ≥ 0.1.39. |
| url 2.5.9, idna 1.1.0 | RUSTSEC-2026-0592, RUSTSEC-2024-0421 (CVE-2024-12224) | Patched (≥ 2.5.9, ≥ 1.0.0); only used to parse `DATABASE_URL`. |
| argon2 0.6.0, chacha20poly1305 0.11.0, subtle 2.6.1, getrandom 0.4.4, governor 0.10.4, uuid 1.29.3, data-encoding 2.11.1, hmac 0.13.0 | none | No advisories. |

## Known limitations and follow-ups

- TLS must be terminated by a reverse proxy; set `TRUSTED_PROXIES` so `X-Forwarded-For` is honoured
  (only the rightmost untrusted hop is used).
- Rate limiters and the 5 s authentication cache are per instance. With several instances, a
  revoked session/token stays valid on *other* instances for up to 5 s, and limits multiply by
  the instance count. A shared store (Postgres or Redis) is the follow-up for multi-instance.
- There is no general per-client API rate limit yet (expected at the edge proxy).
- The API runs as a DML-only role (`MIGRATION_DATABASE_URL` for the owner; compose does this),
  with only `SELECT, INSERT` on the audit log; the triggers remain as a second layer. The schema
  owner or a superuser can still rewrite history: keep their credentials out of the API's
  environment after migrations (a separate migration job is the follow-up), and ship audit events
  off-box for tamper evidence.
- Fleet: no CRLs/OCSP. A removed node's certificate stays cryptographically valid for up to 24 h,
  but every call checks the node record (≤ 5 s cache per replica). The CA key is in the database
  (sealed) and in API memory; an HSM/KMS for the CA is a follow-up, as is CA rotation (the CA
  lives 10 years; startup warns in its last year).
- Fleet scale: long-poll wakeups go through Postgres `NOTIFY` (8 KB payloads, chunked); the
  peer list is O(nodes) per node, so a peer-set change sends O(nodes²) bytes (debounced to 1/s);
  measured up to 500 nodes (README). Beyond a few thousand nodes, peer deltas are the follow-up.
- `ENCRYPTION_KEY` comes from the environment; a KMS/HSM-backed keyring is a follow-up. Key
  rotation is supported (`ENCRYPTION_PREVIOUS_KEYS`) but re-encryption of old rows is not automated.
- Argon2 uses ~19 MiB per concurrent hash (`PASSWORD_HASH_CONCURRENCY`, default 2), which is the
  dominant term of peak memory during login bursts.
