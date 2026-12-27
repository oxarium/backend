# Oxarium backend

[![ci](https://github.com/oxarium/backend/actions/workflows/ci.yml/badge.svg)](https://github.com/oxarium/backend/actions/workflows/ci.yml)

The control plane of Oxarium, an open-source platform that runs your apps and their Postgres
databases on your own server. It serves the public API used by the dashboard, the `oxa` CLI and
the SDK, and it drives the server's node agent.

APIs, configuration and the self-host layout may still change before 1.0.

Using Oxarium? Start at **[oxarium/oxarium](https://github.com/oxarium/oxarium)**: installation, documentation and issues.

## What it does

- Accounts, workspaces, roles and invitations, API tokens for agents, an audit log.
- Projects and environments with encrypted environment variables.
- Managed Postgres: one database per environment, backups with point-in-time restore, an SQL console.
- Deployments of services from images or source, with rollback, cron runs and approvals.
- An app store: apps of the public catalogue or a compose file of your own, backed up each night.
- Redis, MySQL, MongoDB and more from the same catalogue beside a project's own services, and a set
  of its own for each preview.
- Commands and a terminal in a running service.
- Auth for your apps (sign-in, sessions), billing and a ledger for your customers, web analytics.
- Alerts by mail, Telegram, Discord, Slack or a webhook of your own.
- The node protocol: the server's agent joins over mutual TLS and receives its desired state.

## How it fits

| Repo | Role |
| --- | --- |
| backend (this one) | control plane and API (Rust, axum, Postgres 18) |
| node | agent on the server: containers, databases, network |
| router, http-router | Postgres and HTTP/TLS routers that the agent runs |
| dashboard | web console |
| cli | `oxa` command line and MCP server |
| sdk | `@oxarium/sdk` for apps running on Oxarium |

## Develop

Requires Docker and a recent stable Rust.

```sh
scripts/dev-env.sh                 # creates .env with random secrets, starts Postgres and the API
curl -s http://127.0.0.1:8480/v1/meta
```

The first run reports `setup_required: true`; finish it with `POST /v1/auth/setup` and the
`SETUP_TOKEN` from `.env`. Without Docker, `cargo run` works with the variables of `.env`
exported and a Postgres 18 database (migrated at startup).

## Test

```sh
scripts/test.sh                    # unit and integration tests (uses the compose Postgres)
scripts/test.sh --test authz       # one test file
cargo test --lib                   # unit tests only, no database
cargo fmt --check && cargo clippy --all-targets -- -D warnings
cargo audit && cargo deny check
```

Integration tests create a fresh database per test and run the real router in-process.

## Licence

[GNU Affero General Public License v3.0 only](LICENSE) (`AGPL-3.0-only`), including the analytics
crate in `analytics/`. If you run a modified version as a network service, its users must be able
to get its source. Contributions: see [CONTRIBUTING.md](CONTRIBUTING.md).
