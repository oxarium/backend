# 1 GB single-server profile — measurement notes (paused)

Work on the 1 GB profile was stopped on 2026-12-12 by owner decision (features first; it
returns after iteration 8). Nothing was tuned or delivered: no settings changed, no compose
profile. This file keeps what was measured so the work can resume from here.

Every number below is **one snapshot at idle** on the shared dev host (4 CPUs, 11.8 GiB RAM,
Docker 29.8.1, cgroup v2), taken on 2026-12-12. No load test was run. Treat them as a starting
point, not as a budget.

How to read the columns: "docker stats" is the cgroup's `memory.current` minus inactive page
cache; "RSS" is `VmRSS` of the process from `docker top` and also counts file-backed pages of
the binary, so it can be higher than the cgroup figure.

## Measured

### Dev stack as configured today (compose project `oxarium`, untouched)

| Component | docker stats | Process RSS | Processes / threads | Conditions |
| --- | --- | --- | --- | --- |
| `oxarium-backend:dev` | 9.4 MiB (limit 256) | 11.9 MiB | 1 process, 3 threads | up 14 min, idle |
| control-plane Postgres (`postgres:18-alpine`, image defaults) | 212.3 MiB (limit 512) | — | 22 processes: 3 I/O workers, 13 idle API connections | up 3 h, after test runs |

### Node dev "server" containers (compose project `oxarium-nodes`, read-only look)

Image `oxarium-nodes/node:dev`, built 06:13 from the `node/` working tree (uncommitted
iteration-3 work).

| Process | RSS | Threads |
| --- | --- | --- |
| `oxarium-node run` | 5.4 – 5.5 MiB (3 nodes) | 2 |
| `containerd` 2.3.8 inside a node | 36 – 50 MiB (5 nodes, two readings) | 9 – 12 |
| `containerd-shim-runc-v2`, one per instance | 10.8 MiB (1 instance) | 10 |

Whole node container, docker stats: 10.4 – 10.8 MiB with no instance (3 nodes), 29.7 MiB
(node1), 81 MiB on the `db` node while one Postgres instance was running `initdb`.

### Container runtime on the host

| Process | RSS | Note |
| --- | --- | --- |
| `dockerd` | 123 MiB | 54 threads; this host runs 27 containers, so an upper bound |
| host `containerd` | 49 MiB | |
| `containerd-shim-runc-v2` | 10.0 MiB average | 27 shims |

### One tuned control-plane boot (throwaway project, removed again)

Fresh empty database, about 20 s after the API became healthy, no traffic.

| Component | docker stats | cgroup `memory.stat` | Processes |
| --- | --- | --- | --- |
| Postgres | 48.9 MiB | anon 14.8, shmem 9.0, kernel 7.1, file 67.5 MiB | 10 (5 API connections) |
| backend | 13.9 MiB | anon 8.8, kernel 0.5, file 4.7 MiB | 1 process, 3 threads, RSS 16.8 MiB |

Settings of that boot, for the record: Postgres `shared_buffers=16MB`, `max_connections=16`,
`io_method=sync`, `max_parallel_workers=0`, `autovacuum_max_workers=1`,
`max_logical_replication_workers=0`, `max_wal_size=96MB`, `shm_size` 32 MiB; backend
`DB_MAX_CONNECTIONS=8`, `TOKIO_WORKER_THREADS=2`, `PASSWORD_HASH_CONCURRENCY=1`.

This is **not** a like-for-like comparison with the 212 MiB above: that database had three hours
of test traffic behind it, this one was empty. It shows the floor, not the saving.

### Image sizes (`docker images`, uncompressed)

| Image | Size |
| --- | --- |
| `oxarium-backend:dev` | 16.7 MB |
| `oxarium-router-build:local` | 4.95 MB |
| `oxarium-postgres:18.7-1` | 750 MB |
| `oxarium-nodes/node:dev` (dev only) | 719 MB |
| `postgres:18-alpine` | 449 MB |

## Not measured

- Anything under load: the existing `scripts/loadtest.sh` was not run against any tuned setting.
- Tenant Postgres: no idle or active footprint under any setting or memory limit. The free-tier
  default (256 MiB) and the PRD's "60–120 MB per small active instance" are both unverified.
- `oxarium-router` under the node agent, and the whole stack booted together.
- Whether `TOKIO_WORKER_THREADS`, mimalloc options or `GOGC`/`GOMEMLIMIT` for containerd move
  RSS at all. The single backend reading above is inconclusive.

## Leads for when this resumes

1. **The container runtime costs more than Oxarium's own binaries.** containerd (36–50 MiB)
   plus about 10 MiB of shim per instance is several times the agent (5.5 MiB). On a
   Docker-based single server `dockerd` comes on top. A 900 MiB sum of container limits does
   not fit a 1 GB machine once the kernel and the runtime are counted; the budget has to
   include them.
2. **The backend is a static binary** and could run under systemd with `MemoryMax=` instead of
   a container, which removes one shim and the need for Docker on the server.
3. **Control-plane Postgres defaults are sized for a larger machine**: 128 MiB
   `shared_buffers`, three I/O workers, and the API pool (`DB_MAX_CONNECTIONS=20` in compose)
   holds 13 idle connections.
4. **Argon2id needs about 19 MiB per concurrent hash** (`PASSWORD_HASH_CONCURRENCY`, default 2),
   which is most of the backend's headroom under a 50 MiB target.
5. **`DB_FREE_MEMORY_MB` cannot go below 128** (`src/config.rs` accepts 128–32768), so a lower
   free-tier default needs a code change as well as a contract change.
6. **The real stack has never run end to end**: the dev registry holds only
   `oxarium/postgres:18.7-1`, no router image is pushed, and `node/dev/e2e-postgres.sh` uses a
   router stand-in. A full single-server boot (backend + node + router + tenant databases) needs
   that integration first.
