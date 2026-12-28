//! `GET /agent/v1/data/projects` (fleet-protocol.md): what `oxa-data` serves, as one snapshot of its
//! generation (`fleet_state.data_generation`, moved by triggers in the transaction of a change and
//! by the setting after its commit). It holds no secret: public keys and hashes of secret keys.
//! Built once per generation on a replica and shared by every `oxa-data` that asks.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::sync::watch;
use uuid::Uuid;

use crate::enduser::keys::{self, KeyKind};
use crate::error::{AppError, AppResult};
use crate::state::AppState;

/// The DB routers' `data` listener.
pub const ROUTER_DATA_PORT: u16 = 7433;
/// Signing keys of one kind in a snapshot at most (as the JWKS lists them).
const KEYS_MAX: usize = 10;
/// Long-polls waiting at once (a `data` instance holds one).
const WAITERS_MAX: usize = 256;

/// The newest generation this replica heard of, and the snapshot it built last.
pub struct Snapshots {
    newest: watch::Sender<i64>,
    built: Mutex<Option<(i64, Arc<[u8]>)>>,
}

impl Default for Snapshots {
    fn default() -> Self {
        Self { newest: watch::Sender::new(0), built: Mutex::new(None) }
    }
}

impl Snapshots {
    /// The generation moved (its NOTIFY, from any replica): wakes the long-polls.
    pub fn heard(&self, generation: i64) {
        self.newest.send_if_modified(|newest| {
            if generation > *newest {
                *newest = generation;
                true
            } else {
                false
            }
        });
    }

    fn cached(&self, generation: i64) -> Option<Arc<[u8]>> {
        let built = self.built.lock().unwrap_or_else(PoisonError::into_inner);
        built.as_ref().filter(|(g, _)| *g == generation).map(|(_, body)| body.clone())
    }

    fn keep(&self, generation: i64, body: Arc<[u8]>) {
        let mut built = self.built.lock().unwrap_or_else(PoisonError::into_inner);
        if built.as_ref().is_none_or(|(g, _)| *g <= generation) {
            *built = Some((generation, body));
        }
    }
}

/// The long-poll of a `data` instance. It asks after the snapshot it serves with (`since`; 0: it has
/// none yet), and that is noted: an environment is `on` once an instance has its database
/// ([`crate::repo::data_api::EnvironmentState`]). What it asked for does not depend on the note.
pub async fn follow(
    state: &AppState,
    instance_id: Uuid,
    since: i64,
    wait: Duration,
    slot: Option<&crate::http::inflight::Slot>,
) -> AppResult<Option<Arc<[u8]>>> {
    if let Err(err) = crate::repo::data_api::note_holder(&state.db, instance_id, since).await {
        tracing::warn!(error = %err, "which snapshot a Data API instance has is not noted");
    }
    long_poll(state, since, wait, slot).await
}

/// The long-poll: `None` when nothing is newer than `since` within `wait` (or the listener stops);
/// without `since` (0) the snapshot of now at once.
pub async fn long_poll(
    state: &AppState,
    since: i64,
    wait: Duration,
    slot: Option<&crate::http::inflight::Slot>,
) -> AppResult<Option<Arc<[u8]>>> {
    let hub = &state.data_snapshots;
    let mut rx = hub.newest.subscribe();
    if hub.newest.receiver_count() > WAITERS_MAX {
        return Err(AppError::rate_limited(1));
    }
    let generation: i64 = sqlx::query_scalar("SELECT data_generation FROM fleet_state").fetch_one(&state.db).await?;
    hub.heard(generation);
    // `since` 0 (none): the snapshot of now, also while the generation is still 0.
    if since > 0 && *rx.borrow_and_update() <= since {
        if let Some(slot) = slot {
            slot.release();
        }
        let mut shutdown = state.fleet.shutdown.subscribe();
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            if *shutdown.borrow() {
                return Ok(None);
            }
            tokio::select! {
                changed = rx.changed() => {
                    if changed.is_err() || *rx.borrow_and_update() > since {
                        break;
                    }
                }
                () = tokio::time::sleep_until(deadline) => return Ok(None),
                _ = shutdown.changed() => return Ok(None),
            }
        }
        if let Some(slot) = slot {
            slot.reacquire().await?;
        }
    }
    drop(rx);
    // Read again: the body says the generation it was read at.
    let generation: i64 = sqlx::query_scalar("SELECT data_generation FROM fleet_state").fetch_one(&state.db).await?;
    if let Some(body) = hub.cached(generation) {
        return Ok(Some(body));
    }
    let (body, databases) = build(state, generation).await?;
    let body: Arc<[u8]> = body.into();
    hub.keep(generation, body.clone());
    if let Err(err) = crate::repo::data_api::note_served(&state.db, &databases, generation).await {
        tracing::warn!(error = %err, "which databases the Data API serves is not noted");
    }
    Ok(Some(body))
}

#[derive(sqlx::FromRow)]
struct DatabaseRow {
    id: Uuid,
    db_ref: String,
    project_id: Uuid,
    environment_id: Uuid,
    preview: Option<String>,
    project_ref: String,
    api_label: Option<String>,
    schemas: Vec<String>,
    max_rows: i32,
    anon_exact_count: bool,
    anon_timeout_ms: i32,
    user_timeout_ms: i32,
    server_timeout_ms: i32,
    realtime: bool,
    realtime_private_only: bool,
    memory_bytes: i64,
    /// What the DB routers' `pool.data` follows (`crate::db::routes`).
    tier: String,
    node_cpu_millis: Option<i64>,
    running_max_connections: Option<i64>,
}

/// The snapshot of `generation`: the databases whose agent reports the Data API on, of projects
/// whose host is served (sign-in on, not suspended), production and the previews that are not
/// suspended; an entry per host: the project's labels under the apps' domain, and under the ones
/// this server had before ([`crate::names`]), where programs are served as before. With the ids of
/// the databases in it.
async fn build(state: &AppState, generation: i64) -> AppResult<(Vec<u8>, Vec<Uuid>)> {
    let routers: Vec<(Uuid, Option<String>)> = sqlx::query_as(
        "SELECT i.id, n.overlay_address FROM instances i \
           JOIN system_workloads w ON w.id = i.workload_id JOIN nodes n ON n.id = i.node_id \
          WHERE w.spec->>'identity' = 'db-router' AND n.status <> 'removed' ORDER BY i.id",
    )
    .fetch_all(&state.db)
    .await?;
    let rows: Vec<DatabaseRow> = sqlx::query_as(
        "SELECT d.id, d.ref AS db_ref, d.project_id, d.environment_id, \
                CASE WHEN e.kind = 'preview' THEN e.name END AS preview, p.ref AS project_ref, p.api_label, \
                s.schemas, s.max_rows, s.anon_exact_count, s.anon_timeout_ms, s.user_timeout_ms, \
                s.server_timeout_ms, s.realtime, s.realtime_private_only, d.memory_bytes, \
                d.tier, n.cpu_millis AS node_cpu_millis, \
                (i.postgres->>'max_connections')::bigint AS running_max_connections \
           FROM databases d \
           JOIN instances i ON i.id = d.instance_id \
           LEFT JOIN nodes n ON n.id = i.node_id \
           JOIN environments e ON e.id = d.environment_id \
           JOIN projects p ON p.id = d.project_id \
           JOIN workspace_auth a ON a.workspace_id = p.workspace_id AND a.enabled \
           JOIN project_data_api s ON s.project_id = p.id AND s.enabled \
          WHERE d.kind = 'project' AND d.deleted_at IS NULL AND p.suspended_at IS NULL AND e.suspended_at IS NULL \
            AND i.postgres -> 'data_api' ->> 'state' = 'on' \
          ORDER BY d.ref",
    )
    .fetch_all(&state.db)
    .await?;
    let environments: Vec<Uuid> = rows.iter().map(|r| r.environment_id).collect();
    let secret_keys: Vec<(Uuid, String, Option<OffsetDateTime>)> = sqlx::query_as(
        "SELECT environment_id, encode(key_hash, 'hex'), expires_at FROM auth_secret_keys \
          WHERE environment_id = ANY($1) AND (expires_at IS NULL OR expires_at > now()) \
          ORDER BY environment_id, created_at DESC",
    )
    .bind(&environments)
    .fetch_all(&state.db)
    .await?;
    let mut jwks = std::collections::HashMap::<(Uuid, bool), Vec<Value>>::new();
    for row in &rows {
        let preview = row.preview.is_some();
        if jwks.contains_key(&(row.project_id, preview)) {
            continue;
        }
        jwks.insert((row.project_id, preview), project_jwks(state, row.project_id, preview).await?);
    }

    let apps_domain = state.config.compute.apps_domain.as_deref().unwrap_or_default();
    let edition = state.config.console.edition;
    let mut databases = Vec::new();
    let mut ids = Vec::with_capacity(rows.len());
    for row in &rows {
        // The same `pool.data` as the DB routers' route of the database.
        let tier = crate::domain::DatabaseTier::parse(&row.tier).unwrap_or(crate::domain::DatabaseTier::Free);
        let (_, _, pool_data) =
            crate::limits::database_pool_with_data(edition, tier, row.node_cpu_millis, row.running_max_connections);
        let label = row.api_label.as_deref().unwrap_or(&row.project_ref);
        let path = row.preview.as_deref().map(|name| format!("/preview/{name}")).unwrap_or_default();
        let Some(base) = crate::enduser::api_url(&state.config, label) else { continue };
        ids.push(row.id);
        let issuer = format!("{base}{path}/auth/v1");
        let keys: Vec<Value> = secret_keys
            .iter()
            .filter(|(env, _, _)| *env == row.environment_id)
            .map(|(_, sha256, expires_at)| {
                json!({ "sha256": sha256, "expires_at": expires_at.and_then(|t| t.format(&time::format_description::well_known::Rfc3339).ok()) })
            })
            .collect();
        let jwks = jwks.get(&(row.project_id, row.preview.is_some())).cloned().unwrap_or_default();
        let mut labels = vec![row.project_ref.as_str()];
        if let Some(own) = row.api_label.as_deref().filter(|own| *own != row.project_ref) {
            labels.push(own);
        }
        let hosts = labels.into_iter().flat_map(|host_label| {
            let host = format!("{host_label}.{apps_domain}");
            let mut hosts = crate::names::former_hosts(&state.config, &host);
            hosts.insert(0, host);
            hosts
        });
        for host in hosts {
            databases.push(json!({
                "ref": row.db_ref,
                "project_id": row.project_id,
                "environment_id": row.environment_id,
                "host": host,
                "path": path,
                "issuer": issuer,
                "publishable_key": row.project_ref,
                "secret_keys": keys,
                "jwks": jwks,
                "settings": {
                    "schemas": row.schemas,
                    "max_rows": row.max_rows,
                    "anon_exact_count": row.anon_exact_count,
                    "timeouts_ms": {
                        "anon": row.anon_timeout_ms,
                        "authenticated": row.user_timeout_ms,
                        "service_role": row.server_timeout_ms,
                    },
                    "realtime": row.realtime,
                    "realtime_private_only": row.realtime_private_only,
                },
                "memory_bytes": row.memory_bytes,
                "pool_data": pool_data,
            }));
        }
    }
    let db_routers: Vec<Value> = routers
        .into_iter()
        .filter_map(|(id, address)| {
            let address = address?.split('/').next()?.to_owned();
            Some(json!({ "instance_id": id, "address": address, "port": ROUTER_DATA_PORT }))
        })
        .collect();
    serde_json::to_vec(&json!({ "generation": generation, "db_routers": db_routers, "databases": databases }))
        .map(|body| (body, ids))
        .map_err(AppError::internal)
}

/// What the project's address of `preview` or production lists in its JWKS: every key of the kind,
/// the next one an hour before it signs. A project without a key gets its first one here, as at its
/// first token (the trigger then moves the generation again).
async fn project_jwks(state: &AppState, project_id: Uuid, preview: bool) -> AppResult<Vec<Value>> {
    let kind = if preview { KeyKind::Preview } else { KeyKind::Production };
    let mut rows = crate::repo::enduser::project_signing_keys(&state.db, project_id, kind.as_str()).await?;
    if rows.is_empty() {
        keys::load_project(state, project_id, kind).await?;
        rows = crate::repo::enduser::project_signing_keys(&state.db, project_id, kind.as_str()).await?;
    }
    Ok(rows.iter().take(KEYS_MAX).filter_map(|row| keys::jwk(&row.kid, &row.public_key)).collect())
}
