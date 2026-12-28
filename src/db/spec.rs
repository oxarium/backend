//! The `postgres` instance spec (fleet-protocol.md "Postgres instances").
//!
//! Specs are stored on the instance row without the two storage secrets
//! (`backup.storage.secret_access_key`, `backup.encryption_key`); they are
//! added while a node's desired state is serialized ([`inject_secrets`]),
//! so they never sit in plaintext in the database.

use std::collections::BTreeSet;

use data_encoding::BASE64;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::compute::needs::schema_of;
use crate::config::{BackupStorage, Edition};
use crate::domain::{DatabaseKind, DatabaseTier};
use crate::objects::keys::Principal;
use crate::repo::app_databases::SpecRow;
use crate::repo::data_api::DataApiRow;
use crate::repo::databases::{CredentialRow, DatabaseRow};

pub const DATABASE_NAME: &str = "main";
/// Login role of the control plane and the auth runtime in a Workspace DB
/// (auth.md "Workspace DB changes"): member of `oxarium_system`, reachable
/// only through a router's `control` listener in trusted mode.
pub const PLATFORM_ROLE: &str = "platform";
/// The Data API's two logins in a project database (docs/data-api.md section 2). They travel as
/// `data_api`'s verifiers, never as roles, and no router listener offers them before the Data
/// API's own.
pub const DATA_API_LOGINS: [&str; 2] = ["authenticator", "oxa_service"];
pub const HOST: &str = "db.oxarium.internal";
pub const PORT: u16 = 5432;
/// The same for whoever takes a database only with TLS (contract "The DB router").
pub const TLS_PORT: u16 = 5433;
/// Full backups kept (both tiers: daily keeps 7, pitr has a 7-day window).
pub const RETAIN_FULL: u32 = 7;
pub const RETENTION_DAYS: i32 = 7;
pub const BASE_BACKUP_INTERVAL_H: u32 = 24;

/// Client connections of one database through a router (database.md "Clients per database"): a
/// self-hosted server sets no number of its own (the most a route may say; the router's own caps
/// decide), the cloud 200 on Free and 1 000 on Pro.
pub fn max_clients(edition: Edition, tier: DatabaseTier) -> u32 {
    crate::limits::database_of(edition, tier, 0).max_clients
}

/// `daily` (free) or `pitr` (paid).
pub fn backup_mode(tier: DatabaseTier) -> &'static str {
    match tier {
        DatabaseTier::Free => "daily",
        DatabaseTier::Paid => "pitr",
    }
}

/// Router pool size per database.
pub fn pool_size(tier: DatabaseTier) -> u32 {
    match tier {
        DatabaseTier::Free => 5,
        DatabaseTier::Paid => 15,
    }
}

/// Connections of the `platform` role (sign-in and billing in a Workspace
/// DB) per router and database, outside [`pool_size`] (database.md "The DB
/// router").
pub fn platform_share(tier: DatabaseTier) -> u32 {
    match tier {
        DatabaseTier::Free => 4,
        DatabaseTier::Paid => 6,
    }
}

/// Postgres settings of a tier (database.md "Tiers"). The node adds the
/// platform tuning shared by both tiers; paid databases scale with their
/// memory limit `M`. Changes reach existing databases with a reload; the
/// ones read only at server start (`shared_buffers`, `max_connections`)
/// wait for the database's next start.
pub fn settings(tier: DatabaseTier, memory_bytes: i64) -> Value {
    const MIB: i64 = 1024 * 1024;
    match tier {
        // 17: router pool 5, the platform share 4, session and console
        // logins, and the 3 reserved slots (2 superuser, 1 platform).
        DatabaseTier::Free => json!({ "shared_buffers": "32MB", "max_connections": 17, "work_mem": "2MB" }),
        DatabaseTier::Paid => {
            let m = memory_bytes.max(256 * MIB) / MIB;
            json!({
                "shared_buffers": format!("{}MB", (m / 4).max(32)),
                // The planner's view of the cache: 60 % leaves room for
                // backends and WAL-G inside the cgroup.
                "effective_cache_size": format!("{}MB", m * 6 / 10),
                "maintenance_work_mem": format!("{}MB", (m / 16).min(256)),
                "max_wal_size": "1GB",
                "autovacuum_max_workers": 3,
                "autovacuum_naptime": "30s",
                // About one backend per 32 MiB on top of 10, never above 60.
                "max_connections": (10 + m / 32).min(60),
                "work_mem": "4MB",
            })
        }
    }
}

/// A database's backups, as the control plane's S3 client names them
/// (it adds `BACKUP_S3_PREFIX`).
pub fn backup_prefix(database_id: Uuid) -> String {
    format!("{}{database_id}/", databases_prefix(""))
}

/// What every database's prefix in the bucket begins with; its id and a slash follow.
pub fn databases_prefix(key_prefix: &str) -> String {
    format!("{key_prefix}databases/")
}

/// The storage as agents are told, without its secret key and a database's own `prefix`.
pub fn place(storage: &BackupStorage) -> Value {
    json!({
        "endpoint": storage.endpoint,
        "region": storage.region,
        "bucket": storage.bucket,
        "access_key_id": storage.access_key_id,
        "force_path_style": storage.force_path_style,
    })
}

/// `BACKUP_S3_PREFIX` of the installation ("" without storage).
pub fn key_prefix(storage: Option<&BackupStorage>) -> &str {
    storage.map_or("", |s| s.prefix.as_str())
}

/// The same prefix in the bucket, as agents (WAL-G) use it.
pub fn node_prefix(key_prefix: &str, database_id: Uuid) -> String {
    format!("{key_prefix}{}", backup_prefix(database_id))
}

/// `init` of a fresh database.
pub fn init_new() -> Value {
    json!({ "mode": "new" })
}

/// `init` restoring this database's own backups (`target`: `"latest"`,
/// `{"time"}` or `{"backup"}`).
pub fn init_restore(key_prefix: &str, database_id: Uuid, target: Value) -> Value {
    json!({ "mode": "restore", "from_prefix": node_prefix(key_prefix, database_id), "target": target })
}

/// A restore verification copy (iteration 8): restores the latest backup
/// and never archives (fleet-protocol "Restore verification").
pub fn init_verify(key_prefix: &str, database_id: Uuid) -> Value {
    json!({ "mode": "verify", "from_prefix": node_prefix(key_prefix, database_id), "target": "latest" })
}

/// `init` of a backup download's copy (fleet-protocol "Backup download").
/// `upload_url` is a credential: the spec is never shown to users.
pub fn init_dump(key_prefix: &str, database_id: Uuid, backup: &str, upload_url: &str, max_bytes: i64) -> Value {
    json!({
        "mode": "dump",
        "from_prefix": node_prefix(key_prefix, database_id),
        "target": { "backup": backup },
        "dump": { "upload_url": upload_url, "max_bytes": max_bytes },
    })
}

/// A restore of the database's own or another's backups: the Data API's logins are new after it
/// (docs/data-api.md section 3).
pub fn restoring(init: &Value) -> bool {
    init.get("mode").and_then(Value::as_str) == Some("restore")
}

/// A throwaway copy (a verification or a download): it never sleeps and
/// takes no client traffic.
pub fn throwaway(init: &Value) -> bool {
    matches!(init.get("mode").and_then(Value::as_str), Some("verify" | "dump"))
}

/// The suffix of a project's preview login (`project_<ref>_preview`, database.md "Previews have a
/// Workspace DB login of their own").
pub const PREVIEW_SUFFIX: &str = "_preview";

pub struct SpecInput<'a> {
    pub db: &'a DatabaseRow,
    pub credentials: &'a [CredentialRow],
    pub volume_id: Uuid,
    pub ingress_from: &'a [String],
    /// Where its backups go ([`crate::db::storage::of`]). `None`: no `backup` at all, so the agent
    /// archives nothing and makes no base backups.
    pub storage: Option<&'a BackupStorage>,
    pub init: Value,
    /// Full backups the agent keeps: [`RETAIN_FULL`], or the plan's
    /// `download_days` with platform billing on (database.md "Retention by plan").
    pub retain_full: u32,
    /// The node's agent knows `preview_verifier` ([`crate::fleet::PREVIEW_VERIFIER_SINCE`]).
    /// Without it a preview login stays out of the spec, and the node drops that role.
    pub preview_logins: bool,
    /// The node's agent knows `data_api` and `roles[].bypass_rls`
    /// ([`crate::fleet::DATA_API_SINCE`]). Without it neither is sent: an older agent refuses the
    /// whole spec for an unknown field.
    pub data_api_known: bool,
    /// The node's agent knows `roles[].as_owner` ([`crate::fleet::AS_OWNER_SINCE`]).
    pub as_owner_known: bool,
    /// The node's agent knows `schemas` ([`crate::fleet::COMPOSE_SINCE`]).
    pub schemas_known: bool,
    /// The same for `data_api.realtime` ([`crate::fleet::REALTIME_SINCE`]).
    pub realtime_known: bool,
    /// The project's Data API setting (project databases only).
    pub data_api: Option<&'a DataApiRow>,
    /// The databases of the apps in it (the kind `apps` only).
    pub apps: &'a [SpecRow],
    /// No quota: the volume may take the server's disk ([`NO_QUOTA_BYTES`]; self-host.md "No plans,
    /// no plan limits"). The agent's disk guard keeps the disk from filling.
    pub server_disk: bool,
}

/// The volume's quota when there is none: 64 TiB, above any disk (with ZFS a quota above the
/// pool's size is legal). The row keeps its own: the edition decides when a spec is built.
pub const NO_QUOTA_BYTES: i64 = 64 << 40;

/// Builds a spec (without the storage secrets).
pub fn build(input: &SpecInput<'_>) -> Value {
    let db = input.db;
    let project_db = db.kind == DatabaseKind::Project && input.data_api_known;
    let mut roles = Vec::new();
    let mut projects = Vec::new();
    for cred in input.credentials {
        if DATA_API_LOGINS.contains(&cred.role.as_str()) {
            continue;
        }
        // The auth runtime's role is created by a system migration
        // (`auth_0001_platform_role`), not by the node's role convergence.
        if cred.role == PLATFORM_ROLE {
            continue;
        }
        // A preview login travels as its project's `preview_verifier`: the node derives its name.
        if cred.role.starts_with("project_") && cred.role.ends_with(PREVIEW_SUFFIX) {
            continue;
        }
        if cred.role.starts_with("project_") {
            let mut project = json!({ "role": cred.role, "verifier": cred.verifier(), "grants": cred.grants });
            let preview = format!("{}{PREVIEW_SUFFIX}", cred.role);
            if input.preview_logins
                && let Some(p) = input.credentials.iter().find(|c| c.role == preview)
            {
                project["preview_verifier"] = json!(p.verifier());
            }
            projects.push(project);
        } else {
            let mut role = json!({ "name": cred.role, "verifier": cred.verifier() });
            // The console's table view reads every row in a project database; the app's own
            // server by the project's `server_bypasses_rls` (database.md, `app` and row level
            // security).
            let bypass = project_db
                && match cred.role.as_str() {
                    "readonly" => true,
                    "app" => input.data_api.is_some_and(|s| s.server_bypasses_rls == Some(true)),
                    _ => false,
                };
            if bypass {
                role["bypass_rls"] = json!(true);
            }
            // The rights of the owner, unless the project has said that row level security binds its server: it does not
            // bind an owner.
            if cred.role == "app"
                && (project_db && input.as_owner_known && db.app_as_owner)
                && input.data_api.is_none_or(|s| s.server_bypasses_rls != Some(false))
            {
                role["as_owner"] = json!(true);
            }
            roles.push(role);
        }
    }
    // Only with both logins: a database whose logins are not minted yet stays off until they are.
    let data_api = input.data_api.filter(|s| s.enabled && project_db && !throwaway(&input.init)).and_then(|s| {
        let verifier = |name: &str| input.credentials.iter().find(|c| c.role == name).map(CredentialRow::verifier);
        let mut api = json!({
            "schemas": s.schemas,
            "auto_rls": s.auto_rls,
            "authenticator_verifier": verifier(DATA_API_LOGINS[0])?,
            "service_verifier": verifier(DATA_API_LOGINS[1])?,
        });
        if s.realtime && input.realtime_known {
            api["realtime"] = json!(true);
        }
        Some(api)
    });
    let workspace = match db.kind {
        DatabaseKind::Workspace => json!({ "projects": projects }),
        DatabaseKind::Project | DatabaseKind::Apps => Value::Null,
    };
    let backup = input.storage.map(|s| {
        let mut storage = place(s);
        storage["prefix"] = json!(node_prefix(&s.prefix, db.id));
        json!({
            "mode": backup_mode(db.tier),
            "base_backup_interval_h": BASE_BACKUP_INTERVAL_H,
            "retain_full": input.retain_full,
            "storage": storage,
        })
    });
    let quota_bytes = if input.server_disk { NO_QUOTA_BYTES } else { db.quota_bytes };
    let mut volume = json!({ "id": input.volume_id, "quota_bytes": quota_bytes });
    // Plan limits: a database larger than its plan's disk turns read-only above
    // it; a throwaway copy only reads (database.md "Plan limits").
    if let Some(limit) = db.write_limit_bytes.filter(|l| *l < quota_bytes && !throwaway(&input.init)) {
        volume["write_limit_bytes"] = json!(limit);
    }
    let mut spec = json!({
        "database_id": db.id,
        "ref": db.db_ref,
        "kind": db.kind,
        "image": db.image,
        "resources": { "cpu_millis": db.cpu_millis, "memory_bytes": db.memory_bytes },
        "volume": volume,
        // A verification copy is not reached by routers and never sleeps.
        "sleep_after_s": if throwaway(&input.init) { None } else { db.sleep_after_s },
        "settings": settings(db.tier, db.memory_bytes),
        "statement_timeout_ms": db.statement_timeout_ms,
        "roles": roles,
        "extensions": db.extensions,
        "workspace": workspace,
        "ingress_from": if throwaway(&input.init) { &[][..] } else { input.ingress_from },
        "backup": backup,
        "init": input.init,
    });
    if let Some(data_api) = data_api {
        spec["data_api"] = data_api;
    }
    // The names that a project has for its database say which ones it wants.
    let mut schemas: BTreeSet<&str> = db.names.0.values().filter_map(|part| schema_of(part)).collect();
    // An agent takes no more, and refuses the whole of what asks for it.
    while schemas.len() > 16 {
        schemas.pop_last();
    }
    if project_db && input.schemas_known && !schemas.is_empty() {
        spec["schemas"] = json!(schemas);
    }
    if db.kind == DatabaseKind::Apps {
        spec["settings"]["max_connections"] =
            json!(crate::limits::app_max_connections(Edition::Cloud, db.memory_bytes));
        spec["apps"] = apps(input.apps);
    }
    spec
}

/// Databases of apps that a spec may name (fleet-protocol.md, `apps`).
const APPS_MAX: usize = crate::repo::app_databases::MAX_IN_ONE as usize;

/// The agent refuses a longer list. Two releases at once can make one too many; the open ones go
/// first then, because one that is locked stays so when it is not named.
fn apps(rows: &[SpecRow]) -> Value {
    let mut apps: Vec<&SpecRow> = rows.iter().filter(|a| !a.deleted).collect();
    if apps.len() > APPS_MAX {
        apps.sort_by_key(|a| a.locked);
        apps.truncate(APPS_MAX);
    }
    apps.into_iter().map(app).collect()
}

/// One app's role and database. With no `limit_bytes` it may hold what there is.
fn app(row: &SpecRow) -> Value {
    let mut app = json!({
        "name": row.name,
        "verifier": row.verifier(),
        "connections": row.connections,
        "extensions": row.extensions,
        "locked": row.locked,
    });
    if let Some(limit) = row.limit_bytes {
        app["limit_bytes"] = json!(limit);
    }
    app
}

/// The same spec with a new `init` kept from the stored one (respecs keep
/// how the instance was initialized).
pub fn stored_init(spec: &Value) -> Value {
    spec.get("init").cloned().unwrap_or_else(init_new)
}

/// Who a database is to the server's own storage: itself. One made from another database's backups
/// (its `init` names them) reads those too, until it is `backed_up` on its own: lost before that,
/// it is made from them again.
pub fn storage_principal(spec: &Value, id: Uuid, backed_up: bool) -> Principal {
    let from = spec["init"]["from_prefix"]
        .as_str()
        .and_then(|p| p.strip_prefix("databases/")?.strip_suffix('/'))
        .and_then(|p| Uuid::parse_str(p).ok())
        .filter(|from| *from != id && !backed_up);
    match from {
        Some(from) => Principal::Restored { id, from },
        None => Principal::Database(id),
    }
}

/// Names the storage's key of this database instead of the installation's.
pub fn set_access_key(spec: &mut Value, key_id: &str) {
    if let Some(storage) = spec.pointer_mut("/backup/storage").and_then(Value::as_object_mut) {
        storage.insert("access_key_id".to_owned(), Value::String(key_id.to_owned()));
    }
}

/// Adds the storage secrets for the node's copy of the spec.
pub fn inject_secrets(spec: &mut Value, secret_access_key: &str, encryption_key: &[u8]) {
    let Some(backup) = spec.get_mut("backup").and_then(Value::as_object_mut) else { return };
    backup.insert("encryption_key".to_owned(), Value::String(BASE64.encode(encryption_key)));
    if let Some(storage) = backup.get_mut("storage").and_then(Value::as_object_mut) {
        storage.insert("secret_access_key".to_owned(), Value::String(secret_access_key.to_owned()));
    }
}

/// The database id a stored postgres spec belongs to.
pub fn database_id(spec: &Value) -> Option<Uuid> {
    spec.get("database_id").and_then(Value::as_str).and_then(|s| Uuid::parse_str(s).ok())
}

/// `postgres://<login>.<ref>:<password>@db.oxarium.internal:5432/main`.
pub fn connection_url(login: &str, db_ref: &str, password: &str) -> String {
    format!("postgres://{login}.{db_ref}:{password}@{HOST}:{PORT}/{DATABASE_NAME}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_self_hosted_database_sets_no_number_of_clients() {
        assert_eq!(max_clients(Edition::SelfHost, DatabaseTier::Free), 100_000);
        assert_eq!(max_clients(Edition::SelfHost, DatabaseTier::Paid), 100_000);
    }

    #[test]
    fn a_free_cloud_database_takes_200_clients() {
        assert_eq!(max_clients(Edition::Cloud, DatabaseTier::Free), 200);
    }

    #[test]
    fn a_paid_cloud_database_takes_1000_clients() {
        assert_eq!(max_clients(Edition::Cloud, DatabaseTier::Paid), 1_000);
    }

    #[test]
    fn a_database_is_itself_to_the_storage_and_reads_what_it_is_made_from() {
        let (id, from) = (Uuid::from_u128(1), Uuid::from_u128(2));
        assert_eq!(storage_principal(&json!({ "init": init_new() }), id, false), Principal::Database(id));
        assert_eq!(storage_principal(&json!({}), id, false), Principal::Database(id));
        let own = json!({ "init": init_restore("", id, json!("latest")) });
        assert_eq!(storage_principal(&own, id, false), Principal::Database(id));
        for init in [init_restore("", from, json!("latest")), init_verify("", from)] {
            let spec = json!({ "init": init });
            assert_eq!(storage_principal(&spec, id, false), Principal::Restored { id, from });
            assert_eq!(storage_principal(&spec, id, true), Principal::Database(id), "backed up on its own");
        }
        let mut spec = json!({ "backup": { "storage": { "access_key_id": "oxarium-control" } } });
        set_access_key(&mut spec, "db-x");
        assert_eq!(spec["backup"]["storage"]["access_key_id"], "db-x");
        let mut none = json!({ "backup": { "storage": null } });
        set_access_key(&mut none, "db-x");
        assert!(none["backup"]["storage"].is_null());
    }

    #[test]
    fn a_spec_names_the_apps_that_are_there() {
        let row = |n: usize, locked: bool, deleted: bool| SpecRow {
            id: Uuid::from_u128(n as u128),
            revision: 1,
            name: format!("a_{n:08}"),
            role_iterations: 4096,
            role_salt: vec![0; 16],
            role_stored_key: vec![0; 32],
            role_server_key: vec![0; 32],
            extensions: vec!["vector".to_owned()],
            connections: 100,
            limit_bytes: (n == 2).then_some(1 << 30),
            locked,
            deleted,
        };
        assert_eq!(apps(&[]), json!([]));
        let named = apps(&[row(1, false, false), row(2, true, false), row(3, true, true)]);
        let verifier = row(1, false, false).verifier();
        assert_eq!(
            named,
            json!([
                { "name": "a_00000001", "verifier": verifier, "connections": 100, "extensions": ["vector"],
                  "locked": false },
                { "name": "a_00000002", "verifier": verifier, "connections": 100, "extensions": ["vector"],
                  "locked": true, "limit_bytes": 1 << 30 },
            ])
        );
        let many: Vec<SpecRow> = (0..400).map(|n| row(n, n % 2 == 0, false)).collect();
        let named = apps(&many);
        let open = named.as_array().unwrap().iter().filter(|a| a["locked"] == false).count();
        assert_eq!((named.as_array().unwrap().len(), open), (APPS_MAX, 200));
    }

    #[test]
    fn secrets_are_added_in_place() {
        let mut spec = json!({ "backup": { "mode": "daily", "storage": { "bucket": "b" } } });
        inject_secrets(&mut spec, "s3cret", &[1u8; 32]);
        assert_eq!(spec["backup"]["storage"]["secret_access_key"], "s3cret");
        assert_eq!(spec["backup"]["encryption_key"].as_str().map(str::len), Some(44));
        let mut no_storage = json!({ "backup": { "storage": null } });
        inject_secrets(&mut no_storage, "x", &[0u8; 32]);
        assert!(no_storage["backup"]["storage"].is_null());
    }

    #[test]
    fn tier_settings() {
        assert_eq!(settings(DatabaseTier::Free, 256 << 20)["max_connections"], 17);
        let paid = settings(DatabaseTier::Paid, 1 << 30);
        assert_eq!(paid["shared_buffers"], "256MB");
        assert_eq!(paid["effective_cache_size"], "614MB");
        assert_eq!(paid["maintenance_work_mem"], "64MB");
        assert_eq!(paid["max_wal_size"], "1GB");
        assert_eq!(paid["autovacuum_max_workers"], 3);
        assert_eq!(paid["autovacuum_naptime"], "30s");
        assert_eq!(paid["max_connections"], 42);
        let big = settings(DatabaseTier::Paid, 8 << 30);
        assert_eq!(big["max_connections"], 60, "capped");
        assert_eq!(big["maintenance_work_mem"], "256MB", "capped");
        assert_eq!(big["shared_buffers"], "2048MB");
        assert_eq!(backup_mode(DatabaseTier::Paid), "pitr");
        assert_eq!(
            connection_url("app", "k3x9p2m7q4r8tz", "pw"),
            "postgres://app.k3x9p2m7q4r8tz:pw@db.oxarium.internal:5432/main"
        );
    }
}
