//! The platform status page (OB-03, contract insights.md "Status page").
//!
//! Every 30 s one replica (advisory lock) checks each component of the
//! installation from its own records and stores the reading; a component's
//! published status changes only after two consecutive readings agree. Each
//! day keeps its worst status (90 days). Operators write incidents.
//!
//! Every replica answers `GET /v1/status`, `/status` and `/status.json` from
//! the stored state. With `STATUS_S3_BUCKET` the lock holder also writes
//! `status.json` and `index.html` to that bucket (on the backup storage's
//! endpoint and keys) every 60 s and at once on a change, so the page stays
//! up when the control plane is down: the page says so when `updated_at` is
//! older than 3 minutes.

pub mod incidents;

use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};

use hyper::body::Bytes;
use serde_json::{Value, json};
use sqlx::PgConnection;
use time::OffsetDateTime;
use tokio::sync::Notify;

use crate::config::BackupStorage;
use crate::db::s3::S3Client;
use crate::state::AppState;

pub const COMPONENTS: [&str; 6] = ["api", "database_routing", "app_routing", "builds", "auth", "payments"];

/// The page itself: no external assets, Indonesian and English.
pub const PAGE: &str = include_str!("page.html");

const CHECK_EVERY: Duration = Duration::from_secs(30);
const PUBLISH_EVERY: Duration = Duration::from_secs(60);
const HISTORY_DAYS: i64 = 90;
const LOCK: i64 = 0x0A1E_0B03;
/// How long a router rolling to a new generation still counts as serving.
const ROLLOUT_GRACE: Duration = Duration::from_secs(180);

/// `STATUS_S3_BUCKET`, `STATUS_S3_PREFIX`.
#[derive(Clone, Debug, Default)]
pub struct StatusConfig {
    pub bucket: Option<String>,
    pub prefix: String,
}

pub fn parse(get: &impl Fn(&str) -> Option<String>, errors: &mut Vec<String>) -> StatusConfig {
    let bucket = get("STATUS_S3_BUCKET").filter(|b| !b.is_empty());
    let mut prefix = get("STATUS_S3_PREFIX").unwrap_or_default();
    if !prefix.is_empty() && !prefix.ends_with('/') {
        prefix.push('/');
    }
    let segment_ok = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    if !prefix.is_empty() && !prefix.trim_end_matches('/').split('/').all(segment_ok) {
        errors.push("STATUS_S3_PREFIX must be segments of A-Z, a-z, 0-9, ., _ or - separated by /".into());
    }
    if bucket.is_some() && get("BACKUP_S3_ENDPOINT").is_none() {
        errors.push("STATUS_S3_BUCKET needs the BACKUP_S3_* endpoint and keys".into());
    }
    StatusConfig { bucket, prefix }
}

/// Which components this installation has.
fn components(state: &AppState) -> Vec<&'static str> {
    let c = &state.config;
    COMPONENTS
        .into_iter()
        .filter(|name| match *name {
            "database_routing" => c.databases.enabled(),
            "app_routing" | "builds" => c.compute.enabled(),
            "auth" => c.auth.configured(),
            _ => true,
        })
        .collect()
}

fn rank(status: &str) -> u8 {
    match status {
        "outage" => 2,
        "degraded" => 1,
        _ => 0,
    }
}

fn worst<'a>(a: &'a str, b: &'a str) -> &'a str {
    if rank(b) > rank(a) { b } else { a }
}

/// Healthy share of a set: all → operational, at least half → degraded.
fn by_share(good: i64, total: i64) -> &'static str {
    if total == 0 || good >= total {
        "operational"
    } else if good * 2 >= total {
        "degraded"
    } else {
        "outage"
    }
}

/// Workspaces whose database does not answer. A few of many are a matter of those workspaces, not
/// of the platform: they count from one in twenty on.
fn by_silent(silent: i64, total: i64) -> &'static str {
    if silent * 20 < total { "operational" } else { by_share(total - silent, total) }
}

/// Age of the oldest waiting item against two limits (seconds).
fn by_age(age_s: Option<i64>, degraded_s: i64, outage_s: i64) -> &'static str {
    match age_s {
        Some(age) if age >= outage_s => "outage",
        Some(age) if age >= degraded_s => "degraded",
        _ => "operational",
    }
}

/// Running, healthy instances of a router workload on healthy nodes. An instance rolling to a
/// new generation (assigned after it was placed, under `ROLLOUT_GRACE` ago) counts too: its
/// previous generation serves until the new one is ready, so an upgrade is no outage.
async fn routers(conn: &mut PgConnection, workload: &str) -> Result<&'static str, sqlx::Error> {
    let (good, total): (i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE n.health = 'healthy' AND ( \
                    (i.state = 'running' AND i.healthy IS NOT FALSE) \
                 OR (i.state IN ('pending', 'pulling', 'starting') AND i.created_at < i.generation_since \
                     AND i.generation_since > now() - make_interval(secs => $2)))), \
                count(*) \
           FROM instances i JOIN system_workloads w ON w.id = i.workload_id JOIN nodes n ON n.id = i.node_id \
          WHERE w.name = $1 AND i.desired_state = 'running'",
    )
    .bind(workload)
    .bind(ROLLOUT_GRACE.as_secs_f64())
    .fetch_one(conn)
    .await?;
    Ok(by_share(good, total))
}

/// One reading of a component (public for the test that runs every
/// component's query, whatever the installation offers).
pub async fn check(conn: &mut PgConnection, name: &str) -> Result<&'static str, sqlx::Error> {
    Ok(match name {
        "database_routing" => {
            let routing = routers(&mut *conn, crate::db::ROUTER_WORKLOAD).await?;
            let (good, total): (i64, i64) = sqlx::query_as(
                "SELECT count(*) FILTER (WHERE health = 'healthy'), count(*) FROM nodes \
                  WHERE pool IN ('db-free', 'db-paid') AND status = 'ready'",
            )
            .fetch_one(&mut *conn)
            .await?;
            if rank(by_share(good, total)) > rank(routing) { by_share(good, total) } else { routing }
        }
        "app_routing" => routers(conn, crate::compute::ROUTER_WORKLOAD).await?,
        "builds" => {
            let age: Option<i64> = sqlx::query_scalar(
                "SELECT extract(epoch FROM now() - min(queued_at))::bigint FROM builds WHERE state = 'queued'",
            )
            .fetch_one(conn)
            .await?;
            by_age(age, 15 * 60, 60 * 60)
        }
        "payments" => {
            let age: Option<i64> = sqlx::query_scalar(
                "SELECT extract(epoch FROM now() - min(next_attempt_at))::bigint FROM webhook_deliveries \
                  WHERE status = 'retrying' AND next_attempt_at < now()",
            )
            .fetch_one(conn)
            .await?;
            by_age(age, 10 * 60, 60 * 60)
        }
        // Sign-in runs in this process, but on each workspace's own database ([`crate::reach`]).
        "auth" => {
            let (total, silent) = crate::repo::reach::counts(conn).await?;
            by_silent(silent, total)
        }
        // The API answers (this pass runs in it) and its database too.
        _ => "operational",
    })
}

/// Reads every component once; whether a published status changed.
pub async fn check_all(state: &AppState) -> Result<bool, sqlx::Error> {
    let mut tx = state.db.begin().await?;
    let mine: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)").bind(LOCK).fetch_one(&mut *tx).await?;
    if !mine {
        return Ok(false);
    }
    let mut changed = false;
    for name in components(state) {
        let reading = check(&mut tx, name).await?;
        // A first reading publishes at once; later ones need a second
        // reading that agrees.
        let (status, moved): (String, bool) = sqlx::query_as(
            "INSERT INTO status_components AS c (name, status) VALUES ($1, $2) \
             ON CONFLICT (name) DO UPDATE SET \
                 status = CASE WHEN c.status <> $2 AND c.candidate = $2 THEN $2 ELSE c.status END, \
                 candidate = CASE WHEN c.status = $2 OR c.candidate = $2 THEN NULL ELSE $2 END, \
                 changed_at = CASE WHEN c.status <> $2 AND c.candidate = $2 THEN now() ELSE c.changed_at END \
             RETURNING status, changed_at = now()",
        )
        .bind(name)
        .bind(reading)
        .fetch_one(&mut *tx)
        .await?;
        changed |= moved;
        sqlx::query(
            "INSERT INTO status_days AS d (name, day, status) VALUES ($1, (now() AT TIME ZONE 'UTC')::date, $2) \
             ON CONFLICT (name, day) DO UPDATE SET status = CASE \
                 WHEN array_position(ARRAY['operational', 'degraded', 'outage'], $2) > \
                      array_position(ARRAY['operational', 'degraded', 'outage'], d.status) THEN $2 ELSE d.status END",
        )
        .bind(name)
        .bind(&status)
        .execute(&mut *tx)
        .await?;
    }
    sqlx::query("DELETE FROM status_days WHERE day < (now() AT TIME ZONE 'UTC')::date - $1::int")
        .bind(i32::try_from(HISTORY_DAYS).unwrap_or(90))
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(changed)
}

fn rfc3339(t: OffsetDateTime) -> String {
    t.format(&time::format_description::well_known::Rfc3339).unwrap_or_default()
}

/// The published document (`PlatformStatus`).
pub async fn document(state: &AppState) -> Result<Value, sqlx::Error> {
    let names = components(state);
    let current: Vec<(String, String, OffsetDateTime)> =
        sqlx::query_as("SELECT name, status, changed_at FROM status_components").fetch_all(&state.db).await?;
    let days: Vec<(String, time::Date, String)> = sqlx::query_as(
        "SELECT name, day, status FROM status_days WHERE day > (now() AT TIME ZONE 'UTC')::date - $1::int",
    )
    .bind(i32::try_from(HISTORY_DAYS).unwrap_or(90))
    .fetch_all(&state.db)
    .await?;
    let now = OffsetDateTime::now_utc();
    let today = now.date();
    let mut overall = "operational";
    let mut list = Vec::new();
    for name in &names {
        let known = current.iter().find(|(n, _, _)| n == name);
        let status = known.map_or("operational", |(_, s, _)| s.as_str());
        let since = known.filter(|_| status != "operational").map(|(_, _, at)| rfc3339(*at));
        overall = worst(overall, status);
        let history: Vec<Value> = (0..HISTORY_DAYS)
            .rev()
            .map(|back| {
                let day = today - time::Duration::days(back);
                let status = days.iter().find(|(n, d, _)| n == name && *d == day).map_or("unknown", |(_, _, s)| s);
                json!({ "day": day.to_string(), "status": status })
            })
            .collect();
        list.push(json!({ "name": name, "region": null, "status": status, "since": since, "history": history }));
    }
    let incidents = incidents::open(state).await?;
    Ok(json!({ "updated_at": rfc3339(now), "status": overall, "components": list, "incidents": incidents }))
}

// ------------------------------------------------------------------ serving

/// The served document, serialized once per refresh. It is ~22 KB (90 days
/// per component): cloning and serializing it per request took the whole CPU
/// of a debug backend at ~350 req/s, and requests holding pool connections
/// starved behind it.
static LATEST: LazyLock<Mutex<Option<(Instant, Bytes)>>> = LazyLock::new(|| Mutex::new(None));
/// One refresh at a time: requests arriving while it runs wait for its result
/// instead of each reading the tables.
static REFRESH: LazyLock<tokio::sync::Mutex<()>> = LazyLock::new(|| tokio::sync::Mutex::new(()));
static POKE: LazyLock<Notify> = LazyLock::new(Notify::new);

/// Something the page shows changed (an incident): publish now.
pub fn poke() {
    LATEST.lock().unwrap_or_else(PoisonError::into_inner).take();
    POKE.notify_one();
}

fn fresh() -> Option<Bytes> {
    let latest = LATEST.lock().unwrap_or_else(PoisonError::into_inner);
    latest.as_ref().filter(|(at, _)| at.elapsed() < Duration::from_secs(10)).map(|(_, body)| body.clone())
}

/// The document as served (JSON bytes): at most 10 s old.
pub async fn current(state: &AppState) -> Result<Bytes, sqlx::Error> {
    if let Some(body) = fresh() {
        return Ok(body);
    }
    let _refresh = REFRESH.lock().await;
    if let Some(body) = fresh() {
        return Ok(body);
    }
    let body = Bytes::from(serde_json::to_vec(&document(state).await?).unwrap_or_default());
    *LATEST.lock().unwrap_or_else(PoisonError::into_inner) = Some((Instant::now(), body.clone()));
    Ok(body)
}

// ------------------------------------------------------------------ publishing

/// The status bucket on the backup storage's endpoint and keys.
fn bucket(state: &AppState) -> Option<Arc<S3Client>> {
    let name = state.config.status.bucket.clone()?;
    let backup = state.config.databases.backup.as_ref()?;
    let storage = BackupStorage { bucket: name, prefix: state.config.status.prefix.clone(), ..backup.clone() };
    match S3Client::new(&storage, state.fleet.provider.clone()) {
        Ok(client) => Some(Arc::new(client)),
        Err(e) => {
            tracing::error!(error = %e, "status bucket client could not be built");
            None
        }
    }
}

/// Writes the page and its document to the bucket.
pub async fn publish(client: &S3Client, doc: &Value, with_page: bool) -> Result<(), crate::db::s3::S3Error> {
    if with_page {
        client
            .put_typed("index.html", Bytes::from_static(PAGE.as_bytes()), "text/html; charset=utf-8", "max-age=300")
            .await?;
    }
    client.put_typed("status.json", Bytes::from(doc.to_string()), "application/json", "max-age=30").await
}

/// Builds the document and writes it and the page to the status bucket
/// now; `false` without a bucket.
pub async fn publish_once(state: &AppState) -> Result<bool, String> {
    let Some(client) = bucket(state) else { return Ok(false) };
    let doc = document(state).await.map_err(|e| e.to_string())?;
    publish(&client, &doc, true).await.map_err(|e| e.to_string())?;
    Ok(true)
}

pub fn spawn(state: &AppState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(run(state.clone()))
}

async fn run(state: AppState) {
    let client = bucket(&state);
    let mut published: Option<Instant> = None;
    let mut page_written = false;
    loop {
        let poked = tokio::select! {
            () = POKE.notified() => true,
            () = tokio::time::sleep(CHECK_EVERY) => false,
        };
        // The checks and the document in one background turn; writing to the
        // bucket ends it (`turns::outside`).
        let _turn = state.turns.take("status checks").await;
        let changed = match check_all(&state).await {
            Ok(changed) => changed,
            Err(e) => {
                let err = crate::error::AppError::from(e);
                if !crate::http::inflight::starved(&err, "status") {
                    tracing::warn!(error = %err, "status check failed");
                }
                continue;
            }
        };
        if changed {
            LATEST.lock().unwrap_or_else(PoisonError::into_inner).take();
        }
        let Some(client) = client.as_deref() else { continue };
        let due = published.is_none_or(|at| at.elapsed() >= PUBLISH_EVERY);
        if !(changed || poked || due) {
            continue;
        }
        let doc = match document(&state).await {
            Ok(doc) => doc,
            Err(e) => {
                tracing::warn!(error = %e, "status document not built");
                continue;
            }
        };
        match publish(client, &doc, !page_written).await {
            Ok(()) => {
                page_written = true;
                published = Some(Instant::now());
            }
            Err(e) => tracing::warn!(error = %e, "status page not published"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shares_ages_and_the_worst() {
        assert_eq!(by_share(0, 0), "operational");
        assert_eq!(by_share(3, 3), "operational");
        assert_eq!(by_share(1, 2), "degraded");
        assert_eq!(by_share(1, 3), "outage");
        assert_eq!(by_silent(0, 0), "operational", "nobody has sign-in");
        assert_eq!(by_silent(1, 1), "outage", "a server with one workspace");
        assert_eq!(by_silent(1, 2), "degraded");
        assert_eq!(by_silent(1, 20), "degraded");
        assert_eq!(by_silent(1, 21), "operational", "that workspace's own matter");
        assert_eq!(by_silent(11, 21), "outage");
        assert_eq!(by_age(None, 60, 600), "operational");
        assert_eq!(by_age(Some(61), 60, 600), "degraded");
        assert_eq!(by_age(Some(600), 60, 600), "outage");
        assert_eq!(worst("degraded", "operational"), "degraded");
        assert_eq!(worst("degraded", "outage"), "outage");
    }

    #[test]
    fn prefix_and_bucket_settings() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| (*v).to_owned())
        };
        let mut errors = Vec::new();
        let c = parse(
            &env(&[("STATUS_S3_BUCKET", "status"), ("STATUS_S3_PREFIX", "dev/x"), ("BACKUP_S3_ENDPOINT", "h")]),
            &mut errors,
        );
        assert_eq!((c.bucket.as_deref(), c.prefix.as_str()), (Some("status"), "dev/x/"));
        assert!(errors.is_empty());
        parse(&env(&[("STATUS_S3_BUCKET", "status")]), &mut errors);
        parse(&env(&[("STATUS_S3_PREFIX", "a//b")]), &mut errors);
        assert_eq!(errors.len(), 2);
    }
}
