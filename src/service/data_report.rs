//! `POST /agent/v1/data/report` (fleet-protocol.md): what an `oxa-data` instance counted in the last
//! 10 s, the databases it cannot serve as they are set up, and the secret keys that came from a
//! browser. Requests, errors and latencies are added to the database's minute
//! ([`crate::repo::data_api_metrics`]). A database's `error` is kept (`data_api_errors`): its environment shows
//! `failed` while a report of the last 60 s named it. An exposed key tells the workspace's
//! admins, at most once a day per workspace (like the auth API's notice, auth.md), and only when the
//! hash is a current secret key of the project whose database `ref` names: a made-up or another
//! project's hash raises nothing. Nothing of the key is written.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex, PoisonError};

use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::repo::data_api_metrics::Counted;
use crate::repo::enduser::SecretKeyOwner;
use crate::service::data_api_metrics::LATENCY_STEPS;
use crate::state::AppState;

/// Databases in one report at most (one entry each, about 200 bytes).
const DATABASES_MAX: usize = 4096;
/// The most that one count of a report is taken for: no instance answers so much in 10 s, and a broken
/// count cannot make the write fail for the other databases.
const COUNT_MAX: i32 = 1_000_000_000;
/// Exposed keys in one report at most; more wait for the next one.
const EXPOSED_MAX: usize = 32;
/// The `error` codes that are kept (`data_api_errors`); another is ignored.
pub const ERRORS: [&str; 3] = ["embed_function_missing", "embed_function_denied", "schema_too_large"];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DataReport {
    pub version: String,
    #[serde(default)]
    pub databases: Vec<DatabaseCounts>,
    #[serde(default)]
    pub exposed_keys: Vec<ExposedKey>,
}

/// Counted since the last report.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatabaseCounts {
    #[serde(rename = "ref")]
    pub db_ref: String,
    pub requests: u64,
    pub status_2xx: u64,
    pub status_4xx: u64,
    pub status_5xx: u64,
    /// How many answers fell in each latency step; the zeros at its end may be missing.
    #[serde(default)]
    pub latency: Vec<u64>,
    /// An older instance's, instead of `latency`: they cannot be added up and are not kept.
    #[serde(default)]
    pub latency_p50_ms: Option<f64>,
    #[serde(default)]
    pub latency_p95_ms: Option<f64>,
    pub queued: u64,
    pub shed: u64,
    pub connections: u64,
    /// Why oxa-data cannot serve the database as it is set up (one of [`ERRORS`]).
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExposedKey {
    #[serde(rename = "ref")]
    pub db_ref: String,
    /// Hex SHA-256 of the key, as the snapshot lists it.
    pub sha256: String,
    pub at: String,
}

impl DatabaseCounts {
    fn counted(&self) -> Option<Counted> {
        let count = |n: u64| i32::try_from(n).unwrap_or(COUNT_MAX).min(COUNT_MAX);
        (self.requests > 0 && self.db_ref.len() <= 32).then(|| Counted {
            db_ref: self.db_ref.clone(),
            requests: count(self.requests).into(),
            errors_4xx: count(self.status_4xx).into(),
            errors_5xx: count(self.status_5xx).into(),
            latency: self.latency.iter().take(LATENCY_STEPS).map(|n| count(*n)).collect(),
        })
    }
}

/// The day a workspace's admins were last told by this replica.
static TOLD: LazyLock<Mutex<HashMap<Uuid, i64>>> = LazyLock::new(Mutex::default);

pub async fn record(state: &AppState, report: DataReport) -> AppResult<()> {
    if report.version.len() > 64 || report.databases.len() > DATABASES_MAX || report.exposed_keys.len() > EXPOSED_MAX {
        return Err(AppError::payload_too_large());
    }
    let (refs, errors): (Vec<String>, Vec<String>) = report
        .databases
        .iter()
        .filter_map(|d| {
            let error = d.error.as_deref()?;
            (ERRORS.contains(&error) && d.db_ref.len() <= 32).then(|| (d.db_ref.clone(), error.to_owned()))
        })
        .unzip();
    if !refs.is_empty() {
        sqlx::query(
            "INSERT INTO data_api_errors (database_id, error, seen_at) \
             SELECT DISTINCT ON (d.id) d.id, x.error, now() FROM unnest($1::text[], $2::text[]) AS x(ref, error) \
               JOIN databases d ON d.ref = x.ref AND d.deleted_at IS NULL \
             ON CONFLICT (database_id) DO UPDATE SET error = EXCLUDED.error, seen_at = EXCLUDED.seen_at",
        )
        .bind(&refs)
        .bind(&errors)
        .execute(&state.db)
        .await?;
    }
    let counted: Vec<Counted> = report.databases.iter().filter_map(DatabaseCounts::counted).collect();
    // The notice below does not wait for the numbers.
    if let Err(err) = crate::repo::data_api_metrics::record(&state.db, &counted).await {
        tracing::warn!(error = %err, "what the Data API counted is not kept");
    }
    for key in &report.exposed_keys {
        let Some(hash) = parse_sha256(&key.sha256) else { continue };
        if key.db_ref.len() > 32 {
            continue;
        }
        let owner = match crate::repo::enduser::secret_key_owner(&state.db, &hash).await {
            Ok(Some(owner)) => owner,
            Ok(None) => continue,
            Err(err) => {
                tracing::warn!(error = %err, "exposed key not looked up");
                continue;
            }
        };
        let belongs: Option<bool> = sqlx::query_scalar(
            "SELECT true FROM databases WHERE ref = $1 AND project_id = $2 AND environment_id = $3 \
               AND deleted_at IS NULL",
        )
        .bind(&key.db_ref)
        .bind(owner.project_id)
        .bind(owner.environment_id)
        .fetch_optional(&state.db)
        .await?;
        if belongs.is_none() {
            continue;
        }
        let day = time::OffsetDateTime::now_utc().unix_timestamp() / 86_400;
        let first = {
            let mut told = TOLD.lock().unwrap_or_else(PoisonError::into_inner);
            told.retain(|_, d| *d == day);
            told.insert(owner.workspace_id, day) != Some(day)
        };
        if first {
            tell(state, &owner).await;
        }
    }
    Ok(())
}

fn parse_sha256(hex: &str) -> Option<[u8; 32]> {
    let bytes = data_encoding::HEXLOWER_PERMISSIVE.decode(hex.as_bytes()).ok()?;
    bytes.try_into().ok()
}

async fn tell(state: &AppState, owner: &SecretKeyOwner) {
    let workspace_id = owner.workspace_id;
    let audit = crate::service::AuditCtx::system();
    let event = audit
        .event(Some(workspace_id), "data_api.key_in_browser")
        .project(owner.project_id)
        .meta(json!({ "environment_id": owner.environment_id, "environment_kind": owner.environment_kind }));
    if let Err(err) = crate::repo::audit::insert(&state.db, &event).await {
        tracing::warn!(%workspace_id, error = %err, "data_api.key_in_browser not recorded");
    }
    let auth = &state.config.auth;
    let (Some(smtp), Some(from)) = (auth.mail.as_ref(), auth.mail_from.as_ref()) else { return };
    let admins = match crate::repo::webhooks::workspace_admin_emails(&state.db, workspace_id).await {
        Ok(admins) => admins,
        Err(err) => return tracing::warn!(%workspace_id, error = %err, "key notice: no admins read"),
    };
    let name = match crate::repo::projects::get(&state.db, owner.project_id).await {
        Ok(Some(project)) => format!("{} ({})", project.name, owner.project_ref),
        _ => owner.project_ref.clone(),
    };
    let environment = &owner.environment_kind;
    let subject = format!("The {environment} secret key of {name} was sent from a browser");
    let paragraphs = [
        format!(
            "A call to the Data API of {name} came from a web browser with the project's {environment} secret \
             key, so the key is probably in a public page or app. The call was refused."
        ),
        "Rotate that secret key in the dashboard (Project settings, Auth) and keep the new one on your server only."
            .to_owned(),
    ];
    let html = format!(
        "<!doctype html><html><body style=\"font-family:system-ui,sans-serif\">{}</body></html>",
        paragraphs.iter().map(|p| format!("<p>{}</p>", crate::enduser::pages::esc(p))).collect::<String>()
    );
    for to in admins {
        let mail = crate::mailer::Mail {
            smtp: smtp.clone(),
            from: from.clone(),
            to,
            subject: subject.clone(),
            text: paragraphs.join("\n\n"),
            html: html.clone(),
        };
        if state.mailer.send(mail, crate::mailer::Priority::Notice).is_err() {
            tracing::warn!(%workspace_id, "key notice not queued");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{COUNT_MAX, DataReport, parse_sha256};

    #[test]
    fn a_hash_is_64_hex_digits() {
        assert_eq!(parse_sha256(&"ab".repeat(32)), Some([0xab; 32]));
        assert_eq!(parse_sha256(&"AB".repeat(32)), Some([0xab; 32]));
        assert_eq!(parse_sha256(&"ab".repeat(31)), None);
        assert_eq!(parse_sha256(&format!("{}zz", "ab".repeat(31))), None);
        assert_eq!(parse_sha256(&format!("{}é", "ab".repeat(31))), None);
    }

    #[test]
    fn a_count_is_never_more_than_the_table_takes() -> Result<(), serde_json::Error> {
        let report: DataReport = serde_json::from_value(serde_json::json!({
            "version": "0.1.0",
            "databases": [
                { "ref": "quiet", "requests": 0, "status_2xx": 0, "status_4xx": 0, "status_5xx": 0, "latency": [],
                  "queued": 0, "shed": 0, "connections": 0, "error": "schema_too_large" },
                { "ref": "broken", "requests": u64::MAX, "status_2xx": 0, "status_4xx": 3_000_000_000_u64,
                  "status_5xx": 2, "latency": vec![u64::MAX; 30], "queued": 0, "shed": 0, "connections": 0 },
                { "ref": "older", "requests": 4, "status_2xx": 4, "status_4xx": 0, "status_5xx": 0,
                  "latency_p50_ms": 1.0, "latency_p95_ms": 20000.0, "queued": 0, "shed": 0, "connections": 1 },
            ],
        }))?;
        let counted: Vec<_> = report.databases.iter().filter_map(super::DatabaseCounts::counted).collect();
        assert_eq!(counted.iter().map(|c| c.db_ref.as_str()).collect::<Vec<_>>(), ["broken", "older"]);
        let most = i64::from(COUNT_MAX);
        assert_eq!((counted[0].requests, counted[0].errors_4xx, counted[0].errors_5xx), (most, most, 2));
        assert_eq!(counted[0].latency, vec![COUNT_MAX; 25]);
        assert_eq!((counted[1].requests, counted[1].latency.len()), (4, 0), "its latencies are not kept");
        Ok(())
    }
}
