//! Instance settings set after install (contract self-host.md "Settings after install"):
//! mail, backup storage, console OAuth, the Telegram alerts bot, the analytics mode and what all sandboxes of a server
//! may have together.
//!
//! Each group is a set of the same variables `backend.env` takes. A stored group is laid
//! under the environment at start ([`overlay`]) and parsed by [`Config::from_lookup`] like
//! the variables themselves, so a change goes through the very validation a start does;
//! a group with any of its variables in the environment is read-only here.
//!
//! Writes are operators only (a person with MFA, [`crate::http::extract::OperatorAuth`]),
//! checked live before anything is stored, sealed per secret field
//! ([`Aad::InstanceSetting`]), audited without values, and applied by a restart
//! ([`AppState::request_restart`]).

use std::collections::BTreeMap;
use std::time::Duration;

use data_encoding::BASE64;
use hyper::body::Bytes;
use serde::Serialize;
use serde_json::{Map, Value, json};
use time::OffsetDateTime;

use crate::config::Config;
use crate::crypto::{Aad, Keyring};
use crate::error::{AppError, AppResult, ErrorCode};
use crate::principal::Caller;
use crate::repo::audit::Resource;
use crate::sandboxes::numbers::CEILING_MB;
use crate::service::AuditCtx;
use crate::state::AppState;
use crate::validation::Validator;

/// How long one live check may take.
const CHECK_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Group {
    Smtp,
    Storage,
    Oauth,
    Telegram,
    Analytics,
    Sandboxes,
}

#[derive(Clone, Copy)]
enum Kind {
    Text,
    Bool,
    /// What all sandboxes of a server may have together, or 0 ([`CEILING_MB`]).
    Megabytes,
    /// `embedded`, `shard` or `off` (`ANALYTICS_V2` `embedded`, `on`, `off`).
    Mode,
}

struct Field {
    name: &'static str,
    var: &'static str,
    secret: bool,
    kind: Kind,
}

const fn text(name: &'static str, var: &'static str) -> Field {
    Field { name, var, secret: false, kind: Kind::Text }
}

const fn secret(name: &'static str, var: &'static str) -> Field {
    Field { name, var, secret: true, kind: Kind::Text }
}

const SMTP: &[Field] = &[secret("url", "MAIL_SMTP_URL"), text("from", "MAIL_FROM")];
const STORAGE: &[Field] = &[
    text("endpoint", "BACKUP_S3_ENDPOINT"),
    text("region", "BACKUP_S3_REGION"),
    text("bucket", "BACKUP_S3_BUCKET"),
    text("prefix", "BACKUP_S3_PREFIX"),
    Field { name: "force_path_style", var: "BACKUP_S3_FORCE_PATH_STYLE", secret: false, kind: Kind::Bool },
    text("access_key_id", "BACKUP_S3_ACCESS_KEY_ID"),
    secret("secret_access_key", "BACKUP_S3_SECRET_ACCESS_KEY"),
];
const OAUTH: &[Field] = &[
    text("github_client_id", "GITHUB_OAUTH_CLIENT_ID"),
    secret("github_client_secret", "GITHUB_OAUTH_CLIENT_SECRET"),
    text("google_client_id", "GOOGLE_OAUTH_CLIENT_ID"),
    secret("google_client_secret", "GOOGLE_OAUTH_CLIENT_SECRET"),
];
const TELEGRAM: &[Field] = &[
    secret("bot_token", "TELEGRAM_BOT_TOKEN"),
    text("bot_username", "TELEGRAM_BOT_USERNAME"),
    secret("webhook_secret", "TELEGRAM_WEBHOOK_SECRET"),
];
const ANALYTICS: &[Field] = &[
    Field { name: "mode", var: "ANALYTICS_V2", secret: false, kind: Kind::Mode },
    text("shard_url", "ANALYTICS_V2_SHARD"),
    text("shard_tls_sha256", "ANALYTICS_V2_SHARD_TLS_SHA256"),
    secret("shard_token", "ANALYTICS_V2_TOKEN"),
];
const SANDBOXES: &[Field] =
    &[Field { name: "memory_mb", var: "SANDBOXES_MEMORY_MB", secret: false, kind: Kind::Megabytes }];

impl Group {
    pub const ALL: [Group; 6] =
        [Group::Smtp, Group::Storage, Group::Oauth, Group::Telegram, Group::Analytics, Group::Sandboxes];

    pub fn parse(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|g| g.name() == raw)
    }

    pub fn name(self) -> &'static str {
        match self {
            Group::Smtp => "smtp",
            Group::Storage => "storage",
            Group::Oauth => "oauth",
            Group::Telegram => "telegram",
            Group::Analytics => "analytics",
            Group::Sandboxes => "sandboxes",
        }
    }

    fn fields(self) -> &'static [Field] {
        match self {
            Group::Smtp => SMTP,
            Group::Storage => STORAGE,
            Group::Oauth => OAUTH,
            Group::Telegram => TELEGRAM,
            Group::Analytics => ANALYTICS,
            Group::Sandboxes => SANDBOXES,
        }
    }

    /// Variables that make the group the environment's besides its fields' own
    /// (the `_FILE` forms only the environment can set).
    fn env_only(self) -> &'static [&'static str] {
        match self {
            Group::Smtp => &["MAIL_CAPTURE", "MAIL_DIR"],
            Group::Telegram => &["TELEGRAM_BOT_TOKEN_FILE"],
            Group::Analytics => &["ANALYTICS_V2_TOKEN_FILE"],
            Group::Storage | Group::Oauth | Group::Sandboxes => &[],
        }
    }
}

/// Every variable a group may own: what [`Config::from_lookup`] records for
/// [`Config::settings_env`].
pub fn group_vars() -> impl Iterator<Item = (Group, &'static str)> {
    Group::ALL
        .into_iter()
        .flat_map(|g| g.fields().iter().map(move |f| (g, f.var)).chain(g.env_only().iter().map(move |v| (g, *v))))
}

/// The groups the given variables set (any one of their variables).
pub fn groups_set_in(set: impl Fn(&str) -> bool) -> Vec<&'static str> {
    let mut groups: Vec<&'static str> = group_vars().filter(|(_, var)| set(var)).map(|(g, _)| g.name()).collect();
    groups.dedup();
    groups
}

/// One stored group, secrets opened.
#[derive(Clone, Debug)]
struct Stored {
    vals: Map<String, Value>,
    secrets: BTreeMap<String, String>,
    updated_at: OffsetDateTime,
    updated_by: Option<String>,
}

#[derive(sqlx::FromRow)]
struct Row {
    settings_group: String,
    vals: Value,
    secrets: Value,
    updated_at: OffsetDateTime,
    updated_by: Option<String>,
}

/// What is stored. A group that this version does not know belongs to a newer one: it stays there, and takes none of
/// the others with it.
async fn rows(db: impl sqlx::PgExecutor<'_>) -> AppResult<Vec<(Group, Row)>> {
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT s.settings_group, s.vals, s.secrets, s.updated_at, a.email AS updated_by \
           FROM instance_settings s LEFT JOIN accounts a ON a.id = s.updated_by ORDER BY s.settings_group",
    )
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().filter_map(|row| Some((Group::parse(&row.settings_group)?, row))).collect())
}

fn open(keyring: &Keyring, group: Group, row: Row) -> AppResult<Stored> {
    let vals = match row.vals {
        Value::Object(map) => map,
        _ => Map::new(),
    };
    let mut secrets = BTreeMap::new();
    if let Value::Object(map) = row.secrets {
        for (field, sealed) in map {
            let key_id = sealed.get("key_id").and_then(Value::as_str).unwrap_or_default().to_owned();
            let blob = sealed.get("blob").and_then(Value::as_str).unwrap_or_default();
            let blob = BASE64.decode(blob.as_bytes()).map_err(|_| AppError::internal("sealed setting malformed"))?;
            let plain = keyring.open(&key_id, &blob, Aad::InstanceSetting { group: group.name(), field: &field })?;
            secrets.insert(field, String::from_utf8(plain).map_err(AppError::internal)?);
        }
    }
    Ok(Stored { vals, secrets, updated_at: row.updated_at, updated_by: row.updated_by })
}

/// A group's fields as the variables it stands for.
fn vars_of(group: Group, stored: &Stored) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for f in group.fields() {
        let value = if f.secret {
            stored.secrets.get(f.name).cloned()
        } else {
            match (f.kind, stored.vals.get(f.name)) {
                (_, None | Some(Value::Null)) => None,
                (Kind::Bool, Some(Value::Bool(b))) => Some(b.to_string()),
                (Kind::Megabytes, Some(Value::Number(mb))) => Some(mb.to_string()),
                (Kind::Mode, Some(Value::String(m))) => Some(match m.as_str() {
                    "shard" => "on".to_owned(),
                    other => other.to_owned(),
                }),
                (_, Some(Value::String(s))) => Some(s.clone()),
                (_, Some(_)) => None,
            }
        };
        if let Some(v) = value.filter(|v| !v.is_empty()) {
            out.insert(f.var.to_owned(), v);
        }
    }
    out
}

/// What the stored groups add to the environment at start: their variables, and when
/// each group was stored ([`Config::settings_applied`]). Groups the environment sets
/// are left out.
pub async fn overlay(
    db: &crate::pool::Db,
    keyring: &Keyring,
    env_groups: &[&str],
) -> AppResult<(BTreeMap<String, String>, Vec<(String, OffsetDateTime)>)> {
    let mut vars = BTreeMap::new();
    let mut applied = Vec::new();
    for (group, row) in rows(db).await? {
        if env_groups.contains(&group.name()) {
            continue;
        }
        let stored = open(keyring, group, row)?;
        vars.extend(vars_of(group, &stored));
        applied.push((group.name().to_owned(), stored.updated_at));
    }
    Ok((vars, applied))
}

/// What a start reads for `name`: the environment's value, or the `stored` groups'. A stored bucket
/// stands alone: nothing of the storage on this server that the environment may name is mixed in.
fn read<'a>(env: &'a BTreeMap<String, String>, stored: &'a BTreeMap<String, String>, name: &str) -> Option<&'a String> {
    const BUCKET: &str = "BACKUP_S3_";
    if name.starts_with(BUCKET) && stored.keys().any(|var| var.starts_with(BUCKET)) {
        return stored.get(name);
    }
    env.get(name).or_else(|| stored.get(name))
}

/// The configuration to start with: the stored groups laid under the environment
/// (main.rs, after migrations). If they cannot be read or the backend would not start
/// with them, it starts without them and says so: a bad stored value must not keep the
/// console down.
pub async fn apply(config: Config, db: &crate::pool::Db) -> Config {
    let keyring = Keyring::new(&config.encryption_key, &config.previous_encryption_keys);
    let env_groups = config.settings_env_groups();
    let (vars, applied) = match overlay(db, &keyring, &env_groups).await {
        Ok(found) => found,
        Err(err) => {
            tracing::error!(error = %err, "stored instance settings could not be read; starting without them");
            return config;
        }
    };
    if applied.is_empty() {
        return config;
    }
    let base = config.settings_env.clone();
    match Config::from_lookup(|name| read(&base, &vars, name).cloned()) {
        Ok(mut next) => {
            let groups: Vec<&str> = applied.iter().map(|(g, _)| g.as_str()).collect();
            tracing::info!(?groups, "instance settings applied");
            next.settings_env = base;
            next.settings_applied = applied;
            next
        }
        Err(err) => {
            tracing::error!(error = %err, "stored instance settings refused; starting without them");
            config
        }
    }
}

/// A group as the API shows it (`InstanceSetting`).
#[derive(Debug, Serialize)]
pub struct View {
    pub group: &'static str,
    pub source: &'static str,
    pub applied: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub restart: Option<bool>,
    pub values: Map<String, Value>,
    pub secrets: BTreeMap<&'static str, &'static str>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub updated_at: Option<OffsetDateTime>,
    pub updated_by: Option<String>,
}

fn env_value(config: &Config, f: &Field) -> Option<Value> {
    let raw = config.settings_env.get(f.var)?;
    Some(match f.kind {
        Kind::Bool => Value::Bool(matches!(raw.to_ascii_lowercase().as_str(), "true" | "1" | "on" | "yes")),
        Kind::Mode => Value::String(match raw.to_ascii_lowercase().as_str() {
            "on" | "true" | "1" => "shard".to_owned(),
            "embedded" => "embedded".to_owned(),
            _ => "off".to_owned(),
        }),
        Kind::Megabytes => raw.parse::<u32>().map_or(Value::Null, Value::from),
        Kind::Text => Value::String(raw.clone()),
    })
}

fn view(config: &Config, group: Group, stored: Option<&Stored>) -> View {
    let from_env = config.settings_env_groups().contains(&group.name());
    // Nobody gave a bucket: the backups are on this server, if it was set up like that.
    let nobodys = !from_env && stored.is_none() && group == Group::Storage;
    let server = if nobodys { config.server_storage() } else { None };
    let mut values = Map::new();
    let mut secrets = BTreeMap::new();
    for f in group.fields() {
        if f.secret {
            let set = if from_env {
                config.settings_env.contains_key(f.var)
            } else {
                stored.is_some_and(|s| s.secrets.contains_key(f.name))
            };
            secrets.insert(f.name, if set { "set" } else { "unset" });
        } else {
            let value = if from_env { env_value(config, f) } else { stored.and_then(|s| s.vals.get(f.name).cloned()) };
            values.insert(f.name.to_owned(), value.unwrap_or(Value::Null));
        }
    }
    if let Some((storage, root)) = &server {
        values.insert("endpoint".to_owned(), storage.endpoint.clone().into());
        values.insert("bucket".to_owned(), storage.bucket.clone().into());
        let windows = crate::db::windows::self_hosted(root.is_some());
        values.insert("pitr_days".to_owned(), windows.pitr_days.into());
    }
    let applied_at = config.settings_applied.iter().find(|(g, _)| g == group.name()).map(|(_, at)| *at);
    let (source, applied, updated_at, updated_by) = match (from_env, stored) {
        (true, _) => ("environment", true, None, None),
        (false, Some(s)) => ("api", applied_at == Some(s.updated_at), Some(s.updated_at), s.updated_by.clone()),
        (false, None) => (if server.is_some() { "server" } else { "unset" }, applied_at.is_none(), None, None),
    };
    View { group: group.name(), source, applied, restart: None, values, secrets, updated_at, updated_by }
}

async fn stored(state: &AppState, group: Group) -> AppResult<Option<Stored>> {
    let row = rows(&state.db).await?.into_iter().find(|(of, _)| *of == group);
    row.map(|(_, row)| open(&state.keyring, group, row)).transpose()
}

pub async fn list(state: &AppState) -> AppResult<Vec<View>> {
    let mut all = BTreeMap::new();
    for (group, row) in rows(&state.db).await? {
        all.insert(group.name(), open(&state.keyring, group, row)?);
    }
    Ok(Group::ALL.into_iter().map(|g| view(&state.config, g, all.get(g.name()))).collect())
}

pub async fn get(state: &AppState, group: Group) -> AppResult<View> {
    Ok(view(&state.config, group, stored(state, group).await?.as_ref()))
}

fn refuse_env(state: &AppState, group: Group) -> AppResult<()> {
    if state.config.settings_env_groups().contains(&group.name()) {
        return Err(AppError::conflict(
            ErrorCode::SetInEnvironment,
            format!("The {} settings are set in the environment (backend.env); change them there.", group.name()),
        ));
    }
    Ok(())
}

/// Longest value a field takes.
const MAX_VALUE: usize = 1024;

/// The request applied over what is stored: the group's new fields. Unknown fields,
/// wrong types and over-long values are refused; a secret left out keeps its value.
fn merge(group: Group, body: &Value, before: Option<&Stored>) -> AppResult<Stored> {
    let mut v = Validator::new();
    let Some(input) = body.as_object() else {
        v.error("body", "must_be_object");
        v.finish()?;
        return Err(AppError::internal("unreachable"));
    };
    for key in input.keys() {
        if !group.fields().iter().any(|f| f.name == key) {
            v.error(key, "unknown_field");
        }
    }
    let mut next = before.cloned().unwrap_or(Stored {
        vals: Map::new(),
        secrets: BTreeMap::new(),
        updated_at: OffsetDateTime::UNIX_EPOCH,
        updated_by: None,
    });
    for f in group.fields() {
        let Some(value) = input.get(f.name) else { continue };
        match (f.kind, value) {
            (_, Value::Null) => {
                next.vals.remove(f.name);
                next.secrets.remove(f.name);
            }
            (Kind::Bool, Value::Bool(b)) => {
                next.vals.insert(f.name.to_owned(), Value::Bool(*b));
            }
            (Kind::Mode, Value::String(m)) if matches!(m.as_str(), "embedded" | "shard" | "off") => {
                next.vals.insert(f.name.to_owned(), Value::String(m.clone()));
            }
            (Kind::Megabytes, Value::Number(mb)) => match mb.as_u64().and_then(|mb| u32::try_from(mb).ok()) {
                Some(mb) if mb == 0 || CEILING_MB.contains(&mb) => {
                    next.vals.insert(f.name.to_owned(), Value::from(mb));
                }
                _ => v.error(f.name, "out_of_range"),
            },
            (Kind::Text, Value::String(s)) => {
                let s = s.trim();
                if s.chars().count() > MAX_VALUE {
                    v.error(f.name, "too_long");
                } else if s.chars().any(char::is_control) {
                    v.error(f.name, "invalid");
                } else if s.is_empty() {
                    next.vals.remove(f.name);
                    next.secrets.remove(f.name);
                } else if f.secret {
                    next.secrets.insert(f.name.to_owned(), s.to_owned());
                } else {
                    next.vals.insert(f.name.to_owned(), Value::String(s.to_owned()));
                }
            }
            _ => v.error(f.name, "invalid"),
        }
    }
    // A provider without its client id is off: forget its secret too.
    if group == Group::Oauth {
        for (id, secret) in [("github_client_id", "github_client_secret"), ("google_client_id", "google_client_secret")]
        {
            if !next.vals.contains_key(id) {
                next.secrets.remove(secret);
            }
        }
    }
    v.finish()?;
    Ok(next)
}

/// The configuration the backend would start with if `group` held `vars`: the
/// environment, the other stored groups and these. A start would refuse it on any error.
async fn candidate(state: &AppState, group: Group, vars: &BTreeMap<String, String>) -> AppResult<Config> {
    let env_groups = state.config.settings_env_groups();
    let (mut stored, _) = overlay(&state.db, &state.keyring, &env_groups).await?;
    stored.retain(|var, _| !group.fields().iter().any(|f| f.var == var));
    stored.extend(vars.clone());
    Config::from_lookup(|name| read(&state.config.settings_env, &stored, name).cloned()).map_err(|e| {
        AppError::unprocessable(
            ErrorCode::ValidationFailed,
            format!("The backend would not start with these settings: {e}"),
        )
    })
}

pub async fn put(
    state: &AppState,
    caller: &Caller,
    account_id: uuid::Uuid,
    caller_email: &str,
    group: Group,
    body: &Value,
) -> AppResult<View> {
    refuse_env(state, group)?;
    let before = stored(state, group).await?;
    let next = merge(group, body, before.as_ref())?;
    let vars = vars_of(group, &next);
    let config = candidate(state, group, &vars).await?;
    check(state, &config, group, caller_email).await?;

    let mut sealed = Map::new();
    for (field, value) in &next.secrets {
        let s = state.keyring.seal(value.as_bytes(), Aad::InstanceSetting { group: group.name(), field })?;
        sealed.insert(field.clone(), json!({ "key_id": s.key_id, "blob": BASE64.encode(&s.blob) }));
    }
    let changed: Vec<&str> = group
        .fields()
        .iter()
        .filter(|f| {
            let was = before.as_ref().map(|b| vars_of(group, b).get(f.var).cloned()).unwrap_or_default();
            was != vars.get(f.var).cloned()
        })
        .map(|f| f.name)
        .collect();
    let mut tx = state.db.begin().await?;
    sqlx::query(
        "INSERT INTO instance_settings (settings_group, vals, secrets, updated_at, updated_by) VALUES ($1, $2, $3, now(), $4) \
         ON CONFLICT (settings_group) DO UPDATE SET vals = $2, secrets = $3, updated_at = now(), updated_by = $4",
    )
    .bind(group.name())
    .bind(Value::Object(next.vals.clone()))
    .bind(Value::Object(sealed))
    .bind(account_id)
    .execute(&mut *tx)
    .await?;
    audit(&mut tx, caller, group, "instance.settings_changed", &changed).await?;
    tx.commit().await?;
    tracing::info!(group = group.name(), fields = ?changed, "instance settings stored; restarting to apply them");
    state.request_restart();
    let mut view = view(&state.config, group, stored(state, group).await?.as_ref());
    view.restart = Some(true);
    Ok(view)
}

pub async fn delete(state: &AppState, caller: &Caller, group: Group) -> AppResult<()> {
    refuse_env(state, group)?;
    let mut tx = state.db.begin().await?;
    let gone = sqlx::query("DELETE FROM instance_settings WHERE settings_group = $1")
        .bind(group.name())
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if gone == 0 {
        return Err(AppError::not_found());
    }
    audit(&mut tx, caller, group, "instance.settings_removed", &[]).await?;
    tx.commit().await?;
    tracing::info!(group = group.name(), "instance settings removed; restarting to apply it");
    state.request_restart();
    Ok(())
}

/// Checks what the backend runs with now; changes nothing.
pub async fn test(state: &AppState, caller_email: &str, group: Group) -> AppResult<String> {
    check(state, &state.config, group, caller_email).await
}

async fn audit(
    tx: &mut crate::pool::Tx,
    caller: &Caller,
    group: Group,
    action: &'static str,
    fields: &[&str],
) -> AppResult<()> {
    let ctx = AuditCtx::from_caller(caller);
    let resource = Resource { kind: "instance_settings", id: None, name: group.name() };
    // The field names only: never a value.
    crate::repo::audit::insert(
        &mut **tx,
        &ctx.event(None, action).resource(resource).meta(json!({ "group": group.name(), "fields": fields })),
    )
    .await?;
    Ok(())
}

fn failed(what: impl std::fmt::Display) -> AppError {
    AppError::unprocessable(ErrorCode::ConnectionCheckFailed, what.to_string())
}

/// The live check of a group with `config` (self-host.md table); what was checked.
async fn check(state: &AppState, config: &Config, group: Group, caller_email: &str) -> AppResult<String> {
    match tokio::time::timeout(CHECK_TIMEOUT, check_inner(state, config, group, caller_email)).await {
        Ok(result) => result,
        Err(_) => Err(failed(format!("The check did not finish within {} s.", CHECK_TIMEOUT.as_secs()))),
    }
}

async fn check_inner(state: &AppState, config: &Config, group: Group, caller_email: &str) -> AppResult<String> {
    match group {
        Group::Smtp => check_smtp(config, caller_email).await,
        Group::Storage => check_storage(state, config).await,
        Group::Oauth => check_oauth(state, config).await,
        Group::Telegram => check_telegram(state, config).await,
        Group::Analytics => check_analytics(config).await,
        Group::Sandboxes => Ok("a number: nothing to check".to_owned()),
    }
}

async fn check_smtp(config: &Config, to: &str) -> AppResult<String> {
    let (Some(smtp), Some(from)) = (&config.auth.mail, &config.auth.mail_from) else {
        return Ok("no sender is set: nothing to check".to_owned());
    };
    let envelope = crate::mailer::smtp::address_of(from);
    let date = OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc2822).unwrap_or_default();
    let message = format!(
        "From: {from}\r\nTo: {to}\r\nSubject: Oxarium: test mail\r\nDate: {date}\r\nMessage-ID: <{}@oxarium>\r\n\
         MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n\
         This is a test of the installation's mail settings. Nothing else to do.\r\n",
        uuid::Uuid::now_v7()
    );
    crate::mailer::smtp::send(smtp, envelope, to, message.as_bytes())
        .await
        .map_err(|e| failed(format!("The mail server refused the test mail: {e}")))?;
    Ok(format!("test mail sent to {to}"))
}

async fn check_storage(state: &AppState, config: &Config) -> AppResult<String> {
    let Some(storage) = &config.databases.backup else {
        return Ok("no storage is set: nothing to check".to_owned());
    };
    // Backups are encrypted before they leave; what the apps print is not.
    if !crate::outbound::stays_private(&storage.endpoint).await {
        return Err(AppError::field("endpoint", "https_required").with_detail(
            "A bucket on the internet needs an https:// endpoint; http:// is for one in your own network.",
        ));
    }
    let client = crate::db::s3::S3Client::new(storage, state.fleet.provider.clone())
        .map_err(|e| failed(format!("The storage settings are not usable: {e}")))?;
    let key = format!("{}oxarium-settings-check/{}", storage.prefix, uuid::Uuid::now_v7());
    let body = Bytes::from_static(b"oxarium settings check");
    client.put(&key, body.clone()).await.map_err(|e| failed(format!("Writing a test object failed: {e}")))?;
    let read = client.get(&key).await;
    let _ = client.delete_keys(std::slice::from_ref(&key)).await;
    match read {
        Ok(Some(got)) if got == body => Ok(format!("test object written, read back and deleted in {}", storage.bucket)),
        Ok(_) => Err(failed("The test object read back differs from what was written.")),
        Err(e) => Err(failed(format!("Reading the test object back failed: {e}"))),
    }
}

async fn check_oauth(state: &AppState, config: &Config) -> AppResult<String> {
    use crate::outbound::{Request, fetch};
    let mut checked = Vec::new();
    // A refused code is the expected answer; a refused client is the failure.
    if let Some(client) = &config.console.github {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("client_id", &client.client_id)
            .append_pair("client_secret", &client.client_secret)
            .append_pair("code", "oxarium-settings-check")
            .finish();
        let url = format!("{}/login/oauth/access_token", config.compute.github_url);
        let request = Request::post(&url, "application/x-www-form-urlencoded", body)
            .header("accept", "application/json")
            .header("user-agent", "oxarium");
        let answer = fetch(state, request).await.map_err(|e| failed(format!("GitHub could not be reached: {e}")))?;
        let error = answer.json().and_then(|j| j.get("error").and_then(Value::as_str).map(str::to_owned));
        match error.as_deref() {
            Some("incorrect_client_credentials") => {
                return Err(failed("GitHub refused the client id and secret (incorrect_client_credentials)."));
            }
            Some(_) => checked.push("GitHub"),
            None => return Err(failed("GitHub answered the check unexpectedly.")),
        }
    }
    if let Some(client) = &config.console.google {
        let provider = crate::enduser::google::provider(state)
            .await
            .map_err(|e| failed(format!("Google could not be reached: {e}")))?;
        let body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "authorization_code")
            .append_pair("client_id", &client.client_id)
            .append_pair("client_secret", &client.client_secret)
            .append_pair("code", "oxarium-settings-check")
            .append_pair("redirect_uri", &format!("{}/v1/auth/oauth/google/callback", config.public_dashboard_url))
            .finish();
        let request = Request::post(&provider.token_endpoint, "application/x-www-form-urlencoded", body)
            .header("accept", "application/json");
        let answer = fetch(state, request).await.map_err(|e| failed(format!("Google could not be reached: {e}")))?;
        let error = answer.json().and_then(|j| j.get("error").and_then(Value::as_str).map(str::to_owned));
        match error.as_deref() {
            Some("invalid_client" | "unauthorized_client") => {
                return Err(failed("Google refused the client id and secret (invalid_client)."));
            }
            Some(_) => checked.push("Google"),
            None => return Err(failed("Google answered the check unexpectedly.")),
        }
    }
    Ok(match checked.as_slice() {
        [] => "no provider is set: nothing to check".to_owned(),
        names => format!("client credentials accepted by {}", names.join(" and ")),
    })
}

async fn check_telegram(state: &AppState, config: &Config) -> AppResult<String> {
    let Some(bot) = &config.telegram else {
        return Ok("no bot is set: nothing to check".to_owned());
    };
    let me = crate::alerts::telegram::get_me(state, bot).await.map_err(|e| failed(format!("Telegram: {e}")))?;
    let username = me.get("username").and_then(Value::as_str).unwrap_or_default();
    if !username.eq_ignore_ascii_case(&bot.username) {
        return Err(failed(format!("The token belongs to @{username}, not @{}.", bot.username)));
    }
    Ok(format!("the bot @{username} answered"))
}

async fn check_analytics(config: &Config) -> AppResult<String> {
    use crate::analytics::forward::{ShardAddr, call};
    let shard = match &config.analytics_v2 {
        Some(forward) => match &forward.shard {
            Some(addr) => addr.clone(),
            None => return Ok("no shard is set: nothing to check".to_owned()),
        },
        None if config.analytics_embedded => return Ok("embedded: nothing to check".to_owned()),
        None => return Ok("off: nothing to check".to_owned()),
    };
    let forward = config.analytics_v2.as_ref().ok_or_else(|| AppError::internal("analytics config"))?;
    let tls = match (&shard, &forward.tls_sha256) {
        (ShardAddr::Https(_), Some(pin)) => Some(crate::analytics::pin::client(pin).map_err(failed)?),
        (ShardAddr::Https(_), None) => return Err(failed("An https:// shard needs shard_tls_sha256.")),
        _ => None,
    };
    let probe = crate::analytics::shards::Shard {
        id: uuid::Uuid::nil(),
        name: "settings-check".to_owned(),
        addr: shard,
        token: forward.token.clone(),
        tls,
        state: "active".to_owned(),
    };
    let answer = call(&probe, "/internal/v1/health", "", None, None, Duration::from_secs(5))
        .await
        .map_err(|e| failed(format!("The shard could not be reached: {e}")))?;
    if !answer.status.is_success() {
        return Err(failed(format!("The shard answered {} to its health check.", answer.status)));
    }
    Ok("the shard answered its health check".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stored_bucket_stands_alone() {
        let map = |all: &[(&str, &str)]| -> BTreeMap<String, String> {
            all.iter().map(|(name, value)| ((*name).to_owned(), (*value).to_owned())).collect()
        };
        let env = map(&[("BACKUP_S3_REGION", "garage"), ("BACKUP_S3_BUCKET", "here"), ("SMTP_HOST", "env")]);
        let none = BTreeMap::new();
        let stored = map(&[("BACKUP_S3_BUCKET", "elsewhere"), ("SMTP_HOST", "stored"), ("SMTP_FROM", "stored")]);
        let value = |stored, name| read(&env, stored, name).map(String::as_str);
        assert_eq!(
            (value(&none, "BACKUP_S3_BUCKET"), value(&none, "BACKUP_S3_REGION")),
            (Some("here"), Some("garage"))
        );
        assert_eq!((value(&stored, "BACKUP_S3_BUCKET"), value(&stored, "BACKUP_S3_REGION")), (Some("elsewhere"), None));
        assert_eq!((value(&stored, "SMTP_HOST"), value(&stored, "SMTP_FROM")), (Some("env"), Some("stored")));
    }
}
