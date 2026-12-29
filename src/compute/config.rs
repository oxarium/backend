//! Service configuration: the `ServiceConfig` object of the API and the
//! repository's `oxarium.toml` (compute.md "Configuration in the
//! repository"). Both go through the same per-key validation; the file is
//! parsed strictly, so an unknown key is an error naming that key.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::domain::ServiceKind;

pub const FILE_MAX_BYTES: usize = 64 * 1024;
pub const BUILDERS: &[&str] =
    &["auto", "dockerfile", "nextjs", "vite", "static", "node", "bun", "go", "rust", "python", "php", "ruby"];
pub const DEFAULT_PORT: u16 = 8080;
/// Disks of a service.
const MAX_DISKS: usize = 8;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Health {
    /// `None`: a TCP accept on `$PORT`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_s: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_s: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_timeout_s: Option<u32>,
}

/// What is stored: only the keys that were set.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builder: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dockerfile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_env: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health: Option<Health>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_s: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_grace_s: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deploy_strategy: Option<String>,
    /// Also served under `path` of another public service of the
    /// environment (compute.md "Path routes", iteration 5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mount: Option<Mount>,
    /// The folders that it keeps over its deployments, by their names (compute.md "Disks"). Never empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disks: Option<BTreeMap<String, String>>,
    /// The names under which its code reads its own address, and which part of it each takes. Set by the build of a
    /// deployment, for that one only ([`crate::compute::needs::own_address`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<BTreeMap<String, String>>,
    /// Its image is made by one of the builder's templates, which start the server itself: when the port is open, it is
    /// ready. Set as `address` is.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub template: bool,
    /// Its code takes a database only with TLS. Set as `address` is.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub database_tls: bool,
    /// Set for the services of a compose file, by its deployments only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compose: Option<Box<Compose>>,
}

/// What a service of a compose file has beyond the keys above (apps.md). Nothing here is secret: what
/// is stands in the deployment's containers ([`crate::apps::containers`]).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Compose {
    /// Its name in the file.
    pub name: String,
    /// The names that lead to it inside of the app, its own first.
    pub names: Vec<String>,
    /// Those that lead to the databases that Oxarium provides for the app.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub databases: Vec<String>,
    /// It runs once per deployment, to its end.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub job: bool,
    /// It is started again until it ends with code 0, and then not before the next deployment. A job without it has
    /// one try.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub on_failure: bool,
    /// The file has a check for it, which may fail so often. Without one it is ready when its port
    /// answers, or as soon as it runs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retries: Option<u32>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub waits_for: Vec<Wait>,
    /// This job is not in the file. It brings the data of this service up to date before that one starts, and does what
    /// people would do by hand.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before: Option<String>,
    /// Whose containers from before have to end before this job starts, because its tables are in a file that they
    /// write to as well. By their names in the file.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ends: Vec<String>,
    /// What an instance counts on its server, and what it may take there at most. None: whatever the
    /// server has.
    pub cpu_millis: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_max_millis: Option<i32>,
    pub memory_bytes: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_max_bytes: Option<i64>,
}

/// Another service of the file that has to be there first.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Wait {
    /// Its name in the file.
    pub service: String,
    pub until: Until,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Until {
    Started,
    Healthy,
    /// Its job has ended well.
    Completed,
}

/// `mount = { service = "web", path = "/api" }`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mount {
    pub service: String,
    pub path: String,
}

/// A mount path: `/` followed by segments of `[A-Za-z0-9._~-]`, none of
/// them `.` or `..`, no trailing `/`, at most 64 characters.
pub fn is_mount_path(path: &str) -> bool {
    path.len() <= 64
        && path.starts_with('/')
        && path[1..].split('/').all(|segment| {
            !segment.is_empty()
                && segment != "."
                && segment != ".."
                && segment.bytes().all(|b| b.is_ascii_alphanumeric() || b"._~-".contains(&b))
        })
}

fn mount_from(value: &Value) -> Result<Mount, &'static str> {
    let Some(table) = value.as_object() else { return Err("invalid_type") };
    if table.keys().any(|k| k != "service" && k != "path") {
        return Err("invalid_value");
    }
    let service = table.get("service").and_then(Value::as_str).filter(|s| is_service_name(s));
    let path = table.get("path").and_then(Value::as_str).filter(|p| is_mount_path(p));
    match (service, path) {
        (Some(service), Some(path)) => Ok(Mount { service: service.to_owned(), path: path.to_owned() }),
        _ => Err("invalid_value"),
    }
}

/// Where no disk can be: what lies there is the image's system or the code, or the agent puts it there itself.
const NOT_KEPT: &[&str] = &[
    "/",
    "/app",
    "/bin",
    "/boot",
    "/etc",
    "/etc/hostname",
    "/etc/hosts",
    "/etc/resolv.conf",
    "/lib",
    "/lib32",
    "/lib64",
    "/root",
    "/run",
    "/sbin",
    "/tmp",
    "/usr",
    "/var",
];

/// The folder of a disk, `/data` for `/data/`. None: there can be none.
pub fn kept_folder(path: &str) -> Option<String> {
    let parts: Vec<&str> = path.split('/').filter(|part| !matches!(*part, "" | ".")).collect();
    let folder = format!("/{}", parts.join("/"));
    let can = path.starts_with('/')
        && !path.chars().any(char::is_control)
        && !parts.contains(&"..")
        && !matches!(parts.first(), Some(&("dev" | "proc" | "sys")))
        && !NOT_KEPT.contains(&folder.as_str());
    can.then_some(folder)
}

/// Whether `folder` is `of` or lies in it.
pub fn is_within(folder: &str, of: &str) -> bool {
    folder.strip_prefix(of).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

fn disks_from(value: &Value, prefix: &str, errors: &mut Vec<KeyError>) -> Option<BTreeMap<String, String>> {
    let table = match value.as_object() {
        Some(table) if table.len() <= MAX_DISKS => table,
        wrong => {
            errors.push(KeyError::new(prefix, if wrong.is_some() { "too_long" } else { "invalid_type" }));
            return None;
        }
    };
    let before = errors.len();
    let mut disks = BTreeMap::<String, String>::new();
    for (name, path) in table {
        let mut fail = |code| errors.push(KeyError::new(format!("{prefix}.{name}"), code));
        match path.as_str() {
            _ if !is_service_name(name) => fail("invalid_format"),
            None => fail("invalid_type"),
            Some(path) if path.len() > 200 => fail("too_long"),
            Some(path) => match kept_folder(path) {
                // What is in both would be on one of them only.
                Some(folder) if disks.values().any(|of| is_within(&folder, of) || is_within(of, &folder)) => {
                    fail("invalid_value");
                }
                Some(folder) => {
                    disks.insert(name.clone(), folder);
                }
                None => fail("invalid_value"),
            },
        }
    }
    (errors.len() == before).then_some(disks)
}

/// A rejected key: its path (`health.path`) and a stable code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyError {
    pub key: String,
    pub code: &'static str,
}

impl KeyError {
    fn new(key: impl Into<String>, code: &'static str) -> Self {
        Self { key: key.into(), code }
    }
}

fn text(value: &Value, max: usize) -> Result<String, &'static str> {
    match value.as_str() {
        Some("") => Err("too_short"),
        Some(s) if s.chars().count() > max => Err("too_long"),
        Some(s) if s.chars().any(char::is_control) => Err("invalid_format"),
        Some(s) => Ok(s.to_owned()),
        None => Err("invalid_type"),
    }
}

/// A command that runs before a release, as [`FileRelease`] takes it.
pub fn release_command(value: &Value) -> Option<String> {
    text(value, 1000).ok()
}

/// A command that builds a service, as its settings take it.
pub fn build_command(value: &Value) -> Result<String, &'static str> {
    text(value, 1000)
}

fn number(value: &Value, range: std::ops::RangeInclusive<u32>) -> Result<u32, &'static str> {
    match value.as_u64().and_then(|n| u32::try_from(n).ok()) {
        Some(n) if range.contains(&n) => Ok(n),
        Some(_) => Err("out_of_range"),
        None if value.is_number() => Err("out_of_range"),
        None => Err("invalid_type"),
    }
}

/// `^[A-Za-z_][A-Za-z0-9_]{0,127}$`
fn is_env_name(name: &str) -> bool {
    crate::validation::is_variable_key(name)
}

/// Five fields, each of digits, `*`, `/`, `,` and `-` (the agent evaluates
/// it; names such as `MON` are not part of the contract).
pub fn is_cron_expression(expr: &str) -> bool {
    let fields: Vec<&str> = expr.split_ascii_whitespace().collect();
    expr.len() <= 100
        && fields.len() == 5
        && fields.iter().zip([(0u32, 59u32), (0, 23), (1, 31), (1, 12), (0, 7)]).all(|(field, (min, max))| {
            field.split(',').all(|part| {
                let (range, step) = match part.split_once('/') {
                    Some((range, step)) => (range, Some(step)),
                    None => (part, None),
                };
                let in_range = |v: &str| v.parse::<u32>().is_ok_and(|n| (min..=max).contains(&n));
                let range_ok = range == "*"
                    || match range.split_once('-') {
                        Some((a, b)) => in_range(a) && in_range(b) && a.parse::<u32>().ok() <= b.parse::<u32>().ok(),
                        None => in_range(range),
                    };
                range_ok && step.is_none_or(|s| s.parse::<u32>().is_ok_and(|n| n >= 1 && n <= max.max(1)))
            })
        })
}

/// The values one cron field allows, as a bit set.
fn cron_field(field: &str, min: u32, max: u32) -> Option<u64> {
    let mut bits = 0u64;
    for part in field.split(',') {
        let (range, step) = match part.split_once('/') {
            Some((range, step)) => (range, step.parse::<u32>().ok().filter(|s| *s >= 1)?),
            None => (part, 1),
        };
        let (from, to) = match range.split_once('-') {
            _ if range == "*" => (min, max),
            Some((a, b)) => (a.parse::<u32>().ok()?, b.parse::<u32>().ok()?),
            // `5/15` means "from 5 on, every 15".
            None if part.contains('/') => (range.parse::<u32>().ok()?, max),
            None => {
                let v = range.parse::<u32>().ok()?;
                (v, v)
            }
        };
        if from < min || to > max || from > to {
            return None;
        }
        let mut v = from;
        while v <= to {
            bits |= 1 << v;
            v += step;
        }
    }
    Some(bits)
}

/// The first minute after `after` a five-field cron expression (UTC)
/// matches, within the next four years. Day of month and day of week
/// combine as in cron: when both are restricted, either may match.
pub fn next_run(expr: &str, after: time::OffsetDateTime) -> Option<time::OffsetDateTime> {
    use time::{Duration, Time};
    let fields: Vec<&str> = expr.split_ascii_whitespace().collect();
    let [minute, hour, dom, month, dow] = fields.as_slice() else { return None };
    let minutes = cron_field(minute, 0, 59)?;
    let hours = cron_field(hour, 0, 23)?;
    let days = cron_field(dom, 1, 31)?;
    let months = cron_field(month, 1, 12)?;
    // 7 is Sunday too.
    let weekdays = cron_field(dow, 0, 7).map(|b| (b | (b >> 7)) & 0x7f)?;
    let (dom_any, dow_any) = (*dom == "*", *dow == "*");
    let has = |bits: u64, v: u8| bits & (1 << v) != 0;

    let after = after.to_offset(time::UtcOffset::UTC);
    let mut date = after.date();
    let mut first = true;
    for _ in 0..(366 * 4 + 1) {
        let month_ok = has(months, u8::from(date.month()));
        let dom_ok = has(days, date.day());
        let dow_ok = has(weekdays, date.weekday().number_days_from_sunday());
        let day_ok = match (dom_any, dow_any) {
            (true, true) => true,
            (true, false) => dow_ok,
            (false, true) => dom_ok,
            (false, false) => dom_ok || dow_ok,
        };
        if month_ok && day_ok {
            let from = if first { u32::from(after.hour()) * 60 + u32::from(after.minute()) + 1 } else { 0 };
            for m in from..(24 * 60) {
                let (h, min) = ((m / 60) as u8, (m % 60) as u8);
                if has(hours, h) && has(minutes, min) {
                    return Time::from_hms(h, min, 0).ok().map(|t| date.with_time(t).assume_utc());
                }
            }
        }
        first = false;
        date = date.checked_add(Duration::days(1))?;
    }
    None
}

fn health_from(value: &Value, prefix: &str, errors: &mut Vec<KeyError>) -> Option<Health> {
    let Some(map) = value.as_object() else {
        errors.push(KeyError::new(prefix, "invalid_type"));
        return None;
    };
    let mut health = Health::default();
    for (key, value) in map {
        let path = format!("{prefix}.{key}");
        let mut set = |result: Result<(), &'static str>| {
            if let Err(code) = result {
                errors.push(KeyError::new(path.clone(), code));
            }
        };
        match key.as_str() {
            "path" if value.is_null() => health.path = None,
            "path" => set(text(value, 200).and_then(|p| {
                if p.starts_with('/') && !p.contains(char::is_whitespace) {
                    health.path = Some(p);
                    Ok(())
                } else {
                    Err("invalid_format")
                }
            })),
            "interval_s" => set(number(value, 2..=300).map(|n| health.interval_s = Some(n))),
            "timeout_s" => set(number(value, 1..=60).map(|n| health.timeout_s = Some(n))),
            "start_timeout_s" => set(number(value, 5..=600).map(|n| health.start_timeout_s = Some(n))),
            _ => set(Err("unknown_key")),
        }
    }
    Some(health)
}

impl ServiceConfig {
    /// Sets the keys of `patch` (an explicit `null` clears a key). Returns
    /// the top-level keys it touched; every problem is added to `errors`
    /// with the key's path under `prefix`.
    pub fn apply(
        &mut self,
        patch: &Map<String, Value>,
        kind: ServiceKind,
        prefix: &str,
        errors: &mut Vec<KeyError>,
    ) -> Vec<String> {
        let mut touched = Vec::with_capacity(patch.len());
        for (key, value) in patch {
            let path = if prefix.is_empty() { key.clone() } else { format!("{prefix}.{key}") };
            let mut fail = |code: &'static str| errors.push(KeyError::new(path.clone(), code));
            let null = value.is_null();
            match key.as_str() {
                "builder" if null => self.builder = None,
                "builder" => match value.as_str() {
                    Some(b) if BUILDERS.contains(&b) => self.builder = Some(b.to_owned()),
                    Some(_) => fail("invalid_value"),
                    None => fail("invalid_type"),
                },
                "dockerfile" if null => self.dockerfile = None,
                "dockerfile" => match text(value, 255) {
                    Ok(v) => self.dockerfile = Some(v),
                    Err(code) => fail(code),
                },
                "build" if null => self.build = None,
                "build" => match build_command(value) {
                    Ok(v) => self.build = Some(v),
                    Err(code) => fail(code),
                },
                "start" if null => self.start = None,
                "start" => match text(value, 1000) {
                    Ok(v) => self.start = Some(v),
                    Err(code) => fail(code),
                },
                "output" if null => self.output = None,
                "output" => match text(value, 255) {
                    Ok(v) => self.output = Some(v),
                    Err(code) => fail(code),
                },
                "port" if null => self.port = None,
                "port" => match number(value, 1..=65535) {
                    Ok(v) => self.port = u16::try_from(v).ok(),
                    Err(code) => fail(code),
                },
                "build_env" if null => self.build_env = None,
                "build_env" => match value.as_array() {
                    Some(list) if list.len() > 50 => fail("too_long"),
                    Some(list) => {
                        let names: Option<Vec<String>> =
                            list.iter().map(|v| v.as_str().filter(|s| is_env_name(s)).map(str::to_owned)).collect();
                        match names {
                            Some(names) => self.build_env = Some(names),
                            None => fail("invalid_format"),
                        }
                    }
                    None => fail("invalid_type"),
                },
                "health" if null => self.health = None,
                "health" => {
                    if let Some(health) = health_from(value, &path, errors) {
                        self.health = Some(health);
                    }
                }
                "public" if null => self.public = None,
                "public" => match value.as_bool() {
                    // web is always public; worker and cron never are.
                    Some(v) if kind == ServiceKind::Api || v == (kind == ServiceKind::Web) => self.public = Some(v),
                    Some(_) => fail("invalid_value"),
                    None => fail("invalid_type"),
                },
                "schedule" if null => self.schedule = None,
                "schedule" if kind != ServiceKind::Cron => fail("invalid_value"),
                "schedule" => match text(value, 100) {
                    Ok(v) if is_cron_expression(&v) => self.schedule = Some(v),
                    Ok(_) => fail("invalid_format"),
                    Err(code) => fail(code),
                },
                "timeout_s" if null => self.timeout_s = None,
                "timeout_s" => match number(value, 10..=3600) {
                    Ok(v) => self.timeout_s = Some(v),
                    Err(code) => fail(code),
                },
                "stop_grace_s" if null => self.stop_grace_s = None,
                "stop_grace_s" => match number(value, 0..=120) {
                    Ok(v) => self.stop_grace_s = Some(v),
                    Err(code) => fail(code),
                },
                "mount" if null => self.mount = None,
                // Only routed services can be served under another's path.
                "mount" if !matches!(kind, ServiceKind::Web | ServiceKind::Api) => fail("invalid_value"),
                "mount" => match mount_from(value) {
                    Ok(mount) => self.mount = Some(mount),
                    Err(code) => fail(code),
                },
                "disks" if null => self.disks = None,
                "disks" => {
                    if let Some(disks) = disks_from(value, &path, errors) {
                        self.disks = (!disks.is_empty()).then_some(disks);
                    }
                }
                "deploy_strategy" if null => self.deploy_strategy = None,
                "deploy_strategy" => match value.as_str() {
                    Some(v @ ("rolling" | "recreate")) => self.deploy_strategy = Some(v.to_owned()),
                    Some(_) => fail("invalid_value"),
                    None => fail("invalid_type"),
                },
                _ => {
                    fail("unknown_key");
                    continue;
                }
            }
            touched.push(key.clone());
        }
        touched.sort();
        touched
    }

    pub fn from_stored(value: &Value) -> Self {
        serde_json::from_value(value.clone()).unwrap_or_default()
    }

    pub fn to_stored(&self) -> Value {
        serde_json::to_value(self).unwrap_or_else(|_| json!({}))
    }

    /// Clears `keys` (the keys a previous `oxarium.toml` had set).
    pub fn clear(&mut self, keys: &[String]) {
        let mut map = match self.to_stored() {
            Value::Object(map) => map,
            _ => Map::new(),
        };
        for key in keys {
            map.remove(key);
        }
        *self = Self::from_stored(&Value::Object(map));
    }

    pub fn port(&self) -> u16 {
        self.port.unwrap_or(DEFAULT_PORT)
    }

    pub fn stop_grace_s(&self) -> u32 {
        self.stop_grace_s.unwrap_or(10)
    }

    pub fn start_timeout_s(&self) -> u32 {
        self.health.as_ref().and_then(|h| h.start_timeout_s).unwrap_or(60)
    }

    /// Runs once per deployment, to its end (compose files only).
    pub fn job(&self) -> bool {
        self.compose.as_ref().is_some_and(|compose| compose.job)
    }

    /// It serves, and may come to its end nevertheless (compose files only).
    pub fn may_end(&self) -> bool {
        self.compose.as_ref().is_some_and(|compose| compose.on_failure && !compose.job)
    }

    /// The old containers end before the new ones start: two at once would write to one disk.
    pub fn recreate(&self) -> bool {
        self.deploy_strategy.as_deref() == Some("recreate") || self.disks.is_some()
    }

    /// Whether it runs where the disks of its environment are: a service with one, and everything of a compose file.
    pub fn at_home(&self) -> bool {
        self.disks.is_some() || self.compose.is_some()
    }

    /// Its disks as the environment knows them, by a name of their own in it (`web/data`), and their folders.
    pub fn disks_of(&self, service: &str) -> Vec<(String, String)> {
        let disks = self.disks.iter().flatten();
        disks.map(|(disk, folder)| (format!("{service}/{disk}"), folder.clone())).collect()
    }

    /// Whether what it has written is still there when its container is not. Only one container can write to that.
    pub fn keeps(&self) -> bool {
        self.disks.is_some() || (self.compose.is_some() && self.recreate())
    }

    /// Whether the service is public by its definition (a runtime may turn
    /// an `api` off).
    pub fn public_default(&self, kind: ServiceKind) -> bool {
        match kind {
            ServiceKind::Web => true,
            ServiceKind::Api => self.public.unwrap_or(true),
            ServiceKind::Worker | ServiceKind::Cron => false,
        }
    }

    /// The `ServiceConfig` object of the API: every key, defaults filled in. The port of a service that has none set is
    /// the one that its image names, which each deployment finds out for itself.
    pub fn view(&self, kind: ServiceKind) -> Value {
        let health = self.health.clone().unwrap_or_default();
        json!({
            "builder": self.builder.as_deref().unwrap_or("auto"),
            "dockerfile": self.dockerfile,
            "build": self.build,
            "start": self.start,
            "output": self.output,
            "port": self.port,
            "build_env": self.build_env.clone().unwrap_or_default(),
            "health": {
                "path": health.path,
                "interval_s": health.interval_s.unwrap_or(10),
                "timeout_s": health.timeout_s.unwrap_or(2),
                "start_timeout_s": health.start_timeout_s.unwrap_or(60),
            },
            "public": self.public_default(kind),
            "schedule": self.schedule,
            "timeout_s": self.timeout_s.unwrap_or(900),
            "stop_grace_s": self.stop_grace_s(),
            "deploy_strategy": if self.recreate() { "recreate" } else { "rolling" },
            "mount": self.mount,
            "disks": self.disks.clone().unwrap_or_default(),
        })
    }
}

/// One `[services.<name>]` table of the file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileService {
    pub kind: Option<ServiceKind>,
    pub root: Option<String>,
    pub config: ServiceConfig,
    /// Top-level `ServiceConfig` keys the file set.
    pub keys: Vec<String>,
    /// The table's keys as JSON (applied again once the kind is known).
    raw: Map<String, Value>,
}

impl FileService {
    /// Whether the table has this key, whatever the kind of the service is.
    pub fn sets(&self, key: &str) -> bool {
        self.raw.contains_key(key)
    }

    /// Validates the table's keys for a service of `kind` (the file's kind,
    /// or the existing service's when the file names none).
    pub fn resolve(&mut self, name: &str, kind: ServiceKind) -> Result<(), FileError> {
        let mut errors = Vec::new();
        let mut config = ServiceConfig::default();
        let keys = config.apply(&self.raw, kind, &format!("services.{name}"), &mut errors);
        if let Some(first) = errors.into_iter().next() {
            return Err(FileError::key(first.key, first.code));
        }
        self.config = config;
        self.keys = keys;
        Ok(())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FileRelease {
    pub command: String,
    pub service: Option<String>,
}

/// A parsed `oxarium.toml`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct File {
    pub services: BTreeMap<String, FileService>,
    pub migrations: Option<String>,
    pub seed: Option<String>,
    pub release: Option<FileRelease>,
}

/// Why a file was rejected: shown as the deployment's `status_detail`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileError {
    /// The offending key (`services.web.prot`), if one can be named.
    pub key: Option<String>,
    pub detail: String,
}

impl FileError {
    fn key(key: impl Into<String>, code: &str) -> Self {
        let key = key.into();
        let what = match code {
            "unknown_key" => "unknown key",
            "invalid_type" => "wrong type for",
            "out_of_range" => "value out of range for",
            "too_long" => "value too long for",
            "too_short" => "empty value for",
            "required" => "missing key",
            _ => "invalid value for",
        };
        Self { detail: format!("oxarium.toml: {what} `{key}`"), key: Some(key) }
    }
}

/// Whether a service with this stored configuration comes from a compose file ([`crate::service::apps`]).
pub fn of_a_compose_file(config: &Value) -> bool {
    config.get("compose").is_some_and(Value::is_object)
}

pub fn is_service_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 20
        && bytes[0].is_ascii_lowercase()
        && bytes.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// A directory inside the repository: relative, no `..`.
pub fn is_root(root: &str) -> bool {
    !root.is_empty()
        && root.len() <= 255
        && !root.starts_with('/')
        && !root.chars().any(|c| c.is_control() || c == '\\')
        && root.split('/').all(|part| part != "..")
}

fn toml_to_json(value: toml::Value) -> Value {
    match value {
        toml::Value::String(s) => Value::String(s),
        toml::Value::Integer(n) => json!(n),
        toml::Value::Float(f) => json!(f),
        toml::Value::Boolean(b) => Value::Bool(b),
        toml::Value::Datetime(d) => Value::String(d.to_string()),
        toml::Value::Array(list) => Value::Array(list.into_iter().map(toml_to_json).collect()),
        toml::Value::Table(table) => Value::Object(table.into_iter().map(|(k, v)| (k, toml_to_json(v))).collect()),
    }
}

fn path_value(table: &Map<String, Value>, key: &str, section: &str) -> Result<Option<String>, FileError> {
    match table.get(key) {
        None => Ok(None),
        Some(value) => match value.as_str() {
            Some(path) if is_root(path) => Ok(Some(path.to_owned())),
            _ => Err(FileError::key(format!("{section}.{key}"), "invalid_value")),
        },
    }
}

/// Parses the text of an `oxarium.toml`. Nothing is guessed: any key the
/// contract does not name is an error carrying that key.
pub fn parse_file(text: &str) -> Result<File, FileError> {
    if text.len() > FILE_MAX_BYTES {
        return Err(FileError { key: None, detail: "oxarium.toml is larger than 64 KiB".to_owned() });
    }
    let table: toml::Table = toml::from_str(text).map_err(|err| {
        // The parser's message names the line; it never echoes values beyond the file's own text.
        let message: String = err.message().chars().take(300).collect();
        FileError { key: None, detail: format!("oxarium.toml: {message}") }
    })?;
    let Value::Object(root) = toml_to_json(toml::Value::Table(table)) else {
        return Err(FileError { key: None, detail: "oxarium.toml: not a table".to_owned() });
    };
    let mut file = File::default();
    for (section, value) in &root {
        let Some(table) = value.as_object() else {
            let code = if matches!(section.as_str(), "services" | "database" | "release") {
                "invalid_type"
            } else {
                "unknown_key"
            };
            return Err(FileError::key(section.clone(), code));
        };
        match section.as_str() {
            "services" => {
                if table.len() > 10 {
                    return Err(FileError {
                        key: Some("services".into()),
                        detail: "oxarium.toml: more than 10 services".into(),
                    });
                }
                for (name, value) in table {
                    let prefix = format!("services.{name}");
                    if !is_service_name(name) {
                        return Err(FileError::key(prefix, "invalid_value"));
                    }
                    let Some(entries) = value.as_object() else { return Err(FileError::key(prefix, "invalid_type")) };
                    let mut raw = entries.clone();
                    let kind = match raw.remove("kind") {
                        None => None,
                        Some(value) => Some(
                            value
                                .as_str()
                                .and_then(ServiceKind::parse)
                                .ok_or_else(|| FileError::key(format!("{prefix}.kind"), "invalid_value"))?,
                        ),
                    };
                    let root_dir = match raw.remove("root") {
                        None => None,
                        Some(value) => Some(
                            value
                                .as_str()
                                .filter(|r| is_root(r))
                                .map(str::to_owned)
                                .ok_or_else(|| FileError::key(format!("{prefix}.root"), "invalid_value"))?,
                        ),
                    };
                    // `deploy = { strategy = … }` is the file's spelling of `deploy_strategy`.
                    if let Some(deploy) = raw.remove("deploy") {
                        let Some(deploy) = deploy.as_object() else {
                            return Err(FileError::key(format!("{prefix}.deploy"), "invalid_type"));
                        };
                        for (key, value) in deploy {
                            if key != "strategy" {
                                return Err(FileError::key(format!("{prefix}.deploy.{key}"), "unknown_key"));
                            }
                            raw.insert("deploy_strategy".to_owned(), value.clone());
                        }
                    }
                    let mut service =
                        FileService { kind, root: root_dir, config: ServiceConfig::default(), keys: Vec::new(), raw };
                    // Unknown keys and wrong types are reported now. Without
                    // a kind in the file, rules that depend on it wait for
                    // the existing service's kind (`FileService::resolve`).
                    match kind {
                        Some(kind) => service.resolve(name, kind)?,
                        None => {
                            let mut first = None;
                            let mut accepted = false;
                            for candidate in ServiceKind::ALL {
                                match service.resolve(name, *candidate) {
                                    Ok(()) => {
                                        accepted = true;
                                        break;
                                    }
                                    Err(err) => {
                                        first.get_or_insert(err);
                                    }
                                }
                            }
                            if let (false, Some(err)) = (accepted, first) {
                                return Err(err);
                            }
                        }
                    }
                    file.services.insert(name.clone(), service);
                }
            }
            "database" => {
                for key in table.keys() {
                    if !matches!(key.as_str(), "migrations" | "seed") {
                        return Err(FileError::key(format!("database.{key}"), "unknown_key"));
                    }
                }
                file.migrations = path_value(table, "migrations", "database")?;
                file.seed = path_value(table, "seed", "database")?;
            }
            "release" => {
                for key in table.keys() {
                    if !matches!(key.as_str(), "command" | "service") {
                        return Err(FileError::key(format!("release.{key}"), "unknown_key"));
                    }
                }
                let command = match table.get("command") {
                    Some(value) => self::text(value, 1000).map_err(|code| FileError::key("release.command", code))?,
                    None => return Err(FileError::key("release.command", "required")),
                };
                let service = match table.get("service") {
                    None => None,
                    Some(value) => Some(
                        value
                            .as_str()
                            .filter(|s| is_service_name(s))
                            .map(str::to_owned)
                            .ok_or_else(|| FileError::key("release.service", "invalid_value"))?,
                    ),
                };
                file.release = Some(FileRelease { command, service });
            }
            _ => return Err(FileError::key(section.clone(), "unknown_key")),
        }
    }
    check_mounts(&file)?;
    Ok(file)
}

/// compute.md "Path routes": the target is another service, public and not
/// mounted itself (checked here when the file describes it); one path per
/// target once.
fn check_mounts(file: &File) -> Result<(), FileError> {
    let mut seen: Vec<(&str, &str)> = Vec::new();
    for (name, service) in &file.services {
        let Some(mount) = &service.config.mount else { continue };
        let key = || FileError::key(format!("services.{name}.mount"), "invalid_value");
        if mount.service == *name {
            return Err(key());
        }
        // A target the file does not describe is checked against the
        // environment when routes are built (an unsatisfiable mount is left
        // out there).
        if let Some(target) = file.services.get(&mount.service) {
            let public = match target.kind {
                Some(kind) => target.config.public_default(kind),
                None => target.config.public != Some(false),
            };
            if target.config.mount.is_some() || !public {
                return Err(key());
            }
        }
        if seen.contains(&(mount.service.as_str(), mount.path.as_str())) {
            return Err(key());
        }
        seen.push((&mount.service, &mount.path));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
[services.web]
kind = "web"
root = "apps/web"
builder = "auto"
port = 3000
build_env = ["NEXT_PUBLIC_API_URL"]
health = { path = "/healthz", interval_s = 10, timeout_s = 2, start_timeout_s = 60 }

[services.api]
kind = "api"
root = "apps/api"
public = false
deploy = { strategy = "recreate" }

[services.jobs]
kind = "worker"
start = "node dist/worker.js"

[services.nightly]
kind = "cron"
start = "node dist/nightly.js"
schedule = "0 18 * * *"
timeout_s = 900

[database]
migrations = "db/migrations"
seed = "db/seed.sql"

[release]
command = "npx prisma migrate deploy"
service = "api"
"#;

    fn parsed(text: &str) -> File {
        match parse_file(text) {
            Ok(file) => file,
            Err(err) => panic!("{err:?}"),
        }
    }

    fn rejected(text: &str) -> FileError {
        match parse_file(text) {
            Ok(file) => panic!("accepted: {file:?}"),
            Err(err) => err,
        }
    }

    #[test]
    fn mounts() {
        let ok = "[services.web]\nkind = \"web\"\n[services.api]\nkind = \"api\"\npublic = false\n\
                  mount = { service = \"web\", path = \"/api\" }\n";
        let file = parsed(ok);
        let mount = file.services["api"].config.mount.clone().unwrap_or_else(|| panic!("no mount"));
        assert_eq!((mount.service.as_str(), mount.path.as_str()), ("web", "/api"));
        for bad in [
            // itself, a private target, a mounted target, a duplicate, bad paths, a worker
            "[services.api]\nkind = \"api\"\nmount = { service = \"api\", path = \"/api\" }\n",
            "[services.web]\nkind = \"api\"\npublic = false\n[services.api]\nkind = \"api\"\n\
             mount = { service = \"web\", path = \"/api\" }\n",
            "[services.web]\nkind = \"web\"\n[services.a]\nkind = \"api\"\nmount = { service = \"web\", path = \"/a\" }\n\
             [services.b]\nkind = \"api\"\nmount = { service = \"a\", path = \"/b\" }\n",
            "[services.web]\nkind = \"web\"\n[services.a]\nkind = \"api\"\nmount = { service = \"web\", path = \"/x\" }\n\
             [services.b]\nkind = \"api\"\nmount = { service = \"web\", path = \"/x\" }\n",
            "[services.web]\nkind = \"web\"\n[services.api]\nkind = \"api\"\nmount = { service = \"web\", path = \"/api/\" }\n",
            "[services.web]\nkind = \"web\"\n[services.api]\nkind = \"api\"\nmount = { service = \"web\", path = \"/a/../b\" }\n",
            "[services.web]\nkind = \"web\"\n[services.jobs]\nkind = \"worker\"\nmount = { service = \"web\", path = \"/j\" }\n",
        ] {
            assert!(parse_file(bad).is_err(), "{bad}");
        }
        assert!(is_mount_path("/api") && is_mount_path("/v1/api-2"));
        for bad in ["/", "api", "/api/", "//a", "/a//b", "/*", "/a?b", "/a#b", "/.", "/.."] {
            assert!(!is_mount_path(bad), "{bad}");
        }
    }

    #[test]
    fn parses_the_contract_example() {
        let file = parsed(SAMPLE);
        assert_eq!(file.services.len(), 4);
        let web = &file.services["web"];
        assert_eq!(web.kind, Some(ServiceKind::Web));
        assert_eq!(web.root.as_deref(), Some("apps/web"));
        assert_eq!(web.config.port, Some(3000));
        assert_eq!(web.config.health.as_ref().and_then(|h| h.path.as_deref()), Some("/healthz"));
        assert_eq!(web.keys, ["build_env", "builder", "health", "port"]);
        let api = &file.services["api"];
        assert_eq!(api.config.public, Some(false));
        assert!(api.config.recreate());
        assert_eq!(api.keys, ["deploy_strategy", "public"]);
        assert_eq!(file.services["nightly"].config.schedule.as_deref(), Some("0 18 * * *"));
        assert_eq!(file.migrations.as_deref(), Some("db/migrations"));
        assert_eq!(file.seed.as_deref(), Some("db/seed.sql"));
        assert_eq!(file.release.as_ref().map(|r| r.command.as_str()), Some("npx prisma migrate deploy"));
        assert_eq!(parsed(""), File::default());
    }

    #[test]
    fn unknown_keys_are_named() {
        let cases = [
            ("[services.web]\nkind = \"web\"\nprot = 3000\n", "services.web.prot"),
            ("[services.web]\nkind = \"web\"\nhealth = { paths = \"/\" }\n", "services.web.health.paths"),
            ("[services.web]\nkind = \"web\"\ndeploy = { how = \"x\" }\n", "services.web.deploy.how"),
            ("[service.web]\nkind = \"web\"\n", "service"),
            ("[database]\nmigration = \"db\"\n", "database.migration"),
            ("[release]\ncommand = \"x\"\nimage = \"y\"\n", "release.image"),
            ("name = \"x\"\n", "name"),
        ];
        for (text, key) in cases {
            let err = rejected(text);
            assert_eq!(err.key.as_deref(), Some(key), "{text}");
            assert!(err.detail.contains(key), "{}", err.detail);
        }
    }

    #[test]
    fn values_are_validated() {
        for (text, key) in [
            ("[services.web]\nkind = \"website\"\n", "services.web.kind"),
            ("[services.web]\nkind = \"web\"\nport = 0\n", "services.web.port"),
            ("[services.web]\nkind = \"web\"\nport = 65536\n", "services.web.port"),
            ("[services.web]\nkind = \"web\"\nport = \"8080\"\n", "services.web.port"),
            ("[services.web]\nkind = \"web\"\nbuilder = \"cobol\"\n", "services.web.builder"),
            ("[services.web]\nkind = \"web\"\nroot = \"../x\"\n", "services.web.root"),
            ("[services.web]\nkind = \"web\"\nschedule = \"* * * * *\"\n", "services.web.schedule"),
            ("[services.Web]\nkind = \"web\"\n", "services.Web"),
            ("[services.c]\nkind = \"cron\"\nschedule = \"every day\"\n", "services.c.schedule"),
            ("[services.w]\nkind = \"worker\"\npublic = true\n", "services.w.public"),
            ("[release]\nservice = \"api\"\n", "release.command"),
            ("[database]\nmigrations = \"/etc\"\n", "database.migrations"),
        ] {
            assert_eq!(rejected(text).key.as_deref(), Some(key), "{text}");
        }
        // Syntax errors and duplicate keys come from the parser.
        assert!(rejected("[services.web\n").key.is_none());
        assert!(rejected("[services.web]\nport = 1\nport = 2\n").key.is_none());
        assert!(rejected(&format!("# {}\n", "x".repeat(FILE_MAX_BYTES))).detail.contains("64 KiB"));
    }

    /// What a compose file says of a service is taken from its deployments only.
    #[test]
    fn nobody_sets_what_belongs_to_a_compose_file() {
        let text = "[services.web]\nkind = \"web\"\ncompose = { name = \"web\" }\n";
        assert_eq!(rejected(text).key.as_deref(), Some("services.web.compose"));
        // Nor what a build finds out for its own deployment.
        let text = "[services.web]\nkind = \"web\"\naddress = { APP_URL = \"url\" }\n";
        assert_eq!(rejected(text).key.as_deref(), Some("services.web.address"));
        let text = "[services.web]\nkind = \"web\"\ntemplate = true\n";
        assert_eq!(rejected(text).key.as_deref(), Some("services.web.template"));
        let text = "[services.web]\nkind = \"web\"\ndatabase_tls = true\n";
        assert_eq!(rejected(text).key.as_deref(), Some("services.web.database_tls"));

        let compose = Compose {
            name: "My_App".into(),
            names: vec!["My_App".into()],
            job: true,
            on_failure: true,
            waits_for: vec![Wait { service: "db".into(), until: Until::Healthy }],
            cpu_millis: 250,
            memory_bytes: 256 << 20,
            ..Compose::default()
        };
        let mut config = ServiceConfig { port: Some(80), compose: Some(Box::new(compose)), ..ServiceConfig::default() };
        let stored = config.to_stored();
        let said = json!({
            "name": "My_App",
            "names": ["My_App"],
            "job": true,
            "on_failure": true,
            "waits_for": [{ "service": "db", "until": "healthy" }],
            "cpu_millis": 250,
            "memory_bytes": 268_435_456,
        });
        assert_eq!(stored["compose"], said);
        assert_eq!(ServiceConfig::from_stored(&stored), config);

        let mut errors = Vec::new();
        let patch = json!({ "compose": null }).as_object().cloned().unwrap_or_default();
        config.apply(&patch, ServiceKind::Web, "", &mut errors);
        assert_eq!(errors, [KeyError::new("compose", "unknown_key")]);
        assert!(config.compose.is_some() && config.view(ServiceKind::Web).get("compose").is_none());
    }

    #[test]
    fn a_service_keeps_folders_over_its_deployments() {
        let file = parsed(
            "[services.web]\nkind = \"web\"\n\
             disks = { data = \"/data/\", up-loads = \"/app/public//uploads\", more = \"/database\" }\n",
        );
        let web = &file.services["web"];
        assert_eq!(web.keys, ["disks"]);
        let kept = json!({ "data": "/data", "more": "/database", "up-loads": "/app/public/uploads" });
        assert_eq!(web.config.to_stored()["disks"], kept);
        assert_eq!(ServiceConfig::from_stored(&web.config.to_stored()), web.config);
        // Two containers at once would write to them, whatever else is set.
        let view = web.config.view(ServiceKind::Web);
        assert_eq!((&view["disks"], &view["deploy_strategy"]), (&kept, &json!("recreate")));
        assert!(web.config.recreate() && web.config.at_home() && web.config.keeps());
        let none = ServiceConfig::default();
        assert!(!none.recreate() && !none.at_home() && !none.keeps());
        assert_eq!(none.view(ServiceKind::Web)["disks"], json!({}));

        let nine = format!("{{ {} }}", (1..=9).map(|n| format!("d{n} = \"/d{n}\"")).collect::<Vec<_>>().join(", "));
        let long = format!("{{ data = \"/{}\" }}", "x".repeat(200));
        for (disks, key) in [
            ("[\"/data\"]", ""),
            (&*nine, ""),
            ("{ data = 1 }", ".data"),
            (&*long, ".data"),
            ("{ Data = \"/data\" }", ".Data"),
            ("{ data = \"data\" }", ".data"),
            ("{ data = \"\" }", ".data"),
            ("{ data = \"/data/../etc\" }", ".data"),
            ("{ data = \"/\" }", ".data"),
            ("{ data = \"/app/\" }", ".data"),
            ("{ data = \"/tmp\" }", ".data"),
            ("{ data = \"/etc/hosts\" }", ".data"),
            ("{ data = \"/dev/shm\" }", ".data"),
            ("{ data = \"/proc/1\" }", ".data"),
            // What is in both would be on one of them only.
            ("{ a = \"/data\", b = \"/data\" }", ".b"),
            ("{ a = \"/data\", b = \"/data/db\" }", ".b"),
            ("{ a = \"/data/db\", b = \"/data\" }", ".b"),
        ] {
            let text = format!("[services.web]\nkind = \"web\"\ndisks = {disks}\n");
            assert_eq!(rejected(&text).key, Some(format!("services.web.disks{key}")), "{disks}");
        }

        // In the API an empty object is as good as null.
        for nothing in [json!({}), Value::Null] {
            let (mut config, mut errors) = (web.config.clone(), Vec::new());
            let patch = json!({ "disks": nothing }).as_object().cloned().unwrap_or_default();
            assert_eq!(config.apply(&patch, ServiceKind::Web, "config", &mut errors), ["disks"]);
            assert_eq!((config, errors), (ServiceConfig::default(), Vec::new()));
        }
    }

    #[test]
    fn kind_dependent_keys_wait_for_the_kind() {
        // No kind in the file: the existing service's kind decides.
        let mut file = parsed("[services.nightly]\nschedule = \"5 4 * * *\"\n");
        let service = file.services.get_mut("nightly").unwrap_or_else(|| panic!("missing"));
        assert!(service.resolve("nightly", ServiceKind::Web).is_err());
        assert!(service.resolve("nightly", ServiceKind::Cron).is_ok());
        assert_eq!(service.config.schedule.as_deref(), Some("5 4 * * *"));
    }

    #[test]
    fn next_cron_runs() {
        fn dt(y: i32, m: u8, d: u8, h: u8, min: u8, s: u8) -> time::OffsetDateTime {
            let month = time::Month::try_from(m).unwrap_or(time::Month::January);
            let date = time::Date::from_calendar_date(y, month, d).unwrap_or(time::Date::MIN);
            date.with_time(time::Time::from_hms(h, min, s).unwrap_or(time::Time::MIDNIGHT)).assume_utc()
        }
        let at = dt(2026, 12, 12, 17, 59, 30);
        assert_eq!(next_run("0 18 * * *", at), Some(dt(2026, 12, 12, 18, 0, 0)));
        assert_eq!(next_run("0 18 * * *", dt(2026, 12, 12, 18, 0, 0)), Some(dt(2026, 12, 13, 18, 0, 0)));
        assert_eq!(next_run("*/15 * * * *", at), Some(dt(2026, 12, 12, 18, 0, 0)));
        assert_eq!(next_run("5/20 9-10 * * *", at), Some(dt(2026, 12, 13, 9, 5, 0)));
        // 2026-12-12 is a Saturday; 1 = Monday, 7 = Sunday.
        assert_eq!(next_run("30 6 * * 1", at), Some(dt(2026, 12, 14, 6, 30, 0)));
        assert_eq!(next_run("30 6 * * 7", at), Some(dt(2026, 12, 13, 6, 30, 0)));
        // Day of month or day of week when both are set.
        assert_eq!(next_run("0 0 15 * 1", at), Some(dt(2026, 12, 14, 0, 0, 0)));
        assert_eq!(next_run("0 0 29 2 *", at), Some(dt(2028, 2, 29, 0, 0, 0)));
        assert_eq!(next_run("0 0 31 2 *", at), None);
        assert_eq!(next_run("nonsense", at), None);
    }

    #[test]
    fn cron_expressions() {
        for ok in ["* * * * *", "0 18 * * *", "*/5 0-6 1,15 * 1-5", "59 23 31 12 7"] {
            assert!(is_cron_expression(ok), "{ok}");
        }
        for bad in
            ["* * * *", "60 * * * *", "* 24 * * *", "* * 0 * *", "@daily", "* * * * MON", "5-1 * * * *", "*/0 * * * *"]
        {
            assert!(!is_cron_expression(bad), "{bad}");
        }
    }

    #[test]
    fn api_patches() {
        let mut config = ServiceConfig::default();
        let mut errors = Vec::new();
        let patch = json!({ "port": 3000, "health": { "path": "/up" }, "start": "node x.js", "public": false });
        let Value::Object(patch) = patch else { panic!("object") };
        let touched = config.apply(&patch, ServiceKind::Api, "config", &mut errors);
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(touched.len(), 4);
        assert_eq!(config.port(), 3000);
        assert!(!config.public_default(ServiceKind::Api));
        let view = config.view(ServiceKind::Api);
        assert_eq!(view["health"]["path"], "/up");
        assert_eq!(view["health"]["start_timeout_s"], 60);
        assert_eq!(view["deploy_strategy"], "rolling");
        assert_eq!(view["builder"], "auto");

        let Value::Object(patch) = json!({ "port": null, "nope": 1, "timeout_s": 5 }) else { panic!("object") };
        config.apply(&patch, ServiceKind::Api, "config", &mut errors);
        assert_eq!(config.port(), DEFAULT_PORT);
        assert_eq!(
            errors,
            [KeyError::new("config.nope", "unknown_key"), KeyError::new("config.timeout_s", "out_of_range")]
        );
        config.clear(&["start".to_owned()]);
        assert!(config.start.is_none());
        assert_eq!(ServiceConfig::from_stored(&config.to_stored()), config);
    }
}
