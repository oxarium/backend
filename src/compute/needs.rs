//! What a project needs beside its code (compute.md "What a project needs beside its code"). The builder finds it in
//! the source and reports it. The first deployment that says so gets what nobody has to be asked for: random keys, the
//! environment's database, a disk for the files of a service that has never run, and the names that the project has for
//! all this and for the add-ons that are there. The rest is said on the deployment.
//!
//! The report is somebody else's text, so it is checked here. What a person has set is never touched.

use std::collections::{BTreeMap, BTreeSet};

use data_encoding::{BASE64, HEXLOWER};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::compute::config::{ServiceConfig, is_service_name, is_within, kept_folder, parse_file};
use crate::compute::model::{DeploymentNeeds, NeededAddon, NeededDisk, NeededVariable};
use crate::compute::spec;
use crate::crypto::fill_random;
use crate::effects::Effects;
use crate::error::{AppError, AppResult};
use crate::repo;
use crate::repo::audit::Resource;
use crate::repo::compute::{DeploymentRow, DeploymentServiceRow, EnvRow, ServiceRow};
use crate::service::addon_variables::is_ours;
use crate::service::{AuditCtx, addons, databases, variables};
use crate::state::AppState;
use crate::validation::is_variable_key;

/// The names that a project has, and what each takes: a part of an address, `type:` and a word, or `schema:` and the name
/// of a schema ([`schema_of`]).
pub type Names = BTreeMap<String, String>;

/// Names of one deployment, of all kinds together.
const MAX_NAMES: usize = 60;
const MAX_EXAMPLE_CHARS: usize = 200;
/// Names that say where the files on the disk of one service are.
const MAX_DISK_NAMES: usize = 10;
/// Names under which one service reads its own address.
const MAX_ADDRESS_NAMES: usize = 20;
const ADDONS: [&str; 3] = ["redis", "mysql", "mongodb"];
const PARTS: [&str; 7] = ["host", "port", "user", "password", "name", "url", "direct_url"];

/// The variables of an environment, and whether the platform has written them itself.
type Has = BTreeMap<String, bool>;

/// What the services of a deployment need together, as far as their builds say so.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct Wants {
    /// Keys, and how each is made: `hex:32`, `base64:32`.
    pub secrets: Names,
    /// It works with PostgreSQL, and has these names beside `DATABASE_URL`.
    pub database: Option<Names>,
    /// Services that keep their data in a file beside their code.
    pub disks: Vec<NeededDisk>,
    pub addons: BTreeMap<String, Names>,
    /// What they are told for good, as long as nobody says otherwise.
    pub values: Names,
    pub variables: Vec<NeededVariable>,
    /// Names under which they read their own address. Each service gets its own one ([`own_address`]).
    pub address: BTreeSet<String>,
}

/// How a key is written, and of how many random bytes.
fn form(text: &str) -> Option<(&str, usize)> {
    let (kind, length) = text.split_once(':')?;
    let length = length.parse().ok().filter(|length| (16..=64).contains(length))?;
    matches!(kind, "hex" | "base64").then_some((kind, length))
}

fn new_key(text: &str) -> AppResult<String> {
    let (kind, length) = form(text).ok_or_else(|| AppError::internal("a key of an unknown form"))?;
    let mut bytes = vec![0; length];
    fill_random(&mut bytes)?;
    Ok(if kind == "hex" { HEXLOWER.encode(&bytes) } else { format!("base64:{}", BASE64.encode(&bytes)) })
}

/// Whether a name can take it: a part of an address, or the project's word for the kind of a server.
pub(crate) fn is_part(part: &str) -> bool {
    match part.strip_prefix("type:") {
        Some(word) => {
            (1..=40).contains(&word.len()) && word.bytes().all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
        }
        None => PARTS.contains(&part),
    }
}

/// Rails has databases beside its own: for its cache, its jobs, its open pages. Each is a schema of the one that the
/// environment has, for Rails makes the tables of each only where it finds nothing yet. The server makes the schema,
/// the name leads into it.
pub(crate) fn schema_of(part: &str) -> Option<&str> {
    const OURS: [&str; 7] =
        ["auth", "auth_private", "extensions", "information_schema", "public", "realtime", "storage"];
    let name = part.strip_prefix("schema:")?;
    let begins = name.starts_with(|c: char| c.is_ascii_lowercase()) && !name.starts_with("pg_");
    let is_plain = name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    (begins && is_plain && name.len() <= 40 && !OURS.contains(&name)).then_some(name)
}

/// Where something is: whoever has set this one has an address of their own.
pub(crate) fn is_address(part: &str) -> bool {
    matches!(part, "host" | "url" | "direct_url")
}

/// Whether a variable can be told this for good.
fn is_plain_value(value: &str) -> bool {
    (1..=100).contains(&value.len()) && !value.chars().any(char::is_control)
}

/// Whether somebody can have a variable of this name. `DATABASE_URL` is the platform's as soon as the environment has a
/// database, and somebody else's until then.
pub(crate) fn is_name(name: &str) -> bool {
    is_variable_key(name) && (name == "DATABASE_URL" || !is_ours(name))
}

/// Which part of its own address a name can take: all of it, with a path behind it, or the host, with its port or
/// without.
fn is_own_part(part: &str) -> bool {
    let is_plain = |b: u8| b.is_ascii_alphanumeric() || b"/._~-".contains(&b);
    match part.strip_prefix("url:") {
        Some(path) => path.starts_with('/') && path.len() <= 100 && path.bytes().all(is_plain),
        None => matches!(part, "url" | "host" | "hostname"),
    }
}

/// The names under which a service reads its own address, as its build says, and which part of it each takes.
pub fn own_address(said: &Value) -> Names {
    let right = said["address"].as_object().into_iter().flatten().filter_map(|(name, part)| {
        let part = part.as_str().filter(|part| is_own_part(part))?;
        (is_variable_key(name) && !is_ours(name)).then(|| (name.clone(), part.to_owned()))
    });
    right.take(MAX_ADDRESS_NAMES).collect()
}

/// What a build says of a service that keeps its data in a file. `true` says only that it does.
fn disk_of(service: &str, said: &Value) -> Option<NeededDisk> {
    if !(said.is_object() || said == true) || !is_service_name(service) {
        return None;
    }
    let path = said["path"].as_str().filter(|path| path.len() <= 200).and_then(kept_folder);
    // Without a folder they lead nowhere.
    let asked = said["variables"].as_object().filter(|_| path.is_some()).into_iter().flatten();
    let is_short = |value: &&str| value.len() <= 200 && !value.chars().any(char::is_control);
    let right = asked.filter(|(name, _)| is_name(name)).filter_map(|(name, value)| {
        let value = value.as_str().filter(is_short)?;
        Some((name.clone(), value.to_owned()))
    });
    let variables = right.take(MAX_DISK_NAMES).collect();
    let only_read = said["only_read"] == true;
    Some(NeededDisk { service_name: service.to_owned(), path, variables, made: false, only_read })
}

/// Whether the value of a variable leads into a folder: `file:/data/app.db` into `/data`.
fn leads_into(value: &str, folder: &str) -> bool {
    value.match_indices(folder).any(|(at, _)| {
        let begins = !value[..at].ends_with(|c: char| c.is_alphanumeric() || "._-".contains(c));
        let rest = &value[at + folder.len()..];
        begins && (rest.is_empty() || rest.starts_with(['/', '?']))
    })
}

/// Whether it is the address of a server: what the example keeps in a file is there.
fn is_elsewhere(value: &str) -> bool {
    let of_a_file = |kind: &str| kind.starts_with("file") || kind.starts_with("sqlite");
    value.split_once("://").is_some_and(|(kind, _)| !of_a_file(kind))
}

/// The file with the data of a service, and what the deployment does about it.
struct Kept<'a> {
    of: &'a NeededDisk,
    /// Its service gets a disk.
    new: Option<ServiceRow>,
    /// Variables that lead to its disk, and that the environment does not have.
    missing: Vec<&'a String>,
    /// It lies on a disk, as far as anybody can see from here.
    is_kept: bool,
}

/// The files of the services that a deployment starts. A service that has never run gets a disk for one that its code
/// writes to: without it the data would be gone with the next deployment. One that has run gets none by itself, because
/// what it has now would not be on it.
async fn files<'a>(
    conn: &mut PgConnection,
    state: &AppState,
    env: &EnvRow,
    deployment_id: Uuid,
    wants: &'a Wants,
    has: &Has,
) -> AppResult<Vec<Kept<'a>>> {
    if wants.disks.is_empty() {
        return Ok(Vec::new());
    }
    let services = repo::compute::deployment_services(&mut *conn, &[deployment_id]).await?;
    let is_set = wants.disks.iter().flat_map(|of| of.variables.keys()).any(|name| has.contains_key(name));
    let values = if is_set {
        let sealed = repo::compute::sealed_variables(&mut *conn, env.id).await?;
        spec::open_variables(state, env.id, sealed)?
    } else {
        BTreeMap::new()
    };
    let ran = repo::compute::services_that_ran(&mut *conn, env.project_id).await?;
    let mut rows = repo::compute::services_of_project(&mut *conn, env.project_id).await?;
    // Beside a compose file nothing else has a disk, and what this version's oxarium.toml says of them stays.
    let is_an_app = repo::apps::app(&mut *conn, env.project_id).await?.is_some();
    let file = repo::compute::file_of_deployment(&mut *conn, deployment_id).await?.unwrap_or_default();
    let file = parse_file(&file).unwrap_or_default();
    let says = |row: &ServiceRow| file.services.get(&row.name).is_some_and(|service| service.sets("disks"));
    rows.retain(|row| !is_an_app && !says(row) && !ran.contains(&row.id));

    let mut files = Vec::new();
    for of in &wants.disks {
        let Some(service) = services.iter().find(|service| service.service_name == of.service_name) else { continue };
        let set = |name: &String| values.get(name).map(String::as_str);
        if of.variables.keys().filter_map(set).any(is_elsewhere) {
            continue;
        }
        let config = ServiceConfig::from_stored(&service.config);
        let mut folders: Vec<&str> = config.disks.iter().flat_map(BTreeMap::values).map(String::as_str).collect();
        let mut new = None;
        if let Some(path) = of.path.as_deref().filter(|_| folders.is_empty() && !of.only_read)
            && of.variables.keys().filter_map(set).all(|value| leads_into(value, path))
            && let Some(at) = rows.iter().position(|row| row.id == service.service_id)
        {
            new = Some(rows.swap_remove(at));
            folders.push(path);
        }
        let covers = |folder: &&str| of.path.as_deref().is_none_or(|path| is_within(path, folder));
        let is_covered = folders.iter().any(covers);
        let leads = |name: &String| match set(name) {
            Some(value) => folders.iter().any(|folder| leads_into(value, folder)),
            None => is_covered,
        };
        let is_kept =
            (is_covered || !(folders.is_empty() || of.variables.is_empty())) && of.variables.keys().all(leads);
        let missing = of.variables.keys().filter(|name| is_covered && !has.contains_key(*name)).collect();
        files.push(Kept { of, new, missing, is_kept });
    }
    Ok(files)
}

/// The first disk of a service, for each environment that it will run in, and for the deployment that is on its way.
async fn give_disk(
    conn: &mut PgConnection,
    audit: &AuditCtx,
    d: &DeploymentRow,
    service: &DeploymentServiceRow,
    path: &str,
) -> AppResult<()> {
    let row = repo::compute::lock_service(&mut *conn, service.service_id).await?.ok_or_else(AppError::not_found)?;
    let mut config = ServiceConfig::from_stored(&row.config);
    // It has one already where a first deployment to another environment was faster.
    let disks = config.disks.get_or_insert_with(|| BTreeMap::from([("data".to_owned(), path.to_owned())])).clone();
    let from_file = &row.config_keys_from_file;
    repo::compute::update_service(&mut *conn, row.id, &row.root, &config.to_stored(), from_file).await?;
    let mut planned = ServiceConfig::from_stored(&service.config);
    planned.disks = Some(disks);
    repo::compute::set_deployment_service(&mut *conn, d.id, row.id, service.kind, &planned.to_stored()).await?;
    let event = audit
        .event(Some(row.workspace_id), "service.updated")
        .resource(Resource::new("service", row.id, &row.name))
        .project(row.project_id)
        .meta(serde_json::json!({ "keys": ["disks"], "root_changed": false }));
    repo::audit::insert(&mut *conn, &event).await?;
    Ok(())
}

impl Wants {
    fn len(&self) -> usize {
        let addons: usize = self.addons.values().map(Names::len).sum();
        let database = self.database.as_ref().map_or(0, Names::len);
        self.secrets.len() + database + addons + self.values.len() + self.variables.len()
    }

    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Takes what a build says of one service. What makes no sense is passed over.
    pub fn take(&mut self, service: &str, said: &Value) {
        let mut room = MAX_NAMES.saturating_sub(self.len());
        let mut add = |names: &mut Names, from: &Value, right: fn(&str) -> bool, own: bool| {
            for (name, value) in from.as_object().into_iter().flatten() {
                let Some(value) = value.as_str().filter(|value| right(value)) else { continue };
                if room > 0 && is_name(name) && !(own && is_ours(name)) && !names.contains_key(name) {
                    names.insert(name.clone(), value.to_owned());
                    room -= 1;
                }
            }
        };
        add(&mut self.secrets, &said["secrets"], |text| form(text).is_some(), true);
        add(&mut self.values, &said["values"], is_plain_value, true);
        if said["database"].is_object() {
            let right = |part: &str| is_part(part) || schema_of(part).is_some();
            add(self.database.get_or_insert_default(), &said["database"], right, true);
        }
        for slug in ADDONS.into_iter().filter(|slug| said["addons"][slug].is_object()) {
            add(self.addons.entry(slug.to_owned()).or_default(), &said["addons"][slug], is_part, false);
        }
        self.disks.extend(disk_of(service, &said["disk"]));
        let left = MAX_NAMES.saturating_sub(self.address.len());
        self.address.extend(own_address(said).into_keys().take(left));
        for asked in said["variables"].as_array().into_iter().flatten() {
            let Some(key) = asked["name"].as_str().filter(|name| is_name(name)) else { continue };
            if room == 0 || self.variables.iter().any(|known| known.key == key) {
                continue;
            }
            let example = asked["example"].as_str().filter(|text| !text.chars().any(char::is_control));
            let example = example.unwrap_or_default().chars().take(MAX_EXAMPLE_CHARS).collect();
            self.variables.push(NeededVariable { key: key.to_owned(), example });
            room -= 1;
        }
    }

    /// Whether somebody has said where its database is: a person, or an add-on.
    fn has_address(&self, has: &Has) -> bool {
        let theirs = |name: &str| has.get(name) == Some(&false);
        theirs("DATABASE_URL") || self.database.iter().flatten().any(|(name, part)| is_address(part) && theirs(name))
    }
}

/// What the deployment will make once it begins, for whoever has to say yes to it.
pub async fn will_make(
    conn: &mut PgConnection,
    state: &AppState,
    env: &EnvRow,
    d: &DeploymentRow,
    wants: &Wants,
) -> AppResult<Vec<String>> {
    let has = repo::variables::keys(&mut *conn, env.id).await?;
    let mut all = Vec::new();
    if wants.database.is_some()
        && state.config.databases.enabled()
        && !wants.has_address(&has)
        && repo::migrations::environment_database(&mut *conn, env.id).await?.is_none()
    {
        all.push("a PostgreSQL database".to_owned());
    }
    for file in files(&mut *conn, state, env, d.id, wants, &has).await? {
        if let (Some(service), Some(path)) = (&file.new, &file.of.path) {
            all.push(format!("a disk for {} at {path}", service.name));
        }
        all.extend(file.missing.into_iter().cloned());
    }
    all.extend(wants.secrets.keys().filter(|name| !has.contains_key(*name)).cloned());
    let told = wants.values.iter().filter(|(name, _)| !has.contains_key(*name));
    all.extend(told.map(|(name, value)| format!("{name}={value}")));
    all.extend(addons::for_code(conn, state, env.id, wants).await?.told());
    Ok(all)
}

/// Makes what can be made without a question, and writes down what came of it.
pub async fn settle(
    conn: &mut PgConnection,
    state: &AppState,
    effects: &mut Effects,
    env: &EnvRow,
    d: &DeploymentRow,
    wants: &Wants,
) -> AppResult<()> {
    let services = repo::compute::deployment_services(&mut *conn, &[d.id]).await?;
    let made_with: Vec<&str> = services.iter().filter_map(|s| s.framework.as_deref()).collect();
    let reason = match made_with.as_slice() {
        [] => format!("Deployment #{} needs it.", d.number),
        all => format!("Deployment #{} needs it ({}).", d.number, all.join(", ")),
    };
    let audit = AuditCtx { actor: d.created_by(), ip: None, reason: Some(reason.into()) };
    addons::hold_inside(&mut *conn, env.id).await?;
    let has = repo::variables::keys(&mut *conn, env.id).await?;
    let mut needs = DeploymentNeeds::default();
    let mut asked = wants.variables.clone();
    let ask = |name: &String| NeededVariable { key: name.clone(), example: String::new() };

    // The database goes first: whoever gives it another password locks it before the variables too.
    if let Some(names) = &wants.database {
        let there = repo::migrations::environment_database(&mut *conn, env.id).await?.map(|(id, ..)| id);
        if let Some(id) = there {
            effects.merge(databases::let_the_app_own(conn, state, id).await?);
        }
        if wants.has_address(&has) {
            needs.database = Some("there".to_owned());
            asked.extend(names.keys().map(ask));
        } else if let Some(id) = there {
            needs.database = Some("there".to_owned());
            let (new, told) = databases::add_names(conn, state, env.id, id, names).await?;
            effects.merge(told);
            needs.made = new;
        } else if state.config.databases.enabled() {
            let to = repo::environments::get_ref(&mut *conn, env.id).await?.ok_or_else(AppError::not_found)?;
            let (id, made) = databases::create_for_code(conn, state, &audit, &to).await?;
            effects.merge(made);
            needs.database = Some("made".to_owned());
            let (new, told) = databases::add_names(conn, state, env.id, id, names).await?;
            effects.merge(told);
            needs.made = new;
        } else {
            asked.push(ask(&"DATABASE_URL".to_owned()));
            asked.extend(names.keys().map(ask));
        }
    }
    for file in files(&mut *conn, state, env, d.id, wants, &has).await? {
        let of = file.of;
        let service = services.iter().find(|service| service.service_name == of.service_name);
        if let (Some(_), Some(service), Some(path)) = (&file.new, service, &of.path) {
            give_disk(&mut *conn, &audit, d, service, path).await?;
        }
        for name in file.missing {
            if variables::add(&mut *conn, state, &audit, env, name, &of.variables[name]).await? {
                needs.made.push(name.clone());
            }
        }
        if file.new.is_some() || !file.is_kept {
            needs.disks.push(NeededDisk { made: file.new.is_some(), ..of.clone() });
        }
    }
    for (name, form) in wants.secrets.iter().filter(|(name, _)| !has.contains_key(*name)) {
        if variables::make(conn, state, &audit, env, name, &new_key(form)?).await? {
            needs.made.push(name.clone());
        }
    }
    for (name, value) in wants.values.iter().filter(|(name, _)| !has.contains_key(*name)) {
        if variables::add(&mut *conn, state, &audit, env, name, value).await? {
            needs.made.push(name.clone());
        }
    }
    let there = addons::for_code(&mut *conn, state, env.id, wants).await?;
    for (slug, names) in &wants.addons {
        if there.kinds.contains(slug.as_str()) {
            // What it cannot give stays somebody's to say.
            asked.extend(names.keys().map(ask));
        } else if !names.iter().any(|(name, part)| is_address(part) && has.contains_key(name)) {
            needs.addons.push(NeededAddon { slug: slug.clone(), variables: names.clone() });
        }
    }
    needs.made.extend(addons::give_names(&mut *conn, state, &audit, there).await?);
    if !wants.address.is_empty() {
        // Each service gets its own one when it is started, or that of the environment.
        let runs = repo::compute::runtimes_of_environment(&mut *conn, env.id).await?;
        if runs.iter().any(|rt| rt.kind.routed() && rt.public) {
            needs.address = wants.address.iter().filter(|name| !has.contains_key(*name)).cloned().collect();
        } else {
            asked.extend(wants.address.iter().map(ask));
        }
    }
    let known = |key: &String| {
        let given = [&needs.made, &needs.address].into_iter().any(|names| names.contains(key));
        given || has.contains_key(key) || wants.secrets.contains_key(key)
    };
    let mut said = BTreeSet::new();
    needs.variables = asked.into_iter().filter(|asked| !known(&asked.key) && said.insert(asked.key.clone())).collect();
    repo::compute::set_needs(&mut *conn, d.id, &needs).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn names(of: &[(&str, &str)]) -> Names {
        of.iter().map(|(name, part)| ((*name).to_owned(), (*part).to_owned())).collect()
    }

    #[test]
    fn a_schema_has_a_plain_name_of_its_own() {
        for part in ["schema:cache", "schema:queue_2", "schema:cable"] {
            assert_eq!(schema_of(part), part.strip_prefix("schema:"), "{part}");
        }
        let long = format!("schema:{}", "a".repeat(41));
        let not =
            ["cache", "schema:", "schema:Cache", "schema:_x", "schema:2nd", "schema:a-b", "schema:a b", "schema:a;b"];
        for part in not.into_iter().chain(["schema:pg_toast", "schema:public", "schema:auth", "schema:realtime", &long])
        {
            assert_eq!(schema_of(part), None, "{part}");
        }
    }

    #[test]
    fn a_report_is_checked() {
        let mut wants = Wants::default();
        wants.take("web", &Value::Null);
        let nonsense = json!({ "secrets": [], "database": "yes", "addons": 1, "disk": "true", "variables": {} });
        wants.take("web", &nonsense);
        assert!(wants.is_empty(), "{wants:?}");
        let said = json!({
            "secrets": {
                "APP_KEY": "base64:32", "JWT_SECRET": "hex:32", "SHORT": "hex:8", "LONG": "hex:4096", "ODD": "rot13:32",
                "PORT": "hex:32", "OXARIUM_URL": "hex:32", "DATABASE_URL": "hex:32", "not a name": "hex:32", "N": 32,
            },
            "database": {
                "DB_HOST": "host", "DB_TYPE": "type:postgres", "DB_SHELL": "type:$(id)", "DB_X": "secret",
                "DATABASE_MIGRATION_URL": "direct_url",
            },
            "addons": { "redis": { "REDIS_URL": "url" }, "mysql": { "DATABASE_URL": "url" }, "oracle": { "O": "url" } },
            "disk": true,
            "variables": [
                { "name": "MAIL_HOST", "example": "smtp.example.com" }, { "name": "MAIL_HOST", "example": "again" },
                { "name": "TWO", "example": "a\nb" }, { "name": "OXARIUM_X" }, { "name": 5 }, "LOG",
                { "name": "LOG", "example": "x".repeat(300) },
            ],
        });
        wants.take("web", &said);
        assert_eq!(wants.secrets, names(&[("APP_KEY", "base64:32"), ("JWT_SECRET", "hex:32")]));
        assert_eq!(wants.database, Some(names(&[("DB_HOST", "host"), ("DB_TYPE", "type:postgres")])));
        assert_eq!(wants.addons["redis"], names(&[("REDIS_URL", "url")]));
        assert_eq!(wants.addons["mysql"], names(&[("DATABASE_URL", "url")]));
        assert_eq!(wants.addons.len(), 2);
        let of = |disk: &NeededDisk| (disk.service_name.clone(), disk.path.clone(), disk.variables.len());
        assert_eq!(wants.disks.iter().map(of).collect::<Vec<_>>(), [("web".to_owned(), None, 0)]);
        let said: Vec<(&str, usize)> =
            wants.variables.iter().map(|asked| (asked.key.as_str(), asked.example.chars().count())).collect();
        assert_eq!(said, [("MAIL_HOST", 16), ("TWO", 0), ("LOG", 200)]);
    }

    #[test]
    fn the_names_for_its_own_address() {
        let long = format!("url:/{}", "a".repeat(100));
        let said = json!({ "address": {
            "APP_URL": "url", "BACK_URL": "url:/back/", "SITE_DOMAIN": "host", "ALLOWED_HOSTS": "hostname",
            "PORT": "url", "OXARIUM_URL": "url", "DATABASE_URL": "url", "not a name": "url", "A": "password", "B": "url:",
            "C": "url:back", "D": "url:/$(id)", "E": "url:/a b", "F": long, "G": 1, "H": null,
        } });
        let expected =
            [("ALLOWED_HOSTS", "hostname"), ("APP_URL", "url"), ("BACK_URL", "url:/back/"), ("SITE_DOMAIN", "host")];
        assert_eq!(own_address(&said), names(&expected));
        for nothing in [json!({}), json!({ "address": null }), json!({ "address": ["APP_URL"] }), Value::Null] {
            assert!(own_address(&nothing).is_empty(), "{nothing}");
        }

        let many: serde_json::Map<String, Value> = (0..30).map(|n| (format!("URL_{n:02}"), json!("url"))).collect();
        let mut wants = Wants::default();
        wants.take("web", &json!({ "address": many }));
        assert_eq!((wants.address.len(), wants.len(), wants.is_empty()), (MAX_ADDRESS_NAMES, 0, false));
        // The names of several services stand together, and what an older build has left has none.
        wants.take("api", &said);
        assert!(wants.address.contains("APP_URL") && wants.address.contains("URL_00"));
        assert!(serde_json::from_value::<Wants>(json!({ "secrets": {} })).unwrap().is_empty());
    }

    #[test]
    fn a_file_with_data_asks_for_a_disk() {
        let set = json!({
            "SQLITE_FILE": "/data/app.db", "PORT": "1", "not a name": "x", "LONG": "x".repeat(201), "TWO": "a\nb",
            "N": 1, "DATABASE_URL": "file:/data/app.db",
        });
        let said = |path: &str| json!({ "path": path, "variables": set });
        let disk = disk_of("web", &said("/data/")).unwrap();
        assert_eq!((&*disk.service_name, disk.path.as_deref()), ("web", Some("/data")));
        let expected = [("DATABASE_URL", "file:/data/app.db"), ("SQLITE_FILE", "/data/app.db")];
        assert_eq!(disk.variables, names(&expected));
        // A folder that cannot be a disk is none, and then its variables are of no use.
        for path in ["/app", "data", "/data/../etc", "/proc/x", ""] {
            let disk = disk_of("web", &said(path)).unwrap();
            assert_eq!((disk.path, disk.variables.len()), (None, 0), "{path}");
        }
        assert_eq!(disk_of("Not a service", &said("/data")), None);
        assert_eq!(disk_of("web", &json!(false)), None);
        let many: serde_json::Map<String, Value> = (0..20).map(|n| (format!("FILE_{n}"), json!("/data/x"))).collect();
        let many = disk_of("web", &json!({ "path": "/data", "variables": many })).unwrap();
        assert_eq!(many.variables.len(), MAX_DISK_NAMES);
        assert!(!disk.only_read && disk_of("web", &json!({ "path": "/data", "only_read": true })).unwrap().only_read);
    }

    #[test]
    fn what_a_variable_says_of_a_file() {
        for (value, is_there) in [
            ("/data", true),
            ("/data/app.db", true),
            ("file:/data/app.db", true),
            ("file:///data/app.db?mode=rwc", true),
            ("sqlite:////data/app.db", true),
            ("file:./data/app.db", false),
            ("../data/app.db", false),
            ("/srv/data/app.db", false),
            ("/database/app.db", false),
            ("app.db", false),
            ("", false),
        ] {
            assert_eq!(leads_into(value, "/data"), is_there, "{value}");
        }
        assert!(is_elsewhere("libsql://shop.example.com") && is_elsewhere("postgres://a@b/c"));
        for file in ["file:///data/app.db", "sqlite+aiosqlite:///app.db", "sqlite://app.db", "/data/app.db"] {
            assert!(!is_elsewhere(file), "{file}");
        }
    }

    #[test]
    fn several_services_and_too_many_names() {
        let mut wants = Wants::default();
        let api = json!({ "secrets": { "JWT_SECRET": "hex:32" }, "database": { "DB_HOST": "host" }, "disk": true });
        wants.take("api", &api);
        let web = json!({ "secrets": { "JWT_SECRET": "base64:16", "API_SALT": "hex:16" }, "database": {}, "disk": {} });
        wants.take("web", &web);
        let disks: Vec<&str> = wants.disks.iter().map(|disk| &*disk.service_name).collect();
        assert_eq!(disks, ["api", "web"]);
        assert_eq!(wants.secrets, names(&[("API_SALT", "hex:16"), ("JWT_SECRET", "hex:32")]));
        assert_eq!(wants.database, Some(names(&[("DB_HOST", "host")])));
        let many: serde_json::Map<String, Value> = (0..100).map(|n| (format!("KEY_{n}"), json!("hex:32"))).collect();
        wants.take("web", &json!({ "secrets": many, "variables": [{ "name": "ONE_MORE" }] }));
        assert_eq!((wants.len(), wants.variables.len()), (MAX_NAMES, 0));
    }

    #[test]
    fn keys_are_random_and_of_their_form() {
        let hex = new_key("hex:32").unwrap();
        assert!(hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()), "{hex}");
        assert_ne!(hex, new_key("hex:32").unwrap());
        let laravel = new_key("base64:32").unwrap();
        assert_eq!(BASE64.decode(laravel.strip_prefix("base64:").unwrap().as_bytes()).unwrap().len(), 32);
    }
}
