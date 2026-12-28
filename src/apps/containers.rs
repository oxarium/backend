//! The containers of an app with every value filled in, as its server is told to start them (apps.md
//! "Release"). They are made once, when a deployment begins, and kept sealed beside it: whatever comes
//! later, a restart of the server or a container that has to be made again, needs the file no more.

use std::collections::BTreeMap;
use std::sync::Arc;

use data_encoding::BASE64;
use oxa_compose::{Inside, Plan, Ready, Service};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

use super::restores;
use super::source::{self, Draft, Source};
use crate::compute::config::{Health, ServiceConfig, of_a_compose_file};
use crate::compute::spec;
use crate::crypto::{Aad, Keyring, Sealed};
use crate::effects::Effects;
use crate::error::{AppError, AppResult};
use crate::repo;
use crate::repo::app_restores::RestoreRow;
use crate::repo::apps::VolumeRow;
use crate::repo::compute::{DeploymentRow, DeploymentServiceRow, EnvRow, ServiceRow};
use crate::service::app_databases::{self, Outcome, Wish};
use crate::service::{AuditCtx, addon_variables, app_builds, variables};
use crate::state::AppState;

/// The first answer of a web page whose file has no check for it. Docker does not wait for one at all,
/// and some apps set up their whole database before they listen.
const FIRST_ANSWER_S: u32 = 600;

/// How long a deployment waits for the databases that Oxarium provides.
const DATABASES_WAIT: time::Duration = time::Duration::minutes(15);

/// Where a check's command stands in here: `health` itself has numbers that everybody may see.
const HEALTH_COMMAND: &str = "health_command";

/// What only the server of an app may know of its containers. No `Debug`: passwords are in it.
#[derive(Default, Serialize, Deserialize)]
pub struct Containers {
    /// The databases that Oxarium provides.
    pub databases: Vec<Login>,
    /// By the ids of the services: fields of their containers' specs, in the agent's words.
    pub services: BTreeMap<Uuid, Map<String, Value>>,
    /// Of an add-on: the variables that lead to these containers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gives: Vec<(String, String)>,
}

/// How an app signs in to a database that it is given.
#[derive(Serialize, Deserialize)]
pub struct Login {
    /// The service of the file that it stands for.
    pub service: String,
    pub user: String,
    pub password: String,
    pub database: String,
    pub extensions: Vec<String>,
}

impl Login {
    fn extensions(&self) -> Vec<&str> {
        self.extensions.iter().map(String::as_str).collect()
    }

    fn wish<'a>(&'a self, extensions: &'a [&'a str]) -> Wish<'a> {
        Wish { user: &self.user, database: &self.database, password: &self.password, extensions }
    }
}

impl Containers {
    fn seal(&self, keyring: &Keyring, deployment_id: Uuid) -> AppResult<Sealed> {
        let mut plain = serde_json::to_vec(self).map_err(AppError::internal)?;
        let sealed = keyring.seal(&plain, Aad::DeploymentContainers { deployment_id });
        plain.fill(0);
        sealed
    }

    pub fn open(keyring: &Keyring, deployment_id: Uuid, key_id: &str, sealed: &[u8]) -> AppResult<Self> {
        let mut plain = keyring.open(key_id, sealed, Aad::DeploymentContainers { deployment_id })?;
        // What serde says can have a value in it.
        let all = serde_json::from_slice(&plain).map_err(|_| AppError::internal("an app's containers cannot be read"));
        plain.fill(0);
        all
    }
}

/// The databases of a deployment, and since when it is on its way.
async fn logins(conn: &mut PgConnection, state: &AppState, id: Uuid) -> AppResult<(Vec<Login>, OffsetDateTime)> {
    match repo::apps::containers_of(conn, id).await? {
        Some((key_id, sealed, since)) => Ok((Containers::open(&state.keyring, id, &key_id, &sealed)?.databases, since)),
        None => Ok((Vec::new(), OffsetDateTime::now_utc())),
    }
}

/// Completes the spec of a container with what is its own.
pub fn complete(spec: &mut Value, own: &Map<String, Value>) {
    for (key, value) in own {
        if key == HEALTH_COMMAND {
            spec["health"]["command"] = value.clone();
        } else {
            spec[key.as_str()] = value.clone();
        }
    }
}

// ------------------------------------------------------------------ the beginning of a deployment

/// What became of the first step of a deployment.
pub enum Prepared {
    Done,
    /// The environment has got variables: the next step sees them.
    Again,
    /// In words for a person.
    Failed(String),
}

/// A deployment that begins, and what the controller knows about its environment.
pub struct Beginning<'a> {
    pub env: &'a EnvRow,
    pub deployment: &'a DeploymentRow,
    /// The addresses that its services have, by their ids.
    pub addresses: &'a [(Uuid, String)],
    /// The most memory that one container may count by itself. 0: there is no server now.
    pub alone_bytes: i64,
}

/// Fills in the file with the addresses and the variables of now. After it the services of the
/// deployment have their whole configuration, its containers are written down, and its disks exist.
pub async fn prepare(conn: &mut PgConnection, state: &AppState, b: &Beginning<'_>) -> AppResult<Prepared> {
    let (env, d) = (b.env, b.deployment);
    let Some(row) = repo::apps::source_of(&mut *conn, d.id).await? else {
        return Ok(Prepared::Failed("the compose file of this deployment is not there any more".to_owned()));
    };
    let source = Source::open(&state.keyring, &row)?;
    let sealed = repo::compute::sealed_variables(&mut *conn, env.id).await?;
    let kept: source::Values =
        spec::open_variables(state, env.id, sealed)?.into_iter().map(|(name, value)| (name, value.into())).collect();
    let audit = AuditCtx::new(d.created_by(), None);
    let mut added = false;
    // What an API token gave waited for somebody's yes, and that is there now.
    if of_its_own(d) {
        if let (Some(repository), Some(wish)) = (&source.repository, &source.wish) {
            app_builds::agreed(&mut *conn, state, d, &repository.file, wish).await?;
        }
        let mut for_builds = Vec::new();
        for (name, value) in source.pending.iter().filter(|(name, _)| !kept.contains_key(*name)) {
            if variables::add(conn, state, &audit, env, name, value).await? {
                added = true;
                for_builds.extend(source.for_builds.get(name).cloned());
            }
        }
        if !for_builds.is_empty() {
            repo::variables::show_to_builds(&mut *conn, env.id, &for_builds).await?;
        }
    }
    if added {
        return Ok(Prepared::Again);
    }
    let rows = repo::compute::services_of_project(&mut *conn, env.project_id).await?;
    let (mut draft, unread) = source.draft(row.slug.is_some());
    if let Some(first) = unread.first() {
        return Ok(Prepared::Failed(first.to_string()));
    }
    // Where the data of this environment are goes before where another one has them: a promotion takes
    // the file along, and not that.
    for serving in repo::apps::sources_of(&mut *conn, env.id).await?.iter().filter(|version| version.serves) {
        draft.placed.extend(Source::open(&state.keyring, &serving.source)?.placed());
    }
    let draft = Draft {
        addon: env.addon().map(|addon| addon.name),
        kept,
        databases: app_databases::available(state),
        names: source::names_of(&rows),
        addresses: addresses(&rows, b.addresses),
        ..draft
    };
    let plan = match draft.plan() {
        Ok(plan) => plan,
        Err(finding) => return Ok(Prepared::Failed(finding.to_string())),
    };
    if !plan.errors.is_empty() {
        return Ok(Prepared::Failed(why(&plan)));
    }
    if !(plan.make.is_empty() && plan.keep.is_empty()) {
        for (name, value) in &plan.keep {
            added |= variables::add(conn, state, &audit, env, name, value).await?;
        }
        for (name, secret) in &plan.make {
            added |= variables::add(conn, state, &audit, env, name, &source::made(*secret)?).await?;
        }
        // One that is there already stays as it is, and then the plan would not have asked for it.
        let why = "the variables that the app needs cannot be kept";
        return Ok(if added { Prepared::Again } else { Prepared::Failed(why.to_owned()) });
    }
    match plan.ready() {
        Ok(ready) => write(conn, state, b, &ready).await,
        Err(plan) => Ok(Prepared::Failed(why(&plan))),
    }
}

/// Whether its source was made for it, and not taken from an earlier one: a restart, a rollback, a promotion.
pub fn of_its_own(d: &DeploymentRow) -> bool {
    d.source_type != "deployment"
}

/// What stands in the way of a plan, in one sentence.
fn why(plan: &Plan) -> String {
    match plan.errors.split_first() {
        Some((first, [])) => first.to_string(),
        Some((first, more)) => format!("{first} ({} more)", more.len()),
        None => "a service of the app has no address".to_owned(),
    }
}

/// The addresses by the names of the services in the file.
fn addresses(rows: &[ServiceRow], addresses: &[(Uuid, String)]) -> BTreeMap<String, String> {
    let of = |(id, address): &(Uuid, String)| {
        let row = rows.iter().find(|row| row.id == *id)?;
        Some((ServiceConfig::from_stored(&row.config).compose?.name, address.clone()))
    };
    addresses.iter().filter_map(of).collect()
}

async fn write(conn: &mut PgConnection, state: &AppState, b: &Beginning<'_>, ready: &Ready) -> AppResult<Prepared> {
    let (env, d) = (b.env, b.deployment);
    let released = repo::compute::deployment_services(&mut *conn, &[d.id]).await?;
    if let Some(sentence) = other_services(d, ready, &released) {
        return Ok(Prepared::Failed(sentence));
    }
    let disks: Vec<(&str, &str)> = ready.volumes.iter().map(|volume| (&*volume.key, &*volume.name)).collect();
    let rows = match restores::disks_for(conn, env.project_id, env.id, d.id, &disks).await? {
        Ok(rows) => rows,
        Err(why) => return Ok(Prepared::Failed(why)),
    };
    let mut names: Vec<String> = ready.provided().flat_map(|(_, access)| access.names.iter().cloned()).collect();
    names.sort_unstable();
    names.dedup();

    let mut all = Containers::default();
    for (service, access) in ready.provided() {
        all.databases.push(Login {
            service: service.to_owned(),
            user: access.user.to_string(),
            password: access.password.to_string(),
            database: access.database.to_string(),
            extensions: access.extensions.iter().map(|&name| name.to_owned()).collect(),
        });
    }
    for (service, inside) in ready.containers() {
        // A restart of one service is not about the others.
        let Some(row) = released.iter().find(|row| row.service_name == service.name) else { continue };
        let config = config_of(service, inside, &names, b.alone_bytes).to_stored();
        let kind = source::kind_of(service.role);
        repo::compute::set_deployment_service(&mut *conn, d.id, row.service_id, kind, &config).await?;
        all.services.insert(row.service_id, container(inside, ready, &rows)?);
    }
    if env.parent_id.is_some() {
        all.gives = ready.gives().map(|(name, value)| (name.to_owned(), value.to_string())).collect();
    }
    let sealed = all.seal(&state.keyring, d.id)?;
    repo::apps::put_containers(&mut *conn, d.id, &sealed).await?;
    Ok(Prepared::Done)
}

/// The containers of this deployment serve from now on. Those of an add-on give their variables to the environment that
/// it was added to: not before, because the ones from before go on when a deployment fails. The caller holds the
/// environment, and no server yet.
pub async fn give(conn: &mut PgConnection, state: &AppState, env: &EnvRow, deployment_id: Uuid) -> AppResult<()> {
    if env.parent_id.is_none() {
        return Ok(());
    }
    let Some((key_id, sealed, _)) = repo::apps::containers_of(&mut *conn, deployment_id).await? else { return Ok(()) };
    let containers = Containers::open(&state.keyring, deployment_id, &key_id, &sealed)?;
    addon_variables::write(conn, state, env, &containers.gives).await
}

/// A value can decide which services start (`COMPOSE_PROFILES`), and it may have changed since the
/// deployment was made.
fn other_services(d: &DeploymentRow, ready: &Ready, released: &[DeploymentServiceRow]) -> Option<String> {
    let planned = |name: &str| ready.services.iter().any(|service| service.name == name);
    let of_the_file = released.iter().filter(|row| of_a_compose_file(&row.config));
    let gone = of_the_file.map(|row| &row.service_name).find(|name| !planned(name));
    let new = ready.services.iter().map(|service| &service.name);
    let new = new.filter(|_| of_its_own(d)).find(|name| !released.iter().any(|row| row.service_name == **name));
    gone.or(new).map(|name| {
        format!(
            "service `{name}`: the variables have changed which services of the compose file start. Update the app, so \
             that they are released with the others"
        )
    })
}

/// The whole configuration of a service. Everybody who sees the project may read it.
fn config_of(service: &Service, inside: &Inside, databases: &[String], alone_bytes: i64) -> ServiceConfig {
    let mut config = source::config_of(service);
    if let Some(compose) = config.compose.as_deref_mut() {
        compose.databases = databases.to_vec();
        compose.retries = inside.health.as_ref().map(|health| health.retries);
        // A server without room for so much would never start it.
        if alone_bytes > 0 {
            compose.memory_bytes = compose.memory_bytes.min(alone_bytes);
        }
    }
    config.health = match &inside.health {
        Some(health) => Some(Health {
            path: None,
            interval_s: Some(health.interval_s),
            timeout_s: Some(health.timeout_s),
            start_timeout_s: Some(health.start_timeout_s),
        }),
        None => service.port.map(|_| Health { start_timeout_s: Some(FIRST_ANSWER_S), ..Health::default() }),
    };
    config.stop_grace_s = inside.stop_grace_s;
    // Two versions at once would write to the same files.
    let writes = inside.mounts.iter().any(|mount| !mount.read_only);
    config.deploy_strategy = writes.then(|| "recreate".to_owned());
    config
}

/// What a container is started with, in the agent's words (fleet-protocol.md "Containers of a compose
/// file").
fn container(inside: &Inside, plan: &Plan, disks: &[VolumeRow]) -> AppResult<Map<String, Value>> {
    let words = |words: &[Arc<str>]| json!(words.iter().map(|word| &**word).collect::<Vec<_>>());
    let environment = inside.environment.iter().map(|(name, value)| (name.to_string(), json!(&**value)));
    let mut out = Map::new();
    let mut put = |key: &str, value: Value| out.insert(key.to_owned(), value);
    put("secret_env", Value::Object(environment.collect()));
    put("hostname", json!(inside.hostname));
    if let Some(command) = &inside.command {
        put("command", words(command));
    }
    if let Some(args) = &inside.args {
        put("args", words(args));
    }
    let texts = [("user", &inside.user), ("working_dir", &inside.working_dir), ("stop_signal", &inside.stop_signal)];
    for (key, text) in texts {
        if let Some(text) = text {
            put(key, json!(&**text));
        }
    }
    if !inside.groups.is_empty() {
        put("group_add", words(&inside.groups));
    }
    if let Some(bytes) = inside.shm_bytes {
        put("shm_bytes", json!(bytes));
    }
    if !inside.tmpfs.is_empty() {
        let of = |tmpfs: &oxa_compose::Tmpfs| match tmpfs.bytes {
            Some(bytes) => json!({ "path": tmpfs.path, "bytes": bytes }),
            None => json!({ "path": tmpfs.path }),
        };
        put("tmpfs", inside.tmpfs.iter().map(of).collect());
    }
    let file = |file: &oxa_compose::ServiceFile| {
        let content = BASE64.encode(file.content.as_bytes());
        json!({ "path": file.path, "content": content, "mode": format!("{:04o}", file.mode) })
    };
    if !inside.files.is_empty() {
        put("files", inside.files.iter().map(file).collect());
    }
    // An agent from before 0.9.0 has built nothing that has one.
    if !inside.folders.is_empty() {
        let of = |folder: &oxa_compose::ServiceFolder| json!({ "path": folder.path, "files": folder.files.iter().map(file).collect::<Vec<_>>() });
        put("folders", inside.folders.iter().map(of).collect());
    }
    if !inside.mounts.is_empty() {
        let mut volumes = Vec::with_capacity(inside.mounts.len());
        for mount in &inside.mounts {
            let key = plan.volumes.get(mount.volume).map(|volume| &volume.key);
            let disk = disks.iter().find(|disk| Some(&disk.key) == key);
            let disk = disk.ok_or_else(|| AppError::internal("an app's disk is not there"))?;
            let (read_only, copy) = (mount.read_only, mount.copy);
            volumes.push(json!({ "id": disk.id, "path": mount.path, "read_only": read_only, "copy": copy }));
        }
        put("volumes", Value::Array(volumes));
    }
    if let Some(health) = &inside.health {
        put(HEALTH_COMMAND, words(&health.command));
    }
    Ok(out)
}

// ------------------------------------------------------------------ its databases

/// How far the databases of a deployment are.
pub enum Databases {
    Ready,
    Pending,
    /// In words for a person.
    Failed(String),
}

/// Asks for the databases that Oxarium provides for a deployment, all of them at once. One that comes back from a
/// backup is there already, and takes its place only when no container from before runs any more ([`change_over`]).
pub async fn databases(
    conn: &mut PgConnection,
    state: &AppState,
    effects: &mut Effects,
    environment_id: Uuid,
    deployment_id: Uuid,
) -> AppResult<Databases> {
    let (logins, since) = logins(conn, state, deployment_id).await?;
    let restore = restores::with_databases(conn, deployment_id).await?;
    let changed_at = restore.as_ref().and_then(|of| of.databases_at);
    let coming = restore.as_ref().filter(|_| changed_at.is_none()).map_or(&[][..], |of| of.databases.as_slice());
    // Images may have been on their way for an hour in between.
    let late = OffsetDateTime::now_utc() - changed_at.unwrap_or(since) > DATABASES_WAIT;
    // The server has gone through all of a change when it says that nobody gets into those from before.
    let changed = match &restore {
        Some(of) if changed_at.is_some() => repo::app_databases::are_locked(&mut *conn, &of.old_databases()).await?,
        _ => true,
    };
    if late && !changed {
        let minutes = DATABASES_WAIT.whole_minutes();
        let why = format!("the app's database from before was not closed within {minutes} minutes");
        return Ok(Databases::Failed(why));
    }
    let mut all = if changed { Databases::Ready } else { Databases::Pending };
    for login in &logins {
        let service = &login.service;
        if login.password.is_empty() {
            // The image itself refuses that: everybody in the app could open it.
            return Ok(Databases::Failed(format!("service `{service}`: its password is empty")));
        }
        let extensions = login.extensions();
        let wish = login.wish(&extensions);
        if let Some(of) = coming.iter().find(|of| of.service == *service) {
            let why = match of.new {
                Some(_) => app_databases::refusal(conn, environment_id, service, &wish).await?,
                None => Some("the app had no database for it before".to_owned()),
            };
            if let Some(why) = why {
                return Ok(Databases::Failed(format!("{service}: {why}")));
            }
            continue;
        }
        match app_databases::ensure(conn, state, effects, environment_id, service, &wish).await? {
            Outcome::Ready => {}
            Outcome::Pending if late => {
                let minutes = DATABASES_WAIT.whole_minutes();
                let why = format!("service `{service}`: its database is not there after {minutes} minutes");
                return Ok(Databases::Failed(why));
            }
            Outcome::Pending => all = Databases::Pending,
            // It begins with the service's name.
            Outcome::Failed(why) => return Ok(Databases::Failed(why)),
            Outcome::Off => {
                let why = "databases have been turned off on this server since the app was installed";
                return Ok(Databases::Failed(format!("service `{service}`: {why}")));
            }
        }
    }
    Ok(all)
}

/// The databases that a deployment gets back take the places of those that the app has. No container of the app runs,
/// and the caller holds the environment. Err: nothing has changed, and why, in words for a person.
pub async fn change_over(
    conn: &mut PgConnection,
    state: &AppState,
    effects: &mut Effects,
    of: &RestoreRow,
) -> AppResult<Result<(), String>> {
    let (logins, _) = logins(conn, state, of.deployment_id).await?;
    let extensions: Vec<Vec<&str>> = logins.iter().map(Login::extensions).collect();
    let wishes: Vec<(&str, Wish<'_>)> =
        logins.iter().zip(&extensions).map(|(login, of)| (&*login.service, login.wish(of))).collect();
    repo::fleet::lock_nodes(&mut *conn, &[of.node_id]).await?;
    let changed = app_databases::change_over(conn, effects, of.environment_id, &of.databases, &wishes).await?;
    match changed {
        Ok(databases) => {
            repo::app_restores::changed_over(&mut *conn, of.id, &databases).await?;
            Ok(Ok(()))
        }
        Err(why) => Ok(Err(why)),
    }
}

/// Once after a release, when no container of the deployments before is left: what those were started
/// with is forgotten, and the databases that only they used are locked and kept. The caller knows that
/// no deployment is on its way: that one may want others again.
pub async fn settle(
    conn: &mut PgConnection,
    state: &AppState,
    effects: &mut Effects,
    environment_id: Uuid,
) -> AppResult<()> {
    let Some(serving) = repo::apps::settled(&mut *conn, environment_id).await? else { return Ok(()) };
    repo::apps::forget_containers(&mut *conn, environment_id).await?;
    let (logins, _) = logins(conn, state, serving).await?;
    let keep: Vec<&str> = logins.iter().map(|login| login.service.as_str()).collect();
    app_databases::release(conn, effects, environment_id, &keep).await
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = "
services:
  web:
    image: nginx:1
    ports: ['8080:80']
    command: [serve, --all]
    user: '1000:1000'
    group_add: [44]
    working_dir: /srv
    stop_signal: SIGINT
    stop_grace_period: 90s
    shm_size: 64m
    environment: { A: '1', EMPTY: '' }
    tmpfs: ['/run:size=1m', /tmp]
    volumes: ['files:/files:ro', 'cache:/cache']
    configs: [{ source: page, target: /etc/page, mode: 0400 }]
  worker:
    image: nginx:1
    volumes: ['files:/files:ro']
    healthcheck: { test: [CMD, check], interval: 10s, timeout: 5s, retries: 4, start_period: 2m }
configs:
  page: { content: hello }
volumes:
  files:
  cache:
";

    fn ready(file: &str) -> Box<Ready> {
        let draft = Draft {
            compose: file.to_owned(),
            addresses: [("web".to_owned(), "https://web.example".to_owned())].into(),
            ..Draft::default()
        };
        let plan = draft.plan().unwrap_or_else(|finding| panic!("{finding}"));
        Box::new(plan.ready().unwrap_or_else(|plan| panic!("{}", why(&plan))))
    }

    fn disk(n: u128, key: &str) -> VolumeRow {
        VolumeRow {
            id: Uuid::from_u128(n),
            environment_id: Uuid::nil(),
            key: key.to_owned(),
            name: key.to_owned(),
            node_id: None,
            bytes_used: None,
            lost_at: None,
        }
    }

    #[test]
    fn a_container_in_the_words_of_an_agent() {
        let ready = ready(FILE);
        let keys: Vec<&str> = ready.volumes.iter().map(|volume| volume.key.as_str()).collect();
        let disks: Vec<VolumeRow> = keys.iter().zip(1..).map(|(key, n)| disk(n, key)).collect();
        let id = |name: &str| disks.iter().find(|disk| disk.key == name).map(|disk| disk.id);
        let of = |name: &str| {
            let (service, inside) = ready.containers().find(|(service, _)| service.name == name).unwrap();
            let config = config_of(service, inside, &["db".to_owned()], 0);
            (config, Value::Object(container(inside, &ready, &disks).unwrap()))
        };

        let (config, web) = of("web");
        let expected = json!({
            "secret_env": { "A": "1", "EMPTY": "" },
            "hostname": "web",
            "args": ["serve", "--all"],
            "user": "1000:1000",
            "group_add": ["44"],
            "working_dir": "/srv",
            "stop_signal": "SIGINT",
            "shm_bytes": 64 << 20,
            "tmpfs": [{ "path": "/run", "bytes": 1 << 20 }, { "path": "/tmp" }],
            "volumes": [
                { "id": id("files"), "path": "/files", "read_only": true, "copy": true },
                { "id": id("cache"), "path": "/cache", "read_only": false, "copy": true },
            ],
            "files": [{ "path": "/etc/page", "content": "aGVsbG8=", "mode": "0400" }],
        });
        assert_eq!(web, expected);
        assert_eq!((config.stop_grace_s(), config.recreate()), (90, true));
        // Nobody says when it is well: its port has to answer, and that can take a while.
        assert_eq!(config.start_timeout_s(), FIRST_ANSWER_S);
        assert_eq!(config.compose.as_deref().map(|c| (c.retries, c.databases.len())), Some((None, 1)));

        // Whoever only reads a disk may run beside its next version.
        let (config, worker) = of("worker");
        assert_eq!(worker["health_command"], json!(["check"]));
        assert!(!config.recreate());
        assert_eq!(config.compose.as_deref().and_then(|c| c.retries), Some(4));
        assert_eq!(config.start_timeout_s(), 300);
    }

    #[test]
    fn a_container_counts_no_more_than_the_server_has() {
        let ready = ready("services: { web: { image: nginx, ports: ['80'], mem_reservation: 8g } }");
        let (service, inside) = ready.containers().next().unwrap();
        let counts = |alone| config_of(service, inside, &[], alone).compose.map(|c| c.memory_bytes);
        assert_eq!(counts(2 << 30), Some(2 << 30));
        // There is no server now.
        assert_eq!(counts(0), Some(8 << 30));
    }

    #[test]
    fn what_is_sealed_can_be_read_with_the_same_deployment_only() {
        let ring = Keyring::new(&crate::config::KeyMaterial { id: "k1".into(), key: [7; 32] }, &[]);
        let id = Uuid::from_u128(1);
        let login = Login {
            service: "db".to_owned(),
            user: "notes".to_owned(),
            password: "S3CRET".to_owned(),
            database: "notes".to_owned(),
            extensions: Vec::new(),
        };
        let all = Containers { databases: vec![login], services: [(id, Map::new())].into(), ..Containers::default() };
        let Sealed { key_id, blob } = all.seal(&ring, id).unwrap();
        assert!(!blob.windows(6).any(|part| part == b"S3CRET"));
        let opened = Containers::open(&ring, id, &key_id, &blob).unwrap();
        assert_eq!((opened.databases[0].password.as_str(), opened.services.len()), ("S3CRET", 1));
        assert!(Containers::open(&ring, Uuid::from_u128(2), &key_id, &blob).is_err());
    }
}
