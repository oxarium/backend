//! The desired-state spec of an app instance (fleet-protocol.md "App
//! instances") and its secrets.
//!
//! The stored spec carries no secret: `secret_env` (the environment's
//! variables as the deployment's release took them) and `image_pull` are
//! added when a node's desired state is serialized ([`inject`]). A container
//! of a compose file gets its own environment then, and everything else in
//! which its file may have a value ([`crate::apps::containers`]).

use std::collections::{BTreeMap, HashMap};

use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::apps::containers::{self, Containers};
use crate::compute::config::{Compose, ServiceConfig};
use crate::crypto::{Aad, Keyring};
use crate::domain::{EnvironmentKind, ServiceKind};
use crate::error::{AppError, AppResult};
use crate::state::AppState;

pub const DB_HOST: &str = crate::db::spec::HOST;
/// The image of static services serves `/` on this port's `$PORT`.
pub const STATIC_RUNTIME: &str = "static";
pub const CONTAINER_RUNTIME: &str = "container";
const HEALTH_FAILURE_THRESHOLD: u32 = 3;

/// Overlay addresses of the routers app instances talk to.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Routers {
    pub http: Vec<String>,
    pub db: Vec<String>,
    /// Self-hosted: the server's own address, where its HTTP router answers everybody. The public
    /// names an app calls from its server side lead there at once ([`SpecInput::own_names`]).
    pub edge: Option<String>,
}

impl Routers {
    /// What `fleet_state.app_routers` stores.
    pub fn stored(&self) -> Vec<String> {
        let mut out: Vec<String> = self.http.iter().map(|a| format!("http:{a}")).collect();
        out.extend(self.db.iter().map(|a| format!("db:{a}")));
        out.extend(self.edge.iter().map(|a| format!("edge:{a}")));
        out
    }

    /// One router per instance, spread by the instance id.
    fn pick(list: &[String], instance_id: Uuid) -> Option<&str> {
        if list.is_empty() {
            return None;
        }
        let index = (instance_id.as_u128() % list.len() as u128) as usize;
        list.get(index).map(String::as_str)
    }
}

pub struct SpecInput<'a> {
    pub instance_id: Uuid,
    pub image: &'a str,
    /// `container` or `static`.
    pub runtime: &'a str,
    pub service_id: Uuid,
    pub service_name: &'a str,
    pub kind: ServiceKind,
    pub environment_id: Uuid,
    /// The environment whose containers reach this one: its own, and for one of an add-on the one that it was added to.
    pub network: Uuid,
    /// Whether that environment has add-ons: a service of the project's own code finds them there by their names.
    pub joins: bool,
    pub environment_name: &'a str,
    pub environment_kind: EnvironmentKind,
    pub project_id: Uuid,
    pub deployment_id: Uuid,
    pub git_sha: Option<&'a str>,
    /// The environment's public URL (`OXARIUM_URL`), when it has one.
    pub url: Option<&'a str>,
    /// The service's own public URL (`OXARIUM_SERVICE_URL`).
    pub service_url: Option<&'a str>,
    pub config: &'a ServiceConfig,
    pub cpu_millis: i64,
    pub memory_bytes: i64,
    pub sleep_after_s: Option<i32>,
    pub sandbox: &'a str,
    /// Names of the environment's routed services (`<name>.internal`).
    pub internal_services: &'a [String],
    /// Public names that lead to this server (its project's API, its workspace's sign-in host, the
    /// environment's public services, the console). By DNS they lead to the server's public address,
    /// which on a server behind address translation is not its own: whether the provider sends such
    /// a packet back is the provider's choice.
    pub own_names: &'a [String],
    pub routers: &'a Routers,
}

/// What a name takes that stands for a part of the service's own address, `https://shop.example.com`.
fn own_address(url: &str, part: &str) -> Option<String> {
    let host = url.split_once("://")?.1;
    match part {
        "url" => Some(url.to_owned()),
        "host" => Some(host.to_owned()),
        "hostname" => Some(host.split(':').next().unwrap_or(host).to_owned()),
        part => Some(format!("{url}{}", part.strip_prefix("url:")?)),
    }
}

/// The spec as stored in `instances.spec` (no secrets).
pub fn build(i: &SpecInput<'_>) -> Value {
    let port = i.config.port();
    let is_static = i.runtime == STATIC_RUNTIME;
    let mut env = BTreeMap::new();
    env.insert("PORT", port.to_string());
    env.insert("OXARIUM_ENVIRONMENT", i.environment_name.to_owned());
    env.insert("OXARIUM_ENVIRONMENT_KIND", i.environment_kind.as_str().to_owned());
    env.insert("OXARIUM_PROJECT_ID", i.project_id.to_string());
    env.insert("OXARIUM_SERVICE", i.service_name.to_owned());
    env.insert("OXARIUM_DEPLOYMENT_ID", i.deployment_id.to_string());
    if let Some(sha) = i.git_sha {
        env.insert("OXARIUM_GIT_SHA", sha.to_owned());
    }
    if let Some(url) = i.url {
        env.insert("OXARIUM_URL", url.to_owned());
    }
    if let Some(url) = i.service_url {
        env.insert("OXARIUM_SERVICE_URL", url.to_owned());
    }
    // The same under the names that its code has for it. Files have read theirs while they were built.
    let own = i.service_url.or(i.url).filter(|_| !is_static);
    for (name, part) in i.config.address.iter().flatten() {
        if let Some(value) = own.and_then(|url| own_address(url, part)) {
            env.entry(name).or_insert(value);
        }
    }

    let routed = i.kind.routed();
    let health = i.config.health.clone().unwrap_or_default();
    // An image of somebody's own may have a web server in front of the app, which is there before it: once the port is
    // open, `/` is asked until the app answers. A compose file has its own word for that.
    let own = !is_static && !i.config.template && i.config.compose.is_none();
    let behind = own && health.path.is_none();
    let health = routed.then(|| {
        let mut health = json!({
            // `null`: a TCP accept on the port. Static services answer `/`.
            "http_path": if is_static || behind { Some("/".to_owned()) } else { health.path.clone() },
            "port": port,
            "interval_s": health.interval_s.unwrap_or(10),
            "timeout_s": health.timeout_s.unwrap_or(2),
            "failure_threshold": HEALTH_FAILURE_THRESHOLD,
            "start_timeout_s": health.start_timeout_s.unwrap_or(60),
        });
        if behind {
            health["until_ready"] = json!(true);
        }
        health
    });
    let ports = if routed { json!([{ "name": "http", "container_port": port, "protocol": "tcp" }]) } else { json!([]) };

    let mut hosts = Map::new();
    if let Some(router) = Routers::pick(&i.routers.http, i.instance_id) {
        for name in i.internal_services {
            hosts.insert(format!("{name}.internal"), json!(router));
        }
    }
    if let Some(router) = Routers::pick(&i.routers.db, i.instance_id) {
        hosts.insert(DB_HOST.to_owned(), json!(router));
    }
    if let Some(edge) = &i.routers.edge {
        hosts.extend(i.own_names.iter().map(|name| (name.clone(), json!(edge))));
    }
    let mut egress: Vec<&String> = i.routers.http.iter().chain(i.routers.db.iter()).collect();
    egress.sort();
    egress.dedup();
    let ingress: Vec<String> = i.routers.http.iter().map(|a| format!("{a}/32")).collect();

    let schedule = match (i.kind, i.config.schedule.as_deref()) {
        (ServiceKind::Cron, Some(cron)) => json!({ "cron": cron, "timeout_s": i.config.timeout_s.unwrap_or(900) }),
        _ => Value::Null,
    };
    // Only web and api sleep; workers never do and cron has no running container.
    let sleep_after_s = if routed { i.sleep_after_s } else { None };

    let mut spec = json!({
        "image": i.image,
        "sandbox": if is_static { "runc" } else { i.sandbox },
        "env": env,
        "resources": { "cpu_millis": i.cpu_millis, "memory_bytes": i.memory_bytes },
        "ports": ports,
        "health": health,
        "restart": if i.kind == ServiceKind::Cron { "never" } else { "always" },
        "stop_grace_s": i.config.stop_grace_s(),
        "sleep_after_s": sleep_after_s,
        "service": {
            "id": i.service_id,
            "environment_id": i.environment_id,
            "deployment_id": i.deployment_id,
            "kind": i.kind,
        },
        "isolation": { "group": i.network, "ingress_from": ingress, "egress_routers": egress },
        "hosts": hosts,
        "schedule": schedule,
    });
    if let Some(start) = i.config.start.as_deref() {
        // The start command of the service definition replaces the image's own.
        spec["command"] = json!(["/bin/sh", "-c", start]);
    }
    if is_static {
        // No user code runs: no variables (compute.md "Resource model").
        spec["secret_env"] = json!({});
    }
    if let Some(compose) = i.config.compose.as_deref() {
        as_its_file_says(&mut spec, i, compose);
    } else if i.joins && !is_static {
        spec["stack"] = json!({ "id": i.network, "joins": true });
    }
    spec
}

/// What is different for a container of a compose file: it sees the environment of its file and nothing
/// of ours, and the other containers of the app by their names.
fn as_its_file_says(spec: &mut Value, i: &SpecInput<'_>, compose: &Compose) {
    spec["env"] = json!({});
    if compose.on_failure {
        spec["restart"] = json!("on_failure");
    } else if compose.job {
        spec["restart"] = json!("never");
    }
    if let Some(retries) = compose.retries {
        let health = i.config.health.clone().unwrap_or_default();
        spec["health"] = json!({
            "interval_s": health.interval_s.unwrap_or(30),
            "timeout_s": health.timeout_s.unwrap_or(30),
            "failure_threshold": retries,
            "start_timeout_s": i.config.start_timeout_s(),
        });
    }
    if let Some(max) = compose.cpu_max_millis {
        spec["resources"]["cpu_max_millis"] = json!(max);
    }
    if let Some(max) = compose.memory_max_bytes {
        spec["resources"]["memory_max_bytes"] = json!(max);
    }
    spec["stack"] = json!({ "id": i.network, "names": compose.names });
    if let Some(router) = Routers::pick(&i.routers.db, i.instance_id) {
        for name in &compose.databases {
            spec["hosts"][name.as_str()] = json!(router);
        }
    }
}

/// Whether a spec is one of a container from a compose file. One of the project's own code that only [`joins`] the
/// network of such containers is otherwise as without it.
pub fn of_a_stack(spec: &Value) -> bool {
    spec.get("stack").is_some_and(Value::is_object) && !joins(spec)
}

/// Whether it finds the add-ons of its environment by their names, which it does on their server only.
pub fn joins(spec: &Value) -> bool {
    spec.pointer("/stack/joins").and_then(Value::as_bool).unwrap_or_default()
}

/// Gives a container of the project's own code its disks, `(id, folder)`. A new one takes over what the image has in
/// its folder.
pub fn mount(spec: &mut Value, disks: &[(Uuid, &str)]) {
    if disks.is_empty() {
        return;
    }
    let of = |(id, folder): &(Uuid, &str)| json!({ "id": id, "path": folder, "read_only": false, "copy": true });
    spec["volumes"] = disks.iter().map(of).collect();
}

/// Whether it has disks of its own ([`mount`]). What a container of a compose file has is not in its stored spec.
pub fn keeps(spec: &Value) -> bool {
    !of_a_stack(spec) && spec.get("volumes").and_then(Value::as_array).is_some_and(|disks| !disks.is_empty())
}

/// What an agent that does not know how to join gets: it would refuse the whole instance.
pub fn alone(spec: &mut Value) {
    if joins(spec)
        && let Some(spec) = spec.as_object_mut()
    {
        spec.remove("stack");
    }
}

/// What an agent gets that does not know `health.until_ready`: the open port is enough.
pub fn port_is_enough(spec: &mut Value) {
    let Some(health) = spec.get_mut("health").and_then(Value::as_object_mut) else { return };
    if health.remove("until_ready").is_some() {
        health.insert("http_path".to_owned(), Value::Null);
    }
}

/// The deployment an app instance's spec belongs to (`None`: not an app
/// instance, or a static one that gets no variables).
pub fn env_source(spec: &Value) -> Option<Uuid> {
    if spec.get("secret_env").is_some() {
        return None;
    }
    spec.pointer("/service/deployment_id").and_then(Value::as_str).and_then(|id| Uuid::try_parse(id).ok())
}

/// Seals the variables a release takes (a JSON object of key → value).
pub fn seal_env(
    keyring: &Keyring,
    deployment_id: Uuid,
    env: &BTreeMap<String, String>,
) -> AppResult<crate::crypto::Sealed> {
    let mut plain = serde_json::to_vec(env).map_err(AppError::internal)?;
    let sealed = keyring.seal(&plain, Aad::DeploymentEnv { deployment_id });
    plain.fill(0);
    sealed
}

/// Opens the variables that a release took.
pub fn open_env(keyring: &Keyring, (deployment_id, key_id, blob): &SealedRow) -> AppResult<BTreeMap<String, String>> {
    let mut plain = keyring.open(key_id, blob, Aad::DeploymentEnv { deployment_id: *deployment_id })?;
    // What serde says can have a value in it.
    let env = serde_json::from_slice(&plain).map_err(|_| AppError::internal("the variables of a release"));
    plain.fill(0);
    env
}

/// Opens every variable of an environment (for a release's snapshot).
pub fn open_variables(
    state: &AppState,
    environment_id: Uuid,
    sealed: Vec<(String, String, Vec<u8>)>,
) -> AppResult<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    for (key, key_id, blob) in sealed {
        let value = state.keyring.open(&key_id, &blob, Aad::Variable { environment_id, key: &key })?;
        // Variables are text; anything else cannot be a process environment value.
        let value = String::from_utf8(value).map_err(|_| AppError::internal("variable value is not UTF-8"))?;
        out.insert(key, value);
    }
    Ok(out)
}

/// Code that takes a database only with TLS gets the port that has it, wherever its variables lead to one of ours.
/// `ports`: the names that it has for the port alone. On that port a client that does not ask for TLS has none, as on
/// the usual one: the other services of the deployment go on as they are.
pub fn with_tls(variables: &mut BTreeMap<String, String>, ports: &[String]) {
    use crate::db::spec::{HOST, PORT, TLS_PORT};
    let (usual, with_tls) = (format!("{HOST}:{PORT}"), format!("{HOST}:{TLS_PORT}"));
    for (name, value) in variables {
        if value.contains(&usual) {
            *value = value.replace(&usual, &with_tls);
        } else if ports.contains(name) && *value == PORT.to_string() {
            *value = TLS_PORT.to_string();
        }
    }
}

/// What a deployment keeps sealed: its id, the key's, and the text.
pub type SealedRow = (Uuid, String, Vec<u8>);

/// Completes a container of a compose file with what its deployment has sealed.
fn complete(spec: &mut Value, containers: Option<&Containers>) {
    let service = spec.pointer("/service/id").and_then(Value::as_str).and_then(|id| Uuid::try_parse(id).ok());
    match service.and_then(|id| containers?.services.get(&id)) {
        Some(own) => containers::complete(spec, own),
        // Without its values and its disks it would begin anew, as another app: better not at all. The
        // agent refuses an instance without an image, says so, and leaves alone what runs.
        None => {
            tracing::error!(service = ?service, "a container from a compose file has lost what it is started with");
            spec["image"] = json!("");
        }
    }
}

/// Adds the variables of an environment. One that somebody has set goes before what the platform gives by itself: no
/// agent takes the same name twice.
fn give(spec: &mut Value, variables: &Value) {
    if let (Some(given), Some(set)) = (spec.get_mut("env").and_then(Value::as_object_mut), variables.as_object()) {
        given.retain(|name, _| !set.contains_key(name));
    }
    spec["secret_env"] = variables.clone();
}

/// The command before a release changes the tables, so wherever the variables have the login of the app it gets the one
/// that owns them, by the names that the project has for it (compute.md "Migrations and the release command"). Sessions
/// of its own come with it, which a lock needs, and more time for a statement.
pub fn as_migration(spec: &mut Value) {
    let Some(env) = spec.get_mut("secret_env").and_then(Value::as_object_mut) else { return };
    let owner = env.get("DATABASE_MIGRATION_URL").and_then(Value::as_str).and_then(|url| {
        let (login, _) = url.strip_prefix("postgres://migration.")?.split_once('@')?;
        login.split_once(':').map(|(db_ref, password)| (db_ref.to_owned(), password.to_owned()))
    });
    let Some((db_ref, password)) = owner else { return };
    let (app, migration) = (format!("app.{db_ref}"), format!("migration.{db_ref}"));
    let its = env.values().filter_map(Value::as_str).find_map(|value| {
        let (_, after) = value.split_once(&format!("{app}:"))?;
        after.split_once('@').map(|(password, _)| password.to_owned())
    });
    // A name without its password is no login.
    let Some(its) = its.filter(|password| !password.is_empty()) else { return };
    for value in env.values_mut() {
        if let Some(text) = value.as_str().filter(|text| text.contains(&app) || text.contains(&its)) {
            *value = json!(text.replace(&app, &migration).replace(&its, &password));
        }
    }
}

/// Adds `secret_env` and `image_pull` to app instance specs. `envs`: the
/// sealed snapshots of the deployments the instances belong to;
/// `containers`: the same of those from compose files; `credentials`: the
/// registry credentials of their projects.
pub async fn inject(
    state: &AppState,
    specs: &mut [(&mut Value, Uuid)],
    envs: &[SealedRow],
    containers: &[SealedRow],
    credentials: &[crate::repo::registry::SealedCredential],
) -> AppResult<()> {
    use crate::compute::registry::{self, Credential};
    let mut pulls: HashMap<(Uuid, String), Option<Value>> = HashMap::new();
    let mut opened: HashMap<Uuid, Value> = HashMap::new();
    let mut stacks: HashMap<Uuid, Containers> = HashMap::new();
    for (id, key_id, blob) in containers {
        // One that cannot be read is no reason to keep its orders from the whole server.
        match Containers::open(&state.keyring, *id, key_id, blob) {
            Ok(all) => drop(stacks.insert(*id, all)),
            Err(err) => tracing::error!(deployment_id = %id, error = ?err, "an app's containers cannot be read"),
        }
    }
    for (spec, deployment_id) in specs.iter_mut() {
        let stack = of_a_stack(spec);
        if !stack && !opened.contains_key(deployment_id) {
            let value = match envs.iter().find(|(id, _, _)| id == deployment_id) {
                Some((_, key_id, blob)) => {
                    let plain =
                        state.keyring.open(key_id, blob, Aad::DeploymentEnv { deployment_id: *deployment_id })?;
                    serde_json::from_slice::<Value>(&plain).map_err(AppError::internal)?
                }
                None => json!({}),
            };
            opened.insert(*deployment_id, value);
        }
        if stack {
            complete(spec, stacks.get(deployment_id));
        } else if let Some(env) = opened.get(deployment_id) {
            give(spec, env);
        }
        let image = spec.get("image").and_then(Value::as_str).unwrap_or_default().to_owned();
        let key = (*deployment_id, image);
        if !pulls.contains_key(&key) {
            // Opened only for the registry the image is on.
            let host = registry::split_image(&key.1).map(|(host, _)| host);
            let mut own = Vec::new();
            for c in credentials.iter().filter(|c| c.deployment_id == key.0 && Some(c.host.as_str()) == host) {
                let aad = Aad::RegistryCredential { project_id: c.project_id, host: &c.host };
                let password = state.keyring.open(&c.key_id, &c.password_sealed, aad)?;
                own.push(Credential {
                    project_id: c.project_id,
                    host: c.host.clone(),
                    username: c.username.clone(),
                    password: String::from_utf8(password).map_err(AppError::internal)?,
                });
            }
            let pull = registry::pull_secret(state, &key.1, &own).await?;
            pulls.insert(key.clone(), pull);
        }
        if let Some(Some(pull)) = pulls.get(&key) {
            spec["image_pull"] = pull.clone();
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compute::config::Health;

    fn input<'a>(
        config: &'a ServiceConfig,
        routers: &'a Routers,
        names: &'a [String],
        kind: ServiceKind,
    ) -> SpecInput<'a> {
        SpecInput {
            instance_id: Uuid::from_u128(1),
            image: "registry.example.com/p4k9x2m7qa/api@sha256:aa",
            runtime: CONTAINER_RUNTIME,
            service_id: Uuid::from_u128(2),
            service_name: "api",
            kind,
            environment_id: Uuid::from_u128(3),
            network: Uuid::from_u128(3),
            joins: false,
            environment_name: "production",
            environment_kind: EnvironmentKind::Production,
            project_id: Uuid::from_u128(4),
            deployment_id: Uuid::from_u128(5),
            git_sha: Some("0123456789abcdef0123456789abcdef01234567"),
            url: Some("https://web-p4k9x2m7qa.apps.example.com"),
            service_url: Some("https://api-p4k9x2m7qa.apps.example.com"),
            config,
            cpu_millis: 250,
            memory_bytes: 256 << 20,
            sleep_after_s: Some(300),
            sandbox: "gvisor",
            internal_services: names,
            own_names: names,
            routers,
        }
    }

    #[test]
    fn the_command_before_a_release_has_the_login_of_the_owner() {
        let at = |login: &str| format!("postgres://{login}@db.oxarium.internal:5432/main");
        let (own, owners) = (at("app.k3x9p2m7q4r8tz:HisSecret"), at("migration.k3x9p2m7q4r8tz:TheOwners"));
        let jdbc = |login: &str| format!("jdbc:postgresql://db.oxarium.internal:5432/main?{login}");
        let env = json!({
            "DATABASE_URL": own, "DATABASE_MIGRATION_URL": owners,
            "DB_USERNAME": "app.k3x9p2m7q4r8tz", "DB_PASSWORD": "HisSecret", "DB_HOST": "db.oxarium.internal",
            "JDBC": jdbc("user=app.k3x9p2m7q4r8tz&password=HisSecret"),
            "ELSEWHERE": "postgres://app.another:Secret@db.example.com/main", "MODE": "app",
        });
        let mut spec = json!({ "image": "x", "secret_env": env });
        as_migration(&mut spec);
        let its = json!({
            "DATABASE_URL": owners, "DATABASE_MIGRATION_URL": owners,
            "DB_USERNAME": "migration.k3x9p2m7q4r8tz", "DB_PASSWORD": "TheOwners", "DB_HOST": "db.oxarium.internal",
            "JDBC": jdbc("user=migration.k3x9p2m7q4r8tz&password=TheOwners"),
            "ELSEWHERE": "postgres://app.another:Secret@db.example.com/main", "MODE": "app",
        });
        assert_eq!(spec, json!({ "image": "x", "secret_env": its }));

        // Nothing to do: no database, or an add-on under the name of its address, and a login without a password known.
        let mut others = env.clone();
        others["DATABASE_URL"] = json!("mysql://app:Other@shop-mysql:3306/app");
        for env in [json!({}), json!({ "DATABASE_URL": own }), others] {
            let mut spec = json!({ "secret_env": env });
            as_migration(&mut spec);
            assert_eq!(spec["secret_env"], env);
        }
    }

    #[test]
    fn a_service_knows_its_own_address() {
        let names = [
            ("APP_URL", "url"),
            ("BACK_URL", "url:/back"),
            ("SITE_DOMAIN", "host"),
            ("ALLOWED_HOSTS", "hostname"),
            ("PORT", "url"),
            ("ODD", "path"),
        ];
        let address = names.iter().map(|(name, part)| ((*name).to_owned(), (*part).to_owned())).collect();
        let config = ServiceConfig { address: Some(address), ..ServiceConfig::default() };
        let (routers, others) = (Routers::default(), Vec::new());
        let of = |more: SpecInput<'_>| build(&more)["env"].clone();
        let its = || SpecInput {
            service_url: Some("https://shop.example.com:8443"),
            ..input(&config, &routers, &others, ServiceKind::Web)
        };
        let env = of(its());
        let has =
            ["APP_URL", "BACK_URL", "SITE_DOMAIN", "ALLOWED_HOSTS", "PORT"].map(|name| env[name].as_str().unwrap());
        let url = "https://shop.example.com:8443";
        assert_eq!(
            has,
            [url, "https://shop.example.com:8443/back", "shop.example.com:8443", "shop.example.com", "8080"]
        );
        assert_eq!(env.get("ODD"), None);
        // One that nobody reaches from outside gets the environment's, and files get nothing.
        assert_eq!(of(SpecInput { service_url: None, ..its() })["APP_URL"], "https://web-p4k9x2m7qa.apps.example.com");
        for nowhere in
            [SpecInput { service_url: None, url: None, ..its() }, SpecInput { runtime: STATIC_RUNTIME, ..its() }]
        {
            assert_eq!(of(nowhere).get("APP_URL"), None);
        }

        // What somebody has set goes before it.
        let mut spec = build(&its());
        give(&mut spec, &json!({ "APP_URL": "https://www.example.com", "OTHER": "1" }));
        assert_eq!((spec["env"].get("APP_URL"), &spec["env"]["SITE_DOMAIN"]), (None, &json!("shop.example.com:8443")));
        assert_eq!(spec["secret_env"], json!({ "APP_URL": "https://www.example.com", "OTHER": "1" }));
    }

    #[test]
    fn a_service_has_its_disks_in_their_folders() {
        let config: ServiceConfig = serde_json::from_str("{}").unwrap();
        let (routers, names) = (Routers::default(), Vec::new());
        let mut spec = build(&SpecInput { joins: true, ..input(&config, &routers, &names, ServiceKind::Web) });
        mount(&mut spec, &[]);
        assert!(!keeps(&spec) && spec.get("volumes").is_none(), "{spec}");
        let disk = Uuid::from_u128(9);
        mount(&mut spec, &[(disk, "/data")]);
        assert_eq!(spec["volumes"], json!([{ "id": disk, "path": "/data", "read_only": false, "copy": true }]));
        assert!(keeps(&spec) && joins(&spec), "it still finds the add-ons");
    }

    #[test]
    fn a_container_of_a_compose_file_has_what_its_file_says() {
        let compose = Compose {
            names: vec!["db".to_owned(), "database".to_owned()],
            databases: vec!["pg".to_owned()],
            retries: Some(5),
            cpu_max_millis: Some(1500),
            memory_max_bytes: Some(1 << 30),
            ..Compose::default()
        };
        let checked = r#"{ "health": { "interval_s": 10, "timeout_s": 90, "start_timeout_s": 400 } }"#;
        let mut config: ServiceConfig = serde_json::from_str(checked).unwrap();
        config.compose = Some(Box::new(compose));
        let routers = Routers { http: vec!["10.90.0.3".into()], db: vec!["10.90.0.4".into()], edge: None };
        let names = vec!["web".to_owned()];
        let mut spec = build(&input(&config, &routers, &names, ServiceKind::Worker));
        assert!(of_a_stack(&spec));
        assert_eq!(spec["env"], json!({}), "nothing of ours");
        assert_eq!((&spec["restart"], &spec["sleep_after_s"]), (&json!("always"), &Value::Null));
        let mut health = json!({ "interval_s": 10, "timeout_s": 90, "failure_threshold": 5, "start_timeout_s": 400 });
        assert_eq!(spec["health"], health);
        let resources = json!({
            "cpu_millis": 250, "memory_bytes": 256 << 20, "cpu_max_millis": 1500, "memory_max_bytes": 1 << 30
        });
        assert_eq!(spec["resources"], resources);
        assert_eq!(spec["stack"], json!({ "id": spec["isolation"]["group"], "names": ["db", "database"] }));
        assert_eq!(spec["hosts"]["pg"], "10.90.0.4", "the database that it is given");
        // One of an add-on is reached where it was added, and its logs are its own.
        let added = SpecInput { network: Uuid::from_u128(9), ..input(&config, &routers, &names, ServiceKind::Worker) };
        let added = build(&added);
        assert_eq!(added["stack"], json!({ "id": Uuid::from_u128(9), "names": ["db", "database"] }));
        assert_eq!(added["isolation"]["group"], json!(Uuid::from_u128(9)));
        assert_eq!(added["service"]["environment_id"], spec["service"]["environment_id"]);

        // The rest is added when the state is sent.
        let own = json!({ "secret_env": { "A": "b" }, "health_command": ["pg_isready"], "hostname": "db" });
        let Value::Object(own) = own else { unreachable!() };
        let containers = Containers { services: [(Uuid::from_u128(2), own)].into(), ..Containers::default() };
        let image = spec["image"].clone();
        complete(&mut spec, Some(&containers));
        health["command"] = json!(["pg_isready"]);
        assert_eq!((&spec["health"], &spec["image"]), (&health, &image));
        assert_eq!((&spec["secret_env"], &spec["hostname"]), (&json!({ "A": "b" }), &json!("db")));
        assert_eq!(spec.get("health_command"), None);
        // Without it the container is not started with less: no agent takes one without an image.
        complete(&mut spec, Some(&Containers::default()));
        assert_eq!(spec["image"], "");

        // A job runs once, and a page without a check of its file has to answer at its port.
        config.compose = Some(Box::new(Compose { job: true, ..Compose::default() }));
        let job = build(&input(&config, &routers, &names, ServiceKind::Worker));
        assert_eq!((&job["restart"], &job["health"]), (&json!("never"), &Value::Null));
        for job in [true, false] {
            config.compose = Some(Box::new(Compose { job, on_failure: true, ..Compose::default() }));
            let spec = build(&input(&config, &routers, &names, ServiceKind::Worker));
            assert_eq!(spec["restart"], "on_failure");
        }
        config.compose = Some(Box::default());
        config.port = Some(3000);
        let page = build(&input(&config, &routers, &names, ServiceKind::Web));
        assert_eq!((&page["health"]["port"], &page["health"]["start_timeout_s"]), (&json!(3000), &json!(400)));
        assert_eq!(page["env"], json!({}));
    }

    #[test]
    fn a_service_that_finds_what_was_added_is_otherwise_as_without_it() {
        let (config, names) = (ServiceConfig::default(), vec!["web".to_owned()]);
        let routers = Routers { http: vec!["10.90.0.3".into()], db: vec!["10.90.0.4".into()], edge: None };
        let of = |joins: bool, runtime: &'static str| {
            build(&SpecInput { joins, runtime, ..input(&config, &routers, &names, ServiceKind::Web) })
        };
        let (mut with, without) = (of(true, CONTAINER_RUNTIME), of(false, CONTAINER_RUNTIME));
        assert_eq!(with["stack"], json!({ "id": Uuid::from_u128(3), "joins": true }));
        assert!(joins(&with) && !of_a_stack(&with) && !joins(&without));
        // An agent from before gets it without a word about that.
        alone(&mut with);
        assert_eq!(with, without);
        assert_eq!(of(true, STATIC_RUNTIME), of(false, STATIC_RUNTIME), "files look for nobody");

        // A container of a compose file has its own names there, and keeps them.
        let config = ServiceConfig { compose: Some(Box::default()), ..ServiceConfig::default() };
        let mut spec = build(&SpecInput { joins: true, ..input(&config, &routers, &names, ServiceKind::Worker) });
        alone(&mut spec);
        assert_eq!(spec["stack"], json!({ "id": Uuid::from_u128(3), "names": [] }));
        assert!(of_a_stack(&spec) && !joins(&spec));
    }

    #[test]
    fn api_spec_has_every_contract_field() {
        let config = ServiceConfig::default();
        let routers = Routers { http: vec!["10.90.0.3".into()], db: vec!["10.90.0.4".into()], edge: None };
        let names = vec!["api".to_owned(), "web".to_owned()];
        let spec = build(&input(&config, &routers, &names, ServiceKind::Api));
        assert_eq!(spec["sandbox"], "gvisor");
        assert_eq!(spec["env"]["PORT"], "8080");
        assert_eq!(spec["env"]["OXARIUM_SERVICE"], "api");
        assert_eq!(spec["env"]["OXARIUM_ENVIRONMENT_KIND"], "production");
        assert_eq!(spec["env"]["OXARIUM_URL"], "https://web-p4k9x2m7qa.apps.example.com");
        assert_eq!(spec["env"]["OXARIUM_SERVICE_URL"], "https://api-p4k9x2m7qa.apps.example.com");
        assert_eq!(spec["resources"], json!({ "cpu_millis": 250, "memory_bytes": 268_435_456 }));
        assert_eq!(spec["ports"], json!([{ "name": "http", "container_port": 8080, "protocol": "tcp" }]));
        assert_eq!((&spec["health"]["http_path"], &spec["health"]["until_ready"]), (&json!("/"), &json!(true)));
        assert_eq!(spec["health"]["start_timeout_s"], 60);
        assert_eq!(spec["restart"], "always");
        assert_eq!(spec["stop_grace_s"], 10);
        assert_eq!(spec["sleep_after_s"], 300);
        assert_eq!(spec["service"]["kind"], "api");
        assert_eq!(spec["isolation"]["ingress_from"], json!(["10.90.0.3/32"]));
        assert_eq!(spec["isolation"]["egress_routers"], json!(["10.90.0.3", "10.90.0.4"]));
        assert_eq!(
            spec["hosts"],
            json!({ "api.internal": "10.90.0.3", "web.internal": "10.90.0.3", "db.oxarium.internal": "10.90.0.4" })
        );
        assert_eq!(spec["schedule"], Value::Null);
        assert!(spec.get("secret_env").is_none());
        assert!(spec.get("image_pull").is_none());
        assert!(spec.get("command").is_none());
        assert_eq!(env_source(&spec), Some(Uuid::from_u128(5)));
    }

    #[test]
    fn a_database_with_tls_has_a_port_of_its_own() {
        let at = |port: u16| format!("postgres://app.k3x9p2m7q4r8tz:pw@db.oxarium.internal:{port}/main");
        let elsewhere = "postgres://me:pw@db.example.com:5432/shop".to_owned();
        let mut variables = BTreeMap::from([
            ("DATABASE_URL".to_owned(), at(5432)),
            ("CACHE_DATABASE_URL".to_owned(), at(5432) + "?schema_search_path=cache"),
            ("JDBC".to_owned(), "jdbc:postgresql://db.oxarium.internal:5432/main".to_owned()),
            ("OLD_DATABASE_URL".to_owned(), elsewhere.clone()),
            ("DB_HOST".to_owned(), "db.oxarium.internal".to_owned()),
            ("DB_PORT".to_owned(), "5432".to_owned()),
            ("OLD_PORT".to_owned(), "5432".to_owned()),
        ]);
        with_tls(&mut variables, &["DB_PORT".to_owned()]);
        assert_eq!((&variables["DATABASE_URL"], &variables["OLD_DATABASE_URL"]), (&at(5433), &elsewhere));
        assert_eq!(variables["CACHE_DATABASE_URL"], at(5433) + "?schema_search_path=cache");
        assert_eq!(variables["JDBC"], "jdbc:postgresql://db.oxarium.internal:5433/main");
        let rest = ["DB_HOST", "DB_PORT", "OLD_PORT"].map(|name| variables[name].as_str());
        assert_eq!(rest, ["db.oxarium.internal", "5433", "5432"]);
    }

    /// Somebody's own image may have a web server in front of the app. Our templates have none, and who has named a path
    /// has said what is asked.
    #[test]
    fn who_is_asked_whether_it_is_ready() {
        let routers = Routers::default();
        let asked = |config: &ServiceConfig, runtime| {
            let spec = build(&SpecInput { runtime, ..input(config, &routers, &[], ServiceKind::Web) });
            (spec["health"]["http_path"].clone(), spec["health"].get("until_ready").is_some())
        };
        let path = |path: &str| {
            let health = Health { path: Some(path.to_owned()), ..Health::default() };
            ServiceConfig { health: Some(health), ..ServiceConfig::default() }
        };
        let template = ServiceConfig { template: true, ..ServiceConfig::default() };
        assert_eq!(asked(&ServiceConfig::default(), CONTAINER_RUNTIME), (json!("/"), true));
        assert_eq!(asked(&template, CONTAINER_RUNTIME), (Value::Null, false));
        assert_eq!(asked(&path("/up"), CONTAINER_RUNTIME), (json!("/up"), false));
        assert_eq!(asked(&ServiceConfig::default(), STATIC_RUNTIME), (json!("/"), false));

        let mut spec = build(&input(&path("/up"), &routers, &[], ServiceKind::Web));
        port_is_enough(&mut spec);
        assert_eq!(spec["health"]["http_path"], "/up", "an older agent knows this one");
        let mut spec = build(&input(&template, &routers, &[], ServiceKind::Web));
        let same = spec.clone();
        port_is_enough(&mut spec);
        assert_eq!(spec, same);
        let mut spec = build(&input(&ServiceConfig::default(), &routers, &[], ServiceKind::Web));
        port_is_enough(&mut spec);
        assert_eq!(spec["health"], same["health"]);
    }

    /// Only a self-hosted server has an `edge`: its public names lead to its own address.
    #[test]
    fn the_servers_own_names_lead_to_itself() {
        let config = ServiceConfig::default();
        let names = vec!["p4k9x2m7qa.apps.example.com".to_owned(), "console.example.com".to_owned()];
        let routers = |edge| Routers { http: vec!["10.90.0.3".into()], db: Vec::new(), edge };
        let (cloud, own) = (routers(None), routers(Some("172.31.4.7".to_owned())));
        let hosts = |routers| {
            let input = input(&config, routers, &names, ServiceKind::Api);
            build(&SpecInput { internal_services: &[], ..input })["hosts"].clone()
        };
        assert_eq!(hosts(&cloud), json!({}));
        assert_eq!(
            hosts(&own),
            json!({ "p4k9x2m7qa.apps.example.com": "172.31.4.7", "console.example.com": "172.31.4.7" })
        );
        // A changed address reaches every environment (`fleet_state.app_routers`).
        assert_ne!(own.stored(), cloud.stored());
    }

    #[test]
    fn cron_worker_and_static() {
        let routers = Routers::default();
        let config = ServiceConfig {
            schedule: Some("0 18 * * *".into()),
            start: Some("node nightly.js".into()),
            ..ServiceConfig::default()
        };
        let cron = build(&input(&config, &routers, &[], ServiceKind::Cron));
        assert_eq!(cron["schedule"], json!({ "cron": "0 18 * * *", "timeout_s": 900 }));
        assert_eq!(cron["restart"], "never");
        assert_eq!(cron["sleep_after_s"], Value::Null);
        assert_eq!(cron["ports"], json!([]));
        assert_eq!(cron["health"], Value::Null);
        assert_eq!(cron["command"], json!(["/bin/sh", "-c", "node nightly.js"]));
        assert_eq!(cron["hosts"], json!({}));

        let worker = build(&input(&ServiceConfig::default(), &routers, &[], ServiceKind::Worker));
        assert_eq!(worker["sleep_after_s"], Value::Null);
        assert_eq!(worker["restart"], "always");

        let config = ServiceConfig::default();
        let mut i = input(&config, &routers, &[], ServiceKind::Web);
        i.runtime = STATIC_RUNTIME;
        let web = build(&i);
        assert_eq!(web["sandbox"], "runc");
        assert_eq!(web["health"]["http_path"], "/");
        assert_eq!(web["secret_env"], json!({}));
        assert_eq!(env_source(&web), None);
    }
}
