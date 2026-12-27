//! One service of the file, key by key: what is followed, what is noted and what is refused.

use std::collections::{HashMap, HashSet, hash_map};
use std::sync::Arc;

use crate::access::{Path, Reader};
use crate::file::{Section, Sections, Shared};
use crate::finding::{Code, Finding, Place};
use crate::interpolate::{self, How, Use};
use crate::units::{self, Mount, Port};
use crate::words;
use crate::yaml::{Entry, Id, Value};

/// What containerd gives every app, and Docker as well.
const CAPABILITIES: [&str; 13] = [
    "AUDIT_WRITE",
    "CHOWN",
    "DAC_OVERRIDE",
    "FOWNER",
    "FSETID",
    "KILL",
    "MKNOD",
    "NET_BIND_SERVICE",
    "SETFCAP",
    "SETGID",
    "SETPCAP",
    "SETUID",
    "SYS_CHROOT",
];
/// Open files of every app.
const NOFILE: i64 = 65_536;

/// Whether Docker Compose starts a service by itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Start {
    Yes,
    /// `scale: 0`. Whoever waits for it goes on without it.
    None,
    /// It has a profile that nobody asked for. Nothing more of it is read.
    Profile,
}

pub(crate) struct Service {
    pub name: Arc<str>,
    pub place: Place,
    pub start: Start,
    pub image: Option<(Arc<str>, Place)>,
    pub command: Option<Vec<Arc<str>>>,
    pub entrypoint: Option<Vec<Arc<str>>>,
    pub user: Option<Arc<str>>,
    pub groups: Vec<Arc<str>>,
    pub working_dir: Option<Arc<str>>,
    pub stop_signal: Option<Arc<str>>,
    /// In nanoseconds, as every time here.
    pub stop_grace_period: Option<i64>,
    pub shm_size: Option<i64>,
    pub tmpfs: Vec<Tmpfs>,
    pub hostname: Option<Arc<str>>,
    /// `container_name` and the aliases in its networks.
    pub names: Vec<Arc<str>>,
    pub networks: Vec<Arc<str>>,
    /// Names of other services that only this one's `links` give.
    pub links: Vec<(Arc<str>, Arc<str>)>,
    pub environment: Vec<Variable>,
    /// It takes its variables from a file as well.
    pub env_file: bool,
    pub mounts: Vec<ServiceMount>,
    /// Where something of the server was to stand, or a file that is not here.
    pub lost: Vec<String>,
    pub files: Vec<ServiceFile>,
    pub depends_on: Vec<Dependency>,
    pub health: Option<Health>,
    pub ports: Vec<(Port, Place)>,
    pub expose: Vec<(Port, Place)>,
    pub cpus: Option<f64>,
    pub memory: Option<i64>,
    /// `mem_reservation`, or what `deploy` reserves.
    pub reserved: Option<i64>,
    /// `no`, `always`, `unless-stopped`, `on-failure`, or `on-failure:3`.
    pub restart: Option<String>,
    /// The names that matter outside of `environment`.
    pub uses: Vec<Use>,
    pub notes: Vec<Finding>,
    pub errors: Vec<Finding>,
}

pub(crate) struct Tmpfs {
    pub path: String,
    pub bytes: Option<i64>,
}

pub(crate) struct Variable {
    pub name: Arc<str>,
    /// None: the name is handed through, and it has no value.
    pub value: Option<Arc<str>>,
    pub uses: Vec<Use>,
}

impl Variable {
    /// The names in it that have no value and no default.
    pub fn open(&self) -> impl Iterator<Item = &str> {
        let open = |one: &&Use| matches!(one.how, How::Missing | How::Required(_) | How::Handed);
        self.uses.iter().filter(open).map(|one| one.name.as_str())
    }

    /// The same, when that one name is all of the text.
    pub fn whole(&self) -> Option<&str> {
        let empty = self.value.as_deref().unwrap_or_default().is_empty();
        self.open().next().filter(|_| empty && self.uses.len() == 1)
    }
}

pub(crate) struct ServiceMount {
    /// The key of the volume, or a folder beside the file (`./data`). None: an anonymous one.
    pub volume: Option<String>,
    pub path: String,
    pub read_only: bool,
    /// An empty volume begins with what the image has at this path. `nocopy` turns it off.
    pub copy: bool,
    pub place: Place,
}

impl ServiceMount {
    pub fn folder(&self) -> Option<&str> {
        self.volume.as_deref().filter(|v| v.starts_with('.'))
    }
}

pub(crate) struct ServiceFile {
    pub path: String,
    pub content: Arc<str>,
    pub mode: Option<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Condition {
    Started,
    Healthy,
    Completed,
}

pub(crate) struct Dependency {
    pub service: Arc<str>,
    pub condition: Condition,
    pub required: bool,
    pub place: Place,
}

#[derive(Default)]
pub(crate) struct Health {
    /// `CMD …` or `CMD-SHELL …`. None: the image's own.
    pub test: Option<Vec<Arc<str>>>,
    /// `disable: true` or `NONE`.
    pub off: bool,
    pub interval: Option<i64>,
    pub timeout: Option<i64>,
    pub start_period: Option<i64>,
    pub start_interval: Option<i64>,
    pub retries: Option<i64>,
}

/// Keys that nothing here can follow, with what that means.
fn not_followed(key: &str) -> Option<&'static str> {
    Some(match key {
        "blkio_config" | "cpu_count" | "cpu_percent" | "cpu_period" | "cpu_quota" | "cpu_rt_period"
        | "cpu_rt_runtime" | "cpu_shares" | "cpuset" | "mem_swappiness" | "memswap_limit" | "oom_kill_disable"
        | "oom_score_adj" | "pids_limit" | "storage_opt" => "This limit has no effect. `mem_limit` and `cpus` have",
        "cap_drop" => "The container keeps the few rights that every app here has",
        "dns" | "dns_opt" | "dns_search" => "The server's own DNS answers",
        "domainname" | "mac_address" => "This has no effect here",
        "external_links" => "Containers outside of this file are not reached",
        "extra_hosts" => "These names lead nowhere. The other services are reached by their names",
        "init" => "There is no init process: the app's first process looks after its own children",
        "label_file" | "labels" => "Labels have no effect. The web address is chosen here, not by a proxy's labels",
        "post_start" | "pre_stop" => "Commands beside the app's own are not run",
        "read_only" => "The container can still write into its own files, which end with it",
        "stdin_open" | "tty" => "No terminal stands open for the app",
        "umask" => "The umask stays as the image has it",
        _ => return None,
    })
}

/// Keys that would open the server, or that Oxarium has nothing for.
fn not_allowed(key: &str) -> Option<(Code, &'static str)> {
    Some(match key {
        "build" => {
            (Code::BuildNotHere, "Nothing is built here. Put the image into a registry and name it with `image`")
        }
        "privileged" => (Code::Privileged, "No app gets every right on the server"),
        "use_api_socket" => (Code::DockerSocket, "No app gets Docker's socket: whoever has it has the server"),
        "cgroup_parent" | "device_cgroup_rules" | "sysctls" => {
            (Code::NotAllowed, "An app cannot change the server's kernel settings")
        }
        "credential_spec" | "models" | "provider" => (Code::NotAllowed, "Oxarium has nothing for this key"),
        "devices" => (Code::NotAllowed, "No app gets a device of the server"),
        "extends" => (Code::NotAllowed, "Write this service out: `extends` is not followed yet"),
        "gpus" => (Code::NotAllowed, "Oxarium has no GPUs for apps"),
        "pre_start" => (Code::NotAllowed, "Make this a service of its own that others wait for"),
        "volumes_from" => (Code::NotAllowed, "Name the volume in both services"),
        _ => return None,
    })
}

/// Keys that change nothing here, and nobody misses anything: tools of a developer's machine, and
/// what Docker Compose itself leaves alone. `exclude_from_hc` is Coolify's own.
const SILENT: [&str; 7] =
    ["annotations", "attach", "develop", "exclude_from_hc", "isolation", "pull_policy", "pull_refresh_after"];

/// Lists whose entries may stand there once only. In the others the last one of a kind counts.
const ONCE: [&str; 8] = [
    "depends_on",
    "device_cgroup_rules",
    "external_links",
    "extra_hosts",
    "group_add",
    "networks",
    "security_opt",
    "volumes_from",
];

/// A list in which the last one of a kind counts, at the place of the first, as in Compose.
struct Last<T> {
    all: Vec<T>,
    known: HashMap<String, usize>,
}

impl<T> Last<T> {
    fn new() -> Self {
        Self { all: Vec::new(), known: HashMap::new() }
    }

    fn put(&mut self, kind: impl Into<String>, one: T) {
        match self.known.entry(kind.into()) {
            hash_map::Entry::Occupied(at) => self.all[*at.get()] = one,
            hash_map::Entry::Vacant(free) => {
                free.insert(self.all.len());
                self.all.push(one);
            }
        }
    }
}

pub(crate) fn read<'t>(r: &mut Reader<'t, '_>, entry: &'t Entry, shared: &Sections<'t>) -> Result<Service, Finding> {
    r.service = Some(entry.key.clone());
    let mut s = Service::new(entry);
    let map = r.map(entry.value, &Path::TOP)?;
    if let Some(profiles) = map.iter().find(|e| &*e.key == "profiles") {
        let path = &Path::TOP.key("profiles");
        let known = r.texts(profiles.value, path)?;
        let asked = r.value_of("COMPOSE_PROFILES").unwrap_or_else(|| "".into());
        let mut asked = asked.split(',').map(str::trim);
        r.uses.clear();
        if !known.is_empty() && !asked.any(|a| a == "*" || known.iter().any(|(_, p)| **p == *a)) {
            let message = "It has a profile, so Docker Compose does not start it by itself either";
            r.note(Code::NotStarted, path, profiles.place, message);
            s.start = Start::Profile;
            s.notes = std::mem::take(&mut r.notes);
            r.service = None;
            return Ok(s);
        }
    }
    let mut deployed = Deploy::default();
    let mut linked = Vec::new();
    let mut scale = None;
    let mut restarts = entry.place;
    for entry in map {
        let (id, place) = (entry.value, entry.place);
        let path = &Path::TOP.key(&entry.key);
        if ONCE.contains(&&*entry.key) {
            r.once(id, path)?;
        }
        match &*entry.key {
            "image" => s.image = Some((r.text(id, path)?, place)),
            "command" => s.command = command(r, id, path)?,
            "entrypoint" => s.entrypoint = command(r, id, path)?,
            "user" => s.user = filled(r.text(id, path)?),
            "group_add" => s.groups = groups(r, id, path)?,
            "working_dir" => s.working_dir = filled(r.text(id, path)?),
            "stop_signal" => s.stop_signal = filled(r.text(id, path)?),
            "stop_grace_period" => s.stop_grace_period = r.duration(id, path)?,
            "shm_size" => s.shm_size = r.bytes(id, path)?,
            "tmpfs" => tmpfs(r, id, path, &mut s)?,
            "hostname" => s.hostname = filled(r.text(id, path)?),
            "container_name" => container_name(r, id, path, &mut s)?,
            "environment" => s.environment = environment(r, id, path)?,
            "env_file" => s.env_file = env_file(r, entry, path)?,
            "volumes" => volumes(r, id, path, &shared.volumes, &mut s)?,
            "configs" => files(r, id, path, &shared.configs, "/", &mut s)?,
            "secrets" => files(r, id, path, &shared.secrets, "/run/secrets/", &mut s)?,
            "depends_on" => depends_on(r, id, path, &mut s)?,
            "links" => linked = links(r, id, path, &mut s)?,
            "healthcheck" => s.health = Some(health(r, id, path)?),
            "ports" => ports(r, id, path, &mut s)?,
            "expose" => expose(r, id, path, &mut s)?,
            "networks" => networks(r, id, path, &shared.networks, &mut s)?,
            "cpus" => s.cpus = r.decimal(id, path)?.filter(|n| *n != 0.0),
            "mem_limit" => s.memory = r.bytes(id, path)?.filter(|n| *n != 0),
            "mem_reservation" => s.reserved = r.bytes(id, path)?.filter(|n| *n != 0),
            "restart" => {
                s.restart = Some(r.text(id, path)?.to_string());
                restarts = place;
            }
            "scale" => scale = r.integer(id, path)?.map(|n| (n, place)),
            "deploy" => deployed = deploy(r, id, path)?,
            "profiles" => {}
            "cap_add" => cap_add(r, id, path)?,
            "security_opt" => security_opt(r, id, path)?,
            "ulimits" => ulimits(r, id, path)?,
            "network_mode" | "pid" | "ipc" | "uts" | "userns_mode" | "cgroup" | "runtime" | "platform" => {
                alone(r, entry, path)?;
            }
            "logging" => logging(r, id, path)?,
            key if SILENT.contains(&key) || key.starts_with("x-") => {}
            key => {
                if let Some((code, message)) = not_allowed(key) {
                    if r.given(id) {
                        r.error(code, path, place, message);
                    }
                } else if let Some(message) = not_followed(key) {
                    if r.given(id) {
                        r.note(Code::NotFollowed, path, place, message);
                    }
                } else {
                    return Err(r.unknown(entry, path));
                }
            }
        }
    }
    if !linked.is_empty() {
        let mut known: HashSet<Arc<str>> = s.depends_on.iter().map(|d| d.service.clone()).collect();
        s.depends_on.extend(linked.into_iter().filter(|l| known.insert(l.service.clone())));
    }
    let disks: HashSet<&str> = s.mounts.iter().map(|m| &*m.path).collect();
    if let Some(entry) = map.iter().find(|e| &*e.key == "tmpfs" || &*e.key == "volumes")
        && s.tmpfs.iter().any(|t| disks.contains(&*t.path))
    {
        let message = "A volume and a `tmpfs` stand at the same path";
        return Err(r.refused(&Path::TOP.key(&entry.key), entry.place, message));
    }
    if let (Some((one, place)), Some((other, _))) = (scale, deployed.replicas)
        && one != other
    {
        let message = "`scale` and `deploy.replicas` say two different numbers";
        return Err(r.refused(&Path::TOP.key("scale"), place, message));
    }
    instances(r, scale.map(|n| ("scale", n)).or(deployed.replicas.map(|n| ("deploy.replicas", n))), &mut s)?;
    // Compose compares them as they are: a limit that only one of the two has is another one.
    let differs = |key: &str, other: &str, place: Place| {
        let message = format!("`{key}` and `deploy.resources.{other}` say two different things. Take one of them out");
        Err(r.refused(&Path::TOP.key(key), place, message))
    };
    if let Some(limits) = deployed.limits {
        if s.cpus.is_some_and(|n| n as f32 != deployed.cpus.unwrap_or_default() as f32) {
            return differs("cpus", "limits", limits);
        }
        if s.memory.is_some_and(|n| n != deployed.memory.unwrap_or_default()) {
            return differs("mem_limit", "limits", limits);
        }
        (s.cpus, s.memory) = (deployed.cpus, deployed.memory);
    }
    if let Some(reservations) = deployed.reservations {
        if s.reserved.is_some_and(|n| n != deployed.reserved.unwrap_or_default()) {
            return differs("mem_reservation", "reservations", reservations);
        }
        s.reserved = deployed.reserved;
    }
    let condition = deployed.condition.as_deref().unwrap_or_default();
    let attempts = deployed.attempts.map(|(n, _)| n);
    s.restart = restart(s.restart.as_deref().unwrap_or_default(), condition, attempts);
    if s.restart.as_deref().and_then(|r| r.strip_prefix("on-failure:")).is_some_and(|tries| tries != "0") {
        let in_restart = ("restart", restarts);
        let (key, place) = deployed.attempts.map_or(in_restart, |(_, p)| ("deploy.restart_policy.max_attempts", p));
        r.note(
            Code::NotFollowed,
            &Path::TOP.key(key),
            place,
            "It is started again until it ends well, without a limit",
        );
    }
    s.uses = std::mem::take(&mut r.uses);
    s.notes = std::mem::take(&mut r.notes);
    s.errors = std::mem::take(&mut r.errors);
    r.service = None;
    Ok(s)
}

impl Service {
    fn new(entry: &Entry) -> Self {
        Self {
            name: entry.key.clone(),
            place: entry.place,
            start: Start::Yes,
            image: None,
            command: None,
            entrypoint: None,
            user: None,
            groups: Vec::new(),
            working_dir: None,
            stop_signal: None,
            stop_grace_period: None,
            shm_size: None,
            tmpfs: Vec::new(),
            hostname: None,
            names: Vec::new(),
            networks: Vec::new(),
            links: Vec::new(),
            environment: Vec::new(),
            env_file: false,
            mounts: Vec::new(),
            lost: Vec::new(),
            files: Vec::new(),
            depends_on: Vec::new(),
            health: None,
            ports: Vec::new(),
            expose: Vec::new(),
            cpus: None,
            memory: None,
            reserved: None,
            restart: None,
            uses: Vec::new(),
            notes: Vec::new(),
            errors: Vec::new(),
        }
    }
}

/// An empty text is as good as no key.
fn filled(text: Arc<str>) -> Option<Arc<str>> {
    Some(text).filter(|t| !t.is_empty())
}

fn groups(r: &mut Reader<'_, '_>, id: Id, path: &Path<'_>) -> Result<Vec<Arc<str>>, Finding> {
    let list = r.list(id, path)?;
    list.iter().enumerate().map(|(n, item)| r.text_or_number(*item, &path.item(n))).collect()
}

/// One more name of the service inside the app.
fn container_name(r: &mut Reader<'_, '_>, id: Id, path: &Path<'_>, s: &mut Service) -> Result<(), Finding> {
    let name = r.text(id, path)?;
    if units::is_name(&name) {
        s.names.push(name);
    } else if !r.waits(id) {
        let message = "This name has letters, digits, `.`, `_` and `-` only, and two of them at least";
        return Err(r.refused(path, r.tree.place(id), message));
    }
    Ok(())
}

fn command(r: &mut Reader<'_, '_>, id: Id, path: &Path<'_>) -> Result<Option<Vec<Arc<str>>>, Finding> {
    match r.tree.value(id) {
        Value::Null => Ok(None),
        Value::Text(_) => {
            let text = r.text(id, path)?;
            let Some((words, dropped)) = words::split(&text) else {
                return Err(r.refused(path, r.tree.place(id), "A quote or a bracket in this command never closes"));
            };
            if dropped {
                let message = "There is no shell here: Docker Compose drops what stands behind `;`, `&`, `|`, `<` or \
                               `>`. Write `sh -c \"…\"` around it";
                r.note(Code::NotFollowed, path, r.tree.place(id), message);
            }
            Ok(Some(words.into_iter().map(Into::into).collect()))
        }
        _ => Ok(Some(r.texts(id, path)?.into_iter().map(|(_, text)| text).collect())),
    }
}

fn tmpfs(r: &mut Reader<'_, '_>, id: Id, path: &Path<'_>, s: &mut Service) -> Result<(), Finding> {
    for (_, text) in r.text_or_texts(id, path)? {
        let (at, options) = text.split_once(':').unwrap_or((&text, ""));
        let size = options.split(',').find_map(|o| o.strip_prefix("size="));
        s.tmpfs.push(Tmpfs { path: units::clean(at), bytes: size.and_then(units::bytes) });
    }
    Ok(())
}

/// A name without a value is handed through: it gets the value of that name, if there is one.
fn variable(r: &Reader<'_, '_>, name: &str) -> (Option<Arc<str>>, Vec<Use>) {
    if !interpolate::is_name(name) {
        // No variable can be called so, so there never is one.
        return (None, Vec::new());
    }
    let value = r.value_of(name);
    let how = if value.is_some() { How::Set } else { How::Handed };
    (value, vec![Use { name: name.to_owned(), how }])
}

fn environment(r: &mut Reader<'_, '_>, id: Id, path: &Path<'_>) -> Result<Vec<Variable>, Finding> {
    if let Value::Map(map) = r.tree.value(id) {
        let mut all = Vec::with_capacity(map.len());
        for entry in map {
            let (value, uses) = match r.tree.value(entry.value) {
                Value::Null => variable(r, &entry.key),
                Value::Text(_) => {
                    let (text, uses) = r.text_apart(entry.value, &path.key(&entry.key))?;
                    (Some(text), uses)
                }
                _ => (r.plain(entry.value, &path.key(&entry.key))?, Vec::new()),
            };
            all.push(Variable { name: entry.key.clone(), value, uses });
        }
        return Ok(all);
    }
    let mut all = Last::new();
    for (n, item) in r.list(id, path)?.iter().enumerate() {
        let (text, uses) = r.text_apart(*item, &path.item(n))?;
        let (name, value) = text.split_once('=').map_or((&*text, None), |(name, value)| (name, Some(value)));
        if name.is_empty() || name.ends_with(char::is_whitespace) {
            let message = "Write it as `NAME=value`, without a blank before the `=`";
            return Err(r.refused(&path.item(n), r.tree.place(*item), message));
        }
        let (value, uses) = match value {
            Some(value) => (Some(value.into()), uses),
            None => variable(r, name),
        };
        all.put(name, Variable { name: name.into(), value, uses });
    }
    Ok(all.all)
}

/// The file is not here. Its variables are the app's own values: nearly always it is the `.env` that
/// Compose fills the rest of the file from.
fn env_file(r: &mut Reader<'_, '_>, entry: &Entry, path: &Path<'_>) -> Result<bool, Finding> {
    let one = |r: &mut Reader<'_, '_>, id: Id, path: &Path<'_>| {
        if let Value::Map(map) = r.tree.value(id) {
            for entry in map {
                let path = path.key(&entry.key);
                match &*entry.key {
                    "path" | "format" => drop(r.text_apart(entry.value, &path)?),
                    "required" => drop(r.yes(entry.value, &path)?),
                    _ => return Err(r.unknown(entry, &path)),
                }
            }
        } else {
            r.text_apart(id, path)?;
        }
        let message = "This file is not here. The service gets every value of the app instead";
        r.note(Code::EnvFile, path, r.tree.place(id), message);
        Ok(())
    };
    if let Value::Text(_) = r.tree.value(entry.value) {
        one(r, entry.value, path)?;
        return Ok(true);
    }
    let list = r.list(entry.value, path)?;
    for (n, item) in list.iter().enumerate() {
        one(r, *item, &path.item(n))?;
    }
    Ok(!list.is_empty())
}

fn volumes<'t>(
    r: &mut Reader<'t, '_>,
    id: Id,
    path: &Path<'_>,
    known: &Section<'t>,
    s: &mut Service,
) -> Result<(), Finding> {
    let mut mounts = Last::new();
    for (n, item) in r.list(id, path)?.iter().enumerate() {
        let path = &path.item(n);
        let place = r.tree.place(*item);
        let mount = if let Value::Map(_) = r.tree.value(*item) {
            match long_mount(r, *item, path, s)? {
                Some(mount) => mount,
                None => continue,
            }
        } else {
            let text = r.text(*item, path)?;
            match units::mount(&text) {
                Some(mount) => mount,
                None if r.waits(*item) => continue,
                None => return Err(r.refused(path, place, "This has to be `volume:/path`, or `volume:/path:ro`")),
            }
        };
        let mut mount = mount;
        let mut source = mount.source.take().unwrap_or_default();
        let folder = source.starts_with('.');
        if folder {
            source = units::clean(&source);
            // The folder of the file itself has everything that belongs to it.
            let itself = source.split('/').all(|part| matches!(part, "." | ".."));
            if itself || !(mount.folder || keeps_data(&source, &mount)) {
                let message = "This is not here. Write the text of a file under `configs`, with `content`";
                r.error(Code::FileNotHere, path, place, message);
                s.lost.push(mount.target);
                continue;
            }
            if !source.starts_with("..") {
                source.insert_str(0, "./");
            }
            // Docker shows such a folder as it is, however empty.
            mount.nocopy = true;
            let message = "This folder is not here. The app gets a disk in its place, empty at first";
            r.note(Code::FolderToDisk, path, place, message);
        } else if units::is_path(&source) {
            of_the_server(r, &source, path, place);
            s.lost.push(mount.target);
            continue;
        }
        if !on_disk(&mount.target) {
            if !r.waits(*item) {
                r.error(Code::NotAllowed, path, place, "No volume can stand at this path of the container");
            }
            continue;
        }
        if let Some(volume) = known.get(&*source) {
            used(r, volume);
        } else if !folder && !source.is_empty() {
            let name = r.quoted(*item, &source);
            let message = format!("{name} is not listed under `volumes` at the end of the file");
            // Compose refuses it. Coolify's own files are written like this, and what is meant is clear.
            if units::is_name(&source) {
                r.note(Code::DiskAdded, path, place, format!("{message}. It is made all the same"));
            } else if r.waits(*item) {
                continue;
            } else {
                return Err(r.refused(path, place, message));
            }
        }
        let volume = Some(source).filter(|s| !s.is_empty());
        mounts.put(
            mount.target.clone(),
            ServiceMount { volume, path: mount.target, read_only: mount.read_only, copy: !mount.nocopy, place },
        );
    }
    s.mounts = mounts.all;
    Ok(())
}

/// What a service uses of the shared parts brings its names and what is to be said about it.
fn used(r: &mut Reader<'_, '_>, shared: &Shared) {
    r.uses.extend(shared.uses.iter().cloned());
    r.notes.extend(shared.notes.iter().cloned());
    r.errors.extend(shared.errors.iter().cloned());
}

/// Whether a relative path is a folder that an app keeps its data in. What has an ending, what is only
/// read and what fills a `….d` came with the project of the file, and that is not here.
fn keeps_data(source: &str, mount: &Mount) -> bool {
    let came_with_it = |path: &str| {
        let name = path.trim_end_matches('/').rsplit('/').next().unwrap_or_default();
        let ending = name.get(1..).and_then(|rest| rest.rsplit_once('.')).map_or("", |(_, ending)| ending);
        ending.starts_with(|c: char| c.is_ascii_alphabetic()) || name.ends_with("file")
    };
    !mount.read_only && !came_with_it(source) && !came_with_it(&mount.target)
}

/// Whether a volume can stand there: not over the whole container, and not where the kernel's files
/// and the agent's own are.
pub(crate) fn on_disk(path: &str) -> bool {
    let within = |folder: &str| path.strip_prefix(folder).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'));
    path.starts_with('/')
        && path != "/"
        && !["/proc", "/sys", "/dev", "/etc/hosts", "/etc/hostname", "/etc/resolv.conf"].into_iter().any(within)
}

/// A path of the server: never followed, and the clock's files are not missed.
fn of_the_server(r: &mut Reader<'_, '_>, source: &str, path: &Path<'_>, place: Place) {
    match units::clean(source).as_str() {
        "/etc/localtime" | "/etc/timezone" => {
            let message = "The server's time zone is not taken over. Set `TZ` if the app needs one";
            r.note(Code::NotFollowed, path, place, message);
        }
        source if source.ends_with("docker.sock") || source.ends_with("podman.sock") => {
            r.error(Code::DockerSocket, path, place, "No app gets Docker's socket: whoever has it has the server");
        }
        _ => {
            let message = "This is a path of the server. Use a volume, or `configs` with `content` for a small file";
            r.error(Code::HostPath, path, place, message);
        }
    }
}

/// The long form. None: it is no volume, and what is to be said is said.
fn long_mount(r: &mut Reader<'_, '_>, id: Id, path: &Path<'_>, s: &mut Service) -> Result<Option<Mount>, Finding> {
    let mut content = None;
    let mut mode = None;
    let mut mount = Mount::default();
    let mut kind: Arc<str> = "".into();
    let mut size = None;
    for entry in r.map(id, path)? {
        let path = &path.key(&entry.key);
        match &*entry.key {
            "type" => kind = r.text(entry.value, path)?,
            "source" => mount.source = Some(r.text(entry.value, path)?.to_string()),
            "target" => mount.target = units::clean(&r.text(entry.value, path)?),
            "read_only" => mount.read_only = r.yes(entry.value, path)? == Some(true),
            "volume" => {
                for entry in r.map(entry.value, path)? {
                    let path = &path.key(&entry.key);
                    match &*entry.key {
                        "nocopy" => mount.nocopy = r.yes(entry.value, path)? == Some(true),
                        "subpath" if r.given(entry.value) => {
                            let message = "A service gets a volume as a whole, not a folder of it";
                            r.error(Code::NotAllowed, path, entry.place, message);
                        }
                        "subpath" | "labels" => {}
                        key if key.starts_with("x-") => {}
                        _ => return Err(r.unknown(entry, path)),
                    }
                }
            }
            "tmpfs" => {
                for entry in r.map(entry.value, path)? {
                    let path = &path.key(&entry.key);
                    match &*entry.key {
                        "size" => size = r.bytes(entry.value, path)?,
                        "mode" => {}
                        key if key.starts_with("x-") => {}
                        _ => return Err(r.unknown(entry, path)),
                    }
                }
            }
            // Coolify's own: the text of the file. Nothing is filled in there.
            "content" => content = Some(r.as_it_stands(entry.value, path)?),
            "mode" => mode = file_mode(r, entry.value, path)?,
            "isDirectory" | "is_directory" => mount.folder = r.yes(entry.value, path)? == Some(true),
            "bind" | "consistency" | "image" => {}
            key if key.starts_with("x-") => {}
            _ => return Err(r.unknown(entry, path)),
        }
    }
    let place = r.tree.place(id);
    if let Some(content) = content.filter(|_| &*kind == "bind") {
        // Many of them are scripts.
        s.files.push(ServiceFile { path: mount.target, content, mode: mode.or(Some(0o555)) });
        return Ok(None);
    }
    match &*kind {
        "volume" => {
            // Here a name stays a name, whatever it begins with.
            if mount.source.as_deref().is_some_and(units::is_path) {
                return Err(r.refused(path, place, "A volume has a name, and this is a path"));
            }
            Ok(Some(mount))
        }
        "bind" => match mount.source.as_deref().unwrap_or_default() {
            source if source.starts_with('.') => Ok(Some(mount)),
            source => {
                of_the_server(r, source, path, place);
                s.lost.push(mount.target);
                Ok(None)
            }
        },
        "tmpfs" => {
            s.tmpfs.push(Tmpfs { path: mount.target, bytes: size });
            Ok(None)
        }
        "npipe" | "cluster" | "image" => {
            r.error(Code::NotAllowed, path, place, "Only volumes and `tmpfs` are mounted here");
            Ok(None)
        }
        _ => Err(r.refused(path, place, "`type` is `volume` or `tmpfs`")),
    }
}

fn files<'t>(
    r: &mut Reader<'t, '_>,
    id: Id,
    path: &Path<'_>,
    known: &Section<'t>,
    folder: &str,
    s: &mut Service,
) -> Result<(), Finding> {
    let mut files = Last::new();
    for (n, item) in r.list(id, path)?.iter().enumerate() {
        let path = &path.item(n);
        let place = r.tree.place(*item);
        let (mut source, mut target, mut mode) = (Arc::from(""), Arc::from(""), None);
        if let Value::Map(map) = r.tree.value(*item) {
            for entry in map {
                let path = &path.key(&entry.key);
                match &*entry.key {
                    "source" => source = r.text(entry.value, path)?,
                    "target" => target = r.text(entry.value, path)?,
                    "mode" => mode = file_mode(r, entry.value, path)?,
                    "uid" | "gid" => {
                        if !matches!(&*r.text(entry.value, path)?, "" | "0") {
                            let message = "The file belongs to root, and everybody in the container can read it";
                            r.note(Code::NotFollowed, path, entry.place, message);
                        }
                    }
                    key if key.starts_with("x-") => {}
                    _ => return Err(r.unknown(entry, path)),
                }
            }
        } else {
            source = r.text(*item, path)?;
        }
        let Some(shared) = known.get(&*source) else {
            let message = "There is nothing with this name at the end of the file";
            return Err(r.refused(path, place, message));
        };
        used(r, shared);
        let target = if target.is_empty() { source } else { target };
        let target = if target.starts_with('/') { target.to_string() } else { format!("{folder}{target}") };
        let path = units::clean(&target);
        let content = shared.content.clone().unwrap_or_else(|| "".into());
        files.put(path.clone(), ServiceFile { path, content, mode });
    }
    s.files.extend(files.all);
    Ok(())
}

fn file_mode(r: &mut Reader<'_, '_>, id: Id, path: &Path<'_>) -> Result<Option<u32>, Finding> {
    let mode = match r.tree.value(id) {
        Value::Int(number) => u32::try_from(*number).ok(),
        Value::Text(_) => units::mode(&r.text(id, path)?),
        _ => None,
    };
    match mode {
        None if !r.waits(id) => Err(r.refused(path, r.tree.place(id), "This has to be a mode, such as `0444`")),
        mode => Ok(mode),
    }
}

fn depends_on(r: &mut Reader<'_, '_>, id: Id, path: &Path<'_>, s: &mut Service) -> Result<(), Finding> {
    if let Value::Map(map) = r.tree.value(id) {
        for entry in map {
            let path = &path.key(&entry.key);
            let (mut condition, mut required) = (None, true);
            for entry in r.map(entry.value, path)? {
                let path = &path.key(&entry.key);
                match &*entry.key {
                    "condition" => {
                        condition = Some(match &*r.text(entry.value, path)? {
                            "service_started" => Condition::Started,
                            "service_healthy" => Condition::Healthy,
                            "service_completed_successfully" => Condition::Completed,
                            _ => {
                                let message = "This is `service_started`, `service_healthy` or \
                                               `service_completed_successfully`";
                                return Err(r.refused(path, entry.place, message));
                            }
                        });
                    }
                    "required" => required = r.yes(entry.value, path)? != Some(false),
                    "restart" => drop(r.yes(entry.value, path)?),
                    key if key.starts_with("x-") => {}
                    _ => return Err(r.unknown(entry, path)),
                }
            }
            let Some(condition) = condition else {
                return Err(r.refused(path, entry.place, "`condition` is missing here"));
            };
            s.depends_on.push(Dependency { service: entry.key.clone(), condition, required, place: entry.place });
        }
    } else {
        for (item, service) in r.texts(id, path)? {
            let place = r.tree.place(item);
            s.depends_on.push(Dependency { service, condition: Condition::Started, required: true, place });
        }
    }
    Ok(())
}

/// `links: [db, "db:postgres"]`: a name, and an order where `depends_on` says none.
fn links(r: &mut Reader<'_, '_>, id: Id, path: &Path<'_>, s: &mut Service) -> Result<Vec<Dependency>, Finding> {
    let mut order = Vec::new();
    for (item, text) in r.texts(id, path)? {
        let (service, alias) = text.split_once(':').unwrap_or((&text, ""));
        let service: Arc<str> = service.into();
        if !alias.is_empty() {
            s.links.push((service.clone(), alias.into()));
        }
        let place = r.tree.place(item);
        order.push(Dependency { service, condition: Condition::Started, required: true, place });
    }
    Ok(order)
}

fn health(r: &mut Reader<'_, '_>, id: Id, path: &Path<'_>) -> Result<Health, Finding> {
    let mut health = Health::default();
    for entry in r.map(id, path)? {
        let path = &path.key(&entry.key);
        match &*entry.key {
            "test" => {
                if let Value::Text(_) = r.tree.value(entry.value) {
                    health.test = Some(vec!["CMD-SHELL".into(), r.text(entry.value, path)?]);
                    continue;
                }
                let words: Vec<Arc<str>> = r.texts(entry.value, path)?.into_iter().map(|(_, text)| text).collect();
                match words.first().map(|w| &**w) {
                    None => {}
                    Some("NONE") => health.off = true,
                    Some("CMD" | "CMD-SHELL") => health.test = Some(words),
                    Some(_) => {
                        let message = "The list begins with `CMD`, `CMD-SHELL` or `NONE`";
                        return Err(r.refused(path, entry.place, message));
                    }
                }
            }
            "disable" => health.off |= r.yes(entry.value, path)? == Some(true),
            "interval" => health.interval = r.duration(entry.value, path)?,
            "timeout" => health.timeout = r.duration(entry.value, path)?,
            "start_period" => health.start_period = r.duration(entry.value, path)?,
            "start_interval" => health.start_interval = r.duration(entry.value, path)?,
            "retries" => health.retries = r.integer(entry.value, path)?,
            key if key.starts_with("x-") => {}
            _ => return Err(r.unknown(entry, path)),
        }
    }
    Ok(health)
}

fn ports(r: &mut Reader<'_, '_>, id: Id, path: &Path<'_>, s: &mut Service) -> Result<(), Finding> {
    for (n, item) in r.list(id, path)?.iter().enumerate() {
        let path = &path.item(n);
        let place = r.tree.place(*item);
        let port = match r.tree.value(*item) {
            Value::Map(_) => long_port(r, *item, path)?,
            Value::Int(number) => units::port(&number.to_string()),
            Value::Text(raw) => {
                let (text, uses) = r.text_apart(*item, path)?;
                // The port of the server is not opened, so nobody is asked for it.
                let inside = after_colon(raw);
                r.uses.extend(uses.into_iter().filter(|u| inside.contains(&*u.name)));
                units::port(&text)
            }
            _ => None,
        };
        match port {
            Some(port) => s.ports.push((port, place)),
            None if r.waits(*item) => {}
            None => return Err(r.refused(path, place, "This has to be a port, such as `\"8080:80\"`")),
        }
    }
    Ok(())
}

/// What stands behind the last colon that is not inside of a `${…}`.
fn after_colon(text: &str) -> &str {
    let (mut inside, mut from) = (0_u32, 0);
    for (at, sign) in text.char_indices() {
        match sign {
            '{' => inside += 1,
            '}' => inside = inside.saturating_sub(1),
            ':' if inside == 0 => from = at + 1,
            _ => {}
        }
    }
    &text[from..]
}

fn long_port(r: &mut Reader<'_, '_>, id: Id, path: &Path<'_>) -> Result<Option<Port>, Finding> {
    let mut target = None;
    let mut port = Port { ip: None, host: None, container: (0, 0), protocol: "tcp" };
    for entry in r.map(id, path)? {
        let path = &path.key(&entry.key);
        let number = |r: &Reader<'_, '_>| r.refused(path, entry.place, "This has to be a port, such as `8080`");
        match &*entry.key {
            "target" => {
                let found = r.integer(entry.value, path)?;
                target = found.map(|n| u16::try_from(n).map_err(|_| number(r))).transpose()?;
            }
            "published" => {
                let (text, _) = match r.tree.value(entry.value) {
                    Value::Int(number) => (Arc::from(number.to_string()), Vec::new()),
                    _ => r.text_apart(entry.value, path)?,
                };
                port.host = units::range(&text);
                if port.host.is_none() && !text.is_empty() {
                    return Err(number(r));
                }
            }
            "protocol" => {
                let text = r.text(entry.value, path)?;
                let Some(protocol) = units::protocol(&text) else {
                    return Err(r.refused(path, entry.place, "This is `tcp`, `udp` or `sctp`"));
                };
                port.protocol = protocol;
            }
            "host_ip" => port.ip = r.text_apart(entry.value, path)?.0.parse().ok(),
            "name" | "mode" | "app_protocol" => {}
            key if key.starts_with("x-") => {}
            _ => return Err(r.unknown(entry, path)),
        }
    }
    port.container = target.map_or((0, 0), |t| (t, t));
    Ok(target.map(|_| port))
}

fn expose(r: &mut Reader<'_, '_>, id: Id, path: &Path<'_>, s: &mut Service) -> Result<(), Finding> {
    let mut known = HashSet::new();
    for (n, item) in r.list(id, path)?.iter().enumerate() {
        let path = &path.item(n);
        let text = r.text_or_number(*item, path)?;
        let place = r.tree.place(*item);
        match units::port(&text) {
            Some(port) if !known.insert((port.container, port.protocol)) => {}
            Some(port) => s.expose.push((port, place)),
            None if r.waits(*item) => {}
            None => return Err(r.refused(path, place, "This has to be a port, such as `\"80\"`")),
        }
    }
    Ok(())
}

fn networks<'t>(
    r: &mut Reader<'t, '_>,
    id: Id,
    path: &Path<'_>,
    known: &Section<'t>,
    s: &mut Service,
) -> Result<(), Finding> {
    let one = |r: &mut Reader<'t, '_>, s: &mut Service, name: Arc<str>, path: &Path<'_>, place: Place| {
        match known.get(&*name) {
            Some(network) => used(r, network),
            None if &*name == "default" => {}
            None => {
                let message = "There is no network with this name under `networks` at the end of the file";
                return Err(r.refused(path, place, message));
            }
        }
        s.networks.push(name);
        Ok(())
    };
    let Value::Map(map) = r.tree.value(id) else {
        for (n, (item, name)) in r.texts(id, path)?.into_iter().enumerate() {
            one(r, s, name, &path.item(n), r.tree.place(item))?;
        }
        return Ok(());
    };
    for entry in map {
        let path = &path.key(&entry.key);
        one(r, s, entry.key.clone(), path, entry.place)?;
        if let Value::Null = r.tree.value(entry.value) {
            continue;
        }
        for entry in r.map(entry.value, path)? {
            let path = &path.key(&entry.key);
            match &*entry.key {
                "aliases" => s.names.extend(r.texts(entry.value, path)?.into_iter().filter_map(|(_, t)| filled(t))),
                "ipv4_address" | "ipv6_address" | "link_local_ips" | "mac_address" if r.given(entry.value) => {
                    let message = "The address is chosen here. Other services reach this one by its name";
                    r.note(Code::NotFollowed, path, entry.place, message);
                }
                "ipv4_address"
                | "ipv6_address"
                | "link_local_ips"
                | "mac_address"
                | "driver_opts"
                | "interface_name"
                | "priority"
                | "gw_priority"
                | "use_service_name_alias" => {}
                key if key.starts_with("x-") => {}
                _ => return Err(r.unknown(entry, path)),
            }
        }
    }
    Ok(())
}

#[derive(Default)]
struct Deploy {
    /// `resources.limits` stands there, whatever it says.
    limits: Option<Place>,
    cpus: Option<f64>,
    memory: Option<i64>,
    /// The same for `resources.reservations`.
    reservations: Option<Place>,
    reserved: Option<i64>,
    replicas: Option<(i64, Place)>,
    condition: Option<Arc<str>>,
    attempts: Option<(i64, Place)>,
}

fn deploy(r: &mut Reader<'_, '_>, id: Id, path: &Path<'_>) -> Result<Deploy, Finding> {
    let mut deploy = Deploy::default();
    if let Value::Null = r.tree.value(id) {
        return Ok(deploy);
    }
    for entry in r.map(id, path)? {
        let path = &path.key(&entry.key);
        match &*entry.key {
            "replicas" => deploy.replicas = r.integer(entry.value, path)?.map(|n| (n, entry.place)),
            "restart_policy" => {
                for entry in r.map(entry.value, path)? {
                    let path = &path.key(&entry.key);
                    match &*entry.key {
                        "condition" => deploy.condition = Some(r.text(entry.value, path)?),
                        "max_attempts" => deploy.attempts = r.integer(entry.value, path)?.map(|n| (n, entry.place)),
                        "delay" | "window" => {}
                        key if key.starts_with("x-") => {}
                        _ => return Err(r.unknown(entry, path)),
                    }
                }
            }
            "resources" => resources(r, entry.value, path, &mut deploy)?,
            // Docker Compose leaves these to Swarm.
            "mode" | "endpoint_mode" | "labels" | "placement" | "rollback_config" | "update_config" => {}
            key if key.starts_with("x-") => {}
            _ => return Err(r.unknown(entry, path)),
        }
    }
    Ok(deploy)
}

fn resources(r: &mut Reader<'_, '_>, id: Id, path: &Path<'_>, deploy: &mut Deploy) -> Result<(), Finding> {
    for entry in r.map(id, path)? {
        let limits = &*entry.key == "limits";
        if !limits && &*entry.key != "reservations" {
            if entry.key.starts_with("x-") {
                continue;
            }
            return Err(r.unknown(entry, &path.key(&entry.key)));
        }
        let path = &path.key(&entry.key);
        if limits {
            deploy.limits = Some(entry.place);
        } else {
            deploy.reservations = Some(entry.place);
        }
        for entry in r.map(entry.value, path)? {
            let path = &path.key(&entry.key);
            match &*entry.key {
                "cpus" if limits => deploy.cpus = r.decimal(entry.value, path)?,
                "memory" if limits => deploy.memory = r.bytes(entry.value, path)?,
                "devices" | "generic_resources" if !limits && r.given(entry.value) => {
                    r.error(Code::NotAllowed, path, entry.place, "Oxarium has no GPUs for apps");
                }
                "pids" if limits && r.given(entry.value) => {
                    let message = "This limit has no effect. `memory` and `cpus` have";
                    r.note(Code::NotFollowed, path, entry.place, message);
                }
                "memory" => deploy.reserved = r.bytes(entry.value, path)?,
                "cpus" => {}
                "pids" if limits => {}
                "devices" | "generic_resources" if !limits => {}
                key if key.starts_with("x-") => {}
                _ => return Err(r.unknown(entry, path)),
            }
        }
    }
    Ok(())
}

/// How many of a service run: one, or none.
fn instances(r: &mut Reader<'_, '_>, wanted: Option<(&str, (i64, Place))>, s: &mut Service) -> Result<(), Finding> {
    let Some((key, (number, place))) = wanted else { return Ok(()) };
    let path = &Path::TOP.key(key);
    match number {
        ..0 => return Err(r.refused(path, place, "This cannot be below zero")),
        0 => {
            s.start = Start::None;
            r.note(Code::NotStarted, path, place, "The file asks for none of it, so it is not started");
        }
        1 => {}
        _ => r.note(Code::NotFollowed, path, place, "One of it runs, however many the file asks for"),
    }
    Ok(())
}

fn cap_add(r: &mut Reader<'_, '_>, id: Id, path: &Path<'_>) -> Result<(), Finding> {
    for (n, (item, text)) in r.texts(id, path)?.into_iter().enumerate() {
        let name = text.to_ascii_uppercase();
        if !CAPABILITIES.contains(&name.strip_prefix("CAP_").unwrap_or(&name)) && !r.waits(item) {
            let place = r.tree.place(item);
            r.error(Code::Capability, &path.item(n), place, "This right reaches beyond the app's own container");
        }
    }
    Ok(())
}

fn security_opt(r: &mut Reader<'_, '_>, id: Id, path: &Path<'_>) -> Result<(), Finding> {
    for (n, (item, text)) in r.texts(id, path)?.into_iter().enumerate() {
        let (path, place) = (&path.item(n), r.tree.place(item));
        match text.split_once([':', '=']).unwrap_or((&text, "")) {
            ("no-new-privileges", "" | "true") | ("label", _) | ("", "") => {}
            ("no-new-privileges", _) => {
                r.note(Code::NotFollowed, path, place, "No process of an app gets more rights than it began with");
            }
            _ => r.error(Code::NotAllowed, path, place, "Every app keeps the protection of the server's kernel"),
        }
    }
    Ok(())
}

fn ulimits(r: &mut Reader<'_, '_>, id: Id, path: &Path<'_>) -> Result<(), Finding> {
    for entry in r.map(id, path)? {
        let path = &path.key(&entry.key);
        let mut most = None;
        if let Value::Map(map) = r.tree.value(entry.value) {
            for entry in map {
                most = most.max(r.integer(entry.value, &path.key(&entry.key))?);
            }
        } else {
            most = r.integer(entry.value, path)?;
        }
        if &*entry.key != "nofile" || most.is_some_and(|n| n > NOFILE) {
            let message = "This limit has no effect. Every app may open 65,536 files";
            r.note(Code::NotFollowed, path, entry.place, message);
        }
    }
    Ok(())
}

/// Keys with one word for what every app has anyway, and others that reach out of it.
fn alone(r: &mut Reader<'_, '_>, entry: &Entry, path: &Path<'_>) -> Result<(), Finding> {
    if let Value::Null = r.tree.value(entry.value) {
        return Ok(());
    }
    let text = r.text(entry.value, path)?;
    let (own, code, message): (&[&str], _, _) = match &*entry.key {
        "network_mode" if &*text == "none" => {
            r.note(Code::NotFollowed, path, entry.place, "It is in the network of the app as every other service");
            return Ok(());
        }
        "network_mode" if &*text == "host" => {
            (&[], Code::HostNetwork, "No app gets the server's own network. Name the port of its page under `ports`")
        }
        "network_mode" => (
            &["bridge", "default"],
            Code::NotAllowed,
            "Every service has a network address of its own. Others reach it by its name",
        ),
        "ipc" => (&["private", "shareable", "none"], Code::NotAllowed, "No service shares the memory of another one"),
        "cgroup" => (&["private"], Code::NotAllowed, "No app sees the server's control groups"),
        "runtime" => (&["runc", "io.containerd.runc.v2"], Code::NotAllowed, "Every app has the same runtime here"),
        "platform" => {
            let amd64 = matches!(&*text, "" | "linux" | "linux/amd64" | "linux/x86_64" | "linux/amd64/v1" | "amd64");
            if !amd64 && !r.waits(entry.value) {
                r.note(Code::NotFollowed, path, entry.place, "Images for `linux/amd64` are started here");
            }
            return Ok(());
        }
        _ => (&[], Code::NotAllowed, "No service leaves its own container"),
    };
    if !text.is_empty() && !own.contains(&&*text) && !r.waits(entry.value) {
        r.error(code, path, entry.place, message);
    }
    Ok(())
}

fn logging(r: &mut Reader<'_, '_>, id: Id, path: &Path<'_>) -> Result<(), Finding> {
    for entry in r.map(id, path)? {
        let path = &path.key(&entry.key);
        match &*entry.key {
            "driver" => {
                let (driver, _) = r.text_apart(entry.value, path)?;
                if !matches!(&*driver, "" | "json-file" | "local" | "journald") {
                    r.note(Code::NotFollowed, path, entry.place, "What the app writes stands under Logs here");
                }
            }
            "options" => {}
            key if key.starts_with("x-") => {}
            _ => return Err(r.unknown(entry, path)),
        }
    }
    Ok(())
}

/// `restart` and `deploy.restart_policy` are two spellings of one thing (compose-go, `mergeRestart`):
/// each may complete the other, and where they disagree `deploy` wins.
fn restart(restart: &str, condition: &str, attempts: Option<i64>) -> Option<String> {
    let known = |name: &str| match name {
        "no" | "none" => Some("no"),
        "always" | "any" => Some("always"),
        "on-failure" => Some("on-failure"),
        "unless-stopped" => Some("unless-stopped"),
        _ => None,
    };
    let written = Some(restart.to_owned()).filter(|r| !r.is_empty());
    let (name, count) = restart.split_once(':').map_or((restart, None), |(name, count)| (name, Some(count)));
    let mut policy = if restart.is_empty() { None } else { known(name) };
    let mut retries = count.and_then(|c| c.parse::<u64>().ok());
    if (policy.is_none() && !restart.is_empty()) || (count.is_some() && retries.is_none()) {
        return written;
    }
    if !condition.is_empty() {
        let Some(other) = known(condition) else { return written };
        if policy.is_some_and(|p| p != other) {
            retries = None;
        }
        policy = Some(other);
    }
    let Some(policy) = policy else { return written };
    if let Some(attempts) = attempts.and_then(|a| u64::try_from(a).ok()) {
        if policy == "on-failure" {
            retries = Some(attempts);
        } else if attempts != 0 && restart.is_empty() {
            return written;
        }
    }
    Some(retries.map_or_else(|| policy.to_owned(), |n| format!("{policy}:{n}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restart_has_two_spellings() {
        for (one, condition, attempts, wanted) in [
            ("", "", None, None),
            ("always", "", None, Some("always")),
            ("on-failure:3", "", None, Some("on-failure:3")),
            ("", "any", None, Some("always")),
            ("", "none", None, Some("no")),
            ("", "on-failure", Some(5), Some("on-failure:5")),
            ("unless-stopped", "on-failure", None, Some("on-failure")),
            ("on-failure:3", "any", None, Some("always")),
            ("on-failure:3", "on-failure", Some(0), Some("on-failure:0")),
            ("always", "", Some(3), Some("always")),
            ("", "any", Some(3), None),
            ("sometimes", "", None, Some("sometimes")),
        ] {
            assert_eq!(restart(one, condition, attempts).as_deref(), wanted, "{one} {condition} {attempts:?}");
        }
    }

    #[test]
    fn the_port_of_the_container_is_behind_the_last_colon() {
        for (text, wanted) in [
            ("80", "80"),
            ("${A:-1}:${B:-2}", "${B:-2}"),
            ("127.0.0.1:${A}:80", "80"),
            ("${A:-127.0.0.1:80:80}", "${A:-127.0.0.1:80:80}"),
        ] {
            assert_eq!(after_colon(text), wanted);
        }
    }
}
