//! The containers, the disks and the databases of an app, within what the server's agent takes.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use crate::coolify::{Magic, magic};
use crate::finding::{Code, Finding, Place, shown};
use crate::own::{Door, Own};
use crate::plan::{
    Build, Database, DatabaseAccess, Given, Health, Image, ImageHealth, Inside, Mount, Postgres, Role, Service,
    ServiceFile, ServiceFolder, Shape, Tmpfs, Until, Volume, Wait, environment,
};
use crate::values::{VALUE_MAX, Values};
use crate::{names, order, postgres, service, units};

/// Containers of one app.
pub(crate) const SERVICES_MAX: usize = 30;
/// Names that lead to the databases which an app is given. Each of its containers knows them all.
const DATABASE_NAMES_MAX: usize = 32;
/// What the agent takes for one container.
const VOLUMES_MAX: usize = 32;
const TMPFS_MAX: usize = 16;
const FOLDERS_MAX: usize = 32;
const FILES_MAX: usize = 64;
const FILES_BYTES_MAX: usize = 512 * 1024;
const VARIABLES_MAX: usize = 512;
const VARIABLES_BYTES_MAX: usize = 256 * 1024;
const WORDS_MAX: usize = 256;
const WORD_BYTES_MAX: usize = 64 * 1024;
const GROUPS_MAX: usize = 32;
/// The variables, files and commands of all services together. A server's agent gets those of all its
/// apps in one message, which has an end.
const APP_BYTES_MAX: usize = 512 * 1024;
/// What a container counts of which nobody says what it needs.
const CPU_MILLIS: u32 = 250;
const MEMORY: u64 = 256 << 20;
/// The least that one counts, and the least that lets one start whatever the file says.
const MEMORY_MIN: u64 = 32 << 20;
const MEMORY_LIMIT_MIN: u64 = 16 << 20;
const MEMORY_LIMIT_MAX: u64 = 1 << 40;

/// What is to be run.
pub(crate) struct Built {
    pub services: Vec<Service>,
    pub volumes: Vec<Volume>,
    pub databases: Vec<Database>,
    pub memory_bytes: Option<u64>,
}

impl Built {
    /// `known`: whether the value of a name is the app's own by now.
    pub fn of(
        shape: &Shape<'_>,
        (values, known): (&Values<'_>, &dyn Fn(&str) -> bool),
        given: &Given<'_>,
        all: &BTreeMap<String, Arc<str>>,
        notes: &mut Vec<Finding>,
        errors: &mut Vec<Finding>,
    ) -> Self {
        let mut built = Self { services: Vec::new(), volumes: Vec::new(), databases: Vec::new(), memory_bytes: None };
        let started = &shape.services;
        let (mut names, lost) = names::inside(started);
        for n in lost {
            let message = "One of its names does not lead to it: another service has it, or it is none".into();
            notes.push(of(started[n], None, started[n].place, Code::NotFollowed, message));
        }
        for (n, service) in started.iter().enumerate() {
            let (reason, access) = match &shape.databases[n] {
                None => continue,
                Some(Postgres::Own(reason)) => (Some(*reason), None),
                Some(Postgres::Provided(access, image)) => {
                    let access = DatabaseAccess {
                        user: access.user.clone(),
                        password: access.password.clone(),
                        database: access.database.clone(),
                        extensions: if *image == postgres::Image::Vector { &["vector"] } else { &[] },
                        names: std::mem::take(&mut names[n]),
                    };
                    (None, Some(access))
                }
            };
            built.databases.push(Database { service: service.name.to_string(), reason, access });
        }
        let named = built.databases.iter().filter_map(|db| db.access.as_ref()).map(|access| access.names.len());
        if named.sum::<usize>() > DATABASE_NAMES_MAX {
            let message = "Its databases have more than 32 names together";
            errors.push(Finding { service: None, key: Some("services".into()), ..not_allowed(message.to_owned()) });
        }
        let containers: Vec<usize> = (0..started.len()).filter(|n| !shape.provided(*n)).collect();
        if containers.len() > SERVICES_MAX {
            let place = started[containers[SERVICES_MAX]].place;
            let message = format!("These are more than {SERVICES_MAX} services, and an app can have so many");
            let finding =
                Finding { service: None, key: Some("services".into()), place: Some(place), ..not_allowed(message) };
            errors.push(finding);
        }
        let short = names::short(containers.iter().map(|n| &*started[*n].name), given.names, given.addon);
        if given.addon.is_some() {
            for (n, own) in containers.iter().zip(&short) {
                names::added(&mut names[*n], own, containers.len() > 1);
            }
        }
        let labels: Vec<&str> = containers.iter().map(|n| &*started[*n].name).collect();
        let waits = |n: usize| started[containers[n]].depends_on.iter().map(|d| &*d.service);
        let waves = order::waves(&labels, waits).unwrap_or_else(|_| vec![0; labels.len()]);
        let there: HashSet<&str> = started.iter().map(|s| &*s.name).collect();
        let own = given.repository.map(|_| own(shape, values));
        let builds = builds(started, own.as_ref(), known);
        let size = |bytes: Option<i64>| bytes.and_then(|n| u64::try_from(n).ok()).map(|n| n.min(MEMORY_LIMIT_MAX));
        // `memory` of the settings is that of all containers together.
        let all_of_them = given.settings.and_then(|s| s.memory).map(|mib| u64::from(mib) << 20);
        let share = all_of_them.map(|bytes| bytes / containers.len().max(1) as u64);
        let reserved = containers.iter().filter_map(|n| size(started[*n].reserved)).sum::<u64>();
        built.memory_bytes = all_of_them.or(Some(reserved).filter(|bytes| *bytes > 0));
        for (at, n) in containers.into_iter().enumerate() {
            let service = started[n];
            notes.extend(service.notes.iter().cloned());
            errors.extend(service.errors.iter().cloned());
            let is_built = service.is_built || service.build.is_some();
            // What is to say about a job before a service has been said about that one.
            let (mut told, mut wrong) = (Vec::new(), Vec::new());
            let (notes, errors) =
                if service.before.is_some() { (&mut told, &mut wrong) } else { (&mut *notes, &mut *errors) };
            let mut said = Said { service, own: own.as_ref(), notes, errors };
            let image = given.image(service);
            let web = shape.web.iter().position(|web| *web.service == *service.name);
            let port = web.map(|at| shape.web[at].port);
            let quiet = service.ports.is_empty() && service.expose.is_empty() && service.health.is_none();
            let healthy = shape.awaited(n, service::Condition::Healthy);
            let job = web.is_none()
                && (shape.awaited(n, service::Condition::Completed)
                    || (quiet && service.restart.as_deref() == Some("no") && !healthy));
            let policy = service.restart.as_deref().map(|r| r.split_once(':').map_or(r, |(name, _)| name));
            let on_failure = match policy {
                // Nobody knows when the database that it needs is there.
                _ if service.before.is_some() => shape.may_come_too_early(n),
                Some("on-failure") => true,
                // Docker starts neither of these again. What has not ended well is started again here.
                Some("no") => !job,
                None => !job && web.is_none() && quiet && !healthy,
                Some(_) => false,
            };
            let cpu_max_millis = service.cpus.map(|n| (n * 1000.0).round().clamp(10.0, 256_000.0) as u32);
            let memory_max_bytes = size(service.memory).map(|n| n.max(MEMORY_LIMIT_MIN));
            let counted = size(service.reserved).or(share).unwrap_or(MEMORY);
            let (command, args) = process(service, image);
            let mut mounts = built.mounts(&mut said);
            if let Some(image) = image.filter(|_| !job || service.before.is_some()) {
                built.image_mounts(service, image, &mut mounts);
            }
            let (tmpfs, shm_bytes) = memory_disks(service);
            let (files, folders) = files(&mut said);
            said.places(&mounts, &tmpfs, &files, &folders);
            said.ports(port);
            let waits = service.depends_on.iter().filter(|d| there.contains(&*d.service)).map(|d| Wait {
                service: d.service.to_string(),
                until: match d.condition {
                    service::Condition::Started => Until::Started,
                    service::Condition::Healthy => Until::Healthy,
                    service::Condition::Completed => Until::Completed,
                },
            });
            built.services.push(Service {
                name: short[at].clone(),
                compose_name: service.name.to_string(),
                role: match web {
                    Some(0) => Role::Web,
                    Some(_) => Role::Api,
                    None => Role::Worker,
                },
                image: said.image(is_built || !given.hidden.is_empty()),
                image_place: service.image.as_ref().map_or(service.place, |(_, place)| *place),
                built: given.dockerfile(service).map(|from| from.image.clone()),
                build: builds.get(&*service.name).cloned(),
                port,
                names: std::mem::take(&mut names[n]),
                waits_for: waits.collect(),
                wave: waves[at],
                job,
                before: service.before.as_ref().map(|name| name.to_string()),
                ends: Vec::new(),
                on_failure,
                cpu_millis: cpu_max_millis.map_or(CPU_MILLIS, |most| most.min(CPU_MILLIS)),
                cpu_max_millis,
                memory_bytes: counted.max(MEMORY_MIN).min(memory_max_bytes.unwrap_or(MEMORY_LIMIT_MAX)),
                memory_max_bytes,
                inside: Inside {
                    command: said.words(command),
                    args: said.words(args),
                    user: said.user(),
                    groups: said.groups(),
                    working_dir: said.working_dir(),
                    stop_signal: said.stop_signal(),
                    stop_grace_s: said.stop_grace(),
                    shm_bytes,
                    hostname: said.hostname(),
                    environment: said.environment(values, all),
                    tmpfs,
                    mounts,
                    files,
                    folders,
                    health: said.health(image.and_then(|i| i.health.as_ref()).filter(|_| healthy)),
                },
            });
        }
        if built.services.iter().map(bytes).sum::<usize>() > APP_BYTES_MAX {
            let message = "The variables, files and commands of all services are larger than 512 KiB together";
            errors.push(Finding { service: None, key: Some("services".into()), ..not_allowed(message.to_owned()) });
        }
        built.nested(started, errors);
        if !started.iter().any(|service| is_database(service)) {
            built.ends();
        }
        built
    }

    /// Who has to end before a job begins ([`Service::ends`]).
    fn ends(&mut self) {
        let writes = |service: &Service| -> Vec<usize> {
            service.inside.mounts.iter().filter(|mount| !mount.read_only).map(|mount| mount.volume).collect()
        };
        let runs = self.services.iter().filter(|service| !service.job);
        let runs: Vec<_> = runs.map(|service| (service.compose_name.clone(), writes(service))).collect();
        for job in self.services.iter_mut().filter(|service| service.job) {
            let own = writes(job);
            let shares = |disks: &[usize]| disks.iter().any(|disk| own.contains(disk));
            job.ends = runs.iter().filter(|(_, disks)| shares(disks)).map(|(name, _)| name.clone()).collect();
        }
    }

    /// The disks of a service, those that others have as well.
    fn mounts(&mut self, said: &mut Said<'_>) -> Vec<Mount> {
        let service = said.service;
        let mut mounts = Vec::new();
        for mount in &service.mounts {
            let (key, name) = match &mount.volume {
                Some(key) => (key.clone(), key.clone()),
                None => anonymous(service, &mount.path),
            };
            let volume = self.volume(key, name);
            let services = &mut self.volumes[volume].services;
            // The two of them are never there at the same time.
            if service.before.is_none() && !services.iter().any(|known| **known == *service.name) {
                if let Some(first) = services.first() {
                    let message = format!(
                        "It has the same disk as `{}`. They see each other's files, but no locks, sockets or events",
                        shown(first)
                    );
                    said.note(Code::SharedDisk, "volumes", mount.place, message);
                }
                services.push(service.name.to_string());
            }
            mounts.push(Mount { volume, path: mount.path.clone(), read_only: mount.read_only, copy: mount.copy });
        }
        mounts
    }

    /// A `VOLUME` of the image, where the file mounts nothing: Docker makes an anonymous one.
    fn image_mounts(&mut self, service: &service::Service, image: &Image, mounts: &mut Vec<Mount>) {
        for path in &image.volumes {
            let path = units::clean(path);
            let taken = mounts.iter().map(|m| &m.path).chain(service.tmpfs.iter().map(|t| &t.path));
            let taken =
                taken.chain(service.files.iter().map(|f| &f.path)).chain(&service.lost).any(|known| *known == path);
            if taken || !service::on_disk(&path) {
                continue;
            }
            let (key, name) = anonymous(service, &path);
            let volume = self.volume(key, name);
            if service.before.is_none() {
                self.volumes[volume].services.push(service.name.to_string());
            }
            mounts.push(Mount { volume, path, read_only: false, copy: true });
        }
    }

    fn volume(&mut self, key: String, name: String) -> usize {
        let known = self.volumes.iter().position(|v| v.key == key);
        known.unwrap_or_else(|| {
            self.volumes.push(Volume { key, name, services: Vec::new() });
            self.volumes.len() - 1
        })
    }

    /// Two folders beside the file are two disks. One inside of the other would miss its files.
    fn nested(&self, started: &[&service::Service], errors: &mut Vec<Finding>) {
        let folders: BTreeSet<&str> =
            self.volumes.iter().map(|v| v.key.as_str()).filter(|k| k.starts_with('.')).collect();
        for service in started {
            for mount in &service.mounts {
                let Some(folder) = mount.folder() else { continue };
                let mut around = folder.match_indices('/').map(|(at, _)| &folder[..at]);
                if folders.contains(folder) && around.any(|up| folders.contains(up)) {
                    let message =
                        "This folder lies inside another one that is mounted too. Here they would be two disks";
                    errors.push(of(service, Some("volumes"), mount.place, Code::NotAllowed, message.into()));
                }
            }
        }
    }
}

/// Whether a service is a server for databases, by its image or by its name.
fn is_database(service: &service::Service) -> bool {
    const SERVERS: [&str; 16] = [
        "cassandra",
        "clickhouse",
        "cockroach",
        "couchdb",
        "mariadb",
        "mongo",
        "mssql",
        "mysql",
        "neo4j",
        "oracle",
        "percona",
        "pgvector",
        "postgis",
        "postgres",
        "surreal",
        "timescale",
    ];
    let name = service.name.to_ascii_lowercase();
    let image = service.image.as_ref().map(|(image, _)| image.to_ascii_lowercase()).unwrap_or_default();
    let mut words = name.split(|c: char| !c.is_ascii_alphanumeric());
    words.any(|word| ["database", "db"].contains(&word))
        || SERVERS.iter().any(|server| name.contains(server) || image.contains(server))
}

/// What the agent is told about a service, without what is short anyway.
fn bytes(service: &Service) -> usize {
    let inside = &service.inside;
    let variables = inside.environment.iter().map(|(name, value)| name.len() + value.len());
    let files = inside.files.iter().chain(inside.folders.iter().flat_map(|folder| &folder.files));
    let files = files.map(|f| f.path.len() + f.content.len());
    let check = inside.health.iter().map(|health| &health.command);
    let words = inside.command.iter().chain(&inside.args).chain(check).flatten().map(|word| word.len());
    variables.chain(files).chain(words).sum()
}

fn anonymous(service: &service::Service, path: &str) -> (String, String) {
    let name: String = path.trim_matches('/').replace('/', "-");
    let of = service.known_as();
    (format!("{of}:{path}"), format!("{of}-{name}"))
}

fn of(service: &service::Service, key: Option<&str>, place: Place, code: Code, message: String) -> Finding {
    Finding { service: Some(shown(&service.name)), key: key.map(Into::into), place: Some(place), code, message }
}

fn not_allowed(message: String) -> Finding {
    Finding { service: None, key: None, place: None, code: Code::NotAllowed, message }
}

/// What the image's own process is replaced by, in the way of Docker: with an entrypoint of the file
/// the image's `CMD` is gone, and an empty one turns the image's off.
fn process(service: &service::Service, image: Option<&Image>) -> (Option<Words>, Option<Words>) {
    let command = service.command.clone().filter(|words| !words.is_empty());
    match &service.entrypoint {
        None => (None, command),
        Some(words) if words.iter().all(|word| word.is_empty()) => {
            let own = || image.map(|i| i.command.iter().map(|word| word.as_str().into()).collect::<Words>());
            (command.or_else(own).filter(|words| !words.is_empty()), None)
        }
        Some(words) => (Some(words.clone()), command),
    }
}

type Words = Vec<Arc<str>>;

/// `/dev/shm` is a setting of its own for the server's agent.
fn memory_disks(service: &service::Service) -> (Vec<Tmpfs>, Option<u64>) {
    let size = |bytes: Option<i64>| bytes.and_then(|n| u64::try_from(n).ok()).filter(|n| *n > 0);
    let mut shm = size(service.shm_size);
    let mut all = Vec::new();
    for one in &service.tmpfs {
        let bytes = size(one.bytes);
        if one.path == "/dev/shm" {
            shm = bytes.or(shm);
        } else {
            all.push(Tmpfs { path: one.path.clone(), bytes });
        }
    }
    (all, shm.map(|n| n.min(1 << 40)))
}

fn files(said: &mut Said<'_>) -> (Vec<ServiceFile>, Vec<ServiceFolder>) {
    let of = |file: &service::ServiceFile| ServiceFile {
        path: file.path.clone(),
        content: file.content.clone(),
        mode: file.mode.unwrap_or(0o444) & 0o777,
    };
    let folder = |(path, files): &(String, Vec<service::ServiceFile>)| ServiceFolder {
        path: path.clone(),
        files: files.iter().map(of).collect(),
    };
    let files: Vec<ServiceFile> = said.service.files.iter().map(of).collect();
    let folders: Vec<ServiceFolder> = said.service.folders.iter().map(folder).collect();
    let all = || files.iter().chain(folders.iter().flat_map(|folder| &folder.files));
    if all().count() > FILES_MAX || all().map(|f| f.content.len()).sum::<usize>() > FILES_BYTES_MAX {
        said.wrong(said.key_of_files(), "One service can have 64 files, and 512 KiB in them");
    }
    if folders.len() > FOLDERS_MAX {
        said.wrong("volumes", "One service can have 32 folders of the repository");
    }
    (files, folders)
}

/// Where the services are found, for the addresses that the file has for them.
fn own(shape: &Shape<'_>, values: &Values<'_>) -> Own {
    let web = |service: &service::Service| shape.web.iter().position(|web| *web.service == *service.name);
    let published = |service: &service::Service| -> Vec<(u16, u16)> {
        service.ports.iter().filter(|(port, _)| port.protocol == "tcp").filter_map(|(port, _)| port.host).collect()
    };
    let mut doors: Vec<(usize, Door)> = Vec::new();
    let mut others = Vec::new();
    for service in &shape.services {
        let Some(at) = web(service) else {
            others.extend(published(service));
            continue;
        };
        let name = service.name.to_string();
        let address = values.address(Some(service.name.clone()), true);
        doors.push((at, Door { service: name, address, ports: published(service), hosts: service.hosts.clone() }));
    }
    doors.sort_by_key(|(at, _)| *at);
    Own { doors: doors.into_iter().map(|(_, door)| door).collect(), others }
}

/// What is built, by the names of the services. One without a `build` can have the image of another one, whose `image`
/// says how it is called.
fn builds(services: &[&service::Service], own: Option<&Own>, known: &dyn Fn(&str) -> bool) -> HashMap<String, Build> {
    let of = |build: &service::Build| {
        let mut open: Vec<String> = Vec::new();
        for one in build.args.iter().flat_map(|arg| &arg.uses).filter(|one| !known(&one.name)) {
            if !open.contains(&one.name) {
                open.push(one.name.clone());
            }
        }
        let arg = |arg: &service::Variable| {
            let value = arg.value.clone()?;
            let here = own.and_then(|own| own.here(&arg.name, &value)).map(|(text, _)| text.into());
            Some((arg.name.clone(), here.unwrap_or(value)))
        };
        Build {
            context: build.context.clone(),
            dockerfile: build.dockerfile.clone(),
            inline: build.inline.clone(),
            target: build.target.clone(),
            args: build.args.iter().filter_map(arg).collect(),
            open,
        }
    };
    let image = |service: &service::Service| service.image.as_ref().map(|(text, _)| text.clone());
    let mut builds = HashMap::new();
    let mut called: HashMap<Arc<str>, Build> = HashMap::new();
    for service in services {
        let Some(build) = service.build.as_ref().map(of) else { continue };
        if let Some(image) = image(service).filter(|image| !image.is_empty()) {
            called.entry(image).or_insert_with(|| build.clone());
        }
        builds.insert(service.name.to_string(), build);
    }
    for service in services.iter().filter(|service| service.build.is_none()) {
        if let Some(build) = image(service).and_then(|image| called.get(&image)) {
            builds.insert(service.name.to_string(), build.clone());
        }
    }
    builds
}

/// The check of the file, or else the image's own one where somebody waits for it.
fn health(service: &service::Service, image: Option<&ImageHealth>) -> Option<Health> {
    const SECOND: i64 = 1_000_000_000;
    let none = service::Health::default();
    let own = service.health.as_ref().unwrap_or(&none);
    if own.off {
        return None;
    }
    let test: Words = match (&own.test, image) {
        (Some(test), _) => test.clone(),
        (None, Some(image)) => image.test.iter().map(|word| word.as_str().into()).collect(),
        (None, None) => return None,
    };
    let command: Words = match test.split_first() {
        Some((kind, words)) if &**kind == "CMD" => words.to_vec(),
        Some((kind, words)) if &**kind == "CMD-SHELL" => {
            ["/bin/sh".into(), "-c".into()].into_iter().chain(words.iter().cloned()).collect()
        }
        _ => return None,
    };
    if command.is_empty() {
        return None;
    }
    let image = image.cloned().unwrap_or_default();
    // Zero is no time, there and here.
    let first = |own: Option<i64>, image: i64, default: i64| {
        [own.unwrap_or(0), image].into_iter().find(|n| *n > 0).unwrap_or(default)
    };
    let seconds = |time: i64| time.div_euclid(SECOND) + i64::from(time.rem_euclid(SECOND) > 0);
    let interval = seconds(first(own.interval, image.interval, 30 * SECOND)).clamp(1, 3600);
    let timeout = seconds(first(own.timeout, image.timeout, 30 * SECOND)).clamp(1, 3600);
    let retries = first(own.retries, image.retries, 3).clamp(1, 100);
    let start = seconds(first(own.start_period, image.start_period, 0)).clamp(0, 3600);
    // Docker goes on after that, and only says that the container is unhealthy. Here the release ends,
    // so a slow server gets more time than the file asks for.
    let start = (start + retries * (interval + timeout)).clamp(300, 3600);
    let short = |number: i64| u32::try_from(number).unwrap_or(1);
    Some(Health {
        command,
        interval_s: short(interval),
        timeout_s: short(timeout),
        retries: short(retries),
        start_timeout_s: short(start),
    })
}

/// One service, and what is said about it.
struct Said<'s> {
    service: &'s service::Service,
    own: Option<&'s Own>,
    notes: &'s mut Vec<Finding>,
    errors: &'s mut Vec<Finding>,
}

impl Said<'_> {
    fn note(&mut self, code: Code, key: &str, place: Place, message: impl Into<String>) {
        self.notes.push(of(self.service, Some(key), place, code, message.into()));
    }

    fn wrong(&mut self, key: &str, message: impl Into<String>) {
        self.errors.push(of(self.service, Some(key), self.service.place, Code::NotAllowed, message.into()));
    }

    /// Files of a repository stand under `volumes` nearly always.
    fn key_of_files(&self) -> &'static str {
        if self.own.is_some() { "volumes" } else { "configs" }
    }

    /// `may_miss`: it is built, or its name is not known here.
    fn image(&mut self, may_miss: bool) -> Arc<str> {
        let image = self.service.image.as_ref().map(|(text, _)| text.clone()).filter(|text| !text.is_empty());
        // Whoever has a `build` has been told already.
        let of_a_build = |key: &str| key == "build" || key.starts_with("build.");
        let told = self.service.errors.iter().any(|e| e.key.as_deref().is_some_and(of_a_build));
        if image.is_none() && !told && !may_miss {
            let message = "It has no `image`, so there is nothing to run".to_owned();
            self.errors.push(of(self.service, Some("image"), self.service.place, Code::ImageMissing, message));
        }
        image.unwrap_or_else(|| "".into())
    }

    fn words(&mut self, words: Option<Words>) -> Option<Words> {
        if words.as_ref().is_some_and(|words| !is_command(words)) {
            self.wrong("command", "A command can have 256 words, 64 KiB each");
        }
        words
    }

    fn health(&mut self, image: Option<&ImageHealth>) -> Option<Health> {
        let health = health(self.service, image)?;
        if !is_command(&health.command) {
            self.wrong("healthcheck.test", "A command can have 256 words, 64 KiB each");
        }
        Some(health)
    }

    fn user(&mut self) -> Option<Arc<str>> {
        // `${UID}:${GID}` without values.
        let user = self.service.user.clone().filter(|user| &**user != ":")?;
        let user = user.strip_suffix(':').map_or(user.clone(), Into::into);
        let (name, group) = user.split_once(':').map_or((&*user, None), |(name, group)| (name, Some(group)));
        if !account(name) || !group.is_none_or(account) {
            self.wrong("user", "This is a user, or a user and a group: `1000:1000`");
        }
        Some(user)
    }

    fn groups(&mut self) -> Vec<Arc<str>> {
        let groups: Vec<_> = self.service.groups.iter().filter(|group| !group.is_empty()).cloned().collect();
        if groups.len() > GROUPS_MAX || !groups.iter().all(|group| account(group)) {
            self.wrong("group_add", "These are names or numbers of groups, 32 at most");
        }
        groups
    }

    fn working_dir(&mut self) -> Option<Arc<str>> {
        let folder = self.service.working_dir.clone()?;
        if !path(&folder) {
            self.wrong("working_dir", "This has to be an absolute path in the container");
        }
        Some(folder)
    }

    fn stop_signal(&mut self) -> Option<Arc<str>> {
        let signal = self.service.stop_signal.clone()?;
        if !units::is_signal(&signal) {
            self.wrong("stop_signal", "This is no signal, such as `SIGINT`");
        }
        Some(signal)
    }

    fn stop_grace(&mut self) -> Option<u32> {
        const MOST: i64 = 600;
        let time = self.service.stop_grace_period?;
        let seconds = (time.max(0) as u64).div_ceil(1_000_000_000) as i64;
        if seconds > MOST {
            let message = "An app gets ten minutes to stop, and no longer";
            self.note(Code::NotFollowed, "stop_grace_period", self.service.place, message);
        }
        u32::try_from(seconds.clamp(1, MOST)).ok()
    }

    /// Without one the service's name: some keep their data in a folder with the host name in it, so
    /// it has to be the same after an update.
    fn hostname(&mut self) -> String {
        let service = self.service;
        let Some(name) = &service.hostname else {
            return service.name.chars().take(63).collect();
        };
        if name.len() > 63 || !name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')) {
            self.wrong("hostname", "A host name has 1 to 63 letters, digits, `.`, `_` and `-`");
        }
        name.to_string()
    }

    fn environment(&mut self, values: &Values<'_>, all: &BTreeMap<String, Arc<str>>) -> Vec<(Arc<str>, Arc<str>)> {
        let mut environment = environment(self.service, all);
        for (name, value) in &mut environment {
            // Coolify: this path of the address leads to the service.
            let Some(Magic::Address { of, scheme, .. }) = magic(name).filter(|_| value.starts_with('/')) else {
                continue;
            };
            let address = values.of_service(of, scheme);
            if &**value == "/" {
                *value = address.into();
            } else {
                *value = format!("{address}{value}").into();
                let message = "Here a service has an address of its own, and no path of another one's";
                self.note(Code::NotFollowed, "environment", self.service.place, message);
            }
        }
        for (name, value) in environment.iter_mut().filter(|(name, _)| magic(name).is_none()) {
            let Some((here, service)) = self.own.and_then(|own| own.here(name, value)) else { continue };
            *value = here.into();
            let message = format!("The address of `{}` in it is the one that it has here", shown(service));
            self.note(Code::OwnAddress, &format!("environment.{}", shown(name)), self.service.place, message);
        }
        let fits = |name: &str| {
            let odd = |c: char| c == '=' || c.is_whitespace() || c.is_control();
            (1..=256).contains(&name.len()) && !name.contains(odd)
        };
        if environment.iter().any(|(name, _)| !fits(name)) {
            self.wrong("environment", "One of the names cannot be the name of a variable");
        }
        let long = |value: &str| value.len() > VALUE_MAX || value.contains('\0');
        if environment.iter().any(|(_, value)| long(value)) {
            self.wrong("environment", "One of the values is longer than 32 KiB, or no text");
        }
        let bytes: usize = environment.iter().map(|(name, value)| name.len() + value.len() + 2).sum();
        if environment.len() > VARIABLES_MAX || bytes > VARIABLES_BYTES_MAX {
            self.wrong("environment", "A service can have 512 variables, and 256 KiB in them");
        }
        environment
    }

    /// Whether everything that is mounted has a place of its own.
    fn places(&mut self, mounts: &[Mount], tmpfs: &[Tmpfs], files: &[ServiceFile], folders: &[ServiceFolder]) {
        if mounts.len() > VOLUMES_MAX || tmpfs.len() > TMPFS_MAX {
            self.wrong("volumes", "One service can have 32 disks, and 16 folders in memory");
        }
        let mut known = HashSet::new();
        let disks = mounts.iter().map(|m| (&m.path, "volumes"));
        let memory = tmpfs.iter().map(|t| (&t.path, "tmpfs"));
        let folders = folders.iter().map(|f| (&f.path, "volumes"));
        let of_files = self.key_of_files();
        for (at, key) in disks.chain(memory).chain(folders).chain(files.iter().map(|f| (&f.path, of_files))) {
            if !service::on_disk(at) || !path(at) {
                self.wrong(key, "Nothing can be mounted at this path of the container");
            } else if !known.insert(at.as_str()) {
                self.wrong(key, "Two things are mounted at the same path");
            }
        }
    }

    /// The address of the app leads to one port. No other one is opened.
    fn ports(&mut self, web: Option<u16>) {
        for (port, place) in &self.service.ports {
            let page =
                web.is_some_and(|web| (port.container.0..=port.container.1).contains(&web) && port.protocol == "tcp");
            // Its address has TLS already.
            let tls = web.is_some() && matches!(port.container.0, 443 | 8443);
            if !page && !tls {
                let message = "No port of the server is opened. The other services reach this one by its name";
                self.note(Code::PortNotOpened, "ports", *place, message);
            }
        }
    }
}

fn is_command(words: &[Arc<str>]) -> bool {
    words.len() <= WORDS_MAX && !words.iter().any(|word| word.len() > WORD_BYTES_MAX || word.contains('\0'))
}

/// The name or the number of a user or a group.
fn account(name: &str) -> bool {
    let fits = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.');
    (1..=64).contains(&name.len()) && name.bytes().all(fits)
}

/// An absolute path that the server's agent takes.
fn path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= 1024
        && !path.contains(char::is_control)
        && path.split('/').all(|name| name != ".." && name.len() <= 255)
}
