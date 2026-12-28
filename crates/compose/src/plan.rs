//! What Oxarium makes of a compose file: the containers with their names, their order, their disks and
//! their addresses, what a person is asked, and what stands in the way.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::Deref;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::access::Beside;
use crate::built::{Built, SERVICES_MAX};
use crate::env::Files;
use crate::file::{self, File};
use crate::finding::{Code, Finding, Place, shown};
use crate::gives::{self, Gift};
use crate::guess;
use crate::postgres::{self, Access};
use crate::release::{self, Release};
use crate::repository::{FromDockerfile, Repository};
use crate::secret::Secret;
use crate::service::{self, Start};
use crate::settings::{Kind, Login, Settings, Source, Web, about};
use crate::values::{self, Names, Values};
use crate::web::{self, Door};
use crate::yaml::Tree;

/// What an app is made from, beside the text of its compose file.
pub struct Given<'g> {
    pub settings: Option<&'g Settings>,
    /// It is an app of the catalogue: its settings say everything, and nothing is guessed.
    pub catalogue: bool,
    /// It is added to a project and has this name there. Then none of its services has an address of its own: the
    /// project's services reach them.
    pub addon: Option<&'g str>,
    /// The values that the project has already.
    pub kept: &'g BTreeMap<String, Arc<str>>,
    /// What a person gave now.
    pub answers: &'g BTreeMap<String, Arc<str>>,
    /// Whether a Postgres of the file is provided (`true`) or runs as its container (`false`).
    pub managed: &'g BTreeMap<String, bool>,
    /// Where each Postgres of the app is already, as [`Database::reason`] said it. An update leaves it
    /// there: the other place is empty, and the app would begin in it as a new one.
    pub placed: &'g BTreeMap<String, Option<Reason>>,
    /// Whether this server has databases at all.
    pub databases: bool,
    /// The names that services have already, by their names in the file.
    pub names: &'g BTreeMap<String, String>,
    /// The addresses of services, by their names in the file: `https://app.example.com`.
    pub addresses: &'g BTreeMap<String, String>,
    /// What is known of the images, by their text in the file.
    pub images: &'g BTreeMap<String, Image>,
    /// The same by the names of the services in the file, and it goes before the other: a restart keeps
    /// the images that a service has, whatever the file would call them today.
    pub images_of: &'g BTreeMap<String, Image>,
    /// What lies beside the file. With it `build` counts, and so do the files that the compose file names.
    pub repository: Option<&'g Repository>,
    /// Names that have a value which is not known here.
    pub hidden: &'g BTreeSet<String>,
}

impl Given<'_> {
    /// What its Dockerfile says about a service.
    pub(crate) fn dockerfile(&self, service: &service::Service) -> Option<&FromDockerfile> {
        self.repository?.builds.get(&**service.known_as())
    }

    pub(crate) fn image(&self, service: &service::Service) -> Option<&Image> {
        let by_text = || service.image.as_ref().and_then(|(text, _)| self.images.get(&**text));
        let built = || self.dockerfile(service).and_then(|from| from.config.as_ref());
        let own = self.images_of.get(&*service.name).or_else(|| self.images_of.get(&**service.known_as()));
        own.or_else(built).or_else(by_text)
    }
}

impl Default for Given<'_> {
    fn default() -> Self {
        static VALUES: BTreeMap<String, Arc<str>> = BTreeMap::new();
        static CHOICES: BTreeMap<String, bool> = BTreeMap::new();
        static PLACES: BTreeMap<String, Option<Reason>> = BTreeMap::new();
        static NAMES: BTreeMap<String, String> = BTreeMap::new();
        static IMAGES: BTreeMap<String, Image> = BTreeMap::new();
        static HIDDEN: BTreeSet<String> = BTreeSet::new();
        Self {
            settings: None,
            catalogue: false,
            addon: None,
            kept: &VALUES,
            answers: &VALUES,
            managed: &CHOICES,
            placed: &PLACES,
            databases: true,
            names: &NAMES,
            addresses: &NAMES,
            images: &IMAGES,
            images_of: &IMAGES,
            repository: None,
            hidden: &HIDDEN,
        }
    }
}

/// What an image says about itself.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Image {
    /// Its `VOLUME`s.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub volumes: Vec<String>,
    /// The TCP ports that it exposes.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<u16>,
    /// Its `CMD`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub command: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub health: Option<ImageHealth>,
}

/// The `HEALTHCHECK` of an image. Times are in nanoseconds, and 0 is none, as Docker writes them.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ImageHealth {
    /// `CMD …`, `CMD-SHELL …` or `NONE`.
    pub test: Vec<String>,
    pub interval: i64,
    pub timeout: i64,
    pub start_period: i64,
    pub retries: i64,
}

/// It has values in it, so nothing here can be printed. What a container is started with comes out of
/// a [`Ready`] only.
pub struct Plan {
    /// The containers, in the order of the file.
    pub services: Vec<Service>,
    pub volumes: Vec<Volume>,
    pub databases: Vec<Database>,
    /// Who gets an address. The first one is the app's.
    pub web: Vec<Web>,
    /// What the address of a file without settings could be as well.
    pub web_choices: Vec<Web>,
    pub questions: Vec<Question>,
    /// Names that nobody is asked for, with their defaults.
    pub variables: Vec<(String, String)>,
    pub notes: Vec<Finding>,
    pub errors: Vec<Finding>,
    /// Answers that cannot be taken, by their names.
    pub wrong: Vec<(String, Wrong)>,
    /// Values that have to be made, and to be kept with the project.
    pub make: Vec<(String, Secret)>,
    /// Values that have to be kept with the project.
    pub keep: Vec<(String, Arc<str>)>,
    pub login: Option<Login>,
    /// What a project gets when the app is added to it.
    pub gives: Vec<Gift>,
    /// What runs once before a service starts in a new version. Each of them is one of `services`, a job.
    pub release: Vec<Release>,
    /// What the app takes in normal use, where its settings or its file say so.
    pub memory_bytes: Option<u64>,
    /// Every service with an address has been given it.
    addressed: bool,
}

/// A plan that can be installed. Nothing stands in its way, and every value in it is the app's own:
/// while a [`Plan`] has something to make, or no address yet, stand-ins are in it, and they are the
/// same everywhere.
pub struct Ready(Plan);

impl Ready {
    /// The containers in the order of the file, and what each one is started with.
    pub fn containers(&self) -> impl Iterator<Item = (&Service, &Inside)> {
        self.0.services.iter().map(|service| (service, &service.inside))
    }

    /// The databases that are provided, by their names in the file.
    pub fn provided(&self) -> impl Iterator<Item = (&str, &DatabaseAccess)> {
        self.0.databases.iter().filter_map(|database| Some((&*database.service, database.access.as_ref()?)))
    }

    /// The variables that the project gets, with their values.
    pub fn gives(&self) -> impl Iterator<Item = (&str, &Arc<str>)> {
        self.0.gives.iter().map(|gift| (&*gift.name, &gift.value))
    }
}

impl Deref for Ready {
    type Target = Plan;

    fn deref(&self) -> &Plan {
        &self.0
    }
}

/// One container.
pub struct Service {
    /// 1 to 20 small letters, digits and `-`.
    pub name: String,
    pub compose_name: String,
    pub role: Role,
    pub image: Arc<str>,
    pub image_place: Place,
    /// Its image is built. The name is the one with which the build reports it.
    pub built: Option<String>,
    /// How that is done. Services with the same one share the image.
    pub build: Option<Build>,
    /// The port of its web page.
    pub port: Option<u16>,
    /// The names that lead to it inside of the app, its own first. The services of a project know what was added to
    /// it by the same ones.
    pub names: Vec<String>,
    pub waits_for: Vec<Wait>,
    /// It starts when all services with a smaller number have.
    pub wave: usize,
    /// It runs once, to its end.
    pub job: bool,
    /// Which service it runs before, by its name in the file. The file itself has nothing of it then ([`Release`]).
    pub before: Option<String>,
    /// Whose containers of the version before end before it starts, by their names in the file: those that write to a
    /// disk of this job, in an app without a server for databases. Its tables are in a file there, and two containers
    /// do not see each other's locks.
    pub ends: Vec<String>,
    /// It is started again until it ends with code 0, and not after that. A job without it has one try; everything
    /// else without it is started again whatever its code is.
    pub on_failure: bool,
    /// What it counts when somebody reckons what fits on a server, and its share while the CPUs are
    /// busy.
    pub cpu_millis: u32,
    /// The file's own cap.
    pub cpu_max_millis: Option<u32>,
    /// What it counts when somebody reckons what fits on a server, and no limit.
    pub memory_bytes: u64,
    /// The file's own limit. None: it may take what the server has, as with Docker Compose.
    pub memory_max_bytes: Option<u64>,
    pub(crate) inside: Inside,
}

/// An image that is built out of the repository. Its paths count from the top of that.
#[derive(Clone, PartialEq, Eq)]
pub struct Build {
    pub context: String,
    pub dockerfile: String,
    /// The Dockerfile itself, where the compose file has its text.
    pub inline: Option<Arc<str>>,
    pub target: Option<Arc<str>>,
    pub args: Vec<(Arc<str>, Arc<str>)>,
    /// Names whose values belong into `args`, and that are not known yet.
    pub open: Vec<String>,
}

/// What a container is started with. The app's values are in it.
pub struct Inside {
    /// What replaces the image's `ENTRYPOINT` and `CMD`.
    pub command: Option<Vec<Arc<str>>>,
    /// What replaces the image's `CMD` alone.
    pub args: Option<Vec<Arc<str>>>,
    pub user: Option<Arc<str>>,
    pub groups: Vec<Arc<str>>,
    pub working_dir: Option<Arc<str>>,
    pub stop_signal: Option<Arc<str>>,
    pub stop_grace_s: Option<u32>,
    pub shm_bytes: Option<u64>,
    pub hostname: String,
    pub environment: Vec<(Arc<str>, Arc<str>)>,
    pub tmpfs: Vec<Tmpfs>,
    pub mounts: Vec<Mount>,
    pub files: Vec<ServiceFile>,
    /// Folders of the repository, which are only read.
    pub folders: Vec<ServiceFolder>,
    /// None: its web port has to answer, and without one it is enough that it runs.
    pub health: Option<Health>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// It has the app's address.
    Web,
    /// It has another address.
    Api,
    Worker,
}

pub struct Tmpfs {
    pub path: String,
    pub bytes: Option<u64>,
}

pub struct Mount {
    /// Which one of [`Plan::volumes`].
    pub volume: usize,
    pub path: String,
    pub read_only: bool,
    /// While it is empty it takes over what the image has at this path.
    pub copy: bool,
}

pub struct ServiceFile {
    pub path: String,
    pub content: Arc<str>,
    pub mode: u32,
}

pub struct ServiceFolder {
    pub path: String,
    /// Their paths count from the folder.
    pub files: Vec<ServiceFile>,
}

/// Another service, or a database, that has to be there first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wait {
    /// Its name in the file.
    pub service: String,
    pub until: Until,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Until {
    Started,
    Healthy,
    /// Its job has ended well.
    Completed,
}

pub struct Health {
    pub command: Vec<Arc<str>>,
    pub interval_s: u32,
    pub timeout_s: u32,
    pub retries: u32,
    /// How long the first success may take.
    pub start_timeout_s: u32,
}

/// A disk of the app.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Volume {
    /// What it is known by over all versions of the file: its key there, the folder that it stands for
    /// (`./data`), or `<service>:<path>`.
    pub key: String,
    /// For people.
    pub name: String,
    /// The services that have it, by their names in the file.
    pub services: Vec<String>,
}

/// A Postgres of the file.
pub struct Database {
    /// Its name in the file.
    pub service: String,
    /// None: it is provided. Otherwise its container runs, and this is why.
    pub reason: Option<Reason>,
    /// What a provided one needs.
    pub(crate) access: Option<DatabaseAccess>,
}

pub struct DatabaseAccess {
    pub user: Arc<str>,
    pub password: Arc<str>,
    pub database: Arc<str>,
    /// Extensions that only an administrator can create.
    pub extensions: &'static [&'static str],
    /// The names that lead to it inside of the app.
    pub names: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// Somebody wants it like this: a person, or the app.
    Chosen,
    NotManageable,
    /// Another one has the same user and the same database.
    SameLogin,
    DatabasesOff,
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Chosen => "chosen",
            Self::NotManageable => "not_manageable",
            Self::SameLogin => "same_login",
            Self::DatabasesOff => "databases_off",
        }
    }

    pub fn read(word: &str) -> Option<Self> {
        let all = [Self::Chosen, Self::NotManageable, Self::SameLogin, Self::DatabasesOff];
        all.into_iter().find(|reason| reason.as_str() == word)
    }
}

/// Something that a person is asked before the install.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Question {
    /// The `${NAME}` of the file.
    pub name: String,
    pub label: String,
    pub kind: Kind,
    pub choices: Vec<String>,
    pub default: Option<String>,
    /// It may stay empty.
    pub optional: bool,
    /// Left empty, one is made.
    pub generated: bool,
}

/// What is wrong with an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wrong {
    Missing,
    /// It has not the form that was asked for.
    Unfit,
    /// Nothing in the file has this name.
    Unknown,
}

impl Plan {
    /// Err: something stands in its way, or has still to be made.
    pub fn ready(self) -> Result<Ready, Box<Self>> {
        let open = !(self.errors.is_empty() && self.wrong.is_empty() && self.make.is_empty());
        if open || !self.addressed { Err(Box::new(self)) } else { Ok(Ready(self)) }
    }

    /// Err: what Docker Compose would refuse as well.
    pub fn of(text: &str, given: &Given<'_>) -> Result<Self, Finding> {
        let tree = Tree::read(text)?;
        let files = files(&tree, given);
        let Reading { mut file, mut values, refused } = Reading::of(text, &tree, given, files.as_ref())?;
        let mut errors: Vec<Finding> = refused.into_iter().collect();
        let release = release::put(&mut file, given, &mut errors);
        let all = values.all();
        let mut shape = Shape::of(text, &file, given, &all);
        let mut names = shape.names();
        values.follow(&mut names);
        values.decide(&names);
        let any = shape.services.iter().any(|s| s.env_file);
        let mut told = values.result(&names, any);
        if given.repository.is_some() {
            profiles(&file, given, &mut told);
        }
        shape.settled(given, &told, &names, any);
        errors.append(&mut shape.errors);
        let mut notes = std::mem::take(&mut shape.notes);
        let known = |name: &str| !given.hidden.contains(name) && !told.make.iter().any(|(made, _)| made == name);
        let built = Built::of(&shape, (&values, &known), given, &all, &mut notes, &mut errors);
        let gives = given.settings.map_or(&[][..], |settings| &settings.gives[..]);
        let gives = gives::of(gives, &built.services, &values, &names, &mut errors);

        let login = given.settings.and_then(|s| s.login.as_ref()).map(|login| {
            let value = |name: &str| {
                let known = !told.make.iter().any(|(made, _)| made == name);
                known.then(|| values.value(name, true).or_else(|| values.default(name).map(Into::into)))?
            };
            let filled = |text: &String| Some(values::filled(text, value).into_owned()).filter(|t| !t.is_empty());
            Login {
                user: login.user.as_ref().and_then(filled),
                password: login.password.as_ref().and_then(filled),
                note: login.note.clone(),
            }
        });
        let choices = |door: &Door| Web { service: door.service.to_string(), port: door.port, path: None };
        let addressed = shape.web.iter().all(|web| given.addresses.contains_key(&web.service));
        Ok(Self {
            services: built.services,
            volumes: built.volumes,
            databases: built.databases,
            web_choices: shape.choices.iter().map(choices).collect(),
            web: shape.web,
            questions: told.questions,
            variables: told.variables,
            notes: sorted(notes),
            errors: sorted(errors),
            wrong: told.wrong,
            make: told.make,
            keep: told.keep,
            login,
            gives,
            release,
            memory_bytes: built.memory_bytes,
            addressed,
        })
    }
}

/// The files with variables that lie beside the file.
pub(crate) fn files(tree: &Tree, given: &Given<'_>) -> Option<Files> {
    let kept = |name: &str| given.kept.contains_key(name);
    given.repository.map(|repository| Files::of(repository, file::names(tree), &file::env_files(tree), &kept))
}

/// The file, read with the values that its names have in the end.
pub(crate) struct Reading<'g> {
    pub file: File,
    values: Values<'g>,
    /// An answer stands where it cannot, so the file was read without any.
    refused: Option<Finding>,
}

impl<'g> Reading<'g> {
    pub fn of(text: &str, tree: &Tree, given: &'g Given<'g>, files: Option<&'g Files>) -> Result<Self, Finding> {
        let read = |values: &Values<'_>, answered: bool| {
            let value = |name: &str| values.value(name, answered);
            let settled = |name: &str| values.settled(name, answered);
            let beside = given.repository.zip(files);
            let beside = beside.map(|(repository, files)| Beside { repository, files, settled: &settled });
            File::read(tree, &value, beside)
        };
        let mut values = Values::new(given, files);
        let file = match read(&values, false) {
            Err(_) if values.without_profiles() => read(&values, false)?,
            file => file?,
        };
        let shape = Shape::of(text, &file, given, &BTreeMap::new());
        let first = shape.web.first().map(|web| web.service.as_str().into());
        let mut names = shape.names();
        values.follow(&mut names);
        values.learn(&shape.services, first, &names);
        // The file itself has been read already.
        let (file, refused) = match read(&values, true) {
            Ok(file) => (file, None),
            Err(finding) => (read(&values, false)?, Some(finding)),
        };
        Ok(Self { file, values, refused })
    }
}

/// Where each service has a profile, nothing starts by itself, and somebody has to say what does.
fn profiles(file: &File, given: &Given<'_>, told: &mut values::Told) {
    const NAME: &str = "COMPOSE_PROFILES";
    let mut choices: Vec<String> = Vec::new();
    for profile in file.services.iter().flat_map(|service| &service.profiles) {
        if !choices.iter().any(|known| **known == **profile) {
            choices.push(profile.to_string());
        }
    }
    if choices.is_empty() || file.services.iter().any(|service| service.start == Start::Yes) {
        return;
    }
    let answered = given.answers.get(NAME).or(given.kept.get(NAME)).is_some_and(|text| !text.is_empty());
    told.wrong.push((NAME.into(), if answered { Wrong::Unfit } else { Wrong::Missing }));
    told.questions.push(Question {
        name: NAME.into(),
        label: NAME.into(),
        kind: Kind::Choice,
        choices,
        default: None,
        optional: false,
        generated: false,
    });
}

/// In the order of the file, each one once: a shared volume says the same for all its services.
fn sorted(mut findings: Vec<Finding>) -> Vec<Finding> {
    findings.sort_by_key(|f| (f.place.is_none(), f.place));
    let mut known = HashSet::new();
    findings.retain(|f| known.insert((f.service.clone(), f.key.clone(), f.place, f.message.clone())));
    findings
}

pub(crate) enum Postgres {
    Provided(Access, postgres::Image),
    Own(Reason),
}

/// Which services start, which of them are provided, and which get an address.
pub(crate) struct Shape<'f> {
    pub services: Vec<&'f service::Service>,
    /// For each of them, when it is a Postgres.
    pub databases: Vec<Option<Postgres>>,
    pub web: Vec<Web>,
    choices: Vec<Door>,
    unclear: bool,
    notes: Vec<Finding>,
    errors: Vec<Finding>,
}

impl<'f> Shape<'f> {
    /// `all` are the values of the app, for services that take them from a file.
    fn of(text: &str, file: &'f File, given: &Given<'_>, all: &BTreeMap<String, Arc<str>>) -> Self {
        let mut services: Vec<_> = file.services.iter().filter(|s| s.start == Start::Yes).collect();
        // Far more than fit. That there are too many is said, and nobody needs the plan of them all.
        services.truncate(2 * SERVICES_MAX);
        let mut shape = Self {
            services,
            databases: Vec::new(),
            web: Vec::new(),
            choices: Vec::new(),
            unclear: false,
            notes: file.notes.clone(),
            errors: file.errors.clone(),
        };
        for service in file.services.iter().filter(|s| s.start != Start::Yes) {
            // Of a service that does not start only that is worth a word.
            let why = |n: &&Finding| matches!(n.code, Code::NotStarted | Code::Replaced | Code::NotNeeded);
            shape.notes.extend(service.notes.iter().filter(why).cloned());
        }
        shape.postgres(given, all);
        shape.addresses(text, file, given);
        shape
    }

    pub fn provided(&self, n: usize) -> bool {
        matches!(self.databases[n], Some(Postgres::Provided(..)))
    }

    fn postgres(&mut self, given: &Given<'_>, all: &BTreeMap<String, Arc<str>>) {
        let mut users: HashMap<&str, usize> = HashMap::new();
        for service in &self.services {
            let disks: HashSet<&str> = service.mounts.iter().filter_map(|m| m.volume.as_deref()).collect();
            disks.into_iter().for_each(|disk| *users.entry(disk).or_default() += 1);
        }
        let listed = given.settings.and_then(|s| s.managed.as_ref());
        let mut databases: Vec<Option<Postgres>> = self.services.iter().map(|_| None).collect();
        // Those that have a place come first: a new one has to give way to them.
        let mut order: Vec<usize> = (0..self.services.len()).collect();
        order.sort_by_key(|n| !given.placed.contains_key(&*self.services[*n].name));
        for n in order {
            let service = self.services[n];
            let kept = given.placed.get(&*service.name).copied();
            let provided = kept == Some(None);
            let finding = |message: String| Finding {
                service: Some(shown(&service.name)),
                key: None,
                place: Some(service.place),
                code: Code::NotManageable,
                message,
            };
            // One that is built has more in it, whatever it is called.
            let image = service.image.as_ref().filter(|_| service.build.is_none() && !service.is_built);
            let Some(image) = image.and_then(|(text, _)| postgres::image(text)) else {
                if provided {
                    let message = "The data of this service is in a Postgres that Oxarium provides, and this image is \
                                   something else. With another name the service begins without data";
                    self.errors.push(finding(message.into()));
                }
                continue;
            };
            let asked = given.managed.get(&*service.name).copied();
            if asked.is_some_and(|yes| kept.is_some_and(|reason| yes != reason.is_none())) {
                self.errors.push(Finding {
                    service: None,
                    key: Some(format!("managed.{}", shown(&service.name))),
                    place: None,
                    code: Code::NotAllowed,
                    message: "An update leaves a database where it is: the other place would be empty".into(),
                });
            }
            if let Some(Some(reason)) = kept {
                databases[n] = Some(Postgres::Own(reason));
                continue;
            }
            let chosen = asked.or_else(|| listed.map(|l| l.iter().any(|name| **name == *service.name)));
            if !provided {
                // Nobody has said anything about a file of one's own: it is proposed.
                let wanted = chosen.unwrap_or(!given.catalogue);
                if !wanted || !given.databases {
                    let reason = if wanted { Reason::DatabasesOff } else { Reason::Chosen };
                    databases[n] = Some(Postgres::Own(reason));
                    continue;
                }
            }
            let environment = environment(service, all);
            let value = |name: &str| environment.iter().find(|(known, _)| **known == *name).map(|(_, value)| value);
            let alone = service.mounts.iter().filter_map(|m| m.volume.as_deref()).all(|disk| users[disk] == 1);
            // Both names lead to one address, where only the user and the database tell them apart.
            let same = |access: &Access| {
                databases.iter().flatten().any(|other| match other {
                    Postgres::Provided(known, _) => known.user == access.user && known.database == access.database,
                    Postgres::Own(_) => false,
                })
            };
            let (why, reason) = match postgres::access(service, value, alone) {
                Ok(access) if same(&access) => {
                    ("Another Postgres of the file has the same user and the same database", Reason::SameLogin)
                }
                Ok(access) => {
                    databases[n] = Some(Postgres::Provided(access, image));
                    continue;
                }
                Err(why) => (why, Reason::NotManageable),
            };
            if provided || chosen.is_some() {
                self.errors.push(finding(format!("Oxarium cannot provide this Postgres. {why}")));
            } else {
                let message = format!("Oxarium cannot provide this Postgres. {why}, so its own container runs");
                self.notes.push(finding(message));
            }
            databases[n] = Some(Postgres::Own(reason));
        }
        self.databases = databases;
    }

    /// Whether another service waits until this one is `condition`.
    pub fn awaited(&self, n: usize, condition: service::Condition) -> bool {
        let name = &self.services[n].name;
        let mut waits = self.services.iter().flat_map(|s| &s.depends_on);
        waits.any(|d| d.service == *name && d.condition == condition)
    }

    /// Whether something that it waits for may not be ready yet when it starts: a container without a check.
    pub fn may_come_too_early(&self, n: usize) -> bool {
        self.services[n].depends_on.iter().any(|one| {
            let of = self.services.iter().position(|service| service.name == one.service);
            one.condition == service::Condition::Started && of.is_some_and(|of| !self.provided(of))
        })
    }

    fn addresses(&mut self, text: &str, file: &File, given: &Given<'_>) {
        if given.addon.is_some() {
            return;
        }
        let able: Vec<&service::Service> = (0..self.services.len())
            .filter(|n| !self.provided(*n) && !self.awaited(*n, service::Condition::Completed))
            .map(|n| self.services[n])
            .collect();
        let ports = |service: &service::Service| {
            let of_the_file = || given.dockerfile(service).map_or(Vec::new(), |from| from.ports().to_vec());
            given.image(service).map_or_else(of_the_file, |image| image.ports.clone())
        };
        let found = if given.catalogue {
            web::Doors::default()
        } else if given.repository.is_some() {
            web::of_a_repository(text, &able, &ports)
        } else {
            web::find(text, &able, &ports)
        };
        self.choices = found.choices;
        let Some(settled) = given.settings.and_then(|s| s.web.as_ref()) else {
            let web = |door: &Door| Web { service: door.service.to_string(), port: door.port, path: None };
            self.web = found.web.iter().map(web).collect();
            self.unclear = found.unclear;
            return;
        };
        for (n, web) in settled.iter().enumerate() {
            let position = self.services.iter().position(|s| *s.name == *web.service);
            let message = match position {
                Some(at) if self.provided(at) => "Oxarium provides this service, and a database has no web address",
                Some(_) if self.web.iter().any(|known| known.service == web.service) => {
                    "This service has an address already. It can have one"
                }
                Some(_) => {
                    self.web.push(web.clone());
                    continue;
                }
                None if file.services.iter().any(|s| *s.name == *web.service) => "This service is not started",
                None => "No service of the compose file has this name",
            };
            self.errors.push(about(&format!("web[{n}].service"), message));
        }
    }

    /// The names that matter: of a provided database only those that say who may come in.
    fn names(&self) -> Names {
        let mut names = Names::default();
        for (n, service) in self.services.iter().enumerate() {
            let provided = self.provided(n);
            if !provided {
                names.add(&service.uses);
            }
            for arg in service.build.iter().flat_map(|build| &build.args) {
                names.add(&arg.uses);
            }
            for variable in &service.environment {
                if !provided || postgres::ACCESS.contains(&&*variable.name) {
                    names.add(&variable.uses);
                }
                if let Some(name) = variable.whole().filter(|_| guess::sets_a_password(&variable.name)) {
                    names.password(name, provided);
                }
            }
        }
        names
    }

    /// What the settings and the answers leave open.
    fn settled(&mut self, given: &Given<'_>, told: &values::Told, names: &Names, any: bool) {
        let open = |key: String, message: &str| Finding {
            service: None,
            key: Some(key),
            place: None,
            code: Code::NeedsAnswer,
            message: message.into(),
        };
        if self.unclear {
            let message = if self.choices.is_empty() {
                "Nothing says at which port the web page answers. Name the service and its port"
            } else {
                "Several services publish a port. Which one is the web page?"
            };
            self.errors.push(open("web".into(), message));
        }
        for (name, wrong) in &told.wrong {
            let message = match wrong {
                Wrong::Missing => "This needs an answer",
                Wrong::Unfit => "This answer does not have the form that is asked for",
                Wrong::Unknown => continue,
            };
            self.errors.push(open(format!("values.{name}"), message));
        }
        for (service, database) in self.services.iter().zip(&self.databases) {
            // Its image would not start without one either.
            let empty = matches!(database, Some(Postgres::Provided(access, _)) if access.password.is_empty());
            let name = postgres::password(service).filter(|_| empty).and_then(|v| v.open().next());
            let name = name.filter(|name| !given.hidden.contains(*name));
            if let Some(name) = name.filter(|name| !told.wrong.iter().any(|(known, _)| known == name)) {
                let message = "This is the password of a database, and it cannot be empty";
                self.errors.push(open(format!("values.{name}"), message));
            }
        }
        let postgres = |name: &str| {
            let at = self.services.iter().position(|s| *s.name == *name);
            at.is_some_and(|at| self.databases[at].is_some())
        };
        let message = "Oxarium provides a plain Postgres only: the images `postgres` and `pgvector/pgvector`";
        let mut errors = Vec::new();
        for name in given.managed.iter().filter(|(_, yes)| **yes).map(|(name, _)| name).filter(|n| !postgres(n)) {
            let key = Some(format!("managed.{}", shown(name)));
            errors.push(Finding {
                service: None,
                key,
                place: None,
                code: Code::NotManageable,
                message: message.into(),
            });
        }
        let Some(settings) = given.settings else {
            self.errors.append(&mut errors);
            return;
        };
        for name in settings.managed.iter().flatten().filter(|name| !postgres(name)) {
            // What somebody has turned off need not be right.
            if given.managed.get(name) != Some(&false) {
                let finding = about(&format!("managed.{name}"), message);
                errors.push(Finding { code: Code::NotManageable, ..finding });
            }
        }
        for (name, source) in &settings.values {
            if !any && !names.has(name) {
                let finding = about(&format!("values.{name}"), "The compose file does not use this name");
                self.notes.push(Finding { code: Code::NotFollowed, ..finding });
            }
            let Source::Value(text) = source else { continue };
            if given.addon.is_none()
                && values::named(text).any(|service| !self.web.iter().any(|web| web.service == service))
            {
                let message = "`${url.…}` and `${host.…}` name a service that `web` lists";
                errors.push(about(&format!("values.{name}.value"), message));
            }
        }
        self.errors.append(&mut errors);
    }
}

/// The variables of a service: its own, and below them those of a file that is not here.
pub(crate) fn environment(service: &service::Service, all: &BTreeMap<String, Arc<str>>) -> Vec<(Arc<str>, Arc<str>)> {
    let own: HashSet<&str> = service.environment.iter().map(|v| &*v.name).collect();
    let from_file = all.iter().filter(|(name, _)| service.env_file && !own.contains(name.as_str()));
    let mut environment: Vec<_> = from_file.map(|(name, value)| (name.as_str().into(), value.clone())).collect();
    let own = service.environment.iter().filter_map(|v| Some((v.name.clone(), v.value.clone()?)));
    environment.extend(own);
    environment
}
