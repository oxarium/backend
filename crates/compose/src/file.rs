//! A compose file with its types: the services, and what they share.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use crate::access::{Asked, Beside, Found, Path, Reader};
use crate::finding::{Code, Finding, Place, shown};
use crate::interpolate::{How, NAME_MAX, Use, Values};
use crate::order;
use crate::service::{self, Service, Start};
use crate::yaml::{Entry, Id, Tree, Value};

/// About a config whose text is somewhere else.
const NOT_HERE: &str = "This file is not here. Write its text under `configs`, with `content`";

pub(crate) struct File {
    pub services: Vec<Service>,
    /// About the file, not about one service.
    pub notes: Vec<Finding>,
    pub errors: Vec<Finding>,
}

/// Something at the top of the file that services name: a volume, a network, a config, a secret.
#[derive(Default)]
pub(crate) struct Shared {
    /// `name:` of a volume.
    pub name: Option<Arc<str>>,
    /// The text of a config or a secret.
    pub content: Option<Arc<str>>,
    /// The names that matter once a service uses it, and what is to be said then.
    pub uses: Vec<Use>,
    pub asked: Vec<Asked>,
    pub notes: Vec<Finding>,
    pub errors: Vec<Finding>,
}

/// Everything of one kind, by its key.
pub(crate) type Section<'t> = HashMap<&'t str, Shared>;

#[derive(Default)]
pub(crate) struct Sections<'t> {
    pub volumes: Section<'t>,
    pub networks: Section<'t>,
    pub configs: Section<'t>,
    pub secrets: Section<'t>,
}

/// The names of the services in a file of which nothing has been checked yet.
pub(crate) fn names(tree: &Tree) -> HashSet<String> {
    let Value::Map(top) = tree.value(tree.root()) else { return HashSet::new() };
    match top.iter().find(|entry| &*entry.key == "services").map(|entry| tree.value(entry.value)) {
        Some(Value::Map(services)) => services.iter().map(|entry| entry.key.to_string()).collect(),
        _ => HashSet::new(),
    }
}

/// The files with variables that the services take, as the file has them.
pub(crate) fn env_files(tree: &Tree) -> Vec<&str> {
    let entry = |id: Id, key: &str| match tree.value(id) {
        Value::Map(map) => map.iter().find(|entry| &*entry.key == key).map(|entry| entry.value),
        _ => None,
    };
    let text = |id: Id| match tree.value(id) {
        Value::Text(text) => Some(&**text),
        _ => None,
    };
    let Some(Value::Map(services)) = entry(tree.root(), "services").map(|id| tree.value(id)) else {
        return Vec::new();
    };
    let mut files = Vec::new();
    for service in services.iter() {
        let Some(id) = entry(service.value, "env_file") else { continue };
        match tree.value(id) {
            Value::List(list) => {
                files.extend(list.iter().filter_map(|item| text(entry(*item, "path").unwrap_or(*item))));
            }
            _ => files.extend(text(id)),
        }
    }
    files
}

impl File {
    pub fn read<'v>(tree: &Tree, values: &'v Values<'v>, beside: Option<Beside<'v>>) -> Result<Self, Finding> {
        let mut r = Reader::new(tree, values, beside)?;
        let mut services = None;
        let mut shared = Sections::default();
        for entry in r.map(tree.root(), &Path::TOP)? {
            let path = Path::TOP.key(&entry.key);
            match &*entry.key {
                "services" => services = Some(entry),
                "volumes" => shared.volumes = section(&mut r, entry, volume)?,
                "networks" => shared.networks = section(&mut r, entry, network)?,
                "configs" => shared.configs = section(&mut r, entry, |r, e, p| content(r, e, p, true))?,
                "secrets" => shared.secrets = section(&mut r, entry, |r, e, p| content(r, e, p, false))?,
                "name" | "version" => {
                    r.text(entry.value, &path)?;
                }
                "include" if r.given(entry.value) => {
                    let (code, message) = match r.beside {
                        Some(_) => {
                            (Code::NotAllowed, "Other compose files are not read. Write their services into this one")
                        }
                        None => {
                            (Code::FileNotHere, "Other compose files are not here. Write their services into this one")
                        }
                    };
                    r.error(code, &path, entry.place, message);
                }
                "models" | "jobs" if r.given(entry.value) => {
                    r.error(
                        Code::NotAllowed,
                        &path,
                        entry.place,
                        "Oxarium has nothing for this part of a compose file",
                    );
                }
                "include" | "models" | "jobs" => {}
                key if key.starts_with("x-") => {}
                _ => return Err(r.unknown(entry, &path)),
            }
        }
        r.uses.clear();
        let Some(services) = services else {
            return Err(r.refused(&Path::TOP, tree.place(tree.root()), "There are no `services` in this file"));
        };
        let (notes, errors) = (std::mem::take(&mut r.notes), std::mem::take(&mut r.errors));
        let path = Path::TOP.key("services");
        let mut read = Vec::new();
        for entry in r.map(services.value, &path)? {
            named(&r, entry, &path)?;
            read.push(service::read(&mut r, entry, &shared)?);
        }
        r.whole()?;
        let file = Self { services: read, notes, errors };
        file.depend(&r)?;
        Ok(file)
    }

    /// Every service that another one waits for is there, and nobody waits in a circle.
    fn depend(&self, r: &Reader<'_, '_>) -> Result<(), Finding> {
        let refused = |service: &Service, place: Place, message: String| {
            let path = Path::TOP.key("depends_on");
            Finding { service: Some(shown(&service.name)), ..r.refused(&path, place, message) }
        };
        let all: HashMap<&str, Start> = self.services.iter().map(|s| (&*s.name, s.start)).collect();
        let started: Vec<&Service> = self.services.iter().filter(|s| s.start == Start::Yes).collect();
        for service in &started {
            for other in &service.depends_on {
                let message = match all.get(&*other.service) {
                    Some(Start::Yes | Start::None) => continue,
                    Some(Start::Profile) if !other.required => continue,
                    Some(Start::Profile) => {
                        format!("It waits for `{}`, which has a profile and is not started", shown(&other.service))
                    }
                    None => "It waits for a service that is not in the file".into(),
                };
                return Err(refused(service, other.place, message));
            }
        }
        let names: Vec<&str> = started.iter().map(|s| &*s.name).collect();
        order::waves(&names, |n| started[n].depends_on.iter().map(|d| &*d.service)).map(drop).map_err(|n| {
            let place = started[n].depends_on.first().map_or(started[n].place, |d| d.place);
            refused(started[n], place, "The services wait for each other in a circle".into())
        })
    }
}

/// `^[a-zA-Z0-9._-]+$`
fn named(r: &Reader<'_, '_>, entry: &Entry, path: &Path<'_>) -> Result<(), Finding> {
    let fits = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-');
    if entry.key.is_empty() || !entry.key.bytes().all(fits) {
        let message = "A name has letters, digits, `.`, `_` and `-` only";
        return Err(r.refused(&path.key(&entry.key), entry.place, message));
    }
    Ok(())
}

fn section<'t, 'v>(
    r: &mut Reader<'t, 'v>,
    entry: &'t Entry,
    read: impl Fn(&mut Reader<'t, 'v>, &'t Entry, &Path<'_>) -> Result<Shared, Finding>,
) -> Result<Section<'t>, Finding> {
    let path = Path::TOP.key(&entry.key);
    let (notes, errors) = (std::mem::take(&mut r.notes), std::mem::take(&mut r.errors));
    let mut section = Section::new();
    for entry in r.map(entry.value, &path)? {
        named(r, entry, &path)?;
        r.uses.clear();
        let mut one = read(r, entry, &path.key(&entry.key))?;
        one.uses = std::mem::take(&mut r.uses);
        one.asked = std::mem::take(&mut r.asked);
        one.notes = std::mem::take(&mut r.notes);
        one.errors = std::mem::take(&mut r.errors);
        section.insert(&entry.key, one);
    }
    (r.notes, r.errors) = (notes, errors);
    Ok(section)
}

/// `external: true`, or the old form `external: { name: … }`.
fn external(r: &mut Reader<'_, '_>, entry: &Entry, path: &Path<'_>) -> Result<(bool, Option<Arc<str>>), Finding> {
    if let Value::Map(map) = r.tree.value(entry.value) {
        let mut name = None;
        for entry in map {
            let path = path.key(&entry.key);
            match &*entry.key {
                "name" => name = Some(r.text(entry.value, &path)?),
                _ => return Err(r.unknown(entry, &path)),
            }
        }
        return Ok((true, name));
    }
    Ok((r.yes(entry.value, path)?.unwrap_or(false), None))
}

fn volume<'t>(r: &mut Reader<'t, '_>, entry: &'t Entry, path: &Path<'_>) -> Result<Shared, Finding> {
    let mut volume = Shared::default();
    if let Value::Null = r.tree.value(entry.value) {
        return Ok(volume);
    }
    for entry in r.map(entry.value, path)? {
        let path = path.key(&entry.key);
        match &*entry.key {
            "name" => volume.name = Some(r.text(entry.value, &path)?),
            "driver" => {
                let driver = r.text(entry.value, &path)?;
                if !matches!(&*driver, "" | "local") {
                    let message = "A volume is a folder of this server here. It cannot have another driver";
                    r.error(Code::NotAllowed, &path, entry.place, message);
                }
            }
            "driver_opts" => {
                let mut server = false;
                let mut given = false;
                for option in r.map(entry.value, &path)? {
                    let path = path.key(&option.key);
                    let value = r.text_or_number(option.value, &path)?;
                    given |= !value.is_empty();
                    server |= &*option.key == "device" && value.starts_with('/');
                }
                if server {
                    r.error(Code::HostPath, &path, entry.place, "A folder of the server cannot be a volume of an app");
                } else if given {
                    let message = "A volume is a folder of this server here. It takes no options";
                    r.error(Code::NotAllowed, &path, entry.place, message);
                }
            }
            "external" => {
                let (external, name) = external(r, entry, &path)?;
                volume.name = volume.name.or(name);
                if external {
                    let message = "This volume is not here: the app begins with an empty one";
                    r.note(Code::NotFollowed, &path, entry.place, message);
                }
            }
            "labels" => {}
            key if key.starts_with("x-") => {}
            _ => return Err(r.unknown(entry, &path)),
        }
    }
    Ok(volume)
}

fn network<'t>(r: &mut Reader<'t, '_>, entry: &'t Entry, path: &Path<'_>) -> Result<Shared, Finding> {
    if let Value::Null = r.tree.value(entry.value) {
        return Ok(Shared::default());
    }
    for entry in r.map(entry.value, path)? {
        let path = path.key(&entry.key);
        match &*entry.key {
            "external" => {
                if external(r, entry, &path)?.0 {
                    let message = "Nothing outside of this app is reached through this network";
                    r.note(Code::NotFollowed, &path, entry.place, message);
                }
            }
            "internal" => {
                if r.yes(entry.value, &path)? == Some(true) {
                    let message = "The services can still reach the internet";
                    r.note(Code::NotFollowed, &path, entry.place, message);
                }
            }
            "driver" => {
                if !matches!(&*r.text(entry.value, &path)?, "" | "bridge" | "overlay") {
                    let message = "All services of the app are in one network of their own";
                    r.note(Code::NotFollowed, &path, entry.place, message);
                }
            }
            "name" | "driver_opts" | "ipam" | "enable_ipv4" | "enable_ipv6" | "attachable" | "labels" => {}
            key if key.starts_with("x-") => {}
            _ => return Err(r.unknown(entry, &path)),
        }
    }
    Ok(Shared::default())
}

/// The value with the text of a secret that is not here: `db_password` has the one of `DB_PASSWORD`.
fn of_secret(r: &mut Reader<'_, '_>, name: &str) -> Arc<str> {
    let fits = |c: char| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' };
    let mut name: String = name.chars().map(fits).collect();
    if name.starts_with(|c: char| c.is_ascii_digit()) {
        name.insert_str(0, "SECRET_");
    }
    name.truncate(NAME_MAX);
    r.value_or_question(&name, How::Secret)
}

/// A config, or a secret. Only a config may have its text in the file, and only a secret is asked for: nobody puts one
/// into a repository, or into a text for others.
fn content<'t>(r: &mut Reader<'t, '_>, entry: &'t Entry, path: &Path<'_>, config: bool) -> Result<Shared, Finding> {
    let mut shared = Shared::default();
    let mut from = 0;
    let secret = entry.key.clone();
    for entry in r.map(entry.value, path)? {
        let path = path.key(&entry.key);
        match &*entry.key {
            "content" if config => {
                from += 1;
                shared.content = Some(r.text(entry.value, &path)?);
            }
            "environment" => {
                from += 1;
                let name = r.text(entry.value, &path)?;
                let how = if config { How::Required(String::new()) } else { How::Secret };
                shared.content = Some(r.value_or_question(&name, how));
            }
            "file" => {
                from += 1;
                let (named, uses) = r.text_apart(entry.value, &path)?;
                let beside = r.beside.filter(|beside| config || beside.repository.path(&named).is_some());
                let Some(beside) = beside else {
                    if config {
                        r.error(Code::FileNotHere, &path, entry.place, NOT_HERE);
                    } else {
                        shared.content = Some(of_secret(r, &secret));
                    }
                    continue;
                };
                match r.look(beside, (&named, None), &path, entry.place) {
                    Some(Found::Folder(_) | Found::Nothing) if !config => {
                        // The names in its path matter to nobody then.
                        shared.content = Some(of_secret(r, &secret));
                        continue;
                    }
                    Some(Found::File(file)) => shared.content = Some(file.text.as_str().into()),
                    Some(_) if !r.waits(entry.value) => {
                        let message = "The repository does not have this file. With `environment` in the place of \
                                       `file` its text comes from a value of the app";
                        r.error(Code::FileMissing, &path, entry.place, message);
                    }
                    _ => {}
                }
                r.uses.extend(uses);
            }
            "external" => {
                if external(r, entry, &path)?.0 {
                    from += 1;
                    if config {
                        r.error(Code::FileNotHere, &path, entry.place, NOT_HERE);
                    } else {
                        shared.content = Some(of_secret(r, &secret));
                    }
                }
            }
            "driver" if r.given(entry.value) => {
                from += 1;
                r.error(Code::NotAllowed, &path, entry.place, "Oxarium has no drivers for secrets");
            }
            "template_driver" if r.given(entry.value) => {
                r.error(Code::NotAllowed, &path, entry.place, "Oxarium fills in `${NAME}` only");
            }
            "name" | "labels" | "driver" | "driver_opts" | "template_driver" => {}
            key if key.starts_with("x-") => {}
            _ => return Err(r.unknown(entry, &path)),
        }
    }
    match from {
        0 => Err(r.refused(path, entry.place, "Nothing says where its text comes from")),
        1 => Ok(shared),
        _ => Err(r.refused(path, entry.place, "Its text can come from one place only")),
    }
}
