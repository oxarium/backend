//! A compose file with its types: the services, and what they share.

use std::collections::HashMap;
use std::sync::Arc;

use crate::access::{Path, Reader};
use crate::finding::{Code, Finding, Place, shown};
use crate::interpolate::{How, Use, Values};
use crate::order;
use crate::service::{self, Service, Start};
use crate::yaml::{Entry, Tree, Value};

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

impl File {
    pub fn read<'v>(tree: &Tree, values: &'v Values<'v>) -> Result<Self, Finding> {
        let mut r = Reader::new(tree, values)?;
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
                    let message = "Other compose files are not here. Write their services into this one";
                    r.error(Code::FileNotHere, &path, entry.place, message);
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

/// A config, or a secret. Only a config may have its text in the file.
fn content<'t>(r: &mut Reader<'t, '_>, entry: &'t Entry, path: &Path<'_>, config: bool) -> Result<Shared, Finding> {
    let mut shared = Shared::default();
    let mut from = 0;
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
                let value = r.value_of(&name);
                let how = if value.is_some() { How::Set } else { How::Required(String::new()) };
                shared.content = Some(value.unwrap_or_else(|| "".into()));
                r.uses.push(Use { name: name.to_string(), how });
            }
            "file" => {
                from += 1;
                r.text_apart(entry.value, &path)?;
                let message = "This file is not here. Write its text under `configs`, with `content`";
                r.error(Code::FileNotHere, &path, entry.place, message);
            }
            "external" => {
                if external(r, entry, &path)?.0 {
                    from += 1;
                    let message = "This file is not here. Write its text under `configs`, with `content`";
                    r.error(Code::FileNotHere, &path, entry.place, message);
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
