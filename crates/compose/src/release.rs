//! What has to run once before a service starts in a new version, such as the migrations of its database. The documents
//! of a project have people do it by hand (`docker compose run api alembic upgrade head`). Here it is a service of its
//! own, as if the file had it: with the image, the variables and the disks of the one that waits for it.

use std::collections::HashSet;
use std::sync::Arc;

use crate::file::File;
use crate::finding::Finding;
use crate::plan::Given;
use crate::postgres;
use crate::service::{Condition, Dependency, Service, Start};
use crate::settings::about;

/// The most of them in one app.
pub(crate) const MOST: usize = 10;

#[derive(Clone, PartialEq, Eq)]
pub struct Release {
    /// Who waits for it, by its name in the file.
    pub service: String,
    /// One line, as somebody types it in a terminal of the container.
    pub command: String,
}

/// Puts them into the file. What the settings say counts in place of what the documents of the repository do.
pub(crate) fn put(file: &mut File, given: &Given<'_>, errors: &mut Vec<Finding>) -> Vec<Release> {
    let said = given.settings.and_then(|settings| settings.release.as_ref());
    let found = given.repository.iter().flat_map(|repository| &repository.release);
    let found = found.map(|(service, command)| Release { service: service.clone(), command: command.clone() });
    let all: Vec<Release> = said.map_or_else(|| found.take(MOST).collect(), Vec::clone);
    let mut put = Vec::new();
    for one in all {
        let at = file.services.iter().position(|service| *service.name == *one.service && service.before.is_none());
        let is_database = |service: &Service| {
            let image = service.image.as_ref().filter(|_| !service.is_built && service.build.is_none());
            image.is_some_and(|(image, _)| postgres::image(image).is_some())
        };
        let message = match at.map(|at| &file.services[at]) {
            None => "No service of the compose file has this name",
            Some(service) if is_database(service) => "Nothing can run before a database starts",
            Some(service) if service.start != Start::Yes => continue,
            Some(_) => "",
        };
        let Some(at) = at.filter(|_| message.is_empty()) else {
            if said.is_some() {
                errors.push(about(&format!("release.{}", one.service), message));
            }
            continue;
        };
        let held = held_by(file, at);
        let job = job(file, at, &held, &one.command);
        for at in held {
            file.services[at].depends_on.push(Dependency {
                service: job.name.clone(),
                condition: Condition::Completed,
                required: true,
                place: job.place,
            });
        }
        // Behind it: the first service of what is added to a project has the name that it was given there.
        file.services.insert(at + 1, job);
        put.push(one);
    }
    put
}

/// Who waits for what runs before the service at `at`: it does, and so do all others that run the same image, such as
/// its workers. Those that have to be ready before it are ready before that as well.
fn held_by(file: &File, at: usize) -> Vec<usize> {
    let service = &file.services[at];
    let waits = below(file, vec![&*service.name]).into_iter().flat_map(|name| needs(file, name));
    let ready = below(file, waits.filter(|one| one.condition != Condition::Started).map(|one| &*one.service).collect());
    let is_held = |(n, other): (usize, &Service)| {
        let waits = other.start == Start::Yes && other.before.is_none() && !ready.contains(&*other.name);
        (n == at || (waits && is_alike(service, other))).then_some(n)
    };
    file.services.iter().enumerate().filter_map(is_held).collect()
}

/// These services, and all that they wait for.
fn below<'f>(file: &'f File, mut names: Vec<&'f str>) -> HashSet<&'f str> {
    let mut all = HashSet::new();
    while let Some(name) = names.pop() {
        if all.insert(name) {
            names.extend(needs(file, name).iter().map(|one| &*one.service));
        }
    }
    all
}

/// What the service of this name waits for.
fn needs<'f>(file: &'f File, name: &str) -> &'f [Dependency] {
    let service = file.services.iter().find(|service| *service.name == *name);
    service.map(|service| &service.depends_on[..]).unwrap_or_default()
}

/// Whether two services run the same image, or what is built with the same Dockerfile.
fn is_alike(one: &Service, other: &Service) -> bool {
    fn built(service: &Service) -> Option<(&str, &str, Option<&str>)> {
        service.build.as_ref().map(|build| (&*build.context, &*build.dockerfile, build.inline.as_deref()))
    }
    fn image(service: &Service) -> Option<&str> {
        service.image.as_ref().map(|(image, _)| &**image).filter(|image| !image.is_empty())
    }
    let same = built(one).is_some() && built(one) == built(other);
    same || (image(one).is_some() && image(one) == image(other))
}

/// `held`: who waits for it.
fn job(file: &File, at: usize, held: &[usize], command: &str) -> Service {
    let service = &file.services[at];
    let mut name = format!("{}-release", service.name);
    while file.services.iter().any(|other| *other.name == *name) {
        name.push_str("-1");
    }
    let waiting = waiting_for(file, held.iter().map(|n| &*file.services[*n].name).collect());
    let mut depends_on: Vec<Dependency> = Vec::new();
    let (mut open, mut looked_at) = (service.depends_on.iter().collect::<Vec<_>>(), HashSet::new());
    while let Some(one) = open.pop() {
        if !waiting.contains(&*one.service) {
            if depends_on.iter().all(|known| known.service != one.service) {
                depends_on.push(one.clone());
            }
        } else if looked_at.insert(&one.service) {
            // It starts later than this. What it waits for itself does not.
            open.extend(needs(file, &one.service));
        }
    }
    // Whoever does it by hand does it when everything else runs: it waits for all that keeps data here, and as long as
    // that has a check of its own, until it is well.
    for other in file.services.iter().filter(|other| other.start == Start::Yes && !waiting.contains(&*other.name)) {
        let is_store = other.image.is_some() && !other.is_built && other.build.is_none() && !other.mounts.is_empty();
        let is_store = is_store && other.restart.as_deref() != Some("no");
        let known = depends_on.iter().position(|one| one.service == other.name);
        let is_checked = other.health.as_ref().is_some_and(|health| !health.off && health.test.is_some());
        let condition = if is_checked { Condition::Healthy } else { Condition::Started };
        match known {
            Some(known) if is_checked && depends_on[known].condition == Condition::Started => {
                depends_on[known].condition = condition;
            }
            None if is_store => {
                depends_on.push(Dependency {
                    service: other.name.clone(),
                    condition,
                    required: true,
                    place: service.place,
                });
            }
            _ => {}
        }
    }
    Service {
        name: name.into(),
        before: Some(service.name.clone()),
        entrypoint: Some(words(command)),
        command: None,
        depends_on,
        hostname: None,
        names: Vec::new(),
        ports: Vec::new(),
        expose: Vec::new(),
        labelled: None,
        hosts: Vec::new(),
        health: None,
        restart: Some("no".to_owned()),
        asked: Vec::new(),
        notes: Vec::new(),
        errors: Vec::new(),
        ..service.clone()
    }
}

/// These services, and all that start after one of them.
fn waiting_for<'f>(file: &'f File, mut waiting: HashSet<&'f str>) -> HashSet<&'f str> {
    loop {
        let before = waiting.len();
        for service in &file.services {
            if service.depends_on.iter().any(|one| waiting.contains(&*one.service)) {
                waiting.insert(&service.name);
            }
        }
        if waiting.len() == before {
            return waiting;
        }
    }
}

/// An image may have no shell. Only what needs one goes through it.
fn words(command: &str) -> Vec<Arc<str>> {
    const BUILT_IN: [&str; 8] = [".", "cd", "command", "eval", "exec", "export", "set", "source"];
    let plain = |c: char| c.is_ascii_alphanumeric() || " -_./:=@,+%".contains(c);
    let mut words = command.split_ascii_whitespace();
    let is_program = words.next().is_some_and(|first| !first.contains('=') && !BUILT_IN.contains(&first));
    if is_program && command.chars().all(plain) {
        return command.split_ascii_whitespace().map(Into::into).collect();
    }
    ["/bin/sh", "-c", command].map(Into::into).to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shell_only_for_what_needs_one() {
        for (command, wanted) in [
            ("bash scripts/prestart.sh", &["bash", "scripts/prestart.sh"][..]),
            ("python  manage.py migrate --noinput", &["python", "manage.py", "migrate", "--noinput"]),
            ("a && b", &["/bin/sh", "-c", "a && b"]),
            ("A=1 b", &["/bin/sh", "-c", "A=1 b"]),
            ("node x.js 'a b'", &["/bin/sh", "-c", "node x.js 'a b'"]),
            (". ./x.sh", &["/bin/sh", "-c", ". ./x.sh"]),
        ] {
            assert_eq!(words(command).iter().map(|word| &**word).collect::<Vec<_>>(), wanted, "{command}");
        }
    }
}
