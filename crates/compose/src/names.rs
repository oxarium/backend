//! The names of a service: the short one that Oxarium gives it, and those that lead to it inside of
//! the app.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use crate::service::Service;

/// It is part of the service's web address.
const LONGEST: usize = 20;
/// Names of one service inside of the app.
const MOST: usize = 32;

/// A name for each service: small letters, digits and `-`, a letter first. `known` has those that
/// services have already, by their names in the file: they stay. In a project that they are added to as
/// `addon` the first one is called so, and the names of the others begin with it.
pub(crate) fn short<'s>(
    services: impl Iterator<Item = &'s str>,
    known: &BTreeMap<String, String>,
    addon: Option<&str>,
) -> Vec<String> {
    let mut taken: HashSet<String> = known.values().cloned().collect();
    let mut name = |(at, service): (usize, &str)| {
        if let Some(name) = known.get(service) {
            return name.clone();
        }
        let base = match addon {
            Some(addon) if at == 0 => addon.to_owned(),
            Some(addon) => plain(&format!("{addon}-{service}")),
            None => plain(service),
        };
        let mut number = 1;
        while !taken.insert(numbered(&base, number)) {
            number += 1;
        }
        numbered(&base, number)
    };
    services.enumerate().map(&mut name).collect()
}

/// A name that a service can have, after `text`. The first one has no `number`: `redis`, `redis-2`.
pub fn service_name(text: &str, number: usize) -> String {
    numbered(&plain(text), number)
}

fn numbered(base: &str, number: usize) -> String {
    if number < 2 {
        return base.to_owned();
    }
    let end = format!("-{number}");
    let kept = &base[..base.len().min(LONGEST.saturating_sub(end.len()))];
    format!("{}{end}", kept.trim_end_matches('-'))
}

/// The names of a service that is added to a project: first the one that it has there, and after it those by which
/// the others of its file know it, if there are others.
pub(crate) fn added(names: &mut Vec<String>, own: &str, others: bool) {
    names.retain(|name| others && !name.eq_ignore_ascii_case(own));
    names.truncate(MOST - 1);
    names.insert(0, own.to_owned());
}

fn plain(service: &str) -> String {
    let mut name = String::new();
    for sign in service.chars() {
        let sign = if sign.is_ascii_alphanumeric() { sign.to_ascii_lowercase() } else { '-' };
        if name.is_empty() && sign.is_ascii_digit() {
            name.push('s');
        }
        if sign != '-' || !(name.is_empty() || name.ends_with('-')) {
            name.push(sign);
        }
    }
    name.truncate(LONGEST);
    name.truncate(name.trim_end_matches('-').len());
    if name.is_empty() { "service".into() } else { name }
}

/// The names that lead to each service inside of the app: a service's own name goes before a second
/// one that another service asks for. Beside them each service that did not get all of its names.
pub(crate) fn inside(services: &[&Service]) -> (Vec<Vec<String>>, BTreeSet<usize>) {
    // Names have no capitals and small letters of their own.
    let mut taken: HashMap<String, usize> = HashMap::new();
    let mut names: Vec<Vec<String>> = vec![Vec::new(); services.len()];
    let mut lost = BTreeSet::new();
    let mut take = |n: usize, name: &Arc<str>| {
        let of = *taken.entry(name.to_ascii_lowercase()).or_insert(n);
        if !fits(name) || of != n || names[n].len() == MOST {
            lost.insert(n);
        } else if !names[n].iter().any(|known| **known == **name) {
            names[n].push(name.to_string());
        }
    };
    for (n, service) in services.iter().enumerate() {
        take(n, &service.name);
    }
    for (n, service) in services.iter().enumerate() {
        service.names.iter().chain(&service.hostname).for_each(|name| take(n, name));
    }
    for service in services {
        for (to, alias) in &service.links {
            if let Some(n) = services.iter().position(|s| s.name == *to) {
                take(n, alias);
            }
        }
    }
    (names, lost)
}

fn fits(name: &str) -> bool {
    let fits = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-');
    name.len() <= 253
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name.bytes().all(fits)
        && !name.eq_ignore_ascii_case("localhost")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_names() {
        let known = BTreeMap::from([("Old_One".to_owned(), "db".to_owned()), ("gone".to_owned(), "web".to_owned())]);
        let services = [
            "db",
            "Old_One",
            "web",
            "My_App.v2",
            "evolution-api-database",
            "evolution-api-database-2",
            "2fauth",
            "_-_",
            "a__b--",
        ];
        assert_eq!(
            short(services.into_iter(), &known, None),
            [
                "db-2",
                "db",
                "web-2",
                "my-app-v2",
                "evolution-api-databa",
                "evolution-api-data-2",
                "s2fauth",
                "service",
                "a-b"
            ]
        );
        let known = BTreeMap::from([("store".to_owned(), "queue-old".to_owned())]);
        let services = ["broker", "store", "Keeper", "a-very-long-name", "a-very-long-name-2"];
        assert_eq!(
            short(services.into_iter(), &known, Some("queue")),
            ["queue", "queue-old", "queue-keeper", "queue-a-very-long-na", "queue-a-very-long-2"]
        );
    }

    #[test]
    fn a_name_after_a_text() {
        let names = |text: &str| [1, 2, 10].map(|number| service_name(text, number));
        assert_eq!(names("redis"), ["redis", "redis-2", "redis-10"]);
        assert_eq!(
            names("2-a-very-long-name-of-one"),
            ["s2-a-very-long-name", "s2-a-very-long-nam-2", "s2-a-very-long-na-10"]
        );
    }

    #[test]
    fn names_beside_others() {
        let names = |own: &str, others: bool| {
            let mut names = vec!["Broker".to_owned(), "mq".to_owned()];
            added(&mut names, own, others);
            names
        };
        assert_eq!(names("queue", false), ["queue"]);
        assert_eq!(names("queue", true), ["queue", "Broker", "mq"]);
        assert_eq!(names("broker", true), ["broker", "mq"]);
        let mut many: Vec<_> = (0..MOST).map(|n| format!("n{n}")).collect();
        added(&mut many, "queue", true);
        assert_eq!((many.len(), many[0].as_str()), (MOST, "queue"));
    }
}
