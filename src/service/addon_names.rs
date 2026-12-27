//! The names that a project has for an add-on (contract addons.md "Variables"). The catalogue gives `REDIS_URL`, and
//! the code may read `CACHE_HOST` and `CACHE_PASSWORD`: each such name is a variable beside those of the catalogue,
//! with a part of the same address. Somebody says them, or the builder has found them in the code
//! ([`crate::compute::needs`]).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::compute::needs::{Names, Wants, is_address, is_name, is_part};
use crate::error::FieldError;
use crate::service::addon_variables::Keys;
use crate::validation::is_variable_key;

/// An address in its parts, each as it stands there: the catalogue puts them together and encodes none. No `Debug`: one
/// of them is a password.
struct Address<'a> {
    whole: &'a str,
    scheme: &'a str,
    user: &'a str,
    password: &'a str,
    host: &'a str,
    port: &'a str,
    /// Of the database there.
    name: &'a str,
}

impl<'a> Address<'a> {
    fn read(whole: &'a str) -> Option<Self> {
        let (scheme, rest) = whole.split_once("://")?;
        let (at, path) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
        let (login, place) = at.rsplit_once('@').unwrap_or(("", at));
        let (user, password) = login.split_once(':').unwrap_or((login, ""));
        let (host, port) = place.rsplit_once(':').unwrap_or((place, ""));
        let name = path.strip_prefix('/').unwrap_or_default().split(['?', '#']).next().unwrap_or_default();
        let read = Self { whole, scheme, user, password, host, port, name };
        (!scheme.is_empty() && !host.is_empty()).then_some(read)
    }

    /// The first one among what an add-on gives, by the names in the catalogue.
    fn of(gives: impl IntoIterator<Item = (&'a str, &'a str)>) -> Option<Self> {
        let gives: BTreeMap<&str, &'a str> = gives.into_iter().collect();
        gives.into_values().find_map(Self::read)
    }

    /// What the builder calls a server with such an address. One that is spoken to as Redis is one.
    fn kind(&self) -> Option<&'static str> {
        match self.scheme {
            "redis" | "rediss" => Some("redis"),
            "mysql" => Some("mysql"),
            "mongodb" | "mongodb+srv" => Some("mongodb"),
            _ => None,
        }
    }

    /// `None`: it has no such part.
    fn part(&self, part: &'a str) -> Option<&'a str> {
        let text = match part {
            "host" => self.host,
            "port" => self.port,
            "user" => self.user,
            "password" => self.password,
            "name" => self.name,
            "url" | "direct_url" => self.whole,
            // The word that the project has for a server of this kind.
            word => word.strip_prefix("type:")?,
        };
        (!text.is_empty()).then_some(text)
    }
}

/// The kind of an add-on, as the builder calls it ([`Wants::addons`]). `gives`: what its own variables say, by their
/// names in the catalogue.
pub fn kind<'a>(gives: impl IntoIterator<Item = (&'a str, &'a str)>) -> Option<&'static str> {
    Address::of(gives)?.kind()
}

/// What each of the names says: `(name, part, text)`. One whose part the address does not have is not among them.
/// `gives`: as of [`kind`].
pub fn texts<'a>(
    gives: impl IntoIterator<Item = (&'a str, &'a str)>,
    names: &'a Names,
) -> Vec<(&'a str, &'a str, &'a str)> {
    let Some(address) = Address::of(gives) else { return Vec::new() };
    let of = |(name, part): (&'a String, &'a String)| Some((name.as_str(), part.as_str(), address.part(part)?));
    names.iter().filter_map(of).collect()
}

/// Where the names of a new add-on come from.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub enum Naming {
    /// The code of the environment's newest deployment.
    OfTheCode,
    /// Another one like it has them, or somebody has read them and said yes: it gets those that are free.
    Free {
        names: Names,
        /// Somebody has said them.
        said: bool,
    },
    /// Somebody says them, and hears it when one cannot be had.
    Said(Names),
}

impl Naming {
    pub fn is_said(&self) -> bool {
        matches!(self, Self::Said(_) | Self::Free { said: true, .. })
    }
}

/// What an add-on gives in an environment, for whoever has names for it there.
pub struct Given<'a> {
    address: Option<Address<'a>>,
    /// What its own variables say, by what they are called there.
    own: BTreeMap<&'a str, &'a str>,
    /// The variables there that others have.
    taken: &'a BTreeSet<String>,
}

impl<'a> Given<'a> {
    /// `gives`: as of [`kind`]. `keys`: what these are called there.
    pub fn new(
        gives: impl IntoIterator<Item = (&'a str, &'a str)>,
        keys: &'a Keys,
        taken: &'a BTreeSet<String>,
    ) -> Self {
        let gives: BTreeMap<&str, &str> = gives.into_iter().collect();
        let own = gives.iter().filter_map(|(name, text)| Some((keys.get(*name)?.as_str(), *text))).collect();
        Self { address: Address::of(gives), own, taken }
    }

    /// Why it cannot have a name.
    fn refusal(&self, name: &str, part: &str) -> Option<&'static str> {
        if !is_variable_key(name) {
            return Some("invalid_format");
        }
        if !is_part(part) {
            return Some("invalid_value");
        }
        let Some(text) = self.address.as_ref().and_then(|address| address.part(part)) else { return Some("unknown") };
        let another = self.own.get(name).is_some_and(|own| *own != text);
        (another || !is_name(name) || self.taken.contains(name)).then_some("taken")
    }

    /// Those of the names that it does not give already.
    fn besides(&self, names: &Names) -> Names {
        let mut names = names.clone();
        names.retain(|name, _| !self.own.contains_key(name.as_str()));
        names
    }

    /// The names that somebody says.
    pub fn said(&self, names: &Names) -> Result<Names, Vec<FieldError>> {
        let wrong = |(name, part): (&String, &String)| {
            Some(FieldError::new(format!("names.{name}"), self.refusal(name, part)?))
        };
        let errors: Vec<FieldError> = names.iter().filter_map(wrong).collect();
        if errors.is_empty() { Ok(self.besides(names)) } else { Err(errors) }
    }

    /// Those of the names that it can have, for whoever asks nobody. None at all when others have one that says where
    /// the server is: the project works with another one then, and must not get the password of this one for it.
    pub fn free(&self, names: &Names) -> Names {
        if names.iter().any(|(name, part)| is_address(part) && self.taken.contains(name)) {
            return Names::new();
        }
        let mut free = self.besides(names);
        free.retain(|name, part| self.refusal(name, part).is_none());
        free
    }

    /// The same of the names that the code has for a server of this kind.
    pub fn of_the_code(&self, wants: &Wants) -> Names {
        let kind = self.address.as_ref().and_then(Address::kind);
        kind.and_then(|kind| wants.addons.get(kind)).map(|names| self.free(names)).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REDIS: &str = "redis://default:pass@redis:6379";
    const MYSQL: [(&str, &str); 3] =
        [("MYSQL_URL", "mysql://app:pass@mysql:3306/app"), ("MYSQL_HOST", "mysql"), ("MYSQL_PASSWORD", "pass")];

    fn names(pairs: &[(&str, &str)]) -> Names {
        pairs.iter().map(|(name, part)| ((*name).to_owned(), (*part).to_owned())).collect()
    }

    #[test]
    fn the_parts_of_an_address() {
        let parts = ["host", "port", "user", "password", "name", "url", "direct_url", "type:x"];
        let read = |text| Address::read(text).map(|address| parts.map(|part| address.part(part).unwrap_or("-")));
        let all = |[host, port, user, password, name]: [&'static str; 5], url| {
            Some([host, port, user, password, name, url, url, "x"])
        };
        assert_eq!(read(REDIS), all(["redis", "6379", "default", "pass", "-"], REDIS));
        let mongo = "mongodb://app:••••••••@mongo:27017/app?authSource=admin";
        assert_eq!(read(mongo), all(["mongo", "27017", "app", "••••••••", "app"], mongo));
        for (text, place) in [
            ("http://qdrant:6333", ["qdrant", "6333", "-", "-", "-"]),
            ("http://qdrant", ["qdrant", "-", "-", "-", "-"]),
            ("amqp://app:a:b@c@rabbit:5672/#x", ["rabbit", "5672", "app", "a:b@c", "-"]),
            ("mysql://root@mysql:3306?ssl=no/x", ["mysql", "3306", "root", "-", "-"]),
        ] {
            assert_eq!(read(text), all(place, text), "{text}");
        }
        for text in ["", "redis:6379", "://redis", "redis://", "redis://a:b@", "redis:///0"] {
            assert_eq!(read(text), None, "{text}");
        }
    }

    #[test]
    fn the_kind_of_one() {
        assert_eq!(kind([("REDIS_URL", REDIS)]), Some("redis"));
        assert_eq!(kind(MYSQL), Some("mysql"));
        assert_eq!(kind([("MONGODB_URI", "mongodb://mongo:27017")]), Some("mongodb"));
        assert_eq!(kind([("QDRANT_API_KEY", "key"), ("QDRANT_URL", "http://qdrant:6333")]), None);
        assert_eq!(kind([("HOST", "redis")]), None);
        // The first of several, by their names.
        assert_eq!(kind([("B", REDIS), ("A", "mysql://mysql")]), Some("mysql"));
    }

    #[test]
    fn what_the_names_say() {
        let of = names(&[("CACHE_HOST", "host"), ("CACHE_KIND", "type:phpredis"), ("CACHE_NAME", "name")]);
        let said = texts([("REDIS_URL", REDIS)], &of);
        assert_eq!(said, [("CACHE_HOST", "host", "redis"), ("CACHE_KIND", "type:phpredis", "phpredis")]);
        assert_eq!(texts([("PORT", "6379")], &of), []);
    }

    /// What an add-on with these variables says to names, when others have `taken`.
    fn given<T>(gives: &[(&str, &str)], taken: &[&str], look: impl FnOnce(&Given<'_>) -> T) -> T {
        let keys: Keys = gives.iter().map(|(name, _)| ((*name).to_owned(), (*name).to_owned())).collect();
        let taken = taken.iter().map(|key| (*key).to_owned()).collect();
        look(&Given::new(gives.iter().copied(), &keys, &taken))
    }

    #[test]
    fn names_that_somebody_says() {
        let said = |of: &[(&str, &str)], taken: &[&str]| {
            let answer = given(&MYSQL, taken, |given| given.said(&names(of)));
            answer.map_err(|errors| errors.into_iter().map(|e| (e.field, e.code)).collect::<Vec<_>>())
        };
        let laravel = [("DB_CONNECTION", "type:mysql"), ("DB_HOST", "host"), ("DATABASE_URL", "url")];
        assert_eq!(said(&laravel, &["PORT"]), Ok(names(&laravel)));
        assert_eq!(said(&[], &[]), Ok(Names::new()));
        // It gives this one already.
        assert_eq!(said(&[("MYSQL_HOST", "host"), ("DB_HOST", "host")], &[]), Ok(names(&[("DB_HOST", "host")])));
        for (name, part, code) in [
            ("DB-HOST", "host", "invalid_format"),
            ("DB_HOST", "place", "invalid_value"),
            ("DB_HOST", "type:", "invalid_value"),
            ("MYSQL_HOST", "port", "taken"),
            ("TAKEN", "host", "taken"),
            ("DATABASE_MIGRATION_URL", "url", "taken"),
            ("OXARIUM_DB", "url", "taken"),
            ("PORT", "port", "taken"),
        ] {
            let refused = vec![(format!("names.{name}"), code)];
            assert_eq!(said(&[(name, part), ("FREE", "url")], &["TAKEN"]), Err(refused), "{name}: {part}");
        }
        let refused = given(&[("REDIS_URL", REDIS)], &[], |given| given.said(&names(&[("DB", "name")])));
        assert_eq!(refused.unwrap_err()[0].code, "unknown");
        let refused = given(&[("KEY", "none")], &[], |given| given.said(&names(&[("DB", "host")])));
        assert_eq!(refused.unwrap_err()[0].code, "unknown", "nothing that it gives is an address");
    }

    #[test]
    fn names_that_nobody_says() {
        let of = names(&[("DB_HOST", "host"), ("DB_PASS", "password"), ("MYSQL_HOST", "host"), ("PORT", "port")]);
        let free = |taken: &[&str]| given(&MYSQL, taken, |given| given.free(&of));
        assert_eq!(free(&[]), names(&[("DB_HOST", "host"), ("DB_PASS", "password")]));
        assert_eq!(free(&["DB_PASS"]), names(&[("DB_HOST", "host")]));
        assert_eq!(free(&["DB_HOST"]), Names::new(), "the project works with another one");

        let wants = Wants { addons: BTreeMap::from([("mysql".to_owned(), of)]), ..Wants::default() };
        assert_eq!(given(&MYSQL, &[], |given| given.of_the_code(&wants)).len(), 2);
        assert_eq!(given(&[("REDIS_URL", REDIS)], &[], |given| given.of_the_code(&wants)), Names::new());
        assert_eq!(given(&[("KEY", "none")], &[], |given| given.of_the_code(&wants)), Names::new());
    }
}
