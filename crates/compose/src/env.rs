//! What the files with variables in a repository say: the `.env` beside the compose file, the example of one, and what
//! services take with `env_file`. They count as with Docker Compose, except for what signs people in: everybody who
//! sees the repository has read it there.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use crate::dotenv::{self, Line};
use crate::gives::HIDDEN;
use crate::guess::{self, Guess};
use crate::interpolate::{self, How, Use};
use crate::repository::Repository;
use crate::service::Variable;

/// What all variables of one file may come to.
const BYTES_MAX: usize = 256 * 1024;
/// The names that are known for one variable.
const USES_MAX: usize = 64;

pub(crate) type Look<'l> = &'l dyn Fn(&str) -> Option<Arc<str>>;

/// A variable of such a file with its value.
pub(crate) struct Told {
    pub name: String,
    pub value: Arc<str>,
    /// The same for everybody's eyes.
    pub shown: String,
    /// The names that matter for it.
    pub uses: Vec<Use>,
}

impl Told {
    /// Whether nothing in the repository says what it is: it is made, or somebody is asked.
    pub fn open(&self) -> bool {
        self.uses.iter().any(|one| one.how == How::Missing && one.name == self.name)
    }

    /// Whether other values are in it.
    pub fn put_together(&self) -> bool {
        self.uses.iter().any(|one| one.name != self.name)
    }
}

#[derive(Default)]
struct File {
    lines: Vec<Line>,
    /// It only shows what the real one would have.
    example: bool,
}

pub(crate) struct Files {
    by_path: BTreeMap<String, File>,
    env: Option<String>,
    example: Option<String>,
    /// Passwords of databases that are not taken from here, and the name under which there is another one. The service
    /// that is the database and those that use it often have it under two names.
    renewed: HashMap<String, String>,
    /// The services of the compose file. An address that leads to one of them opens nothing else.
    services: HashSet<String>,
}

impl Files {
    /// `services`: the names of those in the compose file, `taken`: the files that they take with `env_file`. `kept`:
    /// whether the app has a value of this name already.
    pub fn of(repository: &Repository, services: HashSet<String>, taken: &[&str], kept: &dyn Fn(&str) -> bool) -> Self {
        let name = |path: &str| path.rsplit('/').next().unwrap_or_default().to_owned();
        let taken: HashSet<String> = taken.iter().filter_map(|named| repository.path(named)).collect();
        let is_one = |path: &str| {
            dotenv::is_env(&name(path)) || taken.contains(path) || repository.example.as_deref() == Some(path)
        };
        let read = |(path, file): (&String, &crate::repository::RepositoryFile)| {
            let example = dotenv::is_example(&name(path)) || repository.example.as_ref() == Some(path);
            (path.clone(), File { lines: dotenv::lines(&file.text), example })
        };
        let by_path: BTreeMap<String, File> =
            repository.files.iter().filter(|(path, _)| is_one(path)).map(read).collect();
        let mut renewed: HashMap<String, String> = HashMap::new();
        for file in by_path.values() {
            for line in file.lines.iter().filter(|line| of_a_database(&line.name) && is_renewed(line, file.example)) {
                let better = |known: &String| {
                    let rank = |name: &str| (kept(name), guess::sets_a_password(name));
                    rank(&line.name) > rank(known)
                };
                match renewed.get(&line.text) {
                    Some(known) if !better(known) => {}
                    _ if line.text.is_empty() => {}
                    _ => drop(renewed.insert(line.text.clone(), line.name.clone())),
                }
            }
        }
        let env = repository.path(".env").filter(|path| by_path.contains_key(path));
        let example = repository.example.clone().filter(|path| env.is_none() && by_path.contains_key(path));
        Self { by_path, env, example, renewed, services }
    }

    /// The `.env` beside the compose file. `settled` gives what a name has whatever a file says, `other` what it has
    /// when no line above sets it.
    pub fn env(&self, settled: Look<'_>, other: Look<'_>) -> Vec<Told> {
        self.read(self.env.as_deref(), settled, other)
    }

    /// Its example, where there is none.
    pub fn example(&self, settled: Look<'_>, other: Look<'_>) -> Vec<Told> {
        self.read(self.example.as_deref(), settled, other)
    }

    fn read(&self, path: Option<&str>, settled: Look<'_>, other: Look<'_>) -> Vec<Told> {
        path.and_then(|path| self.by_path.get(path)).map_or(Vec::new(), |file| self.told(file, settled, other))
    }

    /// What a service gets with an `env_file`, and whether that is only the file's example. None: there is neither.
    pub fn of_service(&self, path: &str, settled: Look<'_>, other: Look<'_>) -> Option<(Vec<Variable>, bool)> {
        let folder = |path: &str| path.rsplit_once('/').map_or(String::new(), |(folder, _)| folder.to_owned());
        let name = |path: &str| path.rsplit('/').next().unwrap_or_default().to_owned();
        let shows = |other: &&String| folder(other) == folder(path) && dotenv::is_example_of(&name(other), &name(path));
        let file = self.by_path.get(path).filter(|file| !file.example);
        let its_own =
            || self.by_path.keys().find(shows).or(self.example.as_ref()).and_then(|path| self.by_path.get(path));
        let (file, example) = file.map(|file| (file, false)).or_else(|| Some((its_own()?, true)))?;
        // An example never stands against a value that the app has from anywhere.
        let settled = if example { other } else { settled };
        let variable = |told: Told| Variable { name: told.name.into(), value: Some(told.value), uses: told.uses };
        Some((self.told(file, settled, other).into_iter().map(variable).collect(), example))
    }

    fn told(&self, file: &File, settled: Look<'_>, other: Look<'_>) -> Vec<Told> {
        let mut left = BYTES_MAX;
        let mut all: Vec<Told> = Vec::with_capacity(file.lines.len());
        // The value of a password that is not the one of the repository, and nothing for people who look.
        let made = |name: &str| {
            let stand_in =
                |guess| if let Guess::Secret(secret) = guess { Some(secret.stand_in().into()) } else { None };
            settled(name).or_else(|| stand_in(guess::guess(name)?))
        };
        for line in &file.lines {
            let one =
                |how: How| if interpolate::is_name(&line.name) { vec![used(&line.name, how)] } else { Vec::new() };
            let told = |value: Arc<str>, shown: String, uses| Told { name: line.name.clone(), value, shown, uses };
            if let Some(value) = settled(&line.name) {
                let shown = if hidden(&line.name) { HIDDEN.to_owned() } else { value.to_string() };
                all.push(told(value, shown, one(How::Set)));
                continue;
            }
            if is_renewed(line, file.example) {
                let of_a_database = of_a_database(&line.name);
                let name = self.renewed.get(&line.text).filter(|_| of_a_database).unwrap_or(&line.name);
                let how = if settled(name).is_some() { How::Set } else { How::Missing };
                all.push(told(made(name).unwrap_or_default(), HIDDEN.to_owned(), vec![used(name, how)]));
                continue;
            }
            let text = self.with_the_new_password(&line.text);
            let is_put_together = !line.literal && text.contains('$');
            if file.example && !is_put_together && is_private(&line.name, &text) && !self.leads_inside(&text) {
                all.push(told("".into(), String::new(), one(How::Missing)));
                continue;
            }
            let says = |text: &str| if file.example { How::Example(text.into()) } else { How::Default(text.into()) };
            if line.literal {
                all.push(told(line.text.as_str().into(), line.text.clone(), one(says(&line.text))));
                continue;
            }
            let above = |name: &str| all.iter().rev().find(|told| told.name == name);
            let value = |name: &str| above(name).map(|told| told.value.clone()).or_else(|| other(name));
            let value = |name: &str| value(name).or_else(|| made(name));
            let shown = |name: &str| match above(name) {
                Some(told) => Some(told.shown.as_str().into()),
                None if hidden(name) => Some(HIDDEN.into()),
                None => other(name),
            };
            // One that cannot be filled in stands for itself.
            let filled = interpolate::fill(&text, &value, &mut left);
            let (value, inside) = filled.unwrap_or_else(|_| (text.clone(), Vec::new()));
            let shown = interpolate::fill(&text, &shown, &mut left).map_or_else(|_| text.clone(), |(text, _)| text);
            // What matters for a line above matters here.
            let mut uses: Vec<Use> = Vec::new();
            for used in inside {
                let several = match above(&used.name) {
                    Some(told) => told.uses.clone(),
                    None => vec![used],
                };
                for used in several {
                    if uses.len() < USES_MAX && !uses.iter().any(|known| known.name == used.name) {
                        uses.push(used);
                    }
                }
            }
            let how = if uses.is_empty() { says(&shown) } else { How::Default(shown.clone()) };
            uses.extend(one(how));
            all.push(told(value.into(), shown, uses));
        }
        all
    }

    /// `postgres://app:changeme@db/app`, where the password of the same text is not taken from here: it has the name
    /// of the new one in its place.
    fn with_the_new_password(&self, text: &str) -> String {
        let new = password_in(text).and_then(|(from, to)| Some((from, to, self.renewed.get(&text[from..to])?)));
        new.map_or_else(|| text.to_owned(), |(from, to, name)| format!("{}${{{name}}}{}", &text[..from], &text[to..]))
    }

    /// Whether an address leads to a service of the file.
    fn leads_inside(&self, text: &str) -> bool {
        let Some((_, place)) = text.split_once("://") else { return false };
        let place = place.split(['/', '?', '#']).next().unwrap_or_default();
        let host = place.rsplit('@').next().unwrap_or_default();
        self.services.contains(host.split(':').next().unwrap_or_default())
    }
}

fn used(name: &str, how: How) -> Use {
    Use { name: name.to_owned(), how }
}

/// Whether the text of a line is not taken from the repository because Oxarium makes something better.
fn is_renewed(line: &Line, example: bool) -> bool {
    let made = matches!(guess::guess(&line.name), Some(Guess::Secret(_)));
    // It opens the app's own database and nothing else, and the code may have it written out as well.
    let stays = of_a_database(&line.name) && !example && !line.text.is_empty() && !wants_another(&line.text);
    made && !stays && (line.literal || !line.text.contains('$'))
}

fn hidden(name: &str) -> bool {
    matches!(guess::guess(name), Some(Guess::Secret(_))) || is_private(name, "")
}

/// The password of a database, a cache or a queue: services that nobody outside of the app reaches.
fn of_a_database(name: &str) -> bool {
    let name = name.to_ascii_uppercase();
    let known = |word: &str| guess::is_database(word) || matches!(word, "BROKER" | "CACHE" | "RABBITMQ" | "REDIS");
    name.starts_with("PG") || name.split('_').any(known)
}

/// `changeme`, `<your password>`: the text itself says that it wants to be another one.
fn wants_another(text: &str) -> bool {
    let text = text.to_ascii_lowercase();
    ["change", "replace", "your", "insert", "todo", "xxx", "<", "placeholder"].iter().any(|sign| text.contains(sign))
}

/// Whether what an example has under this name might open something.
fn is_private(name: &str, text: &str) -> bool {
    const PRIVATE: [&str; 10] =
        ["CREDENTIALS", "DSN", "KEY", "PASS", "PASSWORD", "PRIVATE", "PWD", "SALT", "SECRET", "TOKEN"];
    name.to_ascii_uppercase().split('_').any(|word| PRIVATE.contains(&word)) || password_in(text).is_some()
}

/// Where the password of an address stands: `scheme://user:password@host`.
fn password_in(text: &str) -> Option<(usize, usize)> {
    let from = text.find("://")? + 3;
    let place = &text[from..];
    let place = &place[..place.find(['/', '?', '#']).unwrap_or(place.len())];
    let (who, _) = place.rsplit_once('@')?;
    let (user, password) = who.split_once(':')?;
    let from = from + user.len() + 1;
    (!password.is_empty()).then_some((from, from + password.len()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repository::RepositoryFile;

    fn files(all: &[(&str, &str)], example: Option<&str>) -> Files {
        let file = |(path, text): &(&str, &str)| {
            ((*path).to_owned(), RepositoryFile { text: (*text).to_owned(), ..RepositoryFile::default() })
        };
        let repository = Repository {
            file: "compose.yaml".into(),
            files: all.iter().map(file).collect(),
            example: example.map(Into::into),
            ..Repository::default()
        };
        Files::of(&repository, HashSet::from(["db".to_owned()]), &["./db.conf"], &|_| false)
    }

    /// `NAME=value`, with a `?` where nothing in the repository says it.
    fn said(all: &[Told]) -> Vec<String> {
        let sign = |told: &Told| if told.open() { "?" } else { "" };
        all.iter().map(|told| format!("{}{}={}", told.name, sign(told), told.shown)).collect()
    }

    fn none(_: &str) -> Option<Arc<str>> {
        None
    }

    #[test]
    fn what_signs_people_in_is_not_taken_from_a_repository() {
        let text = "NAME='Shop'\nSECRET_KEY=changethis\nADMIN_PASSWORD=admin\nPOSTGRES_PASSWORD=pg\nAPI_KEY=k\n\
                    URL=postgres://app:${POSTGRES_PASSWORD}@db/${NAME}\nEMPTY=\nJWT_SECRET=${SECRET_KEY}x";
        let env = files(&[(".env", text), (".env.example", "OTHER=1")], Some(".env.example"));
        let hidden = format!("JWT_SECRET={HIDDEN}x");
        assert_eq!(
            said(&env.env(&none, &none)),
            [
                "NAME=Shop",
                &format!("SECRET_KEY?={HIDDEN}"),
                &format!("ADMIN_PASSWORD?={HIDDEN}"),
                "POSTGRES_PASSWORD=pg",
                "API_KEY=k",
                "URL=postgres://app:pg@db/Shop",
                "EMPTY=",
                &hidden,
            ]
        );
        assert!(env.example(&none, &none).is_empty(), "with a real one its example does not count");
        // What the app has goes before.
        let has = |name: &str| (name == "SECRET_KEY").then(|| Arc::from("own"));
        let told = env.env(&has, &has);
        assert_eq!((&*told[1].value, told[1].open(), &*told[7].value), ("own", false, "ownx"));
    }

    #[test]
    fn a_password_that_wants_to_be_another_one() {
        let text =
            "POSTGRES_PASSWORD=changeme\nDATABASE_URL=postgres://postgres:changeme@db:5432/app?a=b\nREDIS_PASSWORD=x";
        let env = files(&[(".env", text)], None);
        let told = env.env(&none, &none);
        let url = format!("DATABASE_URL=postgres://postgres:{HIDDEN}@db:5432/app?a=b");
        assert_eq!(said(&told), [&format!("POSTGRES_PASSWORD?={HIDDEN}"), &url, "REDIS_PASSWORD=x"]);
        assert_eq!(*told[1].value, format!("postgres://postgres:{}@db:5432/app?a=b", told[0].value));
        assert_eq!(told[0].value.len(), 32);
    }

    #[test]
    fn an_example() {
        let text = "PORT=8000\nPOSTGRES_USER=shop\nPOSTGRES_PASSWORD=shop\nAPI_KEY=sk-1\nSMTP_PASSWORD=\n\
                    DATABASE_URL=postgres://shop:shop@db/shop\nELSEWHERE=postgres://shop:other@example.com/shop\n\
                    INSIDE=redis://:other@db:1/0";
        let env = files(&[(".env.example", text)], Some(".env.example"));
        assert_eq!(
            said(&env.example(&none, &none)),
            [
                "PORT=8000",
                "POSTGRES_USER=shop",
                &format!("POSTGRES_PASSWORD?={HIDDEN}"),
                "API_KEY?=",
                "SMTP_PASSWORD?=",
                &format!("DATABASE_URL=postgres://shop:{HIDDEN}@db/shop"),
                "ELSEWHERE?=",
                "INSIDE=redis://:other@db:1/0",
            ]
        );
    }

    #[test]
    fn files_of_services() {
        let all = [
            (".env.prod-sample", "SQL_USER=u\nSQL_PASSWORD=same\nHOST=${DOMAIN}"),
            (".env.prod.db-sample", "POSTGRES_PASSWORD=same"),
            ("api/api.env", "PORT=1\nPORT=2"),
            ("db.conf", "SIZE=1\nTWICE=${SIZE}${SIZE}\nAGAIN=${TWICE}"),
            ("api/db.conf", "SIZE=1"),
        ];
        let env = files(&all, None);
        let domain = |name: &str| (name == "DOMAIN").then(|| Arc::from("example.com"));
        let get = |path: &str| {
            let (variables, example) = env.of_service(path, &none, &domain)?;
            let one = |v: &Variable| {
                let uses: Vec<&str> = v.uses.iter().map(|one| one.name.as_str()).collect();
                format!("{}={} {}", v.name, v.value.as_deref().unwrap_or_default().len(), uses.join(" "))
            };
            Some((variables.iter().map(one).collect::<Vec<_>>().join(", "), example))
        };
        // Both have the password of the database under one name.
        let web = "SQL_USER=1 SQL_USER, SQL_PASSWORD=32 POSTGRES_PASSWORD, HOST=11 DOMAIN HOST";
        assert_eq!(get(".env.prod"), Some((web.to_owned(), true)));
        assert_eq!(get(".env.prod.db"), Some(("POSTGRES_PASSWORD=32 POSTGRES_PASSWORD".to_owned(), true)));
        assert_eq!(get("api/api.env"), Some(("PORT=1 PORT".to_owned(), false)));
        assert_eq!(
            get("db.conf"),
            Some(("SIZE=1 SIZE, TWICE=2 SIZE TWICE, AGAIN=2 SIZE TWICE AGAIN".to_owned(), false))
        );
        assert_eq!(get("api/db.conf"), None, "no service takes it");
        assert_eq!(get("api/.env"), None);
        assert_eq!(get(".env"), None);
    }

    #[test]
    fn passwords_of_addresses() {
        for (text, wanted) in [
            ("postgres://a:b@c/d", Some("b")),
            ("https://a:b@c@d", Some("b@c")),
            ("redis://:b@c", Some("b")),
            ("https://a@b/c:d@e", None),
            ("a:b@c", None),
            ("https://a:@b", None),
        ] {
            assert_eq!(password_in(text).map(|(from, to)| &text[from..to]), wanted, "{text}");
        }
    }
}
