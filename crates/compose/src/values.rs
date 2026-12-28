//! Where the value of each `${NAME}` comes from, and what a person is asked.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use crate::coolify::{self, Magic, magic};
use crate::env::{self, Files};
use crate::gives::HIDDEN;
use crate::guess::{self, Guess};
use crate::interpolate::{How, Use};
use crate::plan::{Given, Question, Wrong};
use crate::secret::Secret;
use crate::service::Service;
use crate::settings::{Kind, Source};

/// The address of an app that has not been given one yet.
const STAND_IN: &str = "https://app.example";
/// What a container takes as one value.
pub(crate) const VALUE_MAX: usize = 32 * 1024;
/// A label for a question, in characters.
const LABEL_MAX: usize = 80;

/// How a file uses a name, over all of its places.
#[derive(Clone, Default)]
struct Seen {
    default: Option<String>,
    /// Somewhere it has no default.
    open: bool,
    /// The text of `${NAME:?text}`.
    required: Option<String>,
    /// What the example of a file shows for it that a service takes.
    example: Option<String>,
    /// It is the password of a database that begins with the app.
    password: bool,
    /// And Oxarium provides that one: an empty password would let everybody in.
    needed: bool,
    /// It is the text of one of the `secrets`.
    secret: bool,
}

/// The names of a file in the order in which they are met.
#[derive(Default)]
pub(crate) struct Names {
    order: Vec<String>,
    seen: HashMap<String, Seen>,
}

impl Names {
    pub fn add(&mut self, uses: &[Use]) {
        for one in uses {
            let seen = self.seen.entry(one.name.clone()).or_insert_with(|| {
                self.order.push(one.name.clone());
                Seen::default()
            });
            match &one.how {
                How::Default(text) => {
                    seen.default.get_or_insert_with(|| text.clone());
                }
                How::Required(text) => {
                    seen.open = true;
                    seen.required.get_or_insert_with(|| text.clone());
                }
                How::Secret => {
                    (seen.open, seen.secret) = (true, true);
                    seen.required.get_or_insert_default();
                }
                How::Missing | How::Handed => seen.open = true,
                How::Example(text) => {
                    seen.example.get_or_insert_with(|| text.clone());
                }
                How::Set | How::Without => {}
            }
        }
    }

    /// `name` is the password of a database, one that Oxarium provides or another one.
    pub fn password(&mut self, name: &str, provided: bool) {
        if let Some(seen) = self.seen.get_mut(name) {
            seen.password = true;
            seen.needed |= provided;
        }
    }

    pub fn has(&self, name: &str) -> bool {
        self.seen.contains_key(name)
    }
}

/// What is to be done about a name.
enum Fate {
    /// The project has it, or it is always the same.
    Known,
    /// One is made unless somebody gives it.
    Made(Secret),
    /// A person is asked. When one is made for whoever leaves it empty, it says which.
    Asked(Question, Option<Secret>),
    /// Nobody is asked, but somebody may change it. `guessed`: the file says nothing, only its name
    /// or an example does. Then it is kept with the app, and what a later version guesses changes nothing.
    Default { text: String, guessed: bool },
    /// The example of the `.env` puts it together from other values.
    Together(String),
}

pub(crate) struct Values<'g> {
    given: &'g Given<'g>,
    services: Vec<Arc<str>>,
    /// Who has `SERVICE_URL_<this>` in its environment.
    declared: HashMap<String, Arc<str>>,
    /// The service with the app's address.
    first: Option<Arc<str>>,
    /// The file has been read once, so an app without a `first` has no address at all.
    learned: bool,
    /// What a person says about `COMPOSE_PROFILES` counts from the beginning: it decides which services there are.
    profiled: bool,
    order: Vec<String>,
    fates: HashMap<String, Fate>,
    /// The files with variables of its repository.
    files: Option<&'g Files>,
    /// What the `.env` beside the file says, without what a person gave now and with it.
    env: [Vec<env::Told>; 2],
    /// The same for its example, where there is no `.env`.
    example: [Vec<env::Told>; 2],
}

impl<'g> Values<'g> {
    pub fn new(given: &'g Given<'g>, files: Option<&'g Files>) -> Self {
        let mut values = Self {
            given,
            services: Vec::new(),
            declared: HashMap::new(),
            first: None,
            learned: false,
            profiled: given.answers.contains_key("COMPOSE_PROFILES"),
            order: Vec::new(),
            fates: HashMap::new(),
            files,
            env: Default::default(),
            example: Default::default(),
        };
        values.refresh();
        values
    }

    /// Leaves out what a person says about the profiles where nothing else is answered either. Whether that changes
    /// anything.
    pub fn without_profiles(&mut self) -> bool {
        std::mem::take(&mut self.profiled)
    }

    /// Reads the files with variables once more, with what is known by now.
    fn refresh(&mut self) {
        let Some(files) = self.files else { return };
        let read = |answered: bool| {
            let value = |name: &str| self.value(name, answered);
            let settled = |name: &str| self.settled(name, answered);
            // What such a line had before is no reason to leave it as it was.
            let elsewhere = |name: &str| {
                let together = matches!(self.fates.get(name), Some(Fate::Together(_)));
                if together { self.settled(name, answered) } else { self.value(name, answered) }
            };
            (files.env(&settled, &value), files.example(&elsewhere, &value))
        };
        let (before, now) = (read(false), read(true));
        (self.env, self.example) = ([before.0, now.0], [before.1, now.1]);
    }

    /// The line of the `.env` for a name.
    fn line(&self, name: &str, answered: bool) -> Option<&env::Told> {
        self.env[usize::from(answered)].iter().find(|line| line.name == name)
    }

    /// The line of its example.
    fn shown(&self, name: &str, answered: bool) -> Option<&env::Told> {
        self.example[usize::from(answered)].iter().find(|line| line.name == name)
    }

    /// With a line of such a file the names matter that stand in it.
    pub fn follow(&self, names: &mut Names) {
        let line = |name: &String| self.line(name, true).or_else(|| self.shown(name, true));
        let inside =
            |line: &env::Told| -> Vec<Use> { line.uses.iter().filter(|one| one.name != line.name).cloned().collect() };
        let inside: Vec<Use> = names.order.iter().filter_map(line).flat_map(inside).collect();
        names.add(&inside);
    }

    /// Takes over what the first reading of the file has shown.
    pub fn learn(&mut self, services: &[&Service], first: Option<Arc<str>>, names: &Names) {
        (self.first, self.learned) = (first, true);
        for service in services {
            self.services.push(service.name.clone());
            for variable in &service.environment {
                if let Some(Magic::Address { of, .. }) = magic(&variable.name) {
                    self.declared.entry(of.to_owned()).or_insert_with(|| service.name.clone());
                }
            }
        }
        self.refresh();
        self.decide(names);
        self.refresh();
    }

    /// Decides about the names that nothing is known of yet.
    pub fn decide(&mut self, names: &Names) {
        // Whoever wrote the settings has put them into an order.
        let described = self.given.settings.iter().flat_map(|s| &s.values).map(|(name, _)| name);
        let order: Vec<&String> = described.filter(|name| names.has(name)).chain(&names.order).collect();
        for name in order {
            if self.fates.contains_key(name) {
                continue;
            }
            let fate = self.fate(name, &names.seen[name]);
            self.order.push(name.clone());
            self.fates.insert(name.clone(), fate);
        }
    }

    fn described(&self, name: &str) -> Option<&'g Source> {
        let values = &self.given.settings?.values;
        values.iter().find(|(known, _)| known == name).map(|(_, source)| source)
    }

    fn fate(&self, name: &str, seen: &Seen) -> Fate {
        let is_known = matches!(name, "COMPOSE_PROJECT_NAME" | "COMPOSE_PROFILES")
            || (name == "PWD" && self.files.is_some())
            || self.given.kept.contains_key(name)
            || self.given.hidden.contains(name);
        if is_known {
            return Fate::Known;
        }
        // What signs people in is not taken from there: it is as if the line had no text.
        let line = self.line(name, false);
        let says = line.filter(|line| !line.open()).map(|line| line.shown.clone());
        match self.described(name) {
            Some(Source::Generate(secret)) => return Fate::Made(*secret),
            Some(Source::Value(_)) => return Fate::Known,
            Some(Source::Ask(ask)) => {
                let says = says.filter(|text| !text.contains(HIDDEN));
                let question = Question {
                    name: name.to_owned(),
                    label: ask.label.clone(),
                    kind: ask.kind,
                    choices: ask.choices.clone(),
                    default: ask.default.clone().or(says).or_else(|| seen.default.clone()),
                    optional: ask.optional && !seen.needed,
                    generated: false,
                };
                return Fate::Asked(question, None);
            }
            None => {}
        }
        match magic(name) {
            Some(Magic::Secret(secret)) => return Fate::Made(secret),
            Some(_) => return Fate::Known,
            None => {}
        }
        if let Some(text) = says {
            return Fate::Default { text, guessed: false };
        }
        // A service gets this one, so all of the app does.
        if let Some(text) = &seen.example {
            return Fate::Default { text: text.clone(), guessed: true };
        }
        if !seen.open && line.is_none() {
            return Fate::Default { text: seen.default.clone().unwrap_or_default(), guessed: false };
        }
        // The `.env` goes before a default of the file, also with a text that is not taken from there.
        let default = seen.default.clone().filter(|_| line.is_none());
        let mut question = Question {
            name: name.to_owned(),
            label: seen.required.as_deref().and_then(label).unwrap_or_else(|| name.to_owned()),
            kind: if seen.secret { Kind::Secret } else { guess::kind(name) },
            choices: Vec::new(),
            optional: default.is_some() || !(seen.required.is_some() || seen.needed),
            default,
            generated: false,
        };
        // An app of the catalogue says all of it itself.
        if question.default.is_none() && !self.given.catalogue {
            let password = seen.password.then_some(Guess::Secret(Secret::Password(32)));
            let guess = password.or_else(|| guess::guess(name));
            match guess {
                Some(Guess::Secret(secret)) => {
                    (question.kind, question.optional, question.generated) = (Kind::Secret, true, true);
                    return Fate::Asked(question, Some(secret));
                }
                Some(Guess::Address { scheme }) if self.first.is_some() => {
                    let text = if scheme { "${url}" } else { "${host}" };
                    return Fate::Default { text: text.into(), guessed: true };
                }
                _ => {}
            }
            match self.shown(name, false).filter(|line| !line.open()) {
                Some(line) if line.put_together() => return Fate::Together(line.shown.clone()),
                Some(line) => return Fate::Default { text: line.shown.clone(), guessed: true },
                None => {}
            }
            if let Some(Guess::Default(text)) = guess {
                return Fate::Default { text: text.into(), guessed: true };
            }
        }
        Fate::Asked(question, None)
    }

    /// What a name has when nobody says anything.
    pub fn default(&self, name: &str) -> Option<&str> {
        match self.fates.get(name) {
            Some(Fate::Asked(question, _)) => question.default.as_deref(),
            Some(Fate::Default { text, .. } | Fate::Together(text)) => Some(text),
            Some(Fate::Made(_)) => None,
            Some(Fate::Known) | None => match self.described(name)? {
                Source::Value(text) => Some(text),
                Source::Ask(ask) => ask.default.as_deref(),
                Source::Generate(_) => None,
            },
        }
    }

    /// Whether the value of a name is for nobody's eyes.
    pub fn secret(&self, name: &str) -> bool {
        match self.described(name) {
            Some(Source::Generate(_)) => true,
            Some(Source::Ask(ask)) => ask.kind == Kind::Secret,
            Some(Source::Value(_)) => false,
            None => matches!(magic(name), Some(Magic::Secret(_))) || guess::kind(name) == Kind::Secret,
        }
    }

    /// A text that a person gave now. An empty field is none, unless it stands against another text.
    fn answer(&self, name: &str) -> Option<&'g Arc<str>> {
        let instead = || self.given.kept.contains_key(name) || self.default(name).is_some();
        self.given.answers.get(name).filter(|text| !text.is_empty() || instead())
    }

    /// What a name has whatever a file with variables says. `answered`: with what a person gave now.
    pub fn settled(&self, name: &str, answered: bool) -> Option<Arc<str>> {
        match name {
            "COMPOSE_PROJECT_NAME" => return Some("app".into()),
            // Paths count from the folder of the file here.
            "PWD" if self.files.is_some() => return Some(".".into()),
            _ => {}
        }
        let answered = answered || (self.profiled && name == "COMPOSE_PROFILES");
        if let Some(text) = self.answer(name).filter(|_| answered).or_else(|| self.given.kept.get(name)) {
            return Some(self.spelled(text));
        }
        match self.described(name) {
            Some(Source::Generate(secret)) => Some(secret.stand_in().into()),
            Some(Source::Value(text)) => Some(self.addressed(text).into()),
            Some(Source::Ask(_)) => None,
            None => match magic(name)? {
                Magic::Secret(secret) => Some(secret.stand_in().into()),
                Magic::Address { of, scheme, .. } => Some(self.of_service(of, scheme).into()),
                Magic::Name(of) => self.named(of),
            },
        }
    }

    /// The value of a name. `answered`: with what a person gave now.
    pub fn value(&self, name: &str, answered: bool) -> Option<Arc<str>> {
        if let Some(text) = self.settled(name, answered) {
            return Some(text);
        }
        if self.given.hidden.contains(name) {
            return None;
        }
        let line = self.line(name, answered).filter(|line| !line.open());
        if let Some(line) = line.filter(|_| self.described(name).is_none()) {
            return Some(line.value.clone());
        }
        // Which services start has to be known before anything else is.
        if name == "COMPOSE_PROFILES" {
            return self.shown(name, answered).map(|line| line.value.clone());
        }
        match self.fates.get(name)? {
            Fate::Asked(_, Some(secret)) => Some(secret.stand_in().into()),
            Fate::Asked(question, None) => question.default.as_ref().map(|text| self.spelled(&text.as_str().into())),
            Fate::Default { text, guessed: true } => Some(self.spelled(&text.as_str().into())),
            Fate::Together(_) => self.shown(name, answered).map(|line| line.value.clone()),
            _ => None,
        }
    }

    fn named(&self, name: &str) -> Option<Arc<str>> {
        self.services.iter().find(|service| coolify::means(name, service)).cloned()
    }

    fn meant(&self, name: &str) -> Option<Arc<str>> {
        self.declared.get(name).cloned().or_else(|| self.named(name))
    }

    /// The address that Coolify's `SERVICE_URL_<name>` stands for.
    pub fn of_service(&self, name: &str, scheme: bool) -> String {
        self.address(self.meant(name), scheme)
    }

    /// The address of a service, or of the app.
    pub fn address(&self, service: Option<Arc<str>>, scheme: bool) -> String {
        let of = |name: Arc<str>| self.given.addresses.get(&*name);
        let none = if self.learned && self.first.is_none() { "" } else { STAND_IN };
        let url = service.and_then(of).or_else(|| of(self.first.clone()?)).map_or(none, |url| url.as_str());
        let url = url.trim_end_matches('/');
        if scheme {
            return url.to_owned();
        }
        let host = url.split_once("://").map_or(url, |(_, host)| host);
        host.split(['/', ':']).next().unwrap_or_default().to_owned()
    }

    /// `${url}` as the whole of a value stands for the address, so that a new one reaches the app.
    fn spelled(&self, text: &Arc<str>) -> Arc<str> {
        match marker(text) {
            Some((scheme, service)) => self.address(service.map(Into::into), scheme).into(),
            None => text.clone(),
        }
    }

    /// A text of the settings: the same places, wherever they stand in it.
    fn addressed(&self, text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        for (part, marker) in parts(text) {
            match marker {
                Some((scheme, service)) => out.push_str(&self.address(service.map(Into::into), scheme)),
                None => out.push_str(part),
            }
        }
        out
    }

    /// Every value of the app, for a service that takes them from a file.
    pub fn all(&self) -> BTreeMap<String, Arc<str>> {
        let known = self.given.kept.keys().chain(self.given.answers.keys()).chain(&self.order);
        known.filter_map(|name| Some((name.clone(), self.value(name, true)?))).collect()
    }

    /// What is asked, what has a default, and what is made or kept with the app.
    pub fn result(&self, names: &Names, any: bool) -> Told {
        let mut told = Told::default();
        for name in &self.order {
            let answer = self.answer(name);
            match &self.fates[name] {
                Fate::Known => {}
                Fate::Made(secret) => {
                    if answer.is_none() && names.has(name) {
                        told.make.push((name.clone(), *secret));
                    }
                }
                Fate::Asked(question, secret) => {
                    match (answer, secret) {
                        (None, Some(secret)) if names.has(name) => told.make.push((name.clone(), *secret)),
                        (None, None) if !question.optional && question.default.is_none() => {
                            told.wrong.push((name.clone(), Wrong::Missing));
                        }
                        (Some(text), None) if !question.optional && text.is_empty() => {
                            told.wrong.push((name.clone(), Wrong::Missing));
                        }
                        (Some(text), _) if !(text.is_empty() || question.kind.fits(text, &question.choices)) => {
                            told.wrong.push((name.clone(), Wrong::Unfit));
                        }
                        _ => {}
                    }
                    told.questions.push(question.clone());
                }
                Fate::Default { text, guessed } => {
                    if *guessed && answer.is_none() {
                        told.keep.push((name.clone(), text.as_str().into()));
                    }
                    told.show(name, text);
                }
                Fate::Together(text) => told.show(name, text),
            }
        }
        for (name, text) in self.given.answers {
            if text.len() > VALUE_MAX || text.contains('\0') {
                told.wrong.push((name.clone(), Wrong::Unfit));
            } else if !(any || self.fates.contains_key(name) || name == "COMPOSE_PROFILES") {
                told.wrong.push((name.clone(), Wrong::Unknown));
            } else if self.answer(name).is_some() {
                let now = self.given.kept.get(name).map(|text| &**text).or_else(|| self.default(name));
                if now != Some(text) {
                    told.keep.push((name.clone(), text.clone()));
                }
            }
        }
        let mut known = HashSet::new();
        told.wrong.retain(|(name, _)| known.insert(name.clone()));
        told
    }
}

#[derive(Default)]
pub(crate) struct Told {
    pub questions: Vec<Question>,
    /// Names with their defaults.
    pub variables: Vec<(String, String)>,
    pub make: Vec<(String, Secret)>,
    pub keep: Vec<(String, Arc<str>)>,
    pub wrong: Vec<(String, Wrong)>,
}

impl Told {
    /// One with a password in it is for nobody's eyes, and whoever sends the dots back would have them in its place.
    fn show(&mut self, name: &str, text: &str) {
        if !text.contains(HIDDEN) {
            self.variables.push((name.to_owned(), text.to_owned()));
        }
    }
}

/// The text of `${NAME:?text}` as a question: one line, and not longer than others.
fn label(text: &str) -> Option<String> {
    let words: Vec<&str> =
        text.split(|c: char| c.is_whitespace() || c.is_control()).filter(|w| !w.is_empty()).collect();
    let text = words.join(" ");
    match text.char_indices().nth(LABEL_MAX) {
        _ if text.is_empty() => None,
        Some((end, _)) => Some(format!("{}…", text[..end].trim_end())),
        None => Some(text),
    }
}

/// `${url}`, `${host}`, `${url.api}`: with its scheme or without, and whose.
type Marker<'t> = (bool, Option<&'t str>);

fn marker(text: &str) -> Option<Marker<'_>> {
    let name = text.strip_prefix("${")?.strip_suffix('}')?;
    let (kind, service) = name.split_once('.').map_or((name, None), |(kind, service)| (kind, Some(service)));
    let fits = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-');
    if service.is_some_and(|s| s.is_empty() || !s.bytes().all(fits)) {
        return None;
    }
    match kind {
        "url" => Some((true, service)),
        "host" => Some((false, service)),
        _ => None,
    }
}

/// A text of the settings in pieces: the markers, and what stands between them.
fn parts(text: &str) -> Vec<(&str, Option<Marker<'_>>)> {
    let mut parts = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find("${") {
        let end = rest[at..].find('}').map_or(rest.len(), |end| at + end + 1);
        parts.push((&rest[..at], None));
        parts.push((&rest[at..end], marker(&rest[at..end])));
        rest = &rest[end..];
    }
    parts.push((rest, None));
    parts
}

/// The services whose addresses a text of the settings names.
pub(crate) fn named(text: &str) -> impl Iterator<Item = &str> {
    parts(text).into_iter().filter_map(|(_, marker)| marker?.1)
}

/// `text` with the names in it, as `login` has them. `value` gives what is known.
pub(crate) fn filled<'t>(text: &'t str, value: impl Fn(&str) -> Option<Arc<str>>) -> Cow<'t, str> {
    if !text.contains('$') {
        return Cow::Borrowed(text);
    }
    let mut left = 64 * 1024;
    match crate::interpolate::fill(text, &value, &mut left) {
        Ok((text, _)) => Cow::Owned(text),
        Err(_) => Cow::Borrowed(text),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn markers() {
        for (text, wanted) in [
            ("${url}", Some((true, None))),
            ("${host}", Some((false, None))),
            ("${url.web-1}", Some((true, Some("web-1")))),
            ("${url}/x", None),
            ("${url.a}${host.b}", None),
            ("${url.}", None),
            ("${URL}", None),
            ("$url", None),
        ] {
            assert_eq!(marker(text), wanted, "{text}");
        }
        assert_eq!(named("wss://${host.api}/x?${url}&${host.web").collect::<Vec<_>>(), ["api"]);
    }

    #[test]
    fn labels() {
        assert_eq!(label(" Set\n  a password "), Some("Set a password".into()));
        assert_eq!(label(" \n"), None);
        assert_eq!(label(&"ä".repeat(90)).map(|l| l.chars().count()), Some(81));
    }
}
